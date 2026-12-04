package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"

	"github.com/ciroiriarte/pve-cli/internal/config"
)

type loginProfileUpdate func(*config.File, config.AuthConfig)

const (
	loginCredentialLockTimeout = 30 * time.Second
	loginCredentialLockRetry   = 50 * time.Millisecond
)

// storeLoginCredential is the keyring write seam used to test a failed Set
// after the candidate account has been confirmed absent.
var storeLoginCredential = keyring.Set

// currentLoginOSUser is replaced in tests to simulate an unavailable home
// directory without changing the process-wide OS account.
var currentLoginOSUser = user.Current

// loginCredentialProcessGate prevents same-process lock attempts from opening
// and closing multiple descriptors for the same inode on fcntl-based systems.
// POSIX record locks belong to the process and closing any descriptor for the
// inode can release them, even when another descriptor acquired the lock.
var loginCredentialProcessGate = make(chan struct{}, 1)

// commitLoginProfile serializes generated keyring credential allocation and the
// config commit across all pc processes for this OS user, even when they use
// different config files. The lock also covers rollback and high-water updates.
func commitLoginProfile(path, profile, credential string, auth config.AuthConfig, update loginProfileUpdate) error {
	return commitLoginProfileWithSave(path, profile, credential, auth, update, config.Save)
}

// commitLoginProfileWithSave allows tests to inject a failed/overlapping config
// save while exercising the same real OS-level lock and keyring transaction.
func commitLoginProfileWithSave(
	path, profile, credential string,
	auth config.AuthConfig,
	update loginProfileUpdate,
	saveConfig func(string, *config.File) error,
) error {
	return withLoginCredentialLock(func() error {
		f, err := config.Load(path)
		if err != nil {
			return err
		}
		if f.Profiles == nil {
			f.Profiles = map[string]config.Profile{}
		}
		if f.Contexts == nil {
			f.Contexts = map[string]config.Context{}
		}

		// Read both config references and the shared keyring high-water mark only
		// after acquiring the lock. This keeps independent config files from
		// allocating the same deterministic account concurrently.
		stagedAccount, accountErr := nextUnusedLoginKeyringAccount(f, profile, readLoginKeyringGeneration(profile))
		if accountErr != nil {
			// A failed lookup is not evidence that the candidate is unused. Do not
			// silently downgrade to plaintext config storage in this case.
			return fmt.Errorf("inspect keyring before storing login credential: %w", accountErr)
		}
		credentialStoredInKeyring := false
		if err := storeLoginCredential(keyringCredentialService, stagedAccount, credential); err != nil {
			// Don't include the keyring's error text here: it is produced by an
			// operation that received the credential and should not be trusted to
			// redact it.
			fmt.Fprintln(stderrWriter(), "[pc] keyring write failed; storing credential in config file")
			auth.Secret = credential
		} else {
			credentialStoredInKeyring = true
			auth.SecretRef = fmt.Sprintf("keyring://%s/%s", keyringCredentialService, stagedAccount)
		}

		update(f, auth)
		if saveConfig == nil {
			saveConfig = config.Save
		}
		if err := saveConfig(path, f); err != nil {
			cleanupStagedLoginCredential(stagedAccount, credentialStoredInKeyring)
			return err
		}
		if credentialStoredInKeyring {
			generation := strings.TrimPrefix(stagedAccount, profile+":")
			if err := keyring.Set(keyringGenerationService, "generation:"+profile, generation); err != nil {
				fmt.Fprintf(stderrWriter(), "[pc] warning: could not record the keyring credential generation for profile %q: %v\n", profile, err)
			}
		}
		return nil
	})
}

func cleanupStagedLoginCredential(account string, stored bool) {
	if !stored {
		return
	}
	if err := keyring.Delete(keyringCredentialService, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		fmt.Fprintf(os.Stderr, "[pc] warning: could not remove staged keyring credential after config save failed: %v\n", err)
	}
}

func withLoginCredentialLock(fn func() error) (retErr error) {
	return withLoginCredentialLockTimeout(loginCredentialLockTimeout, fn)
}

func withLoginCredentialLockTimeout(timeout time.Duration, fn func() error) (retErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := acquireLoginCredentialProcessGate(ctx); err != nil {
		return loginCredentialLockTimeoutOrError(timeout, err)
	}
	defer releaseLoginCredentialProcessGate()

	lockPath, err := loginCredentialLockPath()
	if err != nil {
		return err
	}
	lock := flock.New(lockPath)
	acquired, err := lock.TryLockContext(ctx, loginCredentialLockRetry)
	if err != nil {
		return loginCredentialLockTimeoutOrError(timeout, err)
	}
	if !acquired {
		return loginCredentialLockTimeoutOrError(timeout, context.DeadlineExceeded)
	}
	if err := ctx.Err(); err != nil {
		_ = lock.Unlock()
		return loginCredentialLockTimeoutOrError(timeout, err)
	}
	defer func() {
		if err := lock.Unlock(); retErr == nil && err != nil {
			retErr = fmt.Errorf("release shared login/config lock: %w", err)
		}
	}()
	return fn()
}

func acquireLoginCredentialProcessGate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case loginCredentialProcessGate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-loginCredentialProcessGate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseLoginCredentialProcessGate() {
	<-loginCredentialProcessGate
}

func loginCredentialLockTimeoutOrError(timeout time.Duration, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("timed out after %s waiting for the busy shared login/config lock; another login or config edit may be in progress, retry the command", timeout)
	}
	return fmt.Errorf("acquire shared login/config lock: %w", err)
}

func loginCredentialLockPath() (string, error) {
	current, err := currentLoginOSUser()
	if err != nil {
		return "", fmt.Errorf("identify OS user for login lock: %w", err)
	}
	if current == nil || strings.TrimSpace(current.Uid) == "" {
		return "", fmt.Errorf("identify OS user for login lock: stable user ID is unavailable")
	}
	root, err := loginCredentialSystemLockRoot(current)
	if err != nil {
		return "", fmt.Errorf("locate a safe, stable login lock directory: %w", err)
	}
	return loginCredentialLockPathFor(current, root)
}

func loginCredentialLockPathFor(current *user.User, rootDir string) (string, error) {
	if current == nil || strings.TrimSpace(current.Uid) == "" {
		return "", fmt.Errorf("identify OS user for login lock: stable user ID is unavailable")
	}
	if !filepath.IsAbs(rootDir) {
		return "", fmt.Errorf("locate absolute system lock directory for login lock")
	}
	// The UID (or platform user SID) isolates the lock within a shared system
	// temp root. The selected root is stable across processes and independent of
	// TMPDIR, config overrides, and the account home.
	lockDir := filepath.Join(rootDir, loginCredentialLockDirectoryName(current.Uid))
	if err := createLoginLockDirectory(lockDir, current.Uid); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("create login lock directory: %w", err)
	}
	info, err := os.Lstat(lockDir)
	if err != nil {
		return "", fmt.Errorf("inspect login lock directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("login lock path is not a private directory")
	}
	if err := verifyLoginLockDirectoryOwner(lockDir, info, current.Uid); err != nil {
		return "", fmt.Errorf("verify login lock directory owner: %w", err)
	}
	if err := secureLoginLockDirectory(lockDir, current.Uid); err != nil {
		return "", fmt.Errorf("secure login lock directory: %w", err)
	}
	return filepath.Join(lockDir, "auth-login.lock"), nil
}

func loginCredentialLockDirectoryName(userID string) string {
	userHash := sha256.Sum256([]byte(userID))
	return "pve-cli-auth-lock-" + hex.EncodeToString(userHash[:])
}
