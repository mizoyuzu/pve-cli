package cli

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"

	"github.com/ciroiriarte/pve-cli/internal/config"
)

type loginProfileUpdate func(*config.File, config.AuthConfig)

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
		credentialStoredInKeyring := false
		if accountErr != nil {
			fmt.Fprintf(stderrWriter(), "[pc] keyring unavailable (%v); storing credential in config file\n", accountErr)
			auth.Secret = credential
		} else {
			if err := keyring.Set(keyringCredentialService, stagedAccount, credential); err != nil {
				fmt.Fprintf(stderrWriter(), "[pc] keyring unavailable (%v); storing credential in config file\n", err)
				auth.Secret = credential
			} else {
				credentialStoredInKeyring = true
				auth.SecretRef = fmt.Sprintf("keyring://%s/%s", keyringCredentialService, stagedAccount)
			}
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
	lockPath, err := loginCredentialLockPath()
	if err != nil {
		return err
	}
	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("acquire auth login lock: %w", err)
	}
	defer func() {
		if err := lock.Unlock(); retErr == nil && err != nil {
			retErr = fmt.Errorf("release auth login lock: %w", err)
		}
	}()
	return fn()
}

func loginCredentialLockPath() (string, error) {
	current, currentErr := user.Current()
	home := ""
	if currentErr == nil && filepath.IsAbs(current.HomeDir) {
		home = current.HomeDir
	}
	if home == "" {
		fallback, fallbackErr := os.UserHomeDir()
		if fallbackErr == nil && filepath.IsAbs(fallback) {
			home = fallback
		} else if currentErr != nil && fallbackErr != nil {
			return "", fmt.Errorf("locate OS user home for login lock: %w", errors.Join(currentErr, fallbackErr))
		} else {
			return "", fmt.Errorf("locate absolute OS user home for login lock")
		}
	}
	// Use the OS account's home rather than UserConfigDir: XDG_CONFIG_HOME and
	// PVE_CLI_CONFIG may vary between processes that still share one keyring.
	lockDir := filepath.Join(home, ".pve-cli")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return "", fmt.Errorf("create login lock directory: %w", err)
	}
	if err := os.Chmod(lockDir, 0o700); err != nil {
		return "", fmt.Errorf("secure login lock directory: %w", err)
	}
	return filepath.Join(lockDir, "auth-login.lock"), nil
}
