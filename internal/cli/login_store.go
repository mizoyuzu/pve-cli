package cli

import (
	"errors"
	"fmt"
	"os"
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
		stagedAccount := nextLoginKeyringAccount(f, profile, readLoginKeyringGeneration(profile))
		credentialStoredInKeyring := false
		if err := keyring.Set(keyringCredentialService, stagedAccount, credential); err != nil {
			fmt.Fprintf(os.Stderr, "[pc] keyring unavailable (%v); storing credential in config file\n", err)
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
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory for login lock: %w", err)
	}
	lockDir := filepath.Join(configDir, "pve-cli")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return "", fmt.Errorf("create login lock directory: %w", err)
	}
	return filepath.Join(lockDir, "auth-login.lock"), nil
}
