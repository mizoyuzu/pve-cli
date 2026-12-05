//go:build !unix && !windows

package cli

import (
	"fmt"
	"os"
	"os/user"
)

func currentLoginOSUserIdentity() (*user.User, error) { return user.Current() }

func loginCredentialSystemLockRoots(_ *user.User, _ string) ([]string, error) {
	return nil, fmt.Errorf("stable system lock roots are unsupported on this platform")
}

func verifyLoginLockDirectoryOwner(_ string, _ os.FileInfo, _ string) error { return nil }

func secureLoginLockDirectory(path, _ string) error { return os.Chmod(path, 0o700) }

func createLoginLockDirectory(path, _ string) error { return os.Mkdir(path, 0o700) }
