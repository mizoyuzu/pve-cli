//go:build unix

package cli

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func loginCredentialSystemLockRoots(current *user.User, runtimeCandidate string) ([]string, error) {
	if current == nil || strings.TrimSpace(current.Uid) == "" {
		return nil, fmt.Errorf("stable OS user ID is unavailable")
	}
	if runtime.GOOS == "linux" {
		return linuxLoginCredentialSystemLockRoots(current, runtimeCandidate)
	}

	candidates := []string{"/tmp", "/var/tmp"}
	if runtime.GOOS == "darwin" {
		// macOS exposes /tmp as a symlink; use its fixed system targets.
		candidates = []string{"/private/tmp", "/private/var/tmp"}
	}
	return selectLoginCredentialSystemLockRoots(candidates, verifyUnixSharedTempDirectory)
}

func currentLoginOSUserIdentity() (*user.User, error) {
	return &user.User{Uid: strconv.Itoa(os.Getuid())}, nil
}

func linuxLoginCredentialSystemLockRoots(current *user.User, _ string) ([]string, error) {
	if current == nil {
		return nil, fmt.Errorf("stable OS user ID is unavailable")
	}
	if _, err := strconv.ParseUint(current.Uid, 10, 64); err != nil {
		return nil, fmt.Errorf("invalid numeric user ID for system login lock directory")
	}
	// The runtime-directory candidate is intentionally ignored. The production
	// selector accepts it so tests exercise the exact selector with simulated
	// present/absent runtime directories without changing the fixed root policy.
	return selectLoginCredentialSystemLockRoots([]string{"/tmp", "/var/tmp"}, verifyUnixSharedTempDirectory)
}

func verifyUnixDirectoryPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("path is not absolute")
	}
	clean := filepath.Clean(path)
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(clean, current), current) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%q is a symlink", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("%q is not a directory", current)
		}
	}
	return nil
}

func verifyUnixSharedTempDirectory(path string) error {
	if err := verifyUnixDirectoryPath(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if err := verifyLoginLockDirectoryOwner(path, info, "0"); err != nil {
		return err
	}
	perm := info.Mode().Perm()
	if info.Mode()&os.ModeSticky == 0 || perm&0o002 == 0 || perm&0o001 == 0 {
		return fmt.Errorf("directory must be root-owned, sticky, and world-writable/searchable")
	}
	return nil
}

func verifyLoginLockDirectoryOwner(_ string, info os.FileInfo, userID string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot verify directory owner")
	}
	want, err := strconv.ParseUint(userID, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid OS user ID")
	}
	if uint64(stat.Uid) != want {
		return fmt.Errorf("directory is owned by a different OS user")
	}
	return nil
}

func secureLoginLockDirectory(path, _ string) error {
	return os.Chmod(path, 0o700)
}

func createLoginLockDirectory(path, _ string) error {
	return os.Mkdir(path, 0o700)
}
