//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func loginCredentialSystemLockRoot(current *user.User) (string, error) {
	if runtime.GOOS == "linux" {
		if _, err := strconv.ParseUint(current.Uid, 10, 64); err != nil {
			return "", fmt.Errorf("invalid numeric user ID for /run/user lock directory")
		}
		runtimeDir := filepath.Join("/run/user", current.Uid)
		info, err := os.Lstat(runtimeDir)
		switch {
		case err == nil:
			if err := verifyUnixDirectoryPath(runtimeDir); err != nil {
				return "", fmt.Errorf("system runtime directory %q is unsafe: %w", runtimeDir, err)
			}
			for _, systemDir := range []string{"/run", "/run/user"} {
				if err := verifyUnixSystemDirectory(systemDir); err != nil {
					return "", fmt.Errorf("system runtime parent %q is unsafe: %w", systemDir, err)
				}
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("system runtime directory %q is not a real directory", runtimeDir)
			}
			if err := verifyLoginLockDirectoryOwner(runtimeDir, info, current.Uid); err != nil {
				return "", fmt.Errorf("system runtime directory %q has an unexpected owner: %w", runtimeDir, err)
			}
			if info.Mode().Perm()&0o077 != 0 {
				return "", fmt.Errorf("system runtime directory %q is accessible to other users", runtimeDir)
			}
			return runtimeDir, nil
		case errors.Is(err, os.ErrNotExist):
			// Minimal containers and non-login services may not have a runtime
			// directory. Use the verified, fixed system temp root below.
		default:
			return "", fmt.Errorf("inspect system runtime directory %q: %w", runtimeDir, err)
		}
	}

	tempDir := "/tmp"
	if runtime.GOOS == "darwin" {
		// On macOS /tmp is a symlink to /private/tmp; use the real system path.
		tempDir = "/private/tmp"
	}
	if err := verifyUnixSharedTempDirectory(tempDir); err != nil {
		return "", fmt.Errorf("fixed system temp directory %q is unsafe or unavailable (%w); repair it rather than using TMPDIR or a config/home directory", tempDir, err)
	}
	return tempDir, nil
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

func verifyUnixSystemDirectory(path string) error {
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
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory is writable by group or other users")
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
