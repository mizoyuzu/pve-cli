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

func loginCredentialSystemLockRoot(current *user.User) (string, error) {
	if runtime.GOOS == "linux" {
		// Always use the same verified root. /run/user/<uid> can appear or
		// disappear during a session, which could split concurrent lock holders
		// across different files.
		return linuxLoginCredentialSystemLockRoot(current, filepath.Join("/run/user", current.Uid))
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

func linuxLoginCredentialSystemLockRoot(current *user.User, _ string) (string, error) {
	if _, err := strconv.ParseUint(current.Uid, 10, 64); err != nil {
		return "", fmt.Errorf("invalid numeric user ID for system login lock directory")
	}
	// The runtime directory candidate is intentionally ignored. Keeping it as an
	// argument makes the invariant testable with a simulated per-user runtime dir.
	if err := verifyUnixSharedTempDirectory("/tmp"); err != nil {
		return "", fmt.Errorf("fixed system temp directory %q is unsafe or unavailable (%w); repair it rather than using TMPDIR or a config/home directory", "/tmp", err)
	}
	return "/tmp", nil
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
