//go:build unix

package cli

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)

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
