//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package cli

import (
	"os"
	"runtime"
	"syscall"
)

func loginCredentialLockFileFlags() int {
	flags := os.O_CREATE | os.O_RDONLY
	if runtime.GOOS == "aix" || runtime.GOOS == "solaris" {
		flags = os.O_CREATE | os.O_RDWR
	}
	return flags | syscall.O_NOFOLLOW
}

func loginCredentialLockFileNoFollowFlag() int { return syscall.O_NOFOLLOW }
