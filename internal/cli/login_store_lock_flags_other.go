//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !windows

package cli

import "os"

func loginCredentialLockFileFlags() int { return os.O_CREATE | os.O_RDONLY }

func loginCredentialLockFileNoFollowFlag() int { return 0 }
