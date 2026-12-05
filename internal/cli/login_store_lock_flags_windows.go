//go:build windows

package cli

import "os"

func loginCredentialLockFileFlags() int { return os.O_CREATE | os.O_RDONLY }

func loginCredentialLockFileNoFollowFlag() int { return 0 }
