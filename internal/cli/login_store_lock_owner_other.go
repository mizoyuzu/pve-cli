//go:build !unix && !windows

package cli

import "os"

func verifyLoginLockDirectoryOwner(_ string, _ os.FileInfo, _ string) error { return nil }

func secureLoginLockDirectory(path, _ string) error { return os.Chmod(path, 0o700) }
