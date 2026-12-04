//go:build windows

package cli

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func verifyLoginLockDirectoryOwner(path string, _ os.FileInfo, userID string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !strings.EqualFold(owner.String(), userID) {
		return fmt.Errorf("directory is owned by a different OS user")
	}
	return nil
}

func secureLoginLockDirectory(path, userID string) error {
	// os.Chmod does not express Unix permission bits on Windows. Set a protected
	// DACL granting this user access, and make the ACE inheritable by the lock file.
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;OICI;FA;;;%s)", userID))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
