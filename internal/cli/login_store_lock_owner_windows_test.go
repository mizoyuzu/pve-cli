//go:build windows

package cli

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsLoginLockDirectoryCreationSetsCurrentOwnerAndPrivateACL(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	lockPath, err := loginCredentialLockPathFor(current, t.TempDir())
	if err != nil {
		t.Fatalf("create login lock path: %v", err)
	}
	lockDir := filepath.Dir(lockPath)
	if err := verifyLoginLockDirectoryOwner(lockDir, nil, current.Uid); err != nil {
		t.Fatalf("new lock directory owner: %v", err)
	}

	dirSD, err := windows.GetNamedSecurityInfo(
		lockDir,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("read lock directory security descriptor: %v", err)
	}
	control, _, err := dirSD.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("new lock directory DACL is not protected: %#x", control)
	}
	if sddl := strings.ToUpper(dirSD.String()); !strings.Contains(sddl, strings.ToUpper(current.Uid)) || !strings.Contains(sddl, "OICI") {
		t.Errorf("new lock directory ACL does not grant inheritable access to the current SID: %s", sddl)
	}

	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatalf("create lock file: %v", err)
	}
	fileSD, err := windows.GetNamedSecurityInfo(lockPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read lock file security descriptor: %v", err)
	}
	if sddl := strings.ToUpper(fileSD.String()); !strings.Contains(sddl, strings.ToUpper(current.Uid)) {
		t.Errorf("lock file did not inherit the private current-user ACL: %s", sddl)
	}
}
