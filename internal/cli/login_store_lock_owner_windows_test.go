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

func TestWindowsSharedTempDirectoryAllowsUnreadableOwnerOnlyWithSafeDACL(t *testing.T) {
	safe, err := windows.SecurityDescriptorFromString("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001201bf;;;BU)")
	if err != nil {
		t.Fatalf("build safe shared-temp descriptor: %v", err)
	}
	if err := verifyWindowsSharedTempSecurityDescriptor(safe, nil, windows.ERROR_ACCESS_DENIED); err != nil {
		t.Fatalf("safe shared-temp DACL should allow the owner query fallback: %v", err)
	}

	unsafe, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;WD)")
	if err != nil {
		t.Fatalf("build unsafe shared-temp descriptor: %v", err)
	}
	if err := verifyWindowsSharedTempSecurityDescriptor(unsafe, nil, windows.ERROR_ACCESS_DENIED); err == nil {
		t.Fatal("an unreadable owner was accepted without a safe DACL")
	}
}

func TestWindowsSharedTempDirectoryChecksReadableOwnerAndDACL(t *testing.T) {
	safe, err := windows.SecurityDescriptorFromString("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001201bf;;;BU)")
	if err != nil {
		t.Fatalf("build safe shared-temp descriptor: %v", err)
	}
	if err := verifyWindowsSharedTempSecurityDescriptor(safe, safe, nil); err != nil {
		t.Fatalf("trusted owner and safe DACL rejected: %v", err)
	}

	nonTrustedOwner, err := windows.SecurityDescriptorFromString("O:BUD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001201bf;;;BU)")
	if err != nil {
		t.Fatalf("build non-trusted-owner descriptor: %v", err)
	}
	if err := verifyWindowsSharedTempSecurityDescriptor(nonTrustedOwner, nonTrustedOwner, nil); err == nil {
		t.Fatal("readable but untrusted owner was accepted")
	}

	unsafeDACL, err := windows.SecurityDescriptorFromString("O:SYD:(A;;FA;;;WD)")
	if err != nil {
		t.Fatalf("build unsafe DACL descriptor: %v", err)
	}
	if err := verifyWindowsSharedTempSecurityDescriptor(unsafeDACL, unsafeDACL, nil); err == nil {
		t.Fatal("trusted owner was accepted despite a DACL granting Everyone full access")
	}
}

func TestWindowsUserLockRootSecurityRequiresCurrentOwnerAndSafeDACL(t *testing.T) {
	const userSID = "S-1-5-21-1000"
	safe, err := windows.SecurityDescriptorFromString(
		"O:" + userSID + "D:P(A;OICI;FA;;;" + userSID + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
	)
	if err != nil {
		t.Fatalf("build safe per-user lock-root descriptor: %v", err)
	}
	if err := verifyWindowsUserLockRootSecurityDescriptor(safe, userSID); err != nil {
		t.Fatalf("current-user-owned lock root with a private DACL rejected: %v", err)
	}

	foreignOwner, err := windows.SecurityDescriptorFromString(
		"O:SYD:P(A;OICI;FA;;;" + userSID + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
	)
	if err != nil {
		t.Fatalf("build foreign-owner descriptor: %v", err)
	}
	if err := verifyWindowsUserLockRootSecurityDescriptor(foreignOwner, userSID); err == nil {
		t.Fatal("per-user lock root with a foreign owner was accepted")
	}

	unsafeDACL, err := windows.SecurityDescriptorFromString(
		"O:" + userSID + "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;" + userSID + ")",
	)
	if err != nil {
		t.Fatalf("build unsafe per-user descriptor: %v", err)
	}
	if err := verifyWindowsUserLockRootSecurityDescriptor(unsafeDACL, userSID); err == nil {
		t.Fatal("per-user lock root with a world-writable DACL was accepted")
	}
}

func TestWindowsLockRootSelectionFallsBackToLocalAppData(t *testing.T) {
	const userSID = "S-1-5-21-1000"
	localAppData := `C:\Users\test\AppData\Local`
	blockedShared := func(string) error { return windows.ERROR_ACCESS_DENIED }
	verifiedUserRoot := func(path, userID string) error {
		if path != localAppData || userID != userSID {
			return os.ErrPermission
		}
		return nil
	}

	roots, err := selectWindowsLoginCredentialLockRootsWithVerify(
		[]string{`C:\Windows\Temp`, `C:\ProgramData\Temp`},
		localAppData,
		userSID,
		blockedShared,
		verifiedUserRoot,
	)
	if err != nil {
		t.Fatalf("select per-user fallback after shared-root access denial: %v", err)
	}
	if len(roots) != 1 || roots[0] != localAppData {
		t.Fatalf("lock roots = %v, want only verified LocalAppData %q", roots, localAppData)
	}
}

func TestWindowsLockRootSelectionIncludesLocalAppDataAlongsideSharedRoots(t *testing.T) {
	const userSID = "S-1-5-21-1000"
	sharedRoot := `C:\Windows\Temp`
	localAppData := `C:\Users\test\AppData\Local`
	roots, err := selectWindowsLoginCredentialLockRootsWithVerify(
		[]string{sharedRoot},
		localAppData,
		userSID,
		func(string) error { return nil },
		func(string, string) error { return nil },
	)
	if err != nil {
		t.Fatalf("select shared and per-user roots: %v", err)
	}
	if len(roots) != 2 || roots[0] != sharedRoot || roots[1] != localAppData {
		t.Fatalf("lock roots = %v, want shared root and LocalAppData", roots)
	}
}
