//go:build windows

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentLoginOSUserIdentity() (*user.User, error) {
	return user.Current()
}

func loginCredentialSystemLockRoots(current *user.User, _ string) ([]string, error) {
	if current == nil || strings.TrimSpace(current.Uid) == "" {
		return nil, fmt.Errorf("identify OS user for login lock: stable user ID is unavailable")
	}
	var candidates []string
	var discoveryErrors []string
	windowsDir, err := windows.GetSystemWindowsDirectory()
	if err == nil {
		candidates = append(candidates, filepath.Join(windowsDir, "Temp"))
	} else {
		discoveryErrors = append(discoveryErrors, fmt.Sprintf("locate the system Windows directory: %v", err))
	}
	if programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil {
		candidates = append(candidates, filepath.Join(programData, "Temp"))
	} else {
		discoveryErrors = append(discoveryErrors, fmt.Sprintf("locate ProgramData: %v", err))
	}
	localAppData, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		discoveryErrors = append(discoveryErrors, fmt.Sprintf("locate LocalAppData: %v", err))
	}
	roots, err := selectWindowsLoginCredentialLockRoots(candidates, localAppData, current.Uid)
	if err != nil && len(discoveryErrors) > 0 {
		return nil, fmt.Errorf("%w; Windows lock-root discovery failed: %s", err, strings.Join(discoveryErrors, "; "))
	}
	return roots, err
}

func selectWindowsLoginCredentialLockRoots(candidates []string, localAppData, userID string) ([]string, error) {
	return selectWindowsLoginCredentialLockRootsWithVerify(
		candidates,
		localAppData,
		userID,
		verifyWindowsSharedTempDirectory,
		verifyWindowsUserLockRoot,
	)
}

func selectWindowsLoginCredentialLockRootsWithVerify(
	candidates []string,
	localAppData, userID string,
	verifyShared func(string) error,
	verifyUserRoot func(string, string) error,
) ([]string, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("stable Windows user SID is unavailable")
	}
	if verifyShared == nil || verifyUserRoot == nil {
		return nil, fmt.Errorf("Windows lock-root verification is unavailable")
	}
	roots := make([]string, 0, len(candidates)+1)
	blocked := make([]string, 0, len(candidates)+1)
	seen := make(map[string]struct{}, len(candidates)+1)
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		candidate = filepath.Clean(candidate)
		key := strings.ToLower(candidate)
		if _, ok := seen[key]; ok {
			continue
		}
		if err := verifyShared(candidate); err != nil {
			blocked = append(blocked, fmt.Sprintf("%q: %v", candidate, err))
			continue
		}
		roots = append(roots, candidate)
		seen[key] = struct{}{}
	}
	if localAppData == "" {
		blocked = append(blocked, "LocalAppData: path is unavailable")
	} else {
		localAppData = filepath.Clean(localAppData)
		if _, ok := seen[strings.ToLower(localAppData)]; !ok {
			if err := verifyUserRoot(localAppData, userID); err != nil {
				blocked = append(blocked, fmt.Sprintf("%q: %v", localAppData, err))
			} else {
				roots = append(roots, localAppData)
				seen[strings.ToLower(localAppData)] = struct{}{}
			}
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("no safe Windows login lock root is available; blocked candidates: %s", strings.Join(blocked, "; "))
	}
	return roots, nil
}

func verifyWindowsSharedTempDirectory(path string) error {
	if err := verifyWindowsDirectoryPath(path); err != nil {
		return err
	}
	daclSD, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read shared temp directory ACL: %w", err)
	}
	ownerSD, ownerErr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	return verifyWindowsSharedTempSecurityDescriptor(daclSD, ownerSD, ownerErr)
}

// LocalAppData is a stable per-user fallback when a standard user cannot read
// security information on the shared system temp roots. Include it even when a
// shared root is usable so elevated and non-elevated processes for the same SID
// still have a common lock path.
func verifyWindowsUserLockRoot(path, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("stable Windows user SID is unavailable")
	}
	if err := verifyWindowsDirectoryPath(path); err != nil {
		return err
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode per-user lock root path: %w", err)
	}
	volumePath := make([]uint16, windows.MAX_PATH)
	if err := windows.GetVolumePathName(pathPtr, &volumePath[0], uint32(len(volumePath))); err != nil {
		return fmt.Errorf("locate per-user lock root volume: %w", err)
	}
	if driveType := windows.GetDriveType(&volumePath[0]); driveType != windows.DRIVE_FIXED {
		return fmt.Errorf("per-user lock root must be on a fixed local drive (drive type %d)", driveType)
	}
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read per-user lock root security descriptor: %w", err)
	}
	return verifyWindowsUserLockRootSecurityDescriptor(sd, userID)
}

func verifyWindowsUserLockRootSecurityDescriptor(sd *windows.SECURITY_DESCRIPTOR, userID string) error {
	if sd == nil {
		return fmt.Errorf("per-user lock root security descriptor is unavailable")
	}
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("stable Windows user SID is unavailable")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read per-user lock root owner: %w", err)
	}
	if owner == nil || !strings.EqualFold(owner.String(), userID) {
		return fmt.Errorf("per-user lock root is not owned by the current Windows user")
	}
	return verifyWindowsDACL(sd, userID)
}

func verifyWindowsSharedTempSecurityDescriptor(daclSD, ownerSD *windows.SECURITY_DESCRIPTOR, ownerErr error) error {
	if err := verifyWindowsSharedTempDACL(daclSD); err != nil {
		return err
	}
	if ownerErr != nil {
		if errors.Is(ownerErr, windows.ERROR_ACCESS_DENIED) {
			// Some non-elevated users cannot query the shared temp owner's SID.
			// The independently inspected DACL above must still be safe.
			return nil
		}
		return fmt.Errorf("read shared temp directory owner: %w", ownerErr)
	}
	if ownerSD == nil {
		return fmt.Errorf("directory owner is unavailable")
	}
	owner, _, err := ownerSD.Owner()
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil
		}
		return fmt.Errorf("read shared temp directory owner: %w", err)
	}
	if owner == nil {
		return fmt.Errorf("directory owner is unavailable")
	}
	if !trustedWindowsTempOwnerSID(owner.String()) {
		return fmt.Errorf("directory is not owned by Windows or an administrator")
	}
	return nil
}

func verifyWindowsSharedTempDACL(sd *windows.SECURITY_DESCRIPTOR) error {
	return verifyWindowsDACL(sd, "")
}

func verifyWindowsDACL(sd *windows.SECURITY_DESCRIPTOR, additionalTrustedSID string) error {
	if sd == nil {
		return fmt.Errorf("directory ACL is unavailable")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read directory DACL: %w", err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		return fmt.Errorf("directory has no restrictive DACL")
	}

	// Lock roots need to permit child creation, but untrusted callers must not be
	// able to delete children or alter the root's ACL/owner. The per-user lock
	// directory is created with a protected, user-only DACL below.
	const fileDeleteChild = windows.ACCESS_MASK(0x40)
	const dangerousRights = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.ACCESS_SYSTEM_SECURITY | windows.MAXIMUM_ALLOWED | windows.GENERIC_ALL | fileDeleteChild
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return fmt.Errorf("read directory DACL entry: %w", err)
		}
		header := (*windows.ACE_HEADER)(unsafe.Pointer(ace))
		switch header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("directory DACL contains an unsupported ACE type %d", header.AceType)
		}
		if header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sidName := strings.ToUpper(sid.String())
		if trustedWindowsTempOwnerSID(sidName) || (additionalTrustedSID != "" && strings.EqualFold(sidName, additionalTrustedSID)) {
			continue
		}
		if ace.Mask&dangerousRights != 0 {
			return fmt.Errorf("directory grants unsafe access to %s", sidName)
		}
	}
	return nil
}

func trustedWindowsTempOwnerSID(owner string) bool {
	switch strings.ToUpper(owner) {
	case "S-1-5-18", // LocalSystem
		"S-1-5-32-544", // Builtin Administrators
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": // TrustedInstaller
		return true
	default:
		return false
	}
}

func verifyWindowsDirectoryPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("path is not absolute")
	}
	clean := filepath.Clean(path)
	volume := filepath.VolumeName(clean)
	current := volume + string(filepath.Separator)
	remainder := strings.TrimLeft(strings.TrimPrefix(clean, volume), `\\/`)
	for _, part := range strings.FieldsFunc(remainder, func(r rune) bool { return r == '\\' || r == '/' }) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%q is a reparse point or symlink", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("%q is not a directory", current)
		}
	}
	return nil
}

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

func createLoginLockDirectory(path, userID string) error {
	// Set both the owner and a protected, inheritable DACL in the atomic
	// CreateDirectory call. Creating first with the token's default owner can
	// publish a directory that the subsequent owner check rejects.
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("O:%sD:P(A;OICI;FA;;;%s)", userID, userID))
	if err != nil {
		return err
	}
	absoluteSD, err := sd.ToAbsolute()
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: absoluteSD,
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(pathPtr, sa)
	runtime.KeepAlive(sa)
	runtime.KeepAlive(absoluteSD)
	runtime.KeepAlive(sd)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrExist}
	}
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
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
