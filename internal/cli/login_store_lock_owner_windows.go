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

func loginCredentialSystemLockRoots(_ *user.User, _ string) ([]string, error) {
	windowsDir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return nil, fmt.Errorf("locate the system Windows directory: %w", err)
	}
	candidates := []string{filepath.Join(windowsDir, "Temp")}
	if programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil {
		candidates = append(candidates, filepath.Join(programData, "Temp"))
	}
	return selectLoginCredentialSystemLockRoots(candidates, verifyWindowsSharedTempDirectory)
}

func verifyWindowsSharedTempDirectory(path string) error {
	if err := verifyWindowsDirectoryPath(path); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil {
		return fmt.Errorf("directory owner is unavailable")
	}
	switch strings.ToUpper(owner.String()) {
	case "S-1-5-18", // LocalSystem
		"S-1-5-32-544", // Builtin Administrators
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": // TrustedInstaller
		return nil
	default:
		return fmt.Errorf("directory is not owned by Windows or an administrator")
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
