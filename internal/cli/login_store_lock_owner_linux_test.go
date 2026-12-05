//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCurrentLoginOSUserIdentityUsesNumericUID(t *testing.T) {
	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(os.Getuid()); current == nil || current.Uid != want {
		t.Fatalf("current login identity = %#v, want numeric UID %q", current, want)
	}
}

func TestLoginCredentialSystemLockRootIgnoresRuntimeDirectoryAvailability(t *testing.T) {
	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(t.TempDir(), "run", "user", current.Uid)

	withoutRuntimeDir, err := loginCredentialSystemLockRoots(current, runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	withRuntimeDir, err := loginCredentialSystemLockRoots(current, runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(withoutRuntimeDir) == 0 || withoutRuntimeDir[0] != "/tmp" || strings.Join(withRuntimeDir, "\x00") != strings.Join(withoutRuntimeDir, "\x00") {
		t.Fatalf("Linux production lock-root selector changed with runtime directory availability: absent=%q present=%q, want the same fixed ordered roots beginning with /tmp", withoutRuntimeDir, withRuntimeDir)
	}
	for _, root := range withoutRuntimeDir {
		if root == runtimeDir {
			t.Fatalf("Linux production lock-root selector used runtime directory candidate %q", runtimeDir)
		}
	}
}
