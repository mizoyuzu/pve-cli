//go:build linux

package cli

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestLoginCredentialSystemLockRootIgnoresRuntimeDirectoryAvailability(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(t.TempDir(), "run", "user", current.Uid)

	withoutRuntimeDir, err := linuxLoginCredentialSystemLockRoot(current, runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	withRuntimeDir, err := linuxLoginCredentialSystemLockRoot(current, runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	if withoutRuntimeDir != "/tmp" || withRuntimeDir != withoutRuntimeDir {
		t.Fatalf("Linux lock root changed with runtime directory availability: absent=%q present=%q, want /tmp both times", withoutRuntimeDir, withRuntimeDir)
	}
}
