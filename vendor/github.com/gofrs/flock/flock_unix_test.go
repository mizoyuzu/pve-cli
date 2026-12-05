//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package flock

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnixModeBookkeepingAfterLockConversions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := New(path)
	if err := f.RLock(); err != nil {
		t.Fatal(err)
	}
	if !f.RLocked() || f.Locked() {
		t.Fatalf("initial shared state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}
	if err := f.Lock(); err != nil {
		t.Fatal(err)
	}
	if !f.Locked() || f.RLocked() {
		t.Fatalf("exclusive conversion state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}
	if err := f.RLock(); err != nil {
		t.Fatal(err)
	}
	if f.Locked() || !f.RLocked() {
		t.Fatalf("shared conversion state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}
	if err := f.Unlock(); err != nil {
		t.Fatal(err)
	}
}
