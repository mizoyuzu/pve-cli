//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package flock

import (
	"os"
	"path/filepath"
	"runtime"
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

func TestFailedLinuxUpgradeDoesNotReportLostSharedLock(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux may drop a shared flock when a non-blocking upgrade fails")
	}
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	first, second, third := New(path), New(path), New(path)
	defer first.Unlock()
	defer second.Unlock()
	defer third.Unlock()

	if err := first.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := first.RLock(); err != nil {
		t.Fatal(err)
	}
	if err := second.RLock(); err != nil {
		t.Fatal(err)
	}
	if locked, err := first.TryLock(); err != nil || locked {
		t.Fatalf("shared-to-exclusive TryLock = %t, %v; want contention", locked, err)
	}
	if first.RLocked() {
		t.Fatal("failed Linux upgrade retained shared-lock bookkeeping after losing the kernel lock")
	}
	if first.fh != nil {
		t.Fatal("failed Linux upgrade retained an untracked file descriptor")
	}
	if err := second.Unlock(); err != nil {
		t.Fatal(err)
	}
	if locked, err := third.TryLock(); err != nil || !locked {
		t.Fatalf("third exclusive TryLock after upgrade failure = %t, %v; want acquired", locked, err)
	}
	if locked, err := first.TryRLock(); err != nil || locked {
		t.Fatalf("TryRLock while third handle is exclusive = %t, %v; want contention", locked, err)
	}
}
