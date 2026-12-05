//go:build aix || (solaris && !illumos)

package flock

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestInodeKeyIncludesDevice(t *testing.T) {
	first := inodeKey{device: 1, inode: 42}
	second := inodeKey{device: 2, inode: 42}
	if first == second {
		t.Fatal("equal inode values on different devices shared a lock identity")
	}
	if first != (inodeKey{device: 1, inode: 42}) {
		t.Fatal("identical device/inode pairs did not share a lock identity")
	}
}

func TestProductionInodeKeyConstructorUsesDeviceAndInode(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "flock-inode-*")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	got, err := inodeKeyFromFileInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	want := inodeKey{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
	if got != want {
		t.Fatalf("production inode key = %+v, want device+inode %+v", got, want)
	}
}

func TestFcntlModeBookkeepingAndFailedUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := New(path)
	if err := f.RLock(); err != nil {
		t.Fatal(err)
	}
	if !f.RLocked() || f.Locked() {
		t.Fatalf("initial RLock state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}

	original := fcntlSetLock
	fcntlSetLock = func(fd uintptr, cmd cmdType, lt lockType) error {
		if cmd == waitLock && lt == writeLock {
			return syscall.EIO
		}
		return original(fd, cmd, lt)
	}
	if err := f.Lock(); err == nil {
		_ = f.Unlock()
		fcntlSetLock = original
		t.Fatal("injected RLock-to-Lock upgrade unexpectedly succeeded")
	}
	fcntlSetLock = original
	if !f.RLocked() || f.Locked() {
		t.Fatalf("failed upgrade changed the read lock: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}
	mu.Lock()
	identity := inodes[f]
	owner := locks[identity].owner
	mu.Unlock()
	if owner != f {
		t.Fatal("failed upgrade removed the existing read-lock owner")
	}
	if err := f.Lock(); err != nil {
		t.Fatalf("RLock-to-Lock conversion: %v", err)
	}
	if !f.Locked() || f.RLocked() {
		t.Fatalf("exclusive conversion state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}
	if err := f.RLock(); err != nil {
		t.Fatalf("Lock-to-RLock conversion: %v", err)
	}
	if f.Locked() || !f.RLocked() {
		t.Fatalf("shared conversion state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
	}
	if err := f.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestFailedTryLockProbeDoesNotBecomeOwnerOrReleaseProcessLock(t *testing.T) {
	if path := os.Getenv(fcntlTryLockProbePathEnv); path != "" {
		probe := New(path)
		locked, err := probe.TryLock()
		if err != nil {
			t.Fatal(err)
		}
		if locked {
			_ = probe.Unlock()
			t.Fatal("subprocess acquired a lock held by the parent")
		}
		return
	}

	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	owner := New(path)
	if err := owner.Lock(); err != nil {
		t.Fatal(err)
	}
	probe := New(path)
	if locked, err := probe.TryLock(); err != nil || locked {
		t.Fatalf("same-process probe = locked %t, err %v; want contention", locked, err)
	}
	mu.Lock()
	_, registered := inodes[probe]
	actualOwner := locks[inodes[owner]].owner
	mu.Unlock()
	if registered || actualOwner != owner || probe.fh != nil {
		t.Fatalf("failed probe state: registered=%t owner-is-original=%t descriptor-open=%t", registered, actualOwner == owner, probe.fh != nil)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestFailedTryLockProbeDoesNotBecomeOwnerOrReleaseProcessLock$")
	cmd.Env = append(os.Environ(), fcntlTryLockProbePathEnv+"="+path)
	ctxDone := make(chan error, 1)
	go func() { ctxDone <- cmd.Run() }()
	select {
	case err := <-ctxDone:
		if err != nil {
			t.Fatalf("external process lock probe: %v", err)
		}
	case <-time.After(5 * time.Second):
		_ = owner.Unlock()
		t.Fatal("external process lock probe timed out")
	}
	if err := owner.Unlock(); err != nil {
		t.Fatal(err)
	}
}

const fcntlTryLockProbePathEnv = "GOFRS_FLOCK_TEST_TRYLOCK_PATH"

const (
	fcntlLockHolderPathEnv    = "GOFRS_FLOCK_TEST_HOLDER_PATH"
	fcntlLockHolderReadyEnv   = "GOFRS_FLOCK_TEST_HOLDER_READY"
	fcntlLockHolderReleaseEnv = "GOFRS_FLOCK_TEST_HOLDER_RELEASE"
)

func TestFailedTryLockProbeDoesNotBecomeOwnerAfterKernelContention(t *testing.T) {
	if path := os.Getenv(fcntlLockHolderPathEnv); path != "" {
		lock := New(path)
		if err := lock.Lock(); err != nil {
			t.Fatal(err)
		}
		defer lock.Unlock()
		if err := os.WriteFile(os.Getenv(fcntlLockHolderReadyEnv), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(os.Getenv(fcntlLockHolderReleaseEnv)); err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for parent to release the lock holder")
			}
			time.Sleep(time.Millisecond)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")
	readyPath := filepath.Join(dir, "ready")
	releasePath := filepath.Join(dir, "release")
	cmd := exec.Command(os.Args[0], "-test.run=^TestFailedTryLockProbeDoesNotBecomeOwnerAfterKernelContention$")
	cmd.Env = append(os.Environ(),
		fcntlLockHolderPathEnv+"="+path,
		fcntlLockHolderReadyEnv+"="+readyPath,
		fcntlLockHolderReleaseEnv+"="+releasePath,
	)
	childDone := make(chan struct{})
	var childErr error
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		childErr = cmd.Wait()
		close(childDone)
	}()
	releaseHolder := func() { _ = os.WriteFile(releasePath, nil, 0o600) }
	defer func() {
		releaseHolder()
		select {
		case <-childDone:
			if childErr != nil {
				t.Errorf("external lock holder: %v", childErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("external lock holder did not exit")
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		select {
		case <-childDone:
			t.Fatalf("external lock holder exited before acquiring the lock: %v", childErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("external lock holder did not become ready")
		}
		time.Sleep(time.Millisecond)
	}

	probe := New(path)
	if locked, err := probe.TryLock(); err != nil || locked {
		t.Fatalf("kernel-contended TryLock = locked %t, err %v", locked, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := inodeKeyFromFileInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	_, registered := inodes[probe]
	_, hasLockEntry := locks[identity]
	mu.Unlock()
	if registered || hasLockEntry || probe.fh != nil {
		t.Fatalf("failed kernel probe left state: registered=%t lock-entry=%t descriptor-open=%t", registered, hasLockEntry, probe.fh != nil)
	}
	releaseHolder()
	<-childDone
	if childErr != nil {
		t.Fatalf("external lock holder: %v", childErr)
	}
}

func TestQueuedFcntlWaiterAcquiresAfterOldOwnerDescriptorCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	owner, waiter := New(path), New(path)
	if err := owner.RLock(); err != nil {
		t.Fatal(err)
	}
	queued := make(chan error, 1)
	ownerDescriptorClosedBeforeWaiter := make(chan bool, 1)
	original := fcntlSetLock
	ownerFD := owner.fh.Fd()
	fcntlSetLock = func(fd uintptr, cmd cmdType, lt lockType) error {
		if fd != ownerFD && cmd == waitLock && lt == writeLock {
			ownerDescriptorClosedBeforeWaiter <- owner.fh == nil
		}
		return original(fd, cmd, lt)
	}
	defer func() { fcntlSetLock = original }()
	go func() { queued <- waiter.Lock() }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		identity := inodes[owner]
		isQueued := len(locks[identity].queue) == 1
		mu.Unlock()
		if isQueued {
			break
		}
		if time.Now().After(deadline) {
			_ = owner.Unlock()
			t.Fatal("second lock request did not enter the local wait queue")
		}
		time.Sleep(time.Millisecond)
	}
	if err := owner.Unlock(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-queued:
		if err != nil {
			t.Fatalf("queued waiter: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued waiter did not acquire after owner unlock")
	}
	select {
	case closedFirst := <-ownerDescriptorClosedBeforeWaiter:
		if !closedFirst {
			t.Fatal("queued waiter attempted acquisition before old owner descriptor closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter acquisition hook was not observed")
	}
	if err := waiter.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceInodeKeyStableForSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "same-file")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	firstInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	secondInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := inodeKeyFromFileInfo(firstInfo)
	if err != nil {
		t.Fatal(err)
	}
	second, err := inodeKeyFromFileInfo(secondInfo)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same file produced different identities: %+v != %+v (%q)", first, second, path)
	}
}
