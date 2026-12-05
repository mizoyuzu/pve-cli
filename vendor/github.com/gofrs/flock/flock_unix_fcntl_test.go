//go:build aix || (solaris && !illumos)

package flock

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

const fcntlMismatchedDescriptorProbePathEnv = "GOFRS_FLOCK_TEST_MISMATCHED_DESCRIPTOR_PATH"

func TestMismatchedDescriptorDoesNotCloseAnotherLocalOwnersLock(t *testing.T) {
	if path := os.Getenv(fcntlMismatchedDescriptorProbePathEnv); path != "" {
		probe := New(path)
		locked, err := probe.TryLock()
		if err != nil {
			t.Fatal(err)
		}
		if locked {
			_ = probe.Unlock()
			t.Fatal("subprocess acquired a lock protected by another local instance")
		}
		return
	}

	dir := t.TempDir()
	protectedPath := filepath.Join(dir, "protected")
	expectedPath := filepath.Join(dir, "expected")
	for _, path := range []string{protectedPath, expectedPath} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	owner := New(protectedPath)
	if err := owner.Lock(); err != nil {
		t.Fatal(err)
	}
	defer owner.Unlock()

	info, err := os.Stat(expectedPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedIdentity, err := inodeKeyFromFileInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := os.OpenFile(protectedPath, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	probe := New(expectedPath)
	probe.fh = opened
	if err := probe.openAndVerify(expectedIdentity); err == nil {
		t.Fatal("mismatched descriptor unexpectedly passed identity verification")
	}
	if probe.fh != nil {
		t.Fatal("mismatched descriptor remained on the probing instance")
	}
	protectedInfo, err := os.Stat(protectedPath)
	if err != nil {
		t.Fatal(err)
	}
	protectedIdentity, err := inodeKeyFromFileInfo(protectedInfo)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	protected := locks[protectedIdentity]
	deferred := len(protected.deferredClose)
	mu.Unlock()
	if protected.owner != owner || deferred != 1 {
		t.Fatalf("mismatched descriptor cleanup: owner=%p deferred=%d, want owner=%p and one deferred close", protected.owner, deferred, owner)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMismatchedDescriptorDoesNotCloseAnotherLocalOwnersLock$")
	cmd.Env = append(os.Environ(), fcntlMismatchedDescriptorProbePathEnv+"="+protectedPath)
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("mismatched-descriptor lock probe timed out: %v", err)
		}
		t.Fatalf("mismatched-descriptor lock probe: %v", err)
	}
	if err := owner.Unlock(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	_, remains := locks[protectedIdentity]
	mu.Unlock()
	if remains {
		t.Fatal("owner unlock left its deferred descriptor state registered")
	}
}

func TestPersistentFcntlEDEADLKIsBoundedAndPreservesSharedMode(t *testing.T) {
	if path := os.Getenv(fcntlPersistentEDEADLKPathEnv); path != "" {
		f := New(path)
		if err := f.RLock(); err != nil {
			t.Fatal(err)
		}
		defer f.Unlock()

		original := fcntlSetLock
		calls := 0
		fcntlSetLock = func(uintptr, cmdType, lockType) error {
			calls++
			return unix.EDEADLK
		}
		defer func() { fcntlSetLock = original }()

		if err := f.Lock(); !errors.Is(err, unix.EDEADLK) {
			t.Fatalf("blocking upgrade error = %v, want persistent EDEADLK", err)
		}
		if calls != maxFcntlDeadlockRetries {
			t.Errorf("EDEADLK attempts = %d, want bounded %d", calls, maxFcntlDeadlockRetries)
		}
		if !f.RLocked() || f.Locked() {
			t.Errorf("failed EDEADLK upgrade changed shared state: locked=%t rlocked=%t", f.Locked(), f.RLocked())
		}
		return
	}

	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPersistentFcntlEDEADLKIsBoundedAndPreservesSharedMode$")
	cmd.Env = append(os.Environ(), fcntlPersistentEDEADLKPathEnv+"="+path)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("persistent EDEADLK subprocess timed out: %v\n%s", err, output)
		}
		t.Fatalf("persistent EDEADLK subprocess: %v\n%s", err, output)
	}
}

const fcntlPersistentEDEADLKPathEnv = "GOFRS_FLOCK_TEST_PERSISTENT_EDEADLK_PATH"

func TestDeferredCloseDescriptorBudgetBackpressure(t *testing.T) {
	dir := t.TempDir()
	protectedPath := filepath.Join(dir, "protected")
	expectedPath := filepath.Join(dir, "expected")
	for _, path := range []string{protectedPath, expectedPath} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	owner := New(protectedPath)
	if err := owner.Lock(); err != nil {
		t.Fatal(err)
	}
	defer owner.Unlock()

	info, err := os.Stat(expectedPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedIdentity, err := inodeKeyFromFileInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	protectedInfo, err := os.Stat(protectedPath)
	if err != nil {
		t.Fatal(err)
	}
	protectedIdentity, err := inodeKeyFromFileInfo(protectedInfo)
	if err != nil {
		t.Fatal(err)
	}

	deferredDescriptors := make([]*os.File, 0, maxDeferredCloseDescriptors)
	for i := 0; i < maxDeferredCloseDescriptors; i++ {
		probe := New(expectedPath)
		probe.fh, err = os.OpenFile(protectedPath, os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		deferredDescriptors = append(deferredDescriptors, probe.fh)
		if err := probe.openAndVerify(expectedIdentity); err == nil {
			t.Fatalf("mismatched descriptor probe %d unexpectedly succeeded", i)
		}
		if probe.fh != nil {
			t.Fatalf("mismatched descriptor probe %d retained its descriptor", i)
		}
	}

	mu.Lock()
	protected := locks[protectedIdentity]
	mu.Unlock()
	if protected.owner != owner || len(protected.deferredClose) != maxDeferredCloseDescriptors {
		t.Fatalf("deferred state: owner=%p deferred=%d, want owner=%p and budget %d", protected.owner, len(protected.deferredClose), owner, maxDeferredCloseDescriptors)
	}

	candidate := New(expectedPath)
	if err := candidate.Lock(); !errors.Is(err, errDeferredCloseBudgetExceeded) {
		t.Fatalf("lock with exhausted deferred-descriptor budget = %v, want budget error", err)
	} else {
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) || pathErr.Op == "open" {
			t.Fatalf("budget error = %v, want a non-open path error", err)
		}
	}
	if candidate.fh != nil {
		t.Fatal("lock rejected at the descriptor budget left an open descriptor")
	}
	mu.Lock()
	_, candidateRegistered := inodes[candidate]
	_, expectedLockRegistered := locks[expectedIdentity]
	mu.Unlock()
	if candidateRegistered || expectedLockRegistered {
		t.Fatalf("failed budget-limited probe left registry state: candidate=%t lock=%t", candidateRegistered, expectedLockRegistered)
	}

	if err := owner.Unlock(); err != nil {
		t.Fatal(err)
	}
	for i, descriptor := range deferredDescriptors {
		if _, err := descriptor.Stat(); err == nil {
			t.Errorf("deferred descriptor %d remained open after owner unlock", i)
		}
	}
	mu.Lock()
	_, ownerRegistered := inodes[owner]
	_, protectedLockRegistered := locks[protectedIdentity]
	deferredCount := 0
	for _, lock := range locks {
		deferredCount += len(lock.deferredClose)
	}
	mu.Unlock()
	if ownerRegistered || protectedLockRegistered || deferredCount != 0 {
		t.Fatalf("owner unlock left registry state: owner=%t lock=%t deferred=%d", ownerRegistered, protectedLockRegistered, deferredCount)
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
	defer owner.Unlock()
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFailedTryLockProbeDoesNotBecomeOwnerOrReleaseProcessLock$")
	cmd.Env = append(os.Environ(), fcntlTryLockProbePathEnv+"="+path)
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("external process lock probe timed out: %v", err)
		}
		t.Fatalf("external process lock probe: %v", err)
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
	fcntlQueuedWaiterTestEnv  = "GOFRS_FLOCK_TEST_QUEUED_WAITER"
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFailedTryLockProbeDoesNotBecomeOwnerAfterKernelContention$")
	cmd.Env = append(os.Environ(),
		fcntlLockHolderPathEnv+"="+path,
		fcntlLockHolderReadyEnv+"="+readyPath,
		fcntlLockHolderReleaseEnv+"="+releasePath,
	)
	childDone := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() { childDone <- cmd.Wait() }()
	releaseHolder := func() { _ = os.WriteFile(releasePath, nil, 0o600) }
	var childErr error
	joined := false
	joinChild := func() error {
		if !joined {
			childErr = <-childDone
			joined = true
		}
		return childErr
	}
	defer func() {
		releaseHolder()
		if err := joinChild(); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Errorf("external lock holder timed out: %v", err)
			} else {
				t.Errorf("external lock holder: %v", err)
			}
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		select {
		case err := <-childDone:
			childErr, joined = err, true
			t.Fatalf("external lock holder exited before acquiring the lock: %v", childErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("external lock holder did not become ready before its deadline")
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
	if err := joinChild(); err != nil {
		t.Fatalf("external lock holder: %v", childErr)
	}
}

func TestQueuedFcntlWaiterAcquiresAfterOldOwnerDescriptorCloses(t *testing.T) {
	if os.Getenv(fcntlQueuedWaiterTestEnv) == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQueuedFcntlWaiterAcquiresAfterOldOwnerDescriptorCloses$")
		cmd.Env = append(os.Environ(), fcntlQueuedWaiterTestEnv+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("queued waiter subprocess timed out: %v\n%s", err, output)
			}
			t.Fatalf("queued waiter subprocess: %v\n%s", err, output)
		}
		return
	}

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
	var observed sync.Once
	fcntlSetLock = func(fd uintptr, cmd cmdType, lt lockType) error {
		if cmd == waitLock && lt == writeLock {
			observed.Do(func() { ownerDescriptorClosedBeforeWaiter <- owner.fh == nil })
		}
		return original(fd, cmd, lt)
	}
	go func() { queued <- waiter.Lock() }()
	workerJoined := false
	defer func() {
		if owner.Locked() || owner.RLocked() {
			_ = owner.Unlock()
		}
		if workerJoined {
			if waiter.Locked() || waiter.RLocked() {
				_ = waiter.Unlock()
			}
			fcntlSetLock = original
		}
	}()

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
			select {
			case err := <-queued:
				workerJoined = true
				t.Fatalf("second lock request did not enter the local wait queue (worker returned %v)", err)
			case <-time.After(5 * time.Second):
				t.Fatal("second lock request did not enter the local wait queue; isolated worker failed to exit")
			}
		}
		time.Sleep(time.Millisecond)
	}
	if err := owner.Unlock(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-queued:
		workerJoined = true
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
