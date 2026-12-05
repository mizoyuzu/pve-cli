// Copyright 2015 Tim Heckman. All rights reserved.
// Copyright 2018-2024 The Gofrs. All rights reserved.
// Use of this source code is governed by the BSD 3-Clause
// license that can be found in the LICENSE file.

// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This code implements the filelock API using POSIX 'fcntl' locks,
// which attach to an (inode, process) pair rather than a file descriptor.
// To avoid unlocking files prematurely when the same file is opened through different descriptors,
// we allow only one read-lock at a time.
//
// This code is adapted from the Go package (go.22):
// https://github.com/golang/go/blob/release-branch.go1.22/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go

//go:build aix || (solaris && !illumos)

package flock

import (
	"errors"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L28
type lockType int16

// String returns the name of the function corresponding to lt
// (Lock, RLock, or Unlock).
// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock.go#L67
func (lt lockType) String() string {
	switch lt {
	case readLock:
		return "RLock"
	case writeLock:
		return "Lock"
	default:
		return "Unlock"
	}
}

// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L30-L33
const (
	readLock  lockType = unix.F_RDLCK
	writeLock lockType = unix.F_WRLCK
)

// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L35
// inodeKey identifies a filesystem object; inode numbers can repeat across devices.
type inodeKey struct {
	device uint64
	inode  uint64
}

// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L37-L40
type inodeLock struct {
	owner         *Flock
	pending       *Flock
	queue         []queuedLock
	deferredClose []*os.File
}

type queuedLock struct {
	owner *Flock
	ready chan struct{}
}

type cmdType int

const (
	tryLock  cmdType = unix.F_SETLK
	waitLock cmdType = unix.F_SETLKW
	// Bound false-positive deadlock retries so persistent EDEADLK is returned.
	maxFcntlDeadlockRetries = 10
	// Bound descriptors retained until a local owner releases its fcntl lock.
	maxDeferredCloseDescriptors = 16
)

var errDeferredCloseBudgetExceeded = errors.New("deferred lock descriptor budget exceeded")

var (
	mu           sync.Mutex
	inodes       = map[*Flock]inodeKey{}
	locks        = map[inodeKey]inodeLock{}
	fcntlSetLock = setlkw
)

// Lock is a blocking call to try and take an exclusive file lock.
// It will wait until it is able to obtain the exclusive file lock.
// It's recommended that TryLock() be used over this function.
// This function may block the ability to query the current Locked() or RLocked() status due to a RW-mutex lock.
//
// If we are already exclusive-locked, this function short-circuits and
// returns immediately assuming it can take the mutex lock.
//
// If the *Flock has a shared lock (RLock),
// this may transparently replace the shared lock with an exclusive lock on some UNIX-like operating systems.
// Be careful when using exclusive locks in conjunction with shared locks (RLock()),
// because calling Unlock() may accidentally release the exclusive lock that was once a shared lock.
func (f *Flock) Lock() error {
	return f.lock(&f.l, writeLock)
}

// RLock is a blocking call to try and take a shared file lock.
// It will wait until it is able to obtain the shared file lock.
// It's recommended that TryRLock() be used over this function.
// This function may block the ability to query the current Locked() or RLocked() status due to a RW-mutex lock.
//
// If we are already shared-locked, this function short-circuits and
// returns immediately assuming it can take the mutex lock.
func (f *Flock) RLock() error {
	return f.lock(&f.r, readLock)
}

func (f *Flock) lock(locked *bool, flag lockType) error {
	f.m.Lock()
	defer f.m.Unlock()

	if *locked {
		return nil
	}

	if f.fh == nil {
		defer f.ensureFhState()
	}

	_, err := f.doLock(waitLock, flag, true)
	if err != nil {
		return err
	}

	if locked == &f.l {
		f.l, f.r = true, false
	} else {
		f.r, f.l = true, false
	}

	return nil
}

// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L48
func (f *Flock) doLock(cmd cmdType, lt lockType, blocking bool) (bool, error) {
	mu.Lock()
	identity, known := inodes[f]
	mu.Unlock()
	if !known {
		info, err := os.Stat(f.Path())
		if errors.Is(err, os.ErrNotExist) {
			return f.lockMissingPath(cmd, lt, blocking)
		}
		if err != nil {
			return false, err
		}
		identity, err = inodeKeyFromFileInfo(info)
		if err != nil {
			return false, err
		}
	}

	mu.Lock()
	if previous, ok := inodes[f]; ok && previous != identity {
		mu.Unlock()
		return false, &fs.PathError{Op: lt.String(), Path: f.Path(), Err: errors.New("inode for file changed since last Lock or RLock")}
	}
	l := locks[identity]
	switch {
	case l.owner == f:
		mu.Unlock()
		return f.setKernelLock(identity, cmd, lt)
	case l.pending == f:
		mu.Unlock()
		return f.acquirePendingLock(identity, cmd, lt)
	case l.owner == nil && l.pending == nil:
		l.pending = f
		locks[identity] = l
		mu.Unlock()
		return f.acquirePendingLock(identity, cmd, lt)
	case !blocking:
		mu.Unlock()
		return false, nil
	default:
		wait := make(chan struct{})
		l.queue = append(l.queue, queuedLock{owner: f, ready: wait})
		locks[identity] = l
		// A queued request is registered only after entering the wait queue;
		// it is not an inode owner until the kernel lock succeeds.
		inodes[f] = identity
		mu.Unlock()
		<-wait
		return f.doLock(cmd, lt, true)
	}
}

func (f *Flock) lockMissingPath(cmd cmdType, lt lockType, blocking bool) (bool, error) {
	mu.Lock()
	info, err := os.Stat(f.Path())
	if errors.Is(err, os.ErrNotExist) {
		// Serialize create+reservation with all local users of this inode. This
		// preserves New's create-on-lock behavior without closing a descriptor
		// behind another same-process lock owner.
		if f.fh == nil {
			if err := deferredCloseBudgetErrorLocked(f); err != nil {
				mu.Unlock()
				return false, err
			}
			if err := f.setFh(f.flag); err != nil {
				mu.Unlock()
				return false, err
			}
		}
		info, err = f.fh.Stat()
	}
	if err != nil {
		mu.Unlock()
		return false, err
	}
	identity, err := inodeKeyFromFileInfo(info)
	if err != nil {
		mu.Unlock()
		return false, err
	}
	l := locks[identity]
	if l.owner == nil && l.pending == nil {
		l.pending = f
		locks[identity] = l
		mu.Unlock()
		return f.acquirePendingLock(identity, cmd, lt)
	}
	if f.fh != nil {
		discardOrDeferFhLocked(f, identity)
	}
	mu.Unlock()
	return f.doLock(cmd, lt, blocking)
}

func inodeKeyFromFileInfo(info os.FileInfo) (inodeKey, error) {
	if info == nil {
		return inodeKey{}, errors.New("file information is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return inodeKey{}, errors.New("file information has no syscall.Stat_t identity")
	}
	return inodeKey{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, nil
}

func (f *Flock) openAndVerify(identity inodeKey) error {
	// Keep the budget check, open, verification, and possible deferral
	// serialized so concurrent mismatched probes cannot exceed the global cap.
	mu.Lock()
	defer mu.Unlock()

	if f.fh == nil {
		if err := deferredCloseBudgetErrorLocked(f); err != nil {
			return err
		}
		if err := f.setFh(f.flag); err != nil {
			return err
		}
	}
	info, err := f.fh.Stat()
	if err != nil {
		return err
	}
	openedIdentity, err := inodeKeyFromFileInfo(info)
	if err != nil {
		return err
	}
	if openedIdentity != identity {
		discardOrDeferFhLocked(f, openedIdentity)
		return &fs.PathError{Op: "open", Path: f.Path(), Err: errors.New("inode for file changed while opening lock")}
	}
	return nil
}

// deferredCloseBudgetErrorLocked reports backpressure before opening a new
// descriptor. Closing an excess descriptor is unsafe because it can release a
// different local owner's fcntl record lock. The caller holds mu.
func deferredCloseBudgetErrorLocked(f *Flock) error {
	deferred := 0
	for _, lock := range locks {
		deferred += len(lock.deferredClose)
	}
	if deferred < maxDeferredCloseDescriptors {
		return nil
	}
	return &fs.PathError{Op: "lock", Path: f.Path(), Err: errDeferredCloseBudgetExceeded}
}

// discardOrDeferFhLocked closes a failed descriptor unless its inode is
// protected by a local owner/pending acquisition. Closing any descriptor for
// an fcntl-locked inode can release the process's record lock, so defer that
// close until the protecting instance has unlocked and before waiters wake.
// The caller holds mu.
func discardOrDeferFhLocked(f *Flock, identity inodeKey) {
	if f == nil || f.fh == nil {
		return
	}
	l := locks[identity]
	if l.owner != nil || l.pending != nil || len(l.queue) > 0 {
		l.deferredClose = append(l.deferredClose, f.fh)
		locks[identity] = l
		f.fh = nil
		return
	}
	f.resetFh()
}

// closeDeferredFhLocked releases descriptors retained for failed probes after
// the inode's owner has released its kernel lock. The caller holds mu.
func closeDeferredFhLocked(l *inodeLock) {
	for _, fh := range l.deferredClose {
		_ = fh.Close()
	}
	l.deferredClose = nil
}

func (f *Flock) setKernelLock(identity inodeKey, cmd cmdType, lt lockType) (bool, error) {
	if err := f.openAndVerify(identity); err != nil {
		return false, err
	}
	err := setKernelLockWithDeadlockRetry(f.fh.Fd(), cmd, lt)
	if err != nil {
		if cmd == tryLock && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAGAIN)) {
			return false, nil
		}
		return false, &fs.PathError{Op: lt.String(), Path: f.Path(), Err: err}
	}
	return true, nil
}

func (f *Flock) acquirePendingLock(identity inodeKey, cmd cmdType, lt lockType) (bool, error) {
	if err := f.openAndVerify(identity); err != nil {
		f.resetFh()
		f.finishPendingLock(identity, false)
		return false, err
	}
	err := setKernelLockWithDeadlockRetry(f.fh.Fd(), cmd, lt)
	if err != nil {
		// With fcntl locks, even a descriptor that failed to acquire a lock can
		// release another instance's same-process lock when closed. Close this
		// failed attempt before waking a queued waiter that may acquire next.
		f.resetFh()
		f.finishPendingLock(identity, false)
		if cmd == tryLock && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAGAIN)) {
			return false, nil
		}
		return false, &fs.PathError{Op: lt.String(), Path: f.Path(), Err: err}
	}
	f.finishPendingLock(identity, true)
	return true, nil
}

func (f *Flock) finishPendingLock(identity inodeKey, acquired bool) {
	mu.Lock()
	l := locks[identity]
	if l.pending != f {
		mu.Unlock()
		return
	}
	l.pending = nil
	if acquired {
		l.owner = f
		inodes[f] = identity
		locks[identity] = l
		mu.Unlock()
		return
	}
	delete(inodes, f)
	if len(l.queue) > 0 {
		next := l.queue[0]
		l.queue = l.queue[1:]
		l.pending = next.owner
		inodes[next.owner] = identity
		locks[identity] = l
		close(next.ready)
	} else if l.owner == nil {
		closeDeferredFhLocked(&l)
		delete(locks, identity)
	} else {
		locks[identity] = l
	}
	mu.Unlock()
}

func setKernelLockWithDeadlockRetry(fd uintptr, cmd cmdType, lt lockType) error {
	// AIX/Solaris may return a process-granularity false-positive EDEADLK.
	nextSleep := time.Millisecond
	const maxSleep = 500 * time.Millisecond
	for attempt := 0; ; attempt++ {
		err := fcntlSetLock(fd, cmd, lt)
		if !errors.Is(err, unix.EDEADLK) {
			return err
		}
		if attempt+1 >= maxFcntlDeadlockRetries {
			return err
		}
		time.Sleep(nextSleep)
		nextSleep *= 2
		if nextSleep > maxSleep {
			nextSleep = maxSleep
		}
		nextSleep += time.Duration((0.1*rand.Float64() - 0.05) * float64(nextSleep))
	}
}

func (f *Flock) Unlock() error {
	f.m.Lock()
	defer f.m.Unlock()

	// If we aren't locked or if the lockfile instance is nil
	// just return a nil error because we are unlocked.
	if (!f.l && !f.r) || f.fh == nil {
		return nil
	}

	if err := f.doUnlock(); err != nil {
		return err
	}

	f.reset()

	return nil
}

// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L163
func (f *Flock) doUnlock() (err error) {
	mu.Lock()
	identity, ok := inodes[f]
	l := locks[identity]
	isOwner := ok && l.owner == f
	mu.Unlock()
	if !isOwner {
		return nil
	}

	if err := fcntlSetLock(f.fh.Fd(), waitLock, unix.F_UNLCK); err != nil {
		return err
	}

	// Closing any descriptor for this inode can release this process's record
	// lock. Close the old owner's descriptor before waking a queued waiter, so
	// its subsequent F_SETLKW acquisition cannot be undone by this close.
	f.resetFh()

	mu.Lock()
	l = locks[identity]
	if l.owner != f {
		mu.Unlock()
		return nil
	}
	closeDeferredFhLocked(&l)
	l.owner = nil
	delete(inodes, f)
	if len(l.queue) > 0 {
		next := l.queue[0]
		l.queue = l.queue[1:]
		l.pending = next.owner
		inodes[next.owner] = identity
		locks[identity] = l
		close(next.ready)
	} else if l.pending == nil {
		delete(locks, identity)
	} else {
		locks[identity] = l
	}
	mu.Unlock()

	return nil
}

// TryLock is the preferred function for taking an exclusive file lock.
// This function takes an RW-mutex lock before it tries to lock the file,
// so there is the possibility that this function may block for a short time
// if another goroutine is trying to take any action.
//
// The actual file lock is non-blocking.
// If we are unable to get the exclusive file lock,
// the function will return false instead of waiting for the lock.
// If we get the lock, we also set the *Flock instance as being exclusive-locked.
func (f *Flock) TryLock() (bool, error) {
	return f.try(&f.l, writeLock)
}

// TryRLock is the preferred function for taking a shared file lock.
// This function takes an RW-mutex lock before it tries to lock the file,
// so there is the possibility that this function may block for a short time
// if another goroutine is trying to take any action.
//
// The actual file lock is non-blocking.
// If we are unable to get the shared file lock,
// the function will return false instead of waiting for the lock.
// If we get the lock, we also set the *Flock instance as being share-locked.
func (f *Flock) TryRLock() (bool, error) {
	return f.try(&f.r, readLock)
}

func (f *Flock) try(locked *bool, flag lockType) (bool, error) {
	f.m.Lock()
	defer f.m.Unlock()

	if *locked {
		return true, nil
	}

	if f.fh == nil {
		defer f.ensureFhState()
	}

	hasLock, err := f.doLock(tryLock, flag, false)
	if err != nil {
		return false, err
	}

	if hasLock {
		if locked == &f.l {
			f.l, f.r = true, false
		} else {
			f.r, f.l = true, false
		}
	}

	return hasLock, nil
}

// setlkw calls FcntlFlock with cmd for the entire file indicated by fd.
// https://github.com/golang/go/blob/09aeb6e33ab426eff4676a3baf694d5a3019e9fc/src/cmd/go/internal/lockedfile/internal/filelock/filelock_fcntl.go#L198
func setlkw(fd uintptr, cmd cmdType, lt lockType) error {
	for {
		err := unix.FcntlFlock(fd, int(cmd), &unix.Flock_t{
			Type:   int16(lt),
			Whence: io.SeekStart,
			Start:  0,
			Len:    0, // All bytes.
		})
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
