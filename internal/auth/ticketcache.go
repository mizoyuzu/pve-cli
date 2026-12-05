package auth

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"
)

// TicketCache persists a TFA-confirmed ticket between runs, so a two-factor
// user is not asked for a code on every command. Implementations are
// best-effort: a failed Save just means the next run logs in again.
type TicketCache interface {
	Load() (CachedTicket, bool)
	Save(CachedTicket)
	Delete()
}

// ContextTicketCache can report a bounded/canceled persistence failure to the
// request that just acquired or renewed a ticket. Save remains on TicketCache
// for compatibility with simple in-memory implementations.
type ContextTicketCache interface {
	SaveContext(context.Context, CachedTicket) error
}

// TicketCacheLockError reports that a ticket-cache mutation could not acquire
// the bounded mutation lock. Callers can distinguish this from an unavailable
// keyring backend, whose failed write remains best-effort.
type TicketCacheLockError struct{ err error }

func (e *TicketCacheLockError) Error() string {
	if e == nil || e.err == nil {
		return "ticket cache mutation lock failed"
	}
	return e.err.Error()
}

func (e *TicketCacheLockError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// IsTicketCacheLockError reports whether err is a bounded/canceled ticket
// mutation-lock failure rather than a keyring backend write failure.
func IsTicketCacheLockError(err error) bool {
	var lockErr *TicketCacheLockError
	return errors.As(err, &lockErr)
}

// TicketRejector records that one exact cached ticket was rejected. A separate
// marker keeps rejection from overwriting a replacement in the ticket slot.
type TicketRejector interface {
	Reject(ticket string)
}

// ContextTicketRejector can report a bounded/canceled persistence failure
// while retiring an exact cached ticket. Reject remains on TicketRejector for
// compatibility with best-effort callers.
type ContextTicketRejector interface {
	RejectContext(context.Context, string) error
}

// CachedTicket is a persisted ticket. Ticket is the raw ticket string (used as
// the password to renew it); Cookies are what the server set on login.
type CachedTicket struct {
	User    string         `json:"user"`
	Ticket  string         `json:"ticket"`
	CSRF    string         `json:"csrf"`
	Cookies []CachedCookie `json:"cookies,omitempty"`
	Issued  time.Time      `json:"issued"`
}

// CachedCookie is one persisted auth cookie.
type CachedCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (c CachedTicket) cookieList(name string) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(c.Cookies))
	for _, ck := range c.Cookies {
		out = append(out, &http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	if len(out) == 0 && c.Ticket != "" {
		if name == "" {
			name = "PVEAuthCookie"
		}
		out = append(out, &http.Cookie{Name: name, Value: c.Ticket})
	}
	return out
}

// KeyringTicketCache stores the ticket in the OS keyring, keyed by provider,
// user and server so a ticket is never replayed to another backend, server or
// user.
// With no keyring available nothing is cached (the ticket is a bearer
// credential, so it is never written to the config file).
type KeyringTicketCache struct {
	Service string
	Key     string
}

const ticketRejectionService = "pve-cli-ticket-rejections-v1"

const (
	ticketCacheMutationLockName  = "ticket-cache-mutations-v1.lock"
	ticketCacheMutationLockWait  = 2 * time.Second
	ticketCacheMutationLockRetry = 10 * time.Millisecond
)

// Keyring has no compare-and-swap operation. Serialize slot mutations both in
// this process and, when the stable per-user lock path is available, across
// processes. Contended locks are bounded; they never cause an unlocked
// mutation. If the lock namespace is genuinely unavailable, saves and exact
// rejection markers may proceed best-effort, but destructive deletion and
// marker cleanup are skipped.
var ticketCacheSlotMutationMu sync.Mutex

// ticketCacheLockDir is a seam for tests. One stable lock file serializes all
// ticket-slot mutations for this user and avoids one lock file per route.
var ticketCacheLockDir = defaultTicketCacheLockDir

func defaultTicketCacheLockDir() (string, error) {
	current, err := user.Current()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(current.Uid) == "" || strings.TrimSpace(current.HomeDir) == "" {
		return "", errors.New("stable OS user identity or home directory is unavailable")
	}
	// Do not derive coordination from UserCacheDir: XDG_CACHE_HOME can differ
	// between processes that still share the same OS keyring.
	return filepath.Join(current.HomeDir, ".pve-cli", "ticket-cache-locks"), nil
}

func ticketCacheMutationLockPath() (string, error) {
	dir, err := ticketCacheLockDir()
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", errors.New("empty ticket cache lock directory")
	}
	return filepath.Join(dir, ticketCacheMutationLockName), nil
}

type ticketCacheLockPathUnavailable struct{ err error }

func (e *ticketCacheLockPathUnavailable) Error() string { return e.err.Error() }
func (e *ticketCacheLockPathUnavailable) Unwrap() error { return e.err }

func acquireTicketCacheSlotFileLock(ctx context.Context) (func(), error) {
	path, err := ticketCacheMutationLockPath()
	if err != nil {
		return nil, &ticketCacheLockPathUnavailable{err: err}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, &ticketCacheLockPathUnavailable{err: err}
	}
	lock := flock.New(path)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		locked, err := lock.TryLock()
		if err != nil {
			_ = lock.Unlock()
			var pathErr *os.PathError
			if errors.As(err, &pathErr) && pathErr.Op == "open" {
				return nil, &ticketCacheLockPathUnavailable{err: err}
			}
			return nil, err
		}
		if locked {
			if err := ctx.Err(); err != nil {
				_ = lock.Unlock()
				return nil, err
			}
			return func() { _ = lock.Unlock() }, nil
		}
		timer := time.NewTimer(ticketCacheMutationLockRetry)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = lock.Unlock()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func tryTicketCacheSlotFileLock() (func(), bool) {
	path, err := ticketCacheMutationLockPath()
	if err != nil {
		return nil, false
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false
	}
	lock := flock.New(path)
	locked, err := lock.TryLock()
	if err != nil || !locked {
		_ = lock.Unlock()
		return nil, false
	}
	return func() { _ = lock.Unlock() }, true
}

func lockTicketCacheSlotMutation(parent context.Context) (func(), bool, error) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, ticketCacheMutationLockWait)
	for {
		if err := ctx.Err(); err != nil {
			cancel()
			return nil, false, err
		}
		if ticketCacheSlotMutationMu.TryLock() {
			break
		}
		timer := time.NewTimer(ticketCacheMutationLockRetry)
		select {
		case <-ctx.Done():
			timer.Stop()
			cancel()
			return nil, false, ctx.Err()
		case <-timer.C:
		}
	}
	unlockProcess := func() {
		ticketCacheSlotMutationMu.Unlock()
		cancel()
	}

	unlockFile, err := acquireTicketCacheSlotFileLock(ctx)
	if err != nil {
		if ctx.Err() != nil {
			unlockProcess()
			return nil, false, ctx.Err()
		}
		var unavailable *ticketCacheLockPathUnavailable
		if errors.As(err, &unavailable) {
			return unlockProcess, false, nil
		}
		unlockProcess()
		return nil, false, err
	}
	return func() {
		unlockFile()
		unlockProcess()
	}, true, nil
}

// NewKeyringTicketCache returns the cache entry for user@server on provider
// ("" means pve) under service. Header-routed tickets use a versioned digest
// because keyring account names may be case-insensitive and the source fields
// can contain delimiters. Headerless tickets retain their legacy key format.
func NewKeyringTicketCache(service, provider, server, user string, route ...string) *KeyringTicketCache {
	if provider == "" {
		provider = "pve"
	}
	key := "ticket:" + provider + ":" + user + "@" + strings.TrimRight(server, "/")
	if len(route) > 0 && route[0] != "" {
		h := sha256.New()
		writeField := func(value string) {
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(value)))
			_, _ = h.Write(size[:])
			_, _ = h.Write([]byte(value))
		}
		digestProvider := strings.ToLower(strings.TrimSpace(provider))
		if digestProvider == "" {
			digestProvider = "pve"
		}
		writeField(digestProvider)
		writeField(user)
		endpoint := strings.TrimRight(server, "/")
		if canonical, ok := config.NormalizeEndpoint(digestProvider, server); ok {
			endpoint = canonical
		}
		// Config resolution owns endpoint identity: default ports, host/scheme
		// case, and escaped-path normalization match header binding. Its path
		// normalization deliberately preserves path case and encoded separators.
		writeField(endpoint)
		writeField(route[0])
		key = "ticket-headers:v3:" + hex.EncodeToString(h.Sum(nil))
	}
	return &KeyringTicketCache{Service: service, Key: key}
}

// Load reads the cached ticket, if any.
func (k *KeyringTicketCache) Load() (CachedTicket, bool) {
	locked := ticketCacheSlotMutationMu.TryLock()
	if locked {
		defer ticketCacheSlotMutationMu.Unlock()
	}

	// Prefer a stable snapshot when the lock is immediately available. Never
	// wait in Load: the bounded reread below is the fallback under contention.
	unlock, locked := tryTicketCacheSlotFileLock()
	if locked {
		defer unlock()
	}
	return k.load(keyring.Get)
}

func (k *KeyringTicketCache) load(get func(string, string) (string, error)) (CachedTicket, bool) {
	candidate, ok := k.read(get)
	if !ok {
		return candidate, false
	}
	// A Save can replace the slot and clear the prior ticket's marker between
	// these reads. Recheck the slot after every marker lookup; if it changed,
	// validate the replacement too. Bound retries so concurrent writers cannot
	// keep Load spinning indefinitely.
	for attempt := 0; attempt < 2; attempt++ {
		if candidate.Ticket == "" {
			return candidate, true
		}
		_, markerErr := get(ticketRejectionService, k.rejectionAccount(candidate.Ticket))
		if markerErr != nil && !errors.Is(markerErr, keyring.ErrNotFound) {
			return CachedTicket{}, false
		}
		current, ok := k.read(get)
		if !ok {
			return CachedTicket{}, false
		}
		if current.Ticket != candidate.Ticket {
			candidate = current
			continue
		}
		if markerErr == nil {
			return CachedTicket{}, false
		}
		return current, true
	}
	return CachedTicket{}, false
}

func (k *KeyringTicketCache) read(get func(string, string) (string, error)) (CachedTicket, bool) {
	var c CachedTicket
	v, err := get(k.Service, k.Key)
	if err != nil || v == "" || json.Unmarshal([]byte(v), &c) != nil {
		return CachedTicket{}, false
	}
	return c, true
}

// Save writes the ticket; errors are ignored (best-effort cache).
func (k *KeyringTicketCache) Save(c CachedTicket) {
	_ = k.SaveContext(context.Background(), c)
}

// SaveContext writes the ticket while holding the bounded shared mutation lock.
// A timeout/cancellation is returned instead of silently mutating without the
// lock. The only fallback is a genuinely unavailable lock namespace; in that
// case the ticket write is attempted under the process lock and cleanup is
// skipped.
func (k *KeyringTicketCache) SaveContext(ctx context.Context, c CachedTicket) error {
	return k.saveContext(ctx, c, keyring.Get, keyring.Set, keyring.Delete)
}

// save preserves the best-effort test/helper API used for injected keyring
// operations; production callers that need failure reporting use SaveContext.
func (k *KeyringTicketCache) save(
	c CachedTicket,
	get func(string, string) (string, error),
	set func(string, string, string) error,
	delete func(string, string) error,
) {
	_ = k.saveContext(context.Background(), c, get, set, delete)
}

func (k *KeyringTicketCache) saveContext(
	ctx context.Context,
	c CachedTicket,
	get func(string, string) (string, error),
	set func(string, string, string) error,
	delete func(string, string) error,
) error {
	b, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("ticket cache persistence failed: %w", err)
	}
	unlock, crossProcessSafe, err := lockTicketCacheSlotMutation(ctx)
	if err != nil {
		return &TicketCacheLockError{err: fmt.Errorf("ticket cache persistence failed waiting for the shared mutation lock: %w", err)}
	}
	defer unlock()

	previous, hadPrevious := k.read(get)
	if err := set(k.Service, k.Key, string(b)); err != nil {
		return fmt.Errorf("ticket cache persistence failed: %w", err)
	}
	current, stillCurrent := k.read(get)
	if crossProcessSafe && stillCurrent && current.Ticket == c.Ticket && hadPrevious && previous.Ticket != "" && previous.Ticket != c.Ticket {
		// The old ticket's marker no longer protects this slot. Do not clear a
		// marker for c.Ticket: Reject may have recorded it after this Save
		// published the new slot. Confirming the slot also avoids retiring a
		// marker for a replacement already published by another writer.
		_ = delete(ticketRejectionService, k.rejectionAccount(previous.Ticket))
	}
	return nil
}

// Delete removes the cached ticket when the mutation lock is available; errors
// (e.g. no entry) are ignored.
func (k *KeyringTicketCache) Delete() {
	k.delete(keyring.Get, keyring.Delete)
}

func (k *KeyringTicketCache) delete(
	get func(string, string) (string, error),
	delete func(string, string) error,
) {
	unlock, crossProcessSafe, err := lockTicketCacheSlotMutation(context.Background())
	if err != nil {
		return
	}
	defer unlock()
	if !crossProcessSafe {
		// Without serialization, deleting the slot could erase a replacement
		// published by another process after the initial read.
		return
	}

	previous, hadPrevious := k.read(get)
	err = delete(k.Service, k.Key)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return
	}
	current, stillPresent := k.read(get)
	if crossProcessSafe && hadPrevious && previous.Ticket != "" && (!stillPresent || current.Ticket != previous.Ticket) {
		_ = delete(ticketRejectionService, k.rejectionAccount(previous.Ticket))
	}
}

// Reject adds a persistent marker for exactly ticket under this cache key.
// Neither the marker account nor its service contains the bearer ticket. The
// slot is checked both before and after publishing the marker. With the
// cross-process lock held, a replacement cannot race marker cleanup; if the
// optional lock is unavailable, the marker is retained rather than cleaned.
// Keyring backends expose no compare-and-swap operation, so writing the
// rejection into the slot itself could replace a newer ticket between Get and
// Set.
func (k *KeyringTicketCache) Reject(ticket string) {
	_ = k.RejectContext(context.Background(), ticket)
}

// RejectContext records a marker for the exact ticket, returning lock
// acquisition or marker-write failures so callers can warn without failing
// their main operation.
func (k *KeyringTicketCache) RejectContext(ctx context.Context, ticket string) error {
	return k.rejectContext(ctx, ticket, keyring.Get, keyring.Set, keyring.Delete)
}

func (k *KeyringTicketCache) reject(
	ticket string,
	get func(string, string) (string, error),
	set func(string, string, string) error,
	delete func(string, string) error,
) {
	_ = k.rejectContext(context.Background(), ticket, get, set, delete)
}

func (k *KeyringTicketCache) rejectContext(
	ctx context.Context,
	ticket string,
	get func(string, string) (string, error),
	set func(string, string, string) error,
	delete func(string, string) error,
) error {
	if k == nil || ticket == "" {
		return nil
	}
	unlock, crossProcessSafe, err := lockTicketCacheSlotMutation(ctx)
	if err != nil {
		return &TicketCacheLockError{err: fmt.Errorf("ticket cache rejection lock failed: %w", err)}
	}
	defer unlock()

	cached, ok := k.read(get)
	if !ok || cached.Ticket != ticket {
		return nil
	}
	account := k.rejectionAccount(ticket)
	if err := set(ticketRejectionService, account, "rejected"); err != nil {
		return fmt.Errorf("write ticket rejection marker: %w", err)
	}
	value, err := get(k.Service, k.Key)
	if errors.Is(err, keyring.ErrNotFound) || (err == nil && value == "") {
		if crossProcessSafe {
			_ = delete(ticketRejectionService, account)
		}
		return nil
	}
	if err != nil {
		// A transient read failure cannot prove that the slot changed. Keep the
		// exact-ticket marker; it cannot reject a different replacement ticket.
		return nil
	}
	var current CachedTicket
	if json.Unmarshal([]byte(value), &current) != nil {
		return nil
	}
	if crossProcessSafe && current.Ticket != ticket {
		_ = delete(ticketRejectionService, account)
	}
	return nil
}

func (k *KeyringTicketCache) rejectionAccount(ticket string) string {
	return rejectionAccountFor(k.Service, k.Key, ticket, runtime.GOOS == "windows")
}

func rejectionAccountFor(service, key, ticket string, caseInsensitiveSlot bool) string {
	if caseInsensitiveSlot {
		service = strings.ToLower(service)
		key = strings.ToLower(key)
	}
	h := sha256.New()
	writeField := func(value string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	writeField(service)
	writeField(key)
	writeField(ticket)
	return "ticket-rejected:v1:" + hex.EncodeToString(h.Sum(nil))
}
