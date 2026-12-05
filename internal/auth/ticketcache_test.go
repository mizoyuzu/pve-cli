package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"
)

func useTicketCacheTestLockDir(t *testing.T) string {
	t.Helper()
	previous := ticketCacheLockDir
	dir := t.TempDir()
	ticketCacheLockDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { ticketCacheLockDir = previous })
	return dir
}

func TestDefaultTicketCacheLockDirIgnoresXDGCacheHome(t *testing.T) {
	first := t.TempDir()
	second := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", first)
	firstDir, err := defaultTicketCacheLockDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", second)
	secondDir, err := defaultTicketCacheLockDir()
	if err != nil {
		t.Fatal(err)
	}
	if firstDir != secondDir {
		t.Fatalf("ticket lock namespace changed with XDG_CACHE_HOME: %q != %q", firstDir, secondDir)
	}
	if strings.HasPrefix(firstDir, first) || strings.HasPrefix(firstDir, second) {
		t.Fatalf("ticket lock namespace is cache-directory-specific: %q", firstDir)
	}
}

func TestKeyringTicketCacheKeyIncludesProvider(t *testing.T) {
	if got := NewKeyringTicketCache("svc", "pbs", "https://h:8007/", "u@pbs").Key; got != "ticket:pbs:u@pbs@https://h:8007" {
		t.Errorf("pbs key = %q", got)
	}
	if got := NewKeyringTicketCache("svc", "", "https://h:8006", "u@pam").Key; got != "ticket:pve:u@pam@https://h:8006" {
		t.Errorf("default provider key = %q", got)
	}
}

func TestKeyringTicketCacheKeyIncludesOptionalRouteFingerprint(t *testing.T) {
	legacy := NewKeyringTicketCache("svc", "pve", "https://h/", "u@pam")
	if got, want := legacy.Key, "ticket:pve:u@pam@https://h"; got != want {
		t.Errorf("legacy key = %q, want %q", got, want)
	}
	if got, want := NewKeyringTicketCache("svc", "pve", "https://h/", "u@pam", "").Key, legacy.Key; got != want {
		t.Errorf("empty route key = %q, want legacy key %q", got, want)
	}
	keyA := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route-a").Key
	keyB := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route-b").Key
	if keyA == keyB || !strings.HasPrefix(keyA, "ticket-headers:v3:") || len(strings.TrimPrefix(keyA, "ticket-headers:v3:")) != 64 {
		t.Errorf("route-specific keys = %q and %q", keyA, keyB)
	}
}

func TestKeyringTicketCacheRoutedKeyCanonicalizesEndpoint(t *testing.T) {
	omittedPort := NewKeyringTicketCache("svc", "pve", "https://H/Cluster/", "u@pam", "route")
	explicitPort := NewKeyringTicketCache("svc", "pve", "https://h:443/Cluster", "u@pam", "route")
	if omittedPort.Key != explicitPort.Key {
		t.Errorf("omitted and explicit HTTPS default ports differ: %q != %q", omittedPort.Key, explicitPort.Key)
	}

	encodedSeparator := NewKeyringTicketCache("svc", "pve", "https://h/gateway%2ftenant", "u@pam", "route")
	literalSeparator := NewKeyringTicketCache("svc", "pve", "https://h/gateway/tenant", "u@pam", "route")
	if encodedSeparator.Key == literalSeparator.Key {
		t.Errorf("encoded and literal path separators collided: %q", encodedSeparator.Key)
	}
}

func TestKeyringTicketCacheRoutedKeyPreservesEndpointPathCase(t *testing.T) {
	useTicketCacheTestLockDir(t)
	upper := NewKeyringTicketCache("svc", "pve", "https://h/Cluster", "u@pam", "same-route")
	lower := NewKeyringTicketCache("svc", "pve", "https://h/cluster", "u@pam", "same-route")
	if upper.Key == lower.Key {
		t.Fatalf("endpoint path case collided in routed cache key %q", upper.Key)
	}

	keyring.MockInit()
	upper.Save(CachedTicket{User: "u@pam", Ticket: "upper"})
	if _, ok := lower.Load(); ok {
		t.Fatal("a ticket cached for /Cluster must not be visible for /cluster")
	}
}

func TestKeyringTicketCacheRoutedKeyDoesNotReadAmbiguousLegacyRoute(t *testing.T) {
	keyring.MockInit()
	const (
		provider = "pve"
		server   = "https://h"
		user     = "u@pam"
		route    = "route-a"
	)
	legacyKey := "ticket-headers:" + strconv.Itoa(len(route)) + ":" + route + ":" + provider + ":" + user + "@" + server
	if err := keyring.Set("svc", legacyKey, `{"user":"u@pam","ticket":"legacy"}`); err != nil {
		t.Fatal(err)
	}
	if got, ok := NewKeyringTicketCache("svc", provider, server, user, route).Load(); ok {
		t.Fatalf("routed cache fell back to ambiguous legacy key: %+v", got)
	}
}

func TestKeyringTicketCacheRoutedKeyDoesNotReadPreviousDigestVersion(t *testing.T) {
	keyring.MockInit()
	const (
		provider = "pve"
		server   = "https://h"
		user     = "u@pam"
		route    = "route-a"
	)
	oldKey := oldRoutedKeyV2(provider, user, server, route)
	if err := keyring.Set("svc", oldKey, `{"user":"u@pam","ticket":"old-v2"}`); err != nil {
		t.Fatal(err)
	}
	if got, ok := NewKeyringTicketCache("svc", provider, server, user, route).Load(); ok {
		t.Fatalf("routed cache fell back to the previous endpoint identity: %+v", got)
	}
}

func oldRoutedKeyV2(provider, user, server, route string) string {
	h := sha256.New()
	writeField := func(value string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	writeField(provider)
	writeField(user)
	writeField(strings.TrimRight(server, "/"))
	writeField(route)
	return "ticket-headers:v2:" + hex.EncodeToString(h.Sum(nil))
}

func TestKeyringTicketCacheRoutedKeyCannotCollideWithHeaderlessServerFragment(t *testing.T) {
	useTicketCacheTestLockDir(t)
	headerless := NewKeyringTicketCache("svc", "pve", "https://h#headers=route-a", "u@pam")
	routed := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route-a")
	if headerless.Key == routed.Key {
		t.Fatalf("headerless and routed keys collide: %q", headerless.Key)
	}

	keyring.MockInit()
	headerless.Save(CachedTicket{User: "u@pam", Ticket: "headerless"})
	routed.Save(CachedTicket{User: "u@pam", Ticket: "routed"})
	if got, ok := headerless.Load(); !ok || got.Ticket != "headerless" {
		t.Errorf("headerless ticket = %+v, %t", got, ok)
	}
	if got, ok := routed.Load(); !ok || got.Ticket != "routed" {
		t.Errorf("routed ticket = %+v, %t", got, ok)
	}
}

// A ticket cached for one backend is never read for another on the same URL.
func TestKeyringTicketCacheIsolatesProviders(t *testing.T) {
	useTicketCacheTestLockDir(t)
	keyring.MockInit()
	NewKeyringTicketCache("svc", "pve", "https://h", "u@pam").Save(CachedTicket{User: "u@pam", Ticket: "T"})
	if _, ok := NewKeyringTicketCache("svc", "pbs", "https://h", "u@pam").Load(); ok {
		t.Error("pbs must not read a pve ticket")
	}
	if c, ok := NewKeyringTicketCache("svc", "", "https://h", "u@pam").Load(); !ok || c.Ticket != "T" {
		t.Errorf("empty provider should mean pve: %+v %v", c, ok)
	}
}

func TestKeyringTicketCacheIsolatesHeaderRoutes(t *testing.T) {
	useTicketCacheTestLockDir(t)
	keyring.MockInit()
	routeA := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "fingerprint-a")
	routeB := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "fingerprint-b")
	routeA.Save(CachedTicket{User: "u@pam", Ticket: "T"})
	if _, ok := routeB.Load(); ok {
		t.Fatal("a ticket saved for route A must not be visible under route B")
	}
	if c, ok := routeA.Load(); !ok || c.Ticket != "T" {
		t.Errorf("route A should still load its ticket: %+v, %v", c, ok)
	}
}

func TestKeyringTicketCacheRejectsOnlyTheExactTicket(t *testing.T) {
	useTicketCacheTestLockDir(t)
	keyring.MockInit()
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T1"})
	cache.Reject("T1")
	if _, ok := cache.Load(); ok {
		t.Fatal("a ticket rejected in an earlier process was loaded")
	}
	account := cache.rejectionAccount("T1")
	if strings.Contains(account, "T1") || !strings.HasPrefix(account, "ticket-rejected:v1:") {
		t.Fatalf("rejection marker account exposes or misnames the ticket: %q", account)
	}
	if got, err := keyring.Get(ticketRejectionService, account); err != nil || got != "rejected" {
		t.Fatalf("rejection marker = %q, %v", got, err)
	}

	// Replacing the slot clears the obsolete marker without affecting the new ticket.
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T2"})
	if got, ok := cache.Load(); !ok || got.Ticket != "T2" {
		t.Fatalf("saving T2 after rejecting T1 must leave T2 loadable: %+v, %t", got, ok)
	}
	if _, err := keyring.Get(ticketRejectionService, account); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("replacing the slot did not clear T1's marker: %v", err)
	}
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T1"})
	if got, ok := cache.Load(); !ok || got.Ticket != "T1" {
		t.Fatalf("saving T1 after replacing its prior slot must leave it loadable: %+v, %t", got, ok)
	}
	cache.Reject("T1")
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T1"})
	if _, ok := cache.Load(); ok {
		t.Fatal("saving the exact rejected ticket cleared its marker")
	}
	if _, err := keyring.Get(ticketRejectionService, account); err != nil {
		t.Errorf("saving the exact rejected ticket removed its marker: %v", err)
	}
	cache.Delete()
	if _, err := keyring.Get(ticketRejectionService, account); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("deleting the slot did not clear T1's marker: %v", err)
	}
	if _, ok := cache.Load(); ok {
		t.Fatal("Delete left the cached ticket loadable")
	}
}

func TestKeyringTicketCacheRejectContextReportsLockContention(t *testing.T) {
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	ticketCacheSlotMutationMu.Lock()
	defer ticketCacheSlotMutationMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := cache.RejectContext(ctx, "T1")
	if !IsTicketCacheLockError(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RejectContext error = %v, want observable bounded lock failure", err)
	}
}

func TestKeyringTicketCacheRejectContextReportsMarkerWriteFailure(t *testing.T) {
	useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	markerErr := errors.New("injected keyring marker write failure")
	deleteCalled := false
	get := func(service, account string) (string, error) {
		if service != cache.Service || account != cache.Key {
			return "", keyring.ErrNotFound
		}
		return `{"user":"u@pam","ticket":"T1"}`, nil
	}
	set := func(_, _, _ string) error { return markerErr }
	delete := func(_, _ string) error {
		deleteCalled = true
		return nil
	}

	err := cache.rejectContext(context.Background(), "T1", get, set, delete)
	if !errors.Is(err, markerErr) {
		t.Fatalf("rejectContext error = %v, want marker-write failure", err)
	}
	if IsTicketCacheLockError(err) {
		t.Fatalf("rejectContext marker-write error = %v, must not be classified as a lock error", err)
	}
	if deleteCalled {
		t.Fatal("rejectContext attempted cleanup after marker write failed")
	}
}

func TestKeyringTicketCacheRejectDoesNotMarkAReplacement(t *testing.T) {
	useTicketCacheTestLockDir(t)
	keyring.MockInit()
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T2"})
	cache.Reject("T1")
	if _, err := keyring.Get(ticketRejectionService, cache.rejectionAccount("T1")); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Reject(T1) marked a slot containing T2: %v", err)
	}
	if got, ok := cache.Load(); !ok || got.Ticket != "T2" {
		t.Fatalf("rejecting T1 changed replacement T2: %+v, %t", got, ok)
	}
}

func TestKeyringTicketCacheRejectKeepsMarkerWhenConfirmationReadFails(t *testing.T) {
	useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	slotReads := 0
	markerStored, markerDeleted := false, false
	get := func(service, account string) (string, error) {
		if service == cache.Service {
			slotReads++
			if slotReads == 1 {
				return `{"user":"u@pam","ticket":"T1"}`, nil
			}
			return "", errors.New("temporary keyring read failure")
		}
		return "", keyring.ErrNotFound
	}
	set := func(_, _, _ string) error {
		markerStored = true
		return nil
	}
	delete := func(_, _ string) error {
		markerDeleted = true
		return nil
	}

	cache.reject("T1", get, set, delete)
	if !markerStored {
		t.Fatal("Reject did not write the exact-ticket marker")
	}
	if markerDeleted {
		t.Fatal("Reject removed the marker without confirming that the slot changed")
	}
}

func TestKeyringTicketCacheRejectClearsMarkerAfterConfirmedReplacement(t *testing.T) {
	useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	slotReads := 0
	markerStored, markerDeleted := false, false
	get := func(service, account string) (string, error) {
		if service == cache.Service {
			slotReads++
			if slotReads == 1 {
				return `{"user":"u@pam","ticket":"T1"}`, nil
			}
			return `{"user":"u@pam","ticket":"T2"}`, nil
		}
		return "", keyring.ErrNotFound
	}
	set := func(_, _, _ string) error {
		markerStored = true
		return nil
	}
	delete := func(_, _ string) error {
		markerDeleted = true
		return nil
	}

	cache.reject("T1", get, set, delete)
	if !markerStored || !markerDeleted {
		t.Fatalf("markerStored=%t markerDeleted=%t, want both true after confirmed replacement", markerStored, markerDeleted)
	}
}

func TestKeyringTicketCacheDeleteKeepsMarkerWhenSlotDeleteFails(t *testing.T) {
	useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	markerDeleted := false
	get := func(service, _ string) (string, error) {
		if service == cache.Service {
			return `{"user":"u@pam","ticket":"T1"}`, nil
		}
		return "rejected", nil
	}
	delete := func(service, _ string) error {
		if service == cache.Service {
			return errors.New("temporary keyring delete failure")
		}
		markerDeleted = true
		return nil
	}

	cache.delete(get, delete)
	if markerDeleted {
		t.Fatal("Delete removed the rejection marker without confirming slot deletion")
	}
}

func TestKeyringTicketCacheSavePreservesRejectionRecordedAfterPublication(t *testing.T) {
	useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	entries := make(map[[2]string]string)
	key := func(service, account string) [2]string { return [2]string{service, account} }
	var entriesMu sync.Mutex
	publishedT2 := make(chan struct{})
	allowSaveToFinish := make(chan struct{})
	get := func(service, account string) (string, error) {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		value, ok := entries[key(service, account)]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return value, nil
	}
	set := func(service, account, value string) error {
		entriesMu.Lock()
		entries[key(service, account)] = value
		entriesMu.Unlock()
		if service == cache.Service && account == cache.Key && strings.Contains(value, `"ticket":"T2"`) {
			close(publishedT2)
			<-allowSaveToFinish
		}
		return nil
	}
	delete := func(service, account string) error {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		delete(entries, key(service, account))
		return nil
	}

	cache.save(CachedTicket{User: "u@pam", Ticket: "T1"}, get, set, delete)
	cache.reject("T1", get, set, delete)

	saveDone := make(chan struct{})
	go func() {
		cache.save(CachedTicket{User: "u@pam", Ticket: "T2"}, get, set, delete)
		close(saveDone)
	}()
	select {
	case <-publishedT2:
	case <-time.After(5 * time.Second):
		close(allowSaveToFinish)
		t.Fatal("Save did not publish T2 at the controlled point")
	}
	rejectStarted := make(chan struct{})
	rejectDone := make(chan struct{})
	go func() {
		close(rejectStarted)
		cache.reject("T2", get, set, delete)
		close(rejectDone)
	}()
	<-rejectStarted
	select {
	case <-rejectDone:
		close(allowSaveToFinish)
		t.Fatal("Reject(T2) interleaved with Save's publication/cleanup section")
	case <-time.After(50 * time.Millisecond):
	}
	close(allowSaveToFinish)
	for name, done := range map[string]<-chan struct{}{"Save": saveDone, "Reject": rejectDone} {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not finish", name)
		}
	}

	entriesMu.Lock()
	t2Marker, hasT2Marker := entries[key(ticketRejectionService, cache.rejectionAccount("T2"))]
	_, hasT1Marker := entries[key(ticketRejectionService, cache.rejectionAccount("T1"))]
	entriesMu.Unlock()
	if !hasT2Marker || t2Marker != "rejected" {
		t.Fatalf("Save erased the post-publication T2 rejection marker: %q, %t", t2Marker, hasT2Marker)
	}
	if hasT1Marker {
		t.Fatal("Save did not clean the displaced T1 marker")
	}
	if _, ok := cache.load(get); ok {
		t.Fatal("Load returned T2 after its post-publication rejection")
	}
}

func TestKeyringTicketCacheSerializesConcurrentSaveAndCleansDisplacedTicket(t *testing.T) {
	useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	entries := make(map[[2]string]string)
	key := func(service, account string) [2]string { return [2]string{service, account} }
	var entriesMu sync.Mutex
	entries[key(cache.Service, cache.Key)] = `{"user":"u@pam","ticket":"T0"}`
	entries[key(ticketRejectionService, cache.rejectionAccount("T0"))] = "rejected"
	get := func(service, account string) (string, error) {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		value, ok := entries[key(service, account)]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return value, nil
	}
	deleteEntry := func(service, account string) error {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		delete(entries, key(service, account))
		return nil
	}
	var firstSet sync.Once
	releaseFirstSet := make(chan struct{})
	firstSetEntered := make(chan struct{})
	set := func(service, account, value string) error {
		var ticket CachedTicket
		isSlot := service == cache.Service && account == cache.Key
		if isSlot {
			if err := json.Unmarshal([]byte(value), &ticket); err != nil {
				return err
			}
		}
		entriesMu.Lock()
		entries[key(service, account)] = value
		entriesMu.Unlock()
		if isSlot {
			if ticket.Ticket == "T1" {
				firstSet.Do(func() {
					close(firstSetEntered)
					<-releaseFirstSet
				})
			}
		}
		return nil
	}

	firstDone := make(chan struct{})
	go func() {
		cache.save(CachedTicket{User: "u@pam", Ticket: "T1"}, get, set, deleteEntry)
		close(firstDone)
	}()
	select {
	case <-firstSetEntered:
	case <-time.After(5 * time.Second):
		close(releaseFirstSet)
		select {
		case <-firstDone:
		case <-time.After(5 * time.Second):
		}
		t.Fatal("first Save did not reach the controlled publication point")
	}
	secondStarted := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		close(secondStarted)
		cache.save(CachedTicket{User: "u@pam", Ticket: "T2"}, get, set, deleteEntry)
		close(secondDone)
	}()
	<-secondStarted
	select {
	case <-secondDone:
		close(releaseFirstSet)
		select {
		case <-firstDone:
		case <-time.After(5 * time.Second):
		}
		t.Fatal("second Save passed the first slot publication/cleanup sequence")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseFirstSet)
	for name, done := range map[string]<-chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s Save did not finish", name)
		}
	}

	if got := entries[key(cache.Service, cache.Key)]; !strings.Contains(got, `"ticket":"T2"`) {
		t.Fatalf("current ticket slot = %q, want T2", got)
	}
	for _, ticket := range []string{"T0", "T1"} {
		if _, ok := entries[key(ticketRejectionService, cache.rejectionAccount(ticket))]; ok {
			t.Errorf("displaced ticket %s rejection marker was not cleared", ticket)
		}
	}
}

func TestKeyringTicketCacheMutationWaitsForExternalSlotLock(t *testing.T) {
	lockDir := useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	path, err := ticketCacheMutationLockPath()
	if err != nil {
		t.Fatal(err)
	}
	heldPath := filepath.Join(lockDir, "child-lock-held")
	releasePath := filepath.Join(lockDir, "child-lock-release")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKeyringTicketCacheFileLockHelper$")
	cmd.Env = ticketCacheLockHelperEnv(path, lockDir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childDone := make(chan error, 1)
	go func() { childDone <- cmd.Wait() }()
	childWaited := false
	releaseChild := func() { _ = os.WriteFile(releasePath, nil, 0o600) }
	saveDone := make(chan struct{})
	saveStarted := false
	t.Cleanup(func() {
		releaseChild()
		cancel()
		if !childWaited {
			select {
			case <-childDone:
				childWaited = true
			case <-time.After(5 * time.Second):
				t.Errorf("ticket-cache lock holder did not exit: %s", stderr.String())
			}
		}
		if saveStarted {
			select {
			case <-saveDone:
			case <-time.After(5 * time.Second):
				t.Error("ticket-cache Save did not exit during cleanup")
			}
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(heldPath); err == nil {
			break
		}
		select {
		case err := <-childDone:
			childWaited = true
			t.Fatalf("ticket-cache lock helper exited before acquiring the lock: %v (%s)", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("ticket-cache lock helper did not acquire the lock: %s", stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	entries := make(map[[2]string]string)
	key := func(service, account string) [2]string { return [2]string{service, account} }
	var entriesMu sync.Mutex
	get := func(service, account string) (string, error) {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		value, ok := entries[key(service, account)]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return value, nil
	}
	set := func(service, account, value string) error {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		entries[key(service, account)] = value
		return nil
	}
	deleteEntry := func(service, account string) error {
		entriesMu.Lock()
		defer entriesMu.Unlock()
		delete(entries, key(service, account))
		return nil
	}

	started := make(chan struct{})
	saveDone = make(chan struct{})
	go func() {
		close(started)
		cache.save(CachedTicket{User: "u@pam", Ticket: "T1"}, get, set, deleteEntry)
		close(saveDone)
	}()
	saveStarted = true
	<-started
	select {
	case <-saveDone:
		t.Fatal("slot mutation bypassed an independently-held process lock")
	case <-time.After(50 * time.Millisecond):
	}
	releaseChild()
	select {
	case err := <-childDone:
		childWaited = true
		if err != nil {
			t.Fatalf("ticket-cache lock helper: %v (%s)", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ticket-cache lock helper did not release its lock: %s", stderr.String())
	}
	select {
	case <-saveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("slot mutation did not continue after the OS file lock was released")
	}
	entriesMu.Lock()
	got := entries[key(cache.Service, cache.Key)]
	entriesMu.Unlock()
	if !strings.Contains(got, `"ticket":"T1"`) {
		t.Fatalf("slot after locked Save = %q, want T1 (lock dir %q)", got, lockDir)
	}
}

func TestKeyringTicketCacheSaveContextTimeoutDoesNotMutate(t *testing.T) {
	lockDir := useTicketCacheTestLockDir(t)
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	path, err := ticketCacheMutationLockPath()
	if err != nil {
		t.Fatal(err)
	}
	held := flock.New(path)
	if err := held.Lock(); err != nil {
		t.Fatal(err)
	}
	defer held.Unlock()

	setCalled := false
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = cache.saveContext(ctx, CachedTicket{User: "u@pam", Ticket: "T1"},
		func(string, string) (string, error) { return "", keyring.ErrNotFound },
		func(string, string, string) error { setCalled = true; return nil },
		func(string, string) error { return nil },
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SaveContext error = %v, want bounded lock deadline", err)
	}
	if !IsTicketCacheLockError(err) {
		t.Fatalf("SaveContext error = %v, want a distinguishable ticket-cache lock error", err)
	}
	if setCalled {
		t.Fatal("ticket slot was mutated after the shared lock timed out")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("timed-out ticket Save took %v, want under one second", elapsed)
	}
	if _, err := os.Stat(filepath.Join(lockDir, ticketCacheMutationLockName)); err != nil {
		t.Fatalf("lock file missing after timeout: %v", err)
	}
}

const (
	ticketCacheLockHelperModeEnv = "PC_TEST_TICKET_CACHE_LOCK_HELPER"
	ticketCacheLockHelperPathEnv = "PC_TEST_TICKET_CACHE_LOCK_PATH"
	ticketCacheLockHelperDirEnv  = "PC_TEST_TICKET_CACHE_LOCK_DIR"
)

func ticketCacheLockHelperEnv(path, dir string) []string {
	keys := []string{ticketCacheLockHelperModeEnv, ticketCacheLockHelperPathEnv, ticketCacheLockHelperDirEnv}
	env := make([]string, 0, len(os.Environ())+len(keys))
	for _, item := range os.Environ() {
		remove := false
		for _, key := range keys {
			if strings.HasPrefix(item, key+"=") {
				remove = true
				break
			}
		}
		if !remove {
			env = append(env, item)
		}
	}
	return append(env,
		ticketCacheLockHelperModeEnv+"=1",
		ticketCacheLockHelperPathEnv+"="+path,
		ticketCacheLockHelperDirEnv+"="+dir,
	)
}

func TestKeyringTicketCacheFileLockHelper(t *testing.T) {
	if os.Getenv(ticketCacheLockHelperModeEnv) != "1" {
		return
	}
	lock := flock.New(os.Getenv(ticketCacheLockHelperPathEnv))
	if err := lock.Lock(); err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()
	dir := os.Getenv(ticketCacheLockHelperDirEnv)
	if err := os.WriteFile(filepath.Join(dir, "child-lock-held"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "child-lock-release")); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for parent to release ticket-cache test lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestKeyringTicketCacheRemainsUsableWithoutOptionalLockPath(t *testing.T) {
	previous := ticketCacheLockDir
	ticketCacheLockDir = func() (string, error) { return "", errors.New("cache directory unavailable") }
	t.Cleanup(func() { ticketCacheLockDir = previous })
	cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
	entries := make(map[[2]string]string)
	key := func(service, account string) [2]string { return [2]string{service, account} }
	get := func(service, account string) (string, error) {
		value, ok := entries[key(service, account)]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return value, nil
	}
	set := func(service, account, value string) error {
		entries[key(service, account)] = value
		return nil
	}
	delete := func(service, account string) error {
		delete(entries, key(service, account))
		return nil
	}

	cache.save(CachedTicket{User: "u@pam", Ticket: "T1"}, get, set, delete)
	cache.reject("T1", get, set, delete)
	cache.save(CachedTicket{User: "u@pam", Ticket: "T2"}, get, set, delete)
	if got, ok := cache.load(get); !ok || got.Ticket != "T2" {
		t.Fatalf("cache stopped working without the optional lock path: %+v, %t", got, ok)
	}
	if _, ok := entries[key(ticketRejectionService, cache.rejectionAccount("T1"))]; !ok {
		t.Fatal("unlocked fallback unexpectedly cleaned a marker without cross-process coordination")
	}
}

func TestKeyringTicketCacheLoadRereadsReplacementAfterRejectedMarker(t *testing.T) {
	for _, tc := range []struct {
		name                string
		replacement         string
		oldRejected         bool
		replacementRejected bool
		cleanupRace         bool
		wantTicket          string
		wantReplacementMark bool
		wantSlotReads       int
	}{
		{name: "unchanged unmarked ticket", replacement: `{"user":"u@pam","ticket":"T1"}`, wantTicket: "T1", wantSlotReads: 2},
		{name: "unmarked replacement", replacement: `{"user":"u@pam","ticket":"T2"}`, oldRejected: true, wantTicket: "T2", wantReplacementMark: true, wantSlotReads: 3},
		{name: "rejected replacement", replacement: `{"user":"u@pam","ticket":"T2"}`, oldRejected: true, replacementRejected: true, wantReplacementMark: true, wantSlotReads: 3},
		{name: "unchanged rejected ticket", replacement: `{"user":"u@pam","ticket":"T1"}`, oldRejected: true, wantSlotReads: 2},
		{name: "replacement races marker cleanup", replacement: `{"user":"u@pam","ticket":"T2"}`, oldRejected: true, cleanupRace: true, wantTicket: "T2", wantReplacementMark: true, wantSlotReads: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := NewKeyringTicketCache("svc", "pve", "https://h", "u@pam", "route")
			slotReads := 0
			markerReads := map[string]int{}
			slotValue := `{"user":"u@pam","ticket":"T1"}`
			get := func(service, account string) (string, error) {
				if service == cache.Service {
					slotReads++
					return slotValue, nil
				}
				markerReads[account]++
				if tc.cleanupRace && account == cache.rejectionAccount("T1") {
					// A concurrent Save publishes T2 and removes T1's marker just
					// after Load read T1 but before it reads that marker.
					slotValue = tc.replacement
					return "", keyring.ErrNotFound
				}
				if tc.oldRejected && account == cache.rejectionAccount("T1") {
					slotValue = tc.replacement
					return "rejected", nil
				}
				if tc.replacementRejected && account == cache.rejectionAccount("T2") {
					return "rejected", nil
				}
				return "", keyring.ErrNotFound
			}

			got, ok := cache.load(get)
			if tc.wantTicket == "" {
				if ok {
					t.Fatalf("Load returned rejected/unchanged ticket %+v", got)
				}
			} else if !ok || got.Ticket != tc.wantTicket {
				t.Fatalf("Load = %+v, %t, want replacement %q", got, ok, tc.wantTicket)
			}
			if slotReads != tc.wantSlotReads {
				t.Errorf("slot reads = %d, want %d", slotReads, tc.wantSlotReads)
			}
			if markerReads[cache.rejectionAccount("T1")] != 1 {
				t.Errorf("old-ticket marker reads = %d, want 1", markerReads[cache.rejectionAccount("T1")])
			}
			if tc.wantReplacementMark && markerReads[cache.rejectionAccount("T2")] != 1 {
				t.Errorf("replacement marker reads = %d, want 1", markerReads[cache.rejectionAccount("T2")])
			}
		})
	}
}

func TestRejectionMarkerSlotIdentityMatchesBackendCaseSemantics(t *testing.T) {
	const ticket = "PVE:TicketBytesMustStayExact"
	windowsUpper := rejectionAccountFor("PVE-Cli", "Ticket:User@Server", ticket, true)
	windowsLower := rejectionAccountFor("pve-cli", "ticket:user@server", ticket, true)
	if windowsUpper != windowsLower {
		t.Fatalf("Windows slot case variants produced different rejection markers: %q != %q", windowsUpper, windowsLower)
	}
	otherBackendUpper := rejectionAccountFor("PVE-Cli", "Ticket:User@Server", ticket, false)
	otherBackendLower := rejectionAccountFor("pve-cli", "ticket:user@server", ticket, false)
	if otherBackendUpper == otherBackendLower {
		t.Fatal("case-sensitive backend slot identities were normalized")
	}
	if rejectionAccountFor("pve-cli", "ticket:user@server", ticket, true) ==
		rejectionAccountFor("pve-cli", "ticket:user@server", strings.ToLower(ticket), true) {
		t.Fatal("ticket bytes were case-normalized in the rejection marker")
	}
}

func TestCachedTicketCookieListUsesProviderName(t *testing.T) {
	c := CachedTicket{Ticket: "T"}
	if got := c.cookieList(CookieNameFor("pbs")); got[0].Name != "PBSAuthCookie" {
		t.Errorf("pbs cookie = %q", got[0].Name)
	}
	if got := c.cookieList(CookieNameFor("pve")); got[0].Name != "PVEAuthCookie" {
		t.Errorf("pve cookie = %q", got[0].Name)
	}
}
