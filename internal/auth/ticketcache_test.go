package auth

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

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

	// A replacement occupies the same route slot but has its own marker identity.
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T2"})
	if got, ok := cache.Load(); !ok || got.Ticket != "T2" {
		t.Fatalf("saving T2 after rejecting T1 must leave T2 loadable: %+v, %t", got, ok)
	}
	cache.Save(CachedTicket{User: "u@pam", Ticket: "T1"})
	if _, ok := cache.Load(); ok {
		t.Fatal("the exact rejected ticket became loadable after a later save")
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
