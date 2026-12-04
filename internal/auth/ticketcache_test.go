package auth

import (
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
	if keyA == keyB || !strings.HasPrefix(keyA, "ticket-headers:v2:") || len(strings.TrimPrefix(keyA, "ticket-headers:v2:")) != 64 {
		t.Errorf("route-specific keys = %q and %q", keyA, keyB)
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

func TestCachedTicketCookieListUsesProviderName(t *testing.T) {
	c := CachedTicket{Ticket: "T"}
	if got := c.cookieList(CookieNameFor("pbs")); got[0].Name != "PBSAuthCookie" {
		t.Errorf("pbs cookie = %q", got[0].Name)
	}
	if got := c.cookieList(CookieNameFor("pve")); got[0].Name != "PVEAuthCookie" {
		t.Errorf("pve cookie = %q", got[0].Name)
	}
}
