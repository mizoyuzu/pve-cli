package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

// renewServer issues "PVE:t<N>" tickets. Renewals (password = a ticket) get
// renewStatus when it is non-zero.
type renewServer struct {
	mu          sync.Mutex
	renewStatus int
	passwords   []string
	n           int
}

type synchronizedTicketCache struct {
	mu       sync.Mutex
	ticket   CachedTicket
	has      bool
	rejected map[string]struct{}
}

type failingContextTicketCache struct {
	err    error
	ticket CachedTicket
	has    bool
}

func (c *failingContextTicketCache) Load() (CachedTicket, bool) { return c.ticket, c.has }
func (*failingContextTicketCache) Save(CachedTicket)            {}
func (*failingContextTicketCache) Delete()                      {}
func (c *failingContextTicketCache) SaveContext(context.Context, CachedTicket) error {
	return &TicketCacheLockError{err: c.err}
}

func (c *synchronizedTicketCache) Load() (CachedTicket, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.has {
		return CachedTicket{}, false
	}
	if _, rejected := c.rejected[c.ticket.Ticket]; rejected {
		return CachedTicket{}, false
	}
	return c.ticket, true
}

func (c *synchronizedTicketCache) Save(ticket CachedTicket) {
	c.mu.Lock()
	c.ticket, c.has = ticket, true
	c.mu.Unlock()
}

func (c *synchronizedTicketCache) Delete() {
	c.mu.Lock()
	c.ticket, c.has = CachedTicket{}, false
	c.mu.Unlock()
}

func (c *synchronizedTicketCache) Reject(ticket string) {
	c.mu.Lock()
	if c.rejected == nil {
		c.rejected = make(map[string]struct{})
	}
	c.rejected[ticket] = struct{}{}
	c.mu.Unlock()
}

func (s *renewServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/access/ticket", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		pw := r.PostForm.Get("password")
		s.mu.Lock()
		defer s.mu.Unlock()
		s.passwords = append(s.passwords, pw)
		if pw != tfaPassword && s.renewStatus != 0 {
			http.Error(w, "renewal failed", s.renewStatus)
			return
		}
		s.n++
		w.Write([]byte(`{"data":{"ticket":"PVE:t` + string(rune('0'+s.n)) + `","CSRFPreventionToken":"c"}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (s *renewServer) setRenewStatus(status int) {
	s.mu.Lock()
	s.renewStatus = status
	s.mu.Unlock()
}

func (s *renewServer) passwordSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.passwords...)
}

func cookieValue(t *testing.T, tp *TicketProvider) string {
	t.Helper()
	req, err := applyGet(t, tp)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	c, err := req.Cookie("PVEAuthCookie")
	if err != nil {
		t.Fatalf("no auth cookie: %v", err)
	}
	return c.Value
}

func TestTicketProviderPropagatesTicketCacheLockFailure(t *testing.T) {
	tp := &TicketProvider{
		user:   tfaUser,
		ticket: "PVE:verified",
		csrf:   "csrf",
		issued: time.Now(),
		Cache:  &failingContextTicketCache{err: context.DeadlineExceeded},
	}
	err := tp.save(context.Background())
	var persistenceErr *ticketCachePersistenceError
	if !errors.As(err, &persistenceErr) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ticket save error = %v, want propagated bounded cache-lock failure", err)
	}
}

func TestTicketRenewalCacheLockFailureKeepsRenewedRequestAuthenticated(t *testing.T) {
	for _, mode := range []string{"in-memory", "cached"} {
		t.Run(mode, func(t *testing.T) {
			s := &renewServer{}
			srv := s.start(t)
			cache := &failingContextTicketCache{err: context.DeadlineExceeded}
			tp, err := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			issued := time.Now().Add(-70 * time.Minute)
			password := "PVE:in-memory"
			if mode == "in-memory" {
				tp.cookies = []*http.Cookie{{Name: "PVEAuthCookie", Value: password}}
				tp.csrf = "old-csrf"
				tp.ticket = password
				tp.issued = issued
				tp.tfaChain = true
			} else {
				password = "PVE:cached"
				cache.ticket = CachedTicket{
					User: tfaUser, Ticket: password, CSRF: "old-csrf", Issued: issued,
					Cookies: []CachedCookie{{Name: "PVEAuthCookie", Value: password}},
				}
				cache.has = true
			}
			tp.Cache = cache

			req, err := http.NewRequest(http.MethodPut, "http://example.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := tp.Apply(req, true); err != nil {
				t.Fatalf("Apply after successful renewal: %v", err)
			}
			cookie, err := req.Cookie("PVEAuthCookie")
			if err != nil || cookie.Value != "PVE:t1" {
				t.Errorf("renewed auth cookie = %v, %v; want PVE:t1", cookie, err)
			}
			if got := req.Header.Get("CSRFPreventionToken"); got != "c" {
				t.Errorf("renewed CSRF token = %q, want c", got)
			}
			passwords := s.passwordSnapshot()
			if len(passwords) != 1 || passwords[0] != password {
				t.Errorf("renewal/password requests = %q, want only renewal with %q", passwords, password)
			}
		})
	}
}

// A 5xx while renewing an in-memory ticket keeps the still-valid ticket (no
// password/TFA fallback); an auth rejection of the renewal does fall back.
func TestTicketRenewal5xxKeepsTicket(t *testing.T) {
	s := &renewServer{}
	srv := s.start(t)
	tp, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	clk := &fakeClock{t: time.Now()}
	tp.now = clk.now
	if got := cookieValue(t, tp); got != "PVE:t1" {
		t.Fatalf("first ticket = %q", got)
	}

	s.setRenewStatus(http.StatusServiceUnavailable)
	clk.advance(61 * time.Minute)
	if got := cookieValue(t, tp); got != "PVE:t1" {
		t.Errorf("after a 503 renewal the old ticket must be kept, got %q", got)
	}
	passwords := s.passwordSnapshot()
	if len(passwords) != 2 {
		t.Fatalf("password attempts after the transient renewal = %q, want initial login and one renewal", passwords)
	}
	if last := passwords[len(passwords)-1]; last != "PVE:t1" {
		t.Errorf("want a renewal attempt with the ticket, last password %q", last)
	}
	for _, pw := range passwords[1:] {
		if pw == tfaPassword {
			t.Fatal("a transient renewal failure must not fall back to a password login")
		}
	}

	s.setRenewStatus(http.StatusUnauthorized)
	clk.advance(time.Minute)
	if got := cookieValue(t, tp); got != "PVE:t2" {
		t.Errorf("a rejected renewal must fall back to a password login, got %q", got)
	}
	passwords = s.passwordSnapshot()
	if len(passwords) != 4 {
		t.Fatalf("password attempts after rejected renewal = %q, want initial, renewal, rejected renewal, fallback", passwords)
	}
	if last := passwords[len(passwords)-1]; last != tfaPassword {
		t.Errorf("last password = %q, want the account password", last)
	}
}

// The same for a persisted ticket that needs renewing on load: a 5xx adopts
// the still-valid cached ticket instead of asking for password + TFA.
func TestTicketCachedRenewal5xxAdoptsCachedTicket(t *testing.T) {
	s := &renewServer{renewStatus: http.StatusBadGateway}
	srv := s.start(t)
	tp, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	tp.Cache = &memCache{ok: true, c: CachedTicket{User: tfaUser, Ticket: "PVE:cached", Issued: time.Now().Add(-70 * time.Minute)}}
	if got := cookieValue(t, tp); got != "PVE:cached" {
		t.Errorf("want the cached ticket adopted after a 502 renewal, got %q", got)
	}
	if passwords := s.passwordSnapshot(); len(passwords) != 1 || passwords[0] != "PVE:cached" {
		t.Errorf("want exactly one renewal attempt, got %q", passwords)
	}
}

func TestTicketCachedRenewalPermissionFallsBackWithoutRejectionMarker(t *testing.T) {
	s := &renewServer{renewStatus: http.StatusForbidden}
	srv := s.start(t)
	cache := &memCache{ok: true, c: CachedTicket{
		User: tfaUser, Ticket: "PVE:cached", Issued: time.Now().Add(-70 * time.Minute),
	}}
	tp, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	tp.Cache = cache

	if got := cookieValue(t, tp); got != "PVE:t1" {
		t.Fatalf("permission failure should retain the current-request password fallback, got %q", got)
	}
	if passwords := s.passwordSnapshot(); len(passwords) != 2 || passwords[0] != "PVE:cached" || passwords[1] != tfaPassword {
		t.Errorf("renewal/fallback requests = %q, want cached ticket then password", passwords)
	}
	if cache.rejected["PVE:cached"] {
		t.Error("unqualified 403 persisted a rejected-ticket marker")
	}
}

func TestTicketCachedRenewal401FallsBackWithoutPersistingRejection(t *testing.T) {
	s := &renewServer{renewStatus: http.StatusUnauthorized}
	srv := s.start(t)
	cache := &memCache{ok: true, c: CachedTicket{
		User: tfaUser, Ticket: "PVE:cached", Issued: time.Now().Add(-70 * time.Minute),
	}}
	first, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	first.Cache = cache
	if got := cookieValue(t, first); got != "PVE:t1" {
		t.Fatalf("401 renewal fallback ticket = %q, want password-login ticket", got)
	}
	if cache.rejected["PVE:cached"] {
		t.Fatal("generic renewal 401 persisted a rejected-ticket marker")
	}
	if _, ok := cache.Load(); !ok {
		t.Fatal("generic renewal 401 made the cached ticket unloadable")
	}

	second, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	second.Cache = cache
	if got := cookieValue(t, second); got != "PVE:t2" {
		t.Fatalf("later provider fallback ticket = %q, want PVE:t2", got)
	}
	if passwords := s.passwordSnapshot(); len(passwords) != 4 || passwords[0] != "PVE:cached" || passwords[1] != tfaPassword || passwords[2] != "PVE:cached" || passwords[3] != tfaPassword {
		t.Errorf("generic 401 requests = %q; want ticket/password fallback on both providers", passwords)
	}
}

// After Invalidate the provider never reloads the rejected ticket. A separate
// marker lets other processes skip it without touching a concurrent replacement.
func TestTicketInvalidateBypassesCacheWithoutDeleting(t *testing.T) {
	s := &renewServer{}
	srv := s.start(t)
	tp, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	cache := &memCache{ok: true, c: CachedTicket{User: tfaUser, Ticket: "PVE:stale", Issued: time.Now()}}
	tp.Cache = cache
	if got := cookieValue(t, tp); got != "PVE:stale" {
		t.Fatalf("want the cached ticket adopted first, got %q", got)
	}
	if !tp.Invalidate() {
		t.Fatal("Invalidate() = false for a cache-adopted ticket")
	}
	if !cache.ok || cache.c.Ticket != "PVE:stale" || cache.deletes != 0 {
		t.Fatalf("invalidation changed the shared cache entry: %+v", cache)
	}
	if got := cookieValue(t, tp); got != "PVE:t1" {
		t.Errorf("re-login must not reload the rejected cached ticket, got %q", got)
	}
}

func TestTicketInvalidateRetiresPersistedTicketAcrossProviders(t *testing.T) {
	useTicketCacheTestLockDir(t)
	keyring.MockInit()
	s := &renewServer{}
	srv := s.start(t)
	cache := NewKeyringTicketCache("svc", "pve", srv.URL, tfaUser)
	cache.Save(CachedTicket{User: tfaUser, Ticket: "PVE:stale", Issued: time.Now()})

	first, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	first.Cache = cache
	if got := cookieValue(t, first); got != "PVE:stale" {
		t.Fatalf("first provider loaded %q, want stale ticket", got)
	}
	if !first.Invalidate() {
		t.Fatal("Invalidate() = false for the persisted ticket")
	}

	second, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	second.Cache = NewKeyringTicketCache("svc", "pve", srv.URL, tfaUser)
	if got := cookieValue(t, second); got != "PVE:t1" {
		t.Fatalf("a later provider did not fall back from the rejected ticket: %q", got)
	}
	if passwords := s.passwordSnapshot(); len(passwords) != 1 || passwords[0] != tfaPassword {
		t.Errorf("later provider retried the persisted ticket instead of password login: %q", passwords)
	}
	if _, ok := cache.Load(); ok {
		t.Fatal("rejected persisted ticket remained loadable by a later provider")
	}
}

func TestTicketInvalidateDoesNotRejectConcurrentReplacement(t *testing.T) {
	s := &renewServer{}
	srv := s.start(t)
	cache := &synchronizedTicketCache{
		ticket: CachedTicket{User: tfaUser, Ticket: "PVE:T1", Issued: time.Now()},
		has:    true,
	}
	tp, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	tp.Cache = cache
	if got := cookieValue(t, tp); got != "PVE:T1" {
		t.Fatalf("provider loaded %q, want T1", got)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var invalidated bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		invalidated = tp.Invalidate()
	}()
	go func() {
		defer wg.Done()
		<-start
		cache.Save(CachedTicket{User: tfaUser, Ticket: "PVE:T2", Issued: time.Now()})
	}()
	close(start)
	wg.Wait()
	if !invalidated {
		t.Fatal("Invalidate() = false for cache-adopted T1")
	}
	if got, ok := cache.Load(); !ok || got.Ticket != "PVE:T2" {
		t.Fatalf("concurrent T2 replacement was rejected with T1: %+v, %t", got, ok)
	}
}

// A successful request verifies the adopted ticket: a later 401 no longer
// invalidates it. An unverified cached ticket is rejected by exact identity,
// not removed with a racy Load-then-Delete sequence.
func TestTicketVerifiedAndInvalidateLeavesCache(t *testing.T) {
	s := &renewServer{}
	srv := s.start(t)

	tp, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	cache := &memCache{ok: true, c: CachedTicket{User: tfaUser, Ticket: "PVE:good", Issued: time.Now()}}
	tp.Cache = cache
	cookieValue(t, tp)
	tp.Verified()
	if tp.Invalidate() {
		t.Error("Invalidate() must be false once a request succeeded with the ticket")
	}
	if !cache.ok || cache.deletes != 0 {
		t.Errorf("a verified ticket's cache entry must be kept: %+v", cache)
	}

	tp2, _ := NewTicket(srv.URL, tfaUser, tfaPassword, srv.Client())
	cache2 := &memCache{ok: true, c: CachedTicket{User: tfaUser, Ticket: "PVE:old", Issued: time.Now()}}
	tp2.Cache = cache2
	cookieValue(t, tp2)
	cache2.c.Ticket = "PVE:newer-from-another-process"
	if !tp2.Invalidate() {
		t.Fatal("Invalidate() = false for an unverified cache-adopted ticket")
	}
	if !cache2.ok || cache2.c.Ticket != "PVE:newer-from-another-process" || cache2.deletes != 0 || !cache2.rejected["PVE:old"] {
		t.Errorf("invalidation must leave a newer shared cache entry untouched: %+v", cache2)
	}
}
