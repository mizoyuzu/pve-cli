package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/ciroiriarte/pve-cli/internal/auth"
	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/ciroiriarte/pve-cli/internal/transport"
)

const (
	totpUser   = "ops@pve"
	totpPW     = "pw-Zq81"
	totpCode   = "246810"
	totpTicket = "PVE:ops@pve:6560A2B1::full"
)

// totpServer emulates PVE's TFA login and a /version endpoint that only
// accepts the full (TFA-confirmed) ticket.
type totpServer struct {
	*httptest.Server
	mu      sync.Mutex
	logins  []string // "password" | "challenge" | "renew"
	headers []string
}

func newTOTPServer(t *testing.T) *totpServer {
	return newTOTPServerWithTLS(t, false)
}

func newTOTPTLSServer(t *testing.T) *totpServer {
	return newTOTPServerWithTLS(t, true)
}

func newTOTPServerWithTLS(t *testing.T, useTLS bool) *totpServer {
	t.Helper()
	ts := &totpServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/access/ticket", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f := r.PostForm
		ts.mu.Lock()
		defer ts.mu.Unlock()
		ts.headers = append(ts.headers, r.Header.Get("X-Login-Route"))
		full := `{"data":{"username":"ops@pve","ticket":"` + totpTicket + `","CSRFPreventionToken":"c"}}`
		switch {
		case f.Get("username") != totpUser:
			http.Error(w, "authentication failure", http.StatusUnauthorized)
		case f.Get("tfa-challenge") != "":
			ts.logins = append(ts.logins, "challenge")
			if f.Get("password") != "totp:"+totpCode {
				http.Error(w, "authentication failure", http.StatusUnauthorized)
				return
			}
			w.Write([]byte(full))
		case f.Get("password") == totpTicket:
			ts.logins = append(ts.logins, "renew")
			w.Write([]byte(full))
		case f.Get("password") == totpPW:
			ts.logins = append(ts.logins, "password")
			w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:!tfa!x:6560A2B1::s","NeedTFA":1}}`))
		default:
			http.Error(w, "authentication failure", http.StatusUnauthorized)
		}
	})
	mux.HandleFunc("/api2/json/version", func(w http.ResponseWriter, r *http.Request) {
		ts.mu.Lock()
		ts.headers = append(ts.headers, r.Header.Get("X-Login-Route"))
		ts.mu.Unlock()
		if c, err := r.Cookie("PVEAuthCookie"); err != nil || c.Value != totpTicket {
			http.Error(w, "authentication failure", http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"data":{"version":"9.1.6","release":"9.1","repoid":"abc"}}`))
	})
	if useTLS {
		ts.Server = httptest.NewTLSServer(mux)
	} else {
		ts.Server = httptest.NewServer(mux)
	}
	t.Cleanup(ts.Close)
	return ts
}

type testHeaderRoundTripper struct {
	base    http.RoundTripper
	headers http.Header
}

func (rt testHeaderRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header = req.Header.Clone()
	for name, values := range rt.headers {
		for i, value := range values {
			if i == 0 {
				clone.Header.Set(name, value)
			} else {
				clone.Header.Add(name, value)
			}
		}
	}
	return rt.base.RoundTrip(clone)
}

func (ts *totpServer) loginLog() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return strings.Join(ts.logins, ",")
}

// noTTY makes the two-factor prompt unavailable (non-interactive run).
func noTTY(t *testing.T) {
	t.Helper()
	old := otpPrompter
	otpPrompter = func(string) func() (string, error) { return nil }
	t.Cleanup(func() { otpPrompter = old })
}

func totpEnv(t *testing.T) {
	t.Helper()
	keyring.MockInit()
	t.Setenv("PVE_CLI_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("PVE_CLI_OTP", "")
	t.Setenv("PC_TEST_TOTP_PW", totpPW)
}

func totpLogin(ts *totpServer, extra ...string) []string {
	return append([]string{"auth", "login", ts.URL, "--user", totpUser,
		"--password-ref", "env:PC_TEST_TOTP_PW", "--profile", "tfa"}, extra...)
}

// --otp completes the challenge at login, caches the TFA ticket, and later
// commands reuse it without a code or a new login.
func TestAuthLoginOTPFlagCachesTicket(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	ts := newTOTPServer(t)

	var err error
	stderr := captureStderr(t, func() { _, err = runCLI(t, totpLogin(ts, "--otp", totpCode)...) })
	if err != nil {
		t.Fatalf("auth login --otp: %v", err)
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Errorf("logins = %q, want password,challenge", got)
	}
	if !strings.Contains(stderr, "two-factor login OK") {
		t.Errorf("stderr should confirm the TFA login: %q", stderr)
	}
	if strings.Contains(stderr, totpCode) || strings.Contains(stderr, totpPW) {
		t.Errorf("stderr leaks the code or password: %q", stderr)
	}
	c, ok := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser).Load()
	if !ok || c.Ticket != totpTicket {
		t.Fatalf("TFA ticket not cached in the keyring: %+v", c)
	}

	out, err := runCLI(t, "raw", "version")
	if err != nil {
		t.Fatalf("raw version with the cached ticket: %v", err)
	}
	if !strings.Contains(out, "9.1.6") {
		t.Errorf("unexpected output: %q", out)
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Errorf("a fresh cached ticket should be reused without logging in; logins = %q", got)
	}

	// test-auth reports the cached two-factor ticket.
	out, err = runCLI(t, "config", "test-auth")
	if err != nil {
		t.Fatalf("test-auth: %v", err)
	}
	if !strings.Contains(out, "tfa:        cached two-factor ticket") {
		t.Errorf("test-auth should report the cached TFA ticket:\n%s", out)
	}
}

func TestTicketLoginAndRuntimeCarryCustomHeaders(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "\nX-Login-Route: proxy-front\n")
	ts := newTOTPServer(t)
	if _, err := runCLI(t, totpLogin(ts, "--otp", totpCode)...); err != nil {
		t.Fatalf("auth login: %v", err)
	}
	if _, err := runCLI(t, "config", "test-auth"); err != nil {
		t.Fatalf("config test-auth: %v", err)
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	if len(ts.headers) < 3 {
		t.Fatalf("saw %d requests with custom header; want two ticket-login requests and a runtime API request: %v", len(ts.headers), ts.headers)
	}
	for i, got := range ts.headers {
		if got != "proxy-front" {
			t.Errorf("request %d custom header = %q, want proxy-front", i+1, got)
		}
	}
}

func TestAuthLoginChangedServerSkipsAndClearsSavedHeaders(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	ts := newTOTPServer(t)
	path := config.DefaultPath()
	if err := config.Save(path, &config.File{
		CurrentContext: "tfa",
		Contexts:       map[string]config.Context{"tfa": {Profile: "tfa"}},
		Profiles: map[string]config.Profile{
			"tfa": {
				Provider: "pve", Server: "https://old.example:8006",
				Auth:    config.AuthConfig{Type: "ticket", User: totpUser},
				Headers: config.Headers{"X-Login-Route": "old-server-only"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var err error
	stderr := captureStderr(t, func() {
		_, err = runCLI(t, totpLogin(ts, "--otp", totpCode, "--fingerprint", "sha256:"+strings.Repeat("ab", 32))...)
	})
	if err != nil {
		t.Fatalf("auth login with changed server: %v", err)
	}
	for _, want := range []string{"saved headers", "were not sent", "pc config header set"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr warning %q does not contain %q", stderr, want)
		}
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Fatalf("ticket login requests = %q, want password,challenge", got)
	}
	ts.mu.Lock()
	for i, got := range ts.headers {
		if got != "" {
			t.Errorf("ticket request %d carried old-server header %q", i+1, got)
		}
	}
	ts.mu.Unlock()
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Profiles["tfa"].Headers) != 0 {
		t.Errorf("old-server headers were persisted on new profile: %#v", f.Profiles["tfa"].Headers)
	}
}

func TestAuthLoginProviderOverrideSkipsHeadersFromDifferentProviderEndpoint(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	path := config.DefaultPath()
	if err := config.Save(path, &config.File{
		CurrentContext: "tfa",
		Contexts:       map[string]config.Context{"tfa": {Profile: "tfa"}},
		Profiles: map[string]config.Profile{
			"tfa": {
				Provider: "pbs", Server: "https://same.example",
				Auth:    config.AuthConfig{Type: "ticket", User: totpUser},
				Headers: config.Headers{"X-Login-Route": "pbs-gateway"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var err error
	stderr := captureStderr(t, func() {
		_, err = runCLI(t, "auth", "login", "https://same.example", "--provider", "pve",
			"--user", totpUser, "--password-ref", "env:PC_TEST_TOTP_PW", "--profile", "tfa",
			"--fingerprint", "sha256:"+strings.Repeat("ab", 32))
	})
	if err != nil {
		t.Fatalf("auth login with provider override: %v", err)
	}
	if !strings.Contains(stderr, "saved headers") || !strings.Contains(stderr, "were not sent") {
		t.Errorf("expected a provider-endpoint header warning, got %q", stderr)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["tfa"].Provider; got != "pve" {
		t.Errorf("saved provider = %q, want pve", got)
	}
	if got := f.Profiles["tfa"].Headers; len(got) != 0 {
		t.Errorf("PBS headers were retained for the PVE endpoint: %#v", got)
	}
}

func TestAuthLoginProviderOverrideVerifiesWithoutDifferentProviderHeaders(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	ts := newTOTPTLSServer(t)
	const savedPBSURL = "https://same.example"
	if config.SameServerFor("pbs", savedPBSURL, "pve", savedPBSURL) {
		t.Fatal("portless PBS and PVE URLs must differ because their default ports differ")
	}
	serverCert := ts.TLS.Certificates[0].Certificate[0]
	certHash := sha256.Sum256(serverCert)
	fingerprint := "sha256:" + hex.EncodeToString(certHash[:])
	originalHTTPClientFactory := newTicketVerificationHTTPClient
	var dialMu sync.Mutex
	var dialedAddresses []string
	newTicketVerificationHTTPClient = func(tlsConfig transport.TLSConfig, timeout time.Duration, headers ...http.Header) (*http.Client, error) {
		client, err := originalHTTPClientFactory(tlsConfig, timeout)
		if err != nil {
			return nil, err
		}
		base, ok := client.Transport.(*http.Transport)
		if !ok {
			return nil, fmt.Errorf("ticket verification test transport has unexpected type %T", client.Transport)
		}
		routed := base.Clone()
		routed.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			dialMu.Lock()
			dialedAddresses = append(dialedAddresses, address)
			dialMu.Unlock()
			if address != "same.example:443" {
				return nil, fmt.Errorf("ticket verification dial target = %q, want same.example:443", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
		}
		if len(headers) > 0 && len(headers[0]) > 0 {
			client.Transport = testHeaderRoundTripper{base: routed, headers: headers[0]}
		} else {
			client.Transport = routed
		}
		return client, nil
	}
	t.Cleanup(func() { newTicketVerificationHTTPClient = originalHTTPClientFactory })
	path := config.DefaultPath()
	if err := config.Save(path, &config.File{
		CurrentContext: "tfa",
		Contexts:       map[string]config.Context{"tfa": {Profile: "tfa"}},
		Profiles: map[string]config.Profile{
			"tfa": {
				Provider: "pbs", Server: savedPBSURL,
				Auth:    config.AuthConfig{Type: "ticket", User: totpUser},
				Headers: config.Headers{"X-Login-Route": "pbs-gateway"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var loginErr error
	stderr := captureStderr(t, func() {
		_, loginErr = runCLI(t, "auth", "login", savedPBSURL, "--provider", "pve",
			"--user", totpUser, "--password-ref", "env:PC_TEST_TOTP_PW", "--profile", "tfa",
			"--otp", totpCode, "--fingerprint", fingerprint)
	})
	if loginErr != nil {
		t.Fatalf("verified auth login with provider override: %v", loginErr)
	}
	if !strings.Contains(stderr, "saved headers") || !strings.Contains(stderr, "were not sent") {
		t.Errorf("expected a provider-endpoint header warning, got %q", stderr)
	}
	if !strings.Contains(stderr, "effective server") || !strings.Contains(stderr, savedPBSURL) {
		t.Errorf("warning did not use the shared wording/endpoints: %q", stderr)
	}
	dialMu.Lock()
	gotDialedAddresses := append([]string(nil), dialedAddresses...)
	dialMu.Unlock()
	if len(gotDialedAddresses) == 0 {
		t.Fatal("ticket verification did not dial the portless PVE endpoint")
	}
	for _, address := range gotDialedAddresses {
		if address != "same.example:443" {
			t.Errorf("ticket verification dialed %q, want the PVE default port same.example:443", address)
		}
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Fatalf("ticket login requests = %q, want password,challenge", got)
	}
	ts.mu.Lock()
	if len(ts.headers) != 2 {
		t.Errorf("ticket requests carried headers %v; want exactly two requests", ts.headers)
	}
	for i, got := range ts.headers {
		if got != "" {
			t.Errorf("ticket request %d carried PBS header %q", i+1, got)
		}
	}
	ts.mu.Unlock()
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["tfa"].Provider; got != "pve" {
		t.Errorf("saved provider = %q, want pve", got)
	}
	if got := f.Profiles["tfa"].Headers; len(got) != 0 {
		t.Errorf("PBS headers were retained for the PVE endpoint: %#v", got)
	}
}

func TestAuthLoginTicketCacheIsScopedToEffectiveHeaderRoute(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	ts := newTOTPServer(t)
	path := config.DefaultPath()
	if err := config.Save(path, &config.File{
		CurrentContext: "tfa",
		Contexts:       map[string]config.Context{"tfa": {Profile: "tfa"}},
		Profiles: map[string]config.Profile{
			"tfa": {
				Provider: "pve", Server: ts.URL,
				Auth:    config.AuthConfig{Type: "ticket", User: totpUser},
				Headers: config.Headers{"X-Login-Route": "route-a"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, totpLogin(ts, "--otp", totpCode, "--fingerprint", "sha256:"+strings.Repeat("ab", 32))...); err != nil {
		t.Fatalf("auth login with route A: %v", err)
	}
	routeA := config.Headers{"X-Login-Route": "route-a"}
	fingerprintA := config.HeadersFingerprint(routeA)
	if _, ok := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser, fingerprintA).Load(); !ok {
		t.Fatal("auth login did not cache a ticket for route A")
	}

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.Profiles["tfa"]
	profile.Headers = config.Headers{"X-Login-Route": "route-b"}
	f.Profiles["tfa"] = profile
	if err := config.Save(path, f); err != nil {
		t.Fatal(err)
	}

	_, err = runCLI(t, "raw", "version")
	if err == nil || !strings.Contains(err.Error(), "no valid ticket is cached") {
		t.Fatalf("route B should not reuse route A's ticket; error = %v", err)
	}
	if got := ts.loginLog(); got != "password,challenge,password" {
		t.Errorf("login sequence = %q, want fresh route-B password attempt", got)
	}
	fingerprintB := config.HeadersFingerprint(config.Headers{"X-Login-Route": "route-b"})
	if _, ok := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser, fingerprintB).Load(); ok {
		t.Error("a failed route-B login must not create a route-B cached ticket")
	}
}

func TestAuthLoginRestoresPreviousCredentialWhenConfigSaveFails(t *testing.T) {
	keyring.MockInit()
	noTTY(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	probePath := filepath.Join(dir, "write-probe")
	probe, probeErr := os.Create(probePath)
	if probeErr == nil {
		_ = probe.Close()
		_ = os.Remove(probePath)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("restore temp directory permissions after write probe: %v", err)
	}
	if probeErr == nil {
		t.Skip("directory mode 0500 still permits writes (likely root or ACL permissions); cannot test config-save rollback")
	}
	if !os.IsPermission(probeErr) {
		t.Fatalf("write probe failed for a reason other than permissions: %v", probeErr)
	}
	path := filepath.Join(dir, "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", path)
	t.Setenv("PVE_CLI_OTP", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PC_TEST_TOTP_PW", totpPW)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := keyring.Set(keyringService, "lab", "old-password"); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/access/ticket", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch {
		case r.PostForm.Get("password") == totpPW:
			_, _ = w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:!tfa!challenge:6560A2B1::s","NeedTFA":1}}`))
		case r.PostForm.Get("tfa-challenge") != "" && r.PostForm.Get("password") == "totp:"+totpCode:
			if err := os.Chmod(dir, 0o500); err != nil {
				http.Error(w, "chmod config directory", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:ops@pve:6560A2B1::full","CSRFPreventionToken":"c"}}`))
		default:
			http.Error(w, "authentication failure", http.StatusUnauthorized)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	if err := config.Save(path, &config.File{Profiles: map[string]config.Profile{
		"lab": {
			Provider: "pve", Server: "https://old.example:8006",
			Auth: config.AuthConfig{Type: "ticket", User: totpUser, SecretRef: "keyring://pve-cli/lab"},
		},
	}}); err != nil {
		t.Fatal(err)
	}

	_, err := runCLI(t, "auth", "login", ts.URL, "--user", totpUser, "--password-ref", "env:PC_TEST_TOTP_PW",
		"--otp", totpCode, "--profile", "lab", "--fingerprint", "sha256:"+strings.Repeat("ab", 32))
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("auth login should fail when config cannot be saved, got %v", err)
	}
	if chmodErr := os.Chmod(dir, 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if got, getErr := keyring.Get(keyringService, "lab"); getErr != nil || got != "old-password" {
		t.Errorf("keyring credential after failed save = %q, %v; want old-password", got, getErr)
	}
	if _, getErr := keyring.Get(keyringCredentialService, "lab:1"); getErr == nil {
		t.Error("failed config save left the staged generated credential in the keyring")
	}
	f, loadErr := config.Load(path)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if got := f.Profiles["lab"].Server; got != "https://old.example:8006" {
		t.Errorf("failed save changed the old profile server to %q", got)
	}
	if got := f.Profiles["lab"].Auth.SecretRef; got != "keyring://pve-cli/lab" {
		t.Errorf("failed save changed the old profile secret_ref to %q, want the previous keyring entry", got)
	}
}

func TestAuthLoginPreservesOrBindsSavedHeaderEndpoint(t *testing.T) {
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	for _, tc := range []struct {
		name            string
		headerEndpoint  string
		wantEndpointSet bool
	}{
		{name: "matching binding", headerEndpoint: "https://PVE.example:443/", wantEndpointSet: true},
		{name: "legacy headers", wantEndpointSet: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyring.MockInit()
			path := withTempConfig(t)
			const server = "https://pve.example"
			if err := config.Save(path, &config.File{Profiles: map[string]config.Profile{
				"lab": {
					Provider: "pve", Server: server,
					Auth:    config.AuthConfig{Type: "token", TokenID: "old@pam!token"},
					Headers: config.Headers{"X-Route": "gateway"}, HeadersServer: tc.headerEndpoint,
				},
			}}); err != nil {
				t.Fatal(err)
			}

			if _, err := runCLI(t, "auth", "login", server, "--token-id", "new@pam!token", "--token-secret", "new-secret",
				"--profile", "lab", "--fingerprint", "sha256:"+strings.Repeat("ab", 32)); err != nil {
				t.Fatalf("auth login: %v", err)
			}
			f, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			profile := f.Profiles["lab"]
			if got := profile.Headers["X-Route"]; got != "gateway" {
				t.Errorf("saved header = %q, want gateway", got)
			}
			if tc.wantEndpointSet && profile.HeadersServer == "" {
				t.Fatal("auth login left saved headers without an endpoint binding")
			}
			if tc.headerEndpoint != "" && profile.HeadersServer != tc.headerEndpoint {
				t.Errorf("matching header binding changed to %q, want preserved %q", profile.HeadersServer, tc.headerEndpoint)
			}
			if tc.headerEndpoint == "" {
				want, ok := config.NormalizeEndpoint("pve", server)
				if !ok || profile.HeadersServer != want {
					t.Errorf("legacy headers rebound to %q, want normalized endpoint %q", profile.HeadersServer, want)
				}
			}
		})
	}
}

func TestAuthLoginReloadsHeadersBeforeSaving(t *testing.T) {
	for _, tc := range []struct {
		name          string
		removeHeader  bool
		rebindSkipped bool
		wantRouteWarn bool
	}{
		{name: "changed route warns", removeHeader: true, wantRouteWarn: true},
		{name: "unchanged route is quiet"},
		{name: "rebound skipped route warns", rebindSkipped: true, wantRouteWarn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			totpEnv(t)
			noTTY(t)
			t.Setenv("PVE_CLI_HEADERS", "")
			entered, release := make(chan struct{}), make(chan struct{})
			var mu sync.Mutex
			requests := 0
			var gotHeaders []string
			mux := http.NewServeMux()
			mux.HandleFunc("/api2/json/access/ticket", func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests++
				request := requests
				gotHeaders = append(gotHeaders, r.Header.Get("X-Login-Route"))
				mu.Unlock()
				if request == 1 {
					close(entered)
					<-release
					_, _ = w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:!tfa!challenge:6560A2B1::s","NeedTFA":1}}`))
					return
				}
				_, _ = w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:ops@pve:6560A2B1::full","CSRFPreventionToken":"c"}}`))
			})
			ts := httptest.NewServer(mux)
			var releaseOnce sync.Once
			releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
			path := config.DefaultPath()
			headersServer := ""
			if tc.rebindSkipped {
				headersServer = "https://other-gateway.example:8006"
			}
			if err := config.Save(path, &config.File{
				CurrentContext: "tfa",
				Contexts:       map[string]config.Context{"tfa": {Profile: "tfa"}},
				Profiles: map[string]config.Profile{
					"tfa": {
						Provider: "pve", Server: ts.URL,
						Auth:          config.AuthConfig{Type: "ticket", User: totpUser},
						Headers:       config.Headers{"X-Login-Route": "remove-me"},
						HeadersServer: headersServer,
					},
				},
			}); err != nil {
				t.Fatal(err)
			}

			type loginResult struct {
				err    error
				stderr string
			}
			// Closing done publishes result and lets both the normal path and cleanup
			// wait without consuming a result channel more than once.
			done := make(chan struct{})
			var result loginResult
			waitForLogin := func() bool {
				select {
				case <-done:
					return true
				case <-time.After(5 * time.Second):
					return false
				}
			}
			t.Cleanup(func() {
				releaseHandler()
				ts.Close()
				if !waitForLogin() {
					t.Error("auth login goroutine did not finish within 5 seconds")
				}
			})
			go func() {
				var loginErr error
				stderr := captureStderr(t, func() {
					_, loginErr = runCLI(t, "auth", "login", ts.URL, "--user", totpUser,
						"--password-ref", "env:PC_TEST_TOTP_PW", "--profile", "tfa", "--otp", totpCode,
						"--fingerprint", "sha256:"+strings.Repeat("ab", 32))
				})
				result = loginResult{err: loginErr, stderr: stderr}
				close(done)
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("ticket verification did not reach the server")
			}
			if tc.removeHeader || tc.rebindSkipped {
				f, err := config.Load(path)
				if err != nil {
					t.Fatal(err)
				}
				profile := f.Profiles["tfa"]
				if tc.removeHeader {
					delete(profile.Headers, "X-Login-Route")
				}
				if tc.rebindSkipped {
					profile.HeadersServer = normalizedHeaderEndpoint("pve", ts.URL)
				}
				f.Profiles["tfa"] = profile
				if err := config.Save(path, f); err != nil {
					t.Fatal(err)
				}
			}
			releaseHandler()
			if !waitForLogin() {
				t.Fatal("auth login goroutine did not finish within 5 seconds")
			}
			if result.err != nil {
				t.Fatalf("auth login: %v (stderr %q)", result.err, result.stderr)
			}
			mu.Lock()
			verifiedHeaders := append([]string(nil), gotHeaders...)
			mu.Unlock()
			wantVerifiedHeader := "remove-me"
			if tc.rebindSkipped {
				wantVerifiedHeader = ""
			}
			if len(verifiedHeaders) != 2 {
				t.Errorf("verification request count = %d, want 2", len(verifiedHeaders))
			}
			for i, verifiedHeader := range verifiedHeaders {
				if verifiedHeader != wantVerifiedHeader {
					t.Errorf("verification request %d header = %q, want %q", i+1, verifiedHeader, wantVerifiedHeader)
				}
			}
			f, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.removeHeader {
				if _, exists := f.Profiles["tfa"].Headers["X-Login-Route"]; exists {
					t.Errorf("auth login restored a header removed during verification: %#v", f.Profiles["tfa"].Headers)
				}
			}
			if tc.rebindSkipped {
				if got := f.Profiles["tfa"].Headers["X-Login-Route"]; got != "remove-me" {
					t.Errorf("reloaded saved header = %q, want remove-me", got)
				}
				if !config.HeadersMatch(f.Profiles["tfa"], "pve", ts.URL) {
					t.Errorf("reloaded headers were not bound to target server: %+v", f.Profiles["tfa"])
				}
				if !strings.Contains(result.stderr, "saved headers for profile \"tfa\" were not sent") {
					t.Errorf("missing initial skipped-header warning: %q", result.stderr)
				}
			}
			hasRouteWarning := strings.Contains(result.stderr, "saved header route changed during login")
			if hasRouteWarning != tc.wantRouteWarn {
				t.Errorf("route warning presence = %t, want %t; stderr=%q", hasRouteWarning, tc.wantRouteWarn, result.stderr)
			}
			if strings.Contains(result.stderr, "ticket verification used custom headers") {
				t.Errorf("unexpected unsaved-override warning without overrides: %q", result.stderr)
			}
		})
	}
}

func TestAuthLoginWarnsWhenTicketVerificationUsesUnsavedHeaderOverride(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	ts := newTOTPServer(t)
	path := config.DefaultPath()
	if err := config.Save(path, &config.File{Profiles: map[string]config.Profile{
		"tfa": {
			Provider: "pve", Server: ts.URL,
			Auth:    config.AuthConfig{Type: "ticket", User: totpUser},
			Headers: config.Headers{"X-Login-Route": "saved-route"},
		},
	}}); err != nil {
		t.Fatal(err)
	}

	args := append([]string{"--header", "X-Login-Route: flag-route"}, totpLogin(ts, "--otp", totpCode,
		"--fingerprint", "sha256:"+strings.Repeat("ab", 32))...)
	var loginErr error
	stderr := captureStderr(t, func() { _, loginErr = runCLI(t, args...) })
	if loginErr != nil {
		t.Fatalf("auth login: %v (stderr %q)", loginErr, stderr)
	}
	if !strings.Contains(stderr, "ticket verification used custom headers") ||
		!strings.Contains(stderr, "--header/PVE_CLI_HEADERS") ||
		!strings.Contains(stderr, "not saved in the profile") ||
		!strings.Contains(stderr, "without those overrides") {
		t.Errorf("stderr missing unsaved-override guidance: %q", stderr)
	}
	if strings.Contains(stderr, "saved header route changed during login") {
		t.Errorf("unsaved override was misreported as a concurrent config change: %q", stderr)
	}

	ts.mu.Lock()
	if len(ts.headers) != 2 {
		t.Errorf("ticket verification requests = %d, want 2; headers=%v", len(ts.headers), ts.headers)
	}
	for i, got := range ts.headers {
		if got != "flag-route" {
			t.Errorf("ticket verification request %d header = %q, want flag-route", i+1, got)
		}
	}
	ts.mu.Unlock()

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["tfa"].Headers["X-Login-Route"]; got != "saved-route" {
		t.Errorf("saved profile route = %q, want saved-route", got)
	}
}

func TestAuthLoginOTPFromEnv(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_OTP", totpCode)
	ts := newTOTPServer(t)
	if _, err := runCLI(t, totpLogin(ts)...); err != nil {
		t.Fatalf("auth login with PVE_CLI_OTP: %v", err)
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Errorf("logins = %q, want password,challenge", got)
	}
}

func TestAuthLoginOTPRef(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PC_TEST_CODE", totpCode)
	ts := newTOTPServer(t)
	if _, err := runCLI(t, totpLogin(ts, "--otp-ref", "env:PC_TEST_CODE")...); err != nil {
		t.Fatalf("auth login --otp-ref: %v", err)
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Errorf("logins = %q, want password,challenge", got)
	}
}

// A rejected code fails the login with the auth exit code and saves nothing.
func TestAuthLoginWrongOTP(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	ts := newTOTPServer(t)
	var err error
	stderr := captureStderr(t, func() { _, err = runCLI(t, totpLogin(ts, "--otp", "999999")...) })
	if err == nil || !strings.Contains(err.Error(), "two-factor authentication failed") {
		t.Fatalf("want a rejected-code error, got %v", err)
	}
	if code := ExitCodeFor(err); code != ExitAuthConfig {
		t.Errorf("exit code = %d, want %d", code, ExitAuthConfig)
	}
	for _, s := range []string{"999999", totpPW} {
		if strings.Contains(err.Error(), s) || strings.Contains(stderr, s) {
			t.Errorf("output leaks %q: err=%v stderr=%q", s, err, stderr)
		}
	}
	f, _ := config.Load(config.DefaultPath())
	if _, ok := f.Profiles["tfa"]; ok {
		t.Error("a failed login must not save the profile")
	}
}

// Interactive login: the code is prompted when the server asks for it.
func TestAuthLoginOTPPrompt(t *testing.T) {
	totpEnv(t)
	ts := newTOTPServer(t)
	old := otpPrompter
	var label string
	otpPrompter = func(user string) func() (string, error) {
		label = user
		return func() (string, error) { return totpCode, nil }
	}
	t.Cleanup(func() { otpPrompter = old })
	if _, err := runCLI(t, totpLogin(ts)...); err != nil {
		t.Fatalf("auth login with a prompted code: %v", err)
	}
	if label != totpUser {
		t.Errorf("prompt for %q, want %q", label, totpUser)
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Errorf("logins = %q, want password,challenge", got)
	}
}

// Runtime ticket acquisition: with no cached ticket and no terminal, a TFA
// user gets a clear auth error naming --otp / PVE_CLI_OTP (exit 2); with
// PVE_CLI_OTP set, the command completes the challenge itself.
func TestRuntimeTicketTFA(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	ts := newTOTPServer(t)
	// Non-interactive login without a code stays offline (no challenge seen).
	if _, err := runCLI(t, totpLogin(ts)...); err != nil {
		t.Fatalf("auth login: %v", err)
	}
	if got := ts.loginLog(); got != "" {
		t.Fatalf("non-interactive login without a code should not contact the server; logins = %q", got)
	}

	_, err := runCLI(t, "raw", "version")
	if err == nil {
		t.Fatal("want a TFA-required error")
	}
	for _, want := range []string{"two-factor", "pc auth login", "--otp", "PVE_CLI_OTP"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), totpPW) {
		t.Errorf("error leaks the password: %v", err)
	}
	if code := ExitCodeFor(err); code != ExitAuthConfig {
		t.Errorf("exit code = %d, want %d", code, ExitAuthConfig)
	}

	t.Setenv("PVE_CLI_OTP", totpCode)
	if _, err := runCLI(t, "raw", "version"); err != nil {
		t.Fatalf("raw version with PVE_CLI_OTP: %v", err)
	}
	if got := ts.loginLog(); got != "password,password,challenge" {
		t.Errorf("logins = %q", got)
	}
	if _, ok := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser).Load(); !ok {
		t.Error("runtime TFA login should cache the ticket")
	}
}
