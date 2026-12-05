package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"

	"github.com/ciroiriarte/pve-cli/internal/auth"
	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/ciroiriarte/pve-cli/internal/provider"
	"github.com/ciroiriarte/pve-cli/internal/testenv"
	"github.com/ciroiriarte/pve-cli/internal/transport"
)

const (
	totpUser         = "ops@pve"
	totpPW           = "pw-Zq81"
	totpCode         = "246810"
	totpRecoveryCode = "recovery:single-use-test-code"
	totpTicket       = "PVE:ops@pve:6560A2B1::full"
)

func TestUsableLoginTicketCacheEntryAcceptsNewerSameRouteTicket(t *testing.T) {
	issued := time.Now()
	staged := auth.CachedTicket{User: totpUser, Ticket: "PVE:staged", Issued: issued}
	for _, tc := range []struct {
		name   string
		cached auth.CachedTicket
		want   bool
	}{
		{name: "exact staged ticket", cached: staged, want: true},
		{name: "newer same user route ticket", cached: auth.CachedTicket{User: totpUser, Ticket: "PVE:newer", Issued: issued.Add(time.Second)}, want: true},
		{name: "older different ticket", cached: auth.CachedTicket{User: totpUser, Ticket: "PVE:older", Issued: issued.Add(-time.Second)}},
		{name: "different user", cached: auth.CachedTicket{User: "other@pve", Ticket: "PVE:newer", Issued: issued.Add(time.Second)}},
		{name: "empty ticket", cached: auth.CachedTicket{User: totpUser, Issued: issued.Add(time.Second)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := usableLoginTicketCacheEntry(tc.cached, totpUser, staged); got != tc.want {
				t.Errorf("usableLoginTicketCacheEntry() = %t, want %t", got, tc.want)
			}
		})
	}
}

// totpServer emulates PVE's TFA login and a /version endpoint that only
// accepts the full (TFA-confirmed) ticket.
type totpServer struct {
	*httptest.Server
	mu       sync.Mutex
	logins   []string // "password" | "challenge" | "renew"
	headers  []string
	requests int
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
		ts.mu.Lock()
		ts.requests++
		ts.mu.Unlock()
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
			if f.Get("password") != "totp:"+totpCode && f.Get("password") != totpRecoveryCode {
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

func (ts *totpServer) loginLog() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return strings.Join(ts.logins, ",")
}

func (ts *totpServer) requestCount() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.requests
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
	// Runtime commands in these tests must resolve the local config fixture,
	// never a developer's inherited server, header, profile, or context.
	t.Setenv("PVE_CLI_SERVER", "")
	t.Setenv("PVE_CLI_USER", "")
	t.Setenv("PVE_CLI_PASSWORD", "")
	t.Setenv("PVE_CLI_TOKEN_SECRET", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PC_TEST_TOTP_PW", totpPW)
}

const (
	authLoginWorkerEnv              = "PC_TEST_AUTH_LOGIN_WORKER"
	authLoginWorkerArgsEnv          = "PC_TEST_AUTH_LOGIN_ARGS"
	authLoginWorkerExpectedErrorEnv = "PC_TEST_AUTH_LOGIN_EXPECTED_ERROR"
	authLoginWorkerStderrEnv        = "PC_TEST_AUTH_LOGIN_STDERR"
	authLoginWorkerConfigEnv        = "PC_TEST_AUTH_LOGIN_CONFIG"
)

type authLoginChildProcess struct {
	cmd        *exec.Cmd
	cancel     context.CancelFunc
	stdout     bytes.Buffer
	stderr     bytes.Buffer
	stderrFile string
	waited     bool
}

func TestAuthLoginProcessWorker(t *testing.T) {
	if os.Getenv(authLoginWorkerEnv) != "1" {
		t.Skip("subprocess worker")
	}
	keyring.MockInit()
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv(authLoginWorkerArgsEnv)), &args); err != nil {
		t.Fatalf("decode auth login worker args: %v", err)
	}
	t.Setenv("PVE_CLI_CONFIG", os.Getenv(authLoginWorkerConfigEnv))
	t.Setenv("PVE_CLI_SERVER", "")
	t.Setenv("PVE_CLI_USER", "")
	t.Setenv("PVE_CLI_PASSWORD", "")
	t.Setenv("PVE_CLI_TOKEN_SECRET", "")
	t.Setenv("PVE_CLI_OTP", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	var loginErr error
	stderr := captureStderr(t, func() { _, loginErr = runCLI(t, args...) })
	expectedError := os.Getenv(authLoginWorkerExpectedErrorEnv)
	if expectedError != "" {
		if loginErr == nil || !strings.Contains(loginErr.Error(), expectedError) {
			t.Fatalf("subprocess auth login error = %v, want %q (stderr %q)", loginErr, expectedError, stderr)
		}
		stderr += "\nlogin error: " + loginErr.Error()
	} else if loginErr != nil {
		t.Fatalf("subprocess auth login: %v (stderr %q)", loginErr, stderr)
	}
	if err := os.WriteFile(os.Getenv(authLoginWorkerStderrEnv), []byte(stderr), 0o600); err != nil {
		t.Fatalf("write auth login worker stderr: %v", err)
	}
}

func startAuthLoginChildProcess(t *testing.T, configPath string, args ...string) *authLoginChildProcess {
	return startAuthLoginChildProcessWithExpectedError(t, configPath, "", args...)
}

func startAuthLoginChildProcessWithExpectedError(t *testing.T, configPath, expectedError string, args ...string) *authLoginChildProcess {
	t.Helper()
	encodedArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	stderrFile := filepath.Join(t.TempDir(), "auth-login.stderr")
	ctx, cancel := context.WithCancel(context.Background())
	child := &authLoginChildProcess{cancel: cancel, stderrFile: stderrFile}
	child.cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAuthLoginProcessWorker$")
	child.cmd.Stdout = &child.stdout
	child.cmd.Stderr = &child.stderr
	overrides := map[string]string{
		authLoginWorkerEnv:              "1",
		authLoginWorkerArgsEnv:          string(encodedArgs),
		authLoginWorkerExpectedErrorEnv: expectedError,
		authLoginWorkerStderrEnv:        stderrFile,
		authLoginWorkerConfigEnv:        configPath,
		"PVE_CLI_CONFIG":                configPath,
		"PVE_CLI_SERVER":                "",
		"PVE_CLI_USER":                  "",
		"PVE_CLI_PASSWORD":              "",
		"PVE_CLI_TOKEN_SECRET":          "",
		"PVE_CLI_OTP":                   "",
		"PVE_CLI_HEADERS":               "",
		"PVE_CLI_PROFILE":               "",
		"PVE_CLI_CONTEXT":               "",
		"PC_TEST_TOTP_PW":               totpPW,
	}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, replaced := overrides[key]; !replaced {
			child.cmd.Env = append(child.cmd.Env, entry)
		}
	}
	for key, value := range overrides {
		child.cmd.Env = append(child.cmd.Env, key+"="+value)
	}
	if err := child.cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start auth login worker: %v", err)
	}
	t.Cleanup(func() {
		_ = child.cancelAndWait()
	})
	return child
}

func (p *authLoginChildProcess) cancelAndWait() error {
	if p.waited {
		return nil
	}
	p.cancel()
	err := p.cmd.Wait()
	p.waited = true
	return err
}

func (p *authLoginChildProcess) wait(timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		p.waited = true
		p.cancel()
		return err
	case <-time.After(timeout):
		p.cancel()
		err := <-done // kill and join the child before returning to cleanup
		p.waited = true
		return fmt.Errorf("auth login child exceeded %s (exit: %v)", timeout, err)
	}
}

func (p *authLoginChildProcess) capturedStderr() (string, error) {
	data, err := os.ReadFile(p.stderrFile)
	return string(data), err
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

func TestAuthLoginRecoveryCandidateUnavailableDoesNotContactServer(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	ts := newTOTPServer(t)
	keyring.MockInitWithError(errors.New("keyring lookup unavailable"))
	t.Cleanup(keyring.MockInit)

	_, err := runCLI(t, totpLogin(ts, "--otp", totpRecoveryCode,
		"--fingerprint", "sha256:"+strings.Repeat("ab", 32))...)
	if err == nil || !strings.Contains(err.Error(), "inspect keyring before sending a recovery code") {
		t.Fatalf("recovery login error = %v, want fail-closed candidate lookup", err)
	}
	if got := ts.requestCount(); got != 0 {
		t.Errorf("ticket endpoint received %d requests before candidate keyring lookup succeeded", got)
	}
}

func TestAuthLoginRecoveryCodeSucceedsAfterCandidatePreflight(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PC_TEST_RECOVERY", totpRecoveryCode)
	ts := newTOTPServer(t)
	if _, err := runCLI(t, totpLogin(ts, "--otp-ref", "env:PC_TEST_RECOVERY",
		"--fingerprint", "sha256:"+strings.Repeat("ab", 32))...); err != nil {
		t.Fatalf("auth login with a keyring-preflighted recovery code: %v", err)
	}
	if got := ts.loginLog(); got != "password,challenge" {
		t.Errorf("recovery login requests = %q, want password,challenge", got)
	}
	f, err := config.Load(config.DefaultPath())
	if err != nil {
		t.Fatalf("load committed recovery login profile: %v", err)
	}
	profile := f.Profiles["tfa"]
	if profile.Auth.Type != "ticket" {
		t.Fatalf("recovery login auth type = %q, want ticket", profile.Auth.Type)
	}
	generatedLoginAccountFromRef(t, profile.Auth.SecretRef, "tfa", "1")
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

func TestTicketVerificationRouterUsesProductionHeaderWrapper(t *testing.T) {
	gotHeader := make(chan string, 1)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader <- r.Header.Get("X-Route")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	router := testenv.NewTicketVerificationHTTPClientRouter(target, "route.example:443")
	factory := testenv.TicketVerificationHTTPClientFactory(router, transport.NewHTTPClient, transport.WithHeaders)
	client, err := factory(transport.TLSConfig{Insecure: true}, time.Second, http.Header{"X-Route": {"proxy-a"}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get("https://route.example/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := <-gotHeader; got != "proxy-a" {
		t.Errorf("routed request header = %q, want proxy-a", got)
	}
	if got := router.DialedAddresses(); len(got) != 1 || got[0] != "route.example:443" {
		t.Errorf("routed dial addresses = %v, want [route.example:443]", got)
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
	router := testenv.NewTicketVerificationHTTPClientRouter(ts.Server, "same.example:443")
	restoreHTTPClientFactory := provider.SetTicketVerificationHTTPClientFactoryForTest(testenv.TicketVerificationHTTPClientFactory(router, transport.NewHTTPClient, transport.WithHeaders))
	t.Cleanup(restoreHTTPClientFactory)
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
	gotDialedAddresses := router.DialedAddresses()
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

func TestAuthLoginRedirectWarningDoesNotExposeLocationQuery(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	const sensitive = "fake-sensitive-header-value-8df2"
	targetHits := atomic.Int32{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte(`{"data":{"ticket":"unexpected"}}`))
	}))
	t.Cleanup(target.Close)
	location := target.URL + "/ticket?credential=" + sensitive
	var sourceHits atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceHits.Add(1)
		http.Redirect(w, r, location, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(source.Close)

	certHash := sha256.Sum256(source.TLS.Certificates[0].Certificate[0])
	fingerprint := "sha256:" + hex.EncodeToString(certHash[:])
	router := testenv.NewTicketVerificationHTTPClientRouter(source, "same.example:443")
	restoreClientFactory := provider.SetTicketVerificationHTTPClientFactoryForTest(testenv.TicketVerificationHTTPClientFactory(router, transport.NewHTTPClient, transport.WithHeaders))
	t.Cleanup(restoreClientFactory)

	args := []string{"auth", "login", "https://same.example", "--profile", "redirect",
		"--user", totpUser, "--password-ref", "env:PC_TEST_TOTP_PW", "--otp", totpCode,
		"--fingerprint", fingerprint}
	var loginErr error
	stderr := captureStderr(t, func() { _, loginErr = runCLI(t, args...) })
	if loginErr != nil {
		t.Fatalf("auth login with refused ticket redirect: %v (stderr %q)", loginErr, stderr)
	}
	if sourceHits.Load() != 1 || targetHits.Load() != 0 {
		t.Errorf("redirect requests: source=%d target=%d; expected one source request and no follow", sourceHits.Load(), targetHits.Load())
	}
	if strings.Contains(stderr, sensitive) || strings.Contains(stderr, location) {
		t.Errorf("redirect warning exposed location data: %q", stderr)
	}
	if !strings.Contains(stderr, "ticket endpoint redirected the credential request; redirects are refused") {
		t.Errorf("stderr is missing the safe redirect warning: %q", stderr)
	}
}

func TestAuthLoginMalformedRedirectLocationDoesNotExposeQuery(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	const sensitive = "fake-sensitive-query-value-a91d"
	var targetHits, sourceHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte(`{"data":{"ticket":"unexpected"}}`))
	}))
	t.Cleanup(target.Close)
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sourceHits.Add(1)
		w.Header().Set("Location", target.URL+"/ticket%zz?credential="+sensitive)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	t.Cleanup(source.Close)

	certHash := sha256.Sum256(source.TLS.Certificates[0].Certificate[0])
	fingerprint := "sha256:" + hex.EncodeToString(certHash[:])
	router := testenv.NewTicketVerificationHTTPClientRouter(source, "same.example:443")
	restoreClientFactory := provider.SetTicketVerificationHTTPClientFactoryForTest(testenv.TicketVerificationHTTPClientFactory(router, transport.NewHTTPClient, transport.WithHeaders))
	t.Cleanup(restoreClientFactory)

	args := []string{"auth", "login", "https://same.example", "--profile", "malformed-redirect",
		"--user", totpUser, "--password-ref", "env:PC_TEST_TOTP_PW", "--otp", totpCode,
		"--fingerprint", fingerprint}
	var loginErr error
	stderr := captureStderr(t, func() { _, loginErr = runCLI(t, args...) })
	if loginErr != nil {
		t.Fatalf("auth login with malformed redirect: %v (stderr %q)", loginErr, stderr)
	}
	if sourceHits.Load() != 1 || targetHits.Load() != 0 {
		t.Errorf("malformed redirect requests: source=%d target=%d; want one source request and no follow", sourceHits.Load(), targetHits.Load())
	}
	if strings.Contains(stderr, sensitive) || strings.Contains(stderr, target.URL) {
		t.Errorf("malformed redirect warning exposed Location data: %q", stderr)
	}
	if !strings.Contains(stderr, "ticket endpoint redirected the credential request; redirects are refused") {
		t.Errorf("stderr is missing the safe redirect warning: %q", stderr)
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
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	path := config.DefaultPath()
	if err := keyring.Set(keyringService, "lab", "old-password"); err != nil {
		t.Fatal(err)
	}
	previousStore := storeLoginCredential
	stagedCredentialAccount := ""
	storeLoginCredential = func(service, account, secret string) error {
		if service == keyringCredentialService {
			stagedCredentialAccount = account
		}
		return previousStore(service, account, secret)
	}
	t.Cleanup(func() { storeLoginCredential = previousStore })
	previousSave := saveLoginProfileConfig
	saveLoginProfileConfig = func(string, *config.File) error { return fmt.Errorf("injected config save failure") }
	t.Cleanup(func() { saveLoginProfileConfig = previousSave })

	var requestMu sync.Mutex
	var requestKinds []string
	recordRequestKind := func(kind string) {
		requestMu.Lock()
		defer requestMu.Unlock()
		requestKinds = append(requestKinds, kind)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/access/ticket", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch {
		case r.PostForm.Get("password") == totpPW:
			_, _ = w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:!tfa!challenge:6560A2B1::s","NeedTFA":1}}`))
			recordRequestKind("password")
		case r.PostForm.Get("tfa-challenge") != "" && r.PostForm.Get("password") == "totp:"+totpCode:
			_, _ = w.Write([]byte(`{"data":{"username":"ops@pve","ticket":"PVE:ops@pve:6560A2B1::full","CSRFPreventionToken":"c"}}`))
			recordRequestKind("challenge")
		default:
			http.Error(w, "authentication failure", http.StatusUnauthorized)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	ticketCache := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser)
	previousTicket := auth.CachedTicket{User: totpUser, Ticket: "PVE:previous-cached-ticket", Issued: time.Now()}
	ticketCache.Save(previousTicket)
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
	if err == nil || !strings.Contains(err.Error(), "injected config save failure") {
		t.Fatalf("auth login should fail when config cannot be saved, got %v", err)
	}
	requestMu.Lock()
	gotRequestKinds := append([]string(nil), requestKinds...)
	requestMu.Unlock()
	passwordRequests, challengeRequests := 0, 0
	for _, kind := range gotRequestKinds {
		switch kind {
		case "password":
			passwordRequests++
		case "challenge":
			challengeRequests++
		}
	}
	if passwordRequests != 1 || challengeRequests != 1 {
		t.Fatalf("completed ticket requests = %v, want exactly one password and one TFA challenge request", gotRequestKinds)
	}
	if got, getErr := keyring.Get(keyringService, "lab"); getErr != nil || got != "old-password" {
		t.Errorf("keyring credential after failed save = %q, %v; want old-password", got, getErr)
	}
	if stagedCredentialAccount == "" {
		t.Fatal("failed transaction did not stage a generated credential account")
	}
	if _, getErr := keyring.Get(keyringCredentialService, stagedCredentialAccount); getErr == nil {
		t.Error("failed config save left the staged generated credential in the keyring")
	}
	if got, ok := ticketCache.Load(); !ok || got.Ticket != totpTicket {
		t.Errorf("failed profile commit did not preserve the newly verified TFA ticket: %+v, loaded=%t", got, ok)
	}
	if !strings.Contains(err.Error(), "route-scoped TFA ticket was cached") {
		t.Errorf("profile-save error did not explain that the verified route ticket was cached: %v", err)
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

func TestPlainAuthLoginRetiresOnlyPreviousRouteTicketAfterCommit(t *testing.T) {
	for _, replaceDuringCommit := range []bool{false, true} {
		name := "retires previous ticket"
		if replaceDuringCommit {
			name = "preserves concurrent replacement"
		}
		t.Run(name, func(t *testing.T) {
			totpEnv(t)
			noTTY(t)
			t.Setenv("PVE_CLI_HEADERS", "")
			var posts atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/api2/json/access/ticket", func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				_ = r.ParseForm()
				if r.PostForm.Get("password") != totpPW {
					http.Error(w, "unexpected password", http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"data":{"ticket":"PVE:plain","CSRFPreventionToken":"c"}}`))
			})
			ts := httptest.NewServer(mux)
			t.Cleanup(ts.Close)

			cache := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser)
			previous := auth.CachedTicket{User: totpUser, Ticket: "PVE:old-tfa", Issued: time.Now()}
			cache.Save(previous)
			newer := auth.CachedTicket{User: totpUser, Ticket: "PVE:newer-from-renewal", Issued: time.Now()}
			if replaceDuringCommit {
				previousSave := saveLoginProfileConfig
				saveLoginProfileConfig = func(path string, f *config.File) error {
					cache.Save(newer)
					return previousSave(path, f)
				}
				t.Cleanup(func() { saveLoginProfileConfig = previousSave })
			}

			_, err := runCLI(t, "auth", "login", ts.URL, "--user", totpUser,
				"--password-ref", "env:PC_TEST_TOTP_PW", "--otp", totpCode,
				"--profile", "plain", "--insecure")
			if err != nil {
				t.Fatalf("plain auth login: %v", err)
			}
			if got := posts.Load(); got != 1 {
				t.Errorf("ticket login requests = %d, want one verified plain-password login", got)
			}
			got, ok := cache.Load()
			if replaceDuringCommit {
				if !ok || got.Ticket != newer.Ticket {
					t.Errorf("plain login retired a newer replacement: %+v, loaded=%t", got, ok)
				}
			} else if ok {
				t.Errorf("plain login left the previous TFA ticket loadable: %+v", got)
			}
		})
	}
}

func TestAuthLoginTFAFailureAfterVerificationPreservesVerifiedTicket(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(t *testing.T) error
	}{
		{
			name: "lock acquisition",
			fail: func(t *testing.T) error {
				original := tryLoginCredentialFileLock
				failure := errors.New("injected lock acquisition failure")
				tryLoginCredentialFileLock = func(context.Context, *flock.Flock, time.Duration) (bool, error) {
					return false, failure
				}
				t.Cleanup(func() { tryLoginCredentialFileLock = original })
				return failure
			},
		},
		{
			name: "account lookup",
			fail: func(t *testing.T) error {
				original := getLoginCredential
				failure := errors.New("injected account lookup failure")
				getLoginCredential = func(service, account string) (string, error) {
					if service == keyringCredentialService {
						return "", failure
					}
					return original(service, account)
				}
				t.Cleanup(func() { getLoginCredential = original })
				return failure
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			totpEnv(t)
			noTTY(t)
			ts := newTOTPServer(t)
			cache := auth.NewKeyringTicketCache(keyringService, "pve", ts.URL, totpUser)
			previous := auth.CachedTicket{User: totpUser, Ticket: "PVE:prior-ticket", Issued: time.Now()}
			cache.Save(previous)
			injectedFailure := tc.fail(t)

			_, err := runCLI(t, totpLogin(ts, "--otp", totpCode)...)
			if err == nil || !strings.Contains(err.Error(), injectedFailure.Error()) {
				t.Fatalf("auth login error = %v, want injected failure %q", err, injectedFailure)
			}
			if got := ts.loginLog(); got != "password,challenge" {
				t.Fatalf("ticket requests = %q, want successful password and TFA verification", got)
			}
			if got, ok := cache.Load(); !ok || got.Ticket != totpTicket {
				t.Errorf("failed profile transaction did not preserve the verified route ticket: %+v (loaded=%t)", got, ok)
			}
			if !strings.Contains(err.Error(), "route-scoped TFA ticket was cached") {
				t.Errorf("profile transaction error did not mention cached verified ticket: %v", err)
			}
			f, err := config.Load(config.DefaultPath())
			if err != nil {
				t.Fatal(err)
			} else if profile, exists := f.Profiles["tfa"]; exists {
				t.Errorf("failed login committed a profile: %+v", profile)
			}
		})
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
		name                string
		headers             config.Headers
		emptyHeaders        bool
		initialServer       string
		reloadedServer      string
		reloadedProvider    string
		removeHeader        bool
		rebindSkipped       bool
		normalizeDuplicates bool
		invalidHeader       bool
		invalidOldHeader    bool
		wantRouteWarn       bool
		wantCommitError     string
	}{
		{name: "changed unverified route aborts", removeHeader: true, wantCommitError: "saved header route changed during login"},
		{name: "concurrent endpoint changed elsewhere aborts", emptyHeaders: true, initialServer: "https://before.example:8006", reloadedServer: "https://elsewhere.example:8006", wantCommitError: "saved header route changed during login"},
		{name: "intentional new endpoint accepts unchanged saved route", emptyHeaders: true, initialServer: "https://before.example:8006", reloadedServer: "", wantCommitError: ""},
		{name: "concurrent endpoint matching verified route is accepted", emptyHeaders: true, initialServer: "https://before.example:8006", reloadedServer: "verified", wantCommitError: ""},
		{name: "unchanged route is quiet"},
		{name: "case-duplicate committed headers use normalized route", headers: config.Headers{"X-Login-Route": "discarded", "x-login-route": "remove-me"}},
		{name: "case-duplicate saved headers normalize before reloaded comparison", headers: config.Headers{"X-Login-Route": "discarded", "x-login-route": "remove-me"}, normalizeDuplicates: true},
		{name: "concurrent provider change aborts unverified route", reloadedProvider: "pdm", wantCommitError: "saved header route changed during login"},
		{name: "invalid concurrently committed headers abort before save", invalidHeader: true, wantCommitError: `profile "tfa" headers: invalid header name`},
		{name: "invalid headers bound to discarded endpoint do not block move", initialServer: "https://before.example:8006", invalidOldHeader: true},
		{name: "rebound skipped route aborts safely", rebindSkipped: true, wantCommitError: "saved header route changed during login"},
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
			t.Cleanup(func() {
				releaseHandler()
				ts.Close()
			})
			headersServer := ""
			if tc.rebindSkipped {
				headersServer = "https://other-gateway.example:8006"
			}
			headers := tc.headers
			if headers == nil && !tc.emptyHeaders {
				headers = config.Headers{"X-Login-Route": "remove-me"}
			}
			if tc.invalidOldHeader {
				headers = config.Headers{"Bad Header": "not-sent"}
			}
			initialServer := tc.initialServer
			if initialServer == "" {
				initialServer = ts.URL
			}
			if err := config.Save(path, &config.File{
				CurrentContext: "tfa",
				Contexts:       map[string]config.Context{"tfa": {Profile: "tfa"}},
				Profiles: map[string]config.Profile{
					"tfa": {
						Provider: "pve", Server: initialServer,
						Auth:          config.AuthConfig{Type: "ticket", User: totpUser},
						Headers:       headers,
						HeadersServer: headersServer,
					},
				},
			}); err != nil {
				t.Fatal(err)
			}

			child := startAuthLoginChildProcessWithExpectedError(t, path, tc.wantCommitError, "auth", "login", ts.URL, "--user", totpUser,
				"--password-ref", "env:PC_TEST_TOTP_PW", "--profile", "tfa", "--otp", totpCode,
				"--fingerprint", "sha256:"+strings.Repeat("ab", 32))
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				if err := child.cancelAndWait(); err != nil {
					t.Fatalf("ticket verification did not reach the server; child exit: %v, stderr: %s", err, child.stderr.String())
				}
				t.Fatal("ticket verification did not reach the server")
			}
			var authSnapshot config.AuthConfig
			if tc.removeHeader || tc.rebindSkipped || tc.normalizeDuplicates || tc.invalidHeader || tc.reloadedServer != "" || tc.reloadedProvider != "" {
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
				if tc.invalidHeader {
					profile.Headers = config.Headers{"Bad Header": "not-sent"}
				}
				if tc.normalizeDuplicates {
					profile.Headers = config.Headers{"X-Login-Route": "remove-me"}
				}
				if tc.reloadedProvider != "" {
					profile.Provider = tc.reloadedProvider
				}
				if tc.reloadedServer == "verified" {
					profile.Server = ts.URL
				} else if tc.reloadedServer != "" {
					profile.Server = tc.reloadedServer
				}
				f.Profiles["tfa"] = profile
				if err := config.Save(path, f); err != nil {
					t.Fatal(err)
				}
				authSnapshot = profile.Auth
			}
			releaseHandler()
			if err := child.wait(5 * time.Second); err != nil {
				t.Fatalf("auth login child: %v (stdout %q, stderr %q)", err, child.stdout.String(), child.stderr.String())
			}
			stderr, err := child.capturedStderr()
			if err != nil {
				t.Fatalf("read auth login child stderr: %v (stdout %q, stderr %q)", err, child.stdout.String(), child.stderr.String())
			}
			mu.Lock()
			verifiedHeaders := append([]string(nil), gotHeaders...)
			mu.Unlock()
			wantVerifiedHeader := "remove-me"
			if tc.rebindSkipped || tc.emptyHeaders || tc.invalidOldHeader {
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
			if tc.wantCommitError != "" {
				gotAuth := f.Profiles["tfa"].Auth
				if gotAuth != authSnapshot {
					t.Errorf("route-change error modified saved auth: got %+v, want snapshot %+v", gotAuth, authSnapshot)
				}
				if strings.HasPrefix(gotAuth.SecretRef, "keyring://"+keyringCredentialService+"/") {
					t.Errorf("route-change error committed a generated credential reference: %q", gotAuth.SecretRef)
				}
				if tc.reloadedServer != "" && tc.reloadedServer != "verified" && f.Profiles["tfa"].Server != tc.reloadedServer {
					t.Errorf("route-change error overwrote concurrently saved endpoint with %q", f.Profiles["tfa"].Server)
				}
			} else {
				generatedLoginAccountFromRef(t, f.Profiles["tfa"].Auth.SecretRef, "tfa", "1")
				if tc.initialServer != "" && f.Profiles["tfa"].Server != ts.URL {
					t.Errorf("successful login server = %q, want the verified endpoint %q", f.Profiles["tfa"].Server, ts.URL)
				}
			}
			if tc.removeHeader {
				if _, exists := f.Profiles["tfa"].Headers["X-Login-Route"]; exists {
					t.Errorf("auth login restored a header removed during verification: %#v", f.Profiles["tfa"].Headers)
				}
			}
			if tc.invalidOldHeader && len(f.Profiles["tfa"].Headers) != 0 {
				t.Errorf("auth login retained invalid headers bound to the discarded endpoint: %#v", f.Profiles["tfa"].Headers)
			}
			if tc.rebindSkipped {
				if got := f.Profiles["tfa"].Headers["X-Login-Route"]; got != "remove-me" {
					t.Errorf("reloaded saved header = %q, want remove-me", got)
				}
				if !config.HeadersMatch(f.Profiles["tfa"], "pve", ts.URL) {
					t.Errorf("reloaded headers were not bound to target server: %+v", f.Profiles["tfa"])
				}
				if !strings.Contains(stderr, "saved headers for profile \"tfa\" were not sent") {
					t.Errorf("missing initial skipped-header warning: %q", stderr)
				}
			}
			if tc.wantCommitError != "" && (!strings.Contains(stderr, "login error: ticket verification succeeded and a route-scoped TFA ticket was cached, but the profile commit failed:") || !strings.Contains(stderr, tc.wantCommitError)) {
				t.Errorf("missing verified-ticket recovery context or retry-login error for unverified concurrent route: %q", stderr)
			}
			hasRouteWarning := strings.Contains(stderr, "[pc] warning: the saved header route changed during login")
			if hasRouteWarning != tc.wantRouteWarn {
				t.Errorf("route warning presence = %t, want %t; stderr=%q", hasRouteWarning, tc.wantRouteWarn, stderr)
			}
			if strings.Contains(stderr, "ticket verification used custom headers") {
				t.Errorf("unexpected unsaved-override warning without overrides: %q", stderr)
			}
		})
	}
}

func TestAuthLoginConcurrentHeaderEditMatchingOverrideDoesNotWarn(t *testing.T) {
	totpEnv(t)
	noTTY(t)
	t.Setenv("PVE_CLI_HEADERS", "")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	var mu sync.Mutex
	var gotHeaders []string
	requests := 0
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
	path := config.DefaultPath()
	t.Cleanup(func() {
		releaseHandler()
		ts.Close()
	})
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
	child := startAuthLoginChildProcess(t, path, "auth", "login", ts.URL, "--user", totpUser,
		"--password-ref", "env:PC_TEST_TOTP_PW", "--profile", "tfa", "--otp", totpCode,
		"--header", "X-Login-Route: route-b", "--fingerprint", "sha256:"+strings.Repeat("ab", 32))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		_ = child.cancelAndWait()
		t.Fatal("ticket verification did not reach the server")
	}
	if _, err := runCLI(t, "config", "header", "set", "X-Login-Route: route-b"); err != nil {
		t.Fatalf("concurrent config header set: %v", err)
	}
	releaseHandler()
	if err := child.wait(5 * time.Second); err != nil {
		t.Fatalf("auth login child: %v (stdout %q, stderr %q)", err, child.stdout.String(), child.stderr.String())
	}
	stderr, err := child.capturedStderr()
	if err != nil {
		t.Fatalf("read auth login child stderr: %v", err)
	}
	if strings.Contains(stderr, "saved header route changed during login") {
		t.Errorf("route matching the verified override was reported as changed: %q", stderr)
	}
	if strings.Contains(stderr, "ticket verification used custom headers") {
		t.Errorf("route saved concurrently was reported as an unsaved override: %q", stderr)
	}
	mu.Lock()
	verifiedHeaders := append([]string(nil), gotHeaders...)
	mu.Unlock()
	if len(verifiedHeaders) != 2 {
		t.Fatalf("ticket verification requests = %d, want 2; headers=%v", len(verifiedHeaders), verifiedHeaders)
	}
	for i, got := range verifiedHeaders {
		if got != "route-b" {
			t.Errorf("verification request %d header = %q, want route-b", i+1, got)
		}
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	generatedLoginAccountFromRef(t, f.Profiles["tfa"].Auth.SecretRef, "tfa", "1")
	if got := f.Profiles["tfa"].Headers["X-Login-Route"]; got != "route-b" {
		t.Errorf("committed header route = %q, want route-b", got)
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
