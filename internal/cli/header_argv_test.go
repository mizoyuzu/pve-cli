package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ciroiriarte/pve-cli/internal/config"
)

func TestSensitiveGlobalHeaderArgvWarnsWithoutExposingValue(t *testing.T) {
	withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	const secret = "header-value-must-not-appear-8421"
	var runErr error
	stderr := captureStderr(t, func() {
		_, runErr = runCLI(t,
			"--server", "https://pve.example:8006", "--token-id", "u@pam!cli", "--token-secret", "token-secret",
			"--header", "X-API-Key: "+secret, "--header", "X-Auth-Token: another-sensitive-header",
			"config", "test-auth", "--offline")
	})
	if runErr != nil {
		t.Fatalf("config test-auth --offline: %v (stderr %q)", runErr, stderr)
	}
	if !strings.Contains(stderr, "credential-like custom header values supplied on argv") || !strings.Contains(stderr, "PVE_CLI_HEADERS") {
		t.Errorf("missing argv header security warning: %q", stderr)
	}
	if strings.Contains(stderr, secret) || strings.Contains(stderr, "another-sensitive-header") {
		t.Errorf("header value leaked into stderr: %q", stderr)
	}
	if got := strings.Count(stderr, "credential-like custom header values supplied on argv"); got != 1 {
		t.Errorf("sensitive header warning count = %d, want at most one: %q", got, stderr)
	}

	stderr = captureStderr(t, func() {
		_, runErr = runCLI(t,
			"--server", "https://pve.example:8006", "--token-id", "u@pam!cli", "--token-secret", "token-secret",
			"--header", "X-Project-Route: alpha", "config", "test-auth", "--offline")
	})
	if runErr != nil {
		t.Fatalf("config test-auth with routing header: %v (stderr %q)", runErr, stderr)
	}
	if strings.Contains(stderr, "credential-like custom header values supplied on argv") {
		t.Errorf("ordinary routing header unexpectedly warned: %q", stderr)
	}
}

func TestInvalidGlobalHeaderFailsBeforeNetworkRequest(t *testing.T) {
	withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(srv.Close)

	_, err := runCLI(t, "--server", srv.URL, "--token-id", "u@pam!cli", "--token-secret", "secret",
		"--header", "not-a-header", "raw", "version")
	if err == nil || !strings.Contains(err.Error(), "malformed header line") {
		t.Fatalf("invalid --header error = %v, want malformed-header validation", err)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("invalid --header sent %d network requests before failing", got)
	}
}

func TestSensitiveGlobalHeaderWarningPrecedesLaterValidationError(t *testing.T) {
	withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	const secret = "header-warning-secret-7194"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(srv.Close)

	var runErr error
	stderr := captureStderr(t, func() {
		_, runErr = runCLI(t, "--server", srv.URL, "--token-id", "u@pam!cli", "--token-secret-ref", "env:PC_TEST_SECRET",
			"--header", "X-API-Key: "+secret, "--header", "not-a-header", "raw", "version")
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "malformed header line") {
		t.Fatalf("invalid later --header error = %v, want malformed-header validation", runErr)
	}
	if got := strings.Count(stderr, "credential-like custom header values supplied on argv"); got != 1 {
		t.Errorf("credential-like header warning count = %d, want 1: %q", got, stderr)
	}
	if strings.Contains(stderr, secret) {
		t.Errorf("warning exposed credential-like header value: %q", stderr)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("invalid --header sent %d network requests before failing", got)
	}
}

func TestMalformedSensitiveGlobalHeaderStillWarnsBeforeValidation(t *testing.T) {
	withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	const secret = "malformed-header-value-must-not-appear-3619"
	const name = "X-API-Key"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(srv.Close)

	var runErr error
	stderr := captureStderr(t, func() {
		_, runErr = runCLI(t, "--server", srv.URL, "--token-id", "u@pam!cli", "--token-secret-ref", "env:PC_TEST_SECRET",
			"--header", name+": bad\n"+secret, "raw", "version")
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "value must not contain control bytes") {
		t.Fatalf("invalid sensitive --header error = %v, want value validation error", runErr)
	}
	if got := strings.Count(stderr, "credential-like custom header values supplied on argv"); got != 1 {
		t.Errorf("credential-like header warning count = %d, want 1: %q", got, stderr)
	}
	if strings.Contains(stderr, name) || strings.Contains(stderr, secret) {
		t.Errorf("warning exposed header name or value: %q", stderr)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("invalid sensitive --header sent %d network requests before failing", got)
	}
}

func TestSensitiveConfigHeaderSetArgvWarnsWithoutExposingValue(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles:       map[string]config.Profile{"home": {Provider: "pve", Server: "https://pve.example:8006"}},
	}); err != nil {
		t.Fatal(err)
	}
	const secret = "set-header-value-must-not-appear-2573"
	var runErr error
	stderr := captureStderr(t, func() {
		_, runErr = runCLI(t, "config", "header", "set", "X-Auth-Token: "+secret)
	})
	if runErr != nil {
		t.Fatalf("config header set: %v (stderr %q)", runErr, stderr)
	}
	if !strings.Contains(stderr, "credential-like custom header values supplied on argv") || !strings.Contains(stderr, "PVE_CLI_HEADERS") {
		t.Errorf("missing argv header security warning: %q", stderr)
	}
	if strings.Contains(stderr, secret) {
		t.Errorf("header value leaked into stderr: %q", stderr)
	}

	stderr = captureStderr(t, func() {
		_, runErr = runCLI(t, "config", "header", "set", "X-Project-Route: alpha")
	})
	if runErr != nil {
		t.Fatalf("config header set routing header: %v (stderr %q)", runErr, stderr)
	}
	if strings.Contains(stderr, "credential-like custom header values supplied on argv") {
		t.Errorf("ordinary routing header unexpectedly warned: %q", stderr)
	}
}
