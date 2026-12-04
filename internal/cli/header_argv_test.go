package cli

import (
	"strings"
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
			"--header", "X-API-Key: "+secret, "config", "test-auth", "--offline")
	})
	if runErr != nil {
		t.Fatalf("config test-auth --offline: %v (stderr %q)", runErr, stderr)
	}
	if !strings.Contains(stderr, "credential-like custom header values supplied on argv") || !strings.Contains(stderr, "PVE_CLI_HEADERS") {
		t.Errorf("missing argv header security warning: %q", stderr)
	}
	if strings.Contains(stderr, secret) {
		t.Errorf("header value leaked into stderr: %q", stderr)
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
