package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
	"gopkg.in/yaml.v3"

	"github.com/ciroiriarte/pve-cli/internal/config"
)

// withTempConfig points PVE_CLI_CONFIG at a temp file for the test.
func withTempConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", path)
	return path
}

func TestConfigSetGetRoundTrip(t *testing.T) {
	withTempConfig(t)
	if _, err := runCLI(t, "config", "set", "current_context", "home"); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, "config", "get", "current_context")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "home" {
		t.Errorf("get current_context = %q, want home", out)
	}
}

func TestWarnProfileHeadersSkippedSanitizesEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name       string
		headerURL  string
		targetURL  string
		want       []string
		wantLeaked []string
	}{
		{
			name:      "credentials query and fragment are removed",
			headerURL: "https://old-user:old-pass@old.example/saved/path?token=old-token#old-fragment",
			targetURL: "https://new-user:new-pass@new.example/api/path?access_token=new-token#new-fragment",
			want:      []string{"https://old.example/saved/path", "https://new.example/api/path"},
			wantLeaked: []string{
				"old-user", "old-pass", "old-token", "old-fragment",
				"new-user", "new-pass", "new-token", "new-fragment",
			},
		},
		{
			name:      "ordinary URLs retain host and path",
			headerURL: "https://saved.example:8443/saved/path",
			targetURL: "https://target.example:9443/api/path",
			want:      []string{"https://saved.example:8443/saved/path", "https://target.example:9443/api/path"},
		},
		{
			name:      "unparseable values are not echoed",
			headerURL: "old endpoint?token=old-secret",
			targetURL: "new endpoint?access_token=new-secret",
			want:      []string{"<invalid endpoint>"},
			wantLeaked: []string{
				"old endpoint", "old-secret", "new endpoint", "new-secret",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warning bytes.Buffer
			config.WarnProfileHeadersSkipped(&warning, "lab", tc.headerURL, tc.targetURL)
			got := warning.String()
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("warning %q does not contain %q", got, want)
				}
			}
			for _, secret := range tc.wantLeaked {
				if strings.Contains(got, secret) {
					t.Errorf("warning leaked %q: %s", secret, got)
				}
			}
		})
	}
}

func TestAuthLoginAndResolveShareSkippedHeaderWarning(t *testing.T) {
	keyring.MockInit()
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_SERVER", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PC_TEST_LOGIN_SECRET", "test-login-secret")

	const (
		oldEndpoint = "https://old.example/saved/path?token=private-route-secret"
		target      = "https://new.example/api/path"
	)
	f := &config.File{Profiles: map[string]config.Profile{
		"lab": {
			Provider: "pve", Server: "https://old.example/saved/path",
			HeadersServer: oldEndpoint,
			Headers:       config.Headers{"X-Route": "old-route"},
		},
	}}
	if err := config.Save(path, f); err != nil {
		t.Fatal(err)
	}

	var resolveWarning bytes.Buffer
	if _, err := config.Resolve(f, config.Overrides{Profile: "lab", Server: target, Warn: &resolveWarning}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`saved headers for profile "lab" were not sent`,
		`https://old.example/saved/path`,
		`https://new.example/api/path`,
		`select profile "lab" with --profile`,
		`pc config header set`,
	} {
		if !strings.Contains(resolveWarning.String(), want) {
			t.Fatalf("Resolve did not emit expected skipped-header warning containing %q: %q", want, resolveWarning.String())
		}
	}

	var loginErr error
	loginWarning := captureStderr(t, func() {
		_, loginErr = runCLI(t, "auth", "login", target,
			"--token-id", "svc@pve!cli", "--token-secret-ref", "env:PC_TEST_LOGIN_SECRET",
			"--profile", "lab", "--fingerprint", "sha256:AB")
	})
	if loginErr != nil {
		t.Fatalf("auth login: %v", loginErr)
	}
	if loginWarning != resolveWarning.String() {
		t.Errorf("auth login warning %q differs from Resolve warning %q", loginWarning, resolveWarning.String())
	}
	for _, secret := range []string{"private-route-secret", "token=", "target server"} {
		if strings.Contains(loginWarning, secret) {
			t.Errorf("auth login warning leaked or diverged on %q: %s", secret, loginWarning)
		}
	}
}

func TestConfigGetRedactsSensitiveHeadersWithNonStringYAMLKeys(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	contents := []byte(`profiles:
  home:
    provider: pve
    server: https://pve.example:8006
    headers:
      123: route
      X-API-Key: confidential
`)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, dotted := range []string{"profiles.home.headers", "profiles.home"} {
		got, err := runCLI(t, "config", "get", dotted)
		if err != nil {
			t.Fatalf("config get %s: %v", dotted, err)
		}
		if strings.Contains(got, "confidential") {
			t.Errorf("config get %s leaked sensitive header value: %s", dotted, got)
		}
		if !strings.Contains(got, "***redacted***") {
			t.Errorf("config get %s = %q, want redaction marker", dotted, got)
		}
		if !strings.Contains(got, "123") || !strings.Contains(got, "route") {
			t.Errorf("config get %s did not preserve the non-string header key/value: %q", dotted, got)
		}
	}

	got, err := runCLI(t, "config", "get", "profiles.home.headers.X-API-Key")
	if err != nil {
		t.Fatalf("explicit sensitive header leaf read: %v", err)
	}
	if strings.TrimSpace(got) != "confidential" {
		t.Errorf("explicit sensitive header leaf = %q, want confidential", got)
	}
}

func TestConfigSetServerClearsHeadersAndWarns(t *testing.T) {
	path := withTempConfig(t)
	if err := config.Save(path, &config.File{
		Profiles: map[string]config.Profile{
			"home": {
				Provider: "pve",
				Server:   "https://old.example",
				Headers:  config.Headers{"X-Project": "internal"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var setErr error
	stderr := captureStderr(t, func() {
		_, setErr = runCLI(t, "config", "set", "profiles.home.server", "https://new.example")
	})
	if setErr != nil {
		t.Fatal(setErr)
	}
	for _, want := range []string{"profile \"home\" endpoint changed (server or provider)", "saved custom headers were cleared", "pc config header set"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("warning %q does not contain %q", stderr, want)
		}
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers; len(got) != 0 {
		t.Errorf("headers after config set = %#v, want none", got)
	}
}

func TestConfigSetProviderClearsHeadersAndWarns(t *testing.T) {
	path := withTempConfig(t)
	if err := config.Save(path, &config.File{
		Profiles: map[string]config.Profile{
			"home": {
				Provider: "pbs",
				Server:   "https://backup.example",
				Headers:  config.Headers{"X-Project": "internal"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var setErr error
	stderr := captureStderr(t, func() {
		_, setErr = runCLI(t, "config", "set", "profiles.home.provider", "pve")
	})
	if setErr != nil {
		t.Fatal(setErr)
	}
	for _, want := range []string{"profile \"home\" endpoint changed (server or provider)", "saved custom headers were cleared", "pc config header set"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("warning %q does not contain %q", stderr, want)
		}
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers; len(got) != 0 {
		t.Errorf("headers after provider change = %#v, want none", got)
	}
}

func TestConfigSetProviderKeepsHeadersForSameEndpoint(t *testing.T) {
	path := withTempConfig(t)
	if err := config.Save(path, &config.File{
		Profiles: map[string]config.Profile{
			"home": {
				Provider: "pve",
				Server:   "https://pve.example",
				Headers:  config.Headers{"X-Project": "internal"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var setErr error
	stderr := captureStderr(t, func() {
		_, setErr = runCLI(t, "config", "set", "profiles.home.provider", "pdm")
	})
	if setErr != nil {
		t.Fatal(setErr)
	}
	if strings.Contains(stderr, "saved custom headers were cleared") {
		t.Errorf("unexpected cleared-header warning: %q", stderr)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers["X-Project"]; got != "internal" {
		t.Errorf("X-Project = %q, want internal", got)
	}
}

func TestAuthLoginWritesProfileAndKeyring(t *testing.T) {
	keyring.MockInit() // in-memory keyring
	path := withTempConfig(t)

	_, err := runCLI(t, "auth", "login", "https://pve1:8006",
		"--token-id", "svc@pve!cli", "--token-secret", "s3cr3t", "--profile", "lab",
		"--fingerprint", "sha256:AB")
	if err != nil {
		t.Fatalf("auth login: %v", err)
	}

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.CurrentContext != "lab" {
		t.Errorf("current_context = %q, want lab", f.CurrentContext)
	}
	p, ok := f.Profiles["lab"]
	if !ok {
		t.Fatal("profile lab not written")
	}
	if p.Server != "https://pve1:8006" || p.Auth.TokenID != "svc@pve!cli" {
		t.Errorf("profile = %+v", p)
	}
	if p.Auth.Secret != "" {
		t.Errorf("secret should not be inline when keyring works, got %q", p.Auth.Secret)
	}
	const keyringPrefix = "keyring://pve-cli.credentials/"
	if !strings.HasPrefix(p.Auth.SecretRef, keyringPrefix) {
		t.Fatalf("secret_ref = %q, want prefix %q", p.Auth.SecretRef, keyringPrefix)
	}
	account := strings.TrimPrefix(p.Auth.SecretRef, keyringPrefix)
	if got, err := keyring.Get(keyringCredentialService, account); err != nil || got != "s3cr3t" {
		t.Errorf("keyring secret = %q, want s3cr3t", got)
	}
}

func TestNextLoginKeyringAccountUsesNextUnreferencedGeneration(t *testing.T) {
	for _, tc := range []struct {
		name         string
		profiles     map[string]config.Profile
		keyringFloor string
		want         string
	}{
		{name: "no current reference", profiles: map[string]config.Profile{}, want: "lab:1"},
		{name: "next generation", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:4"}},
		}, want: "lab:5"},
		{name: "current generated credential reference", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli.credentials/lab:4"}},
		}, want: "lab:5"},
		{name: "nonce generation reference", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli.credentials/lab:7:0123456789abcdef0123456789abcdef"}},
		}, want: "lab:8"},
		{name: "legacy reference", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab"}},
		}, want: "lab:1"},
		{name: "random-style legacy reference", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:123-abc"}},
		}, want: "lab:1"},
		{name: "candidate referenced by another profile", profiles: map[string]config.Profile{
			"lab":   {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:4"}},
			"other": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli.credentials/lab:5"}},
		}, want: "lab:6"},
		{name: "legacy namespace does not reserve generated account", profiles: map[string]config.Profile{
			"lab":   {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:4"}},
			"other": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:5"}},
		}, want: "lab:5"},
		{name: "keyring floor above config reference wins", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:4"}},
		}, keyringFloor: "8", want: "lab:9"},
		{name: "config reference above keyring floor wins", profiles: map[string]config.Profile{
			"lab": {Auth: config.AuthConfig{SecretRef: "keyring://pve-cli/lab:4"}},
		}, keyringFloor: "2", want: "lab:5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &config.File{Profiles: tc.profiles}
			if got := nextLoginKeyringAccount(f, "lab", tc.keyringFloor); got != tc.want {
				t.Errorf("nextLoginKeyringAccount() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthLoginGenerationSurvivesRestoringOlderConfig(t *testing.T) {
	keyring.MockInit()
	path := withTempConfig(t)
	login := func(secret string) {
		t.Helper()
		if _, err := runCLI(t, "auth", "login", "https://pve1:8006", "--token-id", "svc@pve!cli",
			"--token-secret", secret, "--profile", "lab", "--fingerprint", "sha256:AB"); err != nil {
			t.Fatalf("auth login: %v", err)
		}
	}
	ref := func(want string) string {
		t.Helper()
		f, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return generatedLoginAccountFromRef(t, f.Profiles["lab"].Auth.SecretRef, "lab", want)
	}

	login("credential-1")
	account1 := ref("1")
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	login("credential-2")
	account2 := ref("2")
	if got, err := keyring.Get(keyringCredentialService, account2); err != nil || got != "credential-2" {
		t.Fatalf("second credential = %q, %v; want credential-2", got, err)
	}

	if err := os.WriteFile(path, backup, 0o600); err != nil {
		t.Fatalf("restore first config: %v", err)
	}
	login("credential-3")
	account3 := ref("3")
	if got, err := keyring.Get(keyringCredentialService, account2); err != nil || got != "credential-2" {
		t.Errorf("restored-config login overwrote generation-2 credential %q: %q, %v", account2, got, err)
	}
	if got, err := keyring.Get(keyringCredentialService, account3); err != nil || got != "credential-3" {
		t.Errorf("third credential = %q, %v; want credential-3", got, err)
	}
	if account1 == account2 || account2 == account3 || account1 == account3 {
		t.Errorf("successive login accounts are not unique: %q, %q, %q", account1, account2, account3)
	}
}

func TestAuthLoginGeneratedCredentialsAreIsolatedFromLegacyNamespace(t *testing.T) {
	keyring.MockInit()
	path := withTempConfig(t)
	login := func(profile, secret string) {
		t.Helper()
		if _, err := runCLI(t, "auth", "login", "https://pve1:8006", "--token-id", "svc@pve!cli",
			"--token-secret", secret, "--profile", profile, "--fingerprint", "sha256:AB"); err != nil {
			t.Fatalf("auth login for profile %q: %v", profile, err)
		}
	}
	login("generation:lab", "first-secret")
	login("lab:1", "second-secret")

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// An older binary writes unrestricted profile-derived accounts under
	// pve-cli; that legacy namespace remains isolated from generated credentials.
	if err := keyring.Set(keyringService, "generation:lab:1", "old-version-value"); err != nil {
		t.Fatal(err)
	}
	for profile, wantGeneration := range map[string]string{
		"generation:lab": "1",
		"lab:1":          "1",
	} {
		p, ok := f.Profiles[profile]
		if !ok {
			t.Fatalf("profile %q missing from config", profile)
		}
		_ = generatedLoginAccountFromRef(t, p.Auth.SecretRef, profile, wantGeneration)
		secret, getErr := config.ResolveSecretRef(p.Auth.SecretRef)
		wantSecret := map[string]string{"generation:lab": "first-secret", "lab:1": "second-secret"}[profile]
		if getErr != nil || secret != wantSecret {
			t.Errorf("profile %q resolved credential = %q, %v; want %q", profile, secret, getErr, wantSecret)
		}
	}
	firstAccount := generatedLoginAccountFromRef(t, f.Profiles["generation:lab"].Auth.SecretRef, "generation:lab", "1")
	if got, err := keyring.Get(keyringCredentialService, firstAccount); err != nil || got != "first-secret" {
		t.Errorf("generated credential after legacy write = %q, %v; want first-secret", got, err)
	}
	if got, err := keyring.Get(keyringService, "generation:lab:1"); err != nil || got != "old-version-value" {
		t.Errorf("legacy namespace collision = %q, %v; want old-version-value", got, err)
	}
	if got, err := keyring.Get(keyringGenerationService, "generation:lab:1"); err != nil || got != "1" {
		t.Errorf("second profile marker = %q, %v; want metadata value 1", got, err)
	}
}

func TestAuthLoginSkipsExistingOrphanedKeyringGeneration(t *testing.T) {
	keyring.MockInit()
	path := withTempConfig(t)
	if err := keyring.Set(keyringCredentialService, "lab:1", "abandoned-credential"); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, "auth", "login", "https://pve1:8006", "--token-id", "svc@pve!cli",
		"--token-secret", "new-credential", "--profile", "lab", "--fingerprint", "sha256:AB"); err != nil {
		t.Fatalf("auth login: %v", err)
	}

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	account := generatedLoginAccountFromRef(t, f.Profiles["lab"].Auth.SecretRef, "lab", "2")
	if got, err := keyring.Get(keyringCredentialService, "lab:1"); err != nil || got != "abandoned-credential" {
		t.Errorf("orphaned keyring entry = %q, %v; want abandoned-credential unchanged", got, err)
	}
	if got, err := keyring.Get(keyringCredentialService, account); err != nil || got != "new-credential" {
		t.Errorf("new keyring entry = %q, %v; want new-credential", got, err)
	}
}

func TestAuthLoginDoesNotOverwriteCredentialReferencedByAnotherConfig(t *testing.T) {
	keyring.MockInit()
	root := t.TempDir()
	configA := filepath.Join(root, "config-a.yaml")
	configB := filepath.Join(root, "config-b.yaml")
	const committedRef = "keyring://pve-cli.credentials/lab:1"
	if err := config.Save(configA, &config.File{Profiles: map[string]config.Profile{
		"lab": {Provider: "pve", Server: "https://pve-a.example:8006", Auth: config.AuthConfig{SecretRef: committedRef}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := keyring.Set(keyringCredentialService, "lab:1", "config-a-secret"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PVE_CLI_CONFIG", configB)

	if _, err := runCLI(t, "auth", "login", "https://pve-b.example:8006",
		"--token-id", "svc@pve!cli", "--token-secret", "config-b-secret",
		"--fingerprint", "sha256:AB", "--profile", "lab"); err != nil {
		t.Fatalf("auth login into config B: %v", err)
	}

	fA, err := config.Load(configA)
	if err != nil {
		t.Fatalf("load config A: %v", err)
	}
	if got := fA.Profiles["lab"].Auth.SecretRef; got != committedRef {
		t.Errorf("config A secret_ref changed to %q, want %q", got, committedRef)
	}
	fB, err := config.Load(configB)
	if err != nil {
		t.Fatalf("load config B: %v", err)
	}
	account := generatedLoginAccountFromRef(t, fB.Profiles["lab"].Auth.SecretRef, "lab", "2")
	if got, err := keyring.Get(keyringCredentialService, "lab:1"); err != nil || got != "config-a-secret" {
		t.Errorf("config A keyring account = %q, %v; want original secret intact", got, err)
	}
	if got, err := keyring.Get(keyringCredentialService, account); err != nil || got != "config-b-secret" {
		t.Errorf("config B keyring account = %q, %v; want config-b-secret", got, err)
	}
}

func TestAuthLoginAbortsWhenCandidateCheckFails(t *testing.T) {
	keyring.MockInitWithError(errors.New("keyring lookup unavailable"))
	t.Cleanup(keyring.MockInit)
	previousGet := getLoginCredential
	var checkedCredentialCandidates []string
	getLoginCredential = func(service, account string) (string, error) {
		if service == keyringCredentialService {
			checkedCredentialCandidates = append(checkedCredentialCandidates, account)
		}
		return keyring.Get(service, account)
	}
	t.Cleanup(func() { getLoginCredential = previousGet })
	path := withTempConfig(t)
	_, err := runCLI(t, "auth", "login", "https://pve.example:8006",
		"--token-id", "svc@pve!cli", "--token-secret", "inline-secret",
		"--fingerprint", "sha256:AB", "--profile", "lab")
	if err == nil || !strings.Contains(err.Error(), "inspect keyring") {
		t.Fatalf("auth login with unreadable candidate lookup error = %v, want abort", err)
	}
	if len(checkedCredentialCandidates) != 1 || checkedCredentialCandidates[0] != "lab:1" {
		t.Errorf("production candidate lookups = %q, want the legacy candidate that failed closed", checkedCredentialCandidates)
	}
	if strings.Contains(err.Error(), "inline-secret") {
		t.Errorf("keyring lookup error exposed the credential: %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Errorf("candidate lookup failure wrote config (stat error %v)", statErr)
	}
}

func TestAuthLoginFallsBackInlineWhenCredentialSetFailsAfterCandidateCheck(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockInit)
	path := withTempConfig(t)
	previousStore := storeLoginCredential
	previousGet := getLoginCredential
	stagedCandidate := ""
	lookedUpCandidates := make(map[string]error)
	getLoginCredential = func(service, account string) (string, error) {
		value, err := keyring.Get(service, account)
		if service == keyringCredentialService {
			lookedUpCandidates[account] = err
		}
		return value, err
	}
	storeLoginCredential = func(service, account, _ string) error {
		generation, parsed := loginCredentialAccountGeneration("lab", account)
		_, nonce, hasNonce := strings.Cut(strings.TrimPrefix(account, "lab:"), ":")
		if service != keyringCredentialService || !parsed || generation != "1" || !hasNonce || !isLoginCredentialNonce(nonce) {
			t.Errorf("unexpected candidate passed to keyring Set: %s/%s", service, account)
		}
		stagedCandidate = account
		return errors.New("keyring Set unavailable")
	}
	t.Cleanup(func() {
		storeLoginCredential = previousStore
		getLoginCredential = previousGet
	})
	var stderr string
	var loginErr error
	stderr = captureStderr(t, func() {
		_, loginErr = runCLI(t, "auth", "login", "https://pve.example:8006",
			"--token-id", "svc@pve!cli", "--token-secret", "inline-secret",
			"--fingerprint", "sha256:AB", "--profile", "lab")
	})
	if loginErr != nil {
		t.Fatalf("auth login after confirmed-absent candidate and failed Set: %v", loginErr)
	}
	if stagedCandidate == "" || !errors.Is(lookedUpCandidates[stagedCandidate], keyring.ErrNotFound) {
		t.Fatalf("production lookup did not confirm the staged nonce candidate %q absent; lookups=%v", stagedCandidate, lookedUpCandidates)
	}
	if strings.Contains(stderr, "inline-secret") {
		t.Errorf("keyring Set warning exposed the credential: %q", stderr)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	auth := f.Profiles["lab"].Auth
	if auth.Secret != "inline-secret" || auth.SecretRef != "" {
		t.Errorf("auth after confirmed-absent candidate Set failure = %+v, want inline fallback", auth)
	}
}

func TestAuthLoginRetainsUnsharedPreviousKeyringEntry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool
	}{
		{name: "unshared legacy entry is retained"},
		{name: "entry referenced by another profile is retained", shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyring.MockInit()
			noTTY(t)
			path := withTempConfig(t)
			const oldRef = "keyring://pve-cli/lab"
			if err := keyring.Set("pve-cli", "lab", "old-secret"); err != nil {
				t.Fatal(err)
			}
			profiles := map[string]config.Profile{
				"lab": {
					Provider: "pve", Server: "https://pve1:8006",
					Auth: config.AuthConfig{Type: "token", TokenID: "old@pam!token", SecretRef: oldRef},
				},
			}
			if tc.shared {
				profiles["other"] = config.Profile{
					Provider: "pve", Server: "https://pve2:8006",
					Auth: config.AuthConfig{Type: "token", TokenID: "other@pam!token", SecretRef: oldRef},
				}
			}
			if err := config.Save(path, &config.File{Profiles: profiles}); err != nil {
				t.Fatal(err)
			}

			if _, err := runCLI(t, "auth", "login", "https://pve1:8006", "--token-id", "new@pam!token",
				"--token-secret", "new-secret", "--profile", "lab", "--fingerprint", "sha256:AB"); err != nil {
				t.Fatalf("auth login: %v", err)
			}

			got, err := keyring.Get("pve-cli", "lab")
			if err != nil || got != "old-secret" {
				t.Errorf("previous credential (shared=%t) = %q, %v; want old-secret retained", tc.shared, got, err)
			}
		})
	}
}

func TestConfigViewRedactsInlineSecret(t *testing.T) {
	path := withTempConfig(t)
	if err := config.Save(path, &config.File{
		Profiles: map[string]config.Profile{
			"x": {Provider: "pve", Server: "https://h:8006",
				Auth: config.AuthConfig{Type: "token", TokenID: "a!b", Secret: "PLAINTEXT"},
				Headers: map[string]string{
					"X-API-Token":          "TOKENVALUE",
					"X-API-Key":            "KEYVALUE",
					"X-Gateway-Credential": "CREDENTIALVALUE",
					"X-Bearer-Token":       "BEARERVALUE",
					"X-Session-ID":         "SESSIONVALUE",
					"X-JWT":                "JWTVALUE",
					"X-Passwd":             "PASSWDVALUE",
					"X-Proxy-Project":      "visible-value",
				}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, "config", "view")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"PLAINTEXT", "TOKENVALUE", "KEYVALUE", "CREDENTIALVALUE", "BEARERVALUE",
		"SESSIONVALUE", "JWTVALUE", "PASSWDVALUE",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("config view leaked %s:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "redacted") {
		t.Errorf("expected redaction marker:\n%s", out)
	}
	if !strings.Contains(out, "visible-value") {
		t.Errorf("non-sensitive header value should remain visible:\n%s", out)
	}
}

func TestConfigViewSanitizesHeadersServerWithoutChangingConfig(t *testing.T) {
	path := withTempConfig(t)
	const endpoint = "https://route-user:route-password@pve.example/gateway?token=route-query-secret#route-fragment-secret"
	if err := config.Save(path, &config.File{Profiles: map[string]config.Profile{
		"home": {Provider: "pve", Server: "https://pve.example:8006", HeadersServer: endpoint},
	}}); err != nil {
		t.Fatal(err)
	}

	out, err := runCLI(t, "config", "view")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "headers_server: https://pve.example/gateway") {
		t.Errorf("config view omitted the sanitized header endpoint:\n%s", out)
	}
	for _, secret := range []string{"route-user", "route-password", "route-query-secret", "route-fragment-secret"} {
		if strings.Contains(out, secret) {
			t.Errorf("config view leaked %q:\n%s", secret, out)
		}
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].HeadersServer; got != endpoint {
		t.Errorf("config view changed persisted headers_server to %q, want original endpoint", got)
	}
}

func TestConfigHeaderCommandsPersistAndSelectProfile(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_OUTPUT", "")
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts: map[string]config.Context{
			"home": {Profile: "home-profile"},
			"corp": {Profile: "corp-profile"},
		},
		Profiles: map[string]config.Profile{
			"home-profile": {Provider: "pve", Server: "https://home:8006"},
			"corp-profile": {Provider: "pve", Server: "https://corp:8006"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, "config", "header", "set", "x-zebra: z"); err != nil {
		t.Fatalf("set on current profile: %v", err)
	}
	if _, err := runCLI(t, "config", "header", "set", "x-alpha: a home"); err != nil {
		t.Fatalf("set second current-profile header: %v", err)
	}
	if _, err := runCLI(t, "--context", "corp", "config", "header", "set", "x-alpha: a"); err != nil {
		t.Fatalf("set on selected context: %v", err)
	}
	endpoint, err := runCLI(t, "config", "get", "profiles.home-profile.headers_server")
	if err != nil {
		t.Fatalf("get headers_server: %v", err)
	}
	if strings.TrimSpace(endpoint) != "https://home:8006" {
		t.Errorf("headers_server = %q, want normalized home endpoint", endpoint)
	}
	view, err := runCLI(t, "config", "view")
	if err != nil {
		t.Fatalf("config view with headers_server: %v", err)
	}
	if !strings.Contains(view, "headers_server: https://home:8006") {
		t.Errorf("config view omitted saved header endpoint:\n%s", view)
	}
	list, err := runCLI(t, "config", "header", "list")
	if err != nil {
		t.Fatal(err)
	}
	if list != "X-Alpha\nX-Zebra\n" {
		t.Errorf("current profile headers = %q, want canonical sorted names only", list)
	}
	withValues, err := runCLI(t, "config", "header", "list", "--show-values")
	if err != nil {
		t.Fatal(err)
	}
	if withValues != "X-Alpha: a home\nX-Zebra: z\n" {
		t.Errorf("current profile headers with values = %q", withValues)
	}

	t.Setenv("PVE_CLI_PROFILE", "corp-profile")
	list, err = runCLI(t, "config", "header", "list")
	if err != nil {
		t.Fatal(err)
	}
	if list != "X-Alpha\n" {
		t.Errorf("env-selected profile headers = %q", list)
	}
	t.Setenv("PVE_CLI_PROFILE", "")

	if _, err := runCLI(t, "--context", "corp", "config", "header", "remove", "x-alpha"); err != nil {
		t.Fatalf("remove header: %v", err)
	}
	if _, err := runCLI(t, "--context", "corp", "config", "header", "remove", "X-Alpha"); err != nil {
		t.Fatalf("idempotent remove: %v", err)
	}

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Profiles["home-profile"].Headers["X-Zebra"]; !ok {
		t.Errorf("home header was not persisted: %#v", f.Profiles["home-profile"].Headers)
	}
	if len(f.Profiles["corp-profile"].Headers) != 0 {
		t.Errorf("corp header was not removed: %#v", f.Profiles["corp-profile"].Headers)
	}
	if got := f.Profiles["corp-profile"].HeadersServer; got != "" {
		t.Errorf("headers_server after removing last header = %q, want empty", got)
	}
}

func TestConfigHeaderEditsSerializeWithLoginCommit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		wantAdded  bool
		wantRemove bool
	}{
		{name: "set", args: []string{"config", "header", "set", "X-Added: added"}, wantAdded: true},
		{name: "remove", args: []string{"config", "header", "remove", "X-Remove"}, wantRemove: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyring.MockInit()
			path := withTempConfig(t)
			t.Setenv("PVE_CLI_PROFILE", "")
			t.Setenv("PVE_CLI_CONTEXT", "")
			if err := config.Save(path, &config.File{
				CurrentContext: "home",
				Contexts:       map[string]config.Context{"home": {Profile: "home"}},
				Profiles: map[string]config.Profile{
					"home": {
						Provider: "pve", Server: "https://pve.example:8006",
						Headers:       config.Headers{"X-Keep": "keep", "X-Remove": "remove"},
						HeadersServer: "https://pve.example:8006",
					},
				},
			}); err != nil {
				t.Fatal(err)
			}

			loginAtSave := make(chan struct{})
			finishLoginSave := make(chan struct{})
			var releaseLoginSave sync.Once
			releaseLogin := func() { releaseLoginSave.Do(func() { close(finishLoginSave) }) }
			loginResult := make(chan error, 1)
			loginDone := make(chan struct{})
			loginJoined := false
			go func() {
				defer close(loginDone)
				loginResult <- commitLoginProfileWithSave(
					path, "home", "login-secret", config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
					func(f *config.File, auth config.AuthConfig) error {
						profile := f.Profiles["home"]
						profile.Auth = auth
						f.Profiles["home"] = profile
						return nil
					},
					func(path string, f *config.File) error {
						close(loginAtSave)
						<-finishLoginSave
						return config.Save(path, f)
					},
				)
			}()
			t.Cleanup(func() {
				releaseLogin()
				if loginJoined {
					return
				}
				select {
				case <-loginDone:
					loginJoined = true
				case <-time.After(5 * time.Second):
					t.Error("login commit did not finish after releasing its config save")
				}
			})

			select {
			case <-loginAtSave:
			case <-loginDone:
				loginJoined = true
				t.Fatalf("login commit returned before its save callback: %v", <-loginResult)
			case <-time.After(5 * time.Second):
				t.Fatal("login commit did not reach its save callback")
			}

			headerResult := make(chan error, 1)
			headerDone := make(chan struct{})
			lockAttempted := make(chan struct{}, 1)
			previousObserver := loginCredentialProcessGateAttemptObserver
			loginCredentialProcessGateAttemptObserver = func() {
				select {
				case lockAttempted <- struct{}{}:
				default:
				}
			}
			t.Cleanup(func() { loginCredentialProcessGateAttemptObserver = previousObserver })
			go func() {
				defer close(headerDone)
				_, err := runCLI(t, tc.args...)
				headerResult <- err
			}()
			select {
			case <-lockAttempted:
				if len(loginCredentialProcessGate) != 1 {
					releaseLogin()
					t.Fatalf("header %s reached lock acquisition without the login transaction holding the process gate", tc.name)
				}
			case <-headerDone:
				editErr := <-headerResult
				releaseLogin()
				t.Fatalf("header %s finished before its lock attempt was observed: %v", tc.name, editErr)
			case <-time.After(5 * time.Second):
				releaseLogin()
				t.Fatalf("header %s did not reach lock acquisition", tc.name)
			}
			releaseLogin()

			if err := <-loginResult; err != nil {
				t.Fatalf("login commit: %v", err)
			}
			<-loginDone
			loginJoined = true
			if err := <-headerResult; err != nil {
				t.Fatalf("header %s: %v", tc.name, err)
			}
			<-headerDone

			f, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			profile := f.Profiles["home"]
			generatedLoginAccountFromRef(t, profile.Auth.SecretRef, "home", "1")
			if got, ok := profile.Headers["X-Keep"]; !ok || got != "keep" {
				t.Errorf("login/header transaction lost retained header: %#v", profile.Headers)
			}
			if got, ok := profile.Headers["X-Added"]; ok != tc.wantAdded || (ok && got != "added") {
				t.Errorf("set result header = %q, present %t; want present %t", got, ok, tc.wantAdded)
			}
			if _, ok := profile.Headers["X-Remove"]; ok == tc.wantRemove {
				t.Errorf("remove result header present %t, want %t", ok, !tc.wantRemove)
			}
		})
	}
}

func TestConfigHeaderEditsPreserveUnrelatedYAMLAndNoOpRemove(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	const original = `# file-level comment
current_context: home
future_root_option: keep-root
contexts:
  home:
    profile: home
profiles:
  home:
    provider: pve
    server: https://pve.example:8006
    # comment beside a future field
    future_profile_option: keep-profile
    headers:
      X-Keep: retained # comment on existing header
    headers_server: https://pve.example:8006
  unrelated:
    provider: pve
    server: https://other.example:8006
    future_profile_option: keep-other
`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "header", "set", "X-Added: added"); err != nil {
		t.Fatalf("set header: %v", err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# file-level comment", "future_root_option: keep-root", "# comment beside a future field",
		"future_profile_option: keep-profile", "X-Keep: retained # comment on existing header",
		"X-Added: added", "future_profile_option: keep-other",
	} {
		if !strings.Contains(string(updated), want) {
			t.Errorf("header set discarded YAML content %q:\n%s", want, updated)
		}
	}

	if _, err := runCLI(t, "config", "header", "remove", "X-Added"); err != nil {
		t.Fatalf("remove header: %v", err)
	}
	beforeNoop, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "header", "remove", "X-Not-Present"); err != nil {
		t.Fatalf("idempotent remove: %v", err)
	}
	afterNoop, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeNoop, afterNoop) {
		t.Errorf("no-op remove rewrote the config:\nbefore:\n%s\nafter:\n%s", beforeNoop, afterNoop)
	}
	if strings.Contains(string(afterNoop), "X-Added:") || !strings.Contains(string(afterNoop), "X-Keep: retained") {
		t.Errorf("remove did not update only the selected header field:\n%s", afterNoop)
	}
}

func TestConfigHeaderSetRejectsQueryAndFragmentDelimiters(t *testing.T) {
	for _, tc := range []struct {
		name      string
		server    string
		sensitive []string
	}{
		{
			name:      "query",
			server:    "https://private-user:private-pass@pve.example:8006/api?token=private-query",
			sensitive: []string{"private-user", "private-pass", "private-query"},
		},
		{name: "fragment", server: "https://pve.example:8006/api#"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := withTempConfig(t)
			t.Setenv("PVE_CLI_PROFILE", "")
			t.Setenv("PVE_CLI_CONTEXT", "")
			if err := config.Save(path, &config.File{
				CurrentContext: "home",
				Contexts:       map[string]config.Context{"home": {Profile: "home"}},
				Profiles:       map[string]config.Profile{"home": {Provider: "pve", Server: tc.server}},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := runCLI(t, "config", "header", "set", "X-Route: gateway"); err == nil || !strings.Contains(err.Error(), "server URL must not include a query or fragment") {
				t.Fatalf("set error = %v, want rejected query/fragment URL", err)
			} else {
				for _, sensitive := range tc.sensitive {
					if strings.Contains(err.Error(), sensitive) {
						t.Errorf("URL validation error exposed %q: %v", sensitive, err)
					}
				}
			}
			f, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(f.Profiles["home"].Headers) != 0 {
				t.Errorf("invalid URL saved headers: %#v", f.Profiles["home"].Headers)
			}
		})
	}

	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles:       map[string]config.Profile{"home": {Provider: "pve", Server: "https://pve.example:8006/gateway%3Ftenant"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "header", "set", "X-Route: gateway"); err != nil {
		t.Fatalf("escaped question mark in URL path should be allowed: %v", err)
	}
}

func TestConfigHeaderSetRejectsMismatchedBinding(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	const oldRoute = "https://gateway.example:8006"
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{
			"home": {
				Provider: "pve", Server: "https://home.example:8006",
				Headers: config.Headers{"X-Existing-Route": "gateway"}, HeadersServer: oldRoute,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, "config", "header", "set", "X-New: value"); err == nil ||
		!strings.Contains(err.Error(), "bound to a different endpoint") ||
		!strings.Contains(err.Error(), "pc config header remove") || !strings.Contains(err.Error(), "--rebind") {
		t.Fatalf("mismatched header binding error = %v, want remove/--rebind guidance", err)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.Profiles["home"]
	if len(profile.Headers) != 1 || profile.Headers["X-Existing-Route"] != "gateway" || profile.HeadersServer != oldRoute {
		t.Errorf("rejected set modified the retained headers/binding: %+v", profile)
	}
}

func TestConfigHeaderSetRebindReplacesRetainedHeaders(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{
			"home": {
				Provider: "pve", Server: "https://home.example",
				Headers: config.Headers{"X-Old-Gateway-Credential": "secret"}, HeadersServer: "https://gateway.example:8006",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, "config", "header", "set", "--rebind", "X-New-Route: local"); err != nil {
		t.Fatalf("set --rebind: %v", err)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.Profiles["home"]
	if len(profile.Headers) != 1 || profile.Headers["X-New-Route"] != "local" {
		t.Errorf("--rebind headers = %#v, want only the newly set header", profile.Headers)
	}
	if profile.HeadersServer != "https://home.example:443" {
		t.Errorf("--rebind binding = %q, want normalized current endpoint", profile.HeadersServer)
	}
}

func TestConfigHeaderSetAddsToMatchingBinding(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{
			"home": {
				Provider: "pve", Server: "https://home.example:443",
				Headers: config.Headers{"X-Existing-Route": "gateway"}, HeadersServer: "https://HOME.example/",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, "config", "header", "set", "X-New-Route: local"); err != nil {
		t.Fatalf("set with matching binding: %v", err)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.Profiles["home"]
	if len(profile.Headers) != 2 || profile.Headers["X-Existing-Route"] != "gateway" || profile.Headers["X-New-Route"] != "local" {
		t.Errorf("matching-binding add headers = %#v, want existing and new headers", profile.Headers)
	}
	if profile.HeadersServer != "https://home.example:443" {
		t.Errorf("matching-binding add binding = %q, want normalized current endpoint", profile.HeadersServer)
	}
}

func TestConfigHeaderSetRejectsUnnormalizableEndpoint(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		name := "ordinary set"
		args := []string{"config", "header", "set", "X-New-Route: local"}
		if rebind {
			name = "rebind"
			args = []string{"config", "header", "set", "--rebind", "X-New-Route: local"}
		}
		t.Run(name, func(t *testing.T) {
			path := withTempConfig(t)
			t.Setenv("PVE_CLI_PROFILE", "")
			t.Setenv("PVE_CLI_CONTEXT", "")
			const server = "https://private-user:private-pass@bücher.example:8006/path"
			const oldBinding = "https://old-gateway.example:8006"
			if err := config.Save(path, &config.File{
				CurrentContext: "home",
				Contexts:       map[string]config.Context{"home": {Profile: "home"}},
				Profiles: map[string]config.Profile{"home": {
					Provider: "pve", Server: server,
					Headers: config.Headers{"X-Existing-Route": "preserve-me"}, HeadersServer: oldBinding,
				}},
			}); err != nil {
				t.Fatal(err)
			}

			_, err := runCLI(t, args...)
			if err == nil || !strings.Contains(err.Error(), "ASCII hostname") || !strings.Contains(err.Error(), "IDNA/Punycode") {
				t.Fatalf("set error = %v, want normalization guidance", err)
			}
			for _, sensitive := range []string{"private-user", "private-pass", "bücher.example"} {
				if strings.Contains(err.Error(), sensitive) {
					t.Errorf("normalization error exposed %q: %v", sensitive, err)
				}
			}
			f, loadErr := config.Load(path)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			profile := f.Profiles["home"]
			if len(profile.Headers) != 1 || profile.Headers["X-Existing-Route"] != "preserve-me" || profile.HeadersServer != oldBinding {
				t.Errorf("rejected set changed existing headers/binding: %+v", profile)
			}
		})
	}
}

func TestConfigHeaderListToleratesMalformedAndReservedKeys(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_OUTPUT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{
			"home": {Provider: "pve", Server: "https://home:8006", Headers: config.Headers{
				"Bad Name": "malformed-value", "authorization": "sensitive-value", "x-valid": "visible-value",
			}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	list, err := runCLI(t, "config", "header", "list")
	if err != nil {
		t.Fatalf("list malformed/reserved headers: %v", err)
	}
	if list != "Bad Name\nX-Valid\nauthorization\n" {
		t.Errorf("header list = %q, want raw malformed/reserved names and canonical valid name", list)
	}
	if strings.Contains(list, "value") {
		t.Errorf("default header list leaked values: %q", list)
	}
	withValues, err := runCLI(t, "config", "header", "list", "--show-values")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(withValues, "Bad Name: malformed-value") || !strings.Contains(withValues, "authorization: sensitive-value") {
		t.Errorf("--show-values output missing malformed/reserved entries: %q", withValues)
	}
}

func TestConfigHeaderListStructuredOutput(t *testing.T) {
	withTempConfig(t)
	t.Setenv("PVE_CLI_OUTPUT", "")
	if err := config.Save(config.DefaultPath(), &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{
			"home": {Provider: "pve", Server: "https://home:8006", Headers: config.Headers{
				"x-zebra": "zebra-secret", "x-alpha": "alpha-secret",
			}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	decode := func(format, raw string) []map[string]any {
		t.Helper()
		var got []map[string]any
		var err error
		switch format {
		case "json":
			err = json.Unmarshal([]byte(raw), &got)
		case "yaml":
			if json.Valid([]byte(raw)) {
				t.Fatalf("YAML output is valid JSON: %q", raw)
			}
			err = yaml.Unmarshal([]byte(raw), &got)
		default:
			t.Fatalf("unsupported test format %q", format)
		}
		if err != nil {
			t.Fatalf("decode %s header list %q: %v", format, raw, err)
		}
		return got
	}

	for _, format := range []string{"json", "yaml"} {
		t.Run(format, func(t *testing.T) {
			out, err := runCLI(t, "config", "header", "list", "--format", format)
			if err != nil {
				t.Fatalf("list with %s: %v", format, err)
			}
			got := decode(format, out)
			if len(got) != 2 || got[0]["name"] != "X-Alpha" || got[1]["name"] != "X-Zebra" {
				t.Fatalf("%s header list = %#v, want sorted header-name objects", format, got)
			}
			for _, entry := range got {
				if len(entry) != 1 {
					t.Errorf("default %s entry exposes extra fields: %#v", format, entry)
				}
				if _, exists := entry["value"]; exists {
					t.Errorf("default %s output exposed a header value: %#v", format, entry)
				}
			}

			out, err = runCLI(t, "config", "header", "list", "--show-values", "--format", format)
			if err != nil {
				t.Fatalf("list with values in %s: %v", format, err)
			}
			got = decode(format, out)
			if len(got) != 2 || got[0]["name"] != "X-Alpha" || got[0]["value"] != "alpha-secret" ||
				got[1]["name"] != "X-Zebra" || got[1]["value"] != "zebra-secret" {
				t.Errorf("%s header list with values = %#v, want sorted names and values", format, got)
			}
		})
	}
}

func TestConfigHeaderListOutputFormatPrecedenceWithoutCredentials(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{"home": {
			Provider: "pve", Server: "https://home.example:8006",
			Auth:     config.AuthConfig{SecretRef: "keyring://missing/never-resolve"},
			Defaults: config.ProfileDefault{Output: "yaml"},
			Headers:  config.Headers{"X-Route": "secret-route"},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name          string
		profileFormat string
		envFormat     string
		flagFormat    string
		wantFormat    string
	}{
		{name: "profile default", profileFormat: "yaml", wantFormat: "yaml"},
		{name: "environment JSON overrides profile YAML", profileFormat: "yaml", envFormat: "json", wantFormat: "json"},
		{name: "explicit JSON overrides environment YAML", profileFormat: "yaml", envFormat: "yaml", flagFormat: "json", wantFormat: "json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			profile := f.Profiles["home"]
			profile.Defaults.Output = tc.profileFormat
			f.Profiles["home"] = profile
			if err := config.Save(path, f); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PVE_CLI_OUTPUT", tc.envFormat)
			args := []string{"config", "header", "list"}
			if tc.flagFormat != "" {
				args = append(args, "--format", tc.flagFormat)
			}
			out, err := runCLI(t, args...)
			if err != nil {
				t.Fatalf("header list: %v", err)
			}
			if tc.wantFormat == "json" {
				var got []map[string]any
				if err := json.Unmarshal([]byte(out), &got); err != nil {
					t.Fatalf("expected JSON output, got %q: %v", out, err)
				}
				if len(got) != 1 || got[0]["name"] != "X-Route" || len(got[0]) != 1 {
					t.Errorf("header JSON = %#v, want name-only array", got)
				}
			} else {
				if json.Valid([]byte(out)) {
					t.Fatalf("expected YAML, but output is valid JSON: %q", out)
				}
				var got []map[string]any
				if err := yaml.Unmarshal([]byte(out), &got); err != nil {
					t.Fatalf("expected YAML output, got %q: %v", out, err)
				}
				if len(got) != 1 || got[0]["name"] != "X-Route" || len(got[0]) != 1 {
					t.Errorf("header YAML = %#v, want name-only array", got)
				}
			}
			if strings.Contains(out, "secret-route") {
				t.Errorf("header output leaked a value: %q", out)
			}
		})
	}
}

func TestConfigHeaderRemoveMalformedRawName(t *testing.T) {
	path := withTempConfig(t)
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{
			"home": {Provider: "pve", Server: "https://home:8006", Headers: config.Headers{"Bad Header": "legacy"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "header", "remove", "bad header"); err != nil {
		t.Fatalf("remove malformed raw name: %v", err)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Profiles["home"].Headers) != 0 {
		t.Errorf("malformed header was not removed: %#v", f.Profiles["home"].Headers)
	}
}

func TestConfigHeaderRemoveNoOpPreservesConfigBytes(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	want := []byte(`# hand-maintained comment must survive an idempotent remove
current_context: home
unknown_top_level: retain-me
contexts:
  home:
    profile: home
profiles:
  home:
    provider: pve
    server: https://home.example:8006
    unknown_profile_field: retain-me-too
`)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "header", "remove", "X-Absent"); err != nil {
		t.Fatalf("idempotent header remove: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("no-op remove rewrote config bytes:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestConfigHeaderCommandsRequireSelectedProfile(t *testing.T) {
	path := withTempConfig(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	if err := config.Save(path, &config.File{Profiles: map[string]config.Profile{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "header", "list"); err == nil || !strings.Contains(err.Error(), "no profile selected") {
		t.Fatalf("expected clear no-profile error, got %v", err)
	}
}

func TestGlobalHeaderFlagReachesAPIRequest(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.Header.Get("X-Proxy-Route"):
		default:
		}
		_, _ = w.Write([]byte(`{"data":{"version":"test"}}`))
	}))
	defer srv.Close()
	args := append([]string{"--header", "x-proxy-route: front"}, withCreds(srv, "raw", "version")...)
	if _, err := runCLI(t, args...); err != nil {
		t.Fatalf("raw version with --header: %v", err)
	}
	select {
	case route := <-got:
		if route != "front" {
			t.Errorf("API request custom header = %q, want front", route)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("API request did not reach the test handler")
	}
}

func TestConfigInit(t *testing.T) {
	path := withTempConfig(t)
	if _, err := runCLI(t, "config", "init"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config init did not create %s", path)
	}
}
