package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetValueCoercesTypesSoConfigStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	// String, number, and bool values into typed fields.
	mustSet := func(dotted, value string) {
		t.Helper()
		_, err := SetValue(path, dotted, value)
		if err != nil {
			t.Fatal(err)
		}
	}
	mustSet("profiles.x.server", "https://pve1:8006")
	mustSet("profiles.x.provider", "pve")
	mustSet("profiles.x.rate_limit.qps", "20")
	mustSet("profiles.x.tls.verify", "false")

	// The config must still load via the typed struct (regression: previously
	// "20"/"false" were written as strings and broke typed loading).
	f, err := Load(path)
	if err != nil {
		t.Fatalf("config no longer loads after typed set: %v", err)
	}
	p := f.Profiles["x"]
	if p.Server != "https://pve1:8006" {
		t.Errorf("server = %q", p.Server)
	}
	if p.RateLimit.QPS != 20 {
		t.Errorf("rate_limit.qps = %v, want 20", p.RateLimit.QPS)
	}
	if p.TLS.Verify == nil || *p.TLS.Verify != false {
		t.Errorf("tls.verify = %v, want false", p.TLS.Verify)
	}
}

func TestSetValueClearsHeadersWhenProfileServerChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")

	cleared, err := SetValue(path, "profiles.home.server", "https://pve.example:8006")
	if err != nil {
		t.Fatal(err)
	}
	if !cleared {
		t.Fatal("SetValue reported no cleared headers after the endpoint changed")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers; len(got) != 0 {
		t.Errorf("headers after server change = %#v, want none", got)
	}
	if got := f.Profiles["home"].HeadersServer; got != "" {
		t.Errorf("headers_server after server change = %q, want empty", got)
	}
}

func TestSetValueKeepsHeadersWhenProfileServerIsSemanticallySame(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")

	cleared, err := SetValue(path, "profiles.home.server", "https://PVE.example:443/")
	if err != nil {
		t.Fatal(err)
	}
	if cleared {
		t.Fatal("SetValue reported cleared headers for the same endpoint")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers["X-Request-Source"]; got != "source-pc" {
		t.Errorf("X-Request-Source = %q, want source-pc", got)
	}
}

func TestSetValueClearsHeadersWhenEncodedPathSeparatorChanges(t *testing.T) {
	for _, tc := range []struct {
		name, oldServer, newServer string
	}{
		{name: "encoded to literal", oldServer: "https://h/a%2Fb", newServer: "https://h/a/b"},
		{name: "literal to encoded", oldServer: "https://h/a/b", newServer: "https://h/a%2Fb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			writeProfileWithHeaders(t, path, tc.oldServer, "pve")

			cleared, err := SetValue(path, "profiles.home.server", tc.newServer)
			if err != nil {
				t.Fatal(err)
			}
			if !cleared {
				t.Fatal("SetValue reported no cleared headers after the endpoint route changed")
			}
			f, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.Profiles["home"].Headers; len(got) != 0 {
				t.Errorf("headers after route change = %#v, want none", got)
			}
		})
	}
}

func TestSetValueClearsHeadersWhenProviderChangeChangesEndpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pbs.example", "pbs")

	cleared, err := SetValue(path, "profiles.home.provider", "pve")
	if err != nil {
		t.Fatal(err)
	}
	if !cleared {
		t.Fatal("SetValue reported no cleared headers after the provider changed the endpoint")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers; len(got) != 0 {
		t.Errorf("headers after provider change = %#v, want none", got)
	}
}

func TestSetValueKeepsHeadersWhenProviderChangeKeepsEndpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")

	cleared, err := SetValue(path, "profiles.home.provider", "pdm")
	if err != nil {
		t.Fatal(err)
	}
	if cleared {
		t.Fatal("SetValue reported cleared headers for a provider change with the same endpoint")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers["X-Request-Source"]; got != "source-pc" {
		t.Errorf("X-Request-Source = %q, want source-pc", got)
	}
}

func TestSetValueUsesDefaultProviderWhenCheckingServerChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "")

	cleared, err := SetValue(path, "profiles.home.server", "https://pve.example:443")
	if err != nil {
		t.Fatal(err)
	}
	if cleared {
		t.Fatal("SetValue reported cleared headers for equivalent default-PVE endpoints")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers["X-Request-Source"]; got != "source-pc" {
		t.Errorf("X-Request-Source = %q, want source-pc", got)
	}
}

func TestSetValueClearsHeadersWhenNewEndpointCannotBeParsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")

	cleared, err := SetValue(path, "profiles.home.server", "not a URL")
	if err != nil {
		t.Fatal(err)
	}
	if !cleared {
		t.Fatal("SetValue reported no cleared headers for an unparseable endpoint")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers; len(got) != 0 {
		t.Errorf("headers after unparseable endpoint change = %#v, want none", got)
	}
}

func TestSetValueKeepsHeadersForNonServerKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")

	cleared, err := SetValue(path, "profiles.home.auth.secret", "new-secret")
	if err != nil {
		t.Fatal(err)
	}
	if cleared {
		t.Fatal("SetValue reported cleared headers for a non-server key")
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers["X-Request-Source"]; got != "source-pc" {
		t.Errorf("X-Request-Source = %q, want source-pc", got)
	}
}

func TestSetValueRejectsDirectProfileHeaderWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")

	for _, dotted := range []string{
		"profiles.home.headers",
		"profiles.home.headers.X-Request-Source",
		"profiles.home.headers.Authorization",
		"profiles.home.headers_server",
		"profiles.home.headers_server.host",
	} {
		t.Run(dotted, func(t *testing.T) {
			if _, err := SetValue(path, dotted, "overwritten"); err == nil || !strings.Contains(err.Error(), "pc config header set") {
				t.Fatalf("SetValue(%q) error = %v, want header-management guidance", dotted, err)
			}
		})
	}

	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers["X-Request-Source"]; got != "source-pc" {
		t.Errorf("rejected write changed the header to %q", got)
	}
}

func TestSetValueStillWritesNonHeaderProfileKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")
	if _, err := SetValue(path, "profiles.home.defaults.output", "json"); err != nil {
		t.Fatalf("SetValue(non-header key): %v", err)
	}
	got, err := GetValue(path, "profiles.home.defaults.output")
	if err != nil {
		t.Fatal(err)
	}
	if got != "json" {
		t.Errorf("output = %q, want json", got)
	}
}

func TestGetValueRedactsAggregateSecretsAndSensitiveHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeProfileWithHeaders(t, path, "https://pve.example", "pve")
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.Profiles["home"]
	profile.Auth.Secret = "profile-secret"
	profile.HeadersServer = "https://route-user:route-password@pve.example/gateway?token=route-query-secret#route-fragment-secret"
	f.Profiles["home"] = profile
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}

	for _, dotted := range []string{"profiles.home", "profiles.home.headers"} {
		got, err := GetValue(path, dotted)
		if err != nil {
			t.Fatalf("GetValue(%q): %v", dotted, err)
		}
		for _, secret := range []string{
			"profile-secret", "Bearer header-secret", "route-user", "route-password",
			"route-query-secret", "route-fragment-secret",
		} {
			if strings.Contains(got, secret) {
				t.Errorf("GetValue(%q) leaked %q: %s", dotted, secret, got)
			}
		}
		if !strings.Contains(got, "***redacted***") {
			t.Errorf("GetValue(%q) = %q, want a redaction marker", dotted, got)
		}
		if !strings.Contains(got, "source-pc") {
			t.Errorf("GetValue(%q) = %q, want non-sensitive header value", dotted, got)
		}
		if dotted == "profiles.home" && !strings.Contains(got, "https://pve.example/gateway") {
			t.Errorf("GetValue(%q) omitted sanitized headers_server: %s", dotted, got)
		}
	}

	got, err := GetValue(path, "profiles.home.auth.secret")
	if err != nil {
		t.Fatal(err)
	}
	if got != "profile-secret" {
		t.Errorf("explicit secret leaf = %q, want the requested value", got)
	}

	got, err = GetValue(path, "profiles.home.headers_server")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://route-user:route-password@pve.example/gateway?token=route-query-secret#route-fragment-secret"; got != want {
		t.Errorf("explicit headers_server leaf = %q, want the requested scalar value", got)
	}
}

func TestGetValueRedactionUsesFullProfilePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := []byte(`other:
  headers:
    X-API-Key: unrelated-api-key
profiles:
  123:
    headers:
      X-API-Key: numeric-profile-secret
  headers:
    headers:
      X-API-Key: profile-header-secret
      X-Project-Route: gateway
    headers_server: "https://route-user:route-password@proxy.example/gateway?token=route-query-secret"
    extra:
      headers:
        X-API-Key: unrelated-nested-secret
  Home:
    Headers:
      X-API-Key: case-variant-header-secret
`)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := GetValue(path, "profiles")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"profile-header-secret", "numeric-profile-secret", "route-user", "route-password", "route-query-secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("aggregate profiles read leaked %q: %s", secret, got)
		}
	}
	for _, want := range []string{"***redacted***", "gateway", "https://proxy.example/gateway", "unrelated-nested-secret"} {
		if !strings.Contains(got, want) {
			t.Errorf("aggregate profiles read omitted %q: %s", want, got)
		}
	}

	got, err = GetValue(path, "other")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "unrelated-api-key") {
		t.Errorf("non-profile headers were redacted: %s", got)
	}
	got, err = GetValue(path, "profiles.Home.Headers")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "case-variant-header-secret") || !strings.Contains(got, "***redacted***") {
		t.Errorf("case-variant profile header was not redacted: %s", got)
	}
	if _, err := SetValue(path, "profiles.Home.Headers.Authorization", "replacement"); err == nil || !strings.Contains(err.Error(), "pc config header set") {
		t.Errorf("case-variant config set error = %v, want managed-header guidance", err)
	}

	got, err = GetValue(path, "profiles.headers.headers_server")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://route-user:route-password@proxy.example/gateway?token=route-query-secret"; got != want {
		t.Errorf("explicit headers_server scalar = %q, want %q", got, want)
	}
}

func TestGetValueRedactsHeadersForEmptyProfileName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := []byte(`profiles:
  "":
    headers:
      X-API-Key: empty-profile-header-secret
      X-Project-Route: gateway
    headers_server: "https://user:pass@proxy.example/gateway?token=empty-profile-route-secret"
`)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, dotted := range []string{"profiles", "profiles..headers"} {
		got, err := GetValue(path, dotted)
		if err != nil {
			t.Fatalf("GetValue(%q): %v", dotted, err)
		}
		for _, secret := range []string{"empty-profile-header-secret", "user:pass", "empty-profile-route-secret"} {
			if strings.Contains(got, secret) {
				t.Errorf("GetValue(%q) leaked %q: %s", dotted, secret, got)
			}
		}
		if !strings.Contains(got, "***redacted***") {
			t.Errorf("GetValue(%q) = %q, want sensitive header redaction", dotted, got)
		}
		if dotted == "profiles" && !strings.Contains(got, "https://proxy.example/gateway") {
			t.Errorf("aggregate profiles read omitted sanitized headers_server: %s", got)
		}
	}

	got, err := GetValue(path, "profiles..headers_server")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://user:pass@proxy.example/gateway?token=empty-profile-route-secret"; got != want {
		t.Errorf("explicit headers_server scalar = %q, want %q", got, want)
	}
}

func TestRedactAggregateValueSupportsBothYAMLMapForms(t *testing.T) {
	for name, value := range map[string]any{
		"string map": map[string]any{
			"profiles": map[string]any{
				"headers": map[string]any{
					"headers":        map[string]any{"X-API-Key": "string-map-secret"},
					"headers_server": "https://user:pass@example.test/path?token=string-map-query",
				},
			},
		},
		"any map": map[any]any{
			"profiles": map[any]any{
				"headers": map[any]any{
					"headers":        map[any]any{"X-API-Key": "any-map-secret"},
					"headers_server": "https://user:pass@example.test/path?token=any-map-query",
				},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := fmt.Sprintf("%v", redactAggregateValueAt(value, nil))
			for _, secret := range []string{"string-map-secret", "any-map-secret", "user:pass", "string-map-query", "any-map-query"} {
				if strings.Contains(got, secret) {
					t.Errorf("aggregate redaction leaked %q: %s", secret, got)
				}
			}
			if !strings.Contains(got, "***redacted***") || !strings.Contains(got, "https://example.test/path") {
				t.Errorf("aggregate redaction missed actual profile fields: %s", got)
			}
		})
	}
}

func TestSetValuePreservesMixedKeyProfilesMapping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := []byte(`profiles:
  home:
    provider: pve
    server: https://pve.example:8006
    headers:
      X-Route: gateway
    defaults:
      output: table
  42: keep-this-profile-entry
`)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SetValue(path, "profiles.home.defaults.output", "json"); err != nil {
		t.Fatalf("SetValue on mixed-key profiles map: %v", err)
	}
	for dotted, want := range map[string]string{
		"profiles.home.server":          "https://pve.example:8006",
		"profiles.home.headers.X-Route": "gateway",
		"profiles.home.defaults.output": "json",
	} {
		got, err := GetValue(path, dotted)
		if err != nil {
			t.Fatalf("GetValue(%q) after edit: %v", dotted, err)
		}
		if got != want {
			t.Errorf("GetValue(%q) = %q, want %q", dotted, got, want)
		}
	}
	m, err := loadMap(path)
	if err != nil {
		t.Fatal(err)
	}
	profiles, ok := m["profiles"].(map[any]any)
	if !ok {
		t.Fatalf("profiles mapping type = %T, want map[any]any", m["profiles"])
	}
	if got := profiles[42]; got != "keep-this-profile-entry" {
		t.Errorf("non-string profile key value = %#v, want preserved entry", got)
	}
}

func TestUpdateProfileHeadersUsesExactYAMLSchemaFieldNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := `profiles:
  home:
    provider: pve
    server: https://pve.example:8006
    Headers:
      X-Unknown: ignored-by-config-loader
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateProfileHeaders(path, "home", Headers{"X-Route": "gateway"}, "https://pve.example:8006"); err != nil {
		t.Fatalf("UpdateProfileHeaders: %v", err)
	}
	f, err := Load(path)
	if err != nil {
		t.Fatalf("config.Load after header edit: %v", err)
	}
	if got := f.Profiles["home"].Headers["X-Route"]; got != "gateway" {
		t.Errorf("loaded lowercase headers = %#v, want X-Route=gateway", f.Profiles["home"].Headers)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "    Headers:\n") || !strings.Contains(string(updated), "    headers:\n") {
		t.Errorf("edit did not preserve unknown Headers and add schema field headers:\n%s", updated)
	}
}

func TestUpdateProfileHeadersRefusesSharedAnchorsAndMerges(t *testing.T) {
	cases := []struct {
		name     string
		contents string
		set      bool
		remove   bool
	}{
		{
			name: "shared anchored headers",
			contents: `profiles:
  home:
    provider: pve
    server: https://home.example:8006
    headers: &shared
      X-Route: original
  other:
    provider: pve
    server: https://other.example:8006
    headers: *shared
`,
			set:    true,
			remove: true,
		},
		{
			name: "shared anchored headers_server",
			contents: `profiles:
  home:
    provider: pve
    server: https://home.example:8006
    headers_server: &srv https://home.example:8006
  other:
    provider: pve
    server: https://home.example:8006
    headers_server: *srv
`,
			set:    true,
			remove: true,
		},
		{
			name: "aliased headers key",
			contents: `header_key: &hk headers
profiles:
  home:
    provider: pve
    server: https://home.example:8006
    *hk: {X-Route: original}
`,
			set:    true,
			remove: true,
		},
		{
			name: "aliased headers_server key",
			contents: `server_key: &sk headers_server
profiles:
  home:
    provider: pve
    server: https://home.example:8006
    *sk: https://home.example:8006
`,
			set:    true,
			remove: true,
		},
		{
			name: "profile-level merge",
			contents: `defaults: &defaults
  headers:
    X-Route: inherited
profiles:
  home:
    <<: *defaults
    provider: pve
    server: https://home.example:8006
`,
			set:    true,
			remove: true,
		},
		{
			name: "headers-level merge",
			contents: `shared: &shared
  X-Route: inherited
profiles:
  home:
    provider: pve
    server: https://home.example:8006
    headers:
      <<: *shared
      X-Local: local
`,
			set: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			var setErr error
			if tc.set {
				setErr = UpdateProfileHeaders(path, "home", Headers{"X-Route": "changed"}, "https://home.example:8006")
			} else {
				setErr = UpdateProfileHeaders(path, "home", nil, "")
			}
			if setErr == nil || !strings.Contains(setErr.Error(), "edit the config file directly") {
				t.Fatalf("header edit error = %v, want actionable anchor/merge refusal", setErr)
			}
			if tc.remove {
				removeErr := UpdateProfileHeaders(path, "home", nil, "")
				if removeErr == nil || !strings.Contains(removeErr.Error(), "edit the config file directly") {
					t.Fatalf("removing headers in %s error = %v, want actionable refusal", tc.name, removeErr)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Errorf("refused edit changed config:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			f, err := Load(path)
			if err != nil {
				t.Fatalf("config.Load after refused edit: %v", err)
			}
			if tc.name == "shared anchored headers" {
				for _, name := range []string{"home", "other"} {
					if got := f.Profiles[name].Headers["X-Route"]; got != "original" {
						t.Errorf("profile %q header after refused edit = %q, want original", name, got)
					}
				}
			}
			if tc.name == "shared anchored headers_server" {
				for _, name := range []string{"home", "other"} {
					if got := f.Profiles[name].HeadersServer; got != "https://home.example:8006" {
						t.Errorf("profile %q headers_server after refused edit = %q, want original", name, got)
					}
				}
			}
		})
	}
}

func TestUpdateProfileHeadersOrdinaryEditsAndLastRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := `profiles:
  home:
    provider: pve
    server: https://home.example:8006
    headers:
      X-Route: original # retain this comment on set
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateProfileHeaders(path, "home", Headers{"X-Route": "changed", "X-Extra": "yes"}, "https://home.example:8006"); err != nil {
		t.Fatalf("ordinary header set: %v", err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "# retain this comment on set") {
		t.Errorf("ordinary edit lost the existing comment:\n%s", updated)
	}
	if err := UpdateProfileHeaders(path, "home", nil, ""); err != nil {
		t.Fatalf("remove last ordinary header: %v", err)
	}
	updated, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "headers:") || strings.Contains(string(updated), "X-Route:") || strings.Contains(string(updated), "X-Extra:") {
		t.Errorf("removing the last ordinary header did not delete the field:\n%s", updated)
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["home"].Headers; len(got) != 0 {
		t.Errorf("headers after removing the last entry = %#v, want empty", got)
	}
}

func writeProfileWithHeaders(t *testing.T, path, server, provider string) {
	t.Helper()
	if err := Save(path, &File{Profiles: map[string]Profile{
		"home": {
			Provider:      provider,
			Server:        server,
			HeadersServer: server,
			Headers: Headers{
				"Authorization":    "Bearer header-secret",
				"X-Request-Source": "source-pc",
			},
		},
	}}); err != nil {
		t.Fatal(err)
	}
}

func TestCoerceScalar(t *testing.T) {
	cases := map[string]any{
		"true": true, "false": false, "20": int64(20), "2.5": 2.5,
		"https://h:8006": "https://h:8006", "user@pam!t": "user@pam!t",
	}
	for in, want := range cases {
		if got := coerceScalar(in); got != want {
			t.Errorf("coerceScalar(%q) = %v (%T), want %v (%T)", in, got, got, want, want)
		}
	}
}
