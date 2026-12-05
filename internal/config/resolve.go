package config

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/zalando/go-keyring"
)

// Settings is the fully-resolved connection configuration the rest of the CLI
// consumes. It is produced by Resolve from file + env + flag inputs.
type Settings struct {
	Provider string
	Server   string
	AuthType string
	TokenID  string
	User     string
	Secret   string
	// SecretSource names where Secret came from (flag, flag ref, env var,
	// profile ref, inline); "" when no secret was found. For diagnostics only.
	SecretSource string
	Output       string
	Remote       string
	TLSCAFile    string
	TLSFinger    string
	TLSInsecure  bool
	RateQPS      float64
	RateBurst    int
	Headers      Headers
	ProfileName  string
	ContextName  string
	// OTP is a two-factor (TOTP) code for ticket auth, from PVE_CLI_OTP.
	OTP string
	// OTPPrompt, when non-nil, interactively asks for a two-factor code if
	// the server answers a ticket login with a TFA challenge. Not read from
	// config: the CLI injects it when stdin is a terminal.
	OTPPrompt func() (string, error)
	// TicketCacheOnly restricts ticket auth to an existing cached ticket (no
	// password/TFA login). Set by shell completion, never from config/env.
	TicketCacheOnly bool
}

// Overrides carries explicit flag values (highest precedence). Empty string /
// nil means "not set", so the next precedence tier applies.
type Overrides struct {
	Profile     string
	Context     string
	Server      string
	Provider    string
	TokenID     string
	Secret      string
	SecretRef   string // env:NAME | keyring://service/key; below Secret, above env
	Output      string
	Insecure    *bool
	Fingerprint string
	Headers     []string
	// Warn receives non-fatal warnings (e.g. a plaintext secret in config);
	// nil means os.Stderr. Shell completion passes io.Discard.
	Warn io.Writer
}

// ResolveProvider returns the effective provider (flag > selected profile >
// "pve") with the same context/profile selection as Resolve, but without
// dereferencing any secret — so it's cheap and side-effect free (no keyring
// access, no plaintext-secret warning) for gating commands up front.
// It returns Resolve's "profile not found" error for a missing profile, so a
// typo'd --profile isn't misreported as a provider mismatch.
func ResolveProvider(f *File, ov Overrides) (string, error) {
	sel, err := selectProfile(f, ov)
	if err != nil {
		return "", err
	}
	return effectiveProvider(sel, ov), nil
}

// SelectedProfileName returns the profile selected by the shared flag/env/
// context precedence, without resolving credentials or other settings.
func SelectedProfileName(f *File, ov Overrides) (string, error) {
	sel, err := selectProfile(f, ov)
	if err != nil {
		return "", err
	}
	return sel.profName, nil
}

// selection is the context/profile chosen by the shared precedence rules.
type selection struct {
	ctxName, profName, remote string
	prof                      Profile // zero when profName == ""
}

// selectProfile picks the context (flag > env > current_context) and the
// profile (flag > env > context's profile). Shared by Resolve and
// ResolveProvider so their precedence can't drift.
func selectProfile(f *File, ov Overrides) (selection, error) {
	sel := selection{ctxName: firstNonEmpty(ov.Context, os.Getenv("PVE_CLI_CONTEXT"), f.CurrentContext)}
	sel.profName = firstNonEmpty(ov.Profile, os.Getenv("PVE_CLI_PROFILE"))
	if sel.profName == "" && sel.ctxName != "" {
		if c, ok := f.Contexts[sel.ctxName]; ok {
			sel.profName = c.Profile
			sel.remote = c.Remote
		}
	}
	if sel.profName != "" {
		prof, ok := f.Profiles[sel.profName]
		if !ok {
			return selection{}, errf("profile %q not found in config", sel.profName)
		}
		sel.prof = prof
	}
	return sel, nil
}

// effectiveProvider applies the provider precedence (flag > profile > "pve")
// and normalizes case, so `provider: PBS` selects pbs everywhere (provider.New
// and the command gate see the same name). A provider env var would slot in
// here as one more firstNonEmpty argument.
func effectiveProvider(sel selection, ov Overrides) string {
	return strings.ToLower(strings.TrimSpace(firstNonEmpty(ov.Provider, sel.prof.Provider, "pve")))
}

// Resolve computes effective Settings using precedence:
// flag > env > context-selected profile > profile defaults > built-in.
func Resolve(f *File, ov Overrides) (*Settings, error) {
	s := &Settings{Provider: "pve", Output: "table"}

	// 1-2. Pick context and profile.
	sel, err := selectProfile(f, ov)
	if err != nil {
		return nil, err
	}
	s.ContextName, s.ProfileName, s.Remote = sel.ctxName, sel.profName, sel.remote
	profName := sel.profName

	// 3. Layer in the profile from file, if any.
	if profName != "" {
		prof := sel.prof
		s.Server = prof.Server
		s.AuthType = orDefault(prof.Auth.Type, "token")
		s.TokenID = prof.Auth.TokenID
		s.User = prof.Auth.User
		s.TLSCAFile = prof.TLS.CAFile
		s.TLSFinger = prof.TLS.Fingerprint
		if prof.TLS.Verify != nil {
			s.TLSInsecure = !*prof.TLS.Verify
		}
		if prof.Defaults.Output != "" {
			s.Output = prof.Defaults.Output
		}
		s.RateQPS = prof.RateLimit.QPS
		s.RateBurst = prof.RateLimit.Burst
	}
	// The secret is decided up front (flag > flag ref > env > profile) and the
	// profile's reference is dereferenced only when nothing higher is set, so a
	// locked/unavailable keyring can't block a valid env/flag override.
	// PVE_CLI_PASSWORD wins over PVE_CLI_TOKEN_SECRET (pre-existing order).
	switch {
	case ov.Secret != "":
		s.Secret, s.SecretSource = ov.Secret, "flag --token-secret"
	case ov.SecretRef != "":
		v, err := ResolveSecretRef(ov.SecretRef)
		if err != nil {
			return nil, err
		}
		if v == "" {
			return nil, errf("--token-secret-ref %s resolved to an empty secret", ov.SecretRef)
		}
		s.Secret, s.SecretSource = v, "flag --token-secret-ref "+ov.SecretRef
	case os.Getenv("PVE_CLI_PASSWORD") != "":
		s.Secret, s.SecretSource = os.Getenv("PVE_CLI_PASSWORD"), "env PVE_CLI_PASSWORD"
	case os.Getenv("PVE_CLI_TOKEN_SECRET") != "":
		s.Secret, s.SecretSource = os.Getenv("PVE_CLI_TOKEN_SECRET"), "env PVE_CLI_TOKEN_SECRET"
	case profName != "":
		a := f.Profiles[profName].Auth
		v, err := resolveSecret(a, ov.Warn)
		if err != nil {
			return nil, err
		}
		s.Secret = v
		switch {
		case a.SecretRef != "":
			s.SecretSource = "profile " + a.SecretRef
		case a.Secret != "":
			s.SecretSource = "inline (plaintext in config)"
		}
	}

	// 4. Env vars override profile values.
	s.Server = firstNonEmpty(os.Getenv("PVE_CLI_SERVER"), s.Server)
	s.TokenID = firstNonEmpty(os.Getenv("PVE_CLI_TOKEN_ID"), s.TokenID)
	s.User = firstNonEmpty(os.Getenv("PVE_CLI_USER"), s.User)
	s.TLSFinger = firstNonEmpty(os.Getenv("PVE_CLI_TLS_FINGERPRINT"), s.TLSFinger)
	s.Output = firstNonEmpty(os.Getenv("PVE_CLI_OUTPUT"), s.Output)
	s.OTP = os.Getenv("PVE_CLI_OTP")
	if v := os.Getenv("PVE_CLI_INSECURE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			s.TLSInsecure = b
		}
	}

	// 5. Explicit flags override everything.
	s.Provider = effectiveProvider(sel, ov)
	s.Server = firstNonEmpty(ov.Server, s.Server)
	s.TokenID = firstNonEmpty(ov.TokenID, s.TokenID)
	s.TLSFinger = firstNonEmpty(ov.Fingerprint, s.TLSFinger)
	s.Output = firstNonEmpty(ov.Output, s.Output)
	if ov.Insecure != nil {
		s.TLSInsecure = *ov.Insecure
	}

	if s.AuthType == "" {
		s.AuthType = "token"
	}
	s.Server = WithDefaultPort(s.Provider, s.Server)
	var profileHeaders Headers
	if profName != "" && len(sel.prof.Headers) > 0 {
		if HeadersMatch(sel.prof, s.Provider, s.Server) {
			profileHeaders = sel.prof.Headers
		} else {
			WarnProfileHeadersSkipped(ov.Warn, profName, headersEndpoint(sel.prof), s.Server)
		}
	}
	s.Headers, err = ResolveHeaders(profileHeaders, profName, ov.Headers)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// PBSDefaultPort is the port Proxmox Backup Server's API listens on.
const PBSDefaultPort = "8007"

// SameServerFor reports whether two server URLs identify the same API endpoint,
// interpreting each URL with its own provider's default port. Trailing slashes
// are ignored.
func SameServerFor(providerA, a, providerB, b string) bool {
	return sameServerEndpoint(providerA, a, providerB, b)
}

// SameServer reports whether two server URLs identify the same API endpoint
// for one provider. It follows the endpoint implied by the URL as dialed:
// omitted HTTPS/HTTP ports resolve to 443/80 for PVE/PDM, while PBS uses its
// configured API port, 8007, regardless of scheme. Trailing slashes are ignored.
func SameServer(provider, a, b string) bool {
	return SameServerFor(provider, a, provider, b)
}

// NormalizeEndpoint returns the canonical endpoint URL and whether server is
// an absolute URL with a host. The normalization follows the endpoint implied
// by the provider, including its default port.
func NormalizeEndpoint(provider, server string) (string, bool) {
	return normalizeServer(provider, server)
}

// SanitizeEndpoint returns a safe display form of an endpoint URL. It keeps
// only the scheme, host, port, and path so diagnostics never expose userinfo,
// query parameters, or fragments. Invalid or non-absolute values are replaced
// with a fixed placeholder rather than echoed.
func SanitizeEndpoint(server string) string {
	if server == "" {
		return ""
	}
	u, err := url.Parse(server)
	if err != nil || !u.IsAbs() || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		return "<invalid endpoint>"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// HeadersMatch reports whether profile's persisted headers are bound to the
// effective endpoint. HeadersServer is authoritative when present; older
// profiles without it retain the historical binding to Server.
func HeadersMatch(profile Profile, provider, server string) bool {
	return SameServerFor(profile.Provider, headersEndpoint(profile), provider, server)
}

func headersEndpoint(profile Profile) string {
	if profile.HeadersServer != "" {
		return profile.HeadersServer
	}
	return profile.Server
}

func sameServerEndpoint(providerA, a, providerB, b string) bool {
	na, oka := normalizeServer(providerA, a)
	nb, okb := normalizeServer(providerB, b)
	return oka && okb && na == nb
}

// normalizeServer canonicalizes the URL endpoint that the request transport
// will dial. PVE/PDM use the scheme's implicit HTTP(S) port; PBS URLs instead
// receive an explicit 8007 default before dialing, regardless of scheme.
func normalizeServer(provider, server string) (string, bool) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", false
	}
	u, err := url.Parse(server)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host, ok := normalizeEndpointHost(u.Hostname())
	if !ok {
		return "", false
	}
	port := u.Port()
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "pve"
	}
	if port == "" {
		switch provider {
		case "pve", "pdm":
			switch u.Scheme {
			case "https":
				port = "443"
			case "http":
				port = "80"
			}
		case "pbs":
			port = PBSDefaultPort
		}
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
		}
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	escapedPath := canonicalizeEscapedPath(u.EscapedPath())
	escapedPath = strings.TrimRight(escapedPath, "/")
	path, err := url.PathUnescape(escapedPath)
	if err != nil {
		return "", false
	}
	u.Path = path
	defaultEscapedPath := (&url.URL{Path: path}).EscapedPath()
	if escapedPath != defaultEscapedPath {
		u.RawPath = escapedPath
	} else {
		u.RawPath = ""
	}
	return u.String(), true
}

// normalizeEndpointHost canonicalizes ASCII DNS names and IP literals. HTTP
// dialers may IDNA-map Unicode DNS names, so comparing Unicode code points
// directly could disagree with the host actually dialed; reject non-ASCII DNS
// names rather than risk binding headers to the wrong host.
// IPv6 addresses are canonicalized without changing their zone identifier:
// interface names are case-sensitive on some systems and part of the dial target.
func normalizeEndpointHost(host string) (string, bool) {
	if strings.Contains(host, ":") {
		address, zone, hasZone := strings.Cut(host, "%")
		ip := net.ParseIP(address)
		if ip == nil || (hasZone && zone == "") {
			return "", false
		}
		normalized := ip.String()
		if hasZone {
			normalized += "%" + zone
		}
		return normalized, true
	}
	if host == "" || !isASCIIHost(host) {
		return "", false
	}
	return strings.ToLower(host), true
}

func isASCIIHost(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return false
		}
	}
	return true
}

// canonicalizeEscapedPath normalizes the hex digits of valid percent escapes
// without decoding reserved characters such as an encoded path separator.
func canonicalizeEscapedPath(path string) string {
	canonical := []byte(path)
	for i := 0; i+2 < len(canonical); i++ {
		if canonical[i] != '%' {
			continue
		}
		for _, index := range []int{i + 1, i + 2} {
			if canonical[index] >= 'a' && canonical[index] <= 'f' {
				canonical[index] -= 'a' - 'A'
			}
		}
		i += 2
	}
	return string(canonical)
}

// WarnProfileHeadersSkipped reports that saved profile headers were skipped
// because their bound endpoint differs from the effective server. Endpoint
// values are sanitized before they are written.
func WarnProfileHeadersSkipped(w io.Writer, profile, headersServer, effectiveServer string) {
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, "[pc] warning: saved headers for profile %q were not sent because the effective server %q differs from the endpoint %q headers were saved for; use --header/PVE_CLI_HEADERS or select profile %q with --profile before re-running `pc config header set` to bind headers to this server\n", profile, SanitizeEndpoint(effectiveServer), SanitizeEndpoint(headersServer), profile)
}

// WithDefaultPort fills in PBS's API port (8007) when a pbs server URL names no
// port, so `https://backup.example` reaches the API rather than :443. PVE and
// PDM URLs are returned unchanged (their historical behavior), as is anything
// that doesn't parse as an absolute URL with a host.
func WithDefaultPort(provider, server string) string {
	if provider != "pbs" || server == "" {
		return server
	}
	// Preserve raw query/fragment delimiters for validation by callers. Parsing
	// and reserializing can erase an empty fragment (`.../#`) or query (`...?`).
	// Escaped path characters such as `%23` do not contain a raw delimiter.
	if strings.ContainsAny(server, "?#") {
		return server
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.Port() != "" {
		return server
	}
	u.Host = net.JoinHostPort(u.Hostname(), PBSDefaultPort)
	return u.String()
}

// Validate checks that the resolved settings are usable for a connection.
func (s *Settings) Validate() error {
	if s.Server == "" {
		return errf("no server configured: set a profile, --server, or PVE_CLI_SERVER")
	}
	switch s.AuthType {
	case "token":
		if s.TokenID == "" || s.Secret == "" {
			return errf("token auth requires a token id and secret")
		}
	case "ticket":
		if s.User == "" || s.Secret == "" {
			return errf("ticket auth requires a user (user@realm) and password")
		}
	default:
		return errf("unknown auth type %q", s.AuthType)
	}
	return nil
}

// ResolveSecretRef dereferences a secret reference of the form
// keyring://service/key or env:NAME into its plaintext value. It is the shared
// mechanism behind the ticket-auth secret_ref and CLI flags such as
// `access realm --client-key-ref`, so both understand the same schemes.
func ResolveSecretRef(ref string) (string, error) {
	switch {
	case strings.HasPrefix(ref, "keyring://"):
		rest := strings.TrimPrefix(ref, "keyring://")
		service, key, ok := strings.Cut(rest, "/")
		if !ok {
			return "", fmt.Errorf("invalid keyring ref %q: want keyring://service/key", ref)
		}
		v, err := keyring.Get(service, key)
		if err != nil {
			return "", fmt.Errorf("read secret from keyring (%s): %w", ref, err)
		}
		return v, nil
	case strings.HasPrefix(ref, "env:"):
		return os.Getenv(strings.TrimPrefix(ref, "env:")), nil
	default:
		return "", fmt.Errorf("unsupported secret ref scheme: %q (want keyring://service/key or env:NAME)", ref)
	}
}

// resolveSecret dereferences a secret_ref (keyring://service/key or env:NAME),
// or returns the inline secret. Inline plaintext secrets emit a warning.
func resolveSecret(a AuthConfig, warn io.Writer) (string, error) {
	if a.SecretRef != "" {
		return ResolveSecretRef(a.SecretRef)
	}
	if a.Secret != "" {
		if warn == nil {
			warn = os.Stderr
		}
		fmt.Fprintln(warn, "[pc] warning: plaintext secret in config; prefer secret_ref: keyring://… or an env var")
	}
	return a.Secret, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
