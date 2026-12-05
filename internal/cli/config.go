package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	pveauth "github.com/ciroiriarte/pve-cli/internal/auth"
	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/ciroiriarte/pve-cli/internal/output"
	"github.com/ciroiriarte/pve-cli/internal/protocol"
	"github.com/ciroiriarte/pve-cli/internal/provider"
	"github.com/ciroiriarte/pve-cli/internal/transport"
)

const (
	keyringService           = provider.KeyringService           // legacy refs and cached TFA tickets
	keyringCredentialService = provider.CredentialKeyringService // newly generated login credentials
	keyringGenerationService = keyringService + ".generation"    // credential-generation high-water marks
)

// otpPrompter returns the interactive two-factor prompt for user, or nil when
// stdin is not a terminal (a TFA challenge then fails with a clear error).
// A variable so tests can stand in for the terminal.
// It checks for a real terminal (not just a character device, which
// /dev/null also is), because a prompt here also triggers a network login.
var otpPrompter = func(user string) func() (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil
	}
	return func() (string, error) {
		return promptSecret(fmt.Sprintf("Two-factor (TOTP) code for %s: ", user))
	}
}

// probeServerCert is a test seam for ensuring invalid login URLs are rejected
// before trust-on-first-use performs any network I/O.
var probeServerCert = transport.ProbeServerCert

func newConfigCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Manage pve-cli configuration"}
	cmd.AddCommand(
		newConfigViewCmd(),
		newConfigPathCmd(),
		newConfigGetCmd(),
		newConfigSetCmd(),
		newConfigHeaderCmd(a),
		newConfigInitCmd(),
		newConfigTestAuthCmd(a),
	)
	return cmd
}

func newConfigPathCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "path",
		Short: "Print the config file path",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			fmt.Fprintln(os.Stdout, config.DefaultPath())
			return nil
		},
	}
}

func newConfigViewCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "view",
		Short: "Print the config with secrets redacted",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			f, err := config.Load(config.DefaultPath())
			if err != nil {
				return err
			}
			display := *f
			display.Profiles = make(map[string]config.Profile, len(f.Profiles))
			for name, p := range f.Profiles {
				p.HeadersServer = config.SanitizeEndpoint(p.HeadersServer)
				if p.Auth.Secret != "" {
					p.Auth.Secret = "***redacted***"
				}
				headers := make(config.Headers, len(p.Headers))
				for headerName := range p.Headers {
					headers[headerName] = p.Headers[headerName]
					if config.SensitiveHeaderName(headerName) {
						headers[headerName] = "***redacted***"
					}
				}
				p.Headers = headers
				display.Profiles[name] = p
			}
			b, err := yaml.Marshal(&display)
			if err != nil {
				return err
			}
			os.Stdout.Write(b)
			return nil
		},
	}
}

func newConfigHeaderCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{Use: "header", Short: "Manage custom HTTP headers on the selected profile"}
	var showValues bool
	var rebindHeaders bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List header names on the selected profile",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, _, profile, err := selectedHeaderProfile(a, config.DefaultPath())
			if err != nil {
				return err
			}
			type headerEntry struct {
				Name  string  `json:"name" yaml:"name"`
				Value *string `json:"value,omitempty" yaml:"value,omitempty"`
			}
			type sortableHeaderEntry struct {
				entry   headerEntry
				rawName string
			}
			entries := make([]sortableHeaderEntry, 0, len(profile.Headers))
			for raw, value := range profile.Headers {
				name := raw
				if canonical, err := config.CanonicalHeaderName(raw, ""); err == nil {
					if _, _, err := config.ValidateHeader(raw, value, ""); err == nil {
						name = canonical
					}
				}
				entry := headerEntry{Name: name}
				if showValues {
					entry.Value = &value
				}
				entries = append(entries, sortableHeaderEntry{entry: entry, rawName: raw})
			}
			sort.Slice(entries, func(i, j int) bool {
				if entries[i].entry.Name == entries[j].entry.Name {
					return entries[i].rawName < entries[j].rawName
				}
				return entries[i].entry.Name < entries[j].entry.Name
			})
			structured := make([]headerEntry, 0, len(entries))
			rows := make([][]string, 0, len(entries))
			for _, item := range entries {
				entry := item.entry
				structured = append(structured, entry)
				display := entry.Name
				if showValues {
					display = fmt.Sprintf("%s: %s", entry.Name, *entry.Value)
				}
				rows = append(rows, []string{display})
			}
			t := output.Tabular{Columns: []string{"header"}, Rows: rows, Raw: structured}
			opts, err := a.outputOptionsWithProfileDefault(profile.Defaults.Output)
			if err != nil {
				return err
			}
			// The legacy human output is one header per line with no heading.
			if opts.Format == output.Table {
				opts.NoHeaders = true
			}
			return output.Render(os.Stdout, t, opts)
		},
	}
	listCmd.Flags().BoolVar(&showValues, "show-values", false, "include persisted header values in the output")
	setCmd := &cobra.Command{
		Use:   "set <Name: value>",
		Short: "Set a custom header on the selected profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			path := config.DefaultPath()
			return withLoginCredentialConfigLock(path, func() error {
				_, profileName, profile, err := selectedHeaderProfile(a, path)
				if err != nil {
					return err
				}
				warnSensitiveHeaderArgvLine(args[0])
				name, value, err := config.ParseHeaderLine(args[0], "pc config header set")
				if err != nil {
					return err
				}
				if pveauth.URLHasQueryOrFragment(profile.Server) {
					return fmt.Errorf("profile %q server URL must not include a query or fragment", profileName)
				}
				normalizedEndpoint, ok := config.NormalizeEndpoint(profile.Provider, profile.Server)
				if !ok {
					return fmt.Errorf("profile %q server endpoint cannot be normalized for custom-header binding; use an ASCII hostname (IDNA/Punycode form for internationalized names)", profileName)
				}
				if len(profile.Headers) > 0 && !config.HeadersMatch(profile, profile.Provider, profile.Server) && !rebindHeaders {
					return fmt.Errorf("profile %q headers are bound to a different endpoint; remove them with pc config header remove or pass --rebind to replace them", profileName)
				}
				retainedHeaders := profile.Headers
				if rebindHeaders {
					retainedHeaders = nil
				}
				headers, err := config.NormalizeHeaders(retainedHeaders, fmt.Sprintf("profile %q headers", profileName))
				if err != nil {
					return err
				}
				headers[name] = value
				return config.UpdateProfileHeaders(path, profileName, headers, normalizedEndpoint)
			})
		},
	}
	setCmd.Flags().BoolVar(&rebindHeaders, "rebind", false, "replace retained headers and bind the new header to this endpoint")
	cmd.AddCommand(
		listCmd,
		setCmd,
		&cobra.Command{
			Use:   "remove <name>",
			Short: "Remove a custom header (idempotent if absent)",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				path := config.DefaultPath()
				return withLoginCredentialConfigLock(path, func() error {
					_, profileName, profile, err := selectedHeaderProfile(a, path)
					if err != nil {
						return err
					}
					changed := false
					removeName := args[0]
					canonical, canonicalErr := config.CanonicalHeaderName(removeName, "pc config header remove")
					for existing := range profile.Headers {
						if strings.EqualFold(existing, removeName) {
							delete(profile.Headers, existing)
							changed = true
							continue
						}
						if canonicalErr == nil {
							existingCanonical, err := config.CanonicalHeaderName(existing, fmt.Sprintf("profile %q headers", profileName))
							if err == nil && existingCanonical == canonical {
								delete(profile.Headers, existing)
								changed = true
							}
						}
					}
					if len(profile.Headers) == 0 && profile.HeadersServer != "" {
						profile.HeadersServer = ""
						changed = true
					}
					if !changed {
						return nil
					}
					return config.UpdateProfileHeaders(path, profileName, profile.Headers, profile.HeadersServer)
				})
			},
		},
	)
	return cmd
}

func selectedHeaderProfile(a *app, path string) (*config.File, string, config.Profile, error) {
	f, err := config.Load(path)
	if err != nil {
		return nil, "", config.Profile{}, err
	}
	name, err := config.SelectedProfileName(f, a.overrides())
	if err != nil {
		return nil, "", config.Profile{}, err
	}
	if name == "" {
		return nil, "", config.Profile{}, fmt.Errorf("no profile selected; use --profile/--context or set PVE_CLI_PROFILE/PVE_CLI_CONTEXT/current_context")
	}
	profile, ok := f.Profiles[name]
	if !ok {
		return nil, "", config.Profile{}, fmt.Errorf("profile %q not found in config", name)
	}
	return f, name, profile, nil
}

func newConfigGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "get <dotted.key>",
		Short:   "Get a config value (e.g. current_context)",
		Example: "  pc config get current_context\n  pc config get profiles.home.server",
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			v, err := config.GetValue(config.DefaultPath(), args[0])
			if err != nil {
				return err
			}
			fmt.Fprintln(os.Stdout, v)
			return nil
		},
	}
}

// warnSensitiveHeaderArgv warns without reflecting either the header name or
// value, since credential-like values supplied on argv can leak to shell
// history and process listings. False means the name is an ordinary route.
func warnSensitiveHeaderArgv(name string) bool {
	if !config.SensitiveHeaderName(name) {
		return false
	}
	fmt.Fprintln(stderrWriter(), "[pc] warning: credential-like custom header values supplied on argv may leak to shell history and the process table; prefer PVE_CLI_HEADERS")
	return true
}

func warnSensitiveHeaderArgvLine(line string) bool {
	name, _, ok := strings.Cut(line, ":")
	if !ok {
		return false
	}
	return warnSensitiveHeaderArgv(strings.TrimSpace(name))
}

func newConfigSetCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "set <dotted.key> <value>",
		Short:   "Set a config value",
		Example: "  pc config set current_context home\n  pc config set profiles.home.server https://pve1:8006",
		Args:    cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			var clearedHeaders bool
			path := config.DefaultPath()
			if err := withLoginCredentialConfigLock(path, func() error {
				var err error
				clearedHeaders, err = config.SetValue(path, args[0], args[1])
				return err
			}); err != nil {
				return err
			}
			if clearedHeaders {
				profileName := strings.Split(args[0], ".")[1]
				fmt.Fprintf(stderrWriter(), "[pc] warning: profile %q endpoint changed (server or provider); saved custom headers were cleared because they were bound to the previous endpoint; re-run pc config header set to bind headers to the new endpoint\n", profileName)
			}
			return nil
		},
	}
}

func newConfigInitCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a starter config file",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			path := config.DefaultPath()
			return withLoginCredentialConfigLock(path, func() error {
				if _, err := os.Stat(path); err == nil && !force {
					return fmt.Errorf("config already exists at %s (use --force to overwrite)", path)
				}
				f := &config.File{
					CurrentContext: "default",
					Contexts:       map[string]config.Context{"default": {Profile: "default"}},
					Profiles: map[string]config.Profile{"default": {
						Provider: "pve",
						Server:   "https://CHANGE-ME:8006",
						Auth:     config.AuthConfig{Type: "token", TokenID: "user@pam!name", SecretRef: "keyring://pve-cli.credentials/default:1"},
					}},
				}
				if err := config.Save(path, f); err != nil {
					return err
				}
				fmt.Fprintf(os.Stdout, "wrote %s — edit it or use `pc auth login`\n", path)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing config")
	return cmd
}

func newContextCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{Use: "context", Short: "Select which configured cluster to talk to"}
	cmd.AddCommand(
		&cobra.Command{
			Use: "list", Short: "List contexts", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error {
				f, err := config.Load(config.DefaultPath())
				if err != nil {
					return err
				}
				for name, c := range f.Contexts {
					marker := "  "
					if name == f.CurrentContext {
						marker = "* "
					}
					fmt.Fprintf(os.Stdout, "%s%s -> profile %s\n", marker, name, c.Profile)
				}
				return nil
			},
		},
		&cobra.Command{
			Use: "current", Short: "Print the current context", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error {
				f, err := config.Load(config.DefaultPath())
				if err != nil {
					return err
				}
				fmt.Fprintln(os.Stdout, f.CurrentContext)
				return nil
			},
		},
		&cobra.Command{
			Use: "use <name>", Short: "Set the current context", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				path := config.DefaultPath()
				return withLoginCredentialConfigLock(path, func() error {
					f, err := config.Load(path)
					if err != nil {
						return err
					}
					if _, ok := f.Contexts[args[0]]; !ok {
						return fmt.Errorf("context %q not found", args[0])
					}
					_, err = config.SetValue(path, "current_context", args[0])
					return err
				})
			},
		},
	)
	return cmd
}

// newConfigTestAuthCmd diagnoses why auth/connection might be failing: it shows
// the resolved profile/context, whether the secret dereferenced (keyring/env),
// and (unless --offline) makes one authenticated request to confirm the
// credentials work. Helpful on headless hosts where a locked OS keyring yields
// an opaque error.
func newConfigTestAuthCmd(a *app) *cobra.Command {
	var offline bool
	cmd := &cobra.Command{
		Use:   "test-auth",
		Short: "Diagnose credential resolution, keyring, and connectivity",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			if _, err := config.Load(config.DefaultPath()); err != nil {
				return fmt.Errorf("config: cannot load %s: %w", config.DefaultPath(), err)
			}
			// Resolving settings dereferences the secret (keyring/env); a failure
			// here is usually the real problem (e.g. a locked/absent keyring).
			s, err := a.resolvedSettings()
			if err != nil {
				fmt.Fprintf(out, "credential resolution: FAILED\n  %v\n", err)
				return err
			}

			// The winning source (flag > flag ref > env > profile), as decided
			// by config.Resolve — not just whatever the profile declares.
			secretSrc := orElse(s.SecretSource, "(none)")
			id := s.TokenID
			if s.AuthType == "ticket" {
				id = s.User
			}
			fmt.Fprintf(out, "context:    %s\n", orElse(s.ContextName, "(none)"))
			fmt.Fprintf(out, "profile:    %s\n", orElse(s.ProfileName, "(none)"))
			fmt.Fprintf(out, "provider:   %s\n", s.Provider)
			fmt.Fprintf(out, "server:     %s\n", orElse(s.Server, "(unset)"))
			fmt.Fprintf(out, "auth type:  %s\n", orElse(s.AuthType, "token"))
			fmt.Fprintf(out, "identity:   %s\n", orElse(id, "(unset)"))
			fmt.Fprintf(out, "secret:     %s  (resolved: %t)\n", secretSrc, s.Secret != "")
			if s.AuthType == "ticket" && s.Server != "" && s.User != "" {
				fmt.Fprintf(out, "tfa:        %s\n", tfaState(s))
			}

			if s.Secret == "" {
				return fmt.Errorf("no credential resolved; check the profile's secret_ref/keyring, env vars, or pass --token-secret")
			}
			if s.Server == "" {
				return fmt.Errorf("no server configured; set --server or the profile's server")
			}
			if offline {
				fmt.Fprintln(out, "probe:      SKIPPED (--offline)")
				return nil
			}

			p, err := a.Provider()
			if err != nil {
				fmt.Fprintf(out, "client:     FAILED\n  %v\n", err)
				return err
			}
			if _, err := p.Raw(cmd.Context(), "GET", "/version", nil); err != nil {
				fmt.Fprintf(out, "probe:      FAILED (GET /version)\n  %v\n", err)
				return err
			}
			fmt.Fprintln(out, "probe:      OK — authenticated request to /version succeeded")
			return nil
		},
	}
	cmd.Flags().BoolVar(&offline, "offline", false, "skip the live authenticated request")
	return cmd
}

// tfaState describes the persisted two-factor ticket for a ticket profile.
func tfaState(s *config.Settings) string {
	c, ok := pveauth.NewKeyringTicketCache(keyringService, s.Provider, s.Server, s.User, config.HeadersFingerprint(s.Headers)).Load()
	otp := ""
	if s.OTP != "" {
		otp = "; PVE_CLI_OTP is set"
	}
	if !ok || c.User != s.User {
		return "no cached two-factor ticket (a TFA-enabled user needs `pc auth login --otp`, PVE_CLI_OTP, or a terminal prompt)" + otp
	}
	age := time.Since(c.Issued).Round(time.Minute)
	if age >= 110*time.Minute {
		return fmt.Sprintf("cached two-factor ticket expired (issued %s ago); re-run `pc auth login --otp`%s", age, otp)
	}
	return fmt.Sprintf("cached two-factor ticket, issued %s ago (renewed automatically while in use; lapses after ~2h idle)%s", age, otp)
}

func newAuthCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{Use: "auth", Short: "Authenticate and store credentials"}
	cmd.AddCommand(newAuthLoginCmd(a))
	return cmd
}

func newAuthLoginCmd(a *app) *cobra.Command {
	var tokenID, secret, secretRef, user, password, passwordRef, otp, otpRef, profile, fingerprint, provider string
	var insecure, noKeyring bool
	cmd := &cobra.Command{
		Use:   "login <server-url>",
		Short: "Store a credential (API token or user/password) as a profile",
		Long: "Writes a profile + context, storing the credential in the OS keyring.\n" +
			"If an unused account is confirmed but the keyring write fails, the credential\n" +
			"is stored inline in the config file; if the account cannot be checked, login\n" +
			"aborts rather than risking an overwrite or plaintext fallback. Replaced\n" +
			"keyring entries are retained because other configs or applications may use them.\n" +
			"For token auth only, --no-keyring explicitly saves a supplied env:NAME reference\n" +
			"without making any keyring calls.\n\n" +
			"Choose one auth method:\n" +
			"  --token-id <user@realm!name>   API token (recommended; non-interactive)\n" +
			"  --user <user@realm>            ticket auth (prompts for the password)\n\n" +
			"The secret/password is prompted if not passed. To keep it off the command\n" +
			"line (shell history, the process table) in scripts, use\n" +
			"--token-secret-ref/--password-ref env:NAME|keyring://service/key, or pass\n" +
			"`-` to read it from stdin; a plaintext --token-secret/--password works but\n" +
			"warns. After login, verify with `pc config test-auth`.\n\n" +
			"Two-factor (TOTP) users: pass --otp <code> (or --otp-ref env:NAME, or\n" +
			"PVE_CLI_OTP); on a terminal the code is prompted when the server asks for\n" +
			"it. A recovery key is accepted as --otp recovery:<key>. With a code given\n" +
			"or on a terminal, ticket login is verified against the server, and a\n" +
			"two-factor ticket is cached in the keyring and renewed while in use.",
		Example: "  pc auth login https://pve1:8006 --token-id 'svc@pve!cli'\n" +
			"  pc auth login https://pve1:8006 --token-id 'svc@pve!cli' --token-secret-ref env:PVE_TOKEN\n" +
			"  pass show pve/token | pc auth login https://pve1:8006 --token-id 'svc@pve!cli' --token-secret -\n" +
			"  pc auth login https://pve1:8006 --user root@pam\n" +
			"  pc auth login https://pve1:8006 --user ops@pve --password-ref env:PVE_PW --otp 123456\n" +
			"  pc auth login https://pbs1:8007 --provider pbs --token-id 'svc@pbs!cli'",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			provider = strings.ToLower(strings.TrimSpace(provider))
			switch provider {
			case "pve", "pdm", "pbs":
			default:
				return fmt.Errorf("invalid --provider %q: want pve, pdm or pbs", provider)
			}
			if pveauth.URLHasQueryOrFragment(args[0]) {
				return fmt.Errorf("auth login: server URL must not include a query or fragment")
			}
			// PBS listens on 8007; fill it in when the URL names no port so
			// the probe, the pin and the saved profile all target the API.
			server := config.WithDefaultPort(provider, args[0])
			if (tokenID == "") == (user == "") {
				return fmt.Errorf("provide exactly one of --token-id (token auth) or --user (ticket auth)")
			}
			if noKeyring {
				if tokenID == "" {
					return fmt.Errorf("--no-keyring is supported only with token auth")
				}
				if !strings.HasPrefix(secretRef, "env:") || strings.TrimPrefix(secretRef, "env:") == "" {
					return fmt.Errorf("--no-keyring requires --token-secret-ref env:NAME; keyring:// refs and plaintext secrets are not supported")
				}
			}
			// Refuse a cleartext (non-loopback http) server up front: ticket
			// login would send the password and TFA code over it, and runtime
			// refuses it for every auth type anyway.
			su, perr := url.Parse(strings.TrimRight(server, "/"))
			if perr != nil || su.Scheme == "" || su.Host == "" {
				return fmt.Errorf("invalid server URL %q: want https://host:port", server)
			}
			if err := transport.EnsureSecureURL(su); err != nil {
				return err
			}
			if profile == "" {
				profile = "default"
			}

			// cred is the credential stored in the keyring: the token secret
			// (token auth) or the user's password (ticket auth).
			var cred string
			auth := config.AuthConfig{Type: "token", TokenID: tokenID}
			var err error
			if tokenID != "" {
				cred, err = loginSecret(secret, secretRef, "--token-secret", "Token secret: ")
				if noKeyring {
					auth.SecretRef = secretRef
				}
			} else {
				auth = config.AuthConfig{Type: "ticket", User: user}
				cred, err = loginSecret(password, passwordRef, "--password", fmt.Sprintf("Password for %s: ", user))
			}
			if err != nil {
				return err
			}

			path := config.DefaultPath()
			f, err := config.Load(path)
			if err != nil {
				return err
			}

			// Trust-on-first-use: when the user neither pinned a fingerprint nor
			// opted out of verification, probe the server cert. Fresh Proxmox
			// installs ship self-signed certs, so the common first-run outcome is
			// an untrusted cert — offer to pin it instead of forcing --insecure or
			// an out-of-band `openssl … -fingerprint` over SSH.
			if fingerprint == "" && !insecure {
				fp, trusted, perr := probeServerCert(server, 10*time.Second)
				switch {
				case perr != nil:
					fmt.Fprintf(os.Stderr, "[pc] could not reach %s to check its certificate (%v); saving the profile anyway\n", server, perr)
				case trusted:
					// System-trusted cert (public CA / already-trusted) — nothing to pin.
				case isTTY():
					fmt.Fprintf(os.Stderr, "\nThe server's certificate is not trusted by your system (self-signed?).\n  SHA-256 fingerprint: %s\n", fp)
					if promptYesNo("Trust and pin this fingerprint? [y/N]: ") {
						fingerprint = fp
						fmt.Fprintln(os.Stderr, "[pc] pinned the server fingerprint for this profile.")
					} else {
						fmt.Fprintln(os.Stderr, "[pc] not pinned — commands will fail TLS verification until you pin a fingerprint (--fingerprint) or trust the CA.")
					}
				default:
					// Non-interactive + untrusted: never auto-pin without confirmation.
					fmt.Fprintf(os.Stderr, "[pc] server certificate is untrusted; re-run with --fingerprint %s to pin it (or --insecure).\n", fp)
				}
			}

			warnedHeadersMismatch := false
			var ticketVerification ticketVerificationResult
			var ticketVerificationInitialCommittedRoute, ticketVerificationInitialSavedRoute, ticketVerificationEffectiveRoute loginHeaderRoute
			var ticketCache *pveauth.KeyringTicketCache
			var previousRouteTicket *pveauth.CachedTicket
			var ticketCacheErr error
			ticketCached := false
			if auth.Type == "ticket" {
				existing := f.Profiles[profile]
				ticketVerificationInitialSavedRoute, err = savedLoginHeaderRoute(profile, existing, provider, server)
				if err != nil {
					return err
				}
				profileHeaders := existing.Headers
				if len(profileHeaders) > 0 && !config.HeadersMatch(existing, provider, server) {
					config.WarnProfileHeadersSkipped(stderrWriter(), profile, profileHeadersEndpoint(existing), server)
					profileHeaders = nil
					warnedHeadersMismatch = true
				}
				headers, err := config.ResolveHeaders(profileHeaders, profile, a.headers)
				if err != nil {
					return err
				}
				normalizedProfileHeaders, err := config.NormalizeHeaders(profileHeaders, fmt.Sprintf("profile %q headers", profile))
				if err != nil {
					return err
				}
				ticketVerificationInitialCommittedRoute = newLoginHeaderRoute(provider, server, normalizedProfileHeaders)
				ticketVerificationEffectiveRoute = newLoginHeaderRoute(provider, server, headers)
				ticketCache = pveauth.NewKeyringTicketCache(keyringService, provider, server, user, ticketVerificationEffectiveRoute.headersFingerprint)
				if cached, ok := ticketCache.Load(); ok && cached.User == user && cached.Ticket != "" {
					previous := cached
					previousRouteTicket = &previous
				}
				ticketVerification, err = verifyTicketLogin(cmd.Context(), path, profile, provider, server, user, cred, otp, otpRef, fingerprint, insecure, headers)
				if err != nil {
					return err
				}
				// Verification consumes recovery codes and may have created the
				// only usable session. Publish the confirmed ticket under precisely
				// the route that was verified before attempting the profile commit.
				if ticketVerification.Verified && ticketVerification.TFA && ticketVerification.StagedTicket != nil {
					if saveErr := ticketCache.SaveContext(cmd.Context(), *ticketVerification.StagedTicket); pveauth.IsTicketCacheLockError(saveErr) {
						ticketCacheErr = saveErr
					}
					if cached, ok := ticketCache.Load(); ok && usableLoginTicketCacheEntry(cached, user, *ticketVerification.StagedTicket) {
						ticketCached = true
						ticketCacheErr = nil
					}
				}
			}

			// Coordinate the final config/keyring transaction with the per-user
			// advisory lock. Operation-unique credential accounts remain isolated
			// even if another process cannot share these lock inodes. Reload after
			// verification so safe concurrent header edits are preserved; reject a
			// changed route unless that exact route was verified before staging and
			// saving the credential.
			updateProfile := func(f *config.File, savedAuth config.AuthConfig) error {
				if f.Profiles == nil {
					f.Profiles = map[string]config.Profile{}
				}
				if f.Contexts == nil {
					f.Contexts = map[string]config.Context{}
				}
				existing := f.Profiles[profile]
				if auth.Type == "ticket" {
					if len(existing.Headers) > 0 && config.HeadersMatch(existing, provider, server) {
						if _, err := config.NormalizeHeaders(existing.Headers, fmt.Sprintf("profile %q headers", profile)); err != nil {
							return err
						}
					}
					reloadedSavedRoute, err := savedLoginHeaderRoute(profile, existing, provider, server)
					if err != nil {
						return err
					}
					if !sameLoginHeaderRoute(reloadedSavedRoute, ticketVerificationInitialSavedRoute) {
						if !ticketVerification.Verified || !sameLoginHeaderRoute(reloadedSavedRoute, ticketVerificationEffectiveRoute) {
							return fmt.Errorf("saved header route changed during login and differs from the route verified; re-run `pc auth login` to verify the current route before committing credentials")
						}
					}
				}
				preservedHeaders := existing.Headers
				preservedHeadersServer := ""
				if len(preservedHeaders) > 0 && !config.HeadersMatch(existing, provider, server) {
					preservedHeaders = nil
					if auth.Type != "ticket" || !warnedHeadersMismatch {
						config.WarnProfileHeadersSkipped(stderrWriter(), profile, profileHeadersEndpoint(existing), server)
					}
				} else if len(preservedHeaders) > 0 {
					preservedHeadersServer = existing.HeadersServer
					if preservedHeadersServer == "" {
						preservedHeadersServer = normalizedHeaderEndpoint(provider, server)
					}
				}
				if ticketVerification.Verified {
					committedHeaders := preservedHeaders
					committedProfile := config.Profile{
						Provider: provider, Server: server, Headers: preservedHeaders, HeadersServer: preservedHeadersServer,
					}
					if len(committedHeaders) > 0 && !config.HeadersMatch(committedProfile, provider, server) {
						committedHeaders = nil
					}
					normalizedCommittedHeaders, err := config.NormalizeHeaders(committedHeaders, fmt.Sprintf("profile %q headers", profile))
					if err != nil {
						return err
					}
					committedRoute := newLoginHeaderRoute(provider, server, normalizedCommittedHeaders)
					concurrentRouteChange := !sameLoginHeaderRoute(committedRoute, ticketVerificationInitialCommittedRoute)
					if concurrentRouteChange && !sameLoginHeaderRoute(committedRoute, ticketVerificationEffectiveRoute) {
						return fmt.Errorf("saved header route changed during login and differs from the route verified; re-run `pc auth login` to verify the current route before committing credentials")
					}
					if !concurrentRouteChange && !sameLoginHeaderRoute(ticketVerificationEffectiveRoute, committedRoute) {
						fmt.Fprintf(stderrWriter(), "[pc] warning: ticket verification used custom headers from --header/PVE_CLI_HEADERS that are not saved in the profile; later commands without those overrides will use the saved route; re-run `pc auth login` without those overrides to verify the saved route\n")
					}
				}

				prof := config.Profile{
					Provider:      orElse(provider, "pve"),
					Server:        server,
					Auth:          savedAuth,
					Headers:       preservedHeaders,
					HeadersServer: preservedHeadersServer,
				}
				prof.TLS.Fingerprint = fingerprint
				if insecure {
					verify := false
					prof.TLS.Verify = &verify
				}
				f.Profiles[profile] = prof
				f.Contexts[profile] = config.Context{Profile: profile}
				f.CurrentContext = profile
				return nil
			}
			if noKeyring {
				err = commitLoginProfileWithoutKeyring(path, profile, auth, updateProfile)
			} else {
				err = commitLoginProfile(path, profile, cred, auth, updateProfile)
			}
			if err != nil {
				if ticketVerification.Verified && ticketVerification.TFA {
					if ticketCached {
						return fmt.Errorf("ticket verification succeeded and a route-scoped TFA ticket was cached, but the profile commit failed: %w; the offline recovery command only saves/selects a profile and does not continue or verify this refused commit; restore the exact verified profile, provider, server, TLS settings, and effective header route before rerunning `pc auth login` non-interactively with PVE_CLI_OTP cleared and --otp/--otp-ref omitted (later commands can reuse the ticket only if that route selects it; see docs/configuration.md#recovering-a-verified-login-after-a-profile-commit-failure)", err)
					}
					if ticketCacheErr != nil {
						return fmt.Errorf("ticket verification succeeded, ticket persistence failed, and the profile commit failed: %v; %w", ticketCacheErr, err)
					}
					return fmt.Errorf("ticket verification succeeded, but the profile commit failed and the route-scoped TFA ticket could not be cached: %w", err)
				}
				return err
			}
			if ticketVerification.Verified && !ticketVerification.TFA && previousRouteTicket != nil {
				// Retire only the exact ticket observed before this login. A
				// concurrent renewal may have replaced the cache slot since then.
				if err := ticketCache.RejectContext(cmd.Context(), previousRouteTicket.Ticket); err != nil {
					fmt.Fprintf(stderrWriter(), "[pc] warning: could not retire the previous cached ticket: %v\n", err)
				}
			}
			if ticketVerification.TFA {
				if ticketCached {
					fmt.Fprintln(stderrWriter(), "[pc] two-factor login OK; ticket cached in the keyring (renewed while in use; re-run with --otp after ~2h idle)")
				} else if ticketCacheErr != nil {
					fmt.Fprintf(stderrWriter(), "[pc] two-factor login verified, but ticket persistence failed: %v\n", ticketCacheErr)
				} else {
					fmt.Fprintln(stderrWriter(), "[pc] two-factor login OK, but no keyring is available to cache the ticket; each command will need PVE_CLI_OTP or a terminal prompt")
				}
			}
			fmt.Fprintf(os.Stdout, "saved profile %q and set it as the current context (%s)\n", profile, path)
			if ticketVerification.TFA && !ticketCached && ticketCacheErr != nil {
				return fmt.Errorf("ticket verification succeeded and the profile was saved, but the route-scoped TFA ticket was not persisted: %w", ticketCacheErr)
			}
			// One-time onboarding nudge: the command tree is deep, so shell
			// completion is the fastest way to discover it. Stderr + TTY-gated
			// so it never pollutes scripted/CI output.
			if isTTY() {
				fmt.Fprintln(os.Stderr, "[pc] tip: enable shell completion for faster command discovery — see `pc completion --help` (e.g. `pc completion bash`)")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&tokenID, "token-id", "", "API token id (user@realm!name) — token auth")
	cmd.Flags().StringVar(&secret, "token-secret", "", "API token secret (prompted if omitted; `-` reads stdin; prefer --token-secret-ref)")
	cmd.Flags().StringVar(&secretRef, "token-secret-ref", "", "resolve the API token secret from env:NAME or keyring://service/key")
	cmd.Flags().BoolVar(&noKeyring, "no-keyring", false, "save token auth with its env:NAME reference and make no keyring calls")
	cmd.Flags().StringVar(&user, "user", "", "user (user@realm) — ticket auth")
	cmd.Flags().StringVar(&password, "password", "", "ticket-auth password (prompted if omitted; `-` reads stdin; prefer --password-ref)")
	cmd.Flags().StringVar(&passwordRef, "password-ref", "", "resolve the ticket-auth password from env:NAME or keyring://service/key")
	cmd.MarkFlagsMutuallyExclusive("token-id", "user")
	cmd.MarkFlagsMutuallyExclusive("token-secret", "token-secret-ref")
	cmd.Flags().StringVar(&otp, "otp", "", "two-factor TOTP code for ticket auth (or recovery:<key>; env PVE_CLI_OTP; prompted on a terminal)")
	cmd.Flags().StringVar(&otpRef, "otp-ref", "", "resolve the two-factor code from env:NAME or keyring://service/key")
	cmd.MarkFlagsMutuallyExclusive("password", "password-ref")
	cmd.MarkFlagsMutuallyExclusive("otp", "otp-ref")
	cmd.MarkFlagsMutuallyExclusive("token-id", "otp")
	cmd.MarkFlagsMutuallyExclusive("token-id", "otp-ref")
	cmd.Flags().StringVar(&profile, "profile", "default", "profile name to write")
	cmd.Flags().StringVar(&fingerprint, "fingerprint", "", "pin the server cert SHA-256 fingerprint")
	cmd.Flags().StringVar(&provider, "provider", "pve", "backend provider: pve|pdm|pbs (pbs defaults the port to 8007)")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "disable TLS verification for this profile")
	return cmd
}

func normalizedHeaderEndpoint(provider, server string) string {
	if normalized, ok := config.NormalizeEndpoint(provider, server); ok {
		return normalized
	}
	return server
}

type loginHeaderRoute struct {
	provider           string
	endpoint           string
	headersFingerprint string
}

func newLoginHeaderRoute(provider, server string, headers config.Headers) loginHeaderRoute {
	provider = canonicalLoginProvider(provider)
	return loginHeaderRoute{
		provider:           provider,
		endpoint:           normalizedHeaderEndpoint(provider, server),
		headersFingerprint: config.HeadersFingerprint(headers),
	}
}

func savedLoginHeaderRoute(profileName string, profile config.Profile, provider, server string) (loginHeaderRoute, error) {
	headers := profile.Headers
	if len(headers) > 0 && !config.HeadersMatch(profile, provider, server) {
		headers = nil
	}
	normalized, err := config.NormalizeHeaders(headers, fmt.Sprintf("profile %q headers", profileName))
	if err != nil {
		return loginHeaderRoute{}, err
	}
	return newLoginHeaderRoute(profile.Provider, profile.Server, normalized), nil
}

func sameLoginHeaderRoute(a, b loginHeaderRoute) bool {
	return a.provider == b.provider && a.endpoint == b.endpoint && a.headersFingerprint == b.headersFingerprint
}

// The cache instance already scopes this read to its provider, endpoint, user,
// and effective header route. Accept an exact staged ticket or a later ticket
// another process has published into that same slot.
func usableLoginTicketCacheEntry(cached pveauth.CachedTicket, user string, staged pveauth.CachedTicket) bool {
	if cached.User != user || cached.Ticket == "" {
		return false
	}
	return cached.Ticket == staged.Ticket || cached.Issued.After(staged.Issued)
}

func canonicalLoginProvider(provider string) string {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return "pve"
	}
	return provider
}

func profileHeadersEndpoint(profile config.Profile) string {
	if profile.HeadersServer != "" {
		return profile.HeadersServer
	}
	return profile.Server
}

func readLoginKeyringGeneration(profile string) string {
	generation, err := getLoginCredential(keyringGenerationService, "generation:"+profile)
	if err != nil || !isDecimalGeneration(generation) {
		return ""
	}
	return generation
}

func nextLoginKeyringAccount(f *config.File, profile, keyringFloor string) string {
	maxGeneration := big.NewInt(0)
	if isDecimalGeneration(keyringFloor) {
		if generation, ok := new(big.Int).SetString(keyringFloor, 10); ok && generation.Cmp(maxGeneration) > 0 {
			maxGeneration.Set(generation)
		}
	}
	if f != nil {
		for profileName, p := range f.Profiles {
			if service, account, ok := parseKeyringRef(p.Auth.SecretRef); ok &&
				(service == keyringCredentialService || (profileName == profile && service == keyringService)) {
				if generation, ok := loginCredentialAccountGeneration(profile, account); ok {
					if currentGeneration, ok := new(big.Int).SetString(generation, 10); ok && currentGeneration.Cmp(maxGeneration) > 0 {
						maxGeneration.Set(currentGeneration)
					}
				}
			}
		}
	}

	nextGeneration := new(big.Int).Add(maxGeneration, big.NewInt(1))
	one := big.NewInt(1)
	for {
		account := profile + ":" + nextGeneration.String()
		secretRef := "keyring://" + keyringCredentialService + "/" + account
		referenced := false
		if f != nil {
			for _, p := range f.Profiles {
				if p.Auth.SecretRef == secretRef {
					referenced = true
					break
				}
			}
		}
		if !referenced {
			return account
		}
		nextGeneration.Add(nextGeneration, one)
	}
}

// nextUnusedLoginKeyringAccount checks the deterministic legacy candidate and a
// fresh operation-unique account before writing. Existing legacy accounts are
// skipped, and random suffixes ensure an orphan from an interrupted login is
// never reused even when its numeric generation has no committed marker.
func nextUnusedLoginKeyringAccount(f *config.File, profile, keyringFloor string) (string, error) {
	for {
		baseAccount := nextLoginKeyringAccount(f, profile, keyringFloor)
		generation, _ := loginCredentialAccountGeneration(profile, baseAccount)
		// Preserve deterministic-account compatibility: a key left by an older
		// binary is never overwritten, even though new writes add a nonce.
		_, err := getLoginCredential(keyringCredentialService, baseAccount)
		if err == nil {
			keyringFloor = generation
			continue
		}
		if !errors.Is(err, keyring.ErrNotFound) {
			return "", fmt.Errorf("check legacy candidate credential account %q: %w", baseAccount, err)
		}
		nonce, err := newLoginCredentialNonce()
		if err != nil {
			return "", fmt.Errorf("generate unique keyring credential account: %w", err)
		}
		account := baseAccount + ":" + nonce
		_, err = getLoginCredential(keyringCredentialService, account)
		if errors.Is(err, keyring.ErrNotFound) {
			return account, nil
		}
		if err != nil {
			return "", fmt.Errorf("check candidate credential account %q: %w", account, err)
		}
		keyringFloor = generation
	}
}

func loginCredentialAccountGeneration(profile, account string) (string, bool) {
	prefix := profile + ":"
	if !strings.HasPrefix(account, prefix) {
		return "", false
	}
	remainder := strings.TrimPrefix(account, prefix)
	generation, nonce, hasNonce := strings.Cut(remainder, ":")
	if !isDecimalGeneration(generation) || (hasNonce && !isLoginCredentialNonce(nonce)) {
		return "", false
	}
	return generation, true
}

func isLoginCredentialNonce(nonce string) bool {
	if len(nonce) != 32 {
		return false
	}
	for _, digit := range nonce {
		if !((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F')) {
			return false
		}
	}
	return true
}

func parseKeyringRef(ref string) (service, account string, ok bool) {
	if !strings.HasPrefix(ref, "keyring://") {
		return "", "", false
	}
	service, account, ok = strings.Cut(strings.TrimPrefix(ref, "keyring://"), "/")
	return service, account, ok && service != "" && account != ""
}

func isDecimalGeneration(generation string) bool {
	if generation == "" {
		return false
	}
	for _, digit := range generation {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

type ticketVerificationResult = provider.TicketVerificationResult

// verifyTicketLogin performs a ticket login at `auth login` time when a
// two-factor code was supplied (--otp, --otp-ref, PVE_CLI_OTP) or stdin is a
// terminal, so bad credentials or a rejected code fail the login (nothing is
// saved). A verified TFA ticket is published to its exact route's cache before
// the profile commit, so a failed commit can be recovered without another code.
// A server that can't be reached only warns, like the certificate probe.
// Non-interactive logins without a code stay offline.
func verifyTicketLogin(ctx context.Context, path, profileName, providerName, server, user, password, otp, otpRef, fingerprint string, insecure bool, headers config.Headers) (ticketVerificationResult, error) {
	var result ticketVerificationResult
	// A TOTP code expires in seconds, so argv is acceptable for it; a typed
	// response such as recovery:<key> stays valid until used, so warn (§7:
	// security warnings go to stderr and are not TTY-gated).
	if otp != "" && strings.Contains(otp, ":") && !strings.HasPrefix(strings.ToLower(otp), "totp:") {
		fmt.Fprintln(stderrWriter(), "[pc] warning: a plaintext --otp recovery key leaks to shell history and the process table; prefer --otp-ref env:NAME, PVE_CLI_OTP, or the terminal prompt")
	}
	if otpRef != "" {
		v, err := config.ResolveSecretRef(otpRef)
		if err != nil {
			return result, err
		}
		if v == "" {
			return result, fmt.Errorf("--otp-ref %s resolved to an empty code", otpRef)
		}
		otp = v
	}
	if otp == "" {
		otp = os.Getenv("PVE_CLI_OTP")
	}
	var prompt func() (string, error)
	if otp == "" {
		prompt = otpPrompter(user)
	}
	if otp == "" && prompt == nil {
		return result, nil
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(otp)), "recovery:") || prompt != nil {
		if err := preflightLoginCredentialCandidate(path, profileName); err != nil {
			return result, err
		}
	}
	result, err := provider.VerifyTicketLogin(ctx, provider.TicketVerificationOptions{
		Provider:    providerName,
		Server:      server,
		User:        user,
		Password:    password,
		OTP:         otp,
		Fingerprint: fingerprint,
		Insecure:    insecure,
		Headers:     headers,
		PromptOTP:   prompt,
	})
	if err != nil {
		var ae *protocol.APIError
		if errors.As(err, &ae) {
			return result, err
		}
		if errors.Is(err, transport.ErrRedirectRefused) {
			fmt.Fprintln(stderrWriter(), "[pc] could not verify the login: the ticket endpoint redirected the credential request; redirects are refused; saving the profile anyway")
			return ticketVerificationResult{}, nil
		}
		fmt.Fprintf(os.Stderr, "[pc] could not verify the login against %s (%v); saving the profile anyway\n", server, err)
		return ticketVerificationResult{}, nil
	}
	return result, nil
}

// loginSecret resolves the login credential via the shared resolveSecretInput
// (ref / `-` stdin / warned plaintext / TTY prompt). When nothing is given and
// stdin isn't a terminal it still reads one line from stdin, preserving the
// pre-existing `echo secret | pc auth login …` behavior.
// An empty result (e.g. `--token-secret -` with blank stdin) is rejected rather
// than saved as an empty credential.
func loginSecret(value, ref, flag, label string) (string, error) {
	s, err := resolveSecretInput(value, ref, flag, label)
	if err == nil && s == "" && value == "" && ref == "" && !isInputTTY() {
		s, err = promptSecret(label)
	}
	if errors.Is(err, io.EOF) {
		// Empty stdin (promptSecret only reports EOF when no data was read):
		// fall through to the clearer "empty credential" error.
		s, err = "", nil
	}
	if err != nil {
		return "", err
	}
	if s == "" {
		return "", fmt.Errorf("empty credential: provide a non-empty %s (or %s-ref)", flag, flag)
	}
	return s, nil
}

// promptYesNo asks a y/N question on stderr and returns true only on an
// explicit yes. In non-interactive mode it returns false (never auto-confirm a
// security decision like fingerprint pinning).
func promptYesNo(prompt string) bool {
	if !isTTY() {
		return false
	}
	fmt.Fprint(os.Stderr, prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	s := strings.ToLower(strings.TrimSpace(line))
	return s == "y" || s == "yes"
}

// promptSecret reads a secret from stdin. On an interactive terminal it prints
// the prompt to stderr and reads with echo DISABLED (so the secret never lands
// in the screen, scrollback, or a shared session). On a pipe/redirect (e.g.
// `--client-key -`) it reads a single line and strips only the trailing newline
// — intentional leading/trailing spaces in a secret are preserved.
func promptSecret(prompt string) (string, error) {
	if isInputTTY() {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr) // the suppressed Enter leaves the cursor mid-line
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func orElse(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
