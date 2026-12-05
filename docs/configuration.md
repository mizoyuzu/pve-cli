# Configuration & authentication

`pc` reads settings from (highest priority first):

1. **command-line flags** (e.g. `--server`, `--token-id`)
2. **environment variables** (`PVE_CLI_*`)
3. the **context**'s selected profile
4. the **profile**'s `defaults`
5. built-in defaults

So a flag always wins; an env var overrides the config file; the file is the
durable fallback.

## Quick setup

```bash
pc auth login https://pve1.example:8006 --token-id 'svc@pve!cli'   # API token
pc auth login https://pve1.example:8006 --user root@pam            # or user/password
```

This prompts for the secret/password, stores it in your OS keyring, writes a
profile + context, and makes it current. If login cannot confirm that a
candidate keyring account is unused, it aborts rather than risking an overwrite
or silently writing the credential inline. If the candidate is confirmed absent
but the keyring `Set` fails, login falls back to the config file. Inspect or
edit afterwards:

```bash
pc config view            # secrets redacted
pc config path            # where the file lives
pc context list           # configured contexts (current marked with *)
pc context use corp       # switch cluster
```

## Config file

Default location: `${XDG_CONFIG_HOME:-~/.config}/pve-cli/config.yaml`
(override with `PVE_CLI_CONFIG`). kubeconfig-style:

```yaml
current_context: home
contexts:
  home: { profile: homelab }
  corp: { profile: corp-pdm, remote: dc-west }   # 'remote' applies to PDM only
profiles:
  homelab:
    provider: pve                                 # pve | pdm | pbs
    server: https://pve1.example:8006
    auth:
      type: token                                 # token | ticket
      token_id: "svc@pve!cli"
      secret_ref: "keyring://pve-cli.credentials/homelab:1:0123456789abcdef0123456789abcdef" # see "Secrets" below
    tls:
      fingerprint: "sha256:AB:CD:..."             # pin self-signed certs
      verify: true
    rate_limit:                                   # optional client-side throttle
      qps: 10
      burst: 20
    defaults:
      output: table
  corp-pdm:
    provider: pdm
    server: https://pdm.example:443
    auth: { type: token, token_id: "svc@pdm!cli", secret_ref: "keyring://pve-cli.credentials/corp-pdm:1:0123456789abcdef0123456789abcdef" }
    tls:  { ca_file: "/etc/ssl/certs/pdm-ca.pem" }
```

`pc config set` accepts dotted keys and coerces scalar types
(`pc config set profiles.homelab.rate_limit.qps 10`).
`pc config set` rejects direct `profiles.<name>.headers.*` and
`profiles.<name>.headers_server` writes in favor of `pc config header set`;
persisted two-factor ticket-cache entries are scoped to the effective
custom-header route when headers are set.

## Custom HTTP headers

Custom headers are sent on API requests, ticket login, and console websocket
upgrades. They can be configured per profile:

```yaml
profiles:
  homelab:
    headers:
      X-Proxy-Project: operations
      X-Request-Source: pc
```

Server URLs may include a base path, such as a reverse-proxy prefix
(`https://gateway.example/team-a`). That path is preserved for API, ticket, and
WebSocket requests.

For a one-off or scripted override, repeat `--header` or set
`PVE_CLI_HEADERS` to newline-separated `Name: value` lines (blank lines are
ignored):

```bash
pc --header 'X-Proxy-Project: operations' --header 'X-Request-Source: pc' node list
PVE_CLI_HEADERS=$'X-Proxy-Project: operations\nX-Request-Source: pc' pc node list
```

Header precedence is profile `headers` < `PVE_CLI_HEADERS` < each `--header`
flag. Names are case-insensitive; later sources replace earlier values for the
same name. Names must use RFC 7230 field-name characters. Values cannot contain
control bytes below `0x20` except HTAB (`0x09`), or DEL (`0x7f`); printable
bytes and obs-text are allowed. The client reserves `Authorization`,
`Proxy-Authorization`, `Cookie`, `Set-Cookie`, `CSRFPreventionToken`,
`Content-Length`, `Transfer-Encoding`, `Connection`, `Host`, `Content-Type`,
`Upgrade`, `Trailer`, `Accept-Encoding`, all `Sec-WebSocket-*` names,
`Idempotency-Key`, and `X-Idempotency-Key`. These names are rejected by the
validator because the protocol or transport owns them; ordinary proxy-specific
headers such as `X-Proxy-Project` remain configurable.

Persisted profile headers are bound to the endpoint stored independently in
`headers_server` (normalized when possible), not merely to the profile's current
`server` value. Endpoint comparison follows the URL actually dialed: omitted
HTTP/HTTPS ports mean 80/443 for PVE/PDM, and PBS uses 8007. If `--server` or
`PVE_CLI_SERVER` selects a different server, profile headers are skipped and a
warning names the endpoint they were saved for; `PVE_CLI_HEADERS` and `--header`
still apply. ASCII DNS names compare case-insensitively; non-ASCII DNS names
fail closed for saved-header matching, so use the ASCII/IDNA form consistently
when binding headers. This independent binding also protects against an older `pc`
version or other writer changing `server`/`provider` while preserving `headers`:
the newer binary sees that `headers_server` still names the old endpoint, skips
those headers, and warns. Changing a profile's server or provider with the
current `pc config set` clears both saved headers and their binding when the
effective endpoint changes. Re-run `pc config header set` afterwards to bind
headers to the new endpoint.

Older versions of `pc` that predate these fields can rewrite the entire YAML
file during an unrelated `pc auth login`, discarding `headers` and
`headers_server` on any profile; those versions also cannot send the routing
headers. The current binary cannot prevent an already-running older binary from
doing this. A stale save by an older binary or an external whole-file editor can
also restore headers after `pc config header remove` has completed: the advisory
lock only coordinates current `pc` writers that honor it. After downgrades or
external edits, verify the selected profile with `pc config header list` and do
not authenticate through a gateway whose default route is unsafe until its
headers have been verified. Do not rely on these fields to authenticate against
an unsafe default route.

Manage the selected profile's persisted headers with:

```bash
pc config header list                 # names only; values are hidden by default
pc config header list --show-values   # explicitly include persisted values
pc config header set 'X-Proxy-Project: operations'
pc config header set --rebind 'X-Proxy-Project: operations' # replace headers bound elsewhere
pc --context corp config header remove X-Proxy-Project
```

The commands honor `--profile`/`--context`, `PVE_CLI_PROFILE`/
`PVE_CLI_CONTEXT`, and `current_context`. `remove` succeeds when the name is
already absent. `list` prints canonicalized names in sorted order without
values, and tolerates malformed/reserved legacy names. Pass `--show-values` to
explicitly print `Name: value` lines. If retained headers are bound to a
different endpoint, `set` refuses to add to them; remove the old headers with
`pc config header remove` or pass `--rebind` to discard them and bind only the
new header to the profile's current normalized endpoint.

Header edits preserve comments and unrelated YAML fields, but conservatively
refuse when the config root, profiles mapping, selected profile, or the fields
it edits (`headers`, `headers_server`) use YAML anchors, aliases, or merge keys.
They also refuse aliased mapping keys that resolve to either edited field. Edit
those configurations directly so shared or inherited values are not changed
unexpectedly.

> **Security:** values saved with `pc config header set` are stored in the
> config file in plaintext. The app-managed config file is written with mode
> `0600`; prefer `PVE_CLI_HEADERS` for secret header values.
>
> Remove persisted headers before downgrading to an older `pc` binary: versions
> without header-aware redaction may print their values through aggregate
> `pc config get` output.

## Authentication

Each keyring-backed `pc auth login` stores a credential in the separate
`pve-cli.credentials` service under the next generation account
(`<profile>:<n>:<nonce>`, for example
`keyring://pve-cli.credentials/lab:1:0123456789abcdef0123456789abcdef`) and points
the saved profile at that entry. The 128-bit random nonce makes each login's
staged account unique even when processes share a keyring but do not share the
same filesystem lock inode. Older deterministic `<profile>:<n>` references
remain valid and advance the numeric generation when encountered. Keeping
generated credentials out of the
`pve-cli` service prevents older binaries—which use unrestricted profile names
in that namespace—from overwriting them. Existing hand-authored
`keyring://pve-cli/<key>` references remain supported, and the `pve-cli`
service continues to hold cached TFA tickets. The numeric generation is tracked
as a best-effort high-water mark in a third OS keyring metadata service
(`pve-cli.generation`, account `generation:<profile>`); with shared locks this
keeps restoring an older config from reusing a committed generation, and the
metadata namespace cannot overwrite a credential account. If isolated processes
reuse a numeric generation, the random nonce still prevents account reuse.
Before writing, login confirms the legacy
deterministic candidate and the new operation-unique account are absent; a
keyring lookup error aborts rather than falling back to plaintext. Failed config
saves remove only that login's unique staged account. If a process is interrupted
after writing the credential but before saving the config, the unique account
may remain orphaned; there is no automatic keyring-wide orphan sweep, and later
logins never reuse that operation's account. The numeric generation may be
reused with a different nonce when no committed high-water mark exists.
Replacing a profile's `secret_ref` does not delete the old keyring entry: the
URI alone cannot prove that `pc` owns it or that another config, application, or
backup does not use it. Only a newly staged account is removed on rollback;
previously configured references are conservatively retained.
Login commits and config read-modify-write commands use per-user OS advisory
locks in private directories named
`pve-cli-auth-lock-<user-id-hash>/auth-login.lock`. `pc` checks fixed, ordered,
OS-owned shared temp roots: `/tmp` then `/var/tmp` on Linux and most Unix
systems; `/private/tmp` then `/private/var/tmp` on macOS; and the system Windows
`Temp` directory followed by `ProgramData\Temp` when that directory is present
and OS-owned. The system-wide candidates never use `TMPDIR`/`TMP`/`TEMP`, the
session-dependent `/run/user/<uid>` directory, the account home, XDG config home,
or the config path. On Windows, `pc` also includes the validated per-user
`LocalAppData` directory as a lock candidate; it may be under the user profile,
but is accepted only after ownership, ACL, and local-volume checks. The Linux
roots therefore stay the same whether a user session's runtime directory exists
or not. Each process locks every candidate
where it can safely establish its private, owner-verified lock directory, in
deterministic path order. This keeps processes mutually excluded when one
candidate is blocked and a later candidate is used, or when an earlier candidate
becomes available later, provided those processes resolve the candidate paths to
the same inodes.

In addition, every login and CLI config read-modify-write command locks a
persistent sibling file (`.<config-file>.pve-cli.lock`) in that config file's
directory. This coordinates cooperating writers to the same YAML even when
their temporary namespaces expose different system-lock inodes. Distinct config
files do not share this local lock and rely on operation-unique keyring accounts
for credential safety. System and config-file lock paths are acquired in sorted
order. Different mount namespaces can still expose different inodes at identical
paths, so system-wide advisory locks remain best-effort coordination for the
numeric high-water mark—not the correctness boundary for keyring credential
uniqueness. The random account nonce provides that isolation. Login holds both
lock sets through keyring writes, config saves, rollback, and the high-water
update.
Same-process transactions are gated before opening the OS
locks, which is necessary for process-associated `fcntl` locks. Acquisition is
bounded to 30 seconds; if another login/config edit still holds a lock, the
command asks you to retry.

Lock directories are created with private permissions and their OS owner is
verified; symlinks, foreign-owned directories, and unsafe/unavailable roots are
skipped. If no safe candidate remains, the command fails closed and reports the
blocked path(s); an administrator must remove or repair the offending path or
restore a safe shared temp root. This fallback prevents a single predictable
per-user directory from denying all writes, but a local adversary or system
misconfiguration can still deny login/config writes by pre-creating every
candidate lock directory or making every candidate root unavailable. `pc` does
not delete such paths or fall back to untrusted/environment-dependent paths.
These locks prevent conflicting edits only among current `pc` writers that
honor them; older binaries and external whole-file editors do not participate
and can still overwrite newer config, including restoring removed headers.

On Unix, the persistent sibling lock is created with owner-only mode `0600`.
Consequently, a shared operator-managed config directory may grant another
identity access to the YAML while still preventing it from opening the lock.
This is intentional: `pc` does not currently define a safe cross-identity lock
ownership or permission model. Use one operating-system identity for writers or
separate config files; do not widen the lock permissions as a workaround.

### API token (recommended)

Non-interactive and CSRF-free. Create one in **Datacenter → Permissions → API
Tokens**. Provide `token_id` (`user@realm!tokenname`) + secret.

If the OS keyring is unavailable, token login remains fail-closed by default
when it cannot inspect a generated account. To explicitly save a profile
without any keyring operations, use `--no-keyring` with
`--token-secret-ref env:NAME`:

```bash
PVE_TOKEN='…' pc auth login https://pve1.example:8006 \
  --token-id 'svc@pve!cli' --token-secret-ref env:PVE_TOKEN --no-keyring
```

This token-only mode stores exactly the `env:NAME` reference in the profile and
requires that environment variable at runtime. It accepts only `env:NAME` (not
`keyring://service/key`, plaintext, stdin, or ticket-auth passwords), and skips
all keyring reads, writes, and deletes. Without `--no-keyring`, the normal
generated keyring flow and fail-closed candidate check are unchanged.

### Ticket (user + password)

`pc` logs in via `/access/ticket`, caches the ticket (~2 h) and sends the CSRF
token on writes automatically. Set it up with `--user` (prompts for the password
and stores it in the keyring):

```bash
pc auth login https://pve1.example:8006 --user root@pam
```

…which writes:

```yaml
auth: { type: ticket, user: "root@pam", secret_ref: "keyring://pve-cli.credentials/default:1:0123456789abcdef0123456789abcdef" }
```

The password is the profile "secret" (keyring/env/inline, as below). Provide it
non-interactively with `PVE_CLI_PASSWORD` (or `--password` at login).

#### Two-factor authentication (TOTP)

For a user with TFA enabled, `/access/ticket` first answers with a TFA
challenge; `pc` completes it with a second `/access/ticket` call carrying the
code. Give the code at login with `--otp <code>`, `--otp-ref env:NAME`, or
`PVE_CLI_OTP`; on a terminal it is prompted when the server asks for it. A
recovery key works as `--otp recovery:<key>`:

```bash
pc auth login https://pve1.example:8006 --user ops@pve --otp 123456
```

Before sending a recovery key, `auth login` checks under the config/keyring lock
that a fresh credential account can be inspected. If keyring lookup is
unavailable, it aborts before the one-time code is sent; it checks uniqueness
again immediately before storing the credential.

When a code is given (or stdin is a terminal), `auth login` performs the login
against the server: a wrong password or a rejected code fails with exit code 2
and saves nothing. A server that can't be reached only warns. Without a code
and without a terminal, login stays offline, as for non-TFA users.
After the server verifies a TFA login, `pc` attempts to write its ticket to the
reusable keyring cache for the exact provider, endpoint, user, and effective
header route before the profile/config commit. If the cache write is confirmed
and that later commit fails, the command reports that the ticket was cached; it
can be reused for that verified route without another TFA/recovery-code
exchange, after the profile and route are restored as described below. A cached
ticket alone does not resume login: an invocation must resolve a
profile/provider/endpoint/header route that selects the same cache slot. If
cache persistence could not be confirmed but the profile commit succeeds,
`auth login` prints a warning and still succeeds; the ticket cannot be reused,
so later commands may need a new TOTP or recovery code. If cache persistence
could not be confirmed and the profile commit also fails, the command reports
both failures; the ticket cannot be reused, so after fixing the commit problem
you will need a new code. Failed or unavailable verification never publishes a
ticket. Profile credentials and route changes still commit only after the
existing checks pass.
Ticket-cache mutation lock acquisition is bounded to 2 seconds; ticket saves
also observe the command context. A busy lock never falls back to an unlocked
slot mutation; if that wait prevents persistence, explicit `auth login` warns
after saving/selecting the profile instead of failing the completed login. A
genuinely unavailable keyring remains best-effort and is reported as uncached;
in either case, later commands may need a new TOTP or terminal prompt.

#### Recovering a verified login after a profile-commit failure

Use these steps only if `auth login` reports that the TFA ticket was cached but
saving the profile failed. Do not send the TFA or recovery code again. The
command below only saves and selects a profile offline; it does not continue or
verify the refused commit. A cached ticket is reusable only when a later command
resolves the exact provider, endpoint, and effective header route that was
verified. If a concurrent route edit caused the refusal, first restore and
confirm that exact verified profile route rather than accepting the concurrent
provider, endpoint, or header change. Do not assume this command will select the
cached ticket if the restored route does not match it.

Then save the profile offline, without `--otp` or `--otp-ref`, and with stdin
non-interactive so the command cannot prompt for another code:

```sh
PVE_CLI_OTP= pc auth login "$SERVER" --provider "$PROVIDER" \
  --user "$USER" --password-ref env:PVE_CLI_PASSWORD --profile "$PROFILE" \
  </dev/null
```

Use the same server, provider, profile, password, and TLS settings as the
verified attempt; repeat the same `--fingerprint` or `--insecure` option if one
was used. `</dev/null` makes stdin non-interactive; the password ref prevents a
password prompt.
If its effective route included `--header` or `PVE_CLI_HEADERS` overrides, pass
the same header values again (and keep using them on subsequent commands) so the
cached ticket's route matches. Ensure the selected profile's provider, endpoint,
and persisted headers also match the verified route; if restoring saved headers,
select the profile explicitly with
`pc --profile "$PROFILE" config header set 'Name: value'` for each header before
retrying. The offline login commits/selects the profile without contacting the
ticket endpoint. Later commands must still
resolve that same profile and exact route (for example, use `--profile "$PROFILE"`
if another profile/context is selected) for the cached ticket to be reused.

If profile headers or their endpoint binding change while ticket verification
is in progress, login preserves the reloaded headers only when their effective
route matches the route that was verified. A concurrent change to a different,
unverified route aborts the profile commit and asks you to retry login. A
concurrent header edit that saves exactly the route already verified needs no
warning.
If `--header` or `PVE_CLI_HEADERS` changes the route and that override remains
unsaved after the commit, login warns; later commands without those overrides
use the saved profile route. Re-run `pc auth login` without the overrides to
verify that saved route.

The password alone can't produce a ticket for a TFA user, so the TFA-confirmed
ticket is cached in the OS keyring and reused by later commands. Headerless
tickets retain the legacy `ticket:<provider>:<user>@<server>` account. Tickets
bound to custom headers use `ticket-headers:v3:<sha256>` over length-prefixed
provider, user, canonical endpoint, and header-fingerprint fields; header values
are not stored in the account name. Endpoint identity shares config resolution's
default-port and host normalization, while path case and encoded separators stay
distinct. A ticket older than 1 h is renewed by passing it as the password,
which keeps the TFA state and does not
ask for a code; a long-running command renews its in-memory ticket the same
way and attempts to update the cache. Renewal persistence is best-effort for
ordinary authenticated requests: if the bounded cache lock is unavailable, the
renewed in-memory ticket is still sent with the request. Initial request-time
TFA password-login persistence is also best-effort: the challenge has already
produced a usable in-memory ticket, which authenticates the request even if the
cache lock is unavailable. If renewal hits a server error, the still-valid
ticket stays in use. If the server rejects a cached ticket on first use (e.g.
its auth key changed), the provider writes a persistent rejection marker for
that exact ticket and retries with a password login. The marker's account is a
hash of the cache key and ticket, never the raw bearer ticket. It does not
overwrite the cache slot, so a newer ticket published concurrently remains
loadable. When the stable per-OS-user ticket-cache lock is available, replacing
or deleting a slot clears the marker for the displaced ticket. The lock path is
independent of `XDG_CACHE_HOME`, so processes sharing the OS keyring also share
coordination. It never clears the marker for the ticket currently being
published, so a concurrent rejection of that ticket remains effective. Lock
contention is retried only up to the bounded wait; timeout/cancellation skips
the mutation. Explicit `auth login` reports a cache-write failure as a warning
after a successful profile save; it does not ask the user to spend another
one-time code or create another credential generation. A profile commit failure
still returns an error, including the ticket persistence failure when both
occur. A plain-password login still succeeds if retiring its previous cached
ticket cannot acquire that lock; it emits a warning instead. If the
lock namespace itself is unavailable, best-effort saves and exact-ticket
rejections may continue without marker cleanup, while slot deletion is skipped;
any stale marker is scoped to its exact ticket and does not affect a different
ticket. A verified plain-password login marks the prior same-route cached TFA
ticket rejected only after the profile commit succeeds.
`auth login` refuses a non-loopback `http://` server, and warns when a
recovery key is given on the command line. Proxmox tickets expire after 2 h, so
after ~2 h without any command the next one needs a new code: it prompts on a terminal, takes
`PVE_CLI_OTP` if set, and otherwise fails (exit 2) with a hint to re-run
`pc auth login --otp`. Without an OS keyring, nothing is cached and every
command needs `PVE_CLI_OTP` or a terminal prompt. `pc config test-auth` shows
the cached-ticket state on its `tfa:` line.

This is the PVE 7.2+/8/9 flow (`tfa-challenge` + `password=totp:<code>`). PDM
uses the same challenge shape (a `PDM:!tfa!…` ticket in the body), and `pc`
answers it the same way; it has been verified live against PVE only.

> **Note:** the auth *type* is selected only by a profile's `auth.type`
> (default `token`) — there is no `PVE_CLI_AUTH_TYPE` env var. So ticket auth
> needs a profile with `type: ticket`; `PVE_CLI_USER`/`PVE_CLI_PASSWORD` then
> supply the credentials. Env vars alone (no profile) always mean token auth.

## Secrets

The `secret_ref` field dereferences a secret instead of storing it in plaintext:

- `keyring://<service>/<key>` — OS keyring (Secret Service / Keychain / WinCred).
  `pc auth login` writes generated credentials to
  `keyring://pve-cli.credentials/<profile>:<generation>:<nonce>`; old
  `<profile>:<generation>` refs remain supported. Existing
  `keyring://pve-cli/<key>` references continue to resolve; `pve-cli` also
  remains the service for cached TFA tickets.
- `env:NAME` — read from environment variable `NAME`.

A plaintext `secret:` is supported but warns on use. Headless machines without a
keyring fall back to env vars or an explicit `secret:`.

The secret source is chosen before anything is dereferenced: `--token-secret` >
`--token-secret-ref` > `PVE_CLI_PASSWORD`/`PVE_CLI_TOKEN_SECRET` > the profile's
`secret_ref`/`secret`. A locked or unavailable keyring therefore never blocks an
env/flag override. Prefer `--token-secret-ref env:NAME|keyring://…` over the
plaintext `--token-secret` (which leaks to shell history and `ps`, and warns).
`pc auth login` likewise takes `--token-secret-ref`/`--password-ref`, or `-` to
read the secret from stdin.

## Troubleshooting auth

When a command fails with a generic auth or connection error, run:

```bash
pc config test-auth            # resolve creds + one live authenticated request
pc config test-auth --offline  # resolution/keyring only, no network
```

It prints the resolved context/profile/provider/server, whether the secret
dereferenced (and from where — keyring, env, or inline), and the result of a
single authenticated request. This pinpoints the common failures: a locked or
absent OS keyring on a headless host, a missing `secret_ref`, or a wrong
token/fingerprint.

## Environment variables

| Variable | Overrides |
|---|---|
| `PVE_CLI_SERVER` | API base URL |
| `PVE_CLI_TOKEN_ID` / `PVE_CLI_TOKEN_SECRET` | token auth |
| `PVE_CLI_USER` / `PVE_CLI_PASSWORD` | ticket-auth credentials (type set via profile `auth.type: ticket`) |
| `PVE_CLI_OTP` | two-factor (TOTP) code for ticket auth, used when the server asks for one |
| `PVE_CLI_TLS_FINGERPRINT` | pinned SHA-256 fingerprint |
| `PVE_CLI_INSECURE` | disable TLS verification (`true`/`false`) |
| `PVE_CLI_HEADERS` | newline-separated custom HTTP `Name: value` headers |
| `PVE_CLI_OUTPUT` | default output format |
| `PVE_CLI_PROFILE` / `PVE_CLI_CONTEXT` | select profile/context |
| `PVE_CLI_CONFIG` | config file path |
| `PVE_CLI_COMPLETION_TIMEOUT` | live tab-completion API budget (Go duration, default `1.5s`) |

## TLS

In order of precedence: system CA → profile `ca_file` / `--cacert` →
**SHA-256 fingerprint pinning** (`tls.fingerprint` / `--tls-fingerprint` /
`PVE_CLI_TLS_FINGERPRINT`) → `--insecure` (opt-in, disables verification).
Fingerprint pinning is the recommended way to trust a self-signed cluster.

### Trust on first use (recommended)

When you run `pc auth login` against a server whose certificate isn't trusted by
your system (the usual case for a fresh Proxmox install), `pc` shows the cert's
SHA-256 fingerprint and offers to pin it into the profile:

```text
$ pc auth login https://pve1.example:8006 --token-id 'svc@pve!cli'

The server's certificate is not trusted by your system (self-signed?).
  SHA-256 fingerprint: sha256:06:05:62:…:9D
Trust and pin this fingerprint? [y/N]: y
[pc] pinned the server fingerprint for this profile.
```

A system-trusted (public-CA) certificate is detected and used as-is — no prompt.
In non-interactive mode `pc` never auto-pins; it prints the fingerprint so you
can re-run with `--fingerprint <value>` (or `--insecure`).

To fetch a node's fingerprint out of band instead:

```bash
ssh root@node "openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256"
```

## Selecting the backend (PVE, PDM or PBS)

Set `provider:` in the profile, or override per-invocation with `--provider
pve|pdm|pbs`. A `pbs` server URL without a port defaults to `:8007`. See
[providers.md](providers.md) for what differs between them.
