# AGENTS.md — working conventions for pve-cli

Guidance for agents/contributors working in this repo. Architecture, project
layout, and the release/v1.0.0 gate live in [CONTRIBUTING.md](CONTRIBUTING.md);
this file records **design decisions and conventions** that aren't obvious from
the code and must be preserved.

## Build / test / run

- Go toolchain is at `~/.local/go` (not on `PATH` by default):
  `export PATH="$HOME/.local/go/bin:$PATH"`.
- `make build` → `./pc` · `make test` (unit + httptest integration) · `make vet`
  · `make docs` (man pages, completions, markdown reference).
- **`make check` before committing** — runs the full CI gate (`fmtcheck` + vet +
  test + build). CI fails on unformatted code, and `make test`/`vet` alone do
  **not** catch gofmt, so run `make check` (or at least `make fmtcheck`) or CI
  will go red. `make fmt` fixes formatting.
- Live test node **bigiron** (`https://10.2.0.210:8006`, PVE 9.1.6) drives the
  v1.0.0 live gate; token + TLS fingerprint are in the maintainer's notes. Auth
  for ad-hoc checks via `PVE_CLI_SERVER` / `PVE_CLI_TOKEN_ID` /
  `PVE_CLI_TOKEN_SECRET` / `PVE_CLI_TLS_FINGERPRINT` env vars.

### Vendored flock delta

`vendor/github.com/gofrs/flock` is pinned at v0.12.1 and carries local
AIX/Solaris fcntl fixes: lock identity uses device+inode; failed probes do not
become owners or close another instance's protecting descriptor; conversions
preserve mode state and a failed read-to-write upgrade preserves the read lock;
queued waiters are woken only after the previous owner's descriptor is closed;
deferred descriptor retention is globally bounded with backpressure before new
descriptors are opened.
Keep the regression tests in `flock_unix_fcntl_test.go` and
`flock_unix_test.go`. The vendored tests are skipped by the repository's normal
`go test ./...`; run these on native hosts (cross-compilation does not execute
the locking tests):

```sh
go test github.com/gofrs/flock # native Linux exercises flock_unix_test.go
GOOS=aix GOARCH=ppc64 go test github.com/gofrs/flock
GOOS=solaris GOARCH=amd64 go test github.com/gofrs/flock
```

Before regenerating `vendor/`, verify that the selected upstream source has all
these fixes and regression coverage; do not assume a version bump preserves the
local behavior.

## Key design decisions

### 1. Output: `json`/`yaml` is the stable scripting contract; the table is not
`internal/output.Tabular` carries **both** a human rendering (`Columns` + `Rows`,
`[][]string`) and the machine payload (`Raw any`). `Render` uses **`Raw` only**
for `json`/`yaml`; `Rows`/`Columns` drive `table`/`value`/`csv`.

- **`Raw` MUST be the native typed object**, never the row projection. A singular
  read (`vm show`, `vm status`, `vm config`, `node show`, …) emits a native JSON
  **object** (`{"cores":4,...}`) so callers can `jq '.cores'`. A list emits an
  **array of objects**.
- Do **not** set `Raw` to a `[]{key,value}` slice just because the human view is a
  key/value table — that re-introduces the bug fixed in #1 (guest detail commands
  were emitting `[{"key":...,"value":...}]`). See `guestConfigTable` in
  `internal/cli/guest.go` for the canonical pattern, and
  `TestGuestConfigTableJSONIsNativeObject` for the regression guard.
- The human table layout is explicitly **not** guaranteed stable across versions;
  `json`/`yaml` are. Keep it that way.

### 2. Destructive verbs: `delete` is canonical, always confirm-gated
- Use **`delete`** as the destructive verb across resources (`vm/ct/pool/remote
  delete`). Where an older name shipped (`remote remove`), keep it as an **alias**
  (`Aliases: []string{"remove", "rm"}`), don't break it.
- Every destructive/disruptive command **prompts by default** and accepts
  `-y/--yes`. Use the shared `confirm(a, msg)` helper. This includes
  non-obvious ones: `sdn apply`, `ceph osd in/out`, `ceph service stop/restart`,
  `vm reset`/`template`, `snapshot rollback`.
- The `raw`/`api` escape hatches gate any non-GET method behind `confirmWrite`,
  so a buried `--method DELETE` can't mutate silently (`--yes` skips it).
- Confirmation prompts should **echo target context** so a typo'd ID is caught —
  e.g. `permanently delete VM 200 (web-01) on pve-01?`. Follow this when adding
  new destructive commands.

### 3. show / config / status have distinct roles
For guests: `show` = a full snapshot (raw config at the top level **plus** the
live `/status/current` object nested under a `status` key); `config` = the raw
config only (and `--set` to modify); `status` = runtime fields only. Keep these
roles distinct when touching them, and keep `show`'s status enrichment
best-effort so a status hiccup never breaks it. The status is **nested, not
flattened**: `/config` and `/status/current` share several key names with
different meanings (config `cpu` is the CPU model string, status `cpu` is a
utilization float; config `balloon` is MiB, status `balloon` is bytes), so
flattening let one endpoint silently leak into or shadow the other (issue #27).
Nesting keeps `.cpu` unambiguously the config model and `.status.cpu` the
utilization — don't reintroduce a flat merge.

### 4. TLS: trust-on-first-use pinning, never silent insecure
`pc auth login` probes the server cert (`transport.ProbeServerCert`). A
system-trusted cert is used as-is; an untrusted/self-signed one is shown by
SHA-256 fingerprint and pinned into the profile **only on explicit `y`**.
Non-interactive runs never auto-pin (they print the fingerprint to re-run with
`--fingerprint`). `InsecureSkipVerify` is used **only** to fetch a cert for
display/pinning, never to carry credentials — keep it that way. Fingerprint
format is `sha256:` + uppercase colon-separated hex, matching `openssl … -sha256`.
`--insecure` is an explicit opt-in that warns once on stderr whenever
credentials cross an unverified connection; `--insecure=false` overrides a
profile/env `insecure: true`. A configured pin always wins over insecure. The
API and ticket-login clients refuse redirects (`CheckRedirect`) — PVE/PDM never
redirect, and following one could downgrade to http or replay the password.

### 5. Remote-first: hide node-centric API plumbing
The tool's promise is `pc <resource> <action>` with the hosting node resolved
automatically from `/cluster/resources`. Read-only cluster-wide commands make
`--node` *optional* via `nodeOrAuto`/`firstOnlineNode` (ceph health/osd
list/pool list/config, `storage status`, `backup list`) — they pick an online
node when one isn't given. Writes (`ceph service/osd/pool` mutations,
`prune-backups`) still require an explicit `--node`. When adding a node-scoped
read whose data is cluster-wide or on shared storage, route it through
`nodeOrAuto`.

### 6. Naming: hierarchical noun-verb over compound-hyphen leaves
Prefer `remote node status` over `remote node-status`. New commands follow the
hierarchical form via the `group`/`withSubs` helpers; legacy hyphenated spellings
stay as `hidden()` back-compat aliases. Done for `remote` (cluster/node/updates),
`auto-install` (prepared/tokens/installations), and `resources location`. Two
exceptions kept as flat leaves: `ceph osd-tree` (the name `osd` is already the
PVE node-scoped mgmt command, so it can't nest) and `resources top-entities` /
`remote next-id` (single-concept leaves with no clean hierarchical form).

### 7. Onboarding nudges go to stderr, TTY-gated
Interactive hints (e.g. the shell-completion tip after `pc auth login`) print to
**stderr** and are gated on `isTTY()` so scripted/CI output stays clean. Never
emit advisory text on stdout for machine-consumed commands. Security warnings
(plaintext secrets on argv or in config, insecure TLS) also go to stderr but are
**not** TTY-gated — scripts are exactly where they matter.

### 8. Guest commands route by resolved kind, not the command's spec
`pc guest <verb>` is type-agnostic: `resolveGuest` looks the vmid up in
`/cluster/resources` to learn VM-vs-CT (Proxmox shares one id namespace, so a
vmid is unambiguous — no `--type` flag), and CLI path builders use the resolved
`g.Kind` via `kindEndpoint(g.Kind)` / `guestBase(p, g)` — never `spec.kind`. The
typed `vm`/`ct` trees still enforce their kind (`enforceKind`) and own
provisioning (create/clone/delete/config-write), where the type is intrinsic.
When adding a guest-scoped command, build paths from `g.Kind` so it works under
`pc guest`, `pc vm`, and `pc ct` alike. `resolveGuest` also accepts a guest
**name** (non-numeric arg → `resolveGuestByName`, scoped by kind/`--node`/
`--remote`), so every single-guest verb takes a name for free.

### 9. The active backend is surfaced; provider errors name the current provider
`--help` appends an `Active backend: <provider> (context, server)` footer
(resolved via `resolvedSettings`, best-effort). Every provider-mismatch error
should name the current provider (e.g. `…(current provider: pve); set provider: pdm`)
so the pve/pdm split isn't invisible.

### 10. Table-only global flags are scoped to read commands in help
`--column`/`--sort`/`--no-headers` stay persistent (functional everywhere) but
the help func hides them on non-tabular subcommands — only `--format` is shown
universally. Tabular commands are marked via `markTabular` (in `simpleGet`) plus
a name-based walk (`tabularVerbs`). The hide is a display toggle restored after
each render, so it never affects parsing.

### 11. `auth login` supports token and ticket auth via mutually-exclusive flags
`pc auth login` takes exactly one of `--token-id` (token) or `--user` (ticket,
prompts for the password). By default both paths share the credential-storage
logic: the secret/password goes to the keyring (inline fallback only after a
candidate account was confirmed absent and keyring `Set` failed), the profile records
`auth.type` accordingly, and the TOFU fingerprint probe runs for both. If the
candidate lookup fails, login aborts rather than risking an overwrite or
plaintext fallback. Generated credential accounts are operation-unique
(`<profile>:<generation>:<random nonce>`); filesystem locks coordinate config
edits/high-water marks but are not relied on for keyring uniqueness. Login and
all CLI config read-modify-write commands take both the selected system lock
candidates and a persistent sibling lock in the config file's own directory, so
cooperating writers still serialize when their temporary filesystem namespaces
differ. Verify a login with `pc config test-auth`.

Token login also has an explicit `--no-keyring` mode that requires and preserves
`--token-secret-ref env:NAME`; it performs no keyring reads, writes, or deletes.
The normal mode remains fail-closed when a generated keyring account cannot be
inspected. Replacing an existing `secret_ref` never deletes the old keyring
entry: a URI cannot establish `pc` ownership or rule out consumers in other
configs, applications, or backups. Rollback may still delete the operation's
newly staged account because that account was just created uniquely by `pc`.

TFA (#18) lives in `auth.TicketProvider`, so `auth login` and runtime ticket
acquisition share it: a `NeedTFA` / `…:!tfa!` challenge is answered with
`tfa-challenge` + `password=totp:<code>` (code from `--otp`/`PVE_CLI_OTP`, else
the `otpPrompter` TTY seam, else a KindAuth error, exit 2). The TFA-confirmed
ticket is cached in the keyring (`ticket:<provider>:<user>@<server>`) and renewed with the
ticket as password (no re-prompt); it is never written to the config file.
Header-routed ticket keys use the canonical config endpoint identity and a
versioned, length-prefixed digest. Rejected cached tickets get per-ticket
keyring markers (hashes only, never raw tickets), so retiring one cannot erase a
concurrent replacement. During `auth login`, publish a TFA ticket only after
server verification, but before profile commit. Recovery guidance that says the
verified session remains available is allowed only after a usable same-user,
same-route ticket is confirmed in the keyring; a failed/contended lock wait
must be reported as such. An unavailable keyring remains best-effort but must
not be described as a cached ticket. Ticket persistence waits are bounded and
observe the command context so a stalled lock holder cannot delay login after
Proxmox consumes a recovery code. Initial request-time TFA password-login and
routine renewal persistence are both best-effort because the in-memory ticket
still authenticates the current request. Explicit `auth login` reports a ticket
cache write failure as a warning after the profile is saved, and succeeds;
profile-commit failures still report the combined error. Failure to retire a
previous ticket after a successful plain-password login is surfaced as a warning
without failing login. Other best-effort marker/deletion operations also have
bounded waits and skip unsafe mutations. The shared lock namespace is
per OS user and must not depend on XDG cache settings. Never cache an unverified
route or expose credentials on lookup errors.
Login failures are `*protocol.APIError`s, which the transport returns without
retrying, so a bad code is never re-sent or re-prompted.

### 12. Promote hot keys to flags; keep `--set` as the escape hatch
Create commands expose the common fields as first-class flags (e.g. `backup job
create --storage --schedule --all`, `sdn vnet create --tag`) for completion and
discoverability, and keep `--set key=value` for uncurated fields. Build params
with `mergeSet(base, set)` — promoted flags form the base, `--set` overlays and
wins on conflict. Booleans use `boolParam` and are only sent when `Changed()`,
so the API keeps its defaults otherwise. `pc config test-auth` is the auth
diagnostic for keyring/credential/connectivity failures.

### 13. PDM single-guest ops refuse a colliding vmid
On `provider=pdm`, a vmid can exist on several remotes. All single-guest verbs
funnel through `resolveGuest` → the PDM provider's `ResolveGuest`, which returns
a `KindConflict` (exit 4) listing the remotes and pointing at `--remote`; with
`--remote` it routes via `ResolveGuestInRemote` (bad remote → not-found/exit 3).
Because every verb shares this path, the guard is uniform across reads and writes
— keep new single-guest commands on `resolveGuest` so they inherit it.

The guard fails closed on incomplete inventory (#37): if any remote's
`/resources/list` entry carries an `error`, unscoped resolution (by vmid or
name) refuses with a `KindConflict` (exit 4) naming the failed remotes; scoped
resolution only fails if the selected remote errored. Lists (`guest list`,
`node list`) still succeed but warn about failed remotes on stderr. The
context's `remote:` is the default scope: `resolveGuest` applies `--remote` >
context `remote:` > none (the PDM provider carries it via
`SetDefaultRemote`/`DefaultRemote`; PVE has neither, so it's ignored there).
`guest list` / `node list` are never filtered by the context remote; bulk
snapshot commands (`collectSnapshots`) are. On PDM the typed `--node` shortcut
is disabled — the guest is always resolved and `--node` must match. Commands
that build PVE `/nodes/...` paths from a guest (`backup create`, `firewall
--vmid`) are refused on PDM via `ensurePVE`; don't call `p.ResolveGuest`
directly from new commands.

### 14. PBS is a third provider; commands are gated per provider up front
`provider: pbs` targets a Proxmox Backup Server (port 8007 default). PBS shares
almost none of the PVE API, so the root `PersistentPreRunE` runs `providerGate`:
each top-level command declares its backends with `forProviders(cmd, "…")`;
unannotated commands are `pve,pdm`. On pbs only `datastore`, `task`, `raw`,
`api` and the local commands run — everything else fails before any request
with `current provider: pbs`. The gate uses `config.ResolveProvider` (no secret
or keyring access). When adding a top-level command that works on PBS, annotate
it. Backend-agnostic commands (`allProviders`) and unknown provider names
always pass the gate, so a broken config can be repaired (`provider.New`
reports an unknown provider); a missing profile also skips it so "profile not
found" surfaces. Provider names are lower-cased in `config` (one shared
selection helper for `Resolve`/`ResolveProvider`). Confirm-gated PBS
mutations refuse `--set` for keys that have a flag (`refuseFlaggedSet`), so
the prompt and the dry-run decision always match the request — apply the same
rule to new confirm-gated commands with `--set`.

The PBS surface is `pc datastore …` (PBS's API is datastore-centric); the
older `pc pbs` stays the PDM-through-remotes view and is refused on pbs with a
pointer to `pc datastore` — don't merge the two, their arities differ. PBS
node-scoped endpoints use the node `localhost`. PBS UPIDs have an extra hex
task-id field; `protocol.ParseUPID` handles both layouts.

## UX roadmap

A 2026-06-19 CCA (Claude + Codex + Antigravity) review of the v0.10.x surface is
captured as GitHub issues **#1–#16**. #1–#3 are implemented; the rest
(guest lifecycle verbs, TOFU fingerprint pinning, ticket-auth login, provider
visibility, escape-hatch consolidation, …) are the queued UX work. Check open
issues before reworking the command surface.

Later first-class-command requests that retired `pc api` escape-hatch usage:
**#26** — `pc node network create/update/delete/apply/revert` (host ifupdown
interfaces; PVE-only, staged-until-`apply`, comma-list `--slaves`/`--bridge-ports`
mapped to PVE's space-separated form) and `pc access realm create/update/delete/
show` (OIDC realms; client secret via `--client-key-ref env:/keyring://`, stdin,
or TTY prompt — never required on argv). `node network` is the host-interface
layer beneath the cluster-wide `pc sdn` overlay; they don't overlap.
