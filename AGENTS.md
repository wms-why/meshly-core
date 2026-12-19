# AGENTS.md — meshly-core

Rust workspace on [iroh](https://github.com/n0-computer/iroh) for QUIC + NAT
traversal: one control plane, a direct P2P data path, a relay fallback, and a
public HTTP ingress. A git submodule of the meshly umbrella; history lives in
`wms-why/meshly-core`. **This file holds only rules and traps** — architecture,
protocol and feature reference live in `docs/` (index at the bottom).

Two default origins live in `crates/proto/src/defaults.rs` only:
`DEFAULT_SERVER_URL` (the **control plane**, `https://meshly-server.invalid`)
and `DEFAULT_WEB_URL` (the **web app**, `https://meshly.invalid`). They are
deliberately different hosts — the mesh must keep working when the web app is
down. The constants are inert `.invalid` placeholders; production origins are
never committed and are injected with `MESHLY_DEFAULT_SERVER_URL` /
`MESHLY_DEFAULT_WEB_URL` at build time (release builds read them from
repository secrets) or overridden at run time. No other crate, example or doc
spells a production domain. The mirrors move in the same change: `meshly-web`'s
`src/lib/site-config.ts` and `meshly-net`'s `defaults::FALLBACK_WEB_URL`.

## Commands

```bash
cargo build --workspace
cargo test  --workspace
cargo clippy --workspace --all-targets -- -D warnings
./scripts/check-arch.sh            # R1-R3, R6-R13 gates (arch-check workflow runs on every push)
```

CI runs `check-arch.sh` in `.github/workflows/arch-check.yml` on every push
(no `paths-ignore`, so doc-only changes still enforce R2).
`.github/workflows/ci.yml` runs `cargo test`, the R5 feature matrix and `cargo
clippy --all-targets` on Linux, plus clippy and the fast library tests on
Windows and macOS — keep the cross-target jobs, because a `#[cfg(windows)]`
path is invisible on Linux.

## Version lines

`meshly-core` versions two different things, and they move independently.

- The **library line** is `[workspace.package].version` (`0.1.x`, currently
  `0.1.0`). The crates an embedder links against — `meshly-core-proto`,
  `meshly-core-config`, `meshly-core-update` and the internal test crates —
  inherit it. It moves when the embeddable API moves.
- The **release line** is the version of the two published binaries,
  `meshly-core-client` and `meshly-core-server` (also `0.1.x`, currently
  `0.1.6`). They declare it explicitly in their own `Cargo.toml`, because it
  is what a release tag names, what `--version` prints, and what the
  self-update engine compares against.

Rules:

- **A release tag names the release line, never the library line.** The
  `release.yml` `tag-check` job reads the version of `crates/client` and
  `crates/server`; they must be the same number, since one tag publishes
  both binaries.
- **Never derive one line from the other.** A library change does not force a
  release, and a release does not look like a library break.
- **Both lines stay under `0.1`.** The product is pre-1.0; a version bump moves
  `z` inside `0.1.x`, never `x.y`. `version_policy.rs` fails a line that
  leaves the prefix, and the same rule holds for `meshly-desktop` and
  `meshly-web` (umbrella `docs/development.md` §1).
- `crates/e2e/tests/version_policy.rs` enforces all of this; `update`'s updater
  clients take the caller's release version for their User-Agent, because
  `env!("CARGO_PKG_VERSION")` inside `update` is the *library* line.
- `meshly-desktop` is a **separate product release** with its own `0.1.x`
  line — never rewrite it to the core binary release line.

## Architectural rules

**Every rule in this section has a gate.** A rule nobody can fail is a wish: it
decays the first time someone is in a hurry. `scripts/check-arch.sh` enforces
the rules that can be checked by reading the tree; `ci.yml` enforces the ones
that need a compiler. Add a rule here and its gate lands in the same change —
and if a rule genuinely cannot be gated, say so next to it instead of leaving it
looking enforced.

R8-R12 are *ratchets*: `scripts/arch-baseline` records the violations that
exist today, and the gate fails when one grows, when a new one appears, or when
a recorded one is gone (delete its line). The baseline may only shrink. Adding
a line is a rule change and needs a reason in the commit message.

**R1 — no `#[path]` source includes.** Module layout comes from the file tree;
`#[path = "..."]` defeats `rg`, rust-analyzer and review, so `check-arch.sh` fails
on any occurrence. Tests use library targets instead: `meshly_core_server`,
`meshly_core_client`, and `crates/e2e` over `crates/test-support`.

**R2 — no project phase tags in code or docs.** A `P` followed by a single digit
(development-phase numbering) means nothing to a reader or a future agent. Write
the domain term — "node groups", "local policy", "offline licence", "admin
control plane", "managed auth". `check-arch.sh` fails on any occurrence in
`crates/`, `AGENTS.md`, `docs/`, `examples/` or `scripts/`.

**R3 — ALPN bytes have one source of truth.** `crates/proto/src/alpn.rs` is the
only place a `meshly-core/` ALPN is constructed. Everywhere else calls
`alpn_control()`, `alpn_data()` or `alpn_for_service(<svc>)` — including tests.
A hardcoded literal is a CI error. Do not change the bytes themselves.

**R4 — zero warnings across all targets.** `cargo clippy --workspace
--all-targets -- -D warnings` is a CI gate: tests and binaries included.

**R5 — the Cargo feature matrix stays green.** CI runs `cargo check` with
`--no-default-features --all-targets` on every library crate — `proto`,
`config`, `update`, `server` — and on `meshly-core-client` with `pair-image` /
`cli`; plus clippy on the reduced set. An embedder takes
`default-features = false`; a new dependency that is not always wanted goes
behind a feature or its own crate, never into a shared crate's base.

**R6 — default origins have one source.** The placeholder origins
`meshly.invalid` and `meshly-server.invalid` may only be spelled in
`crates/proto/src/defaults.rs` (and integration tests under
`crates/*/tests/`). Everywhere else — including `examples/` and `scripts/` —
uses `DEFAULT_SERVER_URL` / `DEFAULT_WEB_URL`, an env override, or a generic
placeholder such as `mesh.example.com`. Production origins are injected at
build time and are never committed.

**R7 — pure-Rust `ring` TLS crypto.** `Cargo.lock` must not contain
`aws-lc-rs` or `aws-lc-sys`. Depend on `rustls` / `tokio-rustls` with
`default-features = false` and the `ring` feature, so the musl and cross
release matrix stays free of the C/CMake TLS stack.

**R8 — one implementation per invariant, mechanically.** The prose version of
this rule is below ("One implementation per invariant"); the gate makes it
real. `check-arch.sh` knows four invariants — node-id spelling, public-uuid
validation, service-name validation and the invite codec — and fails on any
definition outside the module the baseline names as its home. Adding an
invariant means adding its pattern to the script and its home to the baseline.

**R9 — the published API surface only shrinks.** `meshly_core_client` exports
one engine entry point per shape of the world today; that is a cartesian
product, and every extra one is a promise. The gate caps the `run*` entry
points and the `#[doc(hidden)]` items in library sources at their current
count. Test-only seams belong behind `cfg(test)` or an explicit
`for_test()` constructor, not in the published surface.

**R10 — size ratchet.** No source file over 1500 lines, no top-level `impl`
block over 600, unless the baseline records the size it had when the ratchet was
installed — and then it may not grow. A god object is not a style preference:
it is where a change stops being reviewable.

**R11 — a module with one consumer belongs to that consumer.** A shared crate
that accumulates single-consumer modules is a junk drawer with a publish flag.
The gate counts the in-tree production consumers of every module in a shared
crate, plus any out-of-tree consumer the baseline declares, and fails when a
module has fewer than two.

**R12 — one public policy decision gate.** `PolicyEngine::authorize` is the only
way to ask "may this happen?". `decide`, `check_publish_admission`, `SessionCtx`
and `UsageCheck` are private, so a caller cannot assemble a decision context
itself and quietly pick a different capability or skip a quota. The gate pins
the callers to the files the baseline lists as `authorize-caller` (the three
mesh gating points plus the admin plane's audit export), fails on a listed file
that reaches for `Action::Capability` — a non-gating check that skips auth and
usage — and fails if the private helpers regain public visibility.

**R13 — admin mutations have one writer.** `crates/server/src/admin.rs` parses
and maps HTTP requests onto `AdminCommand`s; `AdminWriter` is the only place an
admin request mutates `ServerState`, the `PolicyEngine` or the two on-disk
stores. `admin.rs` calling a mutator directly would bypass the ordering the
actor provides (persist before apply, add-only revocation union). The gate fails
on any direct mutating call in `admin.rs`.

**Startup contract.** Whether startup touches the control plane is decided by
one predicate: a control session is required when `[[join]]` is non-empty, or
a legacy top-level `group_token` is set, or startup resolves a usable login
credential (`auth.resolve()` returns a token, establishing the implicit
`account` session) — i.e. `!cfg.join.is_empty() || cfg.group_token.is_some() ||
auth.resolve().is_some()`. In every other case (no groups and not signed in,
including only direct consumers, only group-less providers, or only consumers
that will be deferred) no control session is required: consumers stay
`deferred` until a runtime `login` appears, whose account control loop resolves
the control-plane address lazily. Discovery resolution at startup is decided
by `must_resolve_discovery = needs_control_session || (target.uses_discovery()
&& target.relay_url.is_none())`: a self-hosted URL target without a configured
`relay_url` still resolves discovery even when no control session is required,
because its relay can only be learned from the document and falling back to n0
would leak traffic to the official network; identity-only targets
(`[server].node_id` with no URL) never resolve. When a control session is
required, the gate is discovery resolution + endpoint bind + one control-ALPN
connect/close probe (no `Hello`, so no session, quota or audit entry). The
probe runs only when a control session is required: when not required (a pure
direct config, or everything deferred), startup skips the probe and binds the
endpoint only, exit `0` (discovery is still resolved under the predicate
above). A discovery failure while no control session is required is
`StartupNotReady` → `78` for a `self_hosted` target (the message says to make
discovery reachable or set `[server].relay_url` explicitly; never a silent n0
fallback), while an `official` target logs a `warn!` and continues with its
configured relay (usually n0). On such a resolution success the resolved relay
installs the endpoint, `ServerAddrCell` starts with the resolved address, and
status fills `control_plane` while `control_plane_required` stays `false`. A
missing config file is written from the shipped template and started; an empty
template is valid. Control-plane address resolution inside the control loop is
lazy and retried with backoff; a resolution failure is that group's
`Reconnecting` + `last_error`, never a process exit. Exit codes: `0`
started/healthy, `78` transient not-ready when a control session is required
and the control plane is unreachable, when a self-hosted relay-only discovery
fails, or when the endpoint cannot be bound (`StartupNotReady`; a pure direct
config never returns `78` for an unreachable server), `79` invalid config
(never retried), `64` usage, `1` runtime failure. Feature unavailability is reported
in status and never affects the exit code: a group-less provider with no
explicit `shared_secret` is direct-only (and unavailable) signed out, while a
signed-in group-less client opens the automatic account group
(`u1:<sha256(sub)>` on the server, local name `account`) and registers there;
when the token carries an `akid` claim the account session derives a
`data_key` from it, otherwise the provider stays `available: false` and the
consumer stays `deferred` with a reason. A login performed while a signed-out
group-less engine is running is picked up without restart (account session,
providers and deferred consumers start then). Consumers without a control session stay `deferred` (no local listener)
unless they carry a direct `node_id` target (`[[consume]]`); a signed-in
account session counts as a control session.
Status reports every group and configured service table entry in a `features`
array as `{kind, name, available, reason?}`; a feature gap stays on that
entry. The status JSON keys `expose` / `static` / `ssh` / `consume` /
`ssh_forward` and `features[].kind` keep the old table names for compatibility
while the config uses the canonical `[[provide]]` / `[[consume]]` tables plus
`kind`. `healthy` is `true` when no control session is required (endpoint
bound), otherwise it requires the aggregate control session to be `registered`
once a group session exists; the top-level `control_plane_required` boolean
tells the two cases apart. A missing or non-directory
`[[provide]]` (`kind = "static"`) `root_dir` is a feature `available: false` +
`reason`, not a `79`.
Tests in `crates/client/tests/engine.rs`
(`group_less_config_starts_and_defers_consumers`) and
`crates/client/tests/status_cli.rs` pin this.

**Direct pairing is not "no network".** A direct consumer (`node_id`,
`ServiceInvite.direct`) never registers with the control plane and never falls
back to relay, but it still needs address discovery (n0 or a configured relay;
optional `addrs` / `relay_url` dial hints on `[[consume]]`, carriable in a
pairing code as `ServiceInvite.addrs` / `ServiceInvite.relay`, valid only with
`node_id` / `direct` and forbidden on a non-direct service invite). It makes one dial attempt per local
connection — no six-attempt backoff inside the dialer — and is exempt from the
local-provider name-conflict check; consumers remain unique among themselves.
Provider entries are unique among themselves and consumer entries among
themselves. The advisory service kind is `ServiceInvite.service_kind` on the
wire (`tcp` / `ssh` / `static`, absent = `tcp`; Rust field
`ServiceInvite.kind` is renamed because `InvitePayload` already uses `kind` as
its tag); `meshly import` writes `[[consume]] kind = "ssh"` for `ssh` and `tcp`
otherwise.

**Account group data key comes from the token's `akid` claim.** The implicit
account group authenticates control-plane registration/subscription and
provides discovery. When the entitlement token carries a usable `akid` claim
(base64url, exactly 32 bytes), the client derives the account `data_key` as
`HMAC-SHA256(key = b"meshly/account-data-v1", msg = akid)` and providers /
consumers use it with no explicit `shared_secret`; without `akid` they fall
back to an explicit `shared_secret`, and with neither a provider reports
`available: false` and a consumer stays `Deferred` (both with a reason; the
engine still starts). Never derive the key from `sub` — knowing `sub` must not
grant data-plane access. `akid` must stay stable for an account: a same-`sub`
token refresh with the same `akid` keeps the account session, but a changed
`akid` value (including gaining or losing it) derives a different `data_key`
and restarts the implicit account session so consumers re-spawn with the new
key. The token issuer (`meshly-web` / server auth) must carry `akid` when
minting tokens. See `docs/architecture.md`.

**Table convergence is implemented.** The five service tables converge to
`[[provide]]` (`kind = tcp|static|ssh`) and `[[consume]]` (`kind = tcp|ssh`).
The old names (`[[expose]]`, `[[static]]`, `[[ssh]]`, `[[ssh_forward]]`) are
deprecated read-compatibility aliases that normalize to the same canonical
entries on load; writers emit only the new tables, and mixing a legacy and a
new entry for the same name and role is a config error. When both spellings are
mixed for different services, legacy table entries come before the canonical
`[[provide]]` / `[[consume]]` entries in the normalized config and status
`features` order (regardless of file order); prefer not to mix them. Removal of
the old names is deferred to the next major version.

**One implementation per invariant.** One frame codec (`proto::protocol`), one
data-plane handshake (`proto::handshake` — provider, consumer and the server's
relay leg all call it), one service-name validator
(`proto::alpn::validate_service_name`), one uuid validator
(`proto::uuid::validate_public_uuid`). Never fork a copy per call site.

**Thin CLI over library.** Engine behaviour belongs in `meshly_core_client` or
`meshly_core_server`, not `main.rs`, which parses arguments, sets up tracing,
loads TOML and picks an exit code; GUI clients embed the same path through
`meshly_core_client::run`. A suite that needs two crates lives in `crates/e2e`,
never in one crate's `tests/` reaching into another crate's sources.

**Capability gating.** A new capability goes into `proto::policy::Capability`
*and* is enforced at exactly one of the three documented mesh gating points
(control session, publish, relay); no gate may drop the control session. The
admin plane's `audit-export` check is the one decision outside those three, and
[`docs/control-protocol.md`](docs/control-protocol.md) says why. Every decision
goes through `PolicyEngine::authorize` — see R12. See also
[`docs/policy-and-licensing.md`](docs/policy-and-licensing.md).

**Licensing fails closed.** A licence with no configured public key is an error,
never "trust anything". Never empty a key constant to make an unsigned artifact
installable, and never let a missing key mean "allow".

**Discovery belongs to the server, and trust fails closed.** Only
`meshly-core-server` serves `GET /.well-known/meshly-control.json` — never the
web app, which clients already trust to deliver code. A client resolves its one
control plane through `proto::discovery`'s state machine: a `[server].node_id`
pin outranks a verified signature, which outranks the TOFU pin in
`server-cache.json`. A *changed* identity is `TofuMismatch` — an error, never a
warning — and only `meshly server trust` (or the desktop's
`Command::TrustServer`) may move a pin, after showing both fingerprints. No
official NodeID is ever compiled into a binary.

**One invite codec.** `proto::invite` (`meshly2.`)
is the only place an invite is encoded or decoded: `meshly-core-server invite`,
`meshly import`, `meshly pair show` and the desktop app all call it. A `group`
invite carries a plaintext password — the server never derives one from a
`scope_key` it only learned at runtime. `meshly pair show` emits a direct
invite for a group-less config and a `group` + `password` service invite for a
`[[join]]` config (selecting with `--group` when several groups are joined).

## Gotchas

- **One config file, one type.** `server.toml` is `ServerConfig`, `client.toml`
  is `ClientConfig`; `deny_unknown_fields` makes a section from the other role a
  parse error. No union type, no runtime role sniffing.
- **TOML table scope.** Any key after `[common.logging]` belongs to
  `common.logging` until the next header. Put top-level keys *before*
  `[common.*]`, or open an explicit `[common]` block to reset scope. For the same
  reason `[policy.publish]` exists: the top-level `publish` key is already taken
  by the `[[publish]]` array of tables.
- **`keepalive_secs = 0` is a busy-loop trap.** Absent *and* `0` mean "keep
  iroh's default"; there is no "disabled" spelling, because iroh 1.0 always
  stores `Some(..)` and quinn reads `Some(ZERO)` as a zero-second interval.
  `transport_config_for` filters `0` out — keep that guard.
- **`validate_public_uuid` is the single source of truth** for server and
  ingress: canonical lowercase v4, hyphenated `8-4-4-4-12`, 36 chars. No
  uppercase, braces or unhyphenated form; two entries may not share a uuid.
  The **client** schema has no `uuid` field and no `meshly uuid` subcommand
  until the per-service public identity is designed (docs/public-http.md,
  "Open issue"); never reintroduce a node-level or ad-hoc label.
- **`RuntimeSnapshot: Default` exists** so embedders can write
  `..Default::default()`. Use it instead of pinning every field — the struct
  grows, and each new field is a source-level break for exhaustive literals.
- **Server and clients share the default `<config_dir>/meshly/identity.key`**
  when `[common].identity_path` is unset; two processes collide on one NodeID.
  Always set a distinct path per process.
- **Windows + iroh 1.0 + public DERP:** (a) QUIC multipath bug
  `PATH_CIDS_BLOCKED ...` when direct streams open during relay migration —
  falls back to relay, likely upstream; (b) use `heartbeat.timeout_secs >= 600`.
- **Pool only `multi-stream` providers.** Relay and public HTTP share the pool;
  legacy ones get a connection per stream — one bad bi-stream must not close it.
- **A `[[join]]` client needs a group the server knows.** The server derives the
  same `scope_key` from `[[group]] password`; with no matching row the `Hello`
  is `unknown group` unless `[groups] allow_adhoc = true` (which mints derived
  `g1:` scopes only, never a legacy `group_token`). An example or quickstart
  that pairs `[[join]]` with neither is a broken quickstart.
- **`meshly-core-client id` prints *this host's* NodeID, not the server's.** The
  server's is `meshly-core-server id` (`--quiet` for the bare value). Never
  point an operator at the client binary for a `server_node_id`.

## Compatibility since release 0.1.8 (unreleased)

Breaking changes embedders (`meshly-desktop`, other library callers) must
account for when upgrading from client `0.1.8` (none of these is released yet);
the full list with context lives in `docs/architecture.md`, "Compatibility
since release 0.1.8 (unreleased)".

- Client publish API removed: `PublishRequest` / `PublishOutcome` are no longer
  exported from `meshly_core_client`; `RuntimeSnapshot.publishers`,
  `PublisherStatus`, `PublisherState`, `describe_publisher`,
  `set_publisher_url` and `set_publisher_error` are gone.
- `RuntimeStatus::describe_group` takes `has_data_key: bool`;
  `GroupStatus` gained `has_data_key`; `RuntimeSnapshot` gained
  `control_plane_required` (old state files without it read as `true`).
- **The workspace split.** `meshly-core-common` is gone: wire vocabulary and
  crypto helpers are `meshly-core-proto`, the shared config base and client
  schema `meshly-core-config`, the self-update engine `meshly-core-update`. The
  server-only modules (admin contract, offline licence, `net`, `server.toml`,
  the policy document) live in `meshly-core-server`. An embedder that used
  `meshly_core_common` now depends on `proto` and `config` (and `update` only
  if it wants the updater).
- `meshly_core_proto::handshake::ServeContext.server_node_id` is now
  `Option<EndpointId>` and `relay_allowed` changed accordingly; `ExposeSpec` /
  `StaticSpec` / `SshSpec`'s `accepted_secrets` is now
  `crate::provider::AcceptedSecrets` (a shared handle).
- `EntitlementClaims` gained `akid: Option<String>`; new `decode_akid`,
  `derive_account_data_key`.
- `ClientConfig`'s `Serialize` writes only `[[provide]]` / `[[consume]]`
  (legacy tables still read); new `try_consumer_group` / `parse_unvalidated`;
  `[[consume]]` / `[[ssh_forward]]` gained `addrs` / `relay_url`.
- New `meshly_core_client::{is_config_invalid, is_startup_not_ready,
  ServerAddrCell}`; `ConsumeSpec` gained `provider_addrs` / `provider_relay`;
  `ServerAddrCell::set` now takes control-plane metadata.
- `ServiceInvite` gained `kind` (wire name `service_kind`), `addrs`, `relay`.
- **Durable state is one snapshot.** `policy.json` + `revocations.json` are
  replaced by `<state_dir>/state.json` (`schema_version: 1`, `bundle`,
  `revocations`); the old files are migrated on first load and renamed to
  `*.bak`. `store::PolicyStore` / `store::RevocationStore` are gone
  (`store::StateStore`), and `--status --offline` now fails closed on a corrupt
  snapshot instead of silently ignoring it.
- **Revocation kinds.** `RevocationKind` is `Node` / `Credential` / `Jti`
  (`node` / `credential` / `jti`); `Token` is gone, and a `scope` entry in a
  legacy file is still refused by name.
- Status JSON keys `expose` / `static` / `ssh` / `consume` / `ssh_forward` and
  `features[].kind` keep the old table names for compatibility; config uses
  `[[provide]]` / `[[consume]]` plus `kind`. `RuntimeStatus::subscribe()` is
  now public (returns `tokio::sync::watch::Receiver<u64>`); `changed()` remains
  a single-waiter `Notify`.

## Decisions on record

Settled, so nobody re-litigates them or "fixes" them by accident. Each line
says whether it is already true or still to be done.

- **The data plane carries no group, on purpose.** `AuthHello` is a bare tag and
  `ServerState::verify_relay_target` scans every group, preferring the one where
  the provider owns the service and otherwise falling back to the consumer's
  first scope. Isolation is the provider's `accepted_secrets` check, not the
  server's. *Tightening this would change who can reach what*, so it is a
  product decision, not a refactor — do not "fix" it while moving code around.
  The extension point, if it is ever wanted, is a `ServiceRef { group, service }`
  on the data plane; no wire change is planned.
- **A flag day is acceptable.** The only deployment is the author's own, so a
  breaking wire or admin change needs no dual-stack window. Revisit when a
  second operator exists.
- **The admin API breaks when the domain does.** It did once for the
  revocation vocabulary: `kind` is now `node` / `credential` / `jti`, and the
  old `token` kind is gone. `scripts/` in the umbrella moves with it.
- **Persistence is one snapshot, migrated automatically.** `state.json`
  (`schema_version`, `bundle`, `revocations`) is the only durable state file.
  `policy.json` and `revocations.json` are read once, migrated and renamed to
  `*.bak`; an unreadable snapshot or legacy file fails closed.
- **Revocation kinds do not conflate a credential and a token id.**
  `credential` targets what `Hello.group_token` carries, `jti` targets an
  entitlement token id, `node` targets a NodeID. The in-memory blocklist is
  still one string-keyed table; the kind selects the kick path and the
  durable label.
- **`meshly1.` invite decoding is gone.** Only `meshly2.` decodes; do not
  re-add a compatibility path for the old format.

## Reference index

| Document | Read it for |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | crate layout, embedding API, direct/relay/HTTP paths, service tables, node groups, iroh 1.0 notes; **"Control plane"** covers `[server]` resolution, TOFU, invites and the `import` / `server` verbs |
| [`docs/control-protocol.md`](docs/control-protocol.md) | frame tags, ALPNs, data-plane auth (`AuthHello` HMAC, `AuthRelay`), and the admin HTTPS contract |
| [`docs/policy-and-licensing.md`](docs/policy-and-licensing.md) | capability catalog, gating points, denial codes, offline licence, admin plane, entitlement auth |
| [`docs/public-http.md`](docs/public-http.md) | public HTTP ingress, limits, proxy trust, the apex discovery document, and origin authentication |
| [`docs/self-update.md`](docs/self-update.md) | release artifacts, channels, minisign verification, CLI flags |

Skills (load on demand, umbrella `.agents/skills/`):

| Skill | Use for |
| --- | --- |
| `meshly-core-protocol` | adding a frame or ALPN, debugging "service not found" |
| `meshly-login-handoff` | the browser sign-in handoff and the cookie round-trip |
| `meshly-submodule-ops` | bumping this repo's pointer, pinning a SHA |
