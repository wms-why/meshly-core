# meshly-core architecture

Reference for the workspace layout, the embedding API, the three data paths,
the service tables, node groups, and the iroh API surface this crate is
written against. Agent-facing rules live in [`AGENTS.md`](../AGENTS.md); the
wire contract lives in [`control-protocol.md`](control-protocol.md).

## Workspace crates

| Crate | Path | Role |
| --- | --- | --- |
| `meshly-core-proto` | `crates/proto` | Wire vocabulary and crypto helpers shared by both sides: ALPNs, control/data frames, the data-plane handshake, groups and credentials, entitlement verification, discovery documents, identity, key sets, invite codec, config-edit frames, and the policy vocabulary (`Capability`, `CapabilitySet`). No sockets, no tokio runtime of its own. |
| `meshly-core-config` | `crates/config` | The shared config base (`CommonConfig`, `LoggingConfig`, `GroupCredential`, `ConfigError`) and the client schema (`ClientConfig`). |
| `meshly-core-update` | `crates/update` | The self-update engine (release lookup, minisign verification, archive extraction). Its own crate so an embedder that does not want it never links `reqwest`, `tar` or `zip`. |
| `meshly-core-server` | `crates/server` | Library `meshly_core_server` **and** binary `meshly-core-server`: control-plane registry, data-plane relay fallback, public HTTP ingress, admin plane, audit log. Also owns the server-only modules: admin request signing (`admin_contract`), offline licence (`license_file`), `net`, the `server.toml` schema (`server_config`) and the policy document with its quotas and decisions (`policy_model`). |
| `meshly-core-client` | `crates/client` | Library `meshly_core_client` **and** binary `meshly-core-client`: provider + consumer engine, pairing, self-update CLI. |
| `meshly-core-test-support` | `crates/test-support` | `publish = false`; the shared test endpoints (`test_endpoint`, `test_provider`, `test_provider_in_lookup`, …). Depends only on `iroh` and `anyhow`. |
| `meshly-core-e2e` | `crates/e2e` | `publish = false`; integration suites that need both the server and the client (`tests/auth.rs`, `tests/groups_engine.rs`, `tests/relay_auth_gating.rs`). Its library is empty on purpose. |

Every integration test is an ordinary `tests/` target over a public library:
there is no `#[path = "../src/…"]` include anywhere (rule R1 in
[`AGENTS.md`](../AGENTS.md)). A suite that touches one crate lives in that
crate's `tests/`; a suite that spans two lives in `crates/e2e`.

Release artifacts land in `target/release/` (gitignored here; the desktop app
commits its own copy under `binaries/`). Sample configs live in `examples/`.

## Configuration

One TOML file per process, one type per file: `server.toml` parses into
`config::ServerConfig`, `client.toml` into `config::ClientConfig`. Each type
declares only its own role's sections and sets `#[serde(deny_unknown_fields)]`,
so `[policy]` in a client file or `[[expose]]` in a server file is a TOML parse
error — a config cannot be "half server", and no call site has to sniff the role
back out. `ClientConfig::parse_unvalidated` deserialises the raw table set first and then
normalises it without running field-level validation, so an unknown `kind`, a
field that does not match the `kind`, or the same service declared in both a
legacy table and the canonical table is a `ConfigError::Validate` (`79`) on both
paths; `ClientConfig::load_from_str` is `parse_unvalidated` followed by
`validate()`, and the lenient profile loader (`profile::load_or_default`) uses
`parse_unvalidated` so it keeps the same normalisation errors as
`ConfigError::Validate` while leaving field-level checks to a later `save()`. The pieces both share (`CommonConfig`, `LoggingConfig`,
`ConfigError`, `EXIT_NOT_READY`, `EXIT_CONFIG_INVALID`, `GroupCredential`) live in
the `meshly-core-config` crate (`meshly_core_config::config`), which also
re-exports every public section type so `meshly_core_config::config::<Type>`
stays the one import path. The `server.toml` schema (`ServerConfig`) lives in
`meshly-core-server` (`server_config`); only the server parses it.

## Control plane

A client resolves exactly one control plane, from `[server]` in `client.toml`
(`meshly_core_config::config::ClientConfig::resolved_server_target`, which also accepts the
legacy top-level `server_node_id`). Three shapes and nothing else:

| `[server]` | mode | identity |
| --- | --- | --- |
| absent | `official` | `defaults::default_server_url()`, fetched over discovery |
| `url` (+ optional `node_id`) | `self_hosted` | `GET {url}/.well-known/meshly-control.json`, and with `node_id` too the fetched identity must equal it |
| `node_id` only | `self_hosted` | the pin itself; `resolve` never opens a socket |

`crates/client/src/discovery.rs` turns that target into a
`ResolvedControlPlane` and says how: `source` is `live` (a document fetched and
accepted now), `cached` (the fetch failed transiently, so the stored document is
used until it expires) or `static` (no URL, nothing to fetch). `trust` is one of
`pinned_by_config`, `verified_signature`, `tofu_first_use` or `tofu_matched` —
and `tofu_mismatch` is an error, never a warning: a document that names a
different NodeID than the one pinned in `server-cache.json` is refused. That
fail-closed rule is why `meshly server trust` exists as a separate, explicit
verb, and why it prints both fingerprints rather than asking a yes/no question
about an identity the operator cannot see.

Two failure modes are deliberately *not* symmetric. A transport failure (DNS,
connect, timeout, 5xx) falls back to the cache. A 2xx response whose body is not
a v1 document is a hard error — a captive portal or a proxy error page must
never become the trust anchor.

The bootstrap chain has a single source too: `defaults::default_server_url()` /
`default_web_url()`, overridable with `MESHLY_DEFAULT_SERVER_URL` /
`MESHLY_DEFAULT_WEB_URL` at runtime and with `option_env!` at build time. The
committed constants are inert `.invalid` placeholders; production origins are
supplied at build time and never committed. No other crate spells a production
domain out.

Paths under `<config_dir>` — identity key, client state file, auth token,
discovery cache, client config, server state and licence — all resolve through
`meshly_core_proto::config_dir()`, which honours `MESHLY_CONFIG_DIR` before
falling back to `dirs::config_dir()`. On Windows `dirs` reads the known-folder
API and ignores `HOME` / `XDG_CONFIG_HOME`, so tests and sandboxes must isolate
with `MESHLY_CONFIG_DIR`.

`crates/client/src/profile.rs` is the only writer of `client.toml`.
`import` and `server` mutate it through that type, which (a) starts from
`ClientConfig::default()` when the file is missing or still the template, (b)
validates the server target and then runs the same full `validate()` `run`
uses (group-less configs are valid), and (c) writes with the scalars before the
tables, because `toml` cannot emit a bare key after a table header.

## Binaries

- `meshly-core-server` — control-plane registry + data-plane relay fallback.
- `meshly-core-client run -c <toml>` — provider and consumer in one process;
  `[[provide]]` (`kind = tcp|static|ssh`) and `[[consume]]`
  (`kind = tcp|ssh`) may coexist. The legacy table names still load.
- `meshly-core-client id` — print or generate this host's iroh NodeID.
- `meshly-core-client pair` — emit a pairing QR for one published service, or
  read one back. A `[[join]]` config emits a `group` + `password` service
  invite (`--group` selects when several groups are joined); a legacy
  `group_token` config keeps the legacy token + secret shape; a group-less
  provider emits a direct invite (`direct = true`, `srv` is the provider's own
  NodeID, no control plane or group) carrying `--addr` / `--relay-url` dial
  hints (relay defaults to `[server].relay_url`) that imports as `[[consume]]`
  with `kind = "ssh"` or `"tcp"` plus `node_id`, `addrs` and `relay_url`.
  The advisory service kind is `ServiceInvite.service_kind` on the wire
  (`tcp` / `ssh` / `static`, absent = `tcp`; the Rust field is
  `ServiceInvite.kind`, renamed because `InvitePayload` already uses `kind`
  as its payload tag); `import` writes `[[consume]] kind = "ssh"` for `ssh`
  and `tcp` otherwise. The invite JSON budget is `MAX_PAYLOAD_BYTES = 1024`
  bytes before base64; a `[[join]]` invite carries the group password and a
  service invite carries `shared_secret`, `label` and any `addrs`, so an
  oversized code is refused with an error that names the 1024-byte budget and
  the fields to shorten rather than a bare `TooLarge`.
- `meshly-core-client import <code|file|->` — apply an invite code to
  `client.toml`: a `meshly2.` code inline, a file holding one, a QR image, or
  stdin. One code can carry the control plane, a group and a service, so this
  is the whole setup for a self-hosted deployment that has no domain to type.
  Nothing secret is printed; `--dry-run` renders the report, runs the same
  merge-then-validate step, writes nothing and asks nothing, so it is safe to
  pipe.
- `meshly-core-client server {set,reset,status,trust}` — the control plane this
  client dials. `set` writes `[server]` from a URL (identity by discovery) or a
  NodeID (no HTTP), `reset` returns to the official default, `status` reports
  mode, effective URL, config pin, cache entry and the live resolution source,
  and `trust` accepts a *changed* discovery fingerprint after printing the old
  and the new one, recording it as `tofu` — a human comparison verifies nothing,
  so inheriting an earlier `signature` kind would be a lie. See
  [Control plane](#control-plane).
- `meshly-core-client peers -c <toml> [--group NAME]` — print each joined
  group's discovered peers and services from the running client's state file;
  `--probe` boots the engine briefly instead. Never prints passwords,
  `data_key`s, or full scope keys.
- `meshly-core-client status [-c <toml>] [--json] [--probe]` — print one
  status document: identity, config path, aggregate and per-group control
  state, per-feature availability, and overall health. By default it reads the state file a running
  `meshly-core-client run` writes beside its identity key — `identity.key`
  becomes `identity-state.json` in the same directory, written atomically
  every five seconds and on every state change — so observing a client does
  not bind a second endpoint. A missing file, one older than fifteen seconds,
  or one naming a pid that is not running is an error that names the remedy
  (start `run`, or pass `--probe`). `--probe` is the explicit opt-in to booting
  the engine: it binds a second endpoint on the same identity and can displace
  a live client's control session; see the Gotchas note in
  [`AGENTS.md`](../AGENTS.md) about two processes sharing one `identity.key`.
  `source` is `state_file` for the default and `probe` for the opt-in. `--json` adds `schema`, `version`, `healthy`,
  `control_plane_required`, `state`, `generated_at_ms`, `uptime_ms`,
  `config_path`, `features` and `source` at the top level; `--quiet` prints
  the first summary line only.
  `features` is a list of `{kind, name, available, reason?}` entries — one per
  configured group (`group`, including the implicit `account` group) and per
  service in `expose` / `static` / `ssh` / `consume` / `ssh_forward`. The
  status JSON keys (`expose` / `static` / `ssh` / `consume` / `ssh_forward`)
  and `features[].kind` values keep the old table names for compatibility;
  the config side uses the canonical `[[provide]]` / `[[consume]]` tables plus
  `kind`. `reason`
  is present only when `available` is false. Provider handlers are mounted at
  startup, so providers are available; group entries require their control
  session `registered`; consumers require a bound local listener and report
  the deferral/failure reason otherwise (for example no control session).
  Human output prints one `feature <kind> <name>  unavailable  <reason>` line
  per unavailable feature. Availability is diagnostic only. `healthy` is
  `true` without further checks when the config does not require a control
  session (the endpoint is bound; availability lives in `features`), and
  otherwise requires the aggregate control session to be `registered` (see
  Exit codes); the top-level `control_plane_required` boolean records which
  rule applies. The top-level config
  listings show each
  consumer's effective `group` (for example `account` after a login, null
  while deferred) and the direct-pairing `node_id` (consumers only for
  `consume`/`ssh_forward`; omitted/absent for group consumers).
- `meshly-core-server status [-c <toml>] [--offline]` — print the server's
  status document: resolved identity and config, licence snapshot, session
  counts, and the live fields `source`, `healthy`, `generated_at_ms`,
  `started_at_ms`, `uptime_secs`, `pid`, `rev` and `mode`. The default reads
  the running server over the local admin socket — Unix socket or loopback
  TCP, no request signature — and exits `3` when nothing answers. `--offline`
  reports the resolved config alone: `session_count: 0`, `pid: null`,
  `uptime_secs: 0`, `source: "offline"`, no `rev`/`mode`.

### Exit codes

Both `status` commands share this table; other documents link here instead of
restating it.

| Code | Meaning |
| --- | --- |
| `0` | client: started/healthy — a config that requires no control session bound its endpoint (`control_plane_required = false`), or the control plane is reachable: a group-less client resolved/reached its control plane, or all configured/account group control sessions are `registered` (per-feature availability lives in `features`); server: live under a licence that is neither expired nor invalid |
| `1` | runtime failure / server degraded (licence expired or invalid, remote admin read `403 not_licensed`, client engine crash) |
| `2` | an update is available (`--check` / `--check-update`); `status` never returns it |
| `3` | unreachable: missing socket, connection refused or timed out, non-2xx transport |
| `64` | usage error (clap), or `status --url` without `--signing-key`/`--server-id`: refused before connecting, because the remote admin binding only accepts signed requests |
| `78` | transient not-ready (`EXIT_NOT_READY`): the config requires a control session but the client could not reach its control plane (discovery or probe), or the client could not bind its endpoint (any config; `StartupNotReady`); server config file is missing. A pure direct config never returns `78` because the server is unreachable. Supervisors retry on it |
| `79` | invalid config (`EXIT_CONFIG_INVALID`): TOML parse error, unknown field, failed validation, or the template could not be written. Supervisors must not retry |

Per-feature unavailability is reported in the status document (`features`),
never affects the exit code and never becomes a startup failure. `78` appears
when a control session is required and the control plane is unreachable, or
when the endpoint cannot be bound; losing every control session on such a
config clears `healthy` and returns `78` from `status`, while a pure direct
config stays `healthy = true` after binding its endpoint. `meshly-core-client
run` returns `78` in that control-session-required/unreachable case and on a
bind failure, and `79` for an invalid config;
`meshly-core-client run --status` and the server's top-level `--status` keep
working as deprecated aliases of `status --json` and `status --offline`, with
one line on stderr; both go away at the next minor.

### Client startup contract

Whether startup touches the control plane is decided by one predicate:
**a control session is required** when any of these holds:

- `[[join]]` is non-empty;
- a legacy top-level `group_token` is set;
- startup resolves a usable login credential (`auth.resolve()` returns a
  token), which establishes the implicit `account` session.

Equivalently: `!cfg.join.is_empty() || cfg.group_token.is_some() ||
auth.resolve().is_some()`.

In every other case — no groups and not signed in, including a config with only
direct consumers, only group-less providers, or only consumers that will be
deferred — no control session is required: those consumers stay `deferred`
until a runtime `login` appears (the account control loop then resolves the
control-plane address lazily).

Discovery resolution at startup is decided by a second predicate:
`must_resolve_discovery = needs_control_session || (target.uses_discovery() &&
target.relay_url.is_none())`. A URL target without a configured relay still
resolves discovery even when no control session is required, because a
self-hosted target's relay can only be learned from the discovery document;
falling back to `presets::N0` would send traffic to the official network.
Identity-only targets (`[server].node_id` with no URL) never resolve
(`target.uses_discovery()` is false), and a configured `[server].relay_url`
also skips discovery when no control session is required.

- When a control session is required, the startup gate is discovery resolution
  + endpoint bind + one control-ALPN probe (connect, then close without sending
  `Hello`: no session, no quota, no audit entry). Discovery/probe failure is
  `ServerUnreachable`; endpoint bind failure is `StartupNotReady`; both map to
  exit `78`.
- The probe runs only when a control session is required. When no control
  session is required (a pure direct config, or every feature deferred with no
  session to attach to), startup skips the probe: it binds the endpoint and
  starts normally with exit `0` (an endpoint bind failure is still a transient
  `StartupNotReady` → `78`).
- Discovery resolution done only to learn a relay still follows the failure
  rules: when no control session is required and the target is `self_hosted`,
  a resolution failure is `StartupNotReady` → exit `78` (never a silent fallback
  to n0); the error says the relay can only come from discovery and suggests
  making discovery reachable or setting `[server].relay_url`. For the `official`
  target it logs a `warn!` and continues with the configured relay (usually n0).
  On success the endpoint installs the resolved relay, `ServerAddrCell` starts
  with the resolved address, and status fills `control_plane` while
  `control_plane_required` stays `false` (so `healthy` semantics are unchanged).
- With no config file at all, `run` writes the shipped template and starts with
  it. The template is an empty, valid config.
- Resolving the control-plane address is lazy and retried with backoff inside
  the control loop. A resolution failure surfaces as that group's
  `Reconnecting` state plus `last_error`, never as a process exit.
- A config with no group at all is valid. Without a resolved login the
  provider is direct-only (`provider_groups` is empty, nothing registered
  with the server): an explicit `shared_secret` still works, while a provider
  relying on the account `data_key` stays unavailable. When a stored
  entitlement token resolves (signed in), a group-less client opens an
  implicit account-group control session: `Hello.group_token` is empty (the
  `u1:` prefix is reserved; the server derives `u1:<sha256(sub)>` from the
  verified token) and local status names the group `account`. Providers
  register into that account group and it counts as the control session for
  config-edit and consumers. The account group supplies a `data_key` only
  when the token carries a usable `akid` claim (see "Account group data-plane
  key"); without one providers and consumers still need an explicit
  `shared_secret`. The credential is also polled while a group-less engine
  runs signed out: a later `login` starts the account session, registers
  providers there and binds deferred consumers without a restart.
- Consumers (`[[consume]]`) require a control session, unless they carry a
  direct `node_id`. In a group-less signed-out config they
  are reported as `deferred` and no local listener is bound (a later login
  starts them); provider handlers are always mounted and dial their local
  backend only after a peer's handshake succeeds.
- Status exposes per-feature `available` + `reason` in the `features` array
  (groups and every provider/consumer table entry). A feature gap is reported
  on that entry. When a control session is required, top-level `healthy`
  follows control-plane reachability and, once any group session exists,
  requires the aggregate control session to be `registered` so a lost server
  cannot stay healthy from startup state. When no control session is required,
  `healthy` is `true` once the endpoint is bound and availability is read from
  `features`; `control_plane_required` distinguishes the two cases.
- Configuration errors (`79`) are field-level: an all-commented config is
  valid, not "not ready". A missing `[[provide]]` (`kind = "static"`) `root_dir`
  (or one that is not a directory) is **not** a configuration error: the static feature reports
  `available: false` with a `reason` in `features`.

## Library targets and the embedding API

`crates/client` builds two targets: the `meshly_core_client` library
(`src/lib.rs`) and the `meshly-core-client` binary (`src/main.rs`).
`crates/server` mirrors that shape: the `meshly_core_server` library exposes
`admin`, `audit`, `cli`, `control`, `ctl`, `http`, `license`, `policy`,
`registry`, `relay`, `self_update`, `status`, `store` and `tls`,
and `main.rs` only declares its CLI over them. **Both binaries are thin CLIs
over their library** — argument parsing, tracing setup, TOML loading, exit
codes. Nothing else. New engine behaviour goes in the library, never in
`main.rs`.

Inside `crates/client` the two halves of a provider are separate modules:
`control_client` owns the control plane (session, `Registration`, and the
per-group control loop) while `expose` owns only the TCP provider handler. `lib.rs::run_inner` is then a short sequence —
`init_groups` → `register_providers` → `spawn_control_loops` →
`spawn_consumers` → `shutdown_engine` — with no policy of its own.

GUI clients embed the engine in-process instead of spawning the binary:

```rust
pub async fn run(config: ClientConfig, cancel: CancellationToken,
                 events: mpsc::Sender<ClientEvent>) -> Result<()>;
```

- Runs on the caller's tokio runtime; no nested runtime, no process exit, no
  global tracing subscriber. The embedder owns logging.
- Takes the config by value (no TOML parsing inside), and returns once `cancel`
  fires with every task it spawned joined and the endpoint closed.
- Events are pushed with `try_send` on a bounded channel, so a slow reader
  loses events rather than stalling the engine. `ClientEvent::Phase` is
  lifecycle; `ClientEvent::Status` carries a full `RuntimeSnapshot` and is
  emitted once per actual change (`RuntimeStatus::changed()`), never on a
  timer.
- Public for embedders: `RuntimeStatus` / `RuntimeSnapshot` /
  `ControlState` / `ControlStatus` / `ConsumerState` / `ConsumerStatus`,
  `status::{ClientState, state_file_path, state_file_path_for_identity,
  read_state}`, `pair::{decode, decode_image, PairingPayload, PairError}`
  (`decode_image` and the QR renderers live behind `pair-image`), and
  `node_id` / `node_id_hex` / `node_id_base32` / `node_id_to_base32` /
  `load_identity` (identical output to `meshly-core-client id` and
  `id --base32`, and it persists a generated key).
- **Every engine run writes a state file.** `run` writes `identity-state.json` beside the
  configured identity key (`identity.key` becomes `identity-state.json` in the
  same directory), atomically and `0600`, every five seconds and on every
  state change. There is no config switch: the path derives from the identity
  key alone, embedders included, so a GUI process leaves one too and `status`
  can observe it without booting a second endpoint. Read it with
  `status::read_state`; `status::state_file_path` resolves the path from
  `[common].identity_path` (or the default identity), and
  `status::state_file_path_for_identity` from an explicit key.
  `EngineOptions::with_config_path` exists only to record which TOML the
  process used; a `None` path still writes the file.
- **`RuntimeSnapshot` grows.** It gained `groups` (per-group control state
  + discovered peers). `control` is an aggregate for
  embedders that predate multi-group support: `Registered` only when every
  joined group is registered. A future field is another source-level break for
  an embedder building the struct with an exhaustive literal.
  `RuntimeSnapshot: Default` exists so callers can write `..Default::default()`
  — use it rather than pinning every field. (`meshly-desktop` constructed a
  literal at the time of writing; it pins a `rev`, so it must adopt
  `..Default::default()` when it bumps.) The `status` document adds
  `healthy`, `uptime_ms` and the other keys listed under "Binaries" at the
  **document** level only: the CLI derives them from the snapshot, the struct
  itself is unchanged, so an embedder that builds it with
  `..Default::default()` needs no change.
- **`meshly_core_server::status::build` / `admin_snapshot` gained a
  `RuntimeInfo` parameter** (`RuntimeInfo { pid, started_at_ms, source }`).
  The library cannot see the process id or start time on its own and the server
  document now reports `pid`, `started_at_ms`, `uptime_secs` and `source`, so
  both call sites pass one in; `--offline` fills `pid: null`, `uptime_secs: 0`
  and `source: "offline"`. This is a source-level break for a library caller —
  a minor bump — while the document change stays additive.

### Compatibility since release 0.1.8 (unreleased)

Breaking changes for embedders (`meshly-desktop` and other library callers)
accumulated since the last published client release (`0.1.8`). None of these
is released yet.

- **Client publish API removed.** `PublishRequest` / `PublishOutcome` are no
  longer exported from `meshly_core_client`; `RuntimeSnapshot.publishers`,
  `PublisherStatus`, `PublisherState`, `describe_publisher`,
  `set_publisher_url` and `set_publisher_error` are gone.
- **Status structs changed.** `RuntimeStatus::describe_group` takes an extra
  `has_data_key: bool`; `GroupStatus` gained `has_data_key`; `RuntimeSnapshot`
  gained `control_plane_required` (old state files without that key read it as
  `true`).
- **Handshake/provider types changed.**
  `meshly_core_proto::handshake::ServeContext.server_node_id` is now
  `Option<EndpointId>` and `relay_allowed` takes the matching optional server
  id; `ExposeSpec` / `StaticSpec` / `SshSpec`'s `accepted_secrets` is now the
  shared `crate::provider::AcceptedSecrets` handle rather than a plain vector.
- **Entitlement tokens.** `EntitlementClaims` gained `akid: Option<String>`;
  `decode_akid` and `derive_account_data_key` are new helpers.
- **Client config.** `ClientConfig`'s `Serialize` now writes only
  `[[provide]]` / `[[consume]]` (legacy tables still read); `try_consumer_group`
  and `parse_unvalidated` are new; `[[consume]]` / `[[ssh_forward]]` gained
  `addrs` and `relay_url`.
- **Client library exports/specs.** `is_config_invalid`, `is_startup_not_ready`
  and `ServerAddrCell` are new exports; `ConsumeSpec` gained `provider_addrs` /
  `provider_relay`; `ServerAddrCell::set` now takes the control-plane metadata
  argument.
- **Invites.** `ServiceInvite` gained `kind` (serialised on the wire as
  `service_kind`), `addrs` and `relay`.
- **Status vocabulary.** The status JSON keys `expose` / `static` / `ssh` /
  `consume` / `ssh_forward` and `features[].kind` keep the old table names for
  compatibility even though the config uses `[[provide]]` / `[[consume]]` plus
  `kind`.
- **Status subscription.** `RuntimeStatus::subscribe()` is now public and
  returns `tokio::sync::watch::Receiver<u64>`; `changed()` remains a
  single-permit `Notify` for one waiter.
- **Workspace split.** `meshly-core-common` is gone. Wire vocabulary and crypto
  helpers are `meshly-core-proto`; the shared config base and client schema are
  `meshly-core-config`; the self-update engine is `meshly-core-update`. The
  server-only modules (admin contract, offline licence, `net`, `server.toml`,
  the policy document) moved into `meshly-core-server` under non-colliding
  names. An embedder that used `meshly_core_common` depends on `proto` and
  `config` instead — and on `update` only if it wants the updater.

### Cargo features

Both library crates default to everything on, so `cargo build --workspace` and
`cargo test --workspace` keep building the CLIs, the server and the tools. An
embedder turns the defaults off and names only what it needs.

Only `meshly-core-client` still has features. `meshly-core-proto`,
`meshly-core-config`, `meshly-core-update` and `meshly-core-server` have none:
what used to be a `common` feature is now a crate boundary.

| Crate | Feature | What it adds |
| --- | --- | --- |
| `meshly-core-client` | `cli` | the binary surface: `clap`, `tracing-subscriber`, browser sign-in (`reqwest`, `rustls`), the `meshly-core-update` dependency, and `pair-image`; implies `discovery` |
| | `pair-image` | QR rendering/scanning: `qrcode`, `rqrr`, `image` |
| | `discovery` | control-plane discovery over HTTPS (`reqwest`, `rustls`) and `server-cache.json` |

Not linking the self-update engine is now a matter of not depending on
`meshly-core-update` at all; the client keeps it optional behind `cli`. The
hex Ed25519 key parsers (`parse_verifying_key_hex`, `parse_signing_key_hex`,
`Ed25519KeyError`) live in `meshly-core-proto`'s unconditional `auth` module, so
`server_config` validates `[admin]`'s `public_key`/`verifying_keys` fields
without depending on the admin contract.

Defaults: `meshly-core-client` = `["cli", "pair-image", "discovery"]`. The
`meshly-core-client` binary declares `required-features = ["cli"]`, and the
CLI-only integration suites do the same, so `--no-default-features --all-targets`
is a real gate rather than a target list that silently skips compilation.

What stays unconditional is exactly what an embedder needs: `ClientConfig`,
the engine (`run`, `ClientEvent`, `RuntimeSnapshot`), the pairing *payload*
format (`PairingPayload`, `decode`, `PairError`) and the credential store
(`AuthCredential`, `StoredAuth`, `load_auth_file`, `save_auth_file`,
`remove_auth_file`, `login_with_token`) plus the hex Ed25519 key parsers
(`auth::parse_verifying_key_hex`, `auth::parse_signing_key_hex`).
`to_svg` / `to_ansi` / `to_image` /
`decode_image` and `PairError::{Qr, Image}` need `pair-image`; the browser
login handoff needs `cli`.

So an embedder depends on the crates like this:

```toml
# GUI embedder that renders or scans pairing QR images (the desktop app).
meshly-core-client = { version = "0.1", default-features = false, features = ["pair-image"] }
meshly-core-proto = { version = "0.1", default-features = false }
meshly-core-config = { version = "0.1", default-features = false }

# Headless embedder: text pairing only.
meshly-core-client = { version = "0.1", default-features = false }
```

`meshly-core-client` and `meshly-core-server` carry the **release line**;
`meshly-core-proto`, `meshly-core-config` and `meshly-core-update` carry the
**library line**. Both sit under `0.1`, so a requirement written as `0.1`
currently admits either — read which line a crate carries rather than the
number — see [`self-update.md`](self-update.md#two-version-lines). The desktop
app pins `meshly-core` by git revision instead, so it does not depend on either
number.

`cargo tree -p meshly-core-client --no-default-features` therefore shows no
`clap`, `tracing-subscriber`, `semver`, `tar`, `minisign-verify`, `qrcode`,
`rqrr` or `image`.

## Architecture in 60 seconds

- **Direct path**: the consumer dials the provider on ALPN
  `meshly-core/<service>`, runs the HMAC nonce handshake on the first
  bi-stream, then bridges raw bytes between a local TCP listener and the QUIC
  stream.
- **Relay path**: the consumer dials the server on `meshly-core/data`, sends
  `DataOpen { target_service, target_provider }`; the server opens a bi-stream
to the provider on `meshly-core/<service>` — reusing a pooled connection when
the provider advertised `"multi-stream"`, dialing fresh otherwise — and hands
  both split pairs to `proto::tunnel::bridge_split`, which copies the request
  direction unthrottled and the reply direction through the token bucket.
- **Public HTTP path (v1)**: a visitor requests `https://{uuid}.{base_domain}/…`;
  `server/src/http.rs` resolves the uuid, opens a provider bi-stream through the
  same `ProviderConnPool`, writes `AuthRelay` as the first frame, and hands the
  bi-stream to a hyper HTTP/1.1 client. The provider accepts `AuthRelay` only
  from its configured `server_node_id` and only for a service that carries
  `uuid`. No meshly client, no HMAC secret, no group token on the visitor side.
  See [`public-http.md`](public-http.md).
- **Discovery**: client → server `Hello` + `Subscribe`; the server replies with
  the provider's NodeID. Group-aware servers also advertise the `"discover"`
  capability and answer `Discover` (0x1B) with the caller's own-group
  peer/service snapshot (see "Groups" below).
- **Server durable state**: `meshly-core-server` keeps one atomic `0600`
  snapshot at `<state_dir>/state.json` (`schema_version: 1`, `bundle`, and an
  add-only `revocations` list), written only by `AdminWriter` with
  persist-before-apply ordering. On startup and `status --offline`, an existing
  snapshot is authoritative and legacy files are ignored; if it is absent and
  legacy `policy.json` / `revocations.json` exist, they are validated, unioned
  like the old boot path (legacy `token` becomes `credential`; bundle
  `revoked_jtis` become `jti`), written to the snapshot, and renamed to
  `*.bak` only after the write succeeds. A corrupt/invalid snapshot or legacy
  file fails closed with recovery guidance. Revocation kinds are `node`,
  `credential`, and `jti`; all carry finite expiries, are swept on load/write,
  and are capped at 100,000 live entries.

## Dialling: consumer per stream, server per pool

There is **one `Router::accept(meshly-core/<name>, handler)` per provider entry
(`[[provide]]`, or legacy `[[expose]]` / `[[static]]` / `[[ssh]]`)**, and the
consumer side dials **per forwarded stream**, not per consumer entry: every accepted local TCP connection calls
`client::consume::dial_stream`, which retries with exponential backoff.

- `consume::dial_stream(state)` — the entry point used by the local accept
  loop. Tries `dial_direct` first when `prefer_direct`, then `dial_relay`;
  invalidates the cached provider NodeID on a provider auth error and surfaces
  a non-retryable relay refusal instead of looping.
- `consume::dial_direct(state, provider_id)` — dials the provider on
  `alpn_for_service(<service>)` and runs
  `proto::handshake::client_hmac_handshake`.
- `consume::dial_relay(state, provider_id)` — dials the server on
  `alpn_data()` and sends `DataOpen`.

`[[consume]]`'s long-lived state is the control session and the local TCP
listener, not a data connection. The **server** side is pooled
(`server::pool::ProviderConnPool`): the relay and the public HTTP ingress share
one cached QUIC connection per `(provider NodeID, service)` instead of dialing
the provider per forwarded stream. That is safe only because the provider now
serves many bi-streams per connection, which it advertises at `Hello` time.

### Capability negotiation

`Hello.capabilities` is an additive, optional list (empty lists are not
serialized, and old servers ignore the field because `Hello` has no
`deny_unknown_fields`). A client that serves many data streams per connection
sends `"multi-stream"`; the server records
`Session.supports_multi_stream` and exposes it as
`ServerState::provider_supports_multi_stream(provider)`.

- **Advertised** → `ProviderConnPool::open_bi(.., multi_stream = true, ..)`
  caches and reuses the connection, with one bi-stream per relayed consumer or
  public request.
- **Not advertised** (legacy client) → the pool dials a fresh connection per
  stream and never caches it, because a legacy provider handler accepts exactly
  one `accept_bi()` per connection.

Both paths are wire-compatible in both directions: an old server ignores the
capability and keeps dialing per stream, and a new server talking to an old
client gets no capability and does the same.

### Provider handlers

All three provider handlers (`expose::ExposeHandler`,
`static_http::StaticHandler`, `ssh::SshHandler`) run
`client::provider::accept_streams`, which accepts every bi-stream of a
connection concurrently (bounded by `MAX_STREAMS_PER_CONN`, with the permit
acquired before `accept_bi()` for backpressure) and runs
`proto::handshake::server_handshake` on each one independently. A rejected or
failed stream logs and drops **only that stream**: tearing down the connection
would poison every other consumer sharing it.

### `ProviderConnPool`

- Keyed by `(EndpointId, service)`, default idle TTL 120 s, 4096 entries and a
  30 s sweep (`DEFAULT_IDLE_TTL`, `DEFAULT_MAX_ENTRIES`,
  `DEFAULT_SWEEP_INTERVAL`).
- Single-flight per key: the map stores
  `Arc<tokio::sync::Mutex<Option<PoolEntry>>>` and no `DashMap` guard is held
  across an `.await`. Concurrent misses for one key wait for a single dial; a
  cached healthy connection is reused without holding the mutex during
  `open_bi()`. A brand-new slot is locked *before* it is inserted, so
  `sweep()` / `evict_oldest_idle()` (which treat a lockable empty slot as
  garbage) can never detach the slot a caller is about to fill; every
  re-attach also checks the slot is still the one in the map.
- A dead or rejected cached connection is cleared only if it is still the same
  connection (`stable_id`), then redialed — a fresher connection dialed by a
  concurrent task is never clobbered.
- `open_bi()` reports whether the stream came from a cached connection
  (`PooledStream::reused`). A half-open connection cannot be detected by
  `open_bi()` — QUIC stream opening is local while credits exist — so the
  `AuthRelay` caller invalidates it (`invalidate`, also `stable_id`-guarded) and
  retries once on a fresh dial. An `AuthErr` is never retried.
- `ServerState` owns the shared `Arc<ProviderConnPool>`
  (`set_conn_pool`), so session drop, heartbeat expiry, admin kick, group
  teardown and node revocation evict that provider's entries.

`server::http` keeps the `Connection` inside its `ProviderTunnel` and moves it
into the task that drives the HTTP/1.1 connection, so the provider connection
lives for the whole response body — not just until `forward()` returns.

## Service tables and the shared name namespace

The client config has two canonical service tables:

- `[[provide]]` — providers, `kind = "tcp" | "static" | "ssh"` (default
  `"tcp"`), replacing; and
- `[[consume]]` — consumers, `kind = "tcp" | "ssh"` (default `"tcp"`).

The legacy spellings `[[expose]]`, `[[static]]`, `[[ssh]]` and
`[[ssh_forward]]` remain readable as **deprecated read-compatibility aliases**
and are normalized to the canonical model on load. Writers (`profile::save`,
`import`, `server set`) emit only `[[provide]]` / `[[consume]]`; a legacy file
is migrated when a writer touches it. Mixing a legacy entry and a new
`[[provide]]` / `[[consume]]` entry for the same name and role is a config
error. Removal of the old names is deferred to the next major version.

The kinds differ only in what they mean to humans and UIs; the wire protocol is
identical for all of them (ALPN, HMAC handshake, raw byte bridge):

| Canonical table | Side | Handler / path |
| --- | --- | --- |
| `[[provide]]` kind `tcp` (legacy `[[expose]]`) | provider | `expose::ExposeHandler` |
| `[[provide]]` kind `static` (legacy `[[static]]`) | provider | `static_http::StaticHandler` (HTTP/1.1) |
| `[[provide]]` kind `ssh` (legacy `[[ssh]]`) | provider | `ssh::SshHandler` |
| `[[consume]]` kind `tcp` (old `[[consume]]`) | consumer | `consume::ConsumeState` (kind `"tcp"`) |
| `[[consume]]` kind `ssh` (legacy `[[ssh_forward]]`) | consumer | `consume::ConsumeState` (kind `"ssh"`) |

Kind-specific fields are not silently ignored: `local_addr` / `root_dir` /
`allow_directory_listing` / `keepalive_secs` / `user` written under a kind
that does not accept them is a configuration error, as is an unknown `kind`.

- **Name uniqueness.** Provider entries are unique among themselves; consumer
  entries are unique among themselves. A group consumer naming a
  service this client publishes is still rejected as ambiguous, but a direct
  consumer carrying `node_id` does **not** participate in that local-provider
  name check (consumers remain unique among themselves). `validate_client`
  enforces this in one pass for both spellings.
- **`kind` is advisory wire metadata.** `Register` carries
  `kind: Option<"tcp"|"static"|"ssh">` and `requires_service_secret`, which the
  server only echoes back in `Discover` results so a UI can render the service
  type. Routing never depends on it; an old client that omits both decodes as
  `kind = None` (reported as `"tcp"`). The consumer side is surfaced in
  `--status` under `runtime.consumers.<name>.kind`.
- The consumer side is deliberately kind-agnostic: `[[consume]]` kind `"ssh"`
  (legacy `[[ssh_forward]]`) and kind `"tcp"` build the *same* `ConsumeState`.
  Don't fork the dial/bridge path for SSH — that duplicates the relay fallback
  and the provider-cache invalidation.
- `[[consume]]` kind `"ssh"` `local_bind` may use port `0` (ephemeral); the
  resolved address is written to `runtime.consumers.<name>.local_addr`.
- The provider handshake lives in `proto::handshake::server_handshake`, and
  all three handlers (`expose`, `static_http`, `ssh`) use it. Don't inline
  another copy: the frame order is shared with the consumer half
  (`client_hmac_handshake`) and the server's relay leg
  (`relay_open_handshake`).
- Provider entries (`[[provide]]` kind `tcp` / `static`, legacy `[[expose]]` /
  `[[static]]`) have no `uuid` field: public HTTP publishing is
  disabled until the public identity is designed per service (see
  [`public-http.md`](public-http.md), "Open issue"). A provider service with no
  joined group may omit `shared_secret`; signed out it is direct-only (and
  unavailable unless it has an explicit secret), signed in it registers in the
  implicit account group and uses the token-derived `akid` data key when
  present (see "Account group data-plane key").
- A `[[provide]]` (`kind = "static"`) `root_dir` that is missing or is not a
  directory is **not** a configuration error (`79`): it degrades that feature
  to `available: false` with a `reason` in the status `features` array.
- No group is not the legacy group: `join_names()` is empty for a group-less
  config and `"default"` only for a legacy `group_token`. Never collapse the
  two.
- A direct pairing (`[[consume]].node_id`, `ServiceInvite.direct`) does not
  use the control plane: it does not register,
  has no group session and never falls back to relay. It **still needs address
  discovery**, defaulting to n0 or a configured relay; `[[consume]]` accepts
  optional `addrs` / `relay_url` dial hints (only valid together with
  `node_id`), which a pairing code (`ServiceInvite`) may carry as
  `ServiceInvite.addrs` / `ServiceInvite.relay` (only when `direct = true`;
  forbidden on a non-direct service invite).
  The advisory service kind is `ServiceInvite.service_kind` on the wire
  (`tcp` / `ssh` / `static`, absent = `tcp`; the Rust field is
  `ServiceInvite.kind`, renamed because `InvitePayload` already uses `kind`
  as its payload tag); `import` writes `[[consume]] kind = "ssh"` for `ssh`
  and `tcp` otherwise. A
  direct consumer makes a single dial attempt and returns its
  error (no six-attempt backoff retry); retries are left to the next local
  connection. `group` and `node_id` are mutually exclusive and a direct
  consumer requires an explicit `shared_secret`. Direct entries bypass group
  resolution even in multi-group configs.

### Config table convergence

**Implemented.** The five old tables converge to `[[provide]]`
(`kind = "tcp" | "static" | "ssh"`) and `[[consume]]` (`kind = "tcp" |
"ssh"`). The old table names (`[[expose]]`, `[[static]]`, `[[ssh]]`,
`[[ssh_forward]]`) remain readable as deprecated aliases and normalize to the
same canonical entries on load; writers emit only the new tables. Mixing a
legacy entry and a new entry for the same name and role is rejected. When a
config mixes the two spellings for different services, legacy table entries
are ordered before the canonical `[[provide]]` / `[[consume]]` entries
(regardless of their order in the file), which also fixes the registration and
status `features` order; prefer not to mix the spellings in one file. Removal
of the old names is deferred to the next major version.

## Groups

A **node group** is defined by `name` + `password`. From that pair the
`proto::group` module derives two domain-separated keys:

| Key | HMAC key | Seen by | Used for |
| --- | --- | --- | --- |
| `scope_key` | `b"meshly/group-scope-v1"` | client **and server** | `Hello.group_token`; the server's hash key for a group |
| `data_key` | `b"meshly/group-data-v1"` | client only | default HMAC secret on the P2P data plane |
| account `data_key` | `b"meshly/account-data-v1"` over the token's `akid` | client only | default HMAC secret for the implicit account group |

- **Canonical input encoding is length-prefixed**, so `("a:b", "c")` and
  `("a", "b:c")` derive different keys. Do not "simplify" it to a
  delimiter-joined string. Pinned test vectors in `common/src/group.rs` are the
  cross-language contract with `meshly-web`; change both together.
- `scope_key` is `"g1:" || 64 lowercase hex`. A legacy `group_token` must
  **not** start with `g1:`, so the two key spaces cannot collide.
- **Zero knowledge:** the server only ever receives `scope_key`. Never log a
  password, a `data_key`, or (outside a 10-char prefix) a `scope_key`.
  `GroupConfig` / `JoinGroupConfig` / every provider table have redacting
  `Debug` impls — keep them that way when adding fields.

### Config

- Client: `[[join]] name/password`, at most one legacy top-level `group_token`,
  mutually exclusive with `[[join]]`. Joining `N` groups starts `N` control
  loops on **one** iroh `Endpoint` (one NodeID), so a failure in one group never
  touches another.
- Provider entries (`[[provide]]` / legacy `[[expose]]`, `[[static]]`,
  `[[ssh]]`) take `groups: Vec<String>`; consumer entries (`[[consume]]` /
  legacy `[[ssh_forward]]`) take `group: Option<String>`. Single-group configs may omit both. Multi-group
  configs must specify them: `groups = ["*"]` is "every joined group" and may
  not be mixed with concrete names.
- `shared_secret` is `Option<String>` on both canonical tables (and their
  legacy aliases). Absent means "use the
  group `data_key`" — **except** with a legacy `group_token`, where it stays
  required (there is no `data_key`; this is the only config that still fails
  validation for a missing secret). In the implicit account group it uses the
  `akid`-derived `data_key` when the token carries one, and otherwise the
  provider reports `available: false` and the consumer stays deferred with a
  reason. When present it *replaces* the group keys: only that secret is
  accepted.
- Server: `[groups] allow_adhoc / max_adhoc_groups` (default `false` / `0` =
  unlimited). `[[group]]` takes `password` or the legacy `group_token`, never
  both. A server may have zero `[[group]]` rows when `allow_adhoc = true`.
  Validation enforces `!groups.is_empty() || allow_adhoc`.

### Account group data-plane key

The implicit `account` group authenticates the control plane and supplies
service discovery (registration/subscription). It **also** supplies a
data-plane `data_key` when the entitlement token carries an `akid` claim:

- `akid` is unpadded base64url of exactly 32 bytes of random per-account key
  material. The client derives the account `data_key` with
  `HMAC-SHA256(key = b"meshly/account-data-v1", msg = akid)`
  (`proto::group::derive_account_data_key`). A missing, wrong-length or
  malformed `akid` is treated as absent (a warning may be logged) and never
  fails session setup.
- Two machines with the same account (same `akid` in their tokens) then
  authenticate provider and consumer handshakes with no secret exchange.
- Without `akid` the account group is discovery-only, exactly as before: a
  provider reports `available: false` with a reason and a consumer stays
  `Deferred` with a reason (engine still starts).
- The token issuer (`meshly-web` / server auth) must include the `akid` claim
  when minting tokens; old tokens without it keep verifying.
- **Never derive the key from `sub`**: anyone who knows `sub` could bypass the
  control plane and pass a provider's HMAC check. `akid` is random key material
  inside the bearer token, so leaking the token already leaks account access.
- **`akid` must stay stable for an account.** A token refresh for the same
  `sub` with the same `akid` keeps the account session and its consumer
  listeners. If the `akid` value changes (including gaining or losing the
  claim), the derived `data_key` changes; already-spawned consumers captured
  the old key at spawn time, so the refresh tears down and rebuilds the
  implicit account session and consumers re-spawn with the new key.

### Runtime

- `registry::ServerState` indexes groups by `scope_key` (O(1) `Hello`).
  `GroupKind` is `Static` / `Adhoc`; ad-hoc groups are created in
  `accept_session` and reclaimed in `drop_session`, both under the same group-map
  write lock — that is what makes create-vs-reclaim race-free. An ad-hoc group's
  `display_name` is `adhoc:<first 10 chars>`. The control plane does not manage
  groups and scope revocation does not exist: only static TOML rows and on-demand
  ad-hoc groups remain.
- `Discover` (0x1B) / `DiscoverOk` (0x1C) return only the caller's group:
  canonical NodeIDs, labels, service names/kinds/`requires_service_secret`.
  Never `public_uuid`, passwords, or another group.
- A client sends `Discover` **only** when `HelloOk.capabilities` contains
  `"discover"`. That is the whole old-server compatibility story: an old server
  would answer `UnknownTag` and drop the session.
- Relay authorisation is `ServerState::verify_relay_target(consumer, provider,
  service)`: allowed only when one group has an active session for the consumer
  **and** `service` registered by exactly `provider`. Never reintroduce a "first
  service with this name in any group" lookup.

### Canonical NodeID encoding

`proto::identity::canonical_node_id` (64-char lowercase hex) is the only form
emitted: `--status`, `DiscoverOk`, `SubscribeOk`, pairing. Base32 remains
input-compatible through `proto::parse_endpoint_id`.

## Iroh 1.0 API notes

- `Endpoint::builder(presets::N0).secret_key(k).bind().await?` — the builder
  takes a `Preset`, not zero args.
- `SecretKey::generate()` takes no arguments; `to_bytes() -> [u8; 32]`,
  `from_bytes(&[u8; 32]) -> Self`.
- `Endpoint::connect(addr, &alpn) -> Connection`;
  `Connection::open_bi()` / `accept_bi() -> (SendStream, RecvStream)`.
- `SendStream` / `RecvStream` (at `iroh::endpoint::*`) implement `AsyncWrite` /
  `AsyncRead` respectively but **not** both — use the `BiStream` wrapper in
  `proto::tunnel` when a value must satisfy `AsyncRead + AsyncWrite` (e.g. for
  `bridge()`), or hand the halves to `bridge_split` (which takes
  `(reader, writer)` pairs and can cap the reply direction).
- `ProtocolHandler::accept` returns `Result<(), AcceptError>`, and
  `AcceptError::from_err<T: std::error::Error>` is what you want.
  **`anyhow::Error` does not implement `std::error::Error`**: use
  `AcceptError::from_boxed(e.into())` via
  `let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();`.
- `EndpointId = PublicKey`. `Display` yields 64-char lowercase hex at iroh 1.x
  (it used to be z-base32 — do not write that in new docs); `FromStr` parses hex
  or unpadded RFC 4648 base32. `Endpoint` itself is at `iroh::Endpoint`.
