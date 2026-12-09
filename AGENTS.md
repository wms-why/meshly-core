# AGENTS.md — meshly-core

Guide for agents working in this repo (a git submodule of the meshly
umbrella; history lives in `wms-why/meshly-core`). Rust workspace on
[Iroh](https://github.com/n0-computer/iroh) for QUIC + NAT traversal:
one control plane, a direct P2P data path, and a relay fallback.

## Production URL

`https://meshly.link` is the canonical public Worker domain. The desktop
app (`meshly-client`, checked out next to this one in the umbrella)
defaults to it via `VITE_MESHLY_WEB_URL`. Don't point docs or examples
elsewhere unless describing a self-hosted install.

## Binaries

- `meshly-core-server` — control-plane registry + data-plane relay fallback.
- `meshly-core-client run -c <toml>` — provider and consumer in one
  process; `[[expose]]` / `[[static]]` / `[[ssh]]` vs `[[consume]]` /
  `[[ssh_forward]]` may coexist.
- `meshly-core-client id` — print or generate this host's Iroh NodeID.
- `meshly-core-client uuid` — print a fresh canonical v4 uuid for a public
  endpoint. Writes nothing; paste it into `uuid` on an `[[expose]]` /
  `[[static]]` entry.
- `meshly-core-client pair` — emit a pairing QR (legacy group token +
  per-service secret) for one published service, or read one back.
- `meshly-core-client peers -c <toml> [--group NAME]` — run the engine
  briefly and print each joined group's discovered peers and services.
  Never prints passwords, `data_key`s, or full scope keys.

```bash
cargo build --workspace
cargo test  --workspace
cargo clippy --workspace -- -D warnings
```

Release artifacts land in `target/release/` (gitignored here;
`meshly-client` commits its own copy under `binaries/`). Sample configs
live in `examples/`.

## Library target and the embedding API

`crates/client` builds two targets: the `meshly_core_client` library
(`src/lib.rs`) and the `meshly-core-client` binary (`src/main.rs`).
**The binary is a thin CLI over the library** — argument parsing, tracing
setup, TOML loading, exit codes. Nothing else. New engine behaviour goes
in the library, never in `main.rs`.

GUI clients embed the engine in-process instead of spawning the binary:

```rust
pub async fn run(config: RootConfig, cancel: CancellationToken,
                 events: mpsc::Sender<ClientEvent>) -> Result<()>;
```

- Runs on the caller's tokio runtime; no nested runtime, no process exit,
  no global tracing subscriber. The embedder owns logging.
- Takes the config by value (no TOML parsing inside), and returns once
  `cancel` fires with every task it spawned joined and the endpoint closed.
- Events are pushed with `try_send` on a bounded channel, so a slow reader
  loses events rather than stalling the engine. `ClientEvent::Phase` is
  lifecycle, `ClientEvent::Status` carries a full `RuntimeSnapshot` and is
  emitted once per actual change (`RuntimeStatus::changed()`), never on a
  timer.
- Re-exported for embedders: `RuntimeStatus` / `RuntimeSnapshot` /
  `ControlState` / `ControlStatus` / `ConsumerState` / `ConsumerStatus` /
  `PublisherState` / `PublisherStatus`,
  `pair::{decode, decode_image, PairingPayload, PairError}`, and
  `node_id` / `node_id_hex` / `node_id_base32` / `node_id_to_base32` /
  `load_identity` (identical output to `meshly-core-client id` and
  `id --base32`, and it persists a generated key).
- **`RuntimeSnapshot` grows.** It gained `publishers` and then `groups`
  (per-group control state + discovered peers). `control` is an aggregate
  for embedders that predate multi-group support: `Registered` only when
  every joined group is registered. A future field is another source-level
  break for an embedder building the struct with an exhaustive literal.
  `RuntimeSnapshot: Default` exists so callers can write
  `..Default::default()` — use it rather than pinning every field. (e.g.
  `meshly-desktop` constructed a literal at the time of writing; it pins a
  `rev`, so it must adopt `..Default::default()` when it bumps.)

## Architecture in 60 seconds

- **Direct path**: consumer dials the provider on ALPN
  `meshly-core/<service>`, runs the HMAC nonce handshake on the first
  bi-stream, then bridges raw bytes between a local TCP listener and the
  QUIC stream.
- **Relay path**: consumer dials the server on `meshly-core/data`, sends
  `DataOpen { target_service, target_provider }`; the server dials the
  provider on `meshly-core/<service>` and copies both directions.
- **Public HTTP path (v1)**: a visitor requests
  `https://{uuid}.{base_domain}/…`; `server/src/http.rs` resolves the uuid,
  dials the provider on `meshly-core/<service>`, writes `AuthRelay` as the
  first frame, and hands the bi-stream to a hyper HTTP/1.1 client. The
  provider accepts `AuthRelay` only from its configured `server_node_id`
  and only for a service that carries `uuid`. No meshly client, no HMAC
  secret, no group token on the visitor side.
- **Discovery**: client → server `Hello` + `Subscribe`; server replies
  with the provider's NodeID. Group-aware servers also advertise the
  `"discover"` capability and answer `Discover` (0x1B) with the caller's
  own-group peer/service snapshot (see "Groups" below).

## Protocol framing

`[tag: u8][len: u16 LE][payload]`, `MAX_FRAME_PAYLOAD = 32 KiB`. After
`AuthOk` on the data plane, streams carry raw bytes — no framing.

Tag ranges:
- `0x01..=0x0F` — data-plane auth (AuthNonce / AuthProof / AuthOk / AuthErr)
- `0x05` — DataOpen (relay handshake)
- `0x07` — AuthRelay (server → provider, first frame on a public-HTTP
  tunnel; empty payload, replaces AuthHello for that path)
- `0x10..=0x1F` — control plane (Hello / HelloOk / Register / RegisterOk /
  Subscribe / SubscribeOk / Heartbeat / Error / Publish 0x17 /
  PublishOk 0x18 / Unpublish 0x19 / UnpublishOk 0x1A / Discover 0x1B /
  DiscoverOk 0x1C)

New tags need a `Frame` variant, an `encode_payload` arm, a `decode` arm,
and an entry in `frame_round_trip_all_variants`.

## ALPN scheme

- `meshly-core/control` — control plane (client → server)
- `meshly-core/data` — relay (client → server)
- `meshly-core/<svc>` — direct P2P (client ↔ client). `<svc>` must match
  `[a-z0-9-]{1,32}` and not be reserved (`control`, `data`, `status`,
  `reload`, `admin`, `metrics`, `ping`).

## Data-plane authentication

Two first frames are accepted on a fresh bi-stream:

- `AuthHello` → the HMAC exchange below. Required for every group consumer.
- `AuthRelay` → the server relaying a public HTTP request. Accepted only
  when `conn.remote_id()` equals the configured `server_node_id` **and**
  the service has a `uuid`; otherwise `AuthErr` (`AUTH_ERR_RELAY_DENIED`)
  and close. `[[ssh]]` never accepts it.

`HMAC_SHA256(key=shared_secret, msg=service_name || nonce)` — always
service-bound, so a proof for service A cannot be replayed against
service B. Comparison is constant-time (`subtle::ConstantTimeEq`).
`client::handshake::server_handshake` implements both paths; all three
provider handlers (`expose`, `static_http`, `ssh`) call it.

## One Iroh connection per service

Each `[[expose]]` gets one `Router::accept(meshly-core/<name>, handler)`;
each `[[consume]]` lazily dials one connection on that ALPN. Reconnect
logic lives in `client::consume::acquire_or_dial`.

## Service tables and the shared name namespace

Five client-side tables differ only in what they mean to humans and UIs;
the wire protocol is identical for all of them (ALPN, HMAC handshake,
raw byte bridge):

| Table             | Side     | Handler / path                          |
| ----------------- | -------- | --------------------------------------- |
| `[[expose]]`      | provider | `expose::ExposeHandler`                 |
| `[[static]]`      | provider | `static_http::StaticHandler` (HTTP/1.1) |
| `[[ssh]]`         | provider | `ssh::SshHandler`                       |
| `[[consume]]`     | consumer | `consume::ConsumeState` (kind `"tcp"`)  |
| `[[ssh_forward]]` | consumer | `consume::ConsumeState` (kind `"ssh"`)  |

- **All five share one name namespace.** Two tables may not declare the
  same name — both would claim the same ALPN, and a `[[consume]]` naming
  a service this client publishes would resolve ambiguously.
  `validate_client` enforces this in one pass.
- **`kind` is advisory wire metadata.** `Register` carries
  `kind: Option<"tcp"|"static"|"ssh">` and `requires_service_secret`, which
  the server only echoes back in `Discover` results so a UI can render the
  service type. Routing never depends on it; an old client that omits both
  decodes as `kind = None` (reported as `"tcp"`). The consumer side is
  surfaced in `--status` under `runtime.consumers.<name>.kind`.
- The consumer side is deliberately kind-agnostic: `[[ssh_forward]]` and
  `[[consume]]` build the *same* `ConsumeState`. Don't fork the
  dial/bridge path for SSH — that duplicates the relay fallback and the
  provider-cache invalidation.
- `[[ssh_forward]].local_bind` may use port `0` (ephemeral); the resolved
  address is written to `runtime.consumers.<name>.local_addr`.
- The provider handshake lives in `client::handshake` and all three
  handlers use it. Don't inline another copy.
- `[[expose]]` and `[[static]]` accept an optional `uuid`. It is **not** a
  name: it does not occupy the shared service-name namespace, and an
  entry without it stays group-only. `[[ssh]]` has no `uuid` (v1 does not
  publish SSH).

## Groups

A **node group** is defined by `name` + `password`. From that pair the
`common::group` module derives two domain-separated keys:

| Key         | HMAC key                     | Seen by | Used for |
| ----------- | ---------------------------- | ------- | -------- |
| `scope_key` | `b"meshly/group-scope-v1"`   | client **and server** | `Hello.group_token`; the server's hash key for a group |
| `data_key`  | `b"meshly/group-data-v1"`    | client only | default HMAC secret on the P2P data plane |

- **Canonical input encoding is length-prefixed**, so `("a:b", "c")` and
  `("a", "b:c")` derive different keys. Do not "simplify" it to a
  delimiter-joined string. Pinned test vectors in `common/src/group.rs`
  are the cross-language contract with `meshly-web`; change both together.
- `scope_key` is `"g1:" || 64 lowercase hex`. A legacy `group_token` must
  **not** start with `g1:`, so the two key spaces cannot collide.
- **Zero knowledge:** the server only ever receives `scope_key`. Never log
  a password, a `data_key`, or (outside a 10-char prefix) a `scope_key`.
  `GroupConfig` / `JoinGroupConfig` / every provider table have redacting
  `Debug` impls — keep them that way when adding fields.

### Config

- Client: `[[join]] name/password`, at most one legacy top-level
  `group_token`, mutually exclusive with `[[join]]`. Joining `N` groups
  starts `N` control loops on **one** iroh `Endpoint` (one NodeID), so a
  failure in one group never touches another.
- Provider tables (`[[expose]]`, `[[static]]`, `[[ssh]]`) take
  `groups: Vec<String>`; consumer tables (`[[consume]]`,
  `[[ssh_forward]]`) take `group: Option<String>`. Single-group configs
  may omit both. Multi-group configs must specify them: `groups = ["*"]`
  is "every joined group" and may not be mixed with concrete names.
- `shared_secret` is now `Option<String>` on all five tables. Absent
  means "use the group `data_key`" — **except** with a legacy
  `group_token`, where it stays required (there is no `data_key`). When
  present it *replaces* the group keys: only that secret is accepted.
- Server: `[groups] allow_adhoc / max_adhoc_groups` (default `false` /
  `0` = unlimited). `[[group]]` takes `password` or the legacy
  `group_token`, never both. A server may have zero `[[group]]` rows when
  `allow_adhoc = true`. Validation enforces
  `!groups.is_empty() || allow_adhoc`.

### Runtime

- `registry::ServerState` indexes groups by `scope_key` (O(1) `Hello`).
  `GroupKind` is `Static` / `Managed` / `Adhoc`; ad-hoc groups are created
  in `accept_session` and reclaimed in `drop_session`, both under the same
  group-map write lock — that is what makes create-vs-reclaim race-free.
  An ad-hoc group's `display_name` is `adhoc:<first 10 chars>`.
- `revoked_scopes` is checked **before** ad-hoc creation: a rotated
  scope key is refused with `CONTROL_ERR_SCOPE_REVOKED` (9) even when
  `allow_adhoc = true`, so a stale client cannot fall into a ghost group.
  `revoke_scope` does not kick live sessions; drop them explicitly.
- `Discover` (0x1B) / `DiscoverOk` (0x1C) return only the caller's group:
  canonical NodeIDs, labels, service names/kinds/`requires_service_secret`.
  Never `public_uuid`, passwords, or another group.
- A client sends `Discover` **only** when `HelloOk.capabilities` contains
  `"discover"`. That is the whole old-server compatibility story: an old
  server would answer `UnknownTag` and drop the session.
- Relay authorisation is `ServerState::verify_relay_target(consumer,
  provider, service)`: allowed only when one group has an active session
  for the consumer **and** `service` registered by exactly `provider`.
  Never reintroduce a "first service with this name in any group" lookup.

### NodeID encoding

`common::identity::canonical_node_id` (64-char lowercase hex) is the only
form emitted: `--status`, `DiscoverOk`, `SubscribeOk`, pairing. Base32
remains input-compatible through `common::parse_endpoint_id`.

## Capability catalog & gating points (P2)

`common::policy` is the single vocabulary for feature gating; `server::policy`
evaluates it. Three kinds of thing, never conflated (see
`docs/open-core-feature-gating.md` §1):

- **Capability** — may this happen at all? `common::policy::Capability`.
- **Quota** — how much? `QuotaTable`, `None` = ∞. Free/Pro standalone are
  unlimited (decision 10); only managed installs set numbers.
- **Policy data** — which data is allowed? `PublishAdmission` + the
  `[[publish]]` rows. Never licence-gated.

### The seven capabilities (`meshly.core.*`)

| Short | Canonical | Free standalone |
| --- | --- | --- |
| `mesh` | `meshly.core.mesh` | on, **never disableable** |
| `relay` | `meshly.core.relay` | on |
| `publish` | `meshly.core.publish` | on |
| `admin` | `meshly.core.admin` | on (local) |
| `admin-remote` | `meshly.core.admin-remote` | off |
| `metrics` | `meshly.core.metrics` | off |
| `audit-export` | `meshly.core.audit-export` | off |

Config accepts both spellings (`capabilities = ["mesh", "meshly.core.relay"]`);
serialization always uses the canonical one. An unknown name fails
`validate_server` rather than silently gating nothing.

### The three gating points

Register every new capability at exactly one of these — there is no fourth
place, and none of them may drop the control session:

1. **`server::control::ControlHandler::run_session`** — gate 1. Computes the
   session's capability snapshot (`PolicyEngine::session_caps`) and enforces
   `max_sessions` atomically inside `ServerState::accept_session`. A missing
   `relay`/`publish` **never** rejects `Hello`.
2. **`server::control::ControlHandler::handle_publish`** — gate 2.
   `publish` capability, `publish_max_endpoints` (idempotent re-publish is
   exempt), then `check_publish_admission`.
3. **`server::relay::RelayHandler::accept_loop`** — gate 3. After
   `verify_relay_target`, `relay` capability (denial answers `AuthErr` on
   that stream only), then `effective_relay_bps` clamps the reply rate —
   including a local `0`/unlimited override and even when `[relay].enabled`
   is false.

> **Rule:** every new capability must be added to `common::policy::Capability`
> *and* enforced at one of the documented gating points.

Denials map to stable wire codes (`server::policy`): `NotAuthenticated` →
6/7, `NotLicensed`/`NotEntitled`/`PolicyDenied` → 7/8,
`QuotaExceeded` → 8/9 (`ControlError`/`AuthErr`). Every denial is recorded by
`server::audit::AuditLog` with a redacted scope key and an 8-char uuid prefix.

### Config

```toml
[policy]
capabilities = ["mesh", "relay", "publish", "admin"]  # optional; default = Free set

[policy.publish]
admission = "open"        # "open" (default) | "allowlist"

[policy.quotas]           # optional; omitted = unlimited
# max_sessions           = 100
# publish_max_endpoints  = 10
# publish_max_conns      = 64
# relay_bytes_per_sec    = 1048576
# audit_retention_days   = 0
```

`[policy]` is server-only and must sit **outside** `[[publish]]`: TOML gives
the top-level `publish` key to the `[[publish]]` array-of-tables, which is why
admission lives under `[policy.publish]`. There is deliberately no `max_groups`
and no Free quota ceiling.

## Offline license (P3)

`common::license` owns the format; `server::license` is the server's plumbing.
A licence is a **detached minisign pair**:

```text
<config_dir>/meshly-core/license.json          # exact UTF-8 JSON payload
<config_dir>/meshly-core/license.json.minisig  # minisign -S -m license.json
```

- **Two independent keys.** Licences use `LICENSE_PUBLIC_KEY` /
  `MESHLY_LICENSE_PUBKEY`; releases use
  `update::MINISIGN_PUBLIC_KEY` / `MESHLY_UPDATE_PUBKEY`. Neither key may
  authorise the other's documents. The embedded licence key is empty until an
  offline keypair exists — that is expected.
- **Fail closed.** Unlike `update.rs` (which warns and installs unsigned when
  no key is set), a licence with **no** public key fails with
  `LicenseError::NoPublicKey`. Never make a missing key mean "trust anything".
- **Mode is not a config switch.** `ServerMode` (`standalone` | `managed`) is
  derived only from a verified, active payload. There is deliberately no
  `mode` key in `[license]`; `deny_unknown_fields` rejects one.
- **Payload** (`LicensePayload`, `LICENSE_SCHEMA_VERSION = 1`): `license_id`,
  `subject`, `plan`, `mode`, `capabilities`, `quotas`, `issued_at`/`expires_at`
  (Unix seconds), optional `node_ids` (empty = any node; entries accept hex or
  base32 through `parse_endpoint_id`). `issued_at` may lead `now` by at most
  `CLOCK_SKEW_SECS` (300).
- **States** (`LicenseState`): `None`, `Valid`, `ExpiringSoon` (within
  `EXPIRY_WARNING_SECS` = 30 days), `Expired`, `Invalid { error }`. Nothing
  about a bad licence stops the server: it runs Free standalone and reports
  the reason. `days_remaining()` is the single rounding rule — **rounded up**,
  so any positive remainder reports at least `1` day, and both the log and
  `--status` call it.
- **Ceiling.** The four core capabilities (`mesh`, `relay`, `publish`,
  `admin`) are never locked; `admin-remote`, `metrics`, `audit-export` require
  an active licence, and `admin-remote` additionally requires `managed` mode.
  `PolicyEngine` derives `effective = base ⊓ licence` on every read
  (`license_ceiling`, `effective_policy`). Explicitness is a real flag
  (`PolicyEngine::new_with_explicit_caps`, set by `main` from
  `[policy].capabilities.is_some()` and forced `true` by `replace()`), **not**
  a guess from comparing against the Free defaults: an explicit Free set stays
  Free under a Pro licence. Explicit narrowing denies with `PolicyDenied`,
  while a missing/expired licence denies with `NotLicensed`.
- **Quotas** intersect both ways: `base.quotas.clamp_to(licence ceiling)` with
  an active licence, `base.quotas.clamp_to(free_ceiling())` without. A licence
  with `audit_retention_days = 0` gets the 30-day default.
- **Expiry is enforced at read time.** `PolicyEngine::license_state()`
  re-classifies a payload-bearing licence against the engine clock on every
  read, so the first `decide()`/`effective_mode()` after `expires_at` already
  downgrades — no monitor lag. `refresh_license_at(now)` updates the stored
  state and reports transitions for logging; `monitor_license` calls it hourly
  (`LICENSE_MONITOR_INTERVAL_SECS`). Tests inject a clock with
  `PolicyEngine::with_clock`. **Existing sessions are never dropped** — only
  new capability grants change.
- **Install is verify-before-write.** `install_license` verifies payload +
  signature (and rejects an already-expired licence) before the atomic
  `0600` write of both files; a bad input leaves the old licence intact.

CLI (flags are unchanged; `license` is an optional subcommand):

```text
meshly-core-server license install <license.json> [--signature|--sig <file>] [--path|--license-path <dst>]
meshly-core-server license status [--path|--license-path <file>]
meshly-core-server --status          # JSON gains "license": LicenseSnapshot
```

Both subcommands print **pure JSON** on stdout (no tracing subscriber is
installed, so `| jq` works) and exit `0` for `none`/`valid`/`expiring_soon`,
`1` for `expired`/`invalid`. Neither requires `server.toml`: a missing default
`server.toml` means "no config", and only an explicitly passed `-c` must load.
They are read-only with respect to identity — `identity.key` is used for node
binding only if it already exists, never generated. Precedence for the licence
file is `--path` > `[license].path` > `<config_dir>/meshly-core/license.json`. `--status` and `license status` report the snapshot:
`state`, effective `mode`/`plan`, `days_remaining`, `warning`, licensed
`capabilities`, `node_bound`, and `error` for `Invalid`.

## Admin control plane (P4)

`common::admin` owns the wire contract; `server::admin` serves it;
`server::ctl` is the reference client; `docs/control-protocol.md` is normative.

### Two bindings, one router

- **Local** (Free, capability `admin`): Unix socket (`0600`, default
  `<state_dir>/admin.sock`) and/or loopback TCP (`[admin].local_listen`, must
  be loopback). Unauthenticated by design. It is on **by default even when
  `[admin]` is omitted**, and so is restoring `<state_dir>/policy.json`; only
  `local_enabled = false` turns it off.
- **Remote** (managed-only): `[admin].listen` + mandatory `tls_cert`/
  `tls_key` + `public_key`. Startup refuses it unless the licence is
  `mode = "managed"` and grants `admin-remote`; every request re-checks, so an
  expired managed licence answers `403 not_licensed` immediately.
- `[admin]` is server-only; client configs reject it.

### Ed25519 request signing

Headers `X-Meshly-Timestamp`, `X-Meshly-Nonce`, `X-Meshly-Signature`; the
signed message is
`{METHOD}\n{PATH_AND_QUERY}\n{TS}\n{NONCE}\n{SHA256(body) hex}\n{SERVER_NODE_ID_HEX}`.
±300 s window, nonce replay cache (2× window), `verify_strict`. The key is the
web's public key (`[admin].public_key`); the server stores no shared secret.
`common::admin::tests::pinned_cross_language_vector` pins a signature that
`meshly-web` (`@noble/ed25519`) must reproduce.

### v1 endpoints and gating

| Endpoint | Gate |
| --- | --- |
| `POST /admin/v1/policy` | admin / admin-remote |
| `GET /admin/v1/snapshot` | admin / admin-remote |
| `GET /admin/v1/audit?since=` | **`audit-export`** (Free `403 not_licensed`, Pro/Managed `200`) |
| `POST /admin/v1/command` | admin / admin-remote |
| `POST /admin/v1/groups`, `DELETE .../<scope>` | admin / admin-remote |
| `POST /admin/v1/revocations` | admin / admin-remote |

Errors: `400`, `401`, `403`, `404`, `409 stale_rev`, `413` (1 MiB), `429`.
Never echo a full scope key, key material, or a stack trace.

### Policy bundle and persistence

`POST /admin/v1/policy` takes `AdminPolicyBundle` (`policy`, optional
`publish_allowlist`, `groups`, `revoked_scopes`). `policy.validate()` runs
first; `rev` must be **strictly** greater than current (else `409` with
`current_rev`/`received_rev`). Applying replaces the engine base with
`PolicySource::Remote`, swaps the live allowlist (`PolicyEngine::
publish_allowlist`, no restart), upserts managed groups, records revocations
last and kicks their sessions, then atomically writes
`<state_dir>/policy.json` (`0600`, temp + fsync + rename). Startup loads that
file before serving. **No TTL, no expiry** on the bundle (decision 6); only a
revocation's `expires_at` is clock-checked.

### Dynamic registry

- `upsert_managed_group` refuses to overwrite a `Static` group.
- `delete_managed_group` only deletes `Managed`, cancels sessions, clears
  services **and** every `published` entry for the scope (no dangling uuid),
  and optionally revokes the scope.
- `rotate_group_scope` revokes the old key, tears down its sessions/services/
  published entries, and creates the new managed group atomically.
- `unpublish_by_uuid` resolves the owner via `PublishedEndpoint.scope_key`,
  never the display name.
- `revoked_nodes` / `revoked_tokens` are checked in `accept_session` (node
  first) and in `verify_relay_target`; revoking a node also kicks it.
- Every `Session` carries a `CancellationToken`; `kick_node`/`kick_scope`/
  deletion cancel it and the control loop's `select!` closes the connection.
- `relay_rate_overrides` is a `DashMap`; `set_relay_rate` updates a live
  `stream_id` handle and future per-consumer overrides.

### `ctl`

`meshly-core-server ctl [--socket|--url|--signing-key|--server-id|--ca-cert]
<snapshot|audit|policy apply|group add|group delete|kick|unpublish|
rotate-group|set-relay-rate|revoke>` prints the response body verbatim and
exits 0 on 2xx / 1 otherwise. Dispatched before tracing init, like `license`.

## Managed auth (P6)

`common::auth` verifies the web control plane's **entitlement token**;
`client::auth` obtains and stores it. There is no server-to-web call and no
shared session database: the server holds only the Ed25519 public key.

- **Token shape.** Compact JWS `header.payload.signature`, base64url without
  padding, header `{"alg":"EdDSA","typ":"meshly-entitlement","v":1}`. Claims
  are `iss`, `sub`, `jti`, `node` (canonical 64-hex NodeID), `scopes`
  (`meshly.core.*`; unknown scopes are ignored), `plan`, `iat`, `exp`. The
  signature covers `header.payload` byte-for-byte. `common::auth` has a pinned
  cross-language vector that `meshly-web`'s vitest pins too — changing either
  side breaks both tests on purpose.
- **Verification is offline and order-stable.** header → signature → claims →
  node binding → issuer → `iat`/`exp` with a `clock_skew_secs` grace. Errors
  are `EntitlementError`; the pinned test key is the RFC 8032 seed used by
  P4's admin vector, public key
  `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`.
- **Protocol.** `Hello.auth_token: Option<String>` (manual redacted `Debug`)
  and `HelloOk.authenticated: Option<bool>` (`None` = old server).
- **Gate 1 never rejects.** The session is always accepted; a missing,
  malformed, expired, wrong-node, or revoked token leaves it unauthenticated
  and logs only that fact — never the token. `PolicyEngine::decide` then
  denies `relay`/`publish` under `mode = "required"`:
  `NotAuthenticated` → 6/7, `NotEntitled` → 7/8. `mesh` is never gated, so
  direct P2P keeps working without a licence or a token. Revocation is
  checked by `jti` through `ServerState::is_token_revoked` at every gate.
- **Server config** (`[auth]`, server-only): `mode = "off" | "required"`,
  `public_key` (required for `required`), `issuer`, `clock_skew_secs`.
  `--status` reports `"auth": {mode, issuer, configured}` (never the key).
- **Client credential.** `MESHLY_AUTH_TOKEN` wins, else
  `<config_dir>/meshly-core/auth.json` (`0600`, atomic). `login` runs a
  loopback browser handoff (`/login?client=meshly-client&callback_port=<n>` →
  `/auth/handoff/start` → local `/auth/callback` → `/api/auth/handoff/exchange`
  → `/api/mesh/token`); `login --token` accepts one out-of-band and validates
  node binding + expiry before writing. `logout` removes the file;
  `auth status [--json]` prints `signed_in`, plan, scopes, expiry, and a
  warning when the credential is bound to another node — never the token.
  A relay refusal with code 6/7 is **not retried**: `dial_stream` surfaces it
  and stops the consumer instead of looping on the same credentials.

## Iroh 1.0 API notes

- `Endpoint::builder(presets::N0).secret_key(k).bind().await?` — the
  builder takes a `Preset`, not zero args.
- `SecretKey::generate()` takes no arguments; `to_bytes() -> [u8; 32]`,
  `from_bytes(&[u8; 32]) -> Self`.
- `Endpoint::connect(addr, &alpn) -> Connection`;
  `Connection::open_bi()` / `accept_bi() -> (SendStream, RecvStream)`.
- `SendStream` / `RecvStream` (at `iroh::endpoint::*`) implement
  `AsyncWrite` / `AsyncRead` respectively but **not** both — use the
  `BiStream` wrapper in `common::tunnel` when a value must satisfy
  `AsyncRead + AsyncWrite` (e.g. for `bridge()`).
- `ProtocolHandler::accept` returns `Result<(), AcceptError>`, and
  `AcceptError::from_err<T: std::error::Error>` is what you want.
  **`anyhow::Error` does not implement `std::error::Error`**: use
  `AcceptError::from_boxed(e.into())` via
  `let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();`.
- `EndpointId = PublicKey`. `Display` yields 64-char lowercase hex at
  iroh 1.x (it used to be z-base32 — do not write that in new docs);
  `FromStr` parses hex or unpadded RFC 4648 base32. `Endpoint` itself is
  at `iroh::Endpoint`.

## Public HTTP publishing (v1)

`server/src/http.rs` is the visitor-facing ingress; the control plane
(`control.rs`) and registry (`registry.rs`) own the bookkeeping.

- **Enable** with `[http]` (`base_domain`, `listen`, optional
  `tls_cert`/`tls_key`/`public_scheme`/`require_client_cert`/
  `client_ca_pem`). `public_scheme` is what
  `PublishOk.url` advertises and defaults to `https` even on a plaintext
  listener (the normal front-proxy setup); `X-Forwarded-Proto` always
  reflects the listener. Without `[http]` there is no ingress and
  `Publish` is answered with `ControlError`; a new client talking to such
  a server logs a warning and keeps every group feature working. Same for
  a new client on an old server that never sends `PublishOk`.
- **Publish flow**: after `Register`, the client sends
  `Publish { service, uuid }` for each entry with a `uuid`. The server
  validates the uuid, checks `lookup_service(group, service) == remote`
  (nobody publishes somebody else's service), and answers
  `PublishOk { url }`. Re-publishing the same triple is idempotent, which
  is what a control reconnect does. `Unpublish` on shutdown is
  best-effort; session drop GCs the endpoint anyway.
- **Default admission is `open`.** Any connection that passes `Hello` may
  publish its own services; `[[publish]]` rows are then **limits only**
  (`max_conns`, `bytes_per_sec`, `idle_timeout_secs`). `allowlist` is an
  **explicit opt-in** via `[policy.publish].admission = "allowlist"`
  (never an implicit allow-list): only listed uuids — and, when the row
  names one, that provider — may publish. `--status` reports
  `unlisted_published_uuids` so an operator can see what would drop.
- **Registry invariants**: `uuid` is global (one DNS label on one base
  domain), so the reverse map is not per group; one service carries at
  most one uuid; `ServiceRecord.public_uuid` mirrors the map so
  `drop_session` and re-`Register` can clean it. `register_service` calls
  `validate_service_name` — do not weaken that back to a length check.
- **Strict Host**: exactly one `Host` header, origin-form request line,
  no `CONNECT`, case folded, port ignored, leftmost label must be the
  uuid. Anything else → 400. Unknown uuid → 404. Provider
  unreachable/refusing → 502. Error bodies are fixed strings and never
  name a service or NodeID.
- **Forwarding**: `X-Forwarded-For` (appended), `X-Forwarded-Proto`
  (`https` when TLS is on, else `http`), `X-Forwarded-Host`, `Forwarded`.
  The backend's `Host` stays the public `{uuid}.{base_domain}`.
- **Proxy trust is opt-in.** `CF-Connecting-IP` is only used as the source
  IP when the TCP peer is inside `[http].trusted_proxy_cidrs` (default
  empty = nobody). Otherwise the peer address is used, and it is the last
  element we append to `X-Forwarded-For`; anything before it is
  visitor-supplied and unverified. Do not hardcode Cloudflare's ranges as
  a default — a direct client would then spoof a fresh IP per request and
  bypass the per-IP bucket. This is the mechanism the Caddy deployment
  uses (loopback only); see "Origin authentication" below for the other
  trust source. A trusted peer's inbound `X-Forwarded-Proto` is kept
  rather than overwritten with the listener's scheme, so a plaintext hop 2
  still tells providers `https`.
- **Origin authentication (mTLS) is the preferred way to protect the
  origin.** `[http].require_client_cert = true` makes the TLS listener
  demand a client certificate that chains to `[http].client_ca_pem` — by
  default the **Cloudflare Origin Pull CA**, inlined as
  `crates/server/assets/cloudflare-origin-pull-ca.pem`
  (`tls::CLOUDFLARE_ORIGIN_PULL_CA_PEM`, `include_str!`; only the CA
  certificate is inlined, never a key). Enforcement is
  `rustls::server::WebPkiClientVerifier` in **mandatory** mode, so a
  connection without a trusted certificate dies in the TLS handshake:
  there is no HTTP status to observe and no exemption for loopback or a
  particular IP — **do not add one**. `load_tls` stays the no-client-auth
  loader (the admin listener needs that); the ingress uses
  `load_tls_with_client_auth`. Requires `tls_cert` + `tls_key`;
  `client_ca_pem` without `require_client_cert` is a config error. A
  verified handshake is "edge authenticated": its `CF-Connecting-IP` is
  believed **without** any `trusted_proxy_cidrs`. The startup log and
  `--status.public_http` report `client_cert = "required" | "off"` and
  `client_ca = "builtin-cloudflare-aop" | "custom" | "n/a"` (never PEM
  content). A trusted peer's `X-Forwarded-Proto` is forwarded unchanged
  (see the previous bullet), and its `CF-Connecting-IP` is believed — the
  two trust sources are the same predicate. `trusted_proxy_cidrs` is not
  only a legacy path: the supported Caddy deployment is a plaintext
  loopback listener with exactly `["127.0.0.1/32", "::1/128"]` there, and
  it does **not** use `require_client_cert`.
- **Limits**: per-IP token bucket (waiting on the bucket, never rejecting
  on a lock race), global and per-uuid concurrent-request semaphores,
  header-read timeout, `[http].max_request_secs` total cap,
  `[[publish]].idle_timeout_secs` **body-idle** timeout, and a 100 MiB
  request-body cap (413). Per-IP buckets and per-uuid semaphores are swept
  (5 min cadence, 10 min idle TTL) with hard caps (100k IPs / 10k uuids).
  No bandwidth cap in v1 (the body is streamed through hyper, not an
  `AsyncRead`).
- **No connection reuse** (one tunnel per visitor request, `Connection:
  close`) and **no `Upgrade`/WebSocket** (501). Both are deliberate v1
  cuts; see the module docs.
- **Audit log**: source IP, first 8 uuid chars, service, status, request
  and response bytes, duration. Never the full uuid, never payload.

### Deployment behind Caddy

Production is **one mTLS hop and one plaintext loopback hop**, with no IP
allow-list and no key this project manages: Cloudflare (:443 proxy) presents
an Authenticated Origin Pulls certificate to the public **Caddy** (hop 1 —
Cloudflare signs it, we only install the public CA), and Caddy then calls
`http://127.0.0.1:8443` **in the clear** (hop 2). meshly still trusts
`CF-Connecting-IP` because the TCP peer is loopback in
`[http].trusted_proxy_cidrs = ["127.0.0.1/32", "::1/128"]`; that list names
"my own front proxy", it is **not** an internet allow-list, and the bind on
`127.0.0.1` is what keeps meshly unreachable from the internet.
`require_client_cert` / `client_ca_pem` still exist for a deployment where
meshly terminates the public TLS itself — this one does not use them. A
trusted proxy's `X-Forwarded-Proto` is forwarded unchanged, so a plaintext
hop 2 still reports `https` to providers. `scripts/deploy-server.sh` is the
only supported deployment path (cross-build → one `ssh … tar` upload → on-host
CF CA + rendered `server.toml`, systemd, Caddy site, then a plaintext
self-check); see `deploy/README.md` for the topology and the `deploy/`
templates it installs.

## Config gotchas

- The schema is `common::config::RootConfig`. Top-level client fields
  (`server_node_id`, `group_token`, `[[join]]`, `[[expose]]`, `[[static]]`,
  `[[ssh]]`, `[[consume]]`, `[[ssh_forward]]`) sit **outside** `[common]`;
  `[common.identity_path]` and `[common.logging]` are nested. Server-only
  sections are `[groups]`, `[policy]`, `[relay]`, `[http]` and `[[publish]]`;
  `validate_client` rejects all five in a client config.
- `RootConfig::is_server()` is true when `[[group]]` **or** `[groups]` is
  present. A `[groups]`-only config (allow_adhoc, no static group) is a
  valid server and must not be rejected as a client.
- Public endpoints: `uuid` on `[[expose]]` / `[[static]]` must pass
  `common::uuid::validate_public_uuid` — canonical lowercase v4,
  hyphenated `8-4-4-4-12`, 36 chars. No uppercase, braces, or unhyphenated
  form. Two entries may not share a uuid. `validate_public_uuid` is the
  single source of truth for client, server and ingress.
- TOML table scope: any key after `[common.logging]` belongs to
  `common.logging` until the next header. Put top-level keys **before**
  `[common.*]`, or use an explicit `[common]` block to reset scope.
- `service_name` must satisfy `validate_service_name` in `common::alpn`
  (lowercase, digits, hyphens; 1..=32; no leading/trailing hyphen; no
  `--`; not reserved).
- `keepalive_secs` is `Option<u64>` where absent **and** `0` both mean
  "keep iroh's default". There is no "disabled" spelling: iroh 1.0's
  `keep_alive_interval(Duration)` always stores `Some(..)`, and quinn
  reads `Some(ZERO)` as a zero-second interval — a busy loop.
  `transport_config_for` filters `0` out for exactly this reason; keep
  that guard.

## Known issues (Windows + iroh 1.0.0 + public DERP)

1. **QUIC multipath bug**: `PATH_CIDS_BLOCKED next sequence number larger
   than in local state` when direct streams open during relay migration.
   Falls back to relay; likely upstream — track iroh releases.
2. **Heartbeat sweep is aggressive**: provider sessions expire when the
   relay rotates and the connection drops. Use
   `heartbeat.timeout_secs >= 600` for testing.
3. **Same-identity collision**: server and clients share the default
   `<config_dir>/meshly-core/identity.key` when `[common].identity_path`
   is unset. Always set distinct paths per process.

## Self-update

`crates/common/src/update.rs` is the whole engine; the CLIs are thin wrappers
(`meshly-core-client update` / `upgrade`, `meshly-core-server --update`,
`--check-update`). Contract, in the order things break if you get it wrong:

- **Archive names are a shared contract.** `asset_name()` mirrors
  `meshly-web/src/features/install/install-script.ts` (`ARCHIVES`, plus
  `checksums.txt` = `<sha256>  <filename>`). Change both together, in the same
  change, or the installer and the updater disagree about what a release
  contains. The engine only ever extracts the member named `meshly-core-client`
  / `-server`; entries with `..` or absolute paths are refused.
- **Stable tag discovery is a redirect, not the API.** `releases/latest/download`
  redirects to `releases/download/<tag>/…`; `resolve_latest_tag` follows the
  `Location` headers by hand (the client that does the discovery must not
  follow redirects itself, or the tag is gone). The GitHub API is used **only**
  for `--channel prerelease` because `releases/latest` never points at a
  prerelease; it is rate limited to 60 req/h, which is why it is not on the
  stable path.
- **`release.yml` refuses tags that disagree with `[workspace.package].version`**
  (the `tag-check` job). `releases/latest` + semver comparison both assume the
  tag and the built version are the same string; a prerelease tag
  (`v0.2.0-rc.1`) means the version in `Cargo.toml` must carry the same suffix.
- **minisign signs `checksums.txt`, not the archives.** One signature
  authenticates every hash. `MINISIGN_PUBLIC_KEY` in `update.rs` holds the
  project key (id `AAD8F832863AE039`, ed25519), so releases are authenticated,
  not merely integrity-checked; the private half lives only in the
  `MINISIGN_PRIVATE_KEY` repository secret. `MESHLY_UPDATE_PUBKEY` overrides the
  baked-in key — the tests depend on that, because they cannot hold the
  production secret key and generate a throwaway one instead. A key present ⇒
  a signature is **mandatory**; with no key configured the updater installs on
  the sha256 alone and prints a loud warning. Never make that warning quiet, and
  never empty the constant to make an unsigned release installable.
  Key rotation has no key *list*: publish the new key in a release, wait for
  clients to reach it, then rotate the secret.
- **`update` must not exit or restart the process.** systemd, the desktop app,
  and the DSH plugin own these processes; a self-restart races its supervisor.
  Print "restart to take effect" and return. Do not add `exec`.
- **Never escalate privileges.** A read-only install directory is an error
  telling the user to re-run with sudo or set `MESHLY_INSTALL_DIR`, never a
  password prompt.
- **The `.zip` extractor only exists under `#[cfg(windows)]`.** Nothing on
  Linux/macOS type-checks it, so an error there waits until the Windows
  release job runs (this is how v0.1.1 shipped a red Windows build: `zip` 9's
  `file_names()` yields `ZipResult<Cow<'_, str>>`, not `&str`). `ci.yml`
  `cargo check`s the Windows and macOS targets on every push — keep those
  jobs, and check a `cfg(windows)` edit by hand before pushing a tag.
- `std::env::set_var` is unsafe in edition 2024 and env is process-global:
  tests that touch `MESHLY_*` serialise on a mutex (see
  `crates/client/tests/update.rs`), and the integration suite never reaches the
  network — it serves a real archive from `127.0.0.1:0`.
- `meshly-core-server` has **no subcommands** and therefore no subcommand-scoped
  `--version`. Its `--version` takes an *optional* `TAG`: bare it prints the
  version (as before), `--update --version v0.2.0` selects a release. That is
  why `disable_version_flag = true` is set on its `Cli`.

## Skills

Load `meshly-core-protocol` for: adding a frame or ALPN, and debugging
"service not found" (session expiry vs. group-token mismatch vs. wrong
`server_node_id`).
