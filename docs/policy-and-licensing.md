# Policy, licensing, and entitlement auth

How meshly-core decides *whether* something may happen: the capability
vocabulary, the three gating points, the wire denial codes, the offline
licence, the admin control plane, and managed (entitlement-token) auth.

The admin HTTPS wire contract is [`control-protocol.md`](control-protocol.md).

## Capability catalog and gating points

`proto::policy` is the single vocabulary for feature gating; `server::policy_model`
evaluates it. Three kinds of thing, never conflated:

- **Capability** — may this happen at all? `proto::policy::Capability`.
- **Quota** — how much? `QuotaTable`, `None` = ∞. Free/Pro standalone are
  unlimited; only managed installs set numbers.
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
2. **`server::control::ControlHandler::handle_publish`** — gate 2. Publish
   admission runs first (stateless), then under the registry's publish lock
   the `publish` capability and `publish_max_endpoints` (idempotent re-publish
   is exempt). Both decisions go through `PolicyEngine::authorize`.
3. **`server::relay::RelayHandler::accept_loop`** — gate 3. After
   `verify_relay_target`, `relay` capability (denial answers `AuthErr` on that
   stream only), then `effective_relay_bps` clamps the reply rate — including a
   local `0`/unlimited override and even when `[relay].enabled` is false.

> **Rule:** every new capability must be added to `proto::policy::Capability`
> *and* enforced at one of the documented gating points.

Denials map to stable wire codes (`server::policy`): `NotAuthenticated` → 6/7,
`NotLicensed`/`NotEntitled`/`PolicyDenied` → 7/8, `QuotaExceeded` → 8/9
(`ControlError`/`AuthErr`). Every denial is recorded by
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

`[policy]` belongs to `ServerConfig` and must sit **outside** `[[publish]]`:
TOML gives the top-level `publish` key to the `[[publish]]` array-of-tables,
which is why admission lives under `[policy.publish]`. `ClientConfig` has no
such field, so a `[policy]` section in a `client.toml` is a parse error. There
is deliberately no `max_groups` and no Free quota ceiling.

## Offline licence

`server::license_file` owns the format; `server::license` is the server's plumbing.
A licence is a **detached minisign pair**:

```text
<config_dir>/meshly-core/license.json          # exact UTF-8 JSON payload
<config_dir>/meshly-core/license.json.minisig  # minisign -S -m license.json
```

- **Verification uses a trusted public-key set.** Licence documents are
  verified against the configured minisign public keys; every key must be a
  valid minisign public key with a unique key id — empty entries and duplicate
  ids fail closed (`LicenseError::InvalidKeySet`). Verification selects the
  trusted key whose 8-byte minisign key id matches the signature and rejects an
  unknown key id (`LicenseError::UnknownKeyId`) without falling back to
  unrelated keys. Licence keys and release keys are independent: neither key
  set may authorise the other's documents, and both are independent of the
  desktop updater key. The embedded licence key set may be empty until an
  offline keypair exists; an absent key still fails closed with
  `LicenseError::NoPublicKey`. Key material and deployment-specific rotation
  procedures are not part of this repository.
- **Fail closed.** Unlike `update.rs` (which warns and installs unsigned when no
  key is set), a licence with **no** public key fails with
  `LicenseError::NoPublicKey`. Never make a missing key mean "trust anything".
- **Mode is not a config switch.** `ServerMode` (`standalone` | `managed`) is
  derived only from a verified, active payload. There is deliberately no `mode`
  key in `[license]`; `deny_unknown_fields` rejects one.
- **Payload** (`LicensePayload`, `LICENSE_SCHEMA_VERSION = 1`): `license_id`,
  `subject`, `plan`, `mode`, `capabilities`, `quotas`, `issued_at`/`expires_at`
  (Unix seconds), optional `node_ids` (empty = any node; entries accept hex or
  base32 through `parse_endpoint_id`). `issued_at` may lead `now` by at most
  `CLOCK_SKEW_SECS` (300).
- **States** (`LicenseState`): `None`, `Valid`, `ExpiringSoon` (within
  `EXPIRY_WARNING_SECS` = 30 days), `Expired`, `Invalid { error }`. Nothing
  about a bad licence stops the server: it runs Free standalone and reports the
  reason. `days_remaining()` is the single rounding rule — **rounded up**, so
  any positive remainder reports at least `1` day, and both the log and
  `status --offline` call it.
- **Ceiling.** The four core capabilities (`mesh`, `relay`, `publish`, `admin`)
  are never locked; `admin-remote`, `metrics`, `audit-export` require an active
  licence, and `admin-remote` additionally requires `managed` mode.
  `PolicyEngine` derives `effective = base ⊓ licence` on every read
  (`license_ceiling`, `effective_policy`). Explicitness is a real flag
  (`PolicyEngine::new_with_explicit_caps`, set by `main` from
  `[policy].capabilities.is_some()` and forced `true` by `replace()`), **not** a
  guess from comparing against the Free defaults: an explicit Free set stays
  Free under a Pro licence. Explicit narrowing denies with `PolicyDenied`, while
  a missing/expired licence denies with `NotLicensed`.
- **Quotas** intersect both ways: `base.quotas.clamp_to(licence ceiling)` with
  an active licence, `base.quotas.clamp_to(free_ceiling())` without. A licence
  with `audit_retention_days = 0` gets the 30-day default.
- **Expiry is enforced at read time.** `PolicyEngine::license_state()`
  re-classifies a payload-bearing licence against the engine clock on every
  read, so the first `decide()`/`effective_mode()` after `expires_at` already
  downgrades — no monitor lag. `refresh_license_at(now)` updates the stored
  state and reports transitions for logging; `monitor_license` calls it hourly
  (`LICENSE_MONITOR_INTERVAL_SECS`). Tests inject a clock with
  `PolicyEngine::with_clock`. **Existing sessions are never dropped** — only new
  capability grants change.
- **Install is verify-before-write.** `install_license` verifies payload +
  signature (and rejects an already-expired licence) before the atomic `0600`
  write of both files; a bad input leaves the old licence intact. Errors never
  log key material; an unknown-key error names only the 16-hex-digit minisign
  key id.

### CLI

Licence flags are unchanged; `license` is an optional subcommand, and the
status document comes from `status --offline`:

```text
meshly-core-server license install <license.json> [--signature|--sig <file>] [--path|--license-path <dst>]
meshly-core-server license status [--path|--license-path <file>]
meshly-core-server status --offline   # JSON gains "license": LicenseSnapshot
```

Both `license` subcommands print **pure JSON** on stdout (no tracing
subscriber is installed, so `| jq` works) and exit `0` for
`none`/`valid`/`expiring_soon`, `1` for `expired`/`invalid`. Neither requires
`server.toml`: a missing default `server.toml` means "no config", and only an
explicitly passed `-c` must load.
They are read-only with respect to identity — `identity.key` is used for node
binding only if it already exists, never generated. Precedence for the licence
file is `--path` > `[license].path` > `<config_dir>/meshly-core/license.json`.
`status --offline` and `license status` report the snapshot: `state`,
effective `mode`/`plan`, `days_remaining`, `warning`, licensed `capabilities`,
`node_bound`, and `error` for `Invalid`. The live form, plain
`meshly-core-server status`, additionally carries the top-level `rev` and
`mode`; a remote live read (`--url`) on a non-Managed licence answers `403
not_licensed`, which `status` reports as degraded with exit `1` — see the
exit-code table in [`architecture.md`](architecture.md#exit-codes).

## Admin control plane

`server::admin_contract` owns the wire contract; `server::admin` serves it;
`server::ctl` is the reference client; [`control-protocol.md`](control-protocol.md)
is normative.

### Two bindings, one router

- **Local** (Free, capability `admin`): Unix socket (`0600`, default
  `<state_dir>/admin.sock`) and/or loopback TCP (`[admin].local_listen`, must be
  loopback). Unauthenticated by design. It is on **by default even when
  `[admin]` is omitted**, and so is restoring `<state_dir>/state.json` (legacy
  `policy.json` / `revocations.json` are migrated on load); only
  `local_enabled = false` turns it off.
- **Remote** (managed-only): `[admin].listen` + mandatory `tls_cert`/`tls_key` +
  at least one verifying key (`public_key` legacy single key and/or
  `[[admin.verifying_keys]]` entries with unique `kid`s). Startup refuses it
  unless the licence is `mode = "managed"` and grants `admin-remote`; every
  request re-checks, so an expired managed licence answers `403 not_licensed`
  immediately.
- `[admin]` belongs to `ServerConfig`; `ClientConfig` has no such field, so an
  `[admin]` section in a `client.toml` is a parse error.

### Ed25519 request signing

Headers `X-Meshly-Timestamp`, `X-Meshly-Nonce`, `X-Meshly-Signature`, plus the
optional key id `X-Meshly-Key-Id`; the signed message is unchanged:
`{METHOD}\n{PATH_AND_QUERY}\n{TS}\n{NONCE}\n{SHA256(body) hex}\n{SERVER_NODE_ID_HEX}`.
±300 s window, nonce replay cache (2× window), `verify_strict`. The key set is
configured by `[admin].public_key` (legacy key for requests without
`X-Meshly-Key-Id`) and/or `[[admin.verifying_keys]]` (`kid` + `public_key` +
optional `status = "active" | "retiring"`). A present key id validates and
selects exactly that key; unknown/malformed ids fail closed, and a key-set-only
config rejects a request with no key id header. The server stores no shared
secret. `server::admin_contract::tests::pinned_cross_language_vector` pins a signature
that `meshly-web` (`@noble/ed25519`) must reproduce.

### v1 endpoints and gating

| Endpoint | Gate |
| --- | --- |
| `POST /admin/v1/policy` | admin / admin-remote |
| `GET /admin/v1/snapshot` | admin / admin-remote |
| `GET /admin/v1/audit?since=` | **`audit-export`** (Free `403 not_licensed`, Pro/Managed `200`) |
| `POST /admin/v1/command` | admin / admin-remote |
| `POST /admin/v1/revocations` | admin / admin-remote |

Errors: `400`, `401`, `403`, `404`, `409 stale_rev`, `413` (1 MiB), `429`.
Never echo a full scope key, key material, or a stack trace.

### Policy bundle and persistence

`POST /admin/v1/policy` takes `AdminPolicyBundle` (`policy`, optional
`publish_allowlist`, and `revoked_jtis`). `policy.validate()` runs first; `rev`
must be **strictly** greater than current (else `409` with
`current_rev`/`received_rev`). `AdminWriter` is the single writer: it builds
the next `<state_dir>/state.json` snapshot (schema_version 1,
`{ "schema_version": 1, "bundle": {...}, "revocations": [...] }`) by unioning
the bundle's non-expired `revoked_jtis` into the add-only revocation list, and
writes it atomically (`0600`, temp + fsync + rename + parent-dir fsync). Only
after that write succeeds does it replace the engine base with
`PolicySource::Remote`, swap the live allowlist
(`PolicyEngine::publish_allowlist`, no restart), and record `revoked_jtis`
last so their sessions are kicked in one pass. A failed write leaves live
state untouched. Startup and `status --offline` restore the snapshot before
serving; an existing snapshot is authoritative, while legacy `policy.json`
and/or `revocations.json` are read once, validated, unioned like the old boot
path, written to `state.json`, and then renamed to `*.bak` only after the
snapshot write succeeds. A corrupt/invalid snapshot or legacy file fails
closed with recovery guidance. **No TTL, no expiry** on the bundle; only a
revocation's `expires_at` is clock-checked. `/admin/v1/snapshot` advertises
`bundle_features: ["revoked_jtis"]`.

The control plane does not manage groups and does not persist membership: a
group is either a static TOML `[[group]]`, an ad-hoc manual group created on
demand from a client's derived scope key, or the automatic account group of a
verified entitlement `sub` (`u1:` scope, created on demand and reclaimed with
its last session). Service access is not authorized by group, and scope
revocation does not exist. A legacy `policy.json` carrying `groups`,
`revoked_scopes` or `groups_declarative` is refused during migration by
`deny_unknown_fields`; delete the legacy file (removed group fields are not
migrated).

### Revocation store growth

The snapshot's `revocations` list is add-only: an omission from a later bundle
never removes an entry. Durable revocation kinds are `node` (NodeID),
`credential` (the group credential string, checked against the opening
credential and kicking that group's sessions), and `jti` (the entitlement token
id, kicking sessions whose verified `auth.jti` matches). All kinds share one
string-keyed in-memory `revoked_tokens` table for tokens/credentials/jtis, so
migrating an old `token` entry to `credential` still blocks the same target
string. Every revocation carries a finite `expires_at`: bundle `revoked_jtis`
carry the token's expiry and already-expired ones are skipped; an imperative
request that omits `expires_at` (or a stored entry that omits it) defaults to
`now + 30 days`. Every revocation is clock-checked and swept when the snapshot
is loaded or rewritten; revoking an existing `(kind, target)` only widens
`expires_at`, never shortens it. Legacy migration maps old `token` entries to
`credential` and keeps `node`; a legacy `revocations.json` containing a `scope`
entry is refused with an error naming the removed concept; delete the legacy
file.

Every mutation loads the snapshot, merges the revocation list in memory, and
atomically rewrites the entire file (`0600`, temp + fsync + rename), so write
cost and file size grow with the number of live rows plus the bundle. The
table is capped at 100,000 entries; a write past the cap is refused fail-closed
(`500 revocation_store_full`) and logs an `error!` (cap and error, never
targets). A write that takes the table past 80 % of the cap logs a `warn!` with
the live count and cap, never the targets.

When that warning appears, there is no automatic eviction because dropping a
row would un-revoke its target. Because every row now expires, the operator can
wait for expired rows to sweep or raise the cap; an already-large snapshot
needs the same treatment at the server (remove dead rows with the process
stopped, or rebuild with a raised cap).

### Dynamic registry

- Groups are static `[[group]]` rows, ad-hoc manual groups created on demand
  from a derived scope key when `allow_adhoc = true`, or automatic account
  groups derived from a verified entitlement `sub` (`u1:` scope, created on
  demand and reclaimed when empty). There is no managed group kind, no admin
  group CRUD, and no scope revocation.
- Exposure is not bound to a group: `Subscribe` resolves across all groups
  (own group first, then ascending `scope_key`), and `verify_relay_target`
  accepts a relay when the consumer has any live session and the provider owns
  a live service with that name, still denying revoked nodes/tokens. The
  public HTTP ingress remains uuid-gated. `ExposeConfig.groups` stays in the
  config schema for wire compatibility but no longer gates server access.
- `unpublish_by_uuid` resolves the owner via `PublishedEndpoint.scope_key`,
  never the display name.
- `revoked_nodes` / `revoked_tokens` are checked in `accept_session` (node
  first) and in `verify_relay_target`; revoking a node also kicks it. The
  public HTTP ingress checks legacy token, provider node and revoked/expired
  entitlement token on the already-published path.
- `kick_tokens` snapshots groups once and drops every session whose `auth.jti`
  is in the set; `kick_token` is a one-element wrapper. The revocation command
  dispatches by kind: `credential` uses the scope/credential pass for the
  group's opening credential, `jti` uses the jti pass, and
  `kick_tokens_and_scopes` drops each matching session once.
- Every `Session` carries a `CancellationToken`; `kick_node`/`kick_token`
  cancel it and the control loop's `select!` closes the connection.
- `relay_rate_overrides` is a `DashMap`; `set_relay_rate` updates a live
  `stream_id` handle and future per-consumer overrides.

### `ctl`

`meshly-core-server ctl [--socket|--url|--signing-key|--server-id|--ca-cert]
<snapshot|audit|policy apply|kick|unpublish|set-relay-rate|revoke>` prints the
response body verbatim and exits 0 on 2xx / 1 otherwise. Dispatched before
tracing init, like `license`.

## Managed auth (entitlement tokens)

`proto::auth` verifies the web control plane's **entitlement token**;
`client::auth` obtains and stores it. There is no server-to-web call and no
shared session database: the server holds only the Ed25519 public key.

- **Token shape.** Compact JWS `header.payload.signature`, base64url without
  padding, header
  `{"alg":"EdDSA","typ":"meshly-entitlement","v":1,"kid":"<id>"}` for new
  tokens (legacy tokens omit `kid`). Claims are `iss`, `sub`, `jti`, `node`
  (canonical 64-hex NodeID), `scopes` (`meshly.core.*`; unknown scopes are
  ignored), `plan`, `iat`, `exp`. The signature covers `header.payload`
  byte-for-byte. `proto::auth` has a pinned cross-language vector that
  `meshly-web`'s vitest pins too — changing either side breaks both tests on
  purpose.
- **Verification is offline and order-stable.** header → `kid` selection →
  signature → claims → node binding → issuer → `iat`/`exp` with a
  `clock_skew_secs` grace. A header `kid` (validated against
  `^[a-z0-9][a-z0-9._-]{0,31}$`) selects exactly one trusted key; unknown or
  malformed ids fail closed without trying other keys. A missing `kid` is
  accepted only via the explicitly configured legacy single key. Errors are
  `EntitlementError` (`UnknownKeyId`, `InvalidKeyId`, `MissingKeyId`, …); the
  test fixtures use the RFC 8032 test seed also used by the admin control-plane
  vector.
- **Protocol.** `Hello.auth_token: Option<String>` (manual redacted `Debug`) and
  `HelloOk.authenticated: Option<bool>` (`None` = old server).
- **Gate 1 never rejects.** The session is always accepted; a missing,
  malformed, expired, wrong-node, or revoked token leaves it unauthenticated and
  logs only that fact — never the token. `PolicyEngine::decide` then denies
  `relay`/`publish` under `mode = "required"`: `NotAuthenticated` → 6/7,
  `NotEntitled` → 7/8. `mesh` is never gated, so direct P2P keeps working
  without a licence or a token. Revocation is checked by `jti` through
  `ServerState::is_token_revoked` at every gate, and the public HTTP ingress
  refuses requests when the owning provider session's token is revoked or
  expired (as well as when its provider node is revoked).
- **Server config** (`[auth]`, server-only): `mode = "off" | "required"`,
  `public_key` (legacy single key for tokens with no `kid`), `issuer`,
  `clock_skew_secs`, and `[[auth.verifying_keys]]` entries (`kid` + `public_key`
  + optional `status = "active" | "retiring"`); `mode = "required"` needs at
  least one key in either form. `kid`s must be unique and keys valid 64-hex
  Ed25519. `--status` reports `"auth": {mode, issuer, configured}` (never key
  material). Legacy no-kid acceptance ends when `public_key` is removed.
- **Client credential.** `MESHLY_AUTH_TOKEN` wins, else
  `<config_dir>/meshly/auth.json` (`0600`, atomic). `login` runs a loopback
  browser handoff (`/login?client=meshly-client&callback_port=<n>` →
  `/auth/handoff/start` → local `/auth/callback` →
  `/api/auth/handoff/exchange` → `/api/mesh/token`); `login --token` accepts one
  out-of-band and validates node binding + expiry before writing. `logout`
  removes the file; `auth status [--json]` prints `signed_in`, plan, scopes,
  expiry, and a warning when the credential is bound to another node — never the
  token. A relay refusal with code 6/7 is **not retried**: `dial_stream`
  surfaces it and stops the consumer instead of looping on the same credentials.
