# meshly-core control protocols (v1)

This file covers the two control planes meshly-core speaks:

- **Part A — the admin (HTTPS) control plane**, sections 1–6 below: inbound
  HTTPS from the web control plane to the server.
- **Part B — the QUIC control plane**, section 7: the frames, tags, ALPNs and
  data-plane authentication used by every meshly client and server. Read this
  part when you add a frame, an ALPN, or debug a tunnel that never opens.

Status of Part A: implemented in `crates/common/src/admin.rs`,
`crates/server/src/admin.rs`, `crates/server/src/ctl.rs`. It is the normative
wire contract for the web control plane (`meshly-web`, TypeScript) and any
custom client.

The admin plane is **inbound HTTPS from the control plane to the server**
(decision 7). The web never sits on the data path: if it disappears, groups,
relay and publishing keep running under the last applied policy.

## 1. Two bindings, one protocol

| Binding | Listen | Who uses it | When it starts |
| --- | --- | --- | --- |
| **local** | Unix socket `0600` (default `<state_dir>/admin.sock`, a.k.a. `<config_dir>/meshly-core/state/admin.sock`) and/or loopback TCP (`[admin].local_listen`) | `meshly-core-server ctl`, a self-hosted Pro console sidecar | whenever capability `meshly.core.admin` is enabled (the Free default) |
| **remote** | public HTTPS (`[admin].listen` + mandatory `tls_cert`/`tls_key`) | official web control plane | **managed only** |

Rules the implementation enforces:

- `[admin].local_listen` must be a loopback address (`127.0.0.0/8`, `::1`);
  a non-loopback value fails config validation.
- `[admin].listen` requires `tls_cert`, `tls_key` **and** at least one
  verifying key (`public_key` or `[[admin.verifying_keys]]`); a plaintext
  remote admin port is refused at config load.
- Startup refuses `[admin].listen` unless the active licence is
  `mode = "managed"` **and** grants `meshly.core.admin-remote`. The remote
  binding re-checks that on **every request**, so a managed licence that
  expires at runtime immediately answers `403 not_licensed`.
- The local binding is unauthenticated by design: it is a `0600` Unix socket
  or a loopback port. It is gated by capability `meshly.core.admin` only.
- No response or log line contains a full `scope_key`, a signing key, a
  password, or a stack trace.

## 2. Request signing (managed remote only)

Every remote request carries three signature headers plus an optional key id:

| Header | Value |
| --- | --- |
| `X-Meshly-Timestamp` | UTC Unix seconds, decimal `i64`, e.g. `1700000000` |
| `X-Meshly-Nonce` | 1–64 bytes of printable ASCII (`0x21..=0x7e`), no whitespace |
| `X-Meshly-Signature` | 128-char lowercase hex Ed25519 signature |
| `X-Meshly-Key-Id` | Optional `kid` selecting one trusted key (`^[a-z0-9][a-z0-9._-]{0,31}$`) |

The `kid` header is **not** part of the signed message. When present, it
validates and selects exactly one key from the configured set; an unknown or
malformed `kid` is rejected (fail closed) without trying another key. When
absent, the request is accepted only by the explicitly configured legacy
single key (`[admin].public_key`). A config with only
`[[admin.verifying_keys]]` rejects a request without `X-Meshly-Key-Id`.

Admin key-set config syntax:

```toml
[admin]
public_key = "64-hex-legacy-key"        # optional legacy no-header key

[[admin.verifying_keys]]
kid        = "active-2025"             # 1..=32, ^[a-z0-9][a-z0-9._-]{0,31}$
public_key = "64-hex-ed25519-key"
status     = "active"                  # active (default) | retiring
```

`kid` values must be unique and keys must be valid 64-hex Ed25519 keys; config
load rejects duplicates or malformed entries. Legacy acceptance ends when the
single `public_key` field is removed.

The signed bytes are exactly:

```text
{METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{NONCE}\n{BODY_SHA256_LOWER_HEX}\n{SERVER_NODE_ID_64_HEX}
```

- `METHOD` — uppercase ASCII (`GET`, `POST`, `DELETE`, …).
- `PATH_AND_QUERY` — starts with `/` and includes the query string exactly as
  sent (`/admin/v1/audit?since=5`).
- `TIMESTAMP` — same value as the header, no padding/sign.
- `NONCE` — same value as the header.
- `BODY_SHA256_LOWER_HEX` — 64-char lowercase hex SHA-256 of the raw request
  body; an empty body is the SHA-256 of `b""`
  (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).
- `SERVER_NODE_ID_64_HEX` — the server's canonical 64-char lowercase hex
  NodeID, so a request signed for one server cannot be replayed at another.

Server checks, in order: method/path/nonce/server-id shape, key-id selection
(present → exact key, absent → legacy key), timestamp window
(`|now - timestamp| <= 300 s`), signature (`verify_strict`), then the nonce
cache (a nonce seen within twice the window is a replay). Any failure is `401`.

### Pinned cross-language test vector

`meshly-web` (`@noble/ed25519`) must reproduce these bytes and this signature.
The signing seed is RFC 8032 test key #1 (never used in production).

```text
seed (hex)  9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60

METHOD       POST
PATH_AND_QUERY /admin/v1/policy?dry=0
TIMESTAMP    1700000000
NONCE        pinned-vector-1
BODY         {"policy":{"schema_version":1},"rev":1}
BODY_SHA256  fdc73e461dd475932fb01d8b0ce3daef9db5441b47971237b484c3fac66dfb63
SERVER_ID    0000000000000000000000000000000000000000000000000000000000000000

canonical    POST\n/admin/v1/policy?dry=0\n1700000000\npinned-vector-1\n{bodyhash}\n{server_id}

signature    d2e567c78af7ffb207f089a91ebd57eda41e79780335204fb2d5f778bfc6524e
             a2ec8438431e9f6649f1c8974c088b42314ef76bb2087d811cc81b599047f401
```

The Rust test `common::admin::tests::pinned_cross_language_vector` asserts the
body hash format and this exact signature.

## 3. Endpoints

Chosen by `method + path`; unknown pairs are `404`.

| Method & path | Capability | Purpose |
| --- | --- | --- |
| `POST /admin/v1/policy` | `admin` (local) / `admin-remote` (remote) | Apply a policy bundle |
| `GET /admin/v1/snapshot` | same | Status document + `rev`, `mode`, supported capabilities |
| `GET /admin/v1/audit?since=<seq>` | **`audit-export`** | Pull audit events (Pro/Managed only) |
| `POST /admin/v1/command` | `admin` / `admin-remote` | kick / unpublish / set-relay-rate |
| `POST /admin/v1/revocations` | `admin` / `admin-remote` | Revoke a token / node |

### Capability table (why audit is gated)

Per the feature-gating spec §2, `audit-export` is Free ❌ / Pro ✅ /
Managed ✅. `GET /admin/v1/audit` is therefore **gated on
`meshly.core.audit-export`**:

- Free standalone: `403 {"error":"not_licensed"}` (the local in-memory ring
  buffer still exists for `--status`; it just is not exported).
- Pro standalone and managed: `200`.

Local admin itself (`admin`) is Free, and remote admin (`admin-remote`) is
managed-only — those are separate capabilities from export.

### `POST /admin/v1/policy`

Request body is the bundle (also the on-disk `policy.json` shape):

```json
{
  "policy": {
    "schema_version": 1,
    "rev": 7,
    "source": "remote",
    "capabilities": ["mesh", "relay", "publish", "admin", "admin-remote"],
    "quotas": { "max_sessions": 100 },
    "publish_admission": "allowlist"
  },
  "publish_allowlist": [
    { "uuid": "...", "max_conns": 64, "bytes_per_sec": 0, "idle_timeout_secs": 120 }
  ],
  "revoked_jtis": [
    { "jti": "<token id>", "expires_at": 1700000000 }
  ]
}
```

- `policy.schema_version` must be `1`; `policy.validate()` runs **before**
  anything is applied or written.
- `bundle.policy.rev` must be **strictly greater** than the current `rev`.
  Equal or lower → `409`:

  ```json
  {"error":"stale_rev","current_rev":3,"received_rev":3}
  ```

- On success the engine's base policy is replaced with `source = "remote"`,
  the allowlist is swapped, and non-expired `revoked_jtis` are recorded
  **last** and their live sessions kicked in one pass. Then
  `<state_dir>/revocations.json` is unioned and `<state_dir>/policy.json`
  written atomically (`0600`, temp file + fsync + rename + parent-dir fsync).
- `revoked_jtis` rejects duplicates, control characters, non-`i64` expiries and
  expiries more than ten years ahead.
- The control plane does not manage groups and does not persist membership: a
  group is either a static TOML `[[group]]`, an ad-hoc manual group created on
  demand from a client's derived scope key, or the automatic account group of
  an authenticated user `sub` (created on demand and reclaimed when its last
  session ends). Service access is not authorized by group, and scope
  revocation does not exist.
- A legacy `policy.json` carrying `groups`, `revoked_scopes` or
  `groups_declarative` is refused at startup by `deny_unknown_fields`; delete
  the file (there are no existing users and no migration).
- Response: `200 {"ok":true,"rev":7}`.

### `GET /admin/v1/snapshot`

`meshly-core-server status` prints this document. The fields above `rev` are
part of both forms; `rev`, `mode` and the capability/audit counters exist only
on the live one.

```json
{
  "schema": 1,
  "version": "0.1.6",
  "source": "live",
  "healthy": true,
  "generated_at_ms": 1767225600000,
  "started_at_ms": 1767221000000,
  "uptime_secs": 4600,
  "pid": 41233,
  "rev": 7,
  "mode": "managed",
  "supported_capabilities": ["meshly.core.mesh", "..."],
  "bundle_features": ["revoked_jtis"],
  "audit_latest_seq": 42,
  "audit_retained": 42
}
```

- `schema` and `version` identify the document shape, and `source` is `live`
  for this endpoint. `version` is the **release line** — the version of the
  `meshly-core-server` binary that produced the document. The offline document
  (`status --offline`) reports `source: "offline"`, `pid: null` and
  `uptime_secs: 0`.
- **The local binding is not signature-checked.** The
  `X-Meshly-Timestamp` / `X-Meshly-Nonce` / `X-Meshly-Signature` requirement in
  §2 applies only to the remote public-HTTPS binding; a Unix-socket or
  loopback-TCP request is accepted with no headers. `meshly-core-server status`
  reads this endpoint through exactly that local path, so it needs no signing
  key; only `status --url <remote>` requires `--signing-key` and `--server-id`.
- `rev` is the applied policy revision; `mode` is the effective licence mode;
  `supported_capabilities` is the capability vocabulary this build supports
  (`Capability::ALL`), not the effective set; `bundle_features` lists additive
  `AdminPolicyBundle` fields this build understands (`revoked_jtis`) so the
  control plane can gate them against older servers.

### `GET /admin/v1/audit?since=<seq>`

`since` defaults to `0`. Response:

```json
{"events": [{"seq": 1, "timestamp_ms": 0, "kind": "publish_denied", "reason": "policy_denied", "node_id": "...", "scope_key_prefix": "g1:abcdef12", "uuid_prefix": "3f2a1c9e", "detail": null}],
 "latest_seq": 1,
 "retained": 1}
```

Events are denied actions only and are redacted on write (10-char scope
prefix, 8-char uuid prefix).

### `POST /admin/v1/command`

```json
{"action":"kick","node_id":"<64 hex>","scope_key":"g1:<64 hex>"}
{"action":"unpublish","uuid":"..."}
{"action":"set_relay_rate","stream_id":3,"node_id":"<64 hex>","bytes_per_sec":4096}
```

- `kick` closes the live QUIC control connection(s) (cancellation token), so
  services and published entries are cleaned up immediately.
- `unpublish` removes the uuid and clears the owning service record's
  `public_uuid`, using `PublishedEndpoint.scope_key`.
- `set_relay_rate` needs at least one of `stream_id` / `node_id`; both are
  updated when both are present.
- Response: `200 {"ok":true,...}`; `400` for an unknown/absent target.

### `POST /admin/v1/revocations`

```json
{"kind":"token"|"node","target":"...","reason":"...","expires_at":1700000000}
```

- `token`: record in `revoked_tokens` (checked at `Hello`), kick live sessions
  whose verified entitlement carries that `jti` (and any legacy-token scope
  shape) and unpublish their endpoints.
- `node`: record in `revoked_nodes`, kick the node everywhere, and refuse both
  `Hello` and relay dialing while active. An `expires_at` in the past lifts the
  revocation on the next check (local clock).
- Both kinds must expire: bundle `revoked_jtis` carry the token's
  `expires_at`, and an imperative request that omits `expires_at` defaults to
  `now + 30 days`. Never-expiring revocations are not accepted.
- A legacy `revocations.json` containing a `kind: "scope"` entry is refused at
  startup with an error naming the removed concept; delete the file (there are
  no existing users and no migration).
- Every imperative revocation is appended to `<state_dir>/revocations.json`
  **before** live state changes; if the write fails the call returns `500`
  (`persist_failed` / `revocation_store_full`) and nothing is applied.

## 4. Error codes

| Status | `error` | Meaning |
| --- | --- | --- |
| `400` | free-form short code / validation text | malformed JSON, invalid policy, bad NodeID, no group |
| `401` | `missing_timestamp`, `missing_nonce`, `missing_signature`, `missing_key_id`, `invalid_key_id`, `unknown_key_id`, `bad_signature`, `replayed_nonce` | remote auth failed |
| `403` | `not_licensed`, `policy_denied` | capability/mode gate |
| `404` | `unknown endpoint`, `unknown scope_key` | not found |
| `409` | `stale_rev` (+ `current_rev`, `received_rev`) | bundle `rev` not newer |
| `413` | `body_too_large` | body above 1 MiB |
| `429` | `rate_limited` | remote per-IP bucket (60 burst, 10/s refill) |
| `503` | `replay_cache_full` | replay cache at its hard cap; retry after the window |

## 5. Persistence and disconnect semantics (decision 6)

- The last applied bundle is written to `<state_dir>/policy.json` with
  `0600`. On startup it is loaded and applied **before** any session can be
  admitted.
- Revocations are durable and add-only in `<state_dir>/revocations.json`
  (entries carry `kind`, `target`, `reason`, finite `expires_at`, and
  `revoked_at`; `0600`, atomic write + parent-dir fsync). Bundle entries are
  unioned into it; a later bundle that omits a previously revoked `jti` never
  un-revokes it. Re-revoking an existing `(kind, target)` keeps its original
  `reason` and `revoked_at` and only widens `expires_at`, so a revocation is
  never shortened. Stored entries that omit `expires_at` default to
  `now + 30 days`, both kinds expire and are swept on load and write, the table
  is capped at 100,000 entries (a write past the cap fails closed), and a
  corrupt file or a legacy `scope` entry aborts startup. The bundle and the
  durable store are both restored on startup, and bundle entries are validated
  before either is applied.
- **No TTL, no expiry, no fail-open/closed.** If the web disappears, the
  server keeps enforcing the last bundle indefinitely. `rev` is monotonic;
  repeats are rejected with `409 stale_rev`.
- The only thing evaluated against the local clock is a revocation's
  `expires_at`, so a revoked node/token cannot become valid forever just
  because the control plane is unreachable. Durable revocations (including
  bundle `revoked_jtis`) are restored on startup and remain rejected across
  restarts.
- Reconnection is a normal `POST /admin/v1/policy` with the current bundle;
  it is idempotent only in the sense that the same `rev` is rejected as stale
  — the web must send `rev + 1` for any change.

## 6. `ctl` reference client

```text
meshly-core-server ctl --socket /run/meshly/admin.sock snapshot
meshly-core-server ctl --url http://127.0.0.1:9444 audit --since 12
meshly-core-server ctl --socket ... policy apply policy.json
meshly-core-server ctl --socket ... kick <node hex> [--scope-key g1:...]
meshly-core-server ctl --socket ... unpublish <uuid>
meshly-core-server ctl --socket ... set-relay-rate --stream-id 3 --bytes-per-sec 4096
meshly-core-server ctl --socket ... revoke --kind node --target <hex>
```

Remote:

```text
meshly-core-server ctl \
  --url https://admin.example.com \
  --signing-key ./web-signing-key.hex \
  --key-id active-2025 \
  --server-id <server 64-hex NodeID> \
  --ca-cert ./admin-ca.pem \
  snapshot
```

`--socket` defaults to `[admin].local_socket` (or
`<state_dir>/admin.sock`). `--signing-key` accepts the 64-hex seed itself or a
file containing it; `--key-id` adds the `X-Meshly-Key-Id` header (omit it only
for a legacy single-key server). `ctl` prints the response body verbatim (pure JSON on
stdout), exits `0` on `2xx` and `1` otherwise, and never requires a
`server.toml` when `--socket`/`--url` is given.

## 7. The QUIC control plane (Part B)

Every meshly client connects to the server on a QUIC connection whose ALPN is
`meshly-core/control`; the data plane rides separate connections (see
"ALPN scheme" below). Frames are identical on both planes and are defined in
`common::protocol`.

### Framing

```text
[tag: u8][len: u16 LE][payload: len bytes]
MAX_FRAME_PAYLOAD = 32 KiB        # 32768
```

`len` counts payload bytes only. A payload over the cap is a decode error, not a
truncation. **After `AuthOk` on a data-plane stream, that stream carries raw
bytes — no framing at all.** Only the first frame(s) of a stream are framed.

### Tags

Data-plane tags (`0x01..=0x0F`):

| Tag | Constant | Direction | Purpose |
| --- | --- | --- | --- |
| `0x01` | `DATA_AUTH_NONCE` | provider → consumer | server/provider-issued nonce |
| `0x02` | `DATA_AUTH_PROOF` | consumer → provider | HMAC proof over `service ‖ nonce` |
| `0x03` | `DATA_AUTH_OK` | provider → consumer | authenticated, raw bytes follow |
| `0x04` | `DATA_AUTH_ERR` | provider → consumer | rejection, payload is an `AuthErr` code |
| `0x05` | `DATA_OPEN` | consumer → server | relay handshake: `{ target_service, target_provider }` |
| `0x06` | `DATA_AUTH_HELLO` | consumer → provider | trigger the provider's `accept_bi()` before the nonce |
| `0x07` | `DATA_AUTH_RELAY` | server → provider | relayed public-HTTP peer; empty payload, replaces `AuthHello` |

Control-plane tags (`0x10..=0x1F`):

| Tag | Constant | Purpose |
| --- | --- | --- |
| `0x10` | `CONTROL_HELLO` | group token, client info, node label, optional entitlement token, optional provider capabilities |
| `0x11` | `CONTROL_HELLO_OK` | session id, capabilities (`"discover"`), `authenticated` |
| `0x12` | `CONTROL_REGISTER` | register one service (`name`, `kind`, `requires_service_secret`) |
| `0x13` | `CONTROL_REGISTER_OK` | registration accepted |
| `0x14` | `CONTROL_SUBSCRIBE` | resolve a service name to a provider NodeID |
| `0x15` | `CONTROL_SUBSCRIBE_OK` | canonical 64-hex provider NodeID |
| `0x16` | `CONTROL_HEARTBEAT` | both directions |
| `0x17` | `CONTROL_PUBLISH` | publish a registered service at a public uuid |
| `0x18` | `CONTROL_PUBLISH_OK` | accepted, carries the public URL |
| `0x19` | `CONTROL_UNPUBLISH` | revoke one published service |
| `0x1A` | `CONTROL_UNPUBLISH_OK` | revoke accepted |
| `0x1B` | `CONTROL_DISCOVER` | this group's online peers and their services (group directory) |
| `0x1C` | `CONTROL_DISCOVER_OK` | the group snapshot answering a `Discover` |
| `0x1F` | `CONTROL_ERROR` | `{ code, message }` |

Adding a tag means: a `Frame` variant, an `encode_payload` arm, a `decode` arm,
and an entry in `frame_round_trip_all_variants` in `common/src/protocol.rs`.

### Provider capabilities (`Hello.capabilities`)

`Hello` carries an optional `capabilities` list. It is additive and
bidirectional-compatible by construction:

- An old server ignores it — `Hello` has no `deny_unknown_fields`.
- An old client omits it, and an empty list is never serialized
  (`skip_serializing_if = "Vec::is_empty"`), so a legacy `Hello` payload keeps
  exactly the bytes it always had.

`"multi-stream"` (`CAPABILITY_MULTI_STREAM`) means the provider's handlers run
`client::provider::accept_streams`: up to `MAX_STREAMS_PER_CONN` bi-streams are
served concurrently per QUIC connection, each with its own
`server_handshake`. The server records the advertised set on
`Session.supports_multi_stream` and reads it through
`ServerState::provider_supports_multi_stream(provider)`.

`server::pool::ProviderConnPool` only caches connections for providers that
advertised the capability; for a legacy session it dials a fresh connection per
stream and never stores it, because those handlers accept exactly one
`accept_bi()` per connection. Old server + new client and new server + old
client both degrade to per-stream dials, so no negotiation failure can hang a
relay or a public request.

### Entitlement token (`Hello.auth_token`)

The web-issued entitlement token is a compact JWS whose header is
`{"alg":"EdDSA","typ":"meshly-entitlement","v":1,"kid":"<id>"}`. The
signature covers the exact received `header.payload` ASCII. The server looks
up exactly the named `kid` in its trusted key set (`[auth].public_key` as the
legacy no-kid key, plus `[[auth.verifying_keys]]` entries with unique `kid`s).

- Header `kid` present: validate it and select exactly that key; unknown or
  malformed `kid` fails closed and never tries another key.
- Header `kid` absent: accepted only via the explicitly configured legacy
  `[auth].public_key`; a key-set-only config rejects it.
- Claim checks (issuer, node binding, `iat`/`exp`, clamps, scopes) are
  identical for legacy and keyed tokens, and revocations still key on `jti`.

```toml
[auth]
mode       = "required"
public_key = "64-hex-legacy-token-key"  # optional legacy no-kid key

[[auth.verifying_keys]]
kid        = "active-2025"
public_key = "64-hex-ed25519-token-key"
status     = "active"                   # active (default) | retiring
```

### ALPN scheme

| ALPN | Path | Owner |
| --- | --- | --- |
| `meshly-core/control` | client → server | control plane |
| `meshly-core/data` | client → server | relay fallback (`DataOpen`) |
| `meshly-core/<svc>` | client ↔ client | direct P2P, plus the server → provider dial for the relay and public HTTP (pooled when the provider advertises `"multi-stream"`) |

`<svc>` must match `[a-z0-9-]{1,32}` and must not be reserved (`control`,
`data`, `status`, `reload`, `admin`, `metrics`, `ping`). Validation lives in
`common::alpn::validate_service_name`; the only place the `meshly-core/` bytes
are constructed is `crates/common/src/alpn.rs`. Everything else calls
`alpn_control()`, `alpn_data()` or `alpn_for_service(<svc>)` — a hardcoded
literal is a CI error (`scripts/check-arch.sh`, rule R3).

### Data-plane authentication

Two first frames are accepted on a fresh bi-stream:

- **`AuthHello`** (`0x06`) → the HMAC exchange. Required for every group
  consumer, on the direct path and on the relay path.
- **`AuthRelay`** (`0x07`) → the server relaying a public HTTP request.
  Accepted only when `conn.remote_id()` equals the configured
  `server_node_id` **and** the service has a `uuid`; otherwise the provider
  answers `AuthErr` (`AUTH_ERR_RELAY_DENIED`) and closes. `[[ssh]]` never
  accepts it.

The HMAC is:

```text
HMAC_SHA256(key = shared_secret, msg = service_name ‖ nonce)
```

It is always **service-bound**, so a proof for service A cannot be replayed
against service B. Comparison is constant-time (`subtle::ConstantTimeEq`).
`common::handshake::server_handshake` implements both paths and all three
provider handlers (`expose`, `static_http`, `ssh`) call it; the consumer half is
`common::handshake::client_hmac_handshake` and the server's own relay leg is
`common::handshake::relay_open_handshake`. One module owns the frame order, so
`AuthHello`/`AuthRelay` can never drift between the two ends.

Every bi-stream is authenticated on its own, including streams on a pooled
server → provider connection. A refused stream (bad proof, `AuthRelay` denied,
unexpected first frame) answers `AuthErr` and shuts down **that stream only**;
the connection stays open for the other consumers sharing it.

`AuthErr` codes (`0x04` payload / `AuthErr` frame):

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `AUTH_ERR_OK` | accepted |
| `1` | `AUTH_ERR_BAD_PROOF` | generic bad HMAC proof |
| `2` | `AUTH_ERR_NO_NONCE` | nonce missing or already consumed |
| `3` | `AUTH_ERR_TIMEOUT` | provider timed out waiting for the proof |
| `4` | `AUTH_ERR_SHUTDOWN` | provider is shutting down |
| `5` | `AUTH_ERR_WRONG_SERVICE` | service name in the proof does not match the bound ALPN |
| `6` | `AUTH_ERR_RELAY_DENIED` | `AuthRelay` from a non-server NodeID, or for a non-public service |
| `7` | `AUTH_ERR_AUTH_REQUIRED` | the session must authenticate first (managed auth) |
| `8` | `AUTH_ERR_CAPABILITY_DENIED` | policy does not grant the capability |

### Group model on the QUIC control plane

Only two kinds of groups remain (decisions G1/G2):

- **Account group (automatic).** Every session admitted with a valid,
  non-revoked entitlement token is placed in the group derived from its `sub`
  (`session_auth.user_id`), never from client-supplied data. The scope key is
  `account_group_scope(sub)` = `u1:` + lowercase hex of
  `SHA-256(b"meshly-account-group\0" || sub)`. The server creates the account
  group on demand on the first authenticated `Hello` and reclaims it when its
  last session ends (it is not static, not admin-managed, not persisted, and
  not counted against `[groups]` ad-hoc limits). When auth succeeds,
  `Hello.group_token` is ignored for placement, so an empty `group_token` is
  valid with an authenticated session. A revoked or expired token leaves the
  session unauthenticated and falls back to the manual `group_token` path, as
  before.
- **Manual group.** An unauthenticated session sends a derived `g1:<64 hex>`
  scope key or a static/legacy `group_token` in `Hello.group_token`. An
  unknown derived key becomes an ad-hoc group when `[groups].allow_adhoc = true`
  (bounded by `max_adhoc_groups`); a legacy token must be pre-registered in
  `[[group]]`. This is the anonymous/cross-user sharing path.

The `u1:` prefix is reserved for account groups and is **never** accepted from
`Hello.group_token`: a client sending any `u1:` value (valid key or not,
authenticated or not) is rejected with `CONTROL_ERROR` code `1`
(`CONTROL_ERR_UNKNOWN_GROUP`, reason `account group scope is reserved`).

**`Discover` is the group directory.** It returns the session group's live
peers (`PeerInfo`: canonical NodeID, label, registered services). For an
account group the directory is automatic for every node with the same verified
`sub`; for a manual group any holder of the same scope key sees the same
directory (the “same-group members learn each other's NodeID through the
server” rule, G5). A different group, a public uuid, or a password never appears
in the response. No extra frame is needed.

**Exposure is not bound to a group (G1).** `Subscribe` resolves a service name
across **all** groups and returns a provider with a live session: the
consumer's own group is preferred, then other groups are scanned in ascending
`scope_key` order (deterministic). The relay (`verify_relay_target`) accepts a
stream when the consumer has a live control session in any group and the
requested provider owns a live registered service with that name in any group;
the relay policy gate uses the consumer's own session group. Node revocation
and token revocation still refuse the relay, and the public HTTP ingress stays
uuid-gated. `ExposeConfig.groups` fields remain in the config schema for wire
compatibility but no longer gate access on the server.

Control-plane errors use `CONTROL_ERROR` with a `u16` code (`6` auth required,
`7` capability denied, `8` quota exceeded, `9` credentials revoked (node/token),
`10` ad-hoc/group rejected; `1` unknown group or reserved account scope); see
`crates/common/src/protocol.rs` for the full list and
[`policy-and-licensing.md`](policy-and-licensing.md) for which gate produces
which.
