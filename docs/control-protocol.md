# meshly-core control protocols (v1)

This file covers the two control planes meshly-core speaks:

- **Part A — the admin (HTTPS) control plane**, sections 1–6 below: inbound
  HTTPS from the web control plane to the server.
- **Part B — the QUIC control plane**, section 7: the frames, tags, ALPNs and
  data-plane authentication used by every meshly client and server. Read this
  part when you add a frame, an ALPN, or debug a tunnel that never opens.

Status of Part A: implemented in `crates/server/src/admin_contract.rs`,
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

The Rust test `server::admin_contract::tests::pinned_cross_language_vector` asserts the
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

Request body is the bundle (also the `bundle` field in the on-disk `state.json` snapshot):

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

- Before any live change, `AdminWriter` (the single admin writer) builds the
  next `<state_dir>/state.json` snapshot by unioning the existing revocation
  list with the bundle's non-expired `revoked_jtis` (recorded as kind `jti`),
  and writes it atomically (`0600`, temp file + fsync + rename + parent-dir
  fsync). Only after that write succeeds does it replace the engine's base
  policy with `source = "remote"`, swap the allowlist, and record the
  `revoked_jtis` **last** so their live sessions are kicked in one pass. A
  failed write leaves live state untouched.
- `revoked_jtis` rejects duplicates, control characters, non-`i64` expiries and
  expiries more than ten years ahead.
- The control plane does not manage groups and does not persist membership: a
  group is either a static TOML `[[group]]`, an ad-hoc manual group created on
  demand from a client's derived scope key, or the automatic account group of
  an authenticated user `sub` (created on demand and reclaimed when its last
  session ends). Service access is not authorized by group, and scope
  revocation does not exist.
- A legacy `policy.json` carrying `groups`, `revoked_scopes` or
  `groups_declarative` is refused during migration by `deny_unknown_fields`;
  delete the legacy file (removed group fields are not migrated).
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
{"kind":"credential"|"jti"|"node","target":"...","reason":"...","expires_at":1700000000}
```

- `credential`: record the group credential string in the single string-keyed
  `revoked_tokens` table (checked at `Hello`), kick live sessions whose group
  opening credential matches, and unpublish their endpoints.
- `jti`: record the entitlement token id in the same `revoked_tokens` table,
  kick live sessions whose verified entitlement `auth.jti` matches, and
  unpublish their endpoints. Kind selects the kick path and the durable label;
  the in-memory lookup is still by target string.
- `node`: record in `revoked_nodes`, kick the node everywhere, and refuse both
  `Hello` and relay dialing while active. An `expires_at` in the past lifts the
  revocation on the next check (local clock).
- Every kind must expire: bundle `revoked_jtis` carry the token's `expires_at`,
  and an imperative request that omits `expires_at` defaults to
  `now + 30 days`. Never-expiring revocations are not accepted.
- Migration of a legacy `revocations.json`: old `kind: "token"` entries become
  `credential` (the string lookup still blocks a migrated jti target), old
  `kind: "node"` entries stay `node`, and a `kind: "scope"` entry is refused
  with an error naming the removed concept; delete the legacy file.
- Every imperative revocation is merged into the next `<state_dir>/state.json`
  snapshot and written **before** live state changes; if the write fails the
  call returns `500` (`persist_failed` / `revocation_store_full`) and nothing is
  applied.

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

- Server durable state is one snapshot at `<state_dir>/state.json` (`0600`,
  atomic temp + fsync + rename + parent-dir fsync):

  ```json
  { "schema_version": 1, "bundle": { ...AdminPolicyBundle... }, "revocations": [ ... ] }
  ```

  The `bundle` is the last applied `AdminPolicyBundle` and `revocations` is the
  add-only list of durable revocation records (`kind` in `node`, `credential`,
  `jti`; `target`, `reason`, finite `expires_at`, `revoked_at`). `AdminWriter`
  is the single writer for admin mutations: it builds the next snapshot,
  persists it atomically, then applies the change to live state; it is the only
  file written after migration.
- On startup and on `status --offline`, an existing `state.json` is
  authoritative and legacy files are ignored. If `state.json` is absent and
  `policy.json` and/or `revocations.json` exist, both are read and validated,
  revocations are unioned exactly like the old boot path (legacy revocations
  plus non-expired `revoked_jtis` mapped to kind `jti`; legacy `token` entries
  mapped to `credential`), the snapshot is written atomically, and only then
  are the old files renamed to `policy.json.bak` / `revocations.json.bak`. A
  corrupt or invalid snapshot, or a corrupt legacy file during migration, fails
  closed with recovery guidance; renaming happens only after the snapshot write
  succeeds.
- Revocations are add-only: bundle entries are unioned into the snapshot, and a
  later bundle that omits a previously revoked `jti` never un-revokes it.
  Re-revoking an existing `(kind, target)` keeps its original `reason` and
  `revoked_at` and only widens `expires_at`, so a revocation is never
  shortened. Stored entries that omit `expires_at` default to `now + 30 days`;
  all kinds expire and are swept on load and write; the table is capped at
  100,000 entries (a write past the cap fails closed). A corrupt snapshot or a
  legacy `scope` entry aborts startup. The bundle and durable revocations are
  both restored on startup, and bundle entries are validated before either is
  applied.
- **No TTL, no expiry, no fail-open/closed.** If the web disappears, the
  server keeps enforcing the last bundle indefinitely. `rev` is monotonic;
  repeats are rejected with `409 stale_rev`.
- The only thing evaluated against the local clock is a revocation's
  `expires_at`, so a revoked node/credential/jti cannot become valid forever
  just because the control plane is unreachable. Durable revocations
  (including bundle `revoked_jtis`) are restored on startup and remain
  rejected across restarts.
- Reconnection is a normal `POST /admin/v1/policy` with the current bundle;
  it is idempotent only in the sense that the same `rev` is rejected as stale
  — the web must send `rev + 1` for any change.

## 6. `ctl` reference client

```text
meshly-core-server ctl --socket /run/meshly/admin.sock snapshot
meshly-core-server ctl --url http://127.0.0.1:9444 audit --since 12
meshly-core-server ctl --socket ... policy apply bundle.json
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
`proto::protocol`.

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

Control-plane tags (`0x10..=0x1F`, extended by `0x20..=0x2F` in section 8):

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
| `0x20` | `CONTROL_CONFIG_EDIT` | initiator → server remote exposure-config edit request (section 8) |
| `0x21` | `CONTROL_CONFIG_EDIT_REQUEST` | server → target forwarded edit request (section 8) |
| `0x22` | `CONTROL_CONFIG_EDIT_RESPONSE` | target → server edit response on the forwarded bi-stream (section 8) |
| `0x23` | `CONTROL_CONFIG_EDIT_RESULT` | server → initiator edit result on the request bi-stream (section 8) |
| `0x24` | `CONTROL_CONFIG_EDIT_STATE` | target → server editable/revision advertisement (section 8) |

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
`proto::alpn::validate_service_name`; the only place the `meshly-core/` bytes
are constructed is `crates/proto/src/alpn.rs`. Everything else calls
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
`proto::handshake::server_handshake` implements both paths and all three
provider handlers (`expose`, `static_http`, `ssh`) call it; the consumer half is
`proto::handshake::client_hmac_handshake` and the server's own relay leg is
`proto::handshake::relay_open_handshake`. One module owns the frame order, so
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
`crates/proto/src/protocol.rs` for the full list and
[`policy-and-licensing.md`](policy-and-licensing.md) for which gate produces
which.

## 8. Remote exposure-config editing (`config-edit`, G4)

This section is normative for the cross-repo contract in
`tests/contracts/config-edit.json`, which is byte-identical in `meshly-core`,
the umbrella and `meshly-desktop`. Where the two disagree, the contract fixture
wins and both copies MUST be corrected in the same change.

**Scope (G1 unchanged, G4).** A same-account device may add, update or delete
rows in exactly three exposure tables: local TCP expose services
(`expose-services` / `[[expose]]`), static folders (`static-folders` /
`[[static]]`), and SSH servers (`ssh-servers` / `[[ssh]]`). It MUST NOT touch
`consume`, `ssh_forward`, identity or keys, server selection, updater,
telemetry, store paths or any other store key. Exposure remains unbound to
groups: this permission only decides who may edit the target's configuration,
not who may access an exposed service. The target owns `shared_secret`, public
`uuid` and legacy group fields; the payload never carries them.

### 8.1 Capability negotiation and peer advertisement

The protocol capability string is `"config-edit"`
(`CAPABILITY_CONFIG_EDIT`). Negotiation follows the existing optional-capability
convention:

- **Server capability.** A server that implements forwarding MUST include
  `"config-edit"` in `HelloOk.capabilities` (alongside `"discover"` when
  present). When the string is absent, a client MUST treat the server as
  incapable and MUST NOT send `ConfigEdit` or `ConfigEditState`. An old server
  has no decode arm for the new tags: `Frame::decode` returns `UnknownTag`, the
  control read loop fails and closes the session. The `HelloOk` gate is the
  only thing that prevents an old server from being disconnected by a new
  client.
- **Client target capability.** A client that can act as a target (it installs
  a `ConfigEditRequest` handler) MUST include `"config-edit"` in
  `Hello.capabilities`. A node that only initiates edits MAY omit it. A target
  that omits it MUST NOT receive forwarded requests; the server MUST answer
  `capability_unsupported`. Old servers ignore unknown entries in the existing
  `Hello.capabilities` list.
- **Peer advertisement.** `DiscoverOk.peers[]` (`PeerInfo`) gains two optional
  fields:

  ```json
  {
    "node_id": "<64 lowercase hex>",
    "label": "laptop",
    "services": [],
    "config_editable": true,
    "config_revision": 7
  }
  ```

  - `config_editable` (`bool`, default `false`, omitted when `false`): true only
    when the target session advertised `"config-edit"` in `Hello`, the server
    advertises `"config-edit"`, the session is an authenticated account-group
    (`u1:`) session, and the target's latest `ConfigEditState` reported
    `editable: true`. It MUST be false or omitted for every manual (`g1:` or
    legacy) and unauthenticated session.
  - `config_revision` (`u64`, optional, omitted when `config_editable` is not
    true): the target's last reported exposure revision. It is advisory; the
    target's check against `base_revision` is authoritative.
  - Old clients ignore the unknown `PeerInfo` fields and treat absence as
    `config_editable = false`, `config_revision = null`. New clients MUST treat
    a response from an old server the same way. Neither field changes the bytes
    of a peer entry that is not editable (`serde` default + skip when false /
    `None`).
- **Target state update.** The target reports its switch and revision with a
  new `ConfigEditState` frame on a target-opened bi-stream:

  ```json
  {"editable": true, "revision": 7}
  ```

  The server updates the stored advertisement for that live session and closes
  the stream without a response frame. The target MUST send it: after a
  successful `Hello`/`HelloOk` handshake when the server advertises
  `"config-edit"`, whenever the local opt-in switch changes, whenever the
  exposure revision changes (local or remote edit), and after every reconnect.
  The server MUST ignore it (and MUST NOT advertise editable) for sessions that
  are not authenticated account-group sessions, and MUST clear the state when
  the session ends. A server-side bookkeeping update from an applied
  `ConfigEditResponse` (`new_revision`) is required as well, so the advertised
  revision cannot lag a successful edit.

The opt-in switch is local to the target, defaults to **off**, and is stored as
`config-edit.allow_same_account_edits` in the desktop document. When it is off
the target MUST NOT report `editable: true`, the server MUST reject requests
with `disabled` without forwarding, and the target MUST re-check and reject
with `disabled` if a request still arrives.

### 8.2 Tags and wire frames

The new frames occupy the next control-plane block `0x20..=0x24` (the control
range is extended to `0x20..=0x2F`; `0x25..=0x2F` remain reserved). The exact
constants implementation MUST add to `proto::protocol` are:

| Tag | Constant | Direction | Bi-stream |
| --- | --- | --- | --- |
| `0x20` | `CONTROL_CONFIG_EDIT` | initiator → server | initiator-opened; result returns on it |
| `0x21` | `CONTROL_CONFIG_EDIT_REQUEST` | server → target | server-opened; response returns on it |
| `0x22` | `CONTROL_CONFIG_EDIT_RESPONSE` | target → server | same stream as `ConfigEditRequest` |
| `0x23` | `CONTROL_CONFIG_EDIT_RESULT` | server → initiator | same stream as `ConfigEdit` |
| `0x24` | `CONTROL_CONFIG_EDIT_STATE` | target → server | target-opened; no response frame |

All five payloads are UTF-8 JSON, like `Discover`/`DiscoverOk`, and are subject
to the existing framing (`tag: u8`, `len: u16 LE`, `MAX_FRAME_PAYLOAD = 32768`).
Every frame struct follows existing serde conventions: field names are
snake_case, missing optional fields use `#[serde(default)]`, and unknown outer
fields are ignored for forward compatibility. The nested edit `payload` is the
exception: its schema is closed (`deny_unknown_fields` semantics) and MUST be
validated strictly by the target. `node_id` values are canonical 64-character
lowercase hex. `request_id` is a string matching
`^[A-Za-z0-9_-]{1,64}$`, generated by the initiator and copied unchanged across
all four request/result frames.

Exact payload JSON shapes:

```json
// ConfigEdit (0x20), initiator -> server
{
  "target_node_id": "<64 lowercase hex>",
  "request_id": "<request id>",
  "base_revision": 7,
  "payload": {
    "schemaVersion": 1,
    "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
  }
}

// ConfigEditRequest (0x21), server -> target
{
  "from_node_id": "<64 lowercase hex>",
  "request_id": "<request id>",
  "base_revision": 7,
  "payload": {
    "schemaVersion": 1,
    "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
  }
}

// ConfigEditResponse (0x22), target -> server
{"request_id": "<request id>", "ok": true, "new_revision": 8}
{"request_id": "<request id>", "ok": false,
 "error": {"kind": "stale_revision", "message": "...", "current_revision": 7}}

// ConfigEditResult (0x23), server -> initiator (identical shape)
{"request_id": "<request id>", "ok": true, "new_revision": 8}
{"request_id": "<request id>", "ok": false,
 "error": {"kind": "not_authorized", "message": "..."}}

// ConfigEditState (0x24), target -> server
{"editable": true, "revision": 7}
```

`base_revision` MUST be present in both `ConfigEdit` and `ConfigEditRequest`.
The server sets `from_node_id` from the initiator's authenticated connection
identity (`Connection::remote_id()`); it MUST NOT copy a client-supplied value,
and there is no `from_node_id` field in `ConfigEdit`. On `ok: true`,
`new_revision` MUST be present and `error` MUST be absent; on `ok: false`,
`error` MUST be present and `new_revision` MUST be absent. `error.message` is
optional, at most 256 bytes, and MUST NOT contain secrets, uuids or the payload.
`error.current_revision` is present if and only if `kind == "stale_revision"`.

### 8.3 Edit payload and table allowlists

The edit payload is a closed JSON object:

```json
{
  "schemaVersion": 1,
  "ops": [
    {
      "op": "upsert",
      "table": "expose",
      "row": {"name": "web", "local_addr": "127.0.0.1:8080", "enabled": true}
    },
    {"op": "delete", "table": "ssh", "name": "old-ssh"}
  ]
}
```

- `schemaVersion` MUST be `1`; `ops` MUST have 1..=64 items; the compact UTF-8
  JSON size of `payload` MUST be <= 16384 bytes; each resulting table MUST have
  <= 256 rows. Larger inputs are `too_large`.
- Every object is closed: unknown fields at payload, op or row level are
  `invalid_payload`. `op` is exactly `"upsert"` or `"delete"`; `table` is
  exactly `"expose"`, `"static"` or `"ssh"`.
- `upsert.row` carries ONLY the editable fields below; `name` is required in
  every row and is the row identity within its table. `delete` carries only
  `op`, `table` and `name`.

| Table | Store key | Editable fields | Preserved on update | Generated on add |
| --- | --- | --- | --- | --- |
| `expose` | `expose-services` | `name`, `local_addr`, `enabled` | `shared_secret`, `uuid`, legacy `groups` | local `shared_secret`, `uuid = null` |
| `static` | `static-folders` | `name`, `root_dir`, `allow_directory_listing` | `shared_secret`, `uuid`, legacy `groups` | local `shared_secret`, `uuid = null` |
| `ssh` | `ssh-servers` | `name`, `local_addr`, `user` (optional), `keepalive_secs` (optional), `enabled` | `shared_secret`, legacy `groups` | local `shared_secret` |

Field rules (authoritative copy in the contract fixture):

- `name`: 1..=32 chars, `[a-z0-9-]`, no leading/trailing dash, no `--`, not
  reserved — exactly `proto::alpn::validate_service_name` and
  `tests/contracts/service-names.json`. Names are unique across all three
  tables; a cross-table collision from an upsert is `invalid_config`.
- `local_addr`: string that parses as an IP `SocketAddr` with port `1..=65535`.
- `enabled`: boolean (expose and ssh only; `static` has no enabled field and
  MUST reject one).
- `root_dir` (static): 1..=4096 byte absolute normalized UTF-8 path with no NUL
  or control characters. The target resolves it on its own filesystem and it
  MUST exist and be a directory. It MUST NOT equal, be inside, or be an
  ancestor of the desktop config directory or the meshly-core identity/state
  directory, including via symlink resolution. It is target-local semantics; the initiator sends the path
  string, never directory contents.
- `user` (ssh): optional; when present non-empty, at most 64 chars, no
  whitespace or control characters.
- `keepalive_secs` (ssh): optional integer `0..=3600` (`0` means unset).

Forbidden everywhere in the payload: `shared_secret`, `uuid`, `public_uuid`,
`groups`, `group_token`, `scope_key`, `auth_token`, identity/private-key fields,
`consume`, `ssh_forward`, server/updater/telemetry settings, and any store key
other than the three table row objects above. A forbidden or unknown field MUST
be rejected as `invalid_payload`; it MUST NOT be silently ignored.

Op semantics: ops are applied in order to one working copy of the three tables.
`upsert` matches an existing row by `(table, name)` and replaces only its
editable fields, preserving the existing `shared_secret`, `uuid` and legacy
`groups`. A new `(table, name)` adds a row with a fresh locally generated
32-lowercase-hex `shared_secret` and `uuid = null` (never publicly published by
a remote edit). `delete` removes an existing row by `(table, name)`; deleting a
missing row is `invalid_config`. Renames are not supported: delete + upsert is
an add of a new row with a new secret. After applying all ops to the working
copy, the target validates the entire resulting three-table configuration
(including the engine's local validation) before anything is persisted.

### 8.4 Responsibility split

**Initiator (client).** MUST only send `ConfigEdit` when `HelloOk.capabilities`
contains `"config-edit"` and it has a live authenticated account-group session;
MUST only target a peer whose `Discover` entry has `config_editable == true`
(and an authenticated same-account session); MUST generate a fresh `request_id`;
MUST read `base_revision` from the latest known target revision (refreshing
`Discover` after `stale_revision`); MUST NOT put secrets, uuids or forbidden
fields in the payload; MUST tolerate all result errors and MUST NOT
blind-retry `not_authorized`, `disabled`, `capability_unsupported`,
`invalid_payload`, `invalid_config` or `too_large`.

**Server.** MUST check, in order: capability enabled (else `ControlError` code
`7`); outer frame fields (`request_id` shape, canonical `target_node_id`,
`base_revision` integer, `payload` is a JSON object); payload compact size
(too large -> `too_large`); initiator session is an authenticated
verified-entitlement session in an account group `u1:` (else `not_authorized`);
target `target_node_id` has a live session in the SAME account group (missing
or other group -> `target_offline`; do not distinguish nonexistent from
offline); target advertised `"config-edit"` in `Hello` (else
`capability_unsupported`); target's latest `ConfigEditState` says
`editable: true` (else `disabled`); per-session rate limit (default 10 requests
per 60 s, else `rate_limited`); then open a bi-stream to the target and forward
`ConfigEditRequest` with `from_node_id` set from the connection identity and
`base_revision`/`payload` copied. The server waits for `ConfigEditResponse` on
that stream with a bounded timeout (default 15 s); absence, transport failure or
timeout is `target_offline`. It then writes `ConfigEditResult` on the
initiator's stream and, on `ok: true`, updates the target session's advertised
revision.

The server MUST NOT parse or inspect `payload` semantics (ops, tables, rows,
fields), MUST NOT store or queue configuration or edits, MUST NOT forward to a
target in another group or to an unauthenticated/manual-group session, and MUST
NOT trust any client-supplied `from_node_id` (that field exists only on the
server-to-target frame). When the target is offline it MUST return
`target_offline` immediately; there is no queue and no control-plane copy.

**Target (core client hook + desktop handler).** MUST re-check the local opt-in
switch (off -> `disabled`); MUST require that the request arrived on a
server-opened bi-stream of its own authenticated control session (there is no
other entry point); MUST check `base_revision` equals its current exposure
revision (mismatch -> `stale_revision` with `current_revision`); MUST parse the
closed payload schema, enforce op/row limits and allowlists, reject forbidden
fields with `invalid_payload`, apply ops to a working copy, validate the whole
resulting three-table configuration (name uniqueness, addresses, keepalive,
static path, preserved uuids/secrets, generated secrets for added rows), and
reject failures as `invalid_config`. Only then may it persist atomically and
apply to the engine. It MUST process at most one remote edit at a time, MUST
return `new_revision` only after both persistence and engine application
succeed, and MUST return `persist_failed` or `internal_error` with nothing
persisted or applied if any step fails. On success the revision is
`base_revision + 1` (checked addition).

### 8.5 Sequences

Success:

```text
initiator                         server                              target
    | Hello(auth_token) ------------> |                                    |
    | <-------------- HelloOk(capabilities=["discover","config-edit"], authenticated=true)
    |                               | <--- Hello(capabilities=["config-edit"]) ---|
    |                               | <--- ConfigEditState(editable=true, rev=7) --|
    | Discover -------------------> |                                    |
    | <--- DiscoverOk(peer: config_editable=true, config_revision=7) ----|
    | ConfigEdit(target, req, base=7, payload) ==> |                    |
    |                               | check auth/group/online/cap/switch/size/rate
    |                               | --- ConfigEditRequest(from, req, base=7, payload) --> |
    |                               |                                    | validate switch+rev+schema
    |                               |                                    | validate whole tables
    |                               |                                    | store commit (rev 8 + audit)
    |                               |                                    | engine Apply(Services)
    |                               | <--- ConfigEditResponse(req, ok=true, new_revision=8) --|
    | <== ConfigEditResult(req, ok=true, new_revision=8)           |
```

Denial (server-side or target-side; no payload execution on server):

```text
initiator                         server                              target
    | ConfigEdit(...) -------------> | auth/group/online/cap/switch/size/rate fails
    | <--- ConfigEditResult(ok=false, error={kind:not_authorized|target_offline|
    |      capability_unsupported|disabled|rate_limited|too_large|invalid_payload})
    |
    | (target-side denial after forwarding:)
    |                               | --- ConfigEditRequest ------------> | switch off or schema invalid
    |                               | <--- ConfigEditResponse(ok=false, error={kind:disabled|invalid_payload|...})
    | <--- ConfigEditResult(ok=false, error=same)                  |
```

Conflict (stale revision, no last-write-wins, no merge):

```text
initiator                         server                              target (revision 8, initiator thinks 7)
    | ConfigEdit(target, req, base=7, payload) ==> |                    |
    |                               | --- ConfigEditRequest(base=7) ----> |
    |                               |                                    | base_revision != 8 -> reject
    |                               | <--- ConfigEditResponse(ok=false, error={kind:stale_revision, current_revision=8})
    | <--- ConfigEditResult(ok=false, error=same)                  |
    | refresh Discover / read config_revision=8, reapply intent, retry with base=8
```

Offline (no queue):

```text
initiator                         server                              target (no live session)
    | ConfigEdit(target, req, base=7, payload) ==> |                    |
    |                               | target not in account-group sessions -> target_offline (no storage, no queue)
    | <--- ConfigEditResult(ok=false, error={kind:target_offline})      |
```

Timeout/lost response: if the target applied an edit but its response or the
server's result is lost, the initiator observes `target_offline` or a transport
error. Retrying with the old `base_revision` yields `stale_revision` with the
new revision; the initiator MUST refresh and MUST NOT assume the retry applies
twice.

### 8.6 Error mapping and retryability

Semantic failures after a request has been accepted for forwarding are carried
as `ConfigEditResult.error.kind` (and `ConfigEditResponse.error.kind` on the
target hop):

| Kind | Produced by | Retryable | Notes |
| --- | --- | --- | --- |
| `not_authorized` | server | no | not both verified-entitlement same-account (`u1:`) sessions; manual `g1:`, anonymous, revoked/expired, cross-account |
| `target_offline` | server | yes | target absent from the same account group, or forward failed/timed out; no queue |
| `capability_unsupported` | server/target | no | target did not advertise `"config-edit"` or has no handler |
| `disabled` | server/target | no | target opt-in switch is off; target re-checks |
| `stale_revision` | target | yes, after refresh | carries `current_revision`; nothing applied |
| `invalid_payload` | server/target | no | malformed outer fields, non-object payload, unknown/forbidden fields, bad op/row schema |
| `invalid_config` | target | no | whole-table local validation failed or delete of a missing row |
| `too_large` | server/target | no | payload > 16384 bytes, ops > 64, or a table > 256 rows |
| `persist_failed` | target | yes | atomic store/keychain commit or engine activation failed; nothing kept |
| `rate_limited` | server | yes | per-session request rate limit exceeded |
| `internal_error` | target | yes | unexpected local failure; nothing kept |

Frame-level behavior: if the server receives a `ConfigEdit` frame while its
`"config-edit"` capability is not enabled, it MUST reply with
`CONTROL_ERROR` code `7` (`CONTROL_ERR_CAPABILITY_DENIED`) on that bi-stream and
close it; a client maps this to `capability_unsupported`. A malformed or
oversized frame (bad JSON, trailing bytes, length over `MAX_FRAME_PAYLOAD`) is
a transport protocol error under the existing rule (`FrameError`) and closes
the reading session/stream; it is never partially applied. A well-formed outer
frame whose `request_id` is missing or fails the pattern, or whose payload is
not an object / exceeds the payload limit, is rejected with `ConfigEditResult`
`invalid_payload`/`too_large` when a valid `request_id` is available;
otherwise the bi-stream is closed without mutating state. A malformed flag or
field inside a nested payload that decodes as JSON is `invalid_payload` from
the target.

### 8.7 Concurrency, atomicity and revision

The target persists one monotonic `u64` exposure revision
(`config-edit.revision`, initial `0`) together with the three tables in the
single settings document. Every committed change to those three tables — local
UI edit or remote edit — MUST increment it by exactly `1` (checked; overflow
rejects the change). Unrelated settings changes MUST NOT bump it. The initiator
sends its last observed revision as `base_revision`; the target compares it to
the current revision and rejects a mismatch with `stale_revision` and the
current value. There is no last-write-wins and no merge.

The target serializes remote edit requests: at most one remote edit is in
progress at a time. If a local edit changes the revision while a remote edit is
between validation and commit, the commit MUST re-check `base_revision` and
fail with `stale_revision` without persisting. The commit order is: validate
the whole resulting configuration (including a local engine validation without
tearing down the running engine) -> write any newly generated keychain secrets
-> atomically write the settings document (temp file + fsync + rename +
parent-directory fsync, `0600`) containing the new tables, incremented revision
and audit entry -> activate the prevalidated configuration in the engine. On
any failure before the atomic document write, newly written secrets MUST be
rolled back and nothing is persisted or applied. If engine activation fails
after the document write, the prior document and secrets MUST be restored and
the engine kept on the prior configuration; the response is `invalid_config`
or `persist_failed` with nothing kept. Deleted-row keychain cleanup runs best
effort after the document commit; a cleanup failure never leaves an unreferenced
secret in the document.

### 8.8 Audit and logging

Every applied remote edit MUST write a local audit entry in the same atomic
document commit (bounded ring of the last 256 entries under
`config-edit-audit`):

```json
{
  "at_ms": 1700000000000,
  "actor_node_id": "<64 lowercase hex>",
  "request_id": "<request id>",
  "added": 1,
  "updated": 0,
  "deleted": 1,
  "tables": ["expose", "ssh"],
  "new_revision": 8
}
```

Audit entries, protocol error messages and logs MUST NOT contain any
`shared_secret`, public `uuid`, entitlement token, private key, full payload or
static directory contents. Server and client logs use `request_id`, shortened
node IDs, table/op counts, revision values and the error kind only. `Debug`
implementations for frames MUST redact `payload` or print only metadata, the
same rule the existing `Hello`/secret types follow.

### 8.9 Backward compatibility

- Old servers: no new tags decode (`UnknownTag` closes the session). New clients
  therefore MUST gate every config-edit frame on `HelloOk.capabilities`
  containing `"config-edit"`; no new frame is sent to an old server. Old
  servers omit `PeerInfo` config-edit fields; new clients show no editable
  peers.
- Old clients: they ignore the extra `"config-edit"` string in
  `HelloOk.capabilities` and the extra `PeerInfo` fields (no
  `deny_unknown_fields`), never send new tags, and never receive
  `ConfigEditRequest` (the server sends it only to sessions that advertised
  `"config-edit"`).
- New server + old target: target lacks `"config-edit"` in `Hello`, so the
  server returns `capability_unsupported` and never opens a stream to it.
- New server + new client that only initiates: the client need not advertise
  `"config-edit"`; it can still send `ConfigEdit` when the server advertises
  the capability and the target peer is editable.
- All new optional fields on existing frames (`PeerInfo.config_editable`,
  `PeerInfo.config_revision`) MUST use serde defaults and omit-when-default so
  bytes for old/uneditable peers are unchanged.
