# Public HTTP publishing

The visitor-facing ingress: how `https://{uuid}.{base_domain}/…` reaches a
provider's service without a meshly client, and how the origin is protected in
production.

`server/src/http.rs` is the ingress; the control plane (`control.rs`) and
registry (`registry.rs`) own the bookkeeping. Deployment templates and the
topology walkthrough live in [`../deployment guide`](../deployment guide) —
this document explains the behaviour, not the install.

## Enablement

Turn it on with a `[http]` section (`base_domain`, `listen`, optional
`tls_cert` / `tls_key` / `public_scheme` / `require_client_cert` /
`client_ca_pem` / `trusted_proxy_cidrs` / `max_request_secs`).

- `public_scheme` is what `PublishOk.url` advertises and defaults to `https`
  even on a plaintext listener (the normal front-proxy setup);
  `X-Forwarded-Proto` always reflects the listener.
- Without `[http]` there is no ingress and `Publish` is answered with
  `ControlError`. A new client talking to such a server logs a warning and
  keeps every group feature working. Same for a new client on an old server
  that never sends `PublishOk`.

## Publish flow

After `Register`, the client sends `Publish { service, uuid }` for each entry
with a `uuid`.

1. The server validates the uuid (`validate_public_uuid`).
2. It checks `lookup_service(group, service) == remote` — nobody publishes
   somebody else's service.
3. It answers `PublishOk { url }`.

Re-publishing the same triple is idempotent, which is what a control reconnect
does. `Unpublish` on shutdown is best-effort; session drop GCs the endpoint
anyway.

## Admission

**Default admission is `open`.** Any connection that passes `Hello` may publish
its own services; `[[publish]]` rows are then **limits only** (`max_conns`,
`bytes_per_sec`, `idle_timeout_secs`).

`allowlist` is an **explicit opt-in** via
`[policy.publish].admission = "allowlist"` (never an implicit allow-list): only
listed uuids — and, when the row names one, that provider — may publish.
`--status` reports `unlisted_published_uuids` so an operator can see what would
drop.

## Registry invariants

- `uuid` is global (one DNS label on one base domain), so the reverse map is not
  per group.
- One service carries at most one uuid.
- `ServiceRecord.public_uuid` mirrors the map so `drop_session` and
  re-`Register` can clean it.
- `register_service` calls `validate_service_name` — do not weaken that back to
  a length check.

## Request handling

- **Strict Host**: exactly one `Host` header, origin-form request line, no
  `CONNECT`, case folded, port ignored, leftmost label must be the uuid.
  Anything else → 400. Unknown uuid → 404. Provider unreachable/refusing → 502.
  Error bodies are fixed strings and never name a service or NodeID.
- **Forwarding**: `X-Forwarded-For` (appended), `X-Forwarded-Proto` (`https`
  when TLS is on, else `http`), `X-Forwarded-Host`, `Forwarded`. The backend's
  `Host` stays the public `{uuid}.{base_domain}`.
- **No connection reuse** (one tunnel per visitor request, `Connection: close`)
  and **no `Upgrade`/WebSocket** (501). Both are deliberate v1 cuts; see the
  module docs.
- **Audit log**: source IP, first 8 uuid chars, service, status, request and
  response bytes, duration. Never the full uuid, never payload.

### Discovery on the apex domain

`Host` decides the route before the uuid is parsed:

| `Host` | Route |
| --- | --- |
| `{base_domain}` (the apex) | `GET`/`HEAD /.well-known/meshly-control.json` → the discovery document; every other path → 404; every other method → 405 + `Allow: GET, HEAD` |
| `{uuid}.{base_domain}` | the public tunnel, unchanged |
| anything else, or no `Host` | 400, and `[http].discovery = false` makes the apex answer 404 instead |

The document is built **once at startup** (`server/src/discovery.rs`) and held
in memory with its `ETag`, so the request path touches no disk: either a
generated single-entry v1 document for this server (`node_id`, `region`,
`public_addrs`, `relay_url` from `[http]`), or — with
`[http].discovery_payload_path` — an externally produced payload served **byte
for byte**, because re-serialising it would invalidate an offline Ed25519
signature over its canonical bytes. The server never holds that signing key.

The 200 carries `Content-Type: application/json; charset=utf-8`,
`Cache-Control: public, max-age=300` and `ETag: "<sha256-prefix>"`; a matching
`If-None-Match` yields a 304 with the same validators and no body. Discovery
requests pass the same per-IP token bucket as a visitor request, so the endpoint
cannot be used to amplify traffic. A client that fetches it pins the advertised
`node_id`: `PinMismatch` and `TofuMismatch` are refused, never retried with a
fresh identity (see `the connection architecture notes` §4).

### `AuthRelay` on the tunnel

The ingress opens a bi-stream to the provider on `meshly-core/<service>`
through the shared `server::pool::ProviderConnPool` (one cached connection per
provider+service when the provider advertised `"multi-stream"`, a fresh
dial per request otherwise) and writes `AuthRelay` (tag `0x07`, empty payload)
as the first frame instead of the HMAC `AuthHello`. The provider accepts it only
when:

- `conn.remote_id()` equals the configured `server_node_id`, **and**
- the service carries a `uuid`.

Otherwise it answers `AuthErr` (`AUTH_ERR_RELAY_DENIED`) and closes **that
stream**; a rejected request never closes a shared provider connection.
`[[ssh]]` never accepts `AuthRelay`. There is no meshly client, no HMAC secret,
and no group token on the visitor side.

The handshake is also where a half-open pooled connection finally fails: QUIC
stream opening is local while credits exist, so `open_bi()` can succeed on a
connection that is already gone. When the handshake fails with an I/O or
connection-lost error on a *reused* connection, the ingress invalidates that
entry and retries once on a fresh dial. An `AuthErr` is never retried — the
provider refused on purpose.

## Limits and rate limiting

- Per-IP token bucket (waiting on the bucket, never rejecting on a lock race).
- Global and per-uuid concurrent-request semaphores.
- Header-read timeout and a `[http].max_request_secs` total cap.
- `[[publish]].idle_timeout_secs` is a **body-idle** timeout.
- 100 MiB request-body cap (413).
- Per-IP buckets and per-uuid semaphores are swept (5 min cadence, 10 min idle
  TTL) with hard caps (100k IPs / 10k uuids).
- No bandwidth cap in v1 (the body is streamed through hyper, not an
  `AsyncRead`).

## Trusting the proxy

The visitor's source IP matters to the per-IP bucket, so trust is explicit.

- **`CF-Connecting-IP` is only believed in two cases.** Either the TCP peer is
  inside `[http].trusted_proxy_cidrs` (default empty = nobody), or the TLS
  handshake presented a verified client certificate (see below). Otherwise the
  peer address is used, and it is the last element appended to
  `X-Forwarded-For`; anything before it is visitor-supplied and unverified.
- Do not hardcode Cloudflare's ranges as a default — a direct client would then
  spoof a fresh IP per request and bypass the per-IP bucket.
- A trusted peer's inbound `X-Forwarded-Proto` is kept rather than overwritten
  with the listener's scheme, so a plaintext hop 2 still tells providers
  `https`.

### Origin authentication (mTLS) — preferred

`[http].require_client_cert = true` makes the TLS listener demand a client
certificate that chains to `[http].client_ca_pem` — by default the **Cloudflare
Origin Pull CA**, inlined as
`crates/server/assets/cloudflare-origin-pull-ca.pem`
(`tls::CLOUDFLARE_ORIGIN_PULL_CA_PEM`, `include_str!`; only the CA certificate
is inlined, never a key).

- Enforcement is `rustls::server::WebPkiClientVerifier` in **mandatory** mode,
  so a connection without a trusted certificate dies in the TLS handshake:
  there is no HTTP status to observe and no exemption for loopback or a
  particular IP — **do not add one**.
- `load_tls` stays the no-client-auth loader (the admin listener needs that);
  the ingress uses `load_tls_with_client_auth`.
- Requires `tls_cert` + `tls_key`; `client_ca_pem` without
  `require_client_cert` is a config error.
- A verified handshake is "edge authenticated": its `CF-Connecting-IP` is
  believed **without** any `trusted_proxy_cidrs`.
- The startup log and `--status.public_http` report
  `client_cert = "required" | "off"` and
  `client_ca = "builtin-cloudflare-aop" | "custom" | "n/a"` (never PEM content).

## Deployment topology (Caddy + Cloudflare AOP)

Production is **one mTLS hop and one plaintext loopback hop**, with no IP
allow-list and no key this project manages:

1. Cloudflare (:443 proxy) presents an Authenticated Origin Pulls certificate
   to the public **Caddy**. Cloudflare signs it; we only install the public CA.
2. Caddy calls `http://127.0.0.1:8443` **in the clear**.

meshly still trusts `CF-Connecting-IP` because the TCP peer is loopback in
`[http].trusted_proxy_cidrs = ["127.0.0.1/32", "::1/128"]`. That list names "my
own front proxy"; it is **not** an internet allow-list, and the bind on
`127.0.0.1` is what keeps meshly unreachable from the internet.

`require_client_cert` / `client_ca_pem` still exist for a deployment where
meshly terminates the public TLS itself — this one does not use them.

`deployment script` is the only supported deployment path (cross-build →
one `ssh … tar` upload → on-host CF CA + rendered `server.toml`, systemd, Caddy
site, then a plaintext self-check). See [`../deployment guide`](../deployment guide)
for the topology, the templates it installs, and the checks it cannot do for
you.

The production host `203.0.113.10` uses SSH port **22**; pass
`--port 22` to `deploy-server.sh` (see the deploy README).
