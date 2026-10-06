# CLAUDE.md — meshly-core

Guidance for Claude (or any agent) working in this repo.

## Production URL

`https://meshly.example` is the canonical public Worker domain. The
`meshly-client` desktop app (Tauri 2 + React, a sibling repo at
`../meshly-client/`) defaults to it via `VITE_MESHLY_WEB_URL`. Don't
point docs or examples at a different domain unless you're explicitly
describing a self-hosted install.

## What this project is

A P2P frp-like tunnel tool written in Rust, built on top of
[Iroh](https://github.com/n0-computer/iroh) for QUIC + NAT traversal.

Three binaries from a Cargo workspace:
- `meshly-core-server` — control plane (registry) + data-plane relay fallback.
- `meshly-core-client` — single binary with two modes (`[[expose]]` and
  `[[consume]]`) that can coexist in one process.
- `meshly-core-client id` — print or generate the local Iroh NodeID.

## Workspace layout

```
meshly-core/
├── Cargo.toml                  # [workspace] + [workspace.dependencies]
├── crates/
│   ├── common/                 # shared library (no main)
│   │   └── src/
│   │       ├── lib.rs          # module aggregator + re-exports
│   │       ├── identity.rs     # SecretKey load/generate (chmod 0600 on Unix)
│   │       ├── alpn.rs         # ALPN byte constants + service_name validation
│   │       ├── protocol.rs     # frame types (tag+len+payload), HMAC-SHA256 proof
│   │       ├── tunnel.rs       # bridge() + BiStream wrapper (AsyncRead+AsyncWrite)
│   │       └── config.rs       # serde RootConfig + validate()
│   ├── server/                 # meshly-core-server
│   │   └── src/
│   │       ├── main.rs         # CLI + Endpoint bind + Router + heartbeat sweep
│   │       ├── registry.rs     # ServerState / Group / Session / ServiceRecord
│   │       ├── control.rs      # meshly-core/control ProtocolHandler
│   │       └── relay.rs        # meshly-core/data ProtocolHandler (dumb byte relay)
│   ├── client/                 # meshly-core-client
│   │   └── src/
│   │       ├── main.rs         # CLI (`run` + `id` subcommands) + dual expose/consume setup
│   │       ├── expose.rs       # register + ProtocolHandler per service + ControlResponseHandler
│   │       ├── handshake.rs    # shared data-plane HMAC handshake (server half)
│   │       ├── ssh.rs          # [[ssh]] SshHandler + ssh connect-hint rendering
│   │       ├── consume.rs      # subscribe + local TCP listener + dial-with-fallback
│   │       └── static_http.rs  # [[static]] HTTP/1.1 file server
└── examples/                   # sample TOML configs (server, client-A, client-B, client-ssh, …)
```

## Build and test

```bash
cargo build --workspace              # debug
cargo build --release --workspace    # release
cargo test  --workspace              # run all unit tests
cargo clippy --workspace -- -D warnings   # lint
```

Pre-built release binaries in `target/release/`:
- `meshly-core-server.exe` / `meshly-core-server`
- `meshly-core-client.exe` / `meshly-core-client` (with `id` subcommand)

## Architecture in 60 seconds

```
                 ┌─────────────────────────────┐
                 │   Server (meshly-core-server)     │
                 │  - control plane registry   │
                 │  - data plane relay         │
                 │  ALPN: meshly-core/control        │
                 │        meshly-core/data           │
                 └──────────┬──────────────────┘
                            │ register / subscribe
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
       ┌──────────┐   ┌──────────┐   ┌──────────┐
       │ Client A │   │ Client B │   │ Client C │
       │ expose[] │   │ expose[] │   │ consume[]│
       │ consume[]│   │          │   │          │
       └────┬─────┘   └────┬─────┘   └────┬─────┘
            │  meshly-core/<svc> (direct P2P)   │
            └─────────────────────────────┘
```

- **Direct path**: Consumer dials Provider on ALPN `meshly-core/<service>`,
  runs an HMAC nonce handshake on the first bi-stream, then bridges
  raw bytes between a local TCP listener and the QUIC stream.
- **Relay path**: Consumer dials Server on ALPN `meshly-core/data`, sends
  `DataOpen { target_service, target_provider }`, Server dials
  Provider on `meshly-core/<service>` and `copy_bidirectional`s between
  the two bi-streams.
- **Service discovery**: Client → Server (Hello + Subscribe) →
  Server replies with provider's NodeID.

## Key conventions

### Protocol framing
All framed messages use `[tag: u8][len: u16 LE][payload]` with
`MAX_FRAME_PAYLOAD = 32 KiB`. After `AuthOk` on the data plane,
streams carry raw bytes (no framing).

Tag ranges:
- `0x01..=0x0F` — data plane auth (AuthNonce / AuthProof / AuthOk / AuthErr)
- `0x05`        — DataOpen (relay handshake)
- `0x10..=0x1F` — control plane (Hello / HelloOk / Register /
                  RegisterOk / Subscribe / SubscribeOk / Heartbeat / Error)

### ALPN scheme
- `meshly-core/control` — control plane (client → server)
- `meshly-core/data` — relay (client → server)
- `meshly-core/<svc>` — direct P2P data (client ↔ client); `<svc>` must
  match `[a-z0-9-]{1,32}` and not be in the reserved list
  (`control`, `data`, `status`, `reload`, `admin`, `metrics`, `ping`).

### HMAC proof
`HMAC_SHA256(key=shared_secret, msg=service_name || nonce)`.
Always service-bound so a proof for service A can't be replayed
against service B. Comparison is constant-time via `subtle::ConstantTimeEq`.

### One Iroh connection per service
Each `[[expose]]` gets one `Router::accept(meshly-core/<name>, handler)`.
Each `[[consume]]` lazily dials one connection to the provider
on that ALPN. Reconnect logic in `client::consume::acquire_or_dial`.

### Service kinds and the shared name namespace
Five client-side tables declare services. They differ only in *what
they mean to humans and UIs* — the wire protocol is identical for all
of them (ALPN `meshly-core/<name>`, HMAC handshake, raw byte bridge):

| Table          | Side     | Handler / path                          |
| -------------- | -------- | --------------------------------------- |
| `[[expose]]`   | provider | `expose::ExposeHandler`                 |
| `[[static]]`   | provider | `static_http::StaticHandler` (HTTP/1.1) |
| `[[ssh]]`      | provider | `ssh::SshHandler`                       |
| `[[consume]]`  | consumer | `consume::ConsumeState` (kind `"tcp"`)  |
| `[[ssh_forward]]` | consumer | `consume::ConsumeState` (kind `"ssh"`) |

Consequences to keep in mind:

- **All five share one name namespace.** Two tables may not declare the
  same name: both would register the same ALPN, and a `[[consume]]`
  naming a service this client also publishes would resolve
  ambiguously. `validate_client` enforces this in one pass.
- **`kind` is never sent on the wire.** `expose::register_with_server`
  takes a flat `&[String]` of names; the control plane has no notion of
  kind. Kind is local metadata, surfaced in `--status` under
  `runtime.consumers.<name>.kind`.
- The consumer side is deliberately kind-agnostic: an `[[ssh_forward]]`
  entry and a `[[consume]]` entry build the *same* `ConsumeState`. Don't
  fork the dial/bridge path for SSH — that would duplicate the relay
  fallback and the provider-cache invalidation.
- `[[ssh_forward]].local_bind` may use port `0` (ephemeral). The
  resolved address is written to `runtime.consumers.<name>.local_addr`
  because the config itself names no port.
- The server-side HMAC handshake lives in `client::handshake`.
  `expose.rs` and `static_http.rs` still inline their own copies;
  `ssh.rs` uses the helper. If you touch the handshake, prefer
  migrating the other two.

## Iroh 1.0 API notes (notable quirks)

- `Endpoint::builder(presets::N0).secret_key(k).bind().await?` —
  builder takes a `Preset`, not zero args.
- `SecretKey::generate()` — no arguments (returns a new key from OsRng).
- `SecretKey::to_bytes() -> [u8; 32]` /
  `SecretKey::from_bytes(&[u8; 32]) -> Self`.
- `Endpoint::connect(addr, &alpn) -> Connection`.
- `Connection::open_bi() -> (SendStream, RecvStream)` and
  `accept_bi()` symmetrically.
- `SendStream` / `RecvStream` live at `iroh::endpoint::{SendStream, RecvStream}`.
  They implement `AsyncWrite` / `AsyncRead` respectively but **not**
  both — use the `BiStream` wrapper in `common::tunnel` when you need
  a value satisfying `AsyncRead + AsyncWrite` (e.g. for `bridge()`).
- `ProtocolHandler::accept` returns `Result<(), AcceptError>`,
  where `AcceptError::from_err<T: std::error::Error>(t)` is what you
  want. **`anyhow::Error` does NOT implement `std::error::Error`**;
  use `AcceptError::from_boxed(e.into())` via
  `let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();`.
- `EndpointId = PublicKey` (type alias). Display already returns
  the canonical z-base32 string; `FromStr` parses it.
- `iroh` crate re-exports `Connection`, `SendStream`, `RecvStream`
  via `iroh::endpoint::*`. `Endpoint` itself is at `iroh::Endpoint`.

## Configuration file gotchas

- The TOML schema lives in `common::config::RootConfig`. Top-level
  client fields (`server_node_id`, `group_token`, `[[expose]]`,
  `[[static]]`, `[[ssh]]`, `[[consume]]`, `[[ssh_forward]]`) sit
  **outside** `[common]`. `[common.identity_path]` and
  `[common.logging]` are nested.
- TOML table scope: any key after `[common.logging]` belongs to
  `common.logging` until another table header. Always put the
  top-level keys **before** `[common.*]`, or use an explicit
  `[common]` block to reset scope.
- `service_name` must satisfy `validate_service_name` in `common::alpn`
  (lowercase, digits, hyphens; 1..=32 chars; no leading/trailing
  hyphen; no `--`; not reserved).
- `keepalive_secs` is `Option<u64>` where absent **and** `0` both mean
  "no override, keep iroh's default". There is no "disabled" spelling:
  iroh 1.0's `keep_alive_interval(Duration)` always stores `Some(..)`,
  and quinn reads `Some(ZERO)` as a zero-second interval — a busy loop.
  `transport_config_for` filters `0` out for exactly this reason; keep
  that guard if you touch it.

## Known issues (Windows + iroh 1.0.0 + public DERP)

From the v1 end-to-end smoke test — see README "Known issues":

1. **QUIC multipath bug**: `PATH_CIDS_BLOCKED next sequence number
   larger than in local state` when direct P2P streams open during
   relay migration. Falls back to relay. Likely upstream; track
   iroh releases.
2. **Heartbeat sweep is aggressive**: provider sessions expire when
   the relay rotates and the connection drops. Set
   `heartbeat.timeout_secs ≥ 600` for testing.
3. **Client doesn't ping**: *(Fixed: client now has a 60s Heartbeat
   writer; see `crates/client/src/main.rs:CLIENT_HEARTBEAT_INTERVAL`.)*
   Previously the client registered once and parked the control
   connection.
4. **Same-identity collision**: server and clients share the default
   `<config_dir>/meshly-core/identity.key` if `[common].identity_path` is
   unset. Always set distinct identity paths per process.

## Common tasks

### Add a new protocol frame
1. Add the tag constant in `common/src/protocol.rs`.
2. Add a variant to the `Frame` enum.
3. Implement encode in `encode_payload` and decode in `decode`.
4. Update `lib.rs` re-exports if callers need the type.

### Add a new ALPN
1. Define the constant in `common/src/alpn.rs` and a helper if needed.
2. Register in the `Router::builder(...).accept(alpn, handler)`
   call in `server/src/main.rs` and/or `client/src/main.rs`.
3. Implement a `ProtocolHandler` struct (Debug + Clone + Send + Sync).

### Debug "service not found" on the server
Check in order:
- Did the provider client's control session expire? Look for
  `session expired (no heartbeat)` and `garbage-collected service`
  in the server log.
- Does the consumer's `subscribe` reach the same group as the
  provider's `register`? Both must present the same `group_token`.
- Is the consumer's `server_node_id` the server's actual NodeID?
  Re-run `meshly-core-client id` on the server host.

## Plan file

The active v1 hardening roadmap lives at
`~/.claude/plans/linear-sniffing-blanket.md`. Update it only when
restructuring scope; in-flight tasks are tracked via TaskCreate /
TaskUpdate instead.