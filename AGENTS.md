# AGENTS.md — meshly-core

Guide for agents working in this repo (a git submodule of the meshly
umbrella; history lives in `wms-why/meshly-core`). Rust workspace on
[Iroh](https://github.com/n0-computer/iroh) for QUIC + NAT traversal:
one control plane, a direct P2P data path, and a relay fallback.

## Production URL

`https://meshly.example` is the canonical public Worker domain. The desktop
app (`meshly-client`, checked out next to this one in the umbrella)
defaults to it via `VITE_MESHLY_WEB_URL`. Don't point docs or examples
elsewhere unless describing a self-hosted install.

## Binaries

- `meshly-core-server` — control-plane registry + data-plane relay fallback.
- `meshly-core-client run -c <toml>` — provider and consumer in one
  process; `[[expose]]` / `[[static]]` / `[[ssh]]` vs `[[consume]]` /
  `[[ssh_forward]]` may coexist.
- `meshly-core-client id` — print or generate this host's Iroh NodeID.
- `meshly-core-client pair` — emit a pairing QR (group token +
  per-service secret) for one published service, or read one back.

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
  `ControlState` / `ControlStatus` / `ConsumerState` / `ConsumerStatus`,
  `pair::{decode, decode_image, PairingPayload, PairError}`, and
  `node_id` / `node_id_hex` / `node_id_base32` / `node_id_to_base32` /
  `load_identity` (identical output to `meshly-core-client id` and
  `id --base32`, and it persists a generated key).

## Architecture in 60 seconds

- **Direct path**: consumer dials the provider on ALPN
  `meshly-core/<service>`, runs the HMAC nonce handshake on the first
  bi-stream, then bridges raw bytes between a local TCP listener and the
  QUIC stream.
- **Relay path**: consumer dials the server on `meshly-core/data`, sends
  `DataOpen { target_service, target_provider }`; the server dials the
  provider on `meshly-core/<service>` and copies both directions.
- **Discovery**: client → server `Hello` + `Subscribe`; server replies
  with the provider's NodeID.

## Protocol framing

`[tag: u8][len: u16 LE][payload]`, `MAX_FRAME_PAYLOAD = 32 KiB`. After
`AuthOk` on the data plane, streams carry raw bytes — no framing.

Tag ranges:
- `0x01..=0x0F` — data-plane auth (AuthNonce / AuthProof / AuthOk / AuthErr)
- `0x05` — DataOpen (relay handshake)
- `0x10..=0x1F` — control plane (Hello / HelloOk / Register / RegisterOk /
  Subscribe / SubscribeOk / Heartbeat / Error)

## ALPN scheme

- `meshly-core/control` — control plane (client → server)
- `meshly-core/data` — relay (client → server)
- `meshly-core/<svc>` — direct P2P (client ↔ client). `<svc>` must match
  `[a-z0-9-]{1,32}` and not be reserved (`control`, `data`, `status`,
  `reload`, `admin`, `metrics`, `ping`).

## HMAC proof

`HMAC_SHA256(key=shared_secret, msg=service_name || nonce)` — always
service-bound, so a proof for service A cannot be replayed against
service B. Comparison is constant-time (`subtle::ConstantTimeEq`).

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
- **`kind` is never sent on the wire.** `expose::register_with_server`
  takes a flat `&[String]`; the control plane has no notion of kind. Kind
  is local metadata, surfaced in `--status` under
  `runtime.consumers.<name>.kind`.
- The consumer side is deliberately kind-agnostic: `[[ssh_forward]]` and
  `[[consume]]` build the *same* `ConsumeState`. Don't fork the
  dial/bridge path for SSH — that duplicates the relay fallback and the
  provider-cache invalidation.
- `[[ssh_forward]].local_bind` may use port `0` (ephemeral); the resolved
  address is written to `runtime.consumers.<name>.local_addr`.
- The server-side HMAC handshake lives in `client::handshake`. `ssh.rs`
  uses it; `expose.rs` and `static_http.rs` still inline their own copies
  — prefer migrating them when you touch it.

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

## Config gotchas

- The schema is `common::config::RootConfig`. Top-level client fields
  (`server_node_id`, `group_token`, `[[expose]]`, `[[static]]`,
  `[[ssh]]`, `[[consume]]`, `[[ssh_forward]]`) sit **outside** `[common]`;
  `[common.identity_path]` and `[common.logging]` are nested.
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
  authenticates every hash. `MINISIGN_PUBLIC_KEY` in `update.rs` is the baked-in
  key (`MESHLY_UPDATE_PUBKEY` overrides it, tests rely on that); the release
  workflow signs when `MINISIGN_PRIVATE_KEY` is present and emits a
  `::warning::` otherwise. With no key the updater still installs — on the
  sha256 alone — and prints a loud warning. Never make that warning quiet, and
  never make a configured key optional: a key present ⇒ a signature is
  mandatory.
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
