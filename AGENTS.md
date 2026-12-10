# AGENTS.md — meshly-core

Rust workspace on [iroh](https://github.com/n0-computer/iroh) for QUIC + NAT
traversal: one control plane, a direct P2P data path, a relay fallback, and a
public HTTP ingress. A git submodule of the meshly umbrella; history lives in
`wms-why/meshly-core`. **This file holds only rules and traps** — architecture,
protocol and feature reference live in `docs/` (index at the bottom).

Production domain: **`https://meshly.link`** (canonical public Worker). The
desktop app defaults to it via `VITE_MESHLY_WEB_URL`; don't point docs or
examples elsewhere unless describing a self-hosted install.

## Commands

```bash
cargo build --workspace
cargo test  --workspace
cargo clippy --workspace --all-targets -- -D warnings
./scripts/check-arch.sh            # R1-R3 gates (CI runs this first)
```

CI (`.github/workflows/ci.yml`) runs `check-arch.sh`, `cargo test` and
`cargo clippy --all-targets` on Linux, plus `cargo check --all-targets` on
Windows and macOS — keep the cross-target jobs, because a `#[cfg(windows)]`
path is invisible on Linux. Sample configs live in `examples/`; release
artifacts in `target/release/` (gitignored — the desktop app commits its own).

## Architectural rules

**R1 — no `#[path]` source includes.** Module layout comes from the file tree;
`#[path = "..."]` defeats `rg`, rust-analyzer and review, so `check-arch.sh` fails
on any occurrence. Tests use library targets instead: `meshly_core_server`,
`meshly_core_client`, and `crates/e2e` over `crates/test-support`.

**R2 — no project phase tags in code or docs.** A `P` followed by a single digit
(development-phase numbering) means nothing to a reader or a future agent. Write
the domain term — "node groups", "local policy", "offline licence", "admin
control plane", "managed auth". `check-arch.sh` fails on any occurrence in
`crates/`, `AGENTS.md` or `docs/`.

**R3 — ALPN bytes have one source of truth.** `crates/common/src/alpn.rs` is the
only place a `meshly-core/` ALPN is constructed. Everywhere else calls
`alpn_control()`, `alpn_data()` or `alpn_for_service(<svc>)` — including tests.
A hardcoded literal is a CI error. Do not change the bytes themselves.

**R4 — zero warnings across all targets.** `cargo clippy --workspace
--all-targets -- -D warnings` is a CI gate: unit tests, integration tests and
binaries all have to be clean, so no suite may leave dead scaffolding behind.

**R5 — the Cargo feature matrix stays green.** `--no-default-features` and the
embedder feature subsets must compile cleanly and stay wired into CI.

**One implementation per invariant.** One frame codec (`common::protocol`), one
data-plane handshake (`common::handshake` — provider, consumer and the server's
relay leg all call it), one service-name validator
(`common::alpn::validate_service_name`), one uuid validator
(`common::uuid::validate_public_uuid`). Never fork a copy per call site.

**Thin CLI over library.** Engine behaviour belongs in `meshly_core_client` or
`meshly_core_server`, not `main.rs`, which parses arguments, sets up tracing,
loads TOML and picks an exit code; GUI clients embed the same path through
`meshly_core_client::run`. A suite that needs two crates lives in `crates/e2e`,
never in one crate's `tests/` reaching into another crate's sources.

**Capability gating.** A new capability goes into `common::policy::Capability`
*and* is enforced at exactly one of the three documented gating points (control
session, publish, relay); no fourth place, and no gate may drop the control
session. See [`docs/policy-and-licensing.md`](docs/policy-and-licensing.md).

**Licensing fails closed.** A licence with no configured public key is an error,
never "trust anything". Never empty a key constant to make an unsigned artifact
installable, and never let a missing key mean "allow".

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
- **`validate_public_uuid` is the single source of truth** for client, server and
  ingress: canonical lowercase v4, hyphenated `8-4-4-4-12`, 36 chars. No
  uppercase, braces or unhyphenated form; two entries may not share a uuid.
- **`RuntimeSnapshot: Default` exists** so embedders can write
  `..Default::default()`. Use it instead of pinning every field — the struct
  grows, and each new field is a source-level break for exhaustive literals.
- **Server and clients share the default `<config_dir>/meshly-core/identity.key`**
  when `[common].identity_path` is unset; two processes collide on one NodeID.
  Always set a distinct path per process.
- **Windows + iroh 1.0 + public DERP:** (a) QUIC multipath bug
  `PATH_CIDS_BLOCKED ...` when direct streams open during relay migration —
  falls back to relay, likely upstream; (b) use `heartbeat.timeout_secs >= 600`.
- **Pool only `multi-stream` providers.** Relay and public HTTP share the pool;
  legacy ones get a connection per stream — one bad bi-stream must not close it.

## Reference index

| Document | Read it for |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | crate layout, embedding API, direct/relay/HTTP paths, service tables, node groups, iroh 1.0 notes |
| [`docs/control-protocol.md`](docs/control-protocol.md) | frame tags, ALPNs, data-plane auth (`AuthHello` HMAC, `AuthRelay`), and the admin HTTPS contract |
| [`docs/policy-and-licensing.md`](docs/policy-and-licensing.md) | capability catalog, gating points, denial codes, offline licence, admin plane, entitlement auth |
| [`docs/public-http.md`](docs/public-http.md) | public HTTP ingress, limits, proxy trust, Caddy + Cloudflare AOP topology (`deploy/README.md`) |
| [`docs/self-update.md`](docs/self-update.md) | release artifacts, channels, minisign verification, CLI flags |
| [`deploy/README.md`](deploy/README.md) | deployment topology and the templates `scripts/deploy-server.sh` installs |

Skills (load on demand, umbrella `.agents/skills/`):

| Skill | Use for |
| --- | --- |
| `meshly-core-protocol` | adding a frame or ALPN, debugging "service not found" |
| `meshly-login-handoff` | the browser sign-in handoff and the cookie round-trip |
| `meshly-submodule-ops` | bumping this repo's pointer, pinning a SHA |
