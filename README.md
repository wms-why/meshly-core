# meshly-core

A P2P frp-like reverse-proxy / port-forwarding tool written in Rust, using
[Iroh](https://github.com/n0-computer/iroh) for QUIC connections, automatic
NAT traversal, and end-to-end encryption.

meshly-core replaces the classic `frpc ↔ frps ↔ visitor` model with a simpler one:

- A central **server** owns the control plane (service registry) and a
  fallback data-plane relay for clients that cannot establish direct P2P.
- Each **client** can both **expose** a local TCP service (publish to the
  group) and **consume** a peer-exposed service (listen locally and tunnel
  inbound TCP to that peer over Iroh).

Built without TUN/TAP — runs without root or admin privileges.

## Workspace layout

```
meshly-core/
├── crates/
│   ├── common/      shared library (identity, ALPN, protocol, tunnel, config)
│   ├── server/      meshly-core-server binary
│   └── client/      meshly-core-client binary (with `id` subcommand)
└── examples/        sample TOML configs
```

## Build

```bash
cargo build --release
```

Binaries land in `target/release/`:
- `meshly-core-server` (or `meshly-core-server.exe` on Windows)
- `meshly-core-client` (or `meshly-core-client.exe`)

## Quick start

1. **Print the server's NodeID** (run on the host where `meshly-core-server` will run):

   ```bash
   ./target/release/meshly-core-client id
   # -> meshly-core node id: <64 hex chars>
   ```

2. **Start the server**:

   ```bash
   ./target/release/meshly-core-server -c ./examples/server.toml
   ```

3. **Start a client** on a host that has the actual service to expose:

   ```bash
   # Edit client-A.toml: paste the server's NodeID into server_node_id,
   # and confirm [common].identity_path points to a file distinct from
   # the server's. Default in the example is "./keys/provider.key".
   ./target/release/meshly-core-client -c ./examples/client-A.toml
   ```

4. **Start a consumer client** that wants to reach the exposed service:

   ```bash
   # Edit client-B.toml similarly.
   ./target/release/meshly-core-client -c ./examples/client-B.toml
   ```

5. **Verify**:

   ```bash
   curl http://127.0.0.1:19090/    # Should hit host-A's local 18081
   ```

### Config lookup

`-c` is optional. Without it the client looks for `client.toml` in this order:

1. next to the binary (a config that travels with the executable)
2. `<config_dir>/meshly/client.toml` — `~/.config/meshly/client.toml` on Linux,
   `~/Library/Application Support/meshly/client.toml` on macOS,
   `%APPDATA%\meshly\client.toml` on Windows

`meshly-core-client config init` writes a fully commented template to the
second location (never overwriting an existing file), and `config path` prints
the file that would be used. A file that is still the untouched template makes
`run` exit **78** (`EX_CONFIG`) instead of starting a client that does nothing;
the packaged autostart launcher retries on exactly that code.

## SSH forwarding

SSH works out of the box as a plain `[[expose]]` TCP service, but
`[[ssh]]` / `[[ssh_forward]]` make it a first-class service kind so the
client and the GUI can label it as SSH and so you can use an ephemeral
local port. See `examples/client-ssh.toml`.

**Publishing an sshd** (on the host that has the `sshd`):

```toml
[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = "long-random-string"
user = "ubuntu"          # optional login hint, shown in logs/--status
# keepalive_secs = 15    # optional QUIC keep-alive override (default 5s)
```

**Forwarding a peer's SSH service** (on the host that wants to log in):

```toml
[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"   # port 0 = let the OS pick a free port
shared_secret = "long-random-string"
user = "root"
```

At startup the client prints the command to run, using the port it
actually bound:

```
INFO consumer service ready service=office requested=127.0.0.1:0 local=127.0.0.1:51871
INFO connect with: ssh -p 51871 root@127.0.0.1 service=office
```

The resolved address is also in the `status` document, under
`runtime.consumers.<name>.local_addr` — which matters because an
ephemeral bind names no port in the config:

```bash
meshly-core-client status -c client.toml
```

Add `--json` when a script needs to read the document; the schema only grows.

Notes:

- The two tables are **wire-compatible** with `[[expose]]` /
  `[[consume]]`: same ALPN (`meshly-core/<name>`), same HMAC handshake,
  same byte bridge. The kind is advisory metadata for humans and UIs, not
  a different protocol. A peer can consume your `[[ssh]]` service with
  a plain `[[consume]]`, and vice versa.
- All client-side tables share **one** service-name namespace. A name
  declared in two of them (e.g. an `[[ssh]]` and an `[[expose]]` both
  named `home`) is a config error, because both would register the same
  ALPN.
- `keepalive_secs` is optional. Omit it (or set `0`) to keep iroh's
  default, which is already an aggressive 5s. There is deliberately no
  "disable keep-alive" spelling: iroh 1.0 only exposes
  `keep_alive_interval(Duration)`, which always stores `Some(..)`, and
  quinn reads `Some(ZERO)` as "send a keep-alive every zero seconds" —
  a busy loop. So `0` means "unset" rather than something harmful.
  SSH sessions are long-lived and mostly idle, which is exactly the
  traffic shape that NAT and corporate firewalls reap.

## Updating

The binaries can update themselves from the published GitHub release — the
same archives the one-click installer uses, verified the same way, but applied
in place with an atomic replace:

```bash
meshly-core-client update          # or the alias: meshly update / upgrade
meshly-core-server --update        # servers have no subcommands
```

Before installing, both ask what they resolved and then verify:

1. `checksums.txt` from the release and the sha256 of the archive (integrity);
2. the minisign signature over `checksums.txt` (authenticity) against the
   public key embedded in the binary — the key ships in `crates/common/src/
   update.rs` as `MINISIGN_PUBLIC_KEY`, so an unsigned or tampered release is
   refused rather than "installed with a warning";
3. the archive member named `meshly-core-client` (or `-server`) and nothing
   else — `..` and absolute paths in an archive are refused outright.

### Checking without installing

```bash
meshly-core-client update --check
# current v0.1.0, latest v0.2.0
echo $?                            # 2 = update available, 0 = up to date, 1 = error

meshly-core-server --check-update
# {"current":"0.1.0","latest":"v0.2.0","updateAvailable":true}
```

`--check` never downloads an archive and never writes anything, which makes it
safe in cron, health checks, and `if` statements.

### Choosing a release

```bash
meshly-core-client update --version v0.2.0     # pin a tag (also: downgrade)
meshly-core-client update --channel prerelease # newest -rc / -beta
meshly-core-client update --dry-run            # download + verify, write nothing
meshly-core-client update --force              # reinstall the same version
meshly-core-client update --yes                # non-interactive (required when
                                               # stdin is not a TTY)
```

`--channel prerelease` asks the GitHub API for the newest release flagged
prerelease. That endpoint is rate limited (60 requests/hour unauthenticated);
pin a tag with `--version` if you hit it. The stable channel resolves `latest`
by following the download redirect, so it never touches the API and never hits
that limit. A pinned `--version` (or `MESHLY_VERSION`/`MESHLY_BASE_URL`) wins
over `--channel`: there is nothing left to track.

Environment overrides are the same as the installer's, deliberately:

| Variable               | Effect                                        |
| ---------------------- | --------------------------------------------- |
| `MESHLY_BASE_URL`      | release base URL (mirror / local testing)     |
| `MESHLY_VERSION`       | pin a tag instead of tracking `latest`        |
| `MESHLY_UPDATE_PUBKEY` | override the embedded minisign public key     |

`MESHLY_BASE_URL` wins over `MESHLY_VERSION`, exactly as in `install.sh`.

### Verifying a release by hand

The project key is
[`minisign`](https://jedisct1.github.io/minisign/) key `AAD8F832863AE039`
(ed25519). Every release publishes `checksums.txt.minisig`:

```bash
curl -fsSLO https://github.com/wms-why/meshly-core/releases/latest/download/checksums.txt
curl -fsSLO https://github.com/wms-why/meshly-core/releases/latest/download/checksums.txt.minisig
minisign -V -P RWQ54DqGMvjYqtCom35wUxz7iQ3Kcfiru38C7JFKuQ7kG3lNcpJFibWj \
  -m checksums.txt -x checksums.txt.minisig
sha256sum -c checksums.txt --ignore-missing
```

The one-click installer scripts verify the sha256 only (they cannot assume
`minisign` is installed); `meshly update` checks both.

### What gets replaced, and rolling back

`update` replaces the executable that is **running** (`current_exe`, with
symlinks resolved), not whatever `meshly` happens to resolve to on `PATH`. So
`~/.local/bin/meshly` (a symlink) keeps working, and the real
`meshly-core-client` next to it is the file that changes.

The previous binary is kept as `<binary>.bak`:

```bash
# undo the last update
cp ~/.local/bin/meshly-core-client.bak ~/.local/bin/meshly-core-client
```

(On Windows a running `.exe` cannot be overwritten, so it is renamed to
`<binary>.old` and deleted on the next update; there is no `.bak` there.)

Servers usually live in `/usr/local/bin` (see
`deploy/systemd/meshly-core-server.service`), so run the update with `sudo`:
the updater never escalates privileges itself and never prompts for a password,
it just tells you the directory is not writable.

`update` never restarts and never re-execs anything: it prints
"restart the process to pick up the new version" and exits. The desktop app,
the DSH plugin, and systemd all own their processes' lifetimes, and two
supervisors fighting over one binary is worse than a manual restart.
For a server:

```bash
systemctl restart meshly-core-server
```

### Integrity is not authenticity

The sha256 in `checksums.txt` proves the archive matches the manifest. It says
nothing about who produced the manifest: an attacker who can serve the release
can serve a matching manifest next to a matching archive.

Authenticity comes from the minisign signature over `checksums.txt`. If a
public key is configured (embedded in the binary, or `MESHLY_UPDATE_PUBKEY`), a
signature **must** be present and must verify, or the update is refused. If no
key is configured — an unsigned fork, a build with the constant cleared — the
updater proceeds on the checksum alone and prints a loud warning that
integrity-only verification is in effect and the release is not authenticated.
Read that warning: it is the difference between "this file arrived intact" and
"this file came from meshly-core".

## Tests

```bash
cargo test  --workspace
```

Unit tests cover the common crate (ALPN derivation, frame encoding,
HMAC proofs, tunnel bridging, config validation, and the self-update engine's
checksum/tag/semver/archive-path parsing).

`crates/client/tests/update.rs` covers the updater end to end — a real tar.gz
release served from a throwaway `127.0.0.1` HTTP server: happy-path install
through a `meshly` symlink, `.bak` rollback, checksum mismatch, missing asset,
unknown tag, invalid and missing minisign signatures, `--dry-run`, and a
read-only install directory. No test reaches the network.

## Known issues

These are tracked from the v1 end-to-end smoke test on Windows
(Rust 1.96, iroh 1.0.0, public DERP relay `relay.n0.iroh.link`):

1. **iroh 1.0 + Windows + public DERP multipath bug.** Direct P2P
   connections sometimes fail at the QUIC layer with
   `PATH_CIDS_BLOCKED next sequence number larger than in local state`
   during stream open. Symptom: the provider logs
   `expose: session ended with error ... PATH_CIDS_BLOCKED ...` and the
   consumer falls back to the server relay. Workarounds:

   - Pin the relay URL to a known-good region via `Endpoint::builder`
     instead of the default `presets::N0`.
   - Run the test on Linux where this path is more reliable.
   - Track iroh releases; this looks like an upstream QUIC-multipath
     edge case on Windows.

2. **Heartbeat-driven session expiry.** The provider's service
   registration lives only as long as its control-plane connection
   is alive. If the provider's relay changes mid-session, the
   server-side heartbeat sweep drops the session and the service is
   garbage-collected. Recommended for v1:

   - Keep `heartbeat.timeout_secs` high (≥ 600s) until the reconnect
     logic is more robust.
   - Have the client proactively re-register services on relay
     change events from Iroh.

3. **Hand-rolled control session on the client.** *(Fixed: v0.1.0+
   proactive heartbeat.)* The client now runs a periodic `Heartbeat`
   writer on the control connection (default 60s), analogous to the
   server's writer. If the connection dies, the writer exits and the
   outer loop reconnects.

4. **Same-machine testing requires explicit `identity_path`.** Without
   distinct identity files in the TOML config, server and clients
   share the default `<config_dir>/meshly/identity.key` and end up
   with identical NodeIDs, which causes confusing `subscription:
   service not found` errors. Always set
   `[common].identity_path = "/path/to/distinct/key"` per process.

5. **TOML field ordering matters with `[common]` subtables.** Keys
   placed after `[common.logging]` belong to that subtable. Keep
   top-level fields (`server_node_id`, `group_token`, `[[expose]]`,
   `[[consume]]`) before any `[common.*]` block, or use explicit
   `[common]` blocks to reset context.

## v1 scope

- TCP only.
- Auth: Iroh NodeID identity + per-service shared secret via
  HMAC-SHA256 nonce handshake on the first bi-stream of a connection.
- One Iroh Connection per service (ALPN `meshly-core/<name>`).
- Group token required to register or subscribe.

Not in v1: UDP, HTTP virtual hosting, TUN/TAP, per-stream auth,
hot reload, ACLs, Prometheus metrics, GUI.

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option — the same terms `meshly-desktop` ships under, so the engine and the client that
drives it can be used under one license.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this project by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without
any additional terms or conditions.
