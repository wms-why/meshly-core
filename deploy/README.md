# Deploying meshly-core-server behind Caddy

The supported deployment is one command: `scripts/deploy-server.sh`. It
cross-compiles the server, uploads it, generates the TLS material on the host,
renders `/etc/meshly/server.toml`, installs the systemd unit and the Caddy
site, and then proves the whole path works with a real mTLS request.

There is no other supported path (no git clone on the server, no `scp` of a
config tree, no IP allow-list).

## Topology

```
                    visitor (browser)
                          │  https://<uuid>.meshly-server.mysoul.fun
                          ▼
        ┌─────────────────────────────────────┐
        │ Cloudflare, orange cloud            │
        │  · terminates the visitor's TLS     │
        │  · sets CF-Connecting-IP            │
        │  · Authenticated Origin Pulls:      │
        │    presents a client cert issued by │
        │    the Cloudflare Origin Pull CA    │
        └─────────────────────────────────────┘
                          │  https to origin (AOP client cert)
                          ▼
        ┌─────────────────────────────────────┐
        │ Caddy :443                          │  ← the only public listener
        │  site *.meshly-server.mysoul.fun    │
        │  tls { client_auth {                │
        │          mode require_and_verify    │  hop 1: refuse anything that
        │          trusted_ca_cert_file       │  did not come through
        │            …/cloudflare-origin-     │  Cloudflare
        │              pull-ca.pem } }        │
        │  reverse_proxy https://127.0.0.1:8443
        │    header_up Host {http.request.host}
        │    transport http { tls;           │  hop 2: Caddy presents its own
        │      tls_trusted_ca_certs …/ca.crt; │  certificate, meshly verifies
        │      tls_client_auth …/client.crt  │  it against our local CA
        │                      …/client.key } │
        └─────────────────────────────────────┘
                          │  https on loopback, mTLS
                          ▼
        ┌─────────────────────────────────────┐
        │ meshly-core-server                  │
        │  listen = 127.0.0.1:8443            │  ← unreachable from the internet
        │  require_client_cert = true         │
        │  client_ca_pem = /etc/meshly/tls/ca.crt
        │  base_domain = meshly-server.mysoul.fun
        └─────────────────────────────────────┘
                          │  QUIC (iroh), direct or relayed
                          ▼
                    provider client
```

Two independent mTLS hops, four key pairs, all public-key verification. The
only thing that is "configured" on the Cloudflare side is the zone's
`tls_client_auth` (already on) — not a list of IPs.

Naming note: the diagram uses the pre-2.9 spellings (`trusted_ca_cert_file`,
`tls_trusted_ca_certs`). Caddy 2.9 renamed them to `trust_pool file <path>` and
`tls_trust_pool file <path>` and warns about the old ones on every validate and
reload. The deploy script probes `caddy version` on the host and renders
whichever spelling that Caddy understands — 2.5–2.8 keep the old names, 2.9+
get the new ones (verified on 2.11.9: no deprecation warnings, `caddy validate`
clean). `caddy validate` runs before every reload, so a wrong guess fails the
deploy rather than the site.

### Why not an IP allow-list

1. **meshly listens on 127.0.0.1.** Nothing from the internet can reach
   8443 at all; the enforcement is the bind address, not a packet filter that
   a misconfigured firewall rule or a new proxy hop can silently defeat.
2. **Caddy proves Caddy.** Hop 2 exists so meshly knows the request came from
   its own reverse proxy. That is what makes `edge_authenticated` true, which
   is what lets meshly believe `CF-Connecting-IP`. Without it every visitor's
   source address would be `127.0.0.1` and the whole internet would share one
   60 rps per-IP token bucket — the rate limiter would stop meaning anything.
3. **AOP proves Cloudflare.** Hop 1 means a visitor cannot reach Caddy
   directly and skip WAF, rate limiting and logs, and it means a
   `CF-Connecting-IP` header can only have been written by Cloudflare.

`[http].trusted_proxy_cidrs` stays empty in this deployment. It exists for the
case where the origin cannot authenticate its proxy (plaintext listener, or
TLS without client certificates); using it here would only make the trust
model weaker.

## One-time preparation

On the host (`root@192.243.115.247`):

1. A Linux host with systemd, `openssl`, `curl`, and **Caddy already installed
   and serving :443** for the other sites (`caddy version` must be >= 2.5 —
   `client_auth` and the reverse-proxy `tls_client_auth` option need it).
2. Port 8443 free (the script binds loopback only; no firewall change needed
   and none should be made).
3. SSH key access as root, or a passwordless-sudo user
   (`ssh root@host true` must succeed without a prompt; the script is
   non-interactive on purpose).
4. In the Cloudflare zone: `*.meshly-server.mysoul.fun` proxied (orange
   cloud) to this host, and Authenticated Origin Pulls on — this is what makes
   Cloudflare present the origin-pull certificate.
5. Decide how Caddy gets a certificate for `*.meshly-server.mysoul.fun`:
   - SSL mode **Full (strict)** → install a Cloudflare Origin Certificate on
     the host and add its paths to the `tls` block (`deploy/caddy/meshly-server.caddy`
     shows the exact two lines);
   - SSL mode **Full** → nothing to do, Caddy's internal CA is accepted.

The deploy script then creates, on the host only:

| Path | What |
| --- | --- |
| `/usr/local/bin/meshly-core-server` | binary (`+ .bak` of the previous one) |
| `/var/lib/meshly/server.key` | iroh identity (created once, never overwritten) |
| `/etc/meshly/server.toml` | rendered config, `0640 root:meshly` |
| `/etc/meshly/tls/ca.{crt,key}` | local CA for hop 2; the key never leaves the host |
| `/etc/meshly/tls/origin.{crt,key}` | meshly's TLS identity, SAN `localhost, 127.0.0.1` |
| `/etc/meshly/tls/cloudflare-origin-pull-ca.pem` | hop 1 trust anchor (fingerprint checked) |
| `/etc/caddy/meshly-origin/client.{crt,key}` | Caddy's identity for hop 2, `0640 root:caddy` |
| `/etc/caddy/meshly-server.caddy` | the site block |
| `/etc/systemd/system/meshly-core-server.service` | the unit |

`/var/lib/meshly/server.key` is generated once. If this server already existed,
the key already exists and is left alone; the script prints the NodeID it finds
so it can be recorded.

## Daily release

```sh
# from a meshly-core checkout, on your laptop
printf '%s' "$GROUP_TOKEN" > group-token.txt   # once; keep it out of git
chmod 600 group-token.txt

scripts/deploy-server.sh \
  --host root@192.243.115.247 \
  --group-token-file ./group-token.txt
```

That builds for the remote (`cross` when cross-compiling, `cargo` when the
target equals the host triple), stages a tar with the binary + templates + unit
+ Caddy snippet, streams it over one `ssh … tar xzf -`, and runs the install
half on the host: user/dirs, binary (`.new` + `mv`), TLS material (reused
unless `--rotate-tls`), `server.toml`, systemd unit, Caddy reload, self-check.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--dry-run` | print every step and the rendered files (token masked); contacts nothing |
| `--no-restart` | install but do not restart (and skip the self-check) |
| `--rotate-tls` | re-issue `origin.*` and `client.*` (the CA stays) |
| `--patch-caddyfile` | append the `import` line to the main Caddyfile, with a backup |
| `--target TRIPLE` | override the inferred Rust target |
| `--listen`, `--base-domain`, `--caddyfile` | override the defaults |

The self-check at the end is the point of the script: it runs, on the host,

```sh
curl --cacert /etc/meshly/tls/ca.crt \
     --cert /etc/caddy/meshly-origin/client.crt \
     --key  /etc/caddy/meshly-origin/client.key \
     -H 'Host: <random uuid>.<base_domain>' https://127.0.0.1:8443/
```

and requires **404**. A 404 means the handshake succeeded against our CA, the
HTTP request reached meshly, and only the uuid was unknown. A TLS error means
the two hops do not line up. It then repeats the request *without* the client
certificate and requires the handshake to fail, and finally asserts that
`meshly-core-server --status` reports `require_client_cert: true` and
`client_ca: "custom"`.

The main Caddyfile must `import /etc/caddy/meshly-server.caddy` once. If it does
not, the script installs the snippet but does not touch the Caddyfile (unless
`--patch-caddyfile`); it prints the one line to add and asks you to re-run.

systemd unit: unchanged from `deploy/systemd/meshly-core-server.service` — no
`After=caddy.service` is needed (Caddy is a client, not a dependency; meshly
must not wait for it), `ReadOnlyPaths=/etc/meshly` is already there, and 8443 is
unprivileged so no capabilities are needed.

## Rollback

Binary:

```sh
ssh root@192.243.115.247 \
  'mv /usr/local/bin/meshly-core-server.bak /usr/local/bin/meshly-core-server &&
   systemctl restart meshly-core-server'
```

Config: every deploy keeps the previous file as `server.toml.bak.<timestamp>`
(same directory). Copy it back and restart. Old backups are not pruned
automatically — `ls -t /etc/meshly/server.toml.bak.* | tail -n +6 | xargs -r rm`
keeps the last five.

Caddy: `--patch-caddyfile` leaves `Caddyfile.bak.<timestamp>` next to the
Caddyfile; restoring one and running `systemctl reload caddy` undoes it.

The script itself never removes the old binary, so a rollback does not need a
rebuild.

## What the script cannot check for you

These only happen against the real host and the real zone, in this order:

1. `caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile` — the
   script runs it before every reload. If it fails, Caddy is **not** reloaded
   and the old config keeps serving.
2. `systemctl reload caddy` succeeding is not the same as Cloudflare being able
   to reach the site. After the first deploy, open a real
   `https://<published-uuid>.meshly-server.mysoul.fun/` in a browser and check
   `journalctl -u caddy -n 50` plus the meshly audit log.
3. If the wildcard certificate is missing (Cloudflare SSL mode "Full (strict)"
   without an origin certificate), hop 1 fails at Cloudflare's end, not on the
   host: browsers see a 5xx and Caddy sees nothing.
4. `--rotate-tls` re-issues both leaf certificates; nothing reads the new ones
   until `systemctl restart meshly-core-server` and `systemctl reload caddy`.

## Testing the install path without a server

The script has one internal hook, `--root DIR`, which makes the remote half
install under a prefix instead of `/`. It skips `systemctl`, `caddy` and the
self-check (there is nothing to serve), but everything else — rendering,
`openssl`, permissions, atomic moves, idempotency — runs for real:

```sh
# pick a staging directory shaped like the one the local half uploads
STAGE=$(mktemp -d)
mkdir -p "$STAGE/deploy/caddy" "$STAGE/deploy/systemd"
cp target/debug/meshly-core-server "$STAGE/"
cp scripts/deploy-server.sh "$STAGE/"
cp deploy/meshly-server.toml.tmpl "$STAGE/deploy/"
cp deploy/caddy/meshly-server.caddy "$STAGE/deploy/caddy/"
cp deploy/systemd/meshly-core-server.service "$STAGE/deploy/systemd/"
cp crates/server/assets/cloudflare-origin-pull-ca.pem "$STAGE/"
printf '%s' '<group-token>' > "$STAGE/group-token"; chmod 600 "$STAGE/group-token"

SB=$(mktemp -d)
bash "$STAGE/deploy-server.sh" --remote-install --staging "$STAGE" --root "$SB" \
  --group-token-file "$STAGE/group-token" --caddyfile "$SB/etc/caddy/Caddyfile" \
  --no-restart
```

(Note: the staged binary must run on the machine doing the test — use a native
`cargo build -p meshly-core-server` or `cargo build --release` for that. The
real deploy uses a Linux target.)

The Caddy snippet was validated and exercised against Caddy 2.11.9 with a
stand-in edge CA: client certificate → 404 from meshly through Caddy, no
certificate → handshake refused.

## Files

- `scripts/deploy-server.sh` — the deploy script (local half and remote half).
- `deploy/meshly-server.toml.tmpl` — `/etc/meshly/server.toml` template.
- `deploy/caddy/meshly-server.caddy` — the Caddy site block template.
- `deploy/systemd/meshly-core-server.service` — the unit (installed as is).
- `deploy/server.toml.example` — hand-written reference config with all the
  knobs; the template above is the subset the script renders.
