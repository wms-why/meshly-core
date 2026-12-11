# Deploying meshly-core-server behind Caddy

The supported deployment is one command: `scripts/deploy-server.sh`. It
cross-compiles the server, uploads it, installs the Cloudflare origin-pull CA
on the host, renders `/etc/meshly/server.toml`, installs the systemd unit and
the Caddy site, and then proves the whole path works with a real request.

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
        │          trust_pool file            │  did not come through
        │            …/cloudflare-origin-     │  Cloudflare
        │              pull-ca.pem } }        │
        │  reverse_proxy http://127.0.0.1:8443│
        │    header_up Host {…}               │  hop 2: plain HTTP on
        │    header_up X-Forwarded-For {…}    │  loopback, no certificate
        └─────────────────────────────────────┘
                          │  http on 127.0.0.1, in the clear
                          ▼
        ┌─────────────────────────────────────┐
        │ meshly-core-server                  │
        │  listen = 127.0.0.1:8443            │  ← unreachable from the internet
        │  trusted_proxy_cidrs = [            │
        │    "127.0.0.1/32", "::1/128"]       │
        │  base_domain = meshly-server.…fun   │
        └─────────────────────────────────────┘
                          │  QUIC (iroh), direct or relayed
                          ▼
                    provider client
```

**One certificate, and Cloudflare issues it.** Hop 1 is Authenticated Origin
Pulls: Cloudflare signs the certificate, Caddy verifies it against a public CA
file that we only install. Hop 2 is plain HTTP on loopback — no CA, no leaf, no
client certificate, nothing to issue and nothing to rotate. The deployment owns
zero key pairs.

Hop 2 is unencrypted on purpose. Its peer can only be Caddy on the same
machine (the socket is bound to `127.0.0.1`), so TLS there would protect
nothing and cost a whole key lifecycle — which is exactly what this topology
removes.

Naming note: the diagram uses the pre-2.9 spelling (`trust_pool file` is the
2.9+ name; 2.5–2.8 say `trusted_ca_cert_file`). The deploy script probes
`caddy version` on the host and renders whichever spelling that Caddy
understands — 2.5–2.8 keep the old name, 2.9+ get the new one (verified on
2.11.9: no deprecation warnings, `caddy validate` clean). `caddy validate` runs
before every reload, so a wrong guess fails the deploy rather than the site.

### Why `trusted_proxy_cidrs` is not an IP allow-list

The rendered config contains

```toml
trusted_proxy_cidrs = ["127.0.0.1/32", "::1/128"]
```

and that list means one thing only: **"my own front proxy is on this host"**.
It is not a set of networks allowed to reach the service. Three separate
mechanisms do the actual work, and confusing them is how people deploy this
wrong:

1. **The bind address is the enforcement.** meshly listens on `127.0.0.1`.
   Nothing from the internet can reach 8443 at all; there is no packet filter
   to misconfigure and no proxy hop that can silently defeat it. Widening
   `trusted_proxy_cidrs` to the internet would change nothing about who can
   connect — but it *would* let anyone who does reach it spoof visitor
   addresses, so don't.
2. **`trusted_proxy_cidrs` says who the proxy is.** Because the peer is
   loopback (i.e. Caddy), meshly believes the `CF-Connecting-IP`,
   `X-Forwarded-For` and `X-Forwarded-Proto` headers Caddy sends. Without it
   every visitor's source address would be `127.0.0.1`, the whole internet
   would share one 60 rps per-IP token bucket, and the audit log would be
   useless. Empty (the default) trusts nobody.
3. **AOP proves Cloudflare.** Hop 1 means a visitor cannot reach Caddy directly
   and skip WAF, rate limiting and logs, and it means a `CF-Connecting-IP`
   header can only have been written by Cloudflare. That is why meshly believes
   the header Caddy forwards from loopback instead of believing one a visitor
   typed.

So: bind loopback (address), name the proxy (CIDR list), authenticate the edge
(hop 1). None of the three is a "trusted internet ranges" list.

### Forwarding headers

Two things in the Caddy snippet are deliberate, and both are about the uuid
and the visitor address:

- `header_up Host {http.request.host}` — meshly resolves the public uuid from
  the leftmost label of `Host` and answers 400 to anything else. It has no
  route by path or by upstream address, so this header is the entire routing
  input. Caddy's HTTP transport rewrites `Host` to the upstream address on its
  own (observed on 2.11.9: the backend saw `Host: 127.0.0.1:8443` and every
  request became a 400), so it is passed through explicitly.
- `header_up X-Forwarded-For {http.request.remote.host}` — Caddy sets this
  itself, but writing it out makes the guarantee visible: the first element is
  the immediate peer, so a visitor-supplied chain is discarded instead of being
  forwarded as if a proxy had written it. `caddy validate` warns that this
  `header_up` is "unnecessary" — it is, and it is kept intentionally.

And one thing about the scheme: the hop is plaintext, but the visitor used
`https`, so Caddy sends `X-Forwarded-Proto: https`. meshly keeps a trusted
proxy's value instead of overwriting it with the listener's own scheme, which
is what keeps backends that build absolute URLs correct. (Verified: through
Caddy over the plaintext hop, the backend sees `x-forwarded-proto: https`.)

## One-time preparation

On the host (`root@192.243.115.247`):

1. A Linux host with systemd, `curl`, and **Caddy already installed and
   serving :443** for the other sites (`caddy version` must be >= 2.5 —
   `client_auth` needs it). `openssl` is optional: it is only used for one
   optional fingerprint check on the Cloudflare CA, and the deploy warns and
   continues without it.
2. Port 8443 free (the script binds loopback only; no firewall change needed
   and none should be made).
3. SSH key access as root, or a passwordless-sudo user
   (`ssh root@host true` must succeed without a prompt; the script is
   non-interactive on purpose).
4. In the Cloudflare zone, **both** names proxied (orange cloud) to this host:
   - `meshly-server.mysoul.fun` (the apex) — serves the control-plane
     discovery document at `/.well-known/meshly-control.json`, and 404 for
     every other path;
   - `*.meshly-server.mysoul.fun` — the public tunnels, unchanged
     (`{uuid}.meshly-server.mysoul.fun`).

   Authenticated Origin Pulls stays on for both: it is what makes Cloudflare
   present the origin-pull certificate. Nothing else is configured on the
   Cloudflare side (no IP list).
5. Decide how Caddy gets a certificate that covers **the apex and the
   wildcard** (`meshly-server.mysoul.fun` *and* `*.meshly-server.mysoul.fun`):
   - SSL mode **Full (strict)** → install a Cloudflare Origin Certificate whose
     SANs include both names on the host, and add its paths to the `tls` block
     (`deploy/caddy/meshly-server.caddy` shows the exact two lines). A
     wildcard-only certificate fails the apex: Cloudflare validates the origin
     certificate against the name the visitor asked for, and `*.example.com`
     does not match `example.com`;
   - SSL mode **Full** → nothing to do, Caddy's internal CA is accepted.

   Caddy's site block lists both names (`${MESHLY_BASE_DOMAIN},
   *.${MESHLY_BASE_DOMAIN}`), so one block serves the document and the
   tunnels; the routing decision is meshly's, from the `Host` header.

The deploy script then creates, on the host only:

| Path | What |
| --- | --- |
| `/usr/local/bin/meshly-core-server` | binary (`+ .bak` of the previous one) |
| `/var/lib/meshly/server.key` | iroh identity (created once, never overwritten) |
| `/etc/meshly/server.toml` | rendered config, `0640 root:meshly` |
| `/etc/meshly/tls/cloudflare-origin-pull-ca.pem` | hop 1 trust anchor (fingerprint checked when `openssl` is available) |
| `/etc/caddy/meshly-server.caddy` | the site block |
| `/etc/systemd/system/meshly-core-server.service` | the unit |

No certificate or private key is generated: there is no local CA, no meshly
TLS identity and no Caddy client certificate any more.

`/var/lib/meshly/server.key` is generated once. If this server already existed,
the key already exists and is left alone; the script prints the NodeID it finds
so it can be recorded.

Upgrading a host deployed with the old two-hop mTLS topology leaves the old
`/etc/meshly/tls/ca.{crt,key}`, `origin.{crt,key}` and
`/etc/caddy/meshly-origin/` behind after the config is rewritten. Nothing reads
them; delete them by hand once the self-check passes.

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
half on the host: user/dirs, binary (`.new` + `mv`), the Cloudflare CA,
`server.toml`, systemd unit, Caddy reload, self-check.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--dry-run` | print every step and the rendered files (token masked); contacts nothing |
| `--no-restart` | install but do not restart (and skip the self-check) |
| `--patch-caddyfile` | append the `import` line to the main Caddyfile, with a backup |
| `--target TRIPLE` | override the inferred Rust target |
| `--listen`, `--base-domain`, `--caddyfile` | override the defaults |

The self-check at the end is the point of the script: it runs, on the host,

```sh
curl -sS -o /dev/null -w '%{http_code}' \
     -H 'Host: <random uuid>.<base_domain>' http://127.0.0.1:8443/
```

and requires **404**. A 404 means the request reached meshly over the plaintext
loopback hop and only the uuid was unknown; a connection error means the bind
address, the port or `[http]` do not line up. It then repeats the request with
**no `Host` header** and requires **400**, which proves the Host label is still
the only routing input. It then fetches the control-plane document on the apex:

```sh
curl -sS -H 'Host: <base_domain>' \
     http://127.0.0.1:8443/.well-known/meshly-control.json
```

and requires **200** with a `node_id` equal to `meshly-core-server id --quiet`
on that host — the same request a client with no configuration makes, so a
mismatch would hand every fresh client an identity it can never connect to.
Finally it asserts that `meshly-core-server --status` reports `"tls": false`
and a `trusted_proxy_cidrs` list containing `127.0.0.1/32`.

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
rebuild. Rolling back to the old *two-hop mTLS* topology needs the certificates
that deployment generated, so keep that host's `/etc/meshly/tls` and
`/etc/caddy/meshly-origin` until you are sure.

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

## Testing the install path without a server

The script has one internal hook, `--root DIR`, which makes the remote half
install under a prefix instead of `/`. It skips `systemctl`, `caddy` and the
self-check (there is nothing to serve), but everything else — rendering,
permissions, atomic moves, idempotency — runs for real:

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
real deploy uses a Linux target.) The run generates no certificate; after it,
`find "$SB" -name '*.crt' -o -name '*.key'` reports only the iroh identity key.

The Caddy snippet was validated and exercised against Caddy 2.11.9 with a
stand-in edge CA (`client_auth` standing in for Authenticated Origin Pulls)
pointed at a plaintext upstream:

- with an edge client certificate → **404** from meshly through Caddy;
- without one → the TLS handshake is refused;
- the upstream sees `x-forwarded-proto: https` even though the hop is plain
  HTTP, and `x-forwarded-for` is the immediate peer only.

## Files

- `scripts/deploy-server.sh` — the deploy script (local half and remote half).
- `deploy/meshly-server.toml.tmpl` — `/etc/meshly/server.toml` template.
- `deploy/caddy/meshly-server.caddy` — the Caddy site block template.
- `deploy/systemd/meshly-core-server.service` — the unit (installed as is).
- `deploy/server.toml.example` — hand-written reference config with all the
  knobs (including `require_client_cert` for a deployment where meshly
  terminates the public TLS itself); the template above is the subset the
  script renders.
