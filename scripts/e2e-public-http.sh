#!/usr/bin/env bash
# End-to-end check for the v1 public HTTP path.
#
# Real server + real client + a local HTTP backend, plaintext `[http]`
# listener (no TLS, no reverse proxy). Covers:
#
#   - normal request through the tunnel, and the headers the backend sees;
#   - unknown uuid -> 404;
#   - dead backend -> fast 502;
#   - malformed Host / multiple Host / absolute-form / CONNECT -> 400;
#   - proxy headers are ignored unless the peer is a trusted proxy —
#     including `X-Forwarded-Proto`, which a trusted peer may set (a plaintext
#     hop 2 behind Caddy must still report the visitor's `https`);
#   - a client without `uuid` still works (old config);
#   - a client with `uuid` against a server without `[http]` degrades
#     instead of crashing;
#   - a TLS listener (openssl self-signed) carries a full tunneled request;
#   - origin authentication (mTLS): with `require_client_cert = true` the
#     TLS listener demands a client certificate from a test CA, a certificate-
#     less connection is refused at the handshake, and a verified edge
#     connection gets its `CF-Connecting-IP` believed.
#
# Usage: scripts/e2e-public-http.sh [workdir]
# Requires: cargo-built target/debug binaries, curl, python3, and openssl for
# the TLS/mTLS sections (they print SKIP without it).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/target/debug"
WORK="${1:-$(mktemp -d -t meshly-e2e-XXXXXX)}"
BASE_DOMAIN="meshly-server.mysoul.fun"
UUID="3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70"
UUID2="9c2e6f8b-1d3a-4a10-8b1d-3a5c703f2a1c"
TLS_UUID="5c703f2a-1c9e-4b4d-8a10-9c2e6f8b1d3a"
MTLS_UUID="0b7d4b1e-2f6a-4c38-9d51-7a3e8c2b6f04"
HTTP_PORT=18088
HTTP2_PORT=18089
TLS_PORT=18093
MTLS_PORT=18094
BACKEND_PORT=18081
GROUP_TOKEN="e2e-group-token"

SERVER_PID=""
CLIENT_PID=""
CLIENT2_PID=""
OLD_SERVER_PID=""
OLD_CLIENT_PID=""
TLS_SERVER_PID=""
TLS_CLIENT_PID=""
MTLS_SERVER_PID=""
MTLS_CLIENT_PID=""
BACKEND_PID=""

cleanup() {
  for pid in "$CLIENT_PID" "$CLIENT2_PID" "$OLD_CLIENT_PID" "$TLS_CLIENT_PID" "$MTLS_CLIENT_PID" "$SERVER_PID" "$OLD_SERVER_PID" "$TLS_SERVER_PID" "$MTLS_SERVER_PID" "$BACKEND_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1" >&2; exit 1; }

wait_for_log() { # file pattern timeout_s
  local file=$1 pattern=$2 timeout=${3:-30} i=0
  while [ "$i" -lt "$timeout" ]; do
    grep -q "$pattern" "$file" 2>/dev/null && return 0
    sleep 0.5
    i=$((i + 1))
  done
  echo "--- $file ---" >&2
  tail -40 "$file" >&2 || true
  fail "timed out waiting for $pattern in $file"
}

status_of() { # curl args...
  curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"
}

# Raw HTTP over a socket, for request shapes curl will not produce.
raw_status() { # port payload
  python3 - "$1" "$2" <<'PY'
import socket, sys
port, payload = int(sys.argv[1]), sys.argv[2].encode()
s = socket.create_connection(("127.0.0.1", port), timeout=10)
s.sendall(payload)
data = s.recv(4096).decode("latin-1", "replace")
s.close()
print(data.split("\r\n")[0].split(" ")[1] if data else "no-response")
PY
}

echo "workdir: $WORK"
mkdir -p "$WORK/www"
printf 'meshly-public-http-e2e\n' >"$WORK/www/index.html"

# --- echo backend: returns the request headers as JSON -------------------
cat >"$WORK/echo_server.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/headers":
            body = json.dumps(dict(self.headers)).encode()
            ctype = "application/json"
        else:
            body = open(sys.argv[2] + "/index.html", "rb").read()
            ctype = "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        out = json.dumps({"received": len(body), "payload": body.decode("latin-1")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY

# --- server config -------------------------------------------------------
cat >"$WORK/server.toml" <<EOF
[common]
identity_path = "$WORK/server.key"

[common.logging]
level = "info"

[[group]]
name = "e2e"
group_token = "$GROUP_TOKEN"

[heartbeat]
interval_secs = 60
timeout_secs  = 600

[http]
base_domain = "$BASE_DOMAIN"
listen = "127.0.0.1:$HTTP_PORT"
# Published URLs would default to https; this local run is plaintext.
public_scheme = "http"
EOF

# --- old server: same group, no [http] section ---------------------------
sed "s#server.key#old-server.key#; s#$HTTP_PORT#0#; /^\[http\]/,\$d" \
  "$WORK/server.toml" >"$WORK/old-server.toml"

# Resolve the server NodeID from the identity key the server will use.
"$BIN/meshly-core-client" id --identity "$WORK/server.key" --quiet >"$WORK/server.id"
"$BIN/meshly-core-client" id --identity "$WORK/old-server.key" --quiet >"$WORK/old-server.id"
SERVER_ID="$(cat "$WORK/server.id")"
OLD_SERVER_ID="$(cat "$WORK/old-server.id")"

client_config() { # path identity service uuid|-
  cat >"$1" <<EOF
server_node_id = "$2"
group_token = "$GROUP_TOKEN"

[common]
identity_path = "$WORK/$3.key"

[common.logging]
level = "info"

[[expose]]
name = "$4"
local_addr = "127.0.0.1:$BACKEND_PORT"
shared_secret = "e2e-secret"
EOF
  [ "$5" != "-" ] && printf 'uuid = "%s"\n' "$5" >>"$1"
  return 0
}

client_config "$WORK/client.toml" "$SERVER_ID" client web "$UUID"
client_config "$WORK/client2.toml" "$SERVER_ID" client2 plain -
client_config "$WORK/old-client.toml" "$OLD_SERVER_ID" old-client oldweb "$UUID2"

# --- start backend + server ---------------------------------------------
python3 "$WORK/echo_server.py" "$BACKEND_PORT" "$WORK/www" >"$WORK/backend.log" 2>&1 &
BACKEND_PID=$!
"$BIN/meshly-core-server" -c "$WORK/server.toml" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "$WORK/server.log" "public HTTP ingress listening"

# Unknown uuid is the cheapest readiness probe: the listener is up.
code="$(status_of -H "Host: 00000000-0000-4000-8000-000000000000.$BASE_DOMAIN" "http://127.0.0.1:$HTTP_PORT/")"
[ "$code" = "404" ] || fail "readiness probe expected 404, got $code"
pass "unknown uuid -> 404"

# --- client publishes ----------------------------------------------------
"$BIN/meshly-core-client" run -c "$WORK/client.toml" >"$WORK/client.log" 2>&1 &
CLIENT_PID=$!
wait_for_log "$WORK/client.log" "public endpoint published"
pass "client published the endpoint (server answered PublishOk)"

# --- normal request ------------------------------------------------------
BODY="$(curl -s --max-time 10 -H "Host: $UUID.$BASE_DOMAIN" "http://127.0.0.1:$HTTP_PORT/")"
echo "$BODY" | grep -q 'meshly-public-http-e2e' || fail "tunneled body missing: $BODY"
pass "GET through the tunnel returns the backend body"

HDR="$(curl -s --max-time 10 -H "Host: $UUID.$BASE_DOMAIN" "http://127.0.0.1:$HTTP_PORT/headers")"
echo "$HDR" | python3 -c '
import json, sys
h = {k.lower(): v for k, v in json.load(sys.stdin).items()}
assert h.get("host") == "'"$UUID.$BASE_DOMAIN"'", h.get("host")
assert h.get("x-forwarded-for"), h.get("x-forwarded-for")
assert h.get("x-forwarded-proto") == "http", h.get("x-forwarded-proto")
assert h.get("x-forwarded-host") == "'"$UUID.$BASE_DOMAIN"'", h.get("x-forwarded-host")
assert h.get("forwarded"), "Forwarded missing"
' || fail "forwarded headers wrong: $HDR"
pass "backend saw X-Forwarded-For/Proto/Host, Forwarded, and the public Host"

# B1: no trusted_proxy_cidrs configured, so a spoofed CF-Connecting-IP must
# be ignored and the TCP peer (127.0.0.1) recorded instead.
HDR="$(curl -s --max-time 10 -H "Host: $UUID.$BASE_DOMAIN" -H 'CF-Connecting-IP: 198.51.100.7' "http://127.0.0.1:$HTTP_PORT/headers")"
echo "$HDR" | python3 -c '
import json, sys
h = {k.lower(): v for k, v in json.load(sys.stdin).items()}
xff = h.get("x-forwarded-for", "")
assert "198.51.100.7" not in xff, xff
assert xff == "127.0.0.1", xff
' || fail "spoofed CF-Connecting-IP was trusted: $HDR"
pass "spoofed CF-Connecting-IP is ignored (no trusted proxies configured)"

# B1b: the same applies to X-Forwarded-Proto. With no trusted proxy the
# listener's own scheme wins, so a visitor cannot claim it arrived over https.
HDR="$(curl -s --max-time 10 -H "Host: $UUID.$BASE_DOMAIN" -H 'X-Forwarded-Proto: https' "http://127.0.0.1:$HTTP_PORT/headers")"
echo "$HDR" | python3 -c '
import json, sys
h = {k.lower(): v for k, v in json.load(sys.stdin).items()}
assert h.get("x-forwarded-proto") == "http", h.get("x-forwarded-proto")
' || fail "untrusted peer set X-Forwarded-Proto: $HDR"
pass "untrusted peer cannot set X-Forwarded-Proto (overwritten with the listener scheme)"

# --- request body forwarded and counted (B4) -----------------------------
POST_BODY="$(curl -s --max-time 10 -H "Host: $UUID.$BASE_DOMAIN" \
  --data-binary 'hello-world' "http://127.0.0.1:$HTTP_PORT/")"
echo "$POST_BODY" | grep -q '"received": 11' || fail "POST body not forwarded: $POST_BODY"
sleep 1
python3 - "$WORK/server.log" <<'PY'
import re, sys
text = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1], errors="replace").read())
assert "request_bytes=11" in text, "audit log did not count the 11-byte request body"
PY
pass "request body is forwarded and counted in the audit line (11 bytes)"

# --- malformed requests --------------------------------------------------
code="$(status_of -H "Host: evil.example" "http://127.0.0.1:$HTTP_PORT/")"
[ "$code" = "400" ] || fail "foreign Host expected 400, got $code"
body="$(curl -s --max-time 10 -H "Host: evil.example" "http://127.0.0.1:$HTTP_PORT/")"
[ "$body" = "bad request" ] || fail "400 body mismatch: $body"
pass "foreign Host -> 400 (body: bad request)"

body="$(curl -s --max-time 10 -H "Host: 00000000-0000-4000-8000-000000000000.$BASE_DOMAIN" "http://127.0.0.1:$HTTP_PORT/")"
[ "$body" = "not found" ] || fail "404 body mismatch: $body"
pass "unknown uuid -> 404 (body: not found)"

code="$(status_of -H "Host: $UUID.$BASE_DOMAIN" -H 'Upgrade: websocket' -H 'Connection: Upgrade' "http://127.0.0.1:$HTTP_PORT/")"
[ "$code" = "501" ] || fail "Upgrade expected 501, got $code"
body="$(curl -s --max-time 10 -H "Host: $UUID.$BASE_DOMAIN" -H 'Upgrade: websocket' -H 'Connection: Upgrade' "http://127.0.0.1:$HTTP_PORT/")"
[ "$body" = "not implemented" ] || fail "501 body mismatch: $body"
pass "Upgrade -> 501 (body: not implemented)"

code="$(raw_status "$HTTP_PORT" "GET / HTTP/1.1
Host: $UUID.$BASE_DOMAIN
Host: evil.example

")"
[ "$code" = "400" ] || fail "multiple Host expected 400, got $code"
pass "multiple Host headers -> 400"

code="$(raw_status "$HTTP_PORT" "GET http://evil.example/ HTTP/1.1
Host: $UUID.$BASE_DOMAIN

")"
[ "$code" = "400" ] || fail "absolute-form expected 400, got $code"
pass "absolute-form request line -> 400"

code="$(raw_status "$HTTP_PORT" "CONNECT $UUID.$BASE_DOMAIN:443 HTTP/1.1
Host: $UUID.$BASE_DOMAIN

")"
[ "$code" = "400" ] || fail "CONNECT expected 400, got $code"
pass "CONNECT -> 400"

code="$(raw_status "$HTTP_PORT" "GET / HTTP/1.1

")"
[ "$code" = "400" ] || fail "missing Host expected 400, got $code"
pass "missing Host -> 400"

# --- TLS listener (S2) ---------------------------------------------------
# Same tunnel, but the ingress terminates TLS itself and trusts the local
# peer as a proxy, so CF-Connecting-IP must now be believed.
if command -v openssl >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK/tls.key" -out "$WORK/tls.crt" -days 1 \
    -subj "/CN=$BASE_DOMAIN" >/dev/null 2>&1

  cat >"$WORK/tls-server.toml" <<EOF
[common]
identity_path = "$WORK/tls-server.key"

[common.logging]
level = "info"

[[group]]
name = "e2e"
group_token = "$GROUP_TOKEN"

[heartbeat]
interval_secs = 60
timeout_secs  = 600

[http]
base_domain = "$BASE_DOMAIN"
listen = "127.0.0.1:$TLS_PORT"
tls_cert = "$WORK/tls.crt"
tls_key = "$WORK/tls.key"
# Loopback is the "front proxy" in this test: CF-Connecting-IP is trusted
# only from here.
trusted_proxy_cidrs = ["127.0.0.1/32"]
EOF
  "$BIN/meshly-core-client" id --identity "$WORK/tls-server.key" --quiet >"$WORK/tls-server.id"
  client_config "$WORK/tls-client.toml" "$(cat "$WORK/tls-server.id")" tls-client tlsweb "$TLS_UUID"

  "$BIN/meshly-core-server" -c "$WORK/tls-server.toml" >"$WORK/tls-server.log" 2>&1 &
  TLS_SERVER_PID=$!
  wait_for_log "$WORK/tls-server.log" "public HTTP ingress listening"

  "$BIN/meshly-core-client" run -c "$WORK/tls-client.toml" >"$WORK/tls-client.log" 2>&1 &
  TLS_CLIENT_PID=$!
  wait_for_log "$WORK/tls-client.log" "public endpoint published"

  BODY_TLS="$(curl -sk --max-time 10 -H "Host: $TLS_UUID.$BASE_DOMAIN" "https://127.0.0.1:$TLS_PORT/")"
  echo "$BODY_TLS" | grep -q 'meshly-public-http-e2e' || fail "TLS tunneled body missing: $BODY_TLS"
  pass "TLS: full request through the tunnel returns the backend body"

  HDR_TLS="$(curl -sk --max-time 10 -H "Host: $TLS_UUID.$BASE_DOMAIN" -H 'CF-Connecting-IP: 198.51.100.7' "https://127.0.0.1:$TLS_PORT/headers")"
  echo "$HDR_TLS" | python3 -c '
import json, sys
h = {k.lower(): v for k, v in json.load(sys.stdin).items()}
assert h.get("x-forwarded-proto") == "https", h.get("x-forwarded-proto")
assert h.get("x-forwarded-for") == "198.51.100.7", h.get("x-forwarded-for")
' || fail "trusted-proxy path wrong: $HDR_TLS"
  pass "TLS: CF-Connecting-IP is used only from a trusted proxy peer"

  # A trusted proxy already terminated the visitor's TLS, so its
  # X-Forwarded-Proto is forwarded unchanged even when it disagrees with this
  # listener. This is the hop-2-plaintext case in the Caddy deployment (there
  # the listener says http and Caddy says https); here the listener says https
  # and the trusted peer says http, which proves the value is passed through
  # instead of being overwritten with the listener's own scheme.
  HDR_TLS="$(curl -sk --max-time 10 -H "Host: $TLS_UUID.$BASE_DOMAIN" \
    -H 'X-Forwarded-Proto: http' "https://127.0.0.1:$TLS_PORT/headers")"
  echo "$HDR_TLS" | python3 -c '
import json, sys
h = {k.lower(): v for k, v in json.load(sys.stdin).items()}
assert h.get("x-forwarded-proto") == "http", h.get("x-forwarded-proto")
' || fail "trusted proxy's X-Forwarded-Proto was overwritten: $HDR_TLS"
  pass "TLS: a trusted proxy's X-Forwarded-Proto is passed through unchanged"
else
  echo "SKIP  TLS test (openssl not found)"
fi

# --- origin authentication: mTLS (client certificates) ------------------
# The production setup: Cloudflare proxies `*.{base_domain}` to this origin
# and presents a certificate from the Origin Pull CA on every connection.
# Here a throwaway CA plays that role. `require_client_cert = true` means the
# TLS handshake itself fails without a certificate — there is no HTTP-level
# rejection to observe, which is the point.
if command -v openssl >/dev/null 2>&1; then
  # Test CA (stands in for the Cloudflare Origin Pull CA).
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/mtls-ca.key" -out "$WORK/mtls-ca.crt" \
    -subj "/CN=meshly-e2e-origin-pull-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1 \
    || fail "mTLS: could not create the test CA (openssl too old for -addext?)"

  # Server certificate for 127.0.0.1/localhost, signed by the test CA.
  cat >"$WORK/mtls-server.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
  openssl req -newkey rsa:2048 -nodes -keyout "$WORK/mtls-server.key" \
    -out "$WORK/mtls-server.csr" -subj "/CN=localhost" >/dev/null 2>&1
  openssl x509 -req -in "$WORK/mtls-server.csr" -days 1 \
    -CA "$WORK/mtls-ca.crt" -CAkey "$WORK/mtls-ca.key" -CAcreateserial \
    -extfile "$WORK/mtls-server.ext" -out "$WORK/mtls-server.crt" >/dev/null 2>&1

  # Client certificate (what Cloudflare presents), issued by the same CA.
  cat >"$WORK/mtls-client.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:origin-pull.cloudflare.net
EOF
  openssl req -newkey rsa:2048 -nodes -keyout "$WORK/mtls-client.key" \
    -out "$WORK/mtls-client.csr" -subj "/CN=origin-pull.cloudflare.net" >/dev/null 2>&1
  openssl x509 -req -in "$WORK/mtls-client.csr" -days 1 \
    -CA "$WORK/mtls-ca.crt" -CAkey "$WORK/mtls-ca.key" -CAcreateserial \
    -extfile "$WORK/mtls-client.ext" -out "$WORK/mtls-client.crt" >/dev/null 2>&1

  cat >"$WORK/mtls-server.toml" <<EOF
[common]
identity_path = "$WORK/mtls-server.key-identity"

[common.logging]
level = "info"

[[group]]
name = "e2e"
group_token = "$GROUP_TOKEN"

[heartbeat]
interval_secs = 60
timeout_secs  = 600

[http]
base_domain = "$BASE_DOMAIN"
listen = "127.0.0.1:$MTLS_PORT"
tls_cert = "$WORK/mtls-server.crt"
tls_key = "$WORK/mtls-server.key"
# Origin authentication: every connection must present a certificate from
# the test CA. No trusted_proxy_cidrs, so CF-Connecting-IP can only be
# believed because the edge authenticated itself.
require_client_cert = true
client_ca_pem = "$WORK/mtls-ca.crt"
EOF
  "$BIN/meshly-core-client" id --identity "$WORK/mtls-server.key-identity" --quiet >"$WORK/mtls-server.id"
  client_config "$WORK/mtls-client.toml" "$(cat "$WORK/mtls-server.id")" mtlscli mtlsweb "$MTLS_UUID"

  "$BIN/meshly-core-server" -c "$WORK/mtls-server.toml" >"$WORK/mtls-server.log" 2>&1 &
  MTLS_SERVER_PID=$!
  wait_for_log "$WORK/mtls-server.log" "public HTTP ingress listening"
  python3 - "$WORK/mtls-server.log" <<'PY' || fail "mTLS: startup log lacks client_cert/client_ca"
import re, sys
text = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1], errors="replace").read())
line = next((l for l in text.splitlines() if "public HTTP ingress listening" in l), "")
assert 'client_cert="required"' in line, line
assert 'client_ca="custom"' in line, line
PY
  pass "mTLS: server requires a client certificate from the configured CA"

  "$BIN/meshly-core-client" run -c "$WORK/mtls-client.toml" >"$WORK/mtls-client.log" 2>&1 &
  MTLS_CLIENT_PID=$!
  wait_for_log "$WORK/mtls-client.log" "public endpoint published"

  # 1. With a certificate: the full tunnel works.
  BODY_MTLS="$(curl -sk --max-time 10 \
    --cert "$WORK/mtls-client.crt" --key "$WORK/mtls-client.key" \
    -H "Host: $MTLS_UUID.$BASE_DOMAIN" "https://127.0.0.1:$MTLS_PORT/")"
  echo "$BODY_MTLS" | grep -q 'meshly-public-http-e2e' \
    || fail "mTLS: tunneled body missing with a client certificate: $BODY_MTLS"
  pass "mTLS: a client certificate from the test CA gets the backend body"

  # 2. Without a certificate: the TLS handshake must be refused. curl exits
  #    non-zero and reports 000; there is no HTTP response at all.
  NO_CERT_CODE="$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' \
    -H "Host: $MTLS_UUID.$BASE_DOMAIN" "https://127.0.0.1:$MTLS_PORT/" || true)"
  NO_CERT_BODY="$(curl -sk --max-time 10 \
    -H "Host: $MTLS_UUID.$BASE_DOMAIN" "https://127.0.0.1:$MTLS_PORT/" || true)"
  if curl -sk --max-time 10 -o /dev/null \
      -H "Host: $MTLS_UUID.$BASE_DOMAIN" "https://127.0.0.1:$MTLS_PORT/" 2>/dev/null; then
    fail "mTLS: a connection without a client certificate was accepted (code $NO_CERT_CODE)"
  fi
  case "$NO_CERT_CODE" in
    000|"") ;;
    *) fail "mTLS: a certificate-less request got an HTTP status ($NO_CERT_CODE)" ;;
  esac
  [ -z "$NO_CERT_BODY" ] || fail "mTLS: certificate-less request produced a body: $NO_CERT_BODY"
  pass "mTLS: no certificate -> TLS handshake refused, no HTTP response, no body"
  # A certificate signed by the same CA but issued for servers (no clientAuth
  # EKU) is refused too: the check is not merely "is there a certificate?".
  WRONG_CERT_CODE="$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' \
    --cert "$WORK/mtls-server.crt" --key "$WORK/mtls-server.key" \
    -H "Host: $MTLS_UUID.$BASE_DOMAIN" "https://127.0.0.1:$MTLS_PORT/" 2>/dev/null || true)"
  case "$WRONG_CERT_CODE" in
    ""|000) pass "mTLS: a server certificate is refused as a client certificate" ;;
    *) fail "mTLS: a server certificate was accepted as a client certificate ($WRONG_CERT_CODE)" ;;
  esac

  # 3. A verified edge connection: CF-Connecting-IP is believed even though
  #    no trusted_proxy_cidrs are configured.
  HDR_MTLS="$(curl -sk --max-time 10 \
    --cert "$WORK/mtls-client.crt" --key "$WORK/mtls-client.key" \
    -H "Host: $MTLS_UUID.$BASE_DOMAIN" -H 'CF-Connecting-IP: 198.51.100.7' \
    "https://127.0.0.1:$MTLS_PORT/headers")"
  echo "$HDR_MTLS" | python3 -c '
import json, sys
h = {k.lower(): v for k, v in json.load(sys.stdin).items()}
assert h.get("x-forwarded-for") == "198.51.100.7", h.get("x-forwarded-for")
assert h.get("x-forwarded-proto") == "https", h.get("x-forwarded-proto")
' || fail "mTLS: CF-Connecting-IP was not believed on an authenticated edge: $HDR_MTLS"
  pass "mTLS: CF-Connecting-IP is believed on an authenticated edge (no CIDR needed)"

  # --status reports origin authentication without leaking the CA.
  "$BIN/meshly-core-server" --status -c "$WORK/mtls-server.toml" 2>/dev/null \
    | sed -n '/^{/,$p' >"$WORK/mtls-status.json"
  python3 -c '
import json, sys
d = json.load(open("'"$WORK/mtls-status.json"'"))
http = d["public_http"]
assert http["require_client_cert"] is True, http
assert http["client_ca"] == "custom", http
assert http["tls"] is True, http
'
  pass "mTLS: --status reports require_client_cert and the CA source"
else
  echo "SKIP  mTLS origin-authentication test (openssl not found)"
fi

# --- dead backend -> fast 502 -------------------------------------------
kill "$BACKEND_PID"
wait "$BACKEND_PID" 2>/dev/null || true
BACKEND_PID=""
START_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
code="$(status_of -H "Host: $UUID.$BASE_DOMAIN" "http://127.0.0.1:$HTTP_PORT/")"
END_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
ELAPSED=$((END_MS - START_MS))
[ "$code" = "502" ] || fail "dead backend expected 502, got $code"
[ "$ELAPSED" -lt 6000 ] || fail "dead backend took ${ELAPSED}ms (should fail fast)"
pass "dead backend -> 502 in ${ELAPSED}ms"

# --- old config: no uuid, still registers --------------------------------
"$BIN/meshly-core-client" run -c "$WORK/client2.toml" >"$WORK/client2.log" 2>&1 &
CLIENT2_PID=$!
wait_for_log "$WORK/client2.log" "server registered service"
pass "client without uuid registers normally (group path unchanged)"

# --- new client vs old server: degrade, do not crash ---------------------
"$BIN/meshly-core-server" -c "$WORK/old-server.toml" >"$WORK/old-server.log" 2>&1 &
OLD_SERVER_PID=$!
sleep 2
"$BIN/meshly-core-client" run -c "$WORK/old-client.toml" >"$WORK/old-client.log" 2>&1 &
OLD_CLIENT_PID=$!
wait_for_log "$WORK/old-client.log" "public endpoint unavailable" 30
kill -0 "$OLD_CLIENT_PID" 2>/dev/null || fail "old-client exited after a refused Publish"
grep -q "server registered service" "$WORK/old-client.log" \
  || fail "old-client did not register its service"
pass "uuid client on a server without [http]: warns, stays alive, group path works"

# --- operator status -----------------------------------------------------
# Logging goes to stdout, the JSON starts at the first line beginning with `{`.
"$BIN/meshly-core-server" --status -c "$WORK/server.toml" 2>/dev/null \
  | sed -n '/^{/,$p' >"$WORK/server-status.json"
python3 -c '
import json, sys
d = json.load(open("'"$WORK/server-status.json"'"))
assert "public_http" in d, d
assert d["public_http"]["base_domain"] == "'"$BASE_DOMAIN"'", d
assert d["public_http"]["tls"] is False, d
print("status keys:", sorted(d))
' || fail "server --status missing public_http"
pass "server --status reports the public ingress"

echo
echo "ALL E2E CHECKS PASSED (workdir: $WORK)"
grep -h "public ingress request" "$WORK/server.log" | tail -3 || true
