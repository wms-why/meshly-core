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
#   - proxy headers are ignored unless the peer is a trusted proxy;
#   - a client without `uuid` still works (old config);
#   - a client with `uuid` against a server without `[http]` degrades
#     instead of crashing;
#   - a TLS listener (openssl self-signed) carries a full tunneled request.
#
# Usage: scripts/e2e-public-http.sh [workdir]
# Requires: cargo-built target/debug binaries, curl, python3.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/target/debug"
WORK="${1:-$(mktemp -d -t meshly-e2e-XXXXXX)}"
BASE_DOMAIN="meshly-server.mysoul.fun"
UUID="3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70"
UUID2="9c2e6f8b-1d3a-4a10-8b1d-3a5c703f2a1c"
TLS_UUID="5c703f2a-1c9e-4b4d-8a10-9c2e6f8b1d3a"
HTTP_PORT=18088
HTTP2_PORT=18089
TLS_PORT=18093
BACKEND_PORT=18081
GROUP_TOKEN="e2e-group-token"

SERVER_PID=""
CLIENT_PID=""
CLIENT2_PID=""
OLD_SERVER_PID=""
OLD_CLIENT_PID=""
TLS_SERVER_PID=""
TLS_CLIENT_PID=""
BACKEND_PID=""

cleanup() {
  for pid in "$CLIENT_PID" "$CLIENT2_PID" "$OLD_CLIENT_PID" "$TLS_CLIENT_PID" "$SERVER_PID" "$OLD_SERVER_PID" "$TLS_SERVER_PID" "$BACKEND_PID"; do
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
else
  echo "SKIP  TLS test (openssl not found)"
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
