#!/usr/bin/env bash
# Deploy meshly-core-server to a Linux host behind Caddy.
#
#   scripts/deploy-server.sh --host root@192.243.115.247 \
#     --group-token-file ./group-token.txt
#
# What it does, in one command:
#
#   1. preflight   local tools + the remote tools the install needs
#   2. build       cross-compile `meshly-core-server` for the remote (cross)
#   3. stage       tar: binary + templates + systemd unit + Caddy snippet + self
#   4. upload      one `ssh … tar xzf -` stream (no clone, no scp fan-out)
#   5. install     user/dirs, binary (.new + mv), the CF CA, server.toml
#   6. systemd     unit, daemon-reload, enable, restart, wait for the ingress
#   7. caddy       install the snippet, import/reload or print the one line
#   8. self-check  plain HTTP curl must reach meshly: 404 for an unknown uuid,
#                  400 without a Host, and 200 on the apex discovery document
#                  whose node_id equals this host's `id --quiet`
#
# Topology it installs (see deploy/README.md for the picture):
#
#   visitor → Cloudflare (orange cloud, AOP client cert)
#           → Caddy :443  *.meshly-server.mysoul.fun
#                         tls { client_auth { require_and_verify, CF AOP CA } }
#                         reverse_proxy http://127.0.0.1:8443
#           → meshly-core-server  127.0.0.1:8443, plaintext, no client cert
#
# One certificate, and Cloudflare issues it: hop 1 is Authenticated Origin
# Pulls, whose CA is a public file we only install. Hop 2 is plain HTTP on
# loopback — no CA, no leaf, no client certificate to issue or rotate.
#
# meshly is still unreachable from the internet because it binds loopback;
# `trusted_proxy_cidrs = ["127.0.0.1/32", "::1/128"]` in server.toml is what
# lets it believe the visitor address Caddy forwards, and it names our own
# front proxy — it is not an internet allow-list.
#
# Nothing here is destructive to a working install: the previous binary is
# kept as `meshly-core-server.bak`, the previous config as
# `server.toml.bak.<timestamp>`, and the main Caddyfile is never edited unless
# `--patch-caddyfile` is passed (and then only after a backup + validation).
set -euo pipefail

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------
DEFAULT_BASE_DOMAIN="meshly-server.mysoul.fun"
DEFAULT_LISTEN="127.0.0.1:8443"
DEFAULT_GROUP_NAME="meshly"
DEFAULT_CADDYFILE="/etc/caddy/Caddyfile"

# SHA-256 of crates/server/assets/cloudflare-origin-pull-ca.pem. A mismatch is
# a warning, not a failure: Cloudflare rotates this CA and the asset is what
# we ship, not what the zone currently uses. Computing it needs `openssl`,
# which is therefore optional: without it the fingerprint check is skipped.
CF_AOP_FINGERPRINT="9A:1A:C2:B4:BE:15:F9:F2:7E:EE:20:A7:34:CB:A4:E9:89:8F:61:00:1B:3B:D7:C8:4B:69:B5:6A:3E:25:A2:B9"

IGNORE="public HTTP ingress listening"
WAIT_SECS=25

SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
SCRIPT_FILE="$SCRIPT_DIR/$(basename "$SCRIPT_PATH")"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# ---------------------------------------------------------------------------
# output helpers. Every failure names the step that failed.
# ---------------------------------------------------------------------------
STEP_TOTAL=11
STEP_NO=0
step() {
  STEP_NO=$((STEP_NO + 1))
  printf '\n==> [%d/%d] %s\n' "$STEP_NO" "$STEP_TOTAL" "$*"
}
note() { printf '    %s\n' "$*"; }
ok() { printf '    ok   %s\n' "$*"; }
warn() { printf '    WARN %s\n' "$*" >&2; }
die() {
  if [ "${STEP_NO:-0}" -eq 0 ]; then
    printf '\nERROR: %s\n' "$*" >&2
  else
    printf '\nERROR (step %d/%d: %s): %s\n' "$STEP_NO" "$STEP_TOTAL" "${STEP_NAME:-setup}" "$*" >&2
  fi
  exit 1
}
# `step` also records the label used by `die`.
STEP_NAME=""
begin() { STEP_NAME="$1"; step "$*"; }

usage() {
  cat <<'EOF'
Deploy meshly-core-server to a Linux host behind Caddy.

The origin is reached over loopback plain HTTP: Cloudflare -> Caddy :443
(Authenticated Origin Pulls) -> http://127.0.0.1:8443. Only Cloudflare's own
certificate is involved; this deployment manages no keys of its own.

Usage:
  scripts/deploy-server.sh --host root@192.243.115.247 \
    (--group-token-file ./group-token.txt | --group-token-stdin) \
    [options]

Required:
  --host USER@HOST            ssh target; root, or a user with passwordless sudo
  --group-token-file PATH     file holding the shared group token (one line)
  --group-token-stdin         read the token from stdin instead
                              e.g. printf '%s' "$TOKEN" | scripts/deploy-server.sh ...

Options:
  --base-domain DOMAIN        public wildcard suffix (default: meshly-server.mysoul.fun)
  --listen ADDR:PORT          meshly ingress bind address (default: 127.0.0.1:8443)
                              must be loopback: Caddy is the only client
  --target TRIPLE             rust target triple (default: inferred from the
                              remote `uname -m`, e.g. x86_64-unknown-linux-musl)
  --group-name NAME           [[group]] name in server.toml (default: meshly)
  --caddyfile PATH            main Caddyfile (default: /etc/caddy/Caddyfile)
  --dry-run                   print every step and the rendered files, run nothing
  --no-restart                install everything but do not restart the service
  --patch-caddyfile           add the `import` line to the Caddyfile for you
                              (backup + caddy validate before it is moved in)
  --keep-staging              leave the remote staging directory in place

What lands where (all on the remote host):
  /usr/local/bin/meshly-core-server                     the binary (+ .bak)
  /var/lib/meshly/server.key                            iroh identity (created once)
  /etc/meshly/server.toml                               0640 root:meshly
  /etc/meshly/tls/cloudflare-origin-pull-ca.pem         Cloudflare AOP trust anchor
  /etc/caddy/meshly-server.caddy                        the site block
  /etc/systemd/system/meshly-core-server.service

No certificate is generated here: hop 1 uses the CA Cloudflare signs with,
and hop 2 is plaintext on loopback. The group token is never printed, and
neither is any private key.
EOF
}

# ---------------------------------------------------------------------------
# options
# ---------------------------------------------------------------------------
HOST=""
BASE_DOMAIN="$DEFAULT_BASE_DOMAIN"
LISTEN="$DEFAULT_LISTEN"
GROUP_NAME="$DEFAULT_GROUP_NAME"
TOKEN_FILE=""
TOKEN_STDIN=0
TARGET=""
DRY_RUN=0
NO_RESTART=0
PATCH_CADDYFILE=0
CADDYFILE="$DEFAULT_CADDYFILE"
KEEP_STAGING=0
REMOTE_INSTALL=0
STAGING=""
RP="/"
SANDBOX=0

need_arg() { [ $# -ge 2 ] && [ -n "$2" ] || die "option $1 needs a value"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --host) need_arg "$@"; HOST="$2"; shift 2 ;;
    --host=*) HOST="${1#*=}"; shift ;;
    --base-domain) need_arg "$@"; BASE_DOMAIN="$2"; shift 2 ;;
    --base-domain=*) BASE_DOMAIN="${1#*=}"; shift ;;
    --listen) need_arg "$@"; LISTEN="$2"; shift 2 ;;
    --listen=*) LISTEN="${1#*=}"; shift ;;
    --group-name) need_arg "$@"; GROUP_NAME="$2"; shift 2 ;;
    --group-name=*) GROUP_NAME="${1#*=}"; shift ;;
    --group-token-file) need_arg "$@"; TOKEN_FILE="$2"; shift 2 ;;
    --group-token-file=*) TOKEN_FILE="${1#*=}"; shift ;;
    --group-token-stdin) TOKEN_STDIN=1; shift ;;
    --target) need_arg "$@"; TARGET="$2"; shift 2 ;;
    --target=*) TARGET="${1#*=}"; shift ;;
    --caddyfile) need_arg "$@"; CADDYFILE="$2"; shift 2 ;;
    --caddyfile=*) CADDYFILE="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-restart) NO_RESTART=1; shift ;;
    --patch-caddyfile) PATCH_CADDYFILE=1; shift ;;
    --keep-staging) KEEP_STAGING=1; shift ;;
    # internal: run the install half on the remote host (the local half uploads
    # this very script into the staging directory and invokes it again).
    --remote-install) REMOTE_INSTALL=1; shift ;;
    --staging) need_arg "$@"; STAGING="$2"; shift 2 ;;
    --staging=*) STAGING="${1#*=}"; shift ;;
    --root) need_arg "$@"; RP="$2"; shift 2 ;;  # test hook: install under a prefix
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

# ---------------------------------------------------------------------------
# paths. `$RP` is "/" in production; anything else is the local test hook used
# by `deploy/README.md` ("verify the file layout without a server").
# ---------------------------------------------------------------------------
[ -z "$RP" ] && RP="/"
case "$RP" in
  */) ;;
  *) RP="$RP/" ;;
esac
if [ "$RP" != "/" ]; then SANDBOX=1; fi

ETC_MESHLY="${RP}etc/meshly"
TLS_DIR="$ETC_MESHLY/tls"
CONF="$ETC_MESHLY/server.toml"
STATE_DIR="${RP}var/lib/meshly"
IDENTITY="$STATE_DIR/server.key"
BIN_DIR="${RP}usr/local/bin"
BIN="$BIN_DIR/meshly-core-server"
UNIT="${RP}etc/systemd/system/meshly-core-server.service"
SNIPPET="${RP}etc/caddy/meshly-server.caddy"

# ---------------------------------------------------------------------------
# template rendering (awk, no envsubst: BSD awk and gawk both work)
# ---------------------------------------------------------------------------
# Replaces every ${NAME} with $NAME from the environment on the line being
# printed. Fails loudly on a placeholder nobody defined instead of emitting a
# broken config.
render_template() {
  awk '
    {
      line = $0
      out = ""
      while (match(line, /\$\{[A-Za-z_][A-Za-z0-9_]*\}/)) {
        name = substr(line, RSTART + 2, RLENGTH - 3)
        if (!(name in ENVIRON)) {
          printf "render_template: %s:%d uses undefined placeholder ${%s}\n", FILENAME, FNR, name > "/dev/stderr"
          exit 3
        }
        out = out substr(line, 1, RSTART - 1) ENVIRON[name]
        line = substr(line, RSTART + RLENGTH)
      }
      print out line
    }
  ' "$1"
}

new_uuid() {
  # canonical lowercase v4 out of /dev/urandom; no uuidgen dependency
  local hex
  hex="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
  printf '%s-%s-4%s-a%s-%s\n' \
    "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "${hex:17:3}" "${hex:20:12}"
}

is_loopback() {
  case "${1%:*}" in
    127.*|localhost|'[::1]'|'::1') return 0 ;;
    *) return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# group token
# ---------------------------------------------------------------------------
GROUP_TOKEN=""
read_token() {
  if [ -n "$TOKEN_FILE" ] && [ "$TOKEN_STDIN" = 1 ]; then
    die "pass either --group-token-file or --group-token-stdin, not both"
  fi
  if [ -n "$TOKEN_FILE" ]; then
    [ -r "$TOKEN_FILE" ] || die "cannot read --group-token-file $TOKEN_FILE"
    # a single line; tolerate a trailing newline / CRLF
    GROUP_TOKEN="$(tr -d '\r\n' <"$TOKEN_FILE")"
  elif [ "$TOKEN_STDIN" = 1 ]; then
    GROUP_TOKEN="$(cat)"
    GROUP_TOKEN="${GROUP_TOKEN%$'\r'}"
  else
    die "a group token is required: --group-token-file PATH or --group-token-stdin
       (clients present it, so it has to match what they have)"
  fi
  [ -n "$GROUP_TOKEN" ] || die "the group token is empty"
  case "$GROUP_TOKEN" in
    g1:*) die "the group token must not start with 'g1:' — that prefix is reserved for
       name+password scope keys; pick a different token" ;;
  esac
  case "$GROUP_TOKEN" in
    *[!A-Za-z0-9._~+/=-]*) die "the group token contains characters that are not safe in a TOML
       string; use only A-Z a-z 0-9 . _ ~ + / = -" ;;
  esac
  if [ "${#GROUP_TOKEN}" -lt 16 ]; then
    warn "the group token is only ${#GROUP_TOKEN} characters; use at least 16 random ones"
  fi
}
# Never print the token: this is the only place it appears, and only for
# --dry-run output.
masked_token() { printf '<<withheld: %d chars>>' "${#GROUP_TOKEN}"; }

# ---------------------------------------------------------------------------
# step 1: local preflight
# ---------------------------------------------------------------------------
RUST_HOST_TRIPLE=""
CROSS_NEEDED=0

preflight_local() {
  begin "preflight (local)"
  local missing=""
  for c in cargo rustc ssh tar gzip awk od; do
    command -v "$c" >/dev/null 2>&1 || missing="$missing $c"
  done
  [ -z "$missing" ] || die "missing local tool(s):$missing
       cargo/rustc → https://rustup.rs ; ssh/tar/gzip/awk/od ship with macOS"
  RUST_HOST_TRIPLE="$(rustc -vV | awk '/^host: /{print $2}')"
  [ -n "$RUST_HOST_TRIPLE" ] || die "could not read the host triple from 'rustc -vV'"
  note "cargo $(cargo --version | awk '{print $2}') host=$RUST_HOST_TRIPLE"
  note "rendering uses awk + sed only (no envsubst, no jq, no rsync)"
}

preflight_cross() {
  [ "$CROSS_NEEDED" = 1 ] || return 0
  command -v cross >/dev/null 2>&1 || die "cross is required to build for $TARGET on $RUST_HOST_TRIPLE
       install: cargo install cross --locked
       (cross needs a container runtime: docker or podman)"
  note "cross $(cross --version 2>/dev/null | tail -n1) for $TARGET"
  if ! { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; } &&
     ! { command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; }; then
    warn "no working docker/podman found: 'cross build' will fail until a container runtime is up"
  fi
}

# ---------------------------------------------------------------------------
# step 2: remote probe (read-only) — architecture, tools, sudo, caddy version
# ---------------------------------------------------------------------------
PROBE_ARCH=""
PROBE_CADDY_VERSION=""
PROBE_CADDY_MAJOR=""
PROBE_CADDY_MINOR=""

probe_remote() {
  begin "preflight (remote $HOST)"
  local out
  if ! out="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" bash -s <<'PROBE'
set -u
printf 'arch=%s\n' "$(uname -m)"
printf 'os=%s\n' "$(uname -s)"
for t in bash tar gzip systemctl journalctl caddy openssl curl useradd runuser; do
  if command -v "$t" >/dev/null 2>&1; then printf 'tool.%s=yes\n' "$t"; else printf 'tool.%s=no\n' "$t"; fi
done
printf 'caddy_version=%s\n' "$(caddy version 2>/dev/null | head -n1 || true)"
if [ "$(id -u)" -eq 0 ]; then
  printf 'privilege=root\n'
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  printf 'privilege=sudo\n'
else
  printf 'privilege=none\n'
fi
if id -u meshly >/dev/null 2>&1; then printf 'user_meshly=yes\n'; else printf 'user_meshly=no\n'; fi
PROBE
  )"; then
    die "cannot run a command on $HOST over ssh (BatchMode, no password prompt).
       - log in once by hand so the host key is known:  ssh $HOST true
       - make sure your key/agent is loaded:            ssh-add -l
       - the script never prompts, so key auth (or a ssh config entry) is required"
  fi
  PROBE_ARCH="$(printf '%s\n' "$out" | sed -n 's/^arch=//p')"
  PROBE_CADDY_VERSION="$(printf '%s\n' "$out" | sed -n 's/^caddy_version=v\{0,1\}//p')"

  local missing="" t priv
  for t in bash tar gzip systemctl journalctl caddy curl; do
    case "$out" in
      *"tool.$t=yes"*) ;;
      *) missing="$missing $t" ;;
    esac
  done
  [ -z "$missing" ] || die "the remote host is missing required tool(s):$missing
       systemd must be the init system, Caddy must already be installed and
       serving :443 for other sites (apt install caddy / see deploy/README.md)"
  case "$out" in
    *"tool.openssl=yes"*) note "openssl present: the Cloudflare CA fingerprint is checked" ;;
    *) warn "no openssl on $HOST: the Cloudflare Origin Pull CA fingerprint check
         will be skipped (the CA file is still installed). Install openssl if
         you want that check." ;;
  esac
  priv="$(printf '%s\n' "$out" | sed -n 's/^privilege=//p')"
  [ "$priv" != "none" ] || die "need root or passwordless sudo on $HOST (this is a non-interactive
       script, so a sudo password prompt would hang)"
  note "remote: $(printf '%s\n' "$out" | sed -n 's/^os=//p')/$PROBE_ARCH, privilege=$priv"
  note "caddy ${PROBE_CADDY_VERSION:-unknown}"
  if [ -n "$PROBE_CADDY_VERSION" ]; then
    PROBE_CADDY_MAJOR="$(printf '%s' "$PROBE_CADDY_VERSION" | cut -d. -f1)"
    PROBE_CADDY_MINOR="$(printf '%s' "$PROBE_CADDY_VERSION" | cut -d. -f2)"
    if [ -n "$PROBE_CADDY_MAJOR" ] && [ -n "$PROBE_CADDY_MINOR" ]; then
      if [ "$PROBE_CADDY_MAJOR" -lt 2 ] ||
         { [ "$PROBE_CADDY_MAJOR" -eq 2 ] && [ "$PROBE_CADDY_MINOR" -lt 5 ]; }; then
        die "Caddy $PROBE_CADDY_VERSION is too old: client_auth and the
       reverse_proxy 'tls_client_auth' option need Caddy >= 2.5"
      fi
    fi
  fi
}

infer_target() {
  case "$PROBE_ARCH" in
    x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
    armv7l|armv7) TARGET="armv7-unknown-linux-musleabihf" ;;
    i686|i386) TARGET="i686-unknown-linux-musl" ;;
    *) die "unsupported remote architecture '$PROBE_ARCH';
       pass --target explicitly (e.g. --target x86_64-unknown-linux-musl)" ;;
  esac
  note "target: $TARGET (from remote uname -m = $PROBE_ARCH)"
}

# ---------------------------------------------------------------------------
# step 3: build
# ---------------------------------------------------------------------------
BUILT_BIN=""
build_server() {
  begin "build meshly-core-server for $TARGET"
  [ -d "$ROOT_DIR/crates/server" ] || die "no crates/server in $ROOT_DIR — run this from a
       meshly-core checkout"
  if [ "$TARGET" = "$RUST_HOST_TRIPLE" ]; then
    note "target == host triple: using cargo"
    CROSS_NEEDED=0
    ( cd "$ROOT_DIR" && cargo build --release -p meshly-core-server --target "$TARGET" )
    BUILT_BIN="$ROOT_DIR/target/$TARGET/release/meshly-core-server"
  else
    CROSS_NEEDED=1
    preflight_cross
    note "cross build --release -p meshly-core-server --target $TARGET"
    ( cd "$ROOT_DIR" && cross build --release -p meshly-core-server --target "$TARGET" )
    BUILT_BIN="$ROOT_DIR/target/$TARGET/release/meshly-core-server"
  fi
  [ -x "$BUILT_BIN" ] || die "build finished but $BUILT_BIN is missing; check the cargo output above"
  ok "$BUILT_BIN ($(du -h "$BUILT_BIN" | awk '{print $1}'))"
  # Run it if this machine can: a linux/musl binary on macOS cannot exec, and
  # that is expected — say so instead of pretending it was verified.
  local ver
  if ver="$("$BUILT_BIN" --version 2>&1)"; then
    ok "local run: $ver"
  else
    warn "cannot execute the cross-compiled binary here ($RUST_HOST_TRIPLE): skipped the
         '--version' smoke test; the remote install repeats it after uploading"
  fi
}

# ---------------------------------------------------------------------------
# step 4: stage + upload
# ---------------------------------------------------------------------------
STAGE=""
REMOTE_STAGE=""

cleanup_stage() {
  if [ -n "${STAGE:-}" ] && [ -d "$STAGE" ]; then rm -rf "$STAGE"; fi
  return 0
}
trap cleanup_stage EXIT

stage_and_upload() {
  begin "stage and upload to $HOST"
  STAGE="$(mktemp -d "${TMPDIR:-/tmp}/meshly-deploy.XXXXXX")"
  mkdir -p "$STAGE/deploy/caddy" "$STAGE/deploy/systemd"
  cp "$BUILT_BIN" "$STAGE/meshly-core-server"
  cp "$SCRIPT_FILE" "$STAGE/deploy-server.sh"
  cp "$ROOT_DIR/deploy/meshly-server.toml.tmpl" "$STAGE/deploy/"
  cp "$ROOT_DIR/deploy/caddy/meshly-server.caddy" "$STAGE/deploy/caddy/"
  cp "$ROOT_DIR/deploy/systemd/meshly-core-server.service" "$STAGE/deploy/systemd/"
  cp "$ROOT_DIR/crates/server/assets/cloudflare-origin-pull-ca.pem" "$STAGE/"
  # The token travels inside the tar stream and is deleted from the remote
  # staging directory as soon as server.toml is rendered.
  ( umask 077; printf '%s' "$GROUP_TOKEN" >"$STAGE/group-token" )
  note "staged $(find "$STAGE" -type f | wc -l | tr -d ' ') files (group token 0600, never printed)"
  REMOTE_STAGE="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" \
    'd=$(mktemp -d /var/tmp/meshly-deploy.XXXXXX) && chmod 700 "$d" && printf "%s" "$d"')" ||
    die "could not create a staging directory on $HOST"
  note "remote staging: $REMOTE_STAGE"
  if ! tar -czf - -C "$STAGE" . | ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" \
      "tar -xzf - -C '$REMOTE_STAGE'"; then
    die "upload to $HOST:$REMOTE_STAGE failed (tar/ssh stream broke)"
  fi
  ok "uploaded $(du -sh "$STAGE" | awk '{print $1}') (uncompressed) in one tar pipe"
}

run_remote_install() {
  begin "install on $HOST"
  local -a args cmd
  args=(--remote-install --staging "$REMOTE_STAGE"
    --base-domain "$BASE_DOMAIN"
    --listen "$LISTEN"
    --group-name "$GROUP_NAME"
    --group-token-file "$REMOTE_STAGE/group-token"
    --caddyfile "$CADDYFILE")
  [ "$RP" != "/" ] && args=("${args[@]}" --root "$RP")
  [ "$NO_RESTART" = 1 ] && args=("${args[@]}" --no-restart)
  [ "$PATCH_CADDYFILE" = 1 ] && args=("${args[@]}" --patch-caddyfile)
  cmd="bash $(printf '%q' "$REMOTE_STAGE/deploy-server.sh")"
  local a
  for a in "${args[@]}"; do cmd="$cmd $(printf '%q' "$a")"; done
  if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" "$cmd"; then
    die "the remote install failed (see the output above).
       Nothing else was touched. The staging directory is kept for debugging:
         ssh $HOST 'ls $REMOTE_STAGE'
       and the service log is:
         ssh $HOST 'journalctl -u meshly-core-server -n 50 --no-pager'"
  fi
  if [ "$KEEP_STAGING" = 1 ]; then
    note "kept remote staging: $REMOTE_STAGE"
  else
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" "rm -rf '$REMOTE_STAGE'" || true
  fi
}

# ---------------------------------------------------------------------------
# --dry-run: print every step and every rendered file, execute nothing
# ---------------------------------------------------------------------------
dry_run() {
  local preview_target
  if [ -n "$TARGET" ]; then
    preview_target="$TARGET"
  else
    preview_target="<inferred from the remote 'uname -m'>"
  fi
  cat <<EOF

DRY RUN — nothing below is executed, nothing is uploaded, the remote host is
not contacted at all (so a missing --target stays unresolved).

  host          $HOST
  target        $preview_target
  base domain   $BASE_DOMAIN
  listen        $LISTEN
  group         $GROUP_NAME
  caddyfile     $CADDYFILE
  restart       $([ "$NO_RESTART" = 1 ] && echo no || echo yes)
  patch caddy   $([ "$PATCH_CADDYFILE" = 1 ] && echo yes || echo "no (print the line instead)")
EOF

  cat <<EOF

==> [1/11] preflight (local)
    done above: cargo, rustc, ssh, tar, gzip, awk, od all present
    (cross --version is checked only when the target differs from the host)

==> [2/11] preflight (remote $HOST)
    would run over ssh (read-only):
      uname -m; command -v {systemctl,journalctl,caddy,openssl,curl,tar,bash};
      caddy version; id -u; sudo -n true; id -u meshly
    (openssl is optional: it only computes the Cloudflare CA fingerprint)

==> [3/11] build
    would run: $([ -n "$TARGET" ] && [ "$TARGET" = "$RUST_HOST_TRIPLE" ] && echo cargo || echo cross) build --release -p meshly-core-server --target ${TARGET:-<triple>}
    would upload: target/${TARGET:-<triple>}/release/meshly-core-server

==> [4/11] stage and upload
    would tar: meshly-core-server, deploy-server.sh, deploy/*.toml.tmpl,
               deploy/caddy/meshly-server.caddy, deploy/systemd/*.service,
               cloudflare-origin-pull-ca.pem, group-token (0600)
    would: tar -czf - -C <stage> . | ssh $HOST 'tar -xzf - -C /var/tmp/meshly-deploy.XXXXXX'

==> [5/11] preflight (remote, in place) then [6/11] user, directories, binary
    would re-check: bash, tar, curl, systemctl, caddy, /run/systemd/system
    would create: /etc/meshly, /etc/meshly/tls, /var/lib/meshly (meshly:meshly)
    would create user: meshly (system, home /var/lib/meshly, nologin)
    would install:   /usr/local/bin/meshly-core-server (+ .bak of the old one)
    would NOT create any certificate: hop 1 trusts Cloudflare's
      Authenticated Origin Pull CA, hop 2 is plaintext on loopback
    would install: /etc/meshly/tls/cloudflare-origin-pull-ca.pem
      (sha256 fingerprint checked when openssl is available)

==> [7/11] Cloudflare CA, then [8/11] render /etc/meshly/server.toml
    mode 0640 root:meshly; the group token stays on the host and is not printed
EOF

  # Render with the real template but a masked token.
  MESHLY_GROUP_TOKEN="$(masked_token)"
  export MESHLY_GROUP_TOKEN MESHLY_BASE_DOMAIN="$BASE_DOMAIN" \
    MESHLY_HTTP_LISTEN="$LISTEN" MESHLY_GROUP_NAME="$GROUP_NAME" \
    MESHLY_STATE_DIR="$STATE_DIR" MESHLY_TLS_DIR="$TLS_DIR"
  printf '    ----8<---- /etc/meshly/server.toml ----8<----\n'
  render_template "$ROOT_DIR/deploy/meshly-server.toml.tmpl" | sed 's/^/    /'
  printf '    ----8<---- end of server.toml ----8<----\n'

  cat <<EOF

==> [9/11] systemd
    would install: /etc/systemd/system/meshly-core-server.service
    would run:     systemctl daemon-reload && systemctl enable meshly-core-server
    would run:     $([ "$NO_RESTART" = 1 ] && echo "nothing (--no-restart)" || echo "systemctl restart meshly-core-server, then wait for '$IGNORE'")
    would then:    meshly-core-server --status -c /etc/meshly/server.toml (as meshly)

==> [10/11] caddy
    would install: /etc/caddy/meshly-server.caddy
    would then:    grep the Caddyfile for an import that covers that path
                   - found:     caddy validate --config $CADDYFILE --adapter caddyfile
                                systemctl reload caddy
                   - not found: $([ "$PATCH_CADDYFILE" = 1 ] && echo "back up to $CADDYFILE.bak.<ts>, append the import, validate, move in, reload" || echo "print the import line and stop (no --patch-caddyfile)")
EOF
  printf '    ----8<---- /etc/caddy/meshly-server.caddy ----8<----\n'
  render_template "$ROOT_DIR/deploy/caddy/meshly-server.caddy" | sed 's/^/    /'
  printf '    ----8<---- end of Caddyfile snippet ----8<----\n'
  cat <<EOF

    note: the snippet above uses the 2.5-2.8 spelling of hop 1's trust
          anchor. On a host with Caddy 2.9+ the install step rewrites it to
          \`trust_pool file\`, which is exactly what the deprecated name maps
          to. A --dry-run does not contact the host, so it cannot know which.
EOF

  cat <<EOF

==> [11/11] self-check (on the host)
    would run (expect 404, i.e. plain HTTP reached meshly, uuid unknown):
      curl -sS -o /dev/null -w '%{http_code}' \\
        -H 'Host: <random uuid>.$BASE_DOMAIN' http://127.0.0.1:${LISTEN##*:}/
    would also run WITHOUT a Host header and expect 400 (Host is the only
      routing input)
    would also assert: --status reports "tls": false and
      "trusted_proxy_cidrs" contains 127.0.0.1/32

Nothing was executed.
EOF
}

# ===========================================================================
# Remote half. Everything below runs on the target host, as the uploaded copy
# of this script (--remote-install).
# ===========================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ] && [ "$SANDBOX" = 0 ]; then SUDO="sudo"; fi

install_dir() { # mode path [group]
  if [ "$SANDBOX" = 1 ] || [ $# -lt 3 ]; then
    $SUDO install -d -m "$1" "$2"
  else
    $SUDO install -d -m "$1" -o root -g "$3" "$2"
  fi
}

install_file() { # mode group src dst
  if [ "$SANDBOX" = 1 ]; then
    $SUDO install -m "$1" "$3" "$4"
  else
    $SUDO install -m "$1" -o root -g "$2" "$3" "$4"
  fi
}

as_meshly() {
  if [ "$(id -u)" -ne 0 ]; then
    $SUDO -u meshly -- "$@"
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u meshly -- "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u meshly -- "$@"
  else
    die "cannot run a command as user meshly: neither runuser nor sudo is available"
  fi
}

ri_tools() {
  begin "preflight (remote, in place)"
  local missing="" t
  local want="bash tar curl"
  [ "$SANDBOX" = 1 ] || want="$want systemctl caddy"
  for t in $want; do
    command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
  done
  [ -z "$missing" ] || die "missing required tool(s) on this host:$missing"
  if [ "$SANDBOX" = 0 ] && [ ! -d /run/systemd/system ]; then
    die "systemd is not the init system here (/run/systemd/system missing);
       this script installs a systemd unit and reloads Caddy through it"
  fi
  # openssl is only used for one optional fingerprint check, so a host without
  # it is fully supported (see ri_cf_ca).
  if command -v openssl >/dev/null 2>&1; then
    ok "tools present (incl. openssl, so the CF CA fingerprint is checked)"
  else
    ok "tools present (no openssl: the CF CA fingerprint check will be skipped)"
  fi
}

ri_dirs() {
  begin "user, directories, binary"
  install_dir 0755 "$ETC_MESHLY"
  install_dir 0755 "$TLS_DIR"
  if [ "$SANDBOX" = 0 ]; then
    if ! id -u meshly >/dev/null 2>&1; then
      command -v useradd >/dev/null 2>&1 || die "user 'meshly' does not exist and useradd is missing"
      $SUDO useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin meshly ||
        die "could not create the 'meshly' system user"
      ok "created user meshly"
    else
      note "user meshly already exists"
    fi
    install_dir 0750 "$STATE_DIR" meshly
    $SUDO chown meshly:meshly "$STATE_DIR"
    $SUDO chmod 0750 "$STATE_DIR"
  else
    install_dir 0750 "$STATE_DIR"
  fi
  ok "$ETC_MESHLY and $STATE_DIR"

  # Binary: .new + mv so a running server is never left with a half-written
  # file. The previous one is kept for rollback.
  install_dir 0755 "$BIN_DIR"
  local tmp="$BIN_DIR/.meshly-core-server.new"
  install_file 0755 root "$STAGE/meshly-core-server" "$tmp" ||
    die "could not write $tmp"
  if [ -f "$BIN" ]; then
    $SUDO cp -p "$BIN" "$BIN.bak" || die "could not back up the current binary to $BIN.bak"
  fi
  $SUDO mv -f "$tmp" "$BIN" || die "could not move $tmp into place"
  if ver="$("$BIN" --version 2>&1)"; then
    ok "$ver → $BIN (previous: $BIN.bak)"
  else
    die "the uploaded binary does not run on this host: $ver
       (wrong --target? check 'uname -m' vs the triple you built)"
  fi
}

ri_cf_ca() {
  begin "Cloudflare origin-pull CA"
  # Hop 1 is Cloudflare -> Caddy, and its trust anchor is a public certificate
  # we only install. Nothing here is generated: there is no hop-2 certificate
  # at all, because Caddy reaches meshly over plain HTTP on loopback.
  install_file 0644 root "$STAGE/cloudflare-origin-pull-ca.pem" \
    "$TLS_DIR/cloudflare-origin-pull-ca.pem" ||
    die "could not install the Cloudflare Origin Pull CA into $TLS_DIR"
  # The fingerprint is a drift detector, not an authority: Cloudflare rotates
  # this CA on its own schedule, and the file we shipped is what Caddy will
  # trust. `openssl` is therefore optional — without it, skip the check and say
  # so rather than failing a deployment that would work.
  if ! command -v openssl >/dev/null 2>&1; then
    warn "openssl is not installed on this host: skipped the Cloudflare Origin Pull
         CA fingerprint check. The CA file is installed and Caddy will trust it."
    return 0
  fi
  local fp
  fp="$(openssl x509 -in "$TLS_DIR/cloudflare-origin-pull-ca.pem" -noout -fingerprint -sha256 2>/dev/null |
    sed 's/.*=//')"
  [ -n "$fp" ] || die "the bundled Cloudflare Origin Pull CA is not a readable certificate"
  if [ "$fp" != "$CF_AOP_FINGERPRINT" ]; then
    warn "Cloudflare Origin Pull CA fingerprint changed (Cloudflare rotated it?):
         expected $CF_AOP_FINGERPRINT
         got      $fp
       Continuing — the file is the trust anchor now. Note it in the deployment log."
  else
    ok "installed, sha256 fingerprint matches the pinned value"
  fi
}


ri_config() {
  begin "render $CONF"
  export MESHLY_GROUP_TOKEN="$GROUP_TOKEN"
  export MESHLY_BASE_DOMAIN="$BASE_DOMAIN"
  export MESHLY_HTTP_LISTEN="$LISTEN"
  export MESHLY_GROUP_NAME="$GROUP_NAME"
  export MESHLY_STATE_DIR="$STATE_DIR"
  local tmp
  tmp="$(mktemp "$ETC_MESHLY/.server.toml.XXXXXX")"
  render_template "$STAGE/deploy/meshly-server.toml.tmpl" >"$tmp" ||
    die "could not render deploy/meshly-server.toml.tmpl (unknown placeholder?)"
  if [ "$SANDBOX" = 0 ]; then
    $SUDO chown root:meshly "$tmp"
  fi
  $SUDO chmod 0640 "$tmp"

  # Prove the rendered file parses *before* replacing the live one: `--status`
  # loads the config, validates [http], and (as user meshly) also creates the
  # identity key with the right owner on a first install.
  local first_identity=0
  [ -f "$IDENTITY" ] || first_identity=1
  local status_out="" status_rc=0
  if [ "$SANDBOX" = 1 ]; then
    status_out="$("$BIN" --status -c "$tmp" 2>&1)" || status_rc=$?
  else
    status_out="$(as_meshly "$BIN" --status -c "$tmp" 2>&1)" || status_rc=$?
  fi
  if [ "$status_rc" -ne 0 ]; then
    $SUDO rm -f "$tmp"
    die "the rendered server.toml does not load (meshly-core-server --status exited $status_rc):
$status_out
       The live $CONF was left untouched."
  fi
  ok "rendered config loads (meshly-core-server --status, exit 0)"

  if [ -f "$CONF" ]; then
    local stamp backup
    stamp="$(date +%Y%m%d-%H%M%S)"
    backup="$CONF.bak.$stamp"
    $SUDO cp -p "$CONF" "$backup" || die "could not back up $CONF"
    note "previous config kept as $backup"
  fi
  $SUDO mv -f "$tmp" "$CONF" || die "could not move the rendered config into place"
  ok "$CONF (0640 root:meshly)"

  # Token file is inside the staging dir; drop it now that it is in the config.
  rm -f "$STAGE/group-token" || true

  local node
  node="$(printf '%s\n' "$status_out" | sed -n 's/^ *"node_id": "\([0-9a-f]\{64\}\)".*/\1/p' | head -n1)"
  if [ "$first_identity" = 1 ] && [ -n "$node" ]; then
    printf '\n    ---------------------------------------------------------------\n'
    printf '    First install: identity key created at %s\n' "$IDENTITY"
    printf '    NodeID: %s\n' "$node"
    printf '    Write it down; clients pin it as [server].node_id.\n'
    printf '    An invite code for one client: meshly-core-server invite --no-url\n'
    printf '    ---------------------------------------------------------------\n\n'
  elif [ -n "$node" ]; then
    note "NodeID: $node"
  fi
}

wait_for_ingress() {
  local i=0 state logs
  while [ "$i" -lt "$WAIT_SECS" ]; do
    state="$($SUDO systemctl is-active meshly-core-server 2>/dev/null || true)"
    if [ "$state" = "active" ]; then
      # Capture first, match with `case`: `journalctl | grep -q` under
      # `set -o pipefail` can fail with SIGPIPE (141) and turn a healthy
      # start into a timeout.
      logs="$($SUDO journalctl -u meshly-core-server -n 200 --no-pager -o cat 2>/dev/null || true)"
      case "$logs" in
        *"$IGNORE"*) return 0 ;;
      esac
    fi
    [ "$state" = "failed" ] && return 1
    i=$((i + 1))
    sleep 1
  done
  return 1
}

ri_systemd() {
  begin "systemd unit"
  install_dir 0755 "${RP}etc/systemd/system"
  install_file 0644 root "$STAGE/deploy/systemd/meshly-core-server.service" "$UNIT" ||
    die "could not install $UNIT"
  if [ "$SANDBOX" = 1 ]; then
    ok "$UNIT (sandbox: no systemctl)"
    return 0
  fi
  $SUDO systemctl daemon-reload || die "systemctl daemon-reload failed"
  $SUDO systemctl enable meshly-core-server >/dev/null 2>&1 ||
    die "systemctl enable meshly-core-server failed"
  if [ "$NO_RESTART" = 1 ]; then
    note "--no-restart: unit installed and enabled, service left as it was"
    return 0
  fi
  $SUDO systemctl restart meshly-core-server ||
    die "systemctl restart failed; journalctl -u meshly-core-server -n 50 --no-pager"
  if wait_for_ingress; then
    ok "service active and logged '$IGNORE'"
    return 0
  fi
  printf '\n    last 20 log lines:\n' >&2
  $SUDO journalctl -u meshly-core-server -n 20 --no-pager -o cat 2>/dev/null | sed 's/^/      /' >&2 || true
  die "the service did not log '$IGNORE' within ${WAIT_SECS}s.
       Look at: journalctl -u meshly-core-server -n 50 --no-pager
       (a missing [http] section, an unreadable TLS key, or a port already in
       use all show up there; $CONF.bak.* still holds the previous config)"
}

caddyfile_imports_snippet() {
  # True when the main Caddyfile already pulls in the snippet: a literal
  # import, a glob that matches it, or an import of the directory holding it.
  local line pat
  while IFS= read -r line; do
    pat="$(printf '%s\n' "$line" | awk '{print $2}')"
    [ -n "$pat" ] || continue
    case "$pat" in
      /*) ;;
      *) pat="$(dirname "$CADDYFILE")/$pat" ;;
    esac
    # directory import: `import /etc/caddy` (or `import conf.d`) pulls in
    # everything directly inside it.
    if [ -d "$pat" ]; then
      case "$SNIPPET" in
        "$pat"/*) return 0 ;;
      esac
      continue
    fi
    # glob import: `import /etc/caddy/*.caddy`
    # shellcheck disable=SC2254
    case "$SNIPPET" in
      $pat) return 0 ;;
    esac
  done < <(grep -E '^[[:space:]]*import[[:space:]]' "$CADDYFILE" 2>/dev/null || true)
  return 1
}

caddy_validate() {
  $SUDO caddy validate --config "$1" --adapter caddyfile
}

# Minor version of the host's Caddy (`2.11.9` -> 11). 0 when it cannot be read,
# which keeps the 2.5-2.8 spelling: the one every supported version accepts.
caddy_minor() {
  local out major minor
  out="$($SUDO caddy version 2>/dev/null | head -n1 || true)"
  out="${out#v}"
  major="$(printf '%s' "$out" | cut -d. -f1)"
  minor="$(printf '%s' "$out" | cut -d. -f2)"
  case "$minor" in ''|*[!0-9]*) minor=0 ;; esac
  case "$major" in ''|*[!0-9]*) major=0 ;; esac
  [ "$major" -gt 2 ] && minor=99
  printf '%s' "$minor"
}

ri_caddy() {
  begin "caddy snippet"
  install_dir 0755 "${RP}etc/caddy"
  # The template carries placeholders (`*.${MESHLY_BASE_DOMAIN}`,
  # `reverse_proxy http://${MESHLY_HTTP_LISTEN}`, the hop-1 CA path), so it must
  # be rendered here: installing the file verbatim would leave a site block that
  # Caddy cannot route anywhere.
  local tmp minor
  tmp="$(mktemp "$STAGE/.meshly-server.caddy.XXXXXX")"
  MESHLY_TLS_DIR="$TLS_DIR"
  export MESHLY_BASE_DOMAIN MESHLY_HTTP_LISTEN MESHLY_TLS_DIR
  render_template "$STAGE/deploy/caddy/meshly-server.caddy" >"$tmp" || {
    rm -f "$tmp"
    die "could not render deploy/caddy/meshly-server.caddy (undefined placeholder?)"
  }
  # Caddy 2.9 renamed the trust anchor of `client_auth` to
  # `trust_pool file <path>`; 2.5–2.8 only know `trusted_ca_cert_file`. Render
  # the spelling this host understands; `caddy validate` below is the backstop,
  # so a wrong guess fails the deploy instead of the site.
  minor="$(caddy_minor)"
  if [ "$minor" -ge 9 ] 2>/dev/null; then
    sed -E -e 's/^([[:space:]]*)trusted_ca_cert_file /\1trust_pool file /' \
      "$tmp" >"$tmp.new" || {
      rm -f "$tmp" "$tmp.new"
      die "could not rewrite the trust-pool directive for Caddy 2.$minor"
    }
    mv -f "$tmp.new" "$tmp" || {
      rm -f "$tmp" "$tmp.new"
      die "could not move the rewritten snippet into place"
    }
    note "Caddy 2.$minor: using trust_pool file"
  else
    note "Caddy ${PROBE_CADDY_VERSION:-unknown}: using the 2.5-2.8 trust directives"
  fi
  install_file 0644 root "$tmp" "$SNIPPET" || {
    rm -f "$tmp"
    die "could not install $SNIPPET"
  }
  rm -f "$tmp"
  ok "$SNIPPET (rendered)"

  if [ ! -f "$CADDYFILE" ]; then
    warn "no Caddyfile at $CADDYFILE: snippet installed, nothing to reload.
         Point Caddy at that path (systemctl cat caddy) or pass --caddyfile."
    return 0
  fi

  if caddyfile_imports_snippet; then
    note "$CADDYFILE already imports the snippet"
    if [ "$SANDBOX" = 1 ]; then
      note "sandbox: not running caddy validate / systemctl reload caddy"
      return 0
    fi
    caddy_validate "$CADDYFILE" || die "caddy validate rejected $CADDYFILE; Caddy was NOT reloaded"
    $SUDO systemctl reload caddy || die "systemctl reload caddy failed (validated OK, but the reload did not)"
    ok "caddy validated and reloaded"
    return 0
  fi

  if [ "$PATCH_CADDYFILE" = 1 ]; then
    local stamp backup candidate
    stamp="$(date +%Y%m%d-%H%M%S)"
    backup="$CADDYFILE.bak.$stamp"
    candidate="$CADDYFILE.candidate.$stamp"
    $SUDO cp -p "$CADDYFILE" "$backup" || die "could not back up $CADDYFILE"
    $SUDO cp -p "$CADDYFILE" "$candidate" || die "could not write $candidate"
    {
      printf '\n# meshly-core public ingress — added by scripts/deploy-server.sh\n'
      printf 'import %s\n' "$SNIPPET"
    } | $SUDO tee -a "$candidate" >/dev/null
    if [ "$SANDBOX" = 1 ]; then
      $SUDO mv -f "$candidate" "$CADDYFILE" || die "could not move the patched Caddyfile into place"
      ok "patched $CADDYFILE (backup: $backup); sandbox: not validated, not reloaded"
      return 0
    fi
    if ! caddy_validate "$candidate"; then
      $SUDO rm -f "$candidate"
      die "the patched Caddyfile failed validation; $CADDYFILE is untouched (backup: $backup)"
    fi
    $SUDO mv -f "$candidate" "$CADDYFILE" || die "could not move the patched Caddyfile into place"
    $SUDO systemctl reload caddy || die "systemctl reload caddy failed after patching"
    ok "patched $CADDYFILE (backup: $backup), validated, reloaded caddy"
    return 0
  fi

  cat <<EOF

    ACTION REQUIRED — $CADDYFILE does not import the meshly snippet.
    Nothing was changed. Add this line once, at the top level of that file:

        import $SNIPPET

    then re-run this script (or pass --patch-caddyfile to let it do that, with
    a timestamped backup and a validate-before-move).
EOF
}

ri_selfcheck() {
  begin "self-check"
  local port host_hdr code no_host uuid out chost
  port="${LISTEN##*:}"
  chost="${LISTEN%:*}"
  case "$chost" in
    0.0.0.0|""|"*") chost=127.0.0.1 ;;
    "::") chost="[::1]" ;;
  esac
  uuid="$(new_uuid)"
  host_hdr="$uuid.$BASE_DOMAIN"

  # 404 = plain HTTP reached meshly and only the uuid was unknown. There is no
  # handshake to line up on hop 2 any more; what this proves is that the bind
  # address, the port and the ingress all agree.
  code="$($SUDO curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
    -H "Host: $host_hdr" "http://$chost:$port/" 2>/dev/null)" ||
    die "the request to http://$chost:$port/ failed.
       - is the service up? journalctl -u meshly-core-server -n 50 --no-pager
       - does $CONF have [http] with listen = $LISTEN?"
  [ "$code" = "404" ] || die "expected HTTP 404 for an unknown uuid, got $code.
       HTTP reached something; check that it was meshly and not another listener."
  ok "plain HTTP reached meshly: 404 for an unknown uuid (as expected)"

  # No Host header at all: 400 proves the Host label is still the only routing
  # input, i.e. nothing started routing by path or by upstream address.
  no_host="$($SUDO curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
    -H 'Host:' "http://$chost:$port/" 2>/dev/null)" || true
  case "$no_host" in
    400) ok "without a Host header: 400 (Host stays the only routing input)" ;;
    *) die "a request WITHOUT a Host header got HTTP ${no_host:-none}, expected 400.
       meshly must reject anything it cannot resolve from the Host label." ;;
  esac

  # Control-plane discovery on the apex Host: this is the exact request a client
  # with no configuration makes (`[server] url` and nothing else). A 200 whose
  # node_id is not this host's identity would hand every fresh client a pin it
  # can never connect to, so both halves are asserted.
  # `$'\n'` so the status code is the last line even though the JSON body is
  # one line of its own.
  local newline=$'\n'
  disc="$($SUDO curl -sS --max-time 10 -w "${newline}%{http_code}" \
    -H "Host: $BASE_DOMAIN" \
    "http://$chost:$port/.well-known/meshly-control.json" 2>/dev/null)" ||
    die "the discovery request to http://$chost:$port/.well-known/meshly-control.json failed.
       - is the service up? journalctl -u meshly-core-server -n 50 --no-pager
       - does $CONF have [http] with listen = $LISTEN?"
  disc_code="${disc##*${newline}}"
  disc_body="${disc%${newline}*}"
  [ "$disc_code" = "200" ] || die "expected HTTP 200 for /.well-known/meshly-control.json on the
       apex host $BASE_DOMAIN, got $disc_code.
       Check that [http].discovery is not false in $CONF and that [http].base_domain is
       $BASE_DOMAIN: the endpoint is served only on the bare base domain."
  disc_node="$(printf '%s' "$disc_body" |
    sed -n 's/.*"node_id"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{64\}\)".*/\1/p' | head -n1)"
  [ -n "$disc_node" ] || die "the discovery document carries no canonical node_id:
       $disc_body"
  want_node="$(as_meshly "$BIN" id --quiet -c "$CONF" 2>/dev/null)" ||
    die "meshly-core-server id --quiet -c $CONF failed (as user meshly)"
  [ "$disc_node" = "$want_node" ] || die "the discovery document advertises node_id
       $disc_node, but this host's identity is $want_node.
       Clients would pin $disc_node and then fail to connect: check that the service runs with
       the identity in $CONF ([common].identity_path)."
  ok "discovery: 200 on the apex, node_id matches this host's identity"

  out="$(as_meshly "$BIN" --status -c "$CONF" 2>/dev/null)" ||
    die "meshly-core-server --status -c $CONF failed (as user meshly)"
  case "$out" in
    *'"tls": false'*) ;;
    *) die "--status does not report \"tls\": false: this deployment is meant to be
       plaintext on loopback. Check [http] for tls_cert / tls_key in $CONF." ;;
  esac
  case "$out" in
    *'"trusted_proxy_cidrs"'*'"127.0.0.1/32"'*) ;;
    *) die "--status does not list 127.0.0.1/32 under trusted_proxy_cidrs.
       Without it Caddy's CF-Connecting-IP is ignored and every visitor shares
       one per-IP bucket. Check [http].trusted_proxy_cidrs in $CONF." ;;
  esac
  ok "--status: tls=false, trusted_proxy_cidrs includes 127.0.0.1/32"
}

remote_main() {
  [ -n "$STAGING" ] || die "--remote-install needs --staging DIR"
  [ -d "$STAGING" ] || die "staging directory $STAGING does not exist"
  STAGE="$STAGING"
  STEP_NO=4       # the local half printed steps 1-4
  STEP_TOTAL=11
  # The staging directory belongs to the local half: it is removed after a
  # successful run and kept for debugging after a failed one, so no EXIT trap
  # here (the trap only knows about the local mktemp directory).
  trap - EXIT
  [ -f "$STAGE/group-token" ] || die "no group-token in $STAGE (the local half did not upload one)"
  TOKEN_FILE="$STAGE/group-token"
  read_token
  ri_tools
  ri_dirs
  ri_cf_ca
  ri_config
  ri_systemd
  ri_caddy
  if [ "$NO_RESTART" = 0 ] && [ "$SANDBOX" = 0 ]; then
    ri_selfcheck
  elif [ "$SANDBOX" = 1 ]; then
    STEP_NO=$((STEP_NO + 1))
    note "sandbox: skipped the self-check (no service was started)"
  else
    STEP_NO=$((STEP_NO + 1))
    note "--no-restart: skipped the self-check (the previous process is still serving)"
  fi
  printf '\nDone. meshly-core-server is installed on this host.\n'
  if [ "$NO_RESTART" = 0 ]; then
    printf 'Next: point DNS for *.%s at Cloudflare (orange cloud) and make sure\n' "$BASE_DOMAIN"
    printf 'the zone keeps Authenticated Origin Pulls on. Then publish a uuid from a client.\n'
  fi
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
main() {
  if [ "$REMOTE_INSTALL" = 1 ]; then
    remote_main
    return
  fi

  [ -n "$HOST" ] || die "--host is required (e.g. --host root@192.243.115.247); try --help"
  case "$BASE_DOMAIN" in
    *[!a-z0-9.-]*) die "--base-domain must be lowercase letters, digits, '-' and '.' only (got $BASE_DOMAIN)" ;;
    .*|*.|*..*) die "--base-domain looks wrong: $BASE_DOMAIN" ;;
  esac
  if ! is_loopback "$LISTEN"; then
    warn "--listen $LISTEN is not loopback: meshly would then be reachable from the
         internet without passing through Caddy. The supported topology binds
         127.0.0.1 and lets Caddy be the only client. Continuing anyway."
  fi
  read_token

  # Local only, and safe in --dry-run: no remote command is ever sent before
  # the dry-run branch, so `--dry-run` cannot touch the server.
  preflight_local
  if [ "$DRY_RUN" = 1 ]; then
    dry_run
    return
  fi

  probe_remote
  [ -n "$TARGET" ] || infer_target

  build_server
  stage_and_upload
  run_remote_install

  printf '\n==> deployed\n'
  note "binary:      $BIN (+ $BIN.bak)"
  note "config:      $CONF (+ $CONF.bak.<timestamp>)"
  note "caddy:       $SNIPPET (hop 1 = CF origin pull, hop 2 = plain HTTP)"
  note "cf ca:      $TLS_DIR/cloudflare-origin-pull-ca.pem (no managed key anywhere)"
  note "rollback:    scripts/deploy-server.sh --host $HOST ... (or) mv $BIN.bak $BIN && systemctl restart meshly-core-server"
}

main "$@"
