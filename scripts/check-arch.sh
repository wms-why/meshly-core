#!/usr/bin/env bash
#
# Architectural gates for meshly-core. See AGENTS.md ("Architectural rules").
#
#   R1  no `#[path = "..."]` source includes in crates/
#   R2  no project phase tags in crates/, AGENTS.md, docs/, examples/ or scripts/
#   R3  ALPN bytes constructed only in crates/common/src/alpn.rs
#   R6  default origins written only in crates/common/src/defaults.rs (tests excepted)
#   R7  no aws-lc-rs / aws-lc-sys in Cargo.lock (ring-only TLS crypto)
#
# These are hard gates: any hit exits non-zero.
#
# Works on macOS (BSD userland) and Ubuntu. Uses ripgrep when present and falls
# back to `grep -Enr`; both are driven by the same POSIX ERE patterns.
#
# Usage:
#   ./scripts/check-arch.sh        # run every gate
#   ./scripts/check-arch.sh --help

set -euo pipefail

usage() {
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
    case "$arg" in
        -h | --help)
            usage
            exit 0
            ;;
        *)
            printf 'check-arch: unknown argument: %s\n' "$arg" >&2
            printf 'try: ./scripts/check-arch.sh --help\n' >&2
            exit 2
            ;;
    esac
done

# Always run from the repository root so the reported paths are stable.
cd "$(dirname "$0")/.."

# --- search backends -------------------------------------------------------

# Patterns are POSIX ERE without `\b`/\s, which GNU grep, BSD grep and ripgrep
# all accept: `\b` is an extension that BSD grep does not guarantee.
# R1: `#[path` followed by optional spaces/tabs and `=`.
PAT_R1='#\[path[[:space:]]*='
# R2: `P` + one digit, delimited by non-identifier characters.
PAT_PHASE='(^|[^A-Za-z0-9_])P[1-9]([^A-Za-z0-9_]|$)'
# R3: a hardcoded ALPN byte-string or string literal.
PAT_ALPN='b"meshly-core/|"meshly-core/'
# R6: one of the placeholder default origins (production origins are build-time only).
PAT_DEFAULT_ORIGIN='meshly(-server)?\.invalid'
# R7: a forbidden C/CMake TLS crypto package in the dependency lock.
PAT_AWSLC='name = "aws-lc-(rs|sys)"'

have_rg=0
if command -v rg >/dev/null 2>&1; then
    have_rg=1
fi

# search <pattern> <path>...
# Prints `path:line:text` records, one per line. Never fails the script.
search() {
    local pattern="$1"
    shift
    if [ "$have_rg" -eq 1 ]; then
        rg --no-heading --line-number --color never --no-messages \
            -e "$pattern" "$@" || true
    else
        grep -Enr --exclude-dir=.git -- "$pattern" "$@" || true
    fi
}

# count_records <text> -> number of non-empty lines
count_records() {
    if [ -z "$1" ]; then
        printf '0'
    else
        printf '%s\n' "$1" | grep -c . || true
    fi
}

failures=0

report_failure() {
    printf '\n%s\n' "$1" >&2
    failures=$((failures + 1))
}

printf 'check-arch: %s backend\n' "$([ "$have_rg" -eq 1 ] && printf 'ripgrep' || printf 'grep -Enr')"

# --- R1: no #[path] source includes ---------------------------------------

r1_hits="$(search "$PAT_R1" crates)"
r1_count="$(count_records "$r1_hits")"

if [ "$r1_count" -gt 0 ]; then
    printf '%s\n' "$r1_hits" >&2
    report_failure "FAIL: R1 found $r1_count #[path] source include(s) — use a library target and the crate's public API"
else
    printf 'ok: R1 no #[path] source includes\n'
fi

# --- R2: no project phase tags --------------------------------------------

r2_hits="$(search "$PAT_PHASE" crates AGENTS.md docs examples scripts)"
r2_count="$(count_records "$r2_hits")"

if [ "$r2_count" -gt 0 ]; then
    printf '%s\n' "$r2_hits" >&2
    report_failure "FAIL: R2 found $r2_count project phase tag(s) in crates/, AGENTS.md, docs/, examples/ or scripts/ — use domain terms instead"
else
    printf 'ok: R2 no project phase tags\n'
fi

# --- R3: ALPN single source of truth --------------------------------------

# Everything outside alpn.rs must call alpn_control() / alpn_data() /
# alpn_for_service(). Comment lines and the unrelated config-directory paths
# (`meshly-core/state`, `meshly-core/license.json`) are not ALPN literals.
r3_all="$(search "$PAT_ALPN" crates)"
r3_hits="$(printf '%s\n' "$r3_all" \
    | grep -v '^crates/common/src/alpn\.rs:' \
    | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' \
    | grep -vE 'meshly-core/(state|license\.json|auth\.json|identity\.key)' \
    || true)"
r3_count="$(count_records "$r3_hits")"

if [ "$r3_count" -gt 0 ]; then
    printf '%s\n' "$r3_hits" >&2
    report_failure "FAIL: R3 found $r3_count hardcoded meshly-core ALPN literal(s) outside crates/common/src/alpn.rs — use alpn_control() / alpn_data() / alpn_for_service()"
else
    printf 'ok: R3 ALPN bytes come from crates/common/src/alpn.rs only\n'
fi

# --- R6: default origins have one source ----------------------------------

# The placeholder defaults may only be spelled in `common::defaults` (and in
# integration tests under `crates/*/tests/`). Everything else goes through
# DEFAULT_SERVER_URL / DEFAULT_WEB_URL (or the env overrides). Production
# origins are never committed; release builds inject them from secrets.
r6_all="$(search "$PAT_DEFAULT_ORIGIN" crates examples scripts)"
r6_hits="$(printf '%s\n' "$r6_all" \
    | grep -v '^crates/common/src/defaults\.rs:' \
    | grep -vE '^crates/[^/]+/tests/' \
    || true)"
r6_count="$(count_records "$r6_hits")"

if [ "$r6_count" -gt 0 ]; then
    printf '%s\n' "$r6_hits" >&2
    report_failure "FAIL: R6 found $r6_count hardcoded default origin(s) — use common::defaults::{DEFAULT_SERVER_URL, DEFAULT_WEB_URL} or a placeholder"
else
    printf 'ok: R6 default origins live in crates/common/src/defaults.rs only\n'
fi

# --- R7: pure-Rust ring TLS crypto ----------------------------------------

r7_hits="$(search "$PAT_AWSLC" Cargo.lock)"
r7_count="$(count_records "$r7_hits")"

if [ "$r7_count" -gt 0 ]; then
    printf '%s\n' "$r7_hits" >&2
    report_failure "FAIL: R7 found $r7_count aws-lc package entry(ies) in Cargo.lock — keep TLS on the pure-Rust ring provider"
else
    printf 'ok: R7 no aws-lc-rs / aws-lc-sys in Cargo.lock\n'
fi

# --- verdict --------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
    printf '\ncheck-arch: %s rule(s) failed\n' "$failures" >&2
    exit 1
fi

printf 'check-arch: ok\n'
