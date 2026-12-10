#!/usr/bin/env bash
#
# Architectural gates for meshly-core. See AGENTS.md ("Architectural rules").
#
#   R1  no `#[path = "..."]` source includes in crates/
#   R2  no project phase tags in crates/, AGENTS.md or docs/
#   R3  ALPN bytes constructed only in crates/common/src/alpn.rs
#
# Works on macOS (BSD userland) and Ubuntu. Uses ripgrep when present and falls
# back to `grep -Enr`; both are driven by the same POSIX ERE patterns.
#
# Usage:
#   ./scripts/check-arch.sh                # R1 warns, R2/R3 fail
#   ./scripts/check-arch.sh --strict-r1    # R1 fails too (post-refactor mode)

set -euo pipefail

strict_r1=0

usage() {
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
    case "$arg" in
        --strict-r1) strict_r1=1 ;;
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
# R3: a hardcoded ALPN byte-string literal.
PAT_ALPN='b"meshly-core/'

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
    if [ "$strict_r1" -eq 1 ]; then
        printf '%s\n' "$r1_hits" >&2
        report_failure "FAIL: R1 found $r1_count #[path] includes (--strict-r1)"
    else
        printf 'WARN: R1 found %s legacy #[path] includes; will become error once server lib + e2e crate land\n' "$r1_count"
        printf '      pass --strict-r1 to fail on these\n'
    fi
else
    printf 'ok: R1 no #[path] source includes\n'
fi

# --- R2: no project phase tags --------------------------------------------

r2_hits="$(search "$PAT_PHASE" crates AGENTS.md docs)"
r2_count="$(count_records "$r2_hits")"

if [ "$r2_count" -gt 0 ]; then
    printf '%s\n' "$r2_hits" >&2
    report_failure "FAIL: R2 found $r2_count project phase tag(s) in crates/, AGENTS.md or docs/ — use domain terms instead"
else
    printf 'ok: R2 no project phase tags\n'
fi

# --- R3: ALPN single source of truth --------------------------------------

r3_all="$(search "$PAT_ALPN" crates)"
r3_hits="$(printf '%s\n' "$r3_all" | grep -v '^crates/common/src/alpn\.rs:' || true)"
r3_count="$(count_records "$r3_hits")"

if [ "$r3_count" -gt 0 ]; then
    printf '%s\n' "$r3_hits" >&2
    report_failure "FAIL: R3 found $r3_count hardcoded meshly-core ALPN literal(s) outside crates/common/src/alpn.rs — use alpn_control() / alpn_data() / alpn_for_service()"
else
    printf 'ok: R3 ALPN bytes come from crates/common/src/alpn.rs only\n'
fi

# --- verdict --------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
    printf '\ncheck-arch: %s rule(s) failed\n' "$failures" >&2
    exit 1
fi

printf 'check-arch: ok\n'
