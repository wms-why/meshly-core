#!/usr/bin/env bash
#
# Architectural gates for meshly-core. See AGENTS.md ("Architectural rules").
#
#   R1  no `#[path = "..."]` source includes in crates/
#   R2  no project phase tags in crates/, AGENTS.md, docs/, examples/ or scripts/
#   R3  ALPN bytes constructed only in crates/proto/src/alpn.rs
#   R6  default origins written only in crates/proto/src/defaults.rs (tests excepted)
#   R7  no aws-lc-rs / aws-lc-sys in Cargo.lock (ring-only TLS crypto)
#   R8  one implementation per invariant (node id, public uuid, service name, invite codec)
#   R9  public API surface: engine entry points and `#[doc(hidden)]` items
#   R10 size ratchet: file and top-level `impl` block line caps
#   R11 module ownership: a shared-crate module with one consumer belongs to that consumer
#   R12 policy decisions: `PolicyEngine::authorize` is the only public entry point
#   R13 admin mutations go through AdminWriter, never straight from admin.rs
#
# R8-R12 read their *state* from scripts/arch-baseline, which may only shrink.
# The rule definitions live here; the known violations live there.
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
    sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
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

BASELINE="scripts/arch-baseline"
if [ ! -f "$BASELINE" ]; then
    printf 'check-arch: missing %s (the R8-R12 ratchet state)\n' "$BASELINE" >&2
    exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# --- search backends -------------------------------------------------------

# Patterns are POSIX ERE without `\b`/`\s`, which GNU grep, BSD grep and ripgrep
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
# R9: a hidden-but-public item.
PAT_DOC_HIDDEN='#\[doc\(hidden\)\]'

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

# baseline_value <key> -> the single scalar value of a `key value` line
baseline_value() {
    awk -v k="$1" '$1 == k { print $2; exit }' "$BASELINE"
}

# The ratchet state is part of the gate's contract: a baseline missing a scalar
# would turn a comparison into a shell error and let a rule pass silently.
for required_key in cap-file-lines cap-impl-lines max-client-run-entries max-doc-hidden; do
    if [ -z "$(baseline_value "$required_key")" ]; then
        printf 'check-arch: %s has no `%s` line — the ratchet state is incomplete\n' \
            "$BASELINE" "$required_key" >&2
        exit 2
    fi
done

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
    | grep -v '^crates/proto/src/alpn\.rs:' \
    | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' \
    | grep -vE 'meshly-core/(state|license\.json|auth\.json|identity\.key)' \
    || true)"
r3_count="$(count_records "$r3_hits")"

if [ "$r3_count" -gt 0 ]; then
    printf '%s\n' "$r3_hits" >&2
    report_failure "FAIL: R3 found $r3_count hardcoded meshly-core ALPN literal(s) outside crates/proto/src/alpn.rs — use alpn_control() / alpn_data() / alpn_for_service()"
else
    printf 'ok: R3 ALPN bytes come from crates/proto/src/alpn.rs only\n'
fi

# --- R6: default origins have one source ----------------------------------

# The placeholder defaults may only be spelled in `proto::defaults` (and in
# integration tests under `crates/*/tests/`). Everything else goes through
# DEFAULT_SERVER_URL / DEFAULT_WEB_URL (or the env overrides). Production
# origins are never committed; release builds inject them from secrets.
r6_all="$(search "$PAT_DEFAULT_ORIGIN" crates examples scripts)"
r6_hits="$(printf '%s\n' "$r6_all" \
    | grep -v '^crates/proto/src/defaults\.rs:' \
    | grep -vE '^crates/[^/]+/tests/' \
    || true)"
r6_count="$(count_records "$r6_hits")"

if [ "$r6_count" -gt 0 ]; then
    printf '%s\n' "$r6_hits" >&2
    report_failure "FAIL: R6 found $r6_count hardcoded default origin(s) — use proto::defaults::{DEFAULT_SERVER_URL, DEFAULT_WEB_URL} or a placeholder"
else
    printf 'ok: R6 default origins live in crates/proto/src/defaults.rs only\n'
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

# --- R8: one implementation per invariant ---------------------------------

# Each invariant names a definition pattern. Only the `home` file recorded in
# the baseline may define it; every other definition must be an `allow` line,
# and an `allow` line that no longer matches anything is a stale entry.
r8_pattern() {
    case "$1" in
        node-id) printf 'fn (node_id_hex|node_id_base32|node_id_to_base32|canonical_node_id)' ;;
        public-uuid) printf 'fn validate_public_uuid' ;;
        service-name) printf 'fn validate_service_name' ;;
        invite-codec) printf 'fn (decode_invite|looks_like_invite)' ;;
        *)
            printf 'check-arch: unknown R8 invariant: %s\n' "$1" >&2
            exit 2
            ;;
    esac
}

r8_failed=0
for invariant in $(awk '$1 == "home" { print $2 }' "$BASELINE" | sort -u); do
    pattern="$(r8_pattern "$invariant")"
    home="$(awk -v i="$invariant" '$1 == "home" && $2 == i { print $3 }' "$BASELINE")"
    allowed="$home $(awk -v i="$invariant" '$1 == "allow" && $2 == i { print $3 }' "$BASELINE" | tr '\n' ' ')"
    hits="$(search "$pattern" crates/*/src | sed 's/:.*//' | sort -u || true)"
    for file in $hits; do
        case " $allowed " in
            *" $file "*) continue ;;
        esac
        printf 'R8 %s: %s defines a %s helper outside its home (%s)\n' "$invariant" "$file" "$invariant" "$home" >&2
        r8_failed=1
    done
    # A home that defines nothing, or an allow line that matches nothing, is a
    # baseline that has drifted from the tree.
    for file in $allowed; do
        if ! printf '%s\n' "$hits" | grep -Fxq "$file"; then
            printf 'R8 %s: baseline lists %s but it no longer defines one — delete the line\n' "$invariant" "$file" >&2
            r8_failed=1
        fi
    done
done

if [ "$r8_failed" -gt 0 ]; then
    report_failure "FAIL: R8 an invariant has more than one implementation — fold the copies into the home module and delete the baseline line"
else
    printf 'ok: R8 every invariant has one implementation\n'
fi

# --- R9: public API surface -----------------------------------------------

r9_run_entries=0
if [ -f crates/client/src/lib.rs ]; then
    r9_run_entries="$(grep -c '^pub async fn run' crates/client/src/lib.rs || true)"
fi
r9_run_max="$(baseline_value max-client-run-entries)"
r9_hidden="$(count_records "$(search "$PAT_DOC_HIDDEN" crates/*/src)")"
r9_hidden_max="$(baseline_value max-doc-hidden)"
r9_failed=0

if [ "$r9_run_entries" -gt "$r9_run_max" ]; then
    printf 'R9: meshly_core_client exports %s run* entry points, baseline allows %s — collapse them behind one options struct\n' \
        "$r9_run_entries" "$r9_run_max" >&2
    r9_failed=1
fi
if [ "$r9_hidden" -gt "$r9_hidden_max" ]; then
    printf 'R9: %s #[doc(hidden)] items in library sources, baseline allows %s — keep test seams behind cfg(test)\n' \
        "$r9_hidden" "$r9_hidden_max" >&2
    r9_failed=1
fi

if [ "$r9_failed" -gt 0 ]; then
    report_failure "FAIL: R9 the published API surface grew"
else
    printf 'ok: R9 public API surface within baseline (%s run* entries, %s hidden items)\n' \
        "$r9_run_entries" "$r9_hidden"
fi

# --- R10: size ratchet ----------------------------------------------------

# Files and top-level `impl` blocks above the cap must be recorded in the
# baseline with the size they had when the ratchet was installed, and may not
# grow. An unrecorded offender is a new violation; a recorded one that is gone
# or back under the cap is a stale baseline line.
r10_file_cap="$(baseline_value cap-file-lines)"
r10_impl_cap="$(baseline_value cap-impl-lines)"
r10_failed=0

# Only directories that exist are scanned: a tree without `tests/` or without a
# crate's `src/` is not a gate failure, and `find` on a missing path would abort
# the script under `pipefail`.
: > "$tmp/rslist"
for dir in crates/*/src crates/*/tests tests; do
    [ -d "$dir" ] || continue
    find "$dir" -name '*.rs' -print
done | sort -u > "$tmp/rslist"

: > "$tmp/files"
while read -r f; do
    printf '%s\t%s\n' "$(wc -l < "$f" | tr -d ' ')" "$f"
done < "$tmp/rslist" > "$tmp/files"

while IFS="$(printf '\t')" read -r lines file; do
    [ -n "${lines:-}" ] || continue
    recorded="$(awk -v p="$file" '$1 == "over-file-lines" && $3 == p { print $2 }' "$BASELINE")"
    if [ "$lines" -le "$r10_file_cap" ]; then
        if [ -n "$recorded" ]; then
            printf 'R10: %s is back under the cap (%s lines) — delete its baseline line\n' "$file" "$lines" >&2
            r10_failed=1
        fi
        continue
    fi
    if [ -z "$recorded" ]; then
        printf 'R10: %s has %s lines, over the %s cap, and is not in the baseline — split it\n' \
            "$file" "$lines" "$r10_file_cap" >&2
        r10_failed=1
    elif [ "$lines" -gt "$recorded" ]; then
        printf 'R10: %s grew from %s to %s lines — the ratchet only goes down\n' "$file" "$recorded" "$lines" >&2
        r10_failed=1
    fi
done < "$tmp/files"

# Top-level `impl` blocks: a header is everything from `impl` up to the brace,
# whitespace-collapsed, and the block ends at the first column-0 `}`.
: > "$tmp/impls"
while read -r f; do
    case "$f" in
        crates/*/src/*) ;;
        *) continue ;;
    esac
    awk -v F="$f" -v cap="$r10_impl_cap" '
        /^impl /{ if (inb == 0) { hdr = $0; start = NR; inb = 1 } }
        inb && /^}/{
            n = NR - start + 1
            if (n > cap) {
                gsub(/[ \t]+/, " ", hdr); sub(/ *\{$/, "", hdr)
                printf "%d\t%s\t%s\n", n, F, hdr
            }
            inb = 0
        }
    ' "$f"
done < "$tmp/rslist" > "$tmp/impls"

while IFS="$(printf '\t')" read -r lines file header; do
    [ -n "${lines:-}" ] || continue
    recorded="$(awk -v p="$file" -v h="$header" '
        $1 == "over-impl-lines" && $3 == p {
            rest = $4
            for (i = 5; i <= NF; i++) rest = rest " " $i
            if (rest == h) { print $2; exit }
        }' "$BASELINE")"
    if [ -z "$recorded" ]; then
        printf 'R10: %s (%s) is %s lines, over the %s cap, and is not in the baseline — split it\n' \
            "$file" "$header" "$lines" "$r10_impl_cap" >&2
        r10_failed=1
    elif [ "$lines" -gt "$recorded" ]; then
        printf 'R10: %s (%s) grew from %s to %s lines — the ratchet only goes down\n' \
            "$file" "$header" "$recorded" "$lines" >&2
        r10_failed=1
    fi
done < "$tmp/impls"

# Stale impl baselines: recorded but no longer over the cap.
while read -r recorded file header; do
    [ -n "${recorded:-}" ] || continue
    if ! awk -v p="$file" -v h="$header" -F '\t' '$2 == p && $3 == h { found = 1 } END { exit found ? 0 : 1 }' "$tmp/impls"; then
        printf 'R10: baseline records %s (%s) but it is no longer over the cap — delete the line\n' \
            "$file" "$header" >&2
        r10_failed=1
    fi
done < <(awk '$1 == "over-impl-lines" {
    rest = $4
    for (i = 5; i <= NF; i++) rest = rest " " $i
    print $2, $3, rest
}' "$BASELINE")

if [ "$r10_failed" -gt 0 ]; then
    report_failure "FAIL: R10 a file or impl block is over its size budget"
else
    printf 'ok: R10 no file or impl block over the %s/%s line caps\n' "$r10_file_cap" "$r10_impl_cap"
fi

# --- R11: module ownership ------------------------------------------------

# A module in a shared crate with a single production consumer belongs to that
# consumer. Consumers are the in-tree library crates that name the module (or
# one of its public items) through the shared crate's path, plus any
# out-of-tree consumer declared in the baseline.
r11_modules() {
    crate_dir="$1"
    found=0
    for f in "$crate_dir"/src/*.rs; do
        [ -e "$f" ] || continue
        [ "$(basename "$f")" = "lib.rs" ] && continue
        basename "$f" .rs
        found=1
    done
    for f in "$crate_dir"/src/*/mod.rs; do
        [ -e "$f" ] || continue
        basename "$(dirname "$f")"
        found=1
    done
    if [ "$found" -eq 0 ] && [ -f "$crate_dir/src/lib.rs" ]; then
        basename "$crate_dir"
    fi
}

# A module declared under `#[cfg(test)]` is test scaffolding, not production
# API: R11 counts production consumers, so it has no scoreboard for one.
r11_is_test_module() {
    crate_dir="$1"
    mod="$2"
    [ -f "$crate_dir/src/lib.rs" ] || return 1
    awk -v m="$mod" '
        /^[[:space:]]*#\[/ {
            if ($0 ~ /^[[:space:]]*#\[cfg\(test\)\]/) test_attr = 1
            next
        }
        $0 ~ "^[[:space:]]*(pub([[:space:]]*\\([^)]*\\))?[[:space:]]+)?mod[[:space:]]+" m "[[:space:]]*;" {
            if (test_attr) found = 1
        }
        { test_attr = 0 }
        END { exit found ? 0 : 1 }
    ' "$crate_dir/src/lib.rs"
}

# Public item names a module defines, plus the names it re-exports from the
# crate root — that is how a consumer usually reaches it.
r11_symbols() {
    crate_dir="$1"
    mod="$2"
    crate_name="$(basename "$crate_dir")"
    root_module=0
    file="$crate_dir/src/$mod.rs"
    [ -f "$file" ] || file="$crate_dir/src/$mod/mod.rs"
    if [ "$mod" = "$crate_name" ] \
        && [ ! -f "$crate_dir/src/$mod.rs" ] \
        && [ ! -f "$crate_dir/src/$mod/mod.rs" ] \
        && [ -f "$crate_dir/src/lib.rs" ]; then
        file="$crate_dir/src/lib.rs"
        root_module=1
    fi
    {
        if [ -f "$file" ]; then
            # A module with no `pub` items is legal (test helpers, private
            # impls): grep's exit 1 on no match must not kill the whole gate.
            grep -oE '^pub (async )?(fn|struct|enum|const|type|trait|static|mod) [A-Za-z_][A-Za-z0-9_]*' "$file" \
                | awk '{ print $NF }' || true
            if [ "$root_module" -eq 1 ]; then
                awk '
                    { buf = buf " " $0 }
                    END {
                        while (match(buf, "pub use [^;]*;")) {
                            stmt = substr(buf, RSTART, RLENGTH); buf = substr(buf, RSTART + RLENGTH)
                            n = split(stmt, p, /[^A-Za-z0-9_]+/)
                            for (i = 1; i <= n; i++)
                                if (p[i] != "" && p[i] != "pub" && p[i] != "use") print p[i]
                        }
                    }' "$file"
            fi
        fi
        for r in "$crate_dir/src/lib.rs" "$crate_dir/src/$mod/mod.rs"; do
            [ -f "$r" ] || continue
            if [ "$root_module" -eq 1 ] && [ "$r" = "$crate_dir/src/lib.rs" ]; then
                continue
            fi
            awk -v m="$mod" '
                { buf = buf " " $0 }
                END {
                    while (match(buf, "pub use " m "::[^;]*;")) {
                        stmt = substr(buf, RSTART, RLENGTH); buf = substr(buf, RSTART + RLENGTH)
                        n = split(stmt, p, /[^A-Za-z0-9_]+/)
                        for (i = 1; i <= n; i++)
                            if (p[i] != "" && p[i] != "pub" && p[i] != "use" && p[i] != m) print p[i]
                    }
                }' "$r"
        done
    } | sort -u
}

# Every identifier a consumer reaches through the shared crate's path: the
# module itself, a re-exported symbol, or anything inside a `use` group.
r11_tokens() {
    dir="$1"
    shared="$2"
    [ -d "$dir" ] || return 0
    find "$dir" -name '*.rs' -print0 | xargs -0 awk -v shared="$shared" '
        { buf = buf " " $0 }
        END {
            b = buf
            while (match(b, "use[ \t]+" shared "::[^;]*;")) {
                stmt = substr(b, RSTART, RLENGTH); b = substr(b, RSTART + RLENGTH)
                n = split(stmt, p, /[^A-Za-z0-9_]+/)
                for (i = 1; i <= n; i++)
                    if (p[i] != "" && p[i] != "use" && p[i] != shared) print p[i]
            }
            b = buf
            while (match(b, shared "::[A-Za-z_][A-Za-z0-9_]*")) {
                s = substr(b, RSTART, RLENGTH); b = substr(b, RSTART + RLENGTH)
                sub("^" shared "::", "", s); print s
            }
        }' | sort -u
}

r11_failed=0
for shared_dir in $(awk '$1 == "shared-crate" { print $2 }' "$BASELINE"); do
    [ -d "$shared_dir" ] || continue
    # The crate name is the directory name with dashes; the Rust path uses
    # underscores. Derive it from the manifest to stay honest.
    shared_path="$(awk '
        /^\[package\]/ { in_pkg = 1; next }
        /^\[/ { in_pkg = 0 }
        in_pkg && /^name[[:space:]]*=/ { gsub(/"/, "", $3); print $3; exit }
    ' "$shared_dir/Cargo.toml" | tr '-' '_')"
    if [ -z "$shared_path" ]; then
        printf 'R11: cannot read the crate name for %s\n' "$shared_dir" >&2
        r11_failed=1
        continue
    fi

    r11_tokens crates/client/src "$shared_path" > "$tmp/tok-client"
    r11_tokens crates/server/src "$shared_path" > "$tmp/tok-server"

    for mod in $(r11_modules "$shared_dir"); do
        if r11_is_test_module "$shared_dir" "$mod"; then
            continue
        fi
        r11_symbols "$shared_dir" "$mod" > "$tmp/sym"
        printf '%s\n' "$mod" >> "$tmp/sym"
        consumers=0
        grep -Fxf "$tmp/sym" "$tmp/tok-client" > /dev/null 2>&1 && consumers=$((consumers + 1))
        grep -Fxf "$tmp/sym" "$tmp/tok-server" > /dev/null 2>&1 && consumers=$((consumers + 1))
        consumers=$((consumers + $(awk -v m="$mod" '$1 == "external-consumer" && $2 == m' "$BASELINE" | grep -c . || true)))
        if [ "$consumers" -ge 2 ]; then
            continue
        fi
        if awk -v m="$mod" '$1 == "single-consumer" && $2 == m { found = 1 } END { exit found ? 0 : 1 }' "$BASELINE"; then
            continue
        fi
        printf 'R11: %s::%s has %s consumer(s) — move it into the crate that uses it, or record it in the baseline while it is being moved\n' \
            "$shared_path" "$mod" "$consumers" >&2
        r11_failed=1
    done

    # A recorded single-consumer module that gained a consumer is progress:
    # force the baseline line out so the ratchet keeps tightening.
    while read -r mod; do
        [ -n "${mod:-}" ] || continue
        r11_symbols "$shared_dir" "$mod" > "$tmp/sym"
        printf '%s\n' "$mod" >> "$tmp/sym"
        consumers=0
        grep -Fxf "$tmp/sym" "$tmp/tok-client" > /dev/null 2>&1 && consumers=$((consumers + 1))
        grep -Fxf "$tmp/sym" "$tmp/tok-server" > /dev/null 2>&1 && consumers=$((consumers + 1))
        consumers=$((consumers + $(awk -v m="$mod" '$1 == "external-consumer" && $2 == m' "$BASELINE" | grep -c . || true)))
        if [ "$consumers" -ge 2 ]; then
            printf 'R11: %s::%s now has %s consumers — delete its baseline line\n' "$shared_path" "$mod" "$consumers" >&2
            r11_failed=1
        fi
    done < <(awk '$1 == "single-consumer" { print $2 }' "$BASELINE")
done

if [ "$r11_failed" -gt 0 ]; then
    report_failure "FAIL: R11 a shared-crate module has a single consumer"
else
    printf 'ok: R11 no shared-crate module is owned by one consumer\n'
fi

# --- R12 policy decisions ------------------------------------------------

# `PolicyEngine::authorize` is the one public decision entry point. A caller
# must be a gating-point file listed as `authorize-caller` in the baseline; a
# new caller fails, and a listed file that stops calling it is stale. The
# definition lives in policy.rs. The private implementation helpers must never
# regain a public visibility.
r12_failed=0
if [ -d crates/server/src ]; then
    r12_all="$(search '(^|[^A-Za-z0-9_])authorize\(' crates/server/src \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"
    r12_files="$(printf '%s\n' "$r12_all" \
        | sed -n 's#^\(crates/server/src/[^:]*\):.*#\1#p' \
        | sort -u)"
    while IFS=: read -r file line text; do
        [ -n "${file:-}" ] || continue
        if [ "$file" = "crates/server/src/policy.rs" ] \
            && printf '%s\n' "$text" | grep -qE '^[[:space:]]*pub fn authorize\('; then
            continue
        fi
        if awk -v f="$file" '$1 == "authorize-caller" && $2 == f { found = 1 } END { exit found ? 0 : 1 }' "$BASELINE"; then
            continue
        fi
        printf 'R12: %s:%s calls authorize(...) outside a listed authorize-caller:\n  %s\n' \
            "$file" "$line" "$text" >&2
        r12_failed=1
    done <<< "$r12_all"

    if ! grep -qE '^[[:space:]]*pub fn authorize\(' crates/server/src/policy.rs; then
        printf 'R12: crates/server/src/policy.rs has no public authorize() definition\n' >&2
        r12_failed=1
    fi

    while read -r file; do
        [ -n "${file:-}" ] || continue
        if ! printf '%s\n' "$r12_files" | grep -Fxq "$file"; then
            printf 'R12: baseline lists %s as an authorize-caller but it no longer calls authorize(...) — delete the line\n' "$file" >&2
            r12_failed=1
        fi
        if [ -f "$file" ]; then
            r12_escape="$(grep -nF 'Action::Capability' "$file" || true)"
            if [ -n "$r12_escape" ]; then
                printf '%s\n' "$r12_escape" | while IFS= read -r hit; do
                    printf 'R12: %s:%s uses Action::Capability, which is not a gating point (skips auth and usage)\n' \
                        "$file" "${hit%%:*}" >&2
                done
                r12_failed=1
            fi
        fi
    done < <(awk '$1 == "authorize-caller" { print $2 }' "$BASELINE" | sort -u)

    r12_public="$(search 'pub (fn (decide|check_publish_admission)|struct (SessionCtx|UsageCheck))' crates/server/src || true)"
    if [ -n "$r12_public" ]; then
        printf '%s\n' "$r12_public" >&2
        r12_failed=1
    fi
fi

if [ "$r12_failed" -gt 0 ]; then
    report_failure "FAIL: R12 policy decisions must go through PolicyEngine::authorize"
else
    printf 'ok: R12 policy decisions go through authorize only\n'
fi

# --- R13 admin mutations have one writer ---------------------------------

# The HTTP layer in admin.rs parses and maps; AdminWriter is the only place an
# admin request mutates ServerState / PolicyEngine / the two stores. A direct
# call from admin.rs would bypass the serialisation the actor provides.
PAT_ADMIN_MUTATE='(self\.(state|policy)\.(revoke_node|revoke_token|kick_node|kick_tokens|unpublish_by_uuid|set_relay_rate|replace\(|set_|refresh_license))|self\.store\.save|self\.revocations\.append|revocations::persist_bundle|store::apply_bundle|store::validate_bundle'
r13_failed=0
if [ -f crates/server/src/admin.rs ]; then
    r13_hits="$(search "$PAT_ADMIN_MUTATE" crates/server/src/admin.rs \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"
    if [ -n "$r13_hits" ]; then
        printf '%s\n' "$r13_hits" >&2
        r13_failed=1
    fi
fi

if [ "$r13_failed" -gt 0 ]; then
    report_failure "FAIL: R13 admin.rs mutates state or stores directly — send an AdminCommand to AdminWriter instead"
else
    printf 'ok: R13 admin mutations go through AdminWriter only\n'
fi

# --- verdict --------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
    printf '\ncheck-arch: %s rule(s) failed\n' "$failures" >&2
    exit 1
fi

printf 'check-arch: ok\n'
