# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# Common part of the usign-ts agent-side probes. Sourced by every probe.
#
# A probe runs one case on the Test Agent and prints key=value lines that
# the engine-side test (usign-ts/lib/usign_probe.c) parses:
#
#   result=pass|fail|skip     did usign behave as the requirement says
#   verdict=<text>            stable text, the TRC verdict on failure/skip
#   detail=<text>             run-specific evidence (artifact, never matched)
#   trace=clean|not-assessed|<id>[,<id>...]   strace expectations (Step 9)
#   trace_detail=<text>       offending trace lines
#   target=reached|not-reached|not-assessed   coverage of the flagged lines
#   target_detail=<text>      file:line=count of every target line
#
# Values are single-line: newlines are folded into " | ".

set -uo pipefail

PROBES="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TOP="$(cd "${PROBES}/.." && pwd -P)"
DUT_DIR="${TOP}/build-dut"
USIGN_REL="${USIGN:-${DUT_DIR}/usign.bin}"
USIGN_COV="${DUT_DIR}/usign.cov"
COV_OBJ="${DUT_DIR}/src/usign/_bcov/CMakeFiles/usign.dir"

W="$(mktemp -d "${TMPDIR:-/tmp}/usign-ts.XXXXXX")"
trap 'rm -rf "$W"' EXIT

kv() { printf '%s=%s\n' "$1" "$(printf '%s' "$2" | tr '\n' '\v' | sed 's/\v/ | /g')"; }

die_setup() { kv result fail; kv verdict "probe setup failed: $1"; kv detail "${2:-}"; exit 0; }

ensure_dut() {
    if [ ! -x "$USIGN_REL" ] || [ ! -x "$USIGN_COV" ]; then
        bash "${TOP}/scripts/build-dut.sh" >"$W/build.log" 2>&1 ||
            die_setup "DUT build failed" "$(tail -5 "$W/build.log")"
    fi
}

# --- tracing (Step 9) ------------------------------------------------------

TRACE_ON=1
TRACE_EXEC_ALLOW=()       # extra exec paths a case allows
TRACE_WRITE_ALLOW=()      # extra write paths a case allows (globs)

have_strace() { command -v strace >/dev/null 2>&1 && strace -qq -o /dev/null true 2>/dev/null; }

# traced <cmd...>: run the command, under strace when tracing is on.
traced() {
    if [ "$TRACE_ON" = 1 ] && have_strace; then
        local tf; tf="$(mktemp "$W/trace.XXXXXX")"
        strace -f -qq -s 200 -o "$tf" \
            -e trace=execve,open,openat,creat,connect,socket,setuid,setgid,setresuid,setresgid,chmod,fchmod,fchmodat \
            "$@"
    else
        "$@"
    fi
}

# Check every trace against the expectations every usign run must meet.
trace_check() {
    local ids=() det=() f
    if ! have_strace; then
        kv trace not-assessed; kv trace_detail "strace is not available on the agent"; return
    fi
    local n; n=$(find "$W" -maxdepth 1 -name 'trace.*' | wc -l | tr -d ' ')
    if [ "$n" = 0 ]; then
        kv trace not-assessed; kv trace_detail "no traced command ran"; return
    fi
    for f in "$W"/trace.*; do
        [ -f "$f" ] || continue
        # exec allow-list: the DUT binaries, and what the case allows
        while IFS= read -r l; do
            local p; p="$(sed -n 's/^[0-9]* *execve("\([^"]*\)".*/\1/p' <<<"$l")"
            [ -n "$p" ] || continue
            case "$p" in "$USIGN_REL"|"$USIGN_COV") continue ;; esac
            local ok=0 a
            for a in "${TRACE_EXEC_ALLOW[@]+"${TRACE_EXEC_ALLOW[@]}"}"; do
                case "$p" in $a) ok=1 ;; esac
            done
            [ "$ok" = 1 ] || { ids+=(trace.unexpected-exec); det+=("exec $p"); }
        done < <(grep -E 'execve\(' "$f" | grep -v ENOENT)
        # egress: usign never talks to the network
        if grep -qE 'socket\(AF_INET6?|connect\(' "$f"; then
            ids+=(trace.unexpected-egress); det+=("$(grep -m1 -E 'socket\(AF_INET|connect\(' "$f")")
        fi
        # privilege: no transition to an ID other than the caller's own
        # (BusyBox drops to its own IDs on start, which changes nothing)
        local own_u own_g pl
        own_u="$(id -u)"; own_g="$(id -g)"
        pl="$(grep -E 'set(res)?[ug]id\(' "$f" | grep -v ' = -1 ' |
              awk -v u="$own_u" -v g="$own_g" '{
                  a = $0; sub(/^[^(]*\(/, "", a); sub(/\).*/, "", a)
                  n = split(a, v, /, */)
                  for (i = 1; i <= n; i++) if (v[i] != u && v[i] != g && v[i] != "-1") { print; break } }' | head -1)"
        if [ -n "$pl" ]; then
            ids+=(trace.privilege-change); det+=("$pl")
        fi
        # writes only inside the case work dir (or allowed paths)
        while IFS= read -r l; do
            local p; p="$(sed -n 's/.*open[at]*([^"]*"\([^"]*\)".*/\1/p;s/.*creat("\([^"]*\)".*/\1/p' <<<"$l")"
            [ -n "$p" ] || continue
            case "$p" in /*) ;; *) p="$W/$p" ;; esac
            case "$p" in "$W"/*|/dev/null|/dev/tty) continue ;; esac
            local ok=0 a
            for a in "${TRACE_WRITE_ALLOW[@]+"${TRACE_WRITE_ALLOW[@]}"}"; do
                case "$p" in $a) ok=1 ;; esac
            done
            [ "$ok" = 1 ] || { ids+=(trace.write-outside-workdir); det+=("write $p"); }
        done < <(grep -E 'open(at)?\(.*(O_WRONLY|O_RDWR|O_CREAT)|creat\(' "$f" | grep -v ' = -1 ')
        # secrets: no secret key material in argv
        if [ -f "$W/sk" ]; then
            local s; s="$(awk 'length > 60' "$W/sk" | head -1 | cut -c1-40)"
            if [ -n "$s" ] && grep -F -q "$s" <(grep execve "$f"); then
                ids+=(trace.secret-in-argv); det+=("secret key material in argv")
            fi
        fi
    done
    if [ "${#ids[@]}" = 0 ]; then
        kv trace clean
        kv trace_detail "traced runs: $n"
    else
        kv trace "$(printf '%s\n' "${ids[@]}" | sort -u | paste -sd, -)"
        kv trace_detail "$(printf '%s\n' "${det[@]}" | sort -u | head -5 | paste -sd';' -)"
    fi
}

# --- coverage of the flagged lines (Step 9, "target reached") --------------

cov_reset() { [ -d "$COV_OBJ" ] && find "$COV_OBJ" -name '*.gcda' -delete; }

# cov_check <file:line>...: every target line must have been executed.
cov_check() {
    local t file line n hit=1 out=()
    if [ ! -x "$USIGN_COV" ] || [ ! -d "$COV_OBJ" ] || ! command -v gcov >/dev/null; then
        kv target not-assessed; kv target_detail "no coverage build or no gcov"; return
    fi
    for t in "$@"; do
        file="${t%%:*}"; line="${t##*:}"
        n="$(cd "$COV_OBJ" && gcov -t -o "${file}.o" "${file}" 2>/dev/null |
             awk -F: -v L="$line" -v F="$file" '
                $2 + 0 == 0 && $3 == "Source" { cur = $4; next }
                cur ~ F"$" && $2 + 0 == L { gsub(/ /, "", $1); print $1; exit }')"
        case "$n" in ''|'-'|'#####'|'=====') n=0 ;; esac
        n="${n%\*}"
        out+=("$t=$n")
        [ "$n" -gt 0 ] 2>/dev/null || hit=0
    done
    if [ "$hit" = 1 ]; then kv target reached; else kv target not-reached; fi
    kv target_detail "$(printf '%s ' "${out[@]}")"
}

# run_case <fn> <target...>: run the case with the shipped binary under
# strace (the verdict), then again with the coverage build (target reached).
run_case() {
    local fn="$1"; shift
    ensure_dut
    U="$USIGN_REL"; TRACE_ON=1
    "$fn"
    local r="$RESULT" v="$VERDICT" d="$DETAIL"
    if [ "$#" -gt 0 ]; then
        local keep_w="$W"; W="$(mktemp -d "${TMPDIR:-/tmp}/usign-ts.XXXXXX")"
        U="$USIGN_COV"; TRACE_ON=0; cov_reset
        "$fn" >/dev/null 2>&1
        rm -rf "$W"; W="$keep_w"
    fi
    kv result "$r"; kv verdict "$v"; kv detail "$d"
    trace_check
    if [ "$#" -gt 0 ]; then cov_check "$@"
    elif [ -n "$CASE_TARGET" ]; then kv target "$CASE_TARGET"; kv target_detail "$CASE_TARGET_DETAIL"
    else kv target not-assessed; kv target_detail "no target lines for this case"; fi
}

# --- usign fixtures ----------------------------------------------------------

# Genuine feed index, a signing key pair, the signature, and a rogue key.
fixture() {
    printf 'Package: libc\nVersion: 1.2.3\nSHA256sum: deadbeef\n' > "$W/Packages"
    traced "$U" -G -s "$W/sk" -p "$W/pk" -c "usign-ts key" >/dev/null 2>&1 ||
        die_setup "keygen failed"
    traced "$U" -S -m "$W/Packages" -s "$W/sk" -x "$W/Packages.sig" >/dev/null 2>&1 ||
        die_setup "sign failed"
    traced "$U" -G -s "$W/sk2" -p "$W/pk2" -c "rogue key" >/dev/null 2>&1 ||
        die_setup "rogue keygen failed"
}

# verify <args...>: "accepted" or "rejected"
verify() { if traced "$U" -V -q "$@" >/dev/null 2>&1; then echo accepted; else echo rejected; fi; }

# The known-good control every negative case stands on.
control_valid() {
    [ "$(verify -m "$W/Packages" -p "$W/pk" -x "$W/Packages.sig")" = accepted ] ||
        die_setup "control: the genuine signature was not accepted"
}

# b64edit <file> <python expr on bytearray b>: rewrite the base64 line.
b64edit() {
    python3 - "$1" "$2" "$3" <<'EOF'
import base64, sys
src, dst, expr = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(src).read().split("\n")
b = bytearray(base64.b64decode(lines[1]))
L = 2**252 + 27742317777372353535851937790883648493
exec(expr)
lines[1] = base64.b64encode(bytes(b)).decode()
open(dst, "w").write("\n".join(lines))
EOF
}

RESULT=fail; VERDICT=""; DETAIL=""
CASE_TARGET=""; CASE_TARGET_DETAIL=""
pass() { RESULT=pass; VERDICT=""; DETAIL="$1"; }
fail() { RESULT=fail; VERDICT="$1"; DETAIL="$2"; }
