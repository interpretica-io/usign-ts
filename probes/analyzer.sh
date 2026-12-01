#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# analyzer: every finding group of cppcheck and the clang static analyzer
# on the pinned usign tree, re-run here (the report is for this exact
# revision), then confirmed or refuted dynamically: the ASan/UBSan build
# drives the flagged code and the coverage build proves the flagged line
# ran (Step 3.3). Plus a mutation fuzz of the three file parsers.
# Usage: analyzer.sh <alloca_escape|shift_negative|void_ptr_arith|arg_order|fuzz|fuzz_long>
. "$(dirname "$0")/lib.sh"

SRC="${DUT_DIR}/src/usign"
ASAN="${DUT_DIR}/usign.asan"
PFX="${DUT_DIR}/prefix"
export ASAN_OPTIONS="detect_leaks=0:detect_stack_use_after_return=1"
export UBSAN_OPTIONS="print_stacktrace=1"

# Static step: the analyzer must still report the finding at that place,
# or the triage below is about code that no longer exists.
analyze() {
    case "$1" in
        cppcheck)
            command -v cppcheck >/dev/null || return 2
            ( cd "$SRC" && cppcheck --enable=warning,portability --inline-suppr -q \
                  --template='{file}:{line}:{id}' main.c ed25519.c edsign.c f25519.c fprime.c sha512.c 2>&1 ) ;;
        clang)
            command -v clang >/dev/null || return 2
            ( cd "$SRC" && for f in main.c; do
                clang --analyze -DUSE_LIBUBOX -I"$PFX/include" "$f" -o /dev/null 2>&1; done |
              sed -n 's/^\([^:]*\):\([0-9]*\):[0-9]*: warning: .*\[\(.*\)\]$/\1:\2:\3/p' ) ;;
    esac
}

static_has() { # <tool> <file:line:id regex>
    local rep; rep="$(analyze "$1")"; local rc=$?
    [ "$rc" = 2 ] && return 2
    grep -Eq "$2" <<<"$rep"
}

# Drive usign's sign and verify paths with the sanitizer build.
asan_drive() {
    [ -x "$ASAN" ] || return 2
    local e="$W/asan.err"; : > "$e"
    printf 'Package: x\n' > "$W/msg"
    "$ASAN" -G -s "$W/sk" -p "$W/pk" -c k 2>>"$e" >/dev/null &&
    "$ASAN" -S -m "$W/msg" -s "$W/sk" 2>>"$e" >/dev/null &&       # default -x: the alloca'd name
    "$ASAN" -V -q -m "$W/msg" -p "$W/pk" 2>>"$e" >/dev/null ||
        { echo "asan run failed: $(head -c 200 "$e")"; return 1; }
    grep -E -m1 'Sanitizer|runtime error' "$e" && return 1
    return 0
}

triage() { # <tool> <pattern> <static name> <false-positive|not triggered|...> <reason>
    local tool="$1" pat="$2" name="$3" tv="$4" why="$5" s rc
    static_has "$tool" "$pat"; rc=$?
    if [ "$rc" = 2 ]; then RESULT=skip; VERDICT="$tool is not available on the agent"; return; fi
    [ "$rc" = 0 ] || { fail "analyzer finding not reproduced on the pinned tree" \
                            "$tool no longer reports $name ($pat)"; return; }
    s="$(asan_drive)"; rc=$?
    if [ "$rc" = 2 ]; then RESULT=skip; VERDICT="no sanitizer build on the agent"; return; fi
    if [ "$rc" != 0 ]; then
        fail "sanitizer report on the flagged path" "$name: $s"
    else
        pass "$name: $tv - $why; ASan/UBSan clean on sign/verify"
    fi
}

case_alloca_escape() {
    triage clang 'main.c:4[234][0-9]:core.StackAddressEscape' "clang core.StackAddressEscape main.c:412/426-443" \
        "false positive" "sigfile points into main()'s alloca buffer and is only used by verify()/sign() called from main(); main returns into exit(), nothing dereferences it afterwards"
}
case_shift_negative() {
    triage cppcheck 'fprime.c:47:shiftNegativeLHS' "cppcheck shiftNegativeLHS fprime.c:47" \
        "not triggered" "i is -1 only for an all-zero modulus; prime_msb() is called with the constant group order only (fprime.c:79,128), so i >= 0 when the line runs"
}
case_void_ptr_arith() {
    triage cppcheck '(edsign.c:147|sha512.c:20[0-9]|sha512.c:21[0-9]):arithOperationsOnVoidPointer' \
        "cppcheck arithOperationsOnVoidPointer edsign.c:147 sha512.c:201,213" \
        "false positive" "GNU C extension, usign builds with --std=gnu99 where void* arithmetic is byte arithmetic; only gcc/clang build it"
}
case_arg_order() {
    triage cppcheck 'fprime.c:7[0-9]:funcArgOrderDifferent' "cppcheck funcArgOrderDifferent fprime.c:75" \
        "false positive" "parameter names differ between prototype and definition, positions are the same (out, in, len, modulus) and every call passes them in that order"
}

# Mutation fuzz of the signature, public key and secret key parsers with
# the sanitizer build. Seeds are the genuine files; crashes are kept.
case_fuzz() {
    local n="${ITER:-500}"
    [ -x "$ASAN" ] || { RESULT=skip; VERDICT="no sanitizer build on the agent"; return; }
    printf 'Package: x\n' > "$W/msg"
    "$ASAN" -G -s "$W/sk" -p "$W/pk" -c k >/dev/null 2>&1 && "$ASAN" -S -m "$W/msg" -s "$W/sk" -x "$W/msg.sig" >/dev/null 2>&1 ||
        die_setup "fuzz seeds could not be made"
    local out
    out="$(cd "$W" && python3 - "$ASAN" "$n" "$DUT_DIR/crashes" <<'EOF'
import os, random, subprocess, sys
U, n, cdir = sys.argv[1], int(sys.argv[2]), sys.argv[3]
random.seed(20261201)
seeds = {k: open(f, "rb").read() for k, f in (("sig", "msg.sig"), ("pk", "pk"), ("sk", "sk"))}
def mut(d):
    d = bytearray(d)
    for _ in range(random.randint(1, 4)):
        op = random.randrange(7); i = random.randrange(len(d) + 1)
        if op == 0 and d: d[i % len(d)] ^= 1 << random.randrange(8)
        elif op == 1: d[i:i] = bytes(random.choice(b"A=/+\n \x00") for _ in range(random.randint(1, 8)))
        elif op == 2: d = d[:i]
        elif op == 3: d[i:i] = b"A" * random.choice([100, 511, 512, 513, 1024, 5000])
        elif op == 4: d[i:i] = b"\n" * random.randint(1, 3)
        elif op == 5: d[i:i] = b"=" * random.randint(1, 4)
        else: d = d + d[-random.randint(1, max(1, len(d))):]
    return bytes(d)
crashes = []
for k in range(n):
    kind = random.choice(sorted(seeds)); data = mut(seeds[kind]); open("f", "wb").write(data)
    cmd = {"sig": [U, "-V", "-m", "msg", "-p", "pk", "-x", "f"],
           "pk": [U, "-V", "-m", "msg", "-p", "f", "-x", "msg.sig"],
           "sk": [U, "-S", "-m", "msg", "-s", "f", "-x", "o.sig"]}[kind]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        crashes.append(f"{kind}#{k}:timeout"); continue
    if b"Sanitizer" in r.stderr or b"runtime error" in r.stderr or r.returncode < 0:
        os.makedirs(cdir, exist_ok=True)
        open(f"{cdir}/{kind}-{k}", "wb").write(data)
        crashes.append(f"{kind}#{k}:" + r.stderr.decode(errors="replace").split("\n")[0][:120])
print("runs=%d crashes=%d %s" % (n, len(crashes), "; ".join(crashes[:3])))
EOF
)"
    case "$out" in
        *"crashes=0 "*|*"crashes=0") pass "$out" ;;
        *) fail "sanitizer report or hang under parser fuzzing" "$out" ;;
    esac
}

ensure_dut
U="$USIGN_REL"
case "${1:-}" in
    alloca_escape)  TRACE_ON=0; case_alloca_escape;  T=(main.c:412) ;;
    shift_negative) TRACE_ON=0; case_shift_negative; T=(fprime.c:47) ;;
    void_ptr_arith) TRACE_ON=0; case_void_ptr_arith; T=(edsign.c:147 sha512.c:201) ;;
    arg_order)      TRACE_ON=0; case_arg_order;      T=(fprime.c:79) ;;
    fuzz)           TRACE_ON=0; ITER=500 case_fuzz; T=() ;;
    fuzz_long)      TRACE_ON=0; ITER=20000 case_fuzz; T=() ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
kv result "$RESULT"; kv verdict "$VERDICT"; kv detail "$DETAIL"
kv trace not-applicable; kv trace_detail "sanitizer build is the dynamic evidence of this group"
if [ "${#T[@]}" -gt 0 ]; then
    # the flagged line must have run under a normal sign/verify
    U="$USIGN_COV"; cov_reset
    printf 'Package: x\n' > "$W/cm"
    "$U" -G -s "$W/csk" -p "$W/cpk" -c k >/dev/null 2>&1
    "$U" -S -m "$W/cm" -s "$W/csk" >/dev/null 2>&1
    "$U" -V -q -m "$W/cm" -p "$W/cpk" >/dev/null 2>&1
    cov_check "${T[@]}"
else
    kv target not-applicable; kv target_detail "fuzzing has no single target line"
fi
