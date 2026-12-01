#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# security-verify: abuse of the verification path beyond the basic triple.
# Usage: verify.sh <case>
#
# Every case first proves the genuine triple verifies (control_valid), so a
# rejection is a rejection and not a broken fixture.
. "$(dirname "$0")/lib.sh"

# REQ-VER-1 / RFC 8032 5.1.7: S must be < L. S' = S + L is the same
# point multiple, so a verifier that does not reduce accepts a second,
# different signature for the same message (malleability, CWE-347).
case_s_malleability() {
    fixture; control_valid
    b64edit "$W/Packages.sig" "$W/mall.sig" '
s = int.from_bytes(b[42:74], "little")
b[42:74] = (s + L).to_bytes(32, "little")'
    if cmp -s "$W/Packages.sig" "$W/mall.sig"; then die_setup "S+L did not change the signature"; fi
    local r; r="$(verify -m "$W/Packages" -p "$W/pk" -x "$W/mall.sig")"
    [ "$r" = rejected ] && pass "non-canonical S rejected" ||
        fail "non-canonical signature scalar S+L accepted" \
             "S replaced with S+L (different signature bytes); usign $r it"
}

# REQ-VER-2: a small-order public key must be rejected. With A = identity,
# R = identity, S = 0 the equation sB = zA + R holds for every message.
case_small_order_key() {
    fixture; control_valid
    python3 - "$W" <<'EOF'
import base64, sys
w = sys.argv[1]
ident = (1).to_bytes(32, "little")
open(w + "/pk.weak", "w").write("untrusted comment: weak\n" +
    base64.b64encode(b"Ed" + b"\x11" * 8 + ident).decode() + "\n")
open(w + "/any.sig", "w").write("untrusted comment: forged\n" +
    base64.b64encode(b"Ed" + b"\x11" * 8 + ident + bytes(32)).decode() + "\n")
open(w + "/evil", "w").write("Package: backdoor\n")
EOF
    local r; r="$(verify -m "$W/evil" -p "$W/pk.weak" -x "$W/any.sig")"
    [ "$r" = rejected ] && pass "small-order key rejected" ||
        fail "small-order public key verifies any message" \
             "A=identity, R=identity, S=0 over an arbitrary message; usign $r it"
}

# REQ-VER-3: the signature's key ID must match the key's key ID
# (signify refuses "checked against wrong key"). -p form.
case_keyid_mismatch_file() {
    fixture; control_valid
    b64edit "$W/pk" "$W/pk.otherid" 'b[2] ^= 0xff'
    local r; r="$(verify -m "$W/Packages" -p "$W/pk.otherid" -x "$W/Packages.sig")"
    [ "$r" = rejected ] && pass "key ID mismatch rejected" ||
        fail "key ID of signature and public key not compared" \
             "-p key whose fingerprint differs from the signature's; usign $r it"
}

# REQ-VER-3, -P form (the one opkg-key uses): the key file found by the
# signature's key ID must carry that key ID.
case_keyid_mismatch_dir() {
    fixture; control_valid
    b64edit "$W/pk" "$W/pk.otherid" 'b[2] ^= 0xff'
    mkdir -p "$W/keys"
    cp "$W/pk.otherid" "$W/keys/$("$U" -F -x "$W/Packages.sig")"
    local r; r="$(verify -m "$W/Packages" -P "$W/keys" -x "$W/Packages.sig")"
    [ "$r" = rejected ] && pass "key ID mismatch in key dir rejected" ||
        fail "key file in key directory not checked against its key ID" \
             "-P dir file named by the sig key ID holds a key with another ID; usign $r it"
}

# REQ-VER-4: signature and key files have the signify format
# ("untrusted comment: " header line).
case_comment_header() {
    fixture; control_valid
    { echo "garbage"; sed -n 2p "$W/Packages.sig"; } > "$W/nohdr.sig"
    local r; r="$(verify -m "$W/Packages" -p "$W/pk" -x "$W/nohdr.sig")"
    [ "$r" = rejected ] && pass "malformed header rejected" ||
        fail "signature file without untrusted comment header accepted" \
             "first line 'garbage'; usign $r it"
}

# REQ-VER-5: a message that cannot be read must fail verification promptly
# (bounded time), not hang. A directory makes fread() fail with EISDIR
# without ever reaching EOF.
case_msg_read_error() {
    fixture; control_valid
    mkdir "$W/dirmsg"
    local t0 t1 rc eisdir=unknown
    t0=$(date +%s)
    timeout 5 "$U" -V -q -m "$W/dirmsg" -p "$W/pk" -x "$W/Packages.sig" >/dev/null 2>&1
    rc=$?; t1=$(date +%s)
    # evidence: count failing read() calls over one second (strace -c, so
    # the spinning loop does not fill the disk with a full trace)
    if have_strace; then
        timeout -s INT 1 strace -qq -c -f -o "$W/read.sum" -e trace=read \
            "$U" -V -q -m "$W/dirmsg" -p "$W/pk" -x "$W/Packages.sig" >/dev/null 2>&1
        eisdir="$(awk '$NF == "read" { print (NF == 6 ? $5 : 0) }' "$W/read.sum" 2>/dev/null)"
        if [ "${eisdir:-0}" -gt 0 ] 2>/dev/null; then
            CASE_TARGET=reached
            CASE_TARGET_DETAIL="main.c:194-197 read loop: $eisdir failing read() calls in 1s"
        else
            CASE_TARGET=not-reached; CASE_TARGET_DETAIL="no failing read() seen"
        fi
    else
        CASE_TARGET=not-assessed; CASE_TARGET_DETAIL="no strace on the agent"
    fi
    if [ "$rc" = 124 ]; then
        fail "verify hangs when the message cannot be read" \
             "message is a directory; killed after $((t1 - t0))s, read() failed $eisdir times in 1s"
    elif [ "$rc" = 0 ]; then
        fail "unreadable message accepted" "exit 0 for a directory message"
    else
        pass "read error reported, exit $rc"
    fi
}

case "${1:-}" in
    s_malleability)      run_case case_s_malleability edsign.c:147 edsign.c:157 ;;
    small_order_key)     run_case case_small_order_key edsign.c:150 edsign.c:157 ;;
    keyid_mismatch_file) run_case case_keyid_mismatch_file main.c:192 ;;
    keyid_mismatch_dir)  run_case case_keyid_mismatch_dir main.c:180 main.c:192 ;;
    comment_header)      run_case case_comment_header main.c:126 main.c:200 ;;
    # killed by timeout: gcov data is never written, the strace EISDIR
    # count in the detail is the target-reached evidence instead
    msg_read_error)      run_case case_msg_read_error ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
