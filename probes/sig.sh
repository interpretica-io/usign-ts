#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# sig-safety: the opkg feed-signature trust decision.
# Usage: sig.sh <valid|tampered_msg|wrong_key|tampered_sig|truncated_sig>
#
# valid is the known-good control; the others are the ways an attacker who
# controls the feed or the download path breaks the triple, each of which
# must be rejected (REQ-SIG-1..5).
. "$(dirname "$0")/lib.sh"

case_valid() {
    fixture
    local r; r="$(verify -m "$W/Packages" -p "$W/pk" -x "$W/Packages.sig")"
    [ "$r" = accepted ] && pass "genuine triple accepted" ||
        fail "genuine signature rejected" "verify returned $r"
}

case_tampered_msg() {
    fixture; control_valid
    cp "$W/Packages" "$W/Packages.bad"
    printf 'X' | dd of="$W/Packages.bad" bs=1 seek=9 count=1 conv=notrunc 2>/dev/null
    local r; r="$(verify -m "$W/Packages.bad" -p "$W/pk" -x "$W/Packages.sig")"
    [ "$r" = rejected ] && pass "tampered index rejected" ||
        fail "tampered feed index accepted" "one byte of Packages flipped; usign $r it"
}

case_wrong_key() {
    fixture; control_valid
    local r; r="$(verify -m "$W/Packages" -p "$W/pk2" -x "$W/Packages.sig")"
    [ "$r" = rejected ] && pass "unrelated key rejected" ||
        fail "signature accepted under an unrelated key" "usign $r it"
}

case_tampered_sig() {
    fixture; control_valid
    b64edit "$W/Packages.sig" "$W/Packages.sig.bad" 'b[20] ^= 0x01'
    local r; r="$(verify -m "$W/Packages" -p "$W/pk" -x "$W/Packages.sig.bad")"
    [ "$r" = rejected ] && pass "tampered signature rejected" ||
        fail "tampered signature accepted" "R byte 10 flipped; usign $r it"
}

case_truncated_sig() {
    fixture; control_valid
    { sed -n 1p "$W/Packages.sig"; sed -n 2p "$W/Packages.sig" | cut -c1-60; } > "$W/Packages.sig.short"
    local r; r="$(verify -m "$W/Packages" -p "$W/pk" -x "$W/Packages.sig.short")"
    [ "$r" = rejected ] && pass "truncated signature rejected" ||
        fail "truncated signature accepted" "base64 cut to 60 chars; usign $r it"
}

case "${1:-}" in
    valid)         run_case case_valid main.c:200 ;;
    tampered_msg)  run_case case_tampered_msg main.c:200 ;;
    wrong_key)     run_case case_wrong_key main.c:200 ;;
    tampered_sig)  run_case case_tampered_sig main.c:200 ;;
    truncated_sig) run_case case_truncated_sig main.c:174 ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
