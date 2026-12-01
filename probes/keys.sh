#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# security-keys: handling of the signing key (the OpenWrt/QSDK build key,
# key-build, is generated and used by exactly these commands).
# Usage: keys.sh <seckey_mode|seckey_checksum|comment_newline>
. "$(dirname "$0")/lib.sh"

# REQ-KEY-1: a generated secret key is readable by its owner only (0600),
# whatever the umask (signify creates it 0600). Under the usual umask 022
# anyone on the build host can read key-build and sign feeds.
case_seckey_mode() {
    ( umask 022; traced "$U" -G -s "$W/sk" -p "$W/pk" -c k >/dev/null 2>&1 ) ||
        die_setup "keygen failed"
    local m; m="$(stat -c %a "$W/sk")"
    # known-bad control: the stat reading itself sees a 0644 file as 0644
    touch "$W/ctl"; chmod 0644 "$W/ctl"
    [ "$(stat -c %a "$W/ctl")" = 644 ] || die_setup "control: stat does not report modes"
    if [ $((8#$m & 8#077)) -eq 0 ]; then
        pass "secret key created $m"
    else
        fail "secret key file readable by group or others" \
             "usign -G under umask 022 created the secret key with mode $m"
    fi
}

# REQ-KEY-2: a corrupted secret key is refused (the stored checksum is
# SHA-512(seckey)[0..7], written by -G and never checked by -S).
case_seckey_checksum() {
    printf 'Package: x\n' > "$W/Packages"
    traced "$U" -G -s "$W/sk" -p "$W/pk" -c k >/dev/null 2>&1 || die_setup "keygen failed"
    b64edit "$W/sk" "$W/sk.bad" 'b[40] ^= 0x01'
    traced "$U" -S -m "$W/Packages" -s "$W/sk.bad" -x "$W/bad.sig" >/dev/null 2>&1
    local rc=$?
    local v=none
    [ -f "$W/bad.sig" ] && v="$(verify -m "$W/Packages" -p "$W/pk" -x "$W/bad.sig")"
    if [ "$rc" != 0 ]; then
        pass "corrupted secret key refused (exit $rc)"
    else
        fail "corrupted secret key used for signing without error" \
             "secret scalar byte flipped, checksum not checked; sign exit 0, its signature is $v under the real public key"
    fi
}

# REQ-KEY-3: -G either refuses a comment it cannot store or writes key
# files that usign itself can read back; it never reports success for an
# unusable key.
case_comment_newline() {
    traced "$U" -G -s "$W/sk" -p "$W/pk" -c "$(printf 'build key\nRWQ')" >/dev/null 2>&1
    local rc=$?
    traced "$U" -F -p "$W/pk" >/dev/null 2>&1
    local frc=$?
    if [ "$rc" != 0 ] || [ "$frc" = 0 ]; then
        pass "keygen exit $rc, key readable exit $frc"
    else
        fail "key generation reports success for an unreadable key" \
             "comment with a newline: -G exit 0, -F on the new public key exit $frc"
    fi
}

case "${1:-}" in
    seckey_mode)     run_case case_seckey_mode main.c:105 main.c:323 ;;
    seckey_checksum) run_case case_seckey_checksum main.c:230 main.c:247 ;;
    comment_newline) run_case case_comment_newline main.c:150 ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
