#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# security-io: what usign does when its output cannot be written or its
# input is at a limit. The feed build signs Packages with -S and checks the
# exit code only; a success that wrote nothing ships a broken feed.
# Usage: io.sh <sign_write_error|keygen_write_error|sign_empty_msg>
. "$(dirname "$0")/lib.sh"

TRACE_WRITE_ALLOW=(/dev/full)

# REQ-IO-1: a signature that could not be written is a failure.
case_sign_write_error() {
    fixture
    # known-bad control: /dev/full really refuses writes here
    if printf x 2>/dev/null > /dev/full; then die_setup "control: /dev/full accepted a write"; fi
    traced "$U" -S -m "$W/Packages" -s "$W/sk" -x /dev/full >/dev/null 2>"$W/err"
    local rc=$?
    [ "$rc" != 0 ] && pass "write error reported, exit $rc" ||
        fail "sign reports success when the signature cannot be written" \
             "-x /dev/full (ENOSPC): exit 0, stderr '$(head -c 80 "$W/err")'"
}

# REQ-IO-1: a key that could not be written is a failure.
case_keygen_write_error() {
    traced "$U" -G -s /dev/full -p "$W/pk" -c k >/dev/null 2>"$W/err"
    local rc=$?
    [ "$rc" != 0 ] && pass "write error reported, exit $rc" ||
        fail "keygen reports success when the secret key cannot be written" \
             "-s /dev/full (ENOSPC): exit 0, stderr '$(head -c 80 "$W/err")'"
}

# REQ-IO-2: an empty message (an empty feed index, a zero-length file) can
# be signed, as it can be verified.
case_sign_empty_msg() {
    traced "$U" -G -s "$W/sk" -p "$W/pk" -c k >/dev/null 2>&1 || die_setup "keygen failed"
    : > "$W/empty"
    traced "$U" -S -m "$W/empty" -s "$W/sk" -x "$W/empty.sig" >/dev/null 2>"$W/err"
    local rc=$?
    if [ "$rc" = 0 ] && [ "$(verify -m "$W/empty" -p "$W/pk" -x "$W/empty.sig")" = accepted ]; then
        pass "empty message signed and verified"
    else
        fail "empty message cannot be signed" \
             "sign exit $rc: '$(head -c 80 "$W/err")'"
    fi
}

case "${1:-}" in
    sign_write_error)   run_case case_sign_write_error main.c:154 main.c:155 ;;
    keygen_write_error) run_case case_keygen_write_error main.c:154 main.c:155 ;;
    sign_empty_msg)     run_case case_sign_empty_msg main.c:237 ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
