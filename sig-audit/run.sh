#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# usign signature-verification probe — the opkg supply-chain trust decision.
# Generates a keypair, signs a Packages-like feed index, then checks that usign
# ACCEPTS the genuine (message, key, signature) triple and REJECTS each of the
# three ways an attacker can break it: a tampered message, the wrong public key,
# and a tampered signature. The three bad cases are the known-bad controls.
#
# Emits key=value: valid_accepted, tampered_msg_rejected, wrong_key_rejected,
# tampered_sig_rejected, conformant.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
USIGN="${USIGN:-${HERE}/../build/usign.bin}"
[ -x "$USIGN" ] || bash "${HERE}/../scripts/build-dut.sh" >&2 || { echo "run.sh: build-dut.sh failed" >&2; exit 4; }
[ -x "$USIGN" ] || { echo "run.sh: missing $USIGN after build" >&2; exit 4; }

W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# Genuine feed index + a legitimate signing keypair, and a sign-off.
printf 'Package: libc\nVersion: 1.2.3\nSHA256sum: deadbeef\n' > "$W/Packages"
"$USIGN" -G -s "$W/sk" -p "$W/pk" -c "qual-ts test key" >/dev/null 2>&1 || { echo "keygen failed" >&2; exit 4; }
"$USIGN" -S -m "$W/Packages" -s "$W/sk" -x "$W/Packages.sig" >/dev/null 2>&1 || { echo "sign failed" >&2; exit 4; }

# An unrelated attacker keypair.
"$USIGN" -G -s "$W/sk2" -p "$W/pk2" -c "rogue key" >/dev/null 2>&1

# returns 0 (accepted) / nonzero (rejected); maps to a plain outcome word
verify(){ if "$USIGN" -V -q -m "$1" -p "$2" -x "$3" >/dev/null 2>&1; then echo accepted; else echo rejected; fi; }

conformant=yes
chk(){ # label want(accepted|rejected) got
  echo "$1=$3"
  [ "$3" = "$2" ] || conformant=no
}

# 1. Genuine triple -> must be accepted.
chk valid        accepted "$(verify "$W/Packages" "$W/pk" "$W/Packages.sig")"

# 2. Tampered message (flip a byte) -> must be rejected.
cp "$W/Packages" "$W/Packages.bad"; printf 'X' | dd of="$W/Packages.bad" bs=1 seek=9 count=1 conv=notrunc >/dev/null 2>&1
chk tampered_msg rejected "$(verify "$W/Packages.bad" "$W/pk" "$W/Packages.sig")"

# 3. Wrong public key -> must be rejected.
chk wrong_key    rejected "$(verify "$W/Packages" "$W/pk2" "$W/Packages.sig")"

# 4. Tampered signature (flip the first byte of the base64 sig body) -> rejected.
awk 'NR==2{ if(substr($0,1,1)=="A") sub(/^./,"B"); else sub(/^./,"A") } {print}' "$W/Packages.sig" > "$W/Packages.sig.bad"
chk tampered_sig rejected "$(verify "$W/Packages" "$W/pk" "$W/Packages.sig.bad")"

echo "conformant=${conformant}"
