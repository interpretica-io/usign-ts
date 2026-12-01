#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# known-bugs: reproductions / regression guards of known usign bugs.
# Usage: known.sh <sha512_padding>
#
# KB-1 sha512_padding: before usign 5a52b37 (2019-08-06) sha512_final()
# added a needless block when the last block held 110 or 111 bytes, so the
# hash of R||A||M (64 + len bytes) was wrong for len % 128 in {46, 47} and
# usign's signatures did not verify anywhere else. OpenWrt package/Makefile
# still pads Packages to dodge it. The pin has the fix; this guard signs
# every length 1..300 and compares with the RFC 8032 reference.
. "$(dirname "$0")/lib.sh"

case_sha512_padding() {
    traced "$U" -G -s "$W/sk" -p "$W/pk" -c k >/dev/null 2>&1 || die_setup "keygen failed"
    local out
    out="$(python3 - "$U" "$W" <<'EOF'
import base64, hashlib, subprocess, sys
U, W = sys.argv[1], sys.argv[2]
# RFC 8032 section 6 reference implementation (Ed25519 only)
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493
def inv(x): return pow(x, p - 2, p)
d = -121665 * inv(121666) % p
def add(P, Q):
    A, B = (P[1]-P[0]) * (Q[1]-Q[0]) % p, (P[1]+P[0]) * (Q[1]+Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)
def mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = add(Q, P)
        P = add(P, P); s >>= 1
    return Q
sqrt_m1 = pow(2, (p - 1) // 4, p)
def recover_x(y, sign):
    x2 = (y * y - 1) * inv(d * y * y + 1)
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0: x = x * sqrt_m1 % p
    if (x & 1) != sign: x = p - x
    return x
gy = 4 * inv(5) % p; gx = recover_x(gy, 0)
G = (gx, gy, 1, gx * gy % p)
def compress(P):
    z = inv(P[2]); x = P[0] * z % p; y = P[1] * z % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")
def H(m): return hashlib.sha512(m).digest()
def expand(sec):
    h = H(sec); a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8; a |= 1 << 254
    return a, h[32:]
def sign(sec, m):
    a, prefix = expand(sec); A = compress(mul(a, G))
    r = int.from_bytes(H(prefix + m), "little") % q
    R = compress(mul(r, G))
    k = int.from_bytes(H(R + A + m), "little") % q
    return R + int.to_bytes((r + k * a) % q, 32, "little")
def b64(path): return base64.b64decode(open(path).read().split("\n")[1])
seed = b64(W + "/sk")[40:72]
pub = b64(W + "/pk")[10:42]
a, _ = expand(seed)
if compress(mul(a, G)) != pub:
    print("setup=public key differs from the RFC 8032 key of the seed"); sys.exit()
bad = []; border = []
for n in range(1, 301):
    m = bytes((i * 7 + n) & 0xff for i in range(n))
    open(W + "/m", "wb").write(m)
    subprocess.run([U, "-S", "-m", W + "/m", "-s", W + "/sk", "-x", W + "/m.sig"],
                   check=True, capture_output=True)
    if b64(W + "/m.sig")[10:74] != sign(seed, m): bad.append(n)
    if (64 + n) % 128 in (110, 111): border.append(n)
print("bad=" + ",".join(map(str, bad)))
print("border=" + ",".join(map(str, border)))
EOF
)"
    local setup bad border
    setup="$(sed -n 's/^setup=//p' <<<"$out")"; [ -z "$setup" ] || die_setup "$setup"
    bad="$(sed -n 's/^bad=//p' <<<"$out")"; border="$(sed -n 's/^border=//p' <<<"$out")"
    [ -n "$border" ] || die_setup "no border length in the sweep" "$out"
    if [ -z "$bad" ]; then
        pass "lengths 1..300 match RFC 8032, incl. the old bug's lengths $border"
    else
        fail "signature differs from RFC 8032 for some message lengths" \
             "lengths $bad (the old bug's lengths: $border)"
    fi
}

case "${1:-}" in
    sha512_padding) run_case case_sha512_padding sha512.c:236 ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
