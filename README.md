# usign-ts: usign package signature verification security test suite

Target: usign, the ed25519 signify-replacement that verifies OpenWrt package-feed
signatures. It is the supply-chain trust decision behind `opkg`. A
signature-verification flaw here lets an attacker who controls the feed, or a
MITM on the download, ship forged packages. This suite checks that trust decision
directly.

## Pins (QSDK `win_qsdk.common.1.0.r50` @ `16fe32f0`)

- usign: `git.openwrt.org/project/usign.git` @ `f1f65026` (2020-05-23), built with
  `-DUSE_LIBUBOX=on` as QSDK does. Dep: libubox `49056d17`.
- `scripts/build-dut.sh` builds libubox and usign into a local prefix and produces
  `build/usign.bin`.

The pin is from 2020. QSDK ships a five-year-old usign, so the suite is a good
place to catch a verification regression against it.

## Probe: `sig-audit` (the signature trust decision)

`sig-audit/run.sh` generates a signing keypair, signs a `Packages`-like feed
index, and checks usign's verdict on the genuine triple and on the three ways an
attacker breaks it. The bad cases are the known-bad controls. Each must be
rejected, which proves the check can trip.

| case | input | expected |
|---|---|---|
| `valid` | genuine (message, key, signature) | accepted |
| `tampered_msg` | one byte of the signed index flipped | rejected |
| `wrong_key` | verified against an unrelated public key | rejected |
| `tampered_sig` | one byte of the base64 signature flipped | rejected |

### Result (native x86_64 host)

```
valid=accepted
tampered_msg=rejected
wrong_key=rejected
tampered_sig=rejected
conformant=yes
```

usign accepts only the genuine triple and rejects every tampered or wrong-key
variant.

## Run

The suite needs the Test Environment framework as a sibling checkout:

```
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

Run the suite:

```
./scripts/run.sh guess --cfg=localhost
```
