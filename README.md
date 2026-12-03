# usign-ts: usign package-signature verification security test suite

Target: usign, the OpenWrt ed25519 signify replacement that verifies the
signature over a package feed index. It is the supply-chain trust decision
behind `opkg`. A verification flaw lets an attacker who controls the feed, or a
machine-in-the-middle on the download, ship forged packages. A parser flaw is a
memory-safety defect on attacker-controlled signature and key files. This suite
checks both directly.

This suite was rebuilt to the internal-create-ts standard. Read `docs/` first:
`inputs.md`, `domain.md`, `threat-model.md`, `requirements.md`, `decisions.md`.

## Pin (QSDK `win_qsdk.common.1.0.r50`)

- usign: `git.openwrt.org/project/usign.git` @ `f1f65026` (2020-05-23), built
  with `-DUSE_LIBUBOX=on` as QSDK builds it.
- Dependencies: libubox @ `49056d17`, json-c `0.18-20240915`. The deployment
  group builds json-c and libubox static and links the libubox archive into
  usign.bin by full path, so usign.bin carries no `libubox.so.N` runtime
  dependency.

The pin is from 2020. QSDK ships a five-year-old usign, so the suite is a good
place to catch a verification or parser regression against it.

## Groups

- **host-baseline.** Posture of the IUT agent host (accounts, filesystem
  permissions, per-process owning user), each with a known-bad control. Parked
  pending a skill correction (decision D9).
- **deployment.** Fetch and build usign.bin the QSDK way with libubox static by
  full archive path, compile a minimal consumer from usign's verify primitives,
  check the artifacts, and run a traced smoke verification of a genuine
  signature with usign.bin.
- **parse-safety.** A single-process `tapi_fuzz` libFuzzer campaign over usign's
  signify base64 parser under AddressSanitizer, plus a deterministic boundary
  driver over crafted signature-file bytes.
- **sig-verify.** The feed-signature trust decision: a C checker built from
  usign's verify primitives exits 0 only when usign's verdict matches the
  expectation. Run over committed fixtures: a genuine triple must be accepted;
  a wrong key, a tampered signature and a malformed file must be rejected (the
  known-bad controls).
- **known-bugs.** No reproduced finding exists against usign at the pin; a status
  test records the absence (decision D5).
- **analyzer.** No analyzer report was provided; a status test records the
  absence.

## Fixtures

`usign-ts/sig-verify/fixtures/` holds signify-format ed25519 test vectors: a
message, the genuine public key and signature, an unrelated public key, a
tampered signature, and a malformed signature file. They are public material
only (public keys and signatures), no secret key, and no crashing input.

## Run

The suite needs the Test Environment framework as a sibling checkout:

```
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

Run the suite:

```
./scripts/run.sh guess --cfg=localhost
```

## Conformance gate

```
bash scripts/check-conformance.sh
```
