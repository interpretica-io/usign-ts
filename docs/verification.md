# Verification (usign-ts)

The final gate of the internal-create-ts standard is a dispatcher run that
matches `conf/trc.xml`. This file records the state of that gate.

## Status: not yet run natively

This suite was rebuilt to the internal-create-ts standard from the proven
pattern (wdmp-c-ts, mbedtls-ts). Native verification on lasirena is serial and is
done centrally, not by this rebuild (per the pattern). As handed back, the suite
has passed the mechanical gates and a local component check:

- `scripts/check-conformance.sh` exits 0 (no-slop prose, the hard rule, the
  mandatory assessment docs, the mandatory groups, tapi_fuzz in place of a
  hand-rolled fuzzer).
- `xmllint --noout` passes on every `package.xml` and on `conf/trc.xml`.
- Local component check (not lasirena, not the dispatcher): the sig-verify
  checker and the four committed fixtures were compiled against usign's own
  verify primitives and run. The genuine triple is accepted, the wrong-key,
  tampered-signature and malformed fixtures are rejected, and a genuine triple
  asked to reject exits non-zero. The ASan parse harness was compiled and the
  five boundary inputs replayed clean (exit 0, no ASan error). This validates the
  committed vectors and the parse/verify C logic.

The native dispatcher run (`./scripts/run.sh guess --cfg=localhost`) and the TRC
match are pending the central run. The branch carries incremental commits.

## Points to confirm on the native run

1. The pinned usign and libubox fetch by commit SHA and the json-c release
   tarball fetches and extracts; json-c builds static, libubox's cmake configure
   finds json-c through PKG_CONFIG_PATH (passed through the env program) and
   builds the libubox static archive, and usign.bin builds with the libubox
   archive linked by full path (no `libubox.so.N` dependency). The two sed edits
   of the usign CMakeLists apply.
2. `deployment` builds and links usign.bin and the consumer, and the traced smoke
   run of usign.bin over the genuine fixture exits 0 with a readable trace.
3. `sig-verify` builds the checker and the battery passes: genuine accepted,
   wrong-key / tampered-sig / malformed rejected (REQ-VERIFY-1).
4. `parse-safety/fuzz_parse` makes progress (the campaign really fuzzed) and
   finds no defect on this pin; the single-process campaign prints the final
   stat:: block that tapi_fuzz parses and does not core in cleanup.
   `parse_drive` exits 0 on every scenario.
5. `known-bugs/status` and `analyzer/status` pass and record their absences.
6. Host-posture audit iterations report the lab host's own state (D8),
   informational.
