# Step 2.4: open questions and assumptions (usign-ts)

The suite proceeds on the marked assumptions. It does not wait for an answer.

## Open questions

- **OQ-1: the usign source fetch.** usign and libubox are fetched by immutable
  git commit SHA with a shallow fetch (the old recipe's pins). json-c is fetched
  as its version-pinned upstream release tarball. The git SHAs are immutable; the
  json-c release asset is immutable for a given version. A sha256 of the json-c
  tarball is not pinned, matching the proven old recipe; adding one is a possible
  hardening. Affects REQ-DEP-1.
- **OQ-2: libubox linked static by full archive path.** QSDK builds usign with
  `-DUSE_LIBUBOX=on`. The old recipe linked libubox as a shared library with an
  rpath. This rebuild builds libubox (and json-c, which libubox's cmake configure
  requires) static and links the libubox archive by full path, so usign.bin
  carries no `libubox.so.N` runtime dependency (the pattern's static-dependency
  rule). usign uses only `b64_decode` from libubox, so the archive pulls the
  base64 object alone and no json-c symbol is needed at the usign link. The DUT
  CMakeLists is edited in place (sed, run as a provisioning program) to drop
  `-Werror` and to replace the bare `-lubox` in the `LIBS` variable with the
  full archive path. `LIBS` feeds `target_link_libraries(usign ${LIBS})`, which
  cmake places after the objects on the link line; a static archive only
  contributes members referenced by objects that precede it, so the archive
  must sit after `main.c.o` (which references `b64_decode` / `b64_encode`).
  Passing it through `CMAKE_EXE_LINKER_FLAGS` would put it before the objects
  and leave those symbols undefined. This is the link-ORDER case of the
  static-dependency rule (full `.a` path and correct position). Affects
  REQ-DEP-1.
- **OQ-3: deployment scope.** The deployment group reproduces the cmake build of
  usign.bin and the static libubox link, and the compile of a minimal consumer.
  It does not exercise the Yocto cross-build or the real device packaging
  (decision D1). A packaging defect that only appears in the full image is out of
  this suite's reach.
- **OQ-4: the fuzzed decoder is usign's in-tree base64.c (decision D-parse).**
  The fuzz target and the boundary driver compile usign's in-tree `base64.c`
  under ASan, which is the same OpenBSD decoder and the same signify base64
  contract as the libubox `b64_decode` usign uses at run time. This keeps the
  fuzz target instrumented and self-contained with no second libubox build. The
  at-run-time decoder is libubox's; fuzzing it directly under ASan would need an
  ASan-instrumented libubox and is a possible later extension. Affects
  REQ-SEC-1, REQ-SEC-2.
- **OQ-5: the signature fixtures.** The genuine key and signature, the wrong key,
  the tampered signature and the malformed signature are ed25519 test vectors
  generated once and committed as signify records. They carry public key material
  and signatures only, no secret key, and no crashing input. The genuine
  signature is a real RFC 8032 Ed25519 signature that usign's `edsign_verify`
  accepts; the tampered signature has one byte of the 64-byte signature flipped;
  the malformed file decodes to the wrong length so the size check rejects it
  before any verify. The vectors were validated locally against usign's own
  verify primitives.

## Assumptions

- **A1.** The pinned revision `f1f65026` is the revision under test, as QSDK
  `win_qsdk.common.1.0.r50` ships it, built with `-DUSE_LIBUBOX=on`.
- **A2.** The signature scheme and the file format are RFC 8032 Ed25519 and the
  OpenBSD signify base64 record, as usign's `edsign.h` and `main.c` define them.
- **A3.** usign's default build (USE_LIBUBOX, no password-protected secret keys
  on the verify path) is the configuration under test.
