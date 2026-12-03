# Step 2.2: requirements register (usign-ts)

Every row is tested or excluded with a reason. The `Verification` column names
the group and the test, or states the exclusion. `traceability.md` holds the
two-way map. IDs are stable and never reused.

Classes: F functional; ROB robustness; SEC security; RES resource and capacity
limits; REL reliability and recovery; OBS observability.

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-PARSE-1 | signify format | The parser accepts a well-formed signify signature and public-key file and decodes it into the fixed struct. | F | high | unambiguous, verifiable | deployment/smoke (genuine); sig-verify/verify (genuine); parse-safety/parse_drive (valid) |
| REQ-VERIFY-1 | RFC 8032; EN 303 645 5.5 | usign accepts a genuine ed25519 signature by the trusted key over the exact index, and rejects a signature with a wrong key, a tampered signature, or a malformed signature file. | SEC/F | critical | verifiable with genuine and known-bad fixtures | sig-verify/verify (genuine, wrong-key, tampered-sig, malformed) |
| REQ-ROB-1 | derived; EN 303 645 5.13; CRA (2)(b) | On any malformed signature or key input (wrong length, non-base64, junk), the parser fails cleanly and decodes no struct, with no crash, no hang and no memory error. | ROB | high | verifiable with ASan + a fuzz campaign | parse-safety/fuzz_parse; parse-safety/parse_drive (enum iterations) |
| REQ-RES-1 | derived; CWE-190, CWE-125 | An oversized base64 body drives no read or copy past the destination struct length; it is rejected, not acted on. | RES/SEC | high | verifiable with a crafted oversized input under ASan | parse-safety/parse_drive (big-b64, truncated-b64); parse-safety/fuzz_parse |
| REQ-SEC-1 | threat-model T1; CRA (1)(h) | A signature or key file from a feed cannot crash usign through the parser (availability of the update path). | SEC | critical | covered by ROB-1 under ASan | parse-safety/fuzz_parse |
| REQ-SEC-2 | threat-model T2; CRA (1)(h) | A signature or key file from a feed cannot corrupt the process through the parser (no out-of-bounds access, no use-after-free, no double free). | SEC | critical | verifiable under ASan | parse-safety/fuzz_parse (ASan) |
| REQ-OBS-1 | derived | usign writes no key value or signature value to a log or to stdout in the verification under test (with -q). | OBS/privacy | low | verifiable from the trace | deployment/smoke trace |
| REQ-DEP-1 | Step 5 | usign builds at the pin, its libubox dependency links static by full archive path, and usign.bin runs. | installability | high | verifiable | deployment/prologue (build and link); deployment/build (artifacts present) |
| REQ-BASE-1..4 | Step 7 | The agent host posture is clean: no weak password hash or duplicate root; no unexpected setuid, world-writable or ownerless file; no process runs as an unexpected UID. | SEC | medium | verifiable, each with a known-bad control | host-baseline (three checks) |

Excluded, with reason (EN 303 645 clauses that do not apply to a signature
verification tool):

| Clause | Reason excluded |
|---|---|
| EN 303 645 5.1 (no universal default passwords) | the DUT holds no credentials and no auth surface |
| EN 303 645 5.3 (software update transport) | out of scope for a verification tool; opkg and the Yocto recipe own the update transport. usign is the verification step within it, covered by REQ-VERIFY-1 |

## Register assessment (2.3, whole register)

- **Domain coverage.** The two interfaces (the parser, the verifier) have
  functional, robustness, resource and security rows. The data class (the
  signature and key record) has a privacy row (OBS-1). The one lifecycle step
  under test (a verify, with its reject paths) has PARSE-1, VERIFY-1 and the
  deployment smoke. No interface, data class or tested lifecycle step is without
  a row.
- **Input coverage.** No reproduced finding exists (recorded, `inputs.md` item
  7), so no known-bug requirement row exists; the absence is stated. No analyzer
  intake exists (recorded, item 8), so no analyzer requirement rows exist.
- **Risk.** The critical rows are VERIFY-1, SEC-1 and SEC-2. They get the deepest
  tests: the verification battery with known-bad controls, and the fuzz campaign
  under ASan.
