# Step 2.5: traceability (usign-ts)

Kept against the `@par Requirements` lines in each test's `package.xml`. The
report regenerates it; this file is the hand-kept copy.

## Requirement to tests

| Requirement | Tests and iterations |
|---|---|
| REQ-PARSE-1 | deployment/smoke (genuine verifies); sig-verify/verify (genuine); parse-safety/parse_drive (valid) |
| REQ-VERIFY-1 | sig-verify/verify (genuine, wrong-key, tampered-sig, malformed) |
| REQ-ROB-1 | parse-safety/fuzz_parse; parse-safety/parse_drive (empty, truncated-b64, big-b64, junk) |
| REQ-RES-1 | parse-safety/parse_drive (truncated-b64, big-b64); parse-safety/fuzz_parse |
| REQ-SEC-1 | parse-safety/fuzz_parse |
| REQ-SEC-2 | parse-safety/fuzz_parse (ASan) |
| REQ-OBS-1 | deployment/smoke (the verification runs traced) |
| REQ-DEP-1 | deployment/build (artifacts present); deployment/prologue (build and link) |
| REQ-BASE-1 | host-baseline/accounts |
| REQ-BASE-2 | host-baseline/accounts (fs.uid0 detects a second UID-0 account) |
| REQ-BASE-3 | host-baseline/fs_perms |
| REQ-BASE-4 | host-baseline/proc_users |

## Test to requirements

| Test | Requirements |
|---|---|
| host-baseline/accounts | REQ-BASE-1, REQ-BASE-2 |
| host-baseline/fs_perms | REQ-BASE-3 |
| host-baseline/proc_users | REQ-BASE-4 |
| deployment/prologue | REQ-DEP-1 (build and link) |
| deployment/build | REQ-DEP-1 (artifacts present) |
| deployment/smoke | REQ-PARSE-1, REQ-VERIFY-1, REQ-OBS-1 |
| parse-safety/parse_drive | REQ-ROB-1, REQ-RES-1 (valid, empty, truncated-b64, big-b64, junk) |
| parse-safety/fuzz_parse | REQ-SEC-1, REQ-SEC-2 (the campaign fuzzed; crashes per D7) |
| sig-verify/verify | REQ-VERIFY-1, REQ-PARSE-1 (genuine, wrong-key, tampered-sig, malformed) |
| known-bugs/status | none (records absence of a reproduced finding) |
| analyzer/status | none (records absence of an analyzer report) |

## Requirements with no test

None. The excluded EN 303 645 clauses (5.1, 5.3) are listed in `requirements.md`
with their exclusion reason; they are not requirements of this suite.
