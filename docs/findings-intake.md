# Findings intake

## Known bugs

| ID | Bug | Status at pin | Test | TRC | Variant hunt |
|---|---|---|---|---|---|
| KB-1 | sha512_final added a block for last block of 110/111 bytes (usign 5a52b37, 2019-08-06); OpenWrt `package/Makefile` still pads Packages to avoid it | fixed | known-bugs/known_bug sha512_padding: lengths 1..300 vs RFC 8032 reference; sha512.c:236 executed | PASSED | other hash/length paths: f25519/fprime length handling covered by the same sweep |
| KB-2 | libubox CVE-2020-7248 (blobmsg tagged binary) | not reachable | deployment/deploy deps: usign imports only `b64_decode,b64_encode` from libubox | — (evidence) | — |

No usign CVE is known; no issue tracker export was provided (input not
provided, open-questions Q3).

## New findings (this suite)

| ID | Finding | Where | Evidence (test artifact) | TRC |
|---|---|---|---|---|
| F1 | Non-canonical S (S+L) accepted — RFC 8032 §5.1.7 | edsign.c:147 | second signature with different bytes verifies | FAILED |
| F2 | Small-order public key verifies any message | edsign.c:150 | A=R=identity, S=0 accepted for arbitrary text | FAILED |
| F3 | Key ID of signature and key not compared (-p, -P) | main.c:172-192 | key with another fingerprint accepted | FAILED |
| F4 | No "untrusted comment:" header check | main.c:118-128 | first line "garbage" accepted | FAILED |
| F5 | Infinite loop on a read error of the message | main.c:194-197 | killed after 5 s, ~1600 failing read()/s | FAILED |
| F6 | Secret key created 0644 under umask 022 | main.c:105 | mode 644 | FAILED |
| F7 | Secret key checksum never checked by -S | main.c:224-247 | corrupted key signs, signature invalid | FAILED |
| F8 | -G with a newline in -c writes an unreadable key, exit 0 | main.c:148-155 | -F fails on the new key | FAILED |
| F9 | Write errors ignored (fclose unchecked) in -S and -G | main.c:142-156 | exit 0 writing to /dev/full | FAILED |
| F10 | Empty message cannot be signed (mmap of 0 bytes) | main.c:235-242 | "Cannot open message file: Invalid argument" | FAILED |

All ten are present in upstream master (only CMakeLists changed after the pin).

## Analyzer findings (cppcheck, clang --analyze on the pin)

| ID | Finding | Verdict | Evidence |
|---|---|---|---|
| AN-1 | clang core.StackAddressEscape main.c:412 (alloca'd sigfile kept in a global) | false positive | used only before main returns; ASan (stack-use-after-return) clean; main.c:412 executed |
| AN-2 | cppcheck shiftNegativeLHS fprime.c:47 | not triggered | i=-1 needs an all-zero modulus; only the group order is passed; UBSan clean; line executed |
| AN-3 | cppcheck arithOperationsOnVoidPointer edsign.c:147, sha512.c:201,213 | false positive | GNU C (--std=gnu99) byte arithmetic; lines executed, UBSan clean |
| AN-4 | cppcheck funcArgOrderDifferent fprime.c:75 | false positive | names differ, positions and every call agree; line executed |

Counts: confirmed 0, not triggered 1, unreachable 0, false positive 3, not assessed 0.
Fuzzing (ASan+UBSan, 500 per run, 20000 with FUZZ): 0 reports.
