# Step 3.4: security test ideas (usign-ts)

Each idea becomes a test, or it is rejected with a reason. The implemented ones
are security rows in `requirements.md` and tests in a security group (Step 8).

| Idea | Source | Decision |
|---|---|---|
| Fuzz usign's signify base64 parser under ASan. | T1, T2, hot spot | parse-safety/fuzz_parse |
| Verify a genuine signature by the trusted key (must accept). | T4, VERIFY-1 | sig-verify/verify (genuine); deployment/smoke |
| Verify with an unrelated public key (must reject). | T4, VERIFY-1 | sig-verify/verify (wrong-key) |
| Verify a signature with one byte flipped (must reject). | T4, VERIFY-1 | sig-verify/verify (tampered-sig) |
| Verify a malformed signature file that will not decode (must reject). | T4, VERIFY-1 | sig-verify/verify (malformed) |
| Boundary: a base64 body of invalid length. | T1, ROB-1 | parse-safety/parse_drive (truncated-b64) |
| Boundary: a base64 body far longer than the struct. | T3, RES-1 | parse-safety/parse_drive (big-b64) |
| Boundary: an empty buffer, and non-base64 junk. | T1, ROB-1 | parse-safety/parse_drive (empty, junk) |
| Repeated malformed inputs, check for a leak. | T3 | parse-safety/fuzz_parse (ASan catches a leak over the campaign) |
| Key value or signature value appears in a log or stdout during a verify. | T5, OBS-1 | deployment/smoke trace (usign -q) |

Rejected ideas:

| Idea | Reason rejected |
|---|---|
| Verify a tampered index (flip a byte of the message). | The behavioural property (a signature over a different message is rejected) is the same trust decision the tampered-sig and wrong-key controls already prove through edsign_verify. The index tamper adds no distinct parser or verifier coverage; the three committed known-bad controls cover T4. |
| Drive a full opkg feed refresh to reach usign. | Out of scope: the index, key and signature reach usign directly as files, which is the real reachability (D6). An opkg run adds a downloader and a feed with no extra verifier coverage. |
| Fuzz the ed25519 math (edsign_verify) with random keys and signatures. | The attacker-reachable untrusted-input entry is the base64 file parser, which is fuzzed. The ed25519 primitive takes fixed-size decoded buffers; a random 64-byte signature and 32-byte key exercise no new memory path, only a failed verify, which the known-bad controls already cover deterministically. |
