# Requirements register

Source codes: U = user prompt, RFC = RFC 8032, SIG = signify format/behaviour,
OW = OpenWrt/QSDK recipes, KB = known bug, AN = analyzer finding, D = derived.
Every row was assessed unambiguous, verifiable, atomic, consistent and
feasible on the localhost configuration unless the Assessment says otherwise.

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-SIG-1 | U | A genuine (message, key, signature) triple is accepted | functional | updates stop | ok | sig-safety/sig_verdict valid |
| REQ-SIG-2 | U | A message changed in one byte is rejected | security | code install | ok | sig_verdict tampered_msg |
| REQ-SIG-3 | U | A signature checked against an unrelated key is rejected | security | code install | ok | sig_verdict wrong_key |
| REQ-SIG-4 | U | A signature changed in one byte is rejected | security | code install | ok | sig_verdict tampered_sig |
| REQ-SIG-5 | D | A truncated signature file is rejected | robustness | code install | ok | sig_verdict truncated_sig |
| REQ-VER-1 | RFC §5.1.7 | A signature with S ≥ L is rejected | security | malleability | ok | security-verify/verify_abuse s_malleability |
| REQ-VER-2 | D (RFC, pitfall) | A small-order public key is rejected | security | universal forgery under a planted key | assumption: strictness expected (open question Q1) | verify_abuse small_order_key |
| REQ-VER-3 | SIG | The signature's key ID equals the key's key ID (-p and -P) | security | wrong-key acceptance | ok | verify_abuse keyid_mismatch_file, keyid_mismatch_dir |
| REQ-VER-4 | SIG | Signature/key files without the "untrusted comment:" header are rejected | robustness | low | assumption (Q2) | verify_abuse comment_header |
| REQ-VER-5 | D | Verification of an unreadable message fails within bounded time | robustness | update hang | ok | verify_abuse msg_read_error |
| REQ-KEY-1 | SIG, D | A generated secret key is not readable by group or others, whatever the umask and whether the file existed | security | key theft on build host | ok | security-keys/key_handling seckey_mode, seckey_mode_existing |
| REQ-KEY-2 | D | A secret key whose checksum does not match is refused by -S | robustness | silent bad signatures | ok | key_handling seckey_checksum |
| REQ-KEY-3 | D | -G never reports success for key files usign cannot read back | robustness | unusable key | ok | key_handling comment_newline |
| REQ-IO-1 | D | -S and -G fail (non-zero exit) when their output cannot be written | robustness | unsigned feed shipped as success | ok | security-io/io_errors sign_write_error, keygen_write_error |
| REQ-IO-2 | D | An empty message can be signed as it can be verified | functional | build failure | ok | io_errors sign_empty_msg |
| KB-1 | KB (usign 5a52b37) | Signatures are correct for every message length (SHA-512 padding) | security | signatures fail elsewhere | ok | known-bugs/known_bug sha512_padding |
| REQ-DEP-1 | OW | The image holds usign, signify link, libubox, opkg-key, the key dir and the build key with the recipe modes; nothing in the trust path group/world-writable | installability | key plant | ok | deployment/deploy install, files |
| REQ-DEP-2 | OW | usign's libraries resolve inside the image; every program opkg-key runs is in the image | installability | broken updates | ok | deploy deps |
| REQ-DEP-3 | OW | opkg-key verify accepts the gzipped and plain list, rejects a tampered one, and runs only the image's programs | functional/security | code install | ok | deploy smoke |
| REQ-DEP-4 | D | No usign run executes another program, opens a socket, changes privilege or writes outside its outputs | security | — | ok | strace expectations of every case (lib/tsapi_trace.c) |
| REQ-HOST-1 | skill Step 7 | No hash in /etc/passwd, no empty/weak password | security | host takeover | ok | host-baseline/accounts |
| REQ-HOST-2 | skill Step 7 | Root is the only UID 0 account | security | host takeover | ok | host-baseline/account_integrity |
| REQ-HOST-3 | skill Step 7, CIS | No unexpected setuid/setgid/world-writable/ownerless files; sensitive paths within their rules | security | host takeover | ok | host-baseline/fs_perm smoke |
| REQ-HOST-4 | skill Step 7 | No unexpected root or setuid process | security | host takeover | ok | host-baseline/proc_owner |
| REQ-ROB-1 | AN, D | Malformed signature, public and secret key files cause no memory error or hang | robustness | memory corruption | ok | analyzer/finding fuzz, fuzz_long |
| AN-1..4 | AN | Each analyzer finding group is triaged with a run | — | — | ok | analyzer/finding alloca_escape, shift_negative, void_ptr_arith, arg_order |

Excluded: none. `-P` path truncation (snprintf to 512) was considered and
rejected as a requirement: it fails closed (see security-ideas.md).
