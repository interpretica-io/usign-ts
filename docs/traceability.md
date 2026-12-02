# Traceability

| Requirement | Test (iteration) |
|---|---|
| REQ-SIG-1..5 | sig-safety/sig_verdict (valid, tampered_msg, wrong_key, tampered_sig, truncated_sig) |
| REQ-VER-1 | security-verify/verify_abuse (s_malleability) |
| REQ-VER-2 | security-verify/verify_abuse (small_order_key) |
| REQ-VER-3 | security-verify/verify_abuse (keyid_mismatch_file, keyid_mismatch_dir) |
| REQ-VER-4 | security-verify/verify_abuse (comment_header) |
| REQ-VER-5 | security-verify/verify_abuse (msg_read_error) |
| REQ-KEY-1..3 | security-keys/key_handling (seckey_mode, seckey_mode_existing, seckey_checksum, comment_newline) |
| REQ-IO-1 | security-io/io_errors (sign_write_error, keygen_write_error) |
| REQ-IO-2 | security-io/io_errors (sign_empty_msg) |
| KB-1 | known-bugs/known_bug (sha512_padding) |
| REQ-DEP-1 | deployment/deploy (install, files) |
| REQ-DEP-2 | deployment/deploy (deps) |
| REQ-DEP-3 | deployment/deploy (smoke) |
| REQ-DEP-4 | strace expectations of every case (tsapi_trace) |
| REQ-HOST-1..4 | host-baseline (accounts, account_integrity, fs_perm, proc_owner) |
| REQ-ROB-1 | analyzer/finding (fuzz, fuzz_long) |
| AN-1..4 | analyzer/finding (alloca_escape, shift_negative, void_ptr_arith, arg_order) |

Requirements with no test: none.
