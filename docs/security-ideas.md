# Security test ideas

| Idea | Source | Test / decision |
|---|---|---|
| Malleable S | pitfall, RFC | security-verify s_malleability |
| Small-order / identity key | pitfall | security-verify small_order_key |
| Key-ID mismatch, -p and -P | signify behaviour | security-verify keyid_mismatch_* |
| Header format | signify format | security-verify comment_header |
| Unreadable message | derived (errors) | security-verify msg_read_error |
| Build key permissions | T6 | security-keys seckey_mode |
| Corrupted secret key | derived | security-keys seckey_checksum |
| Comment injection into key files | derived | security-keys comment_newline |
| Disk full while signing/keygen | T8 | security-io *_write_error |
| Empty feed | derived (limit 0) | security-io sign_empty_msg |
| SHA-512 padding lengths | KB-1 | known-bugs sha512_padding |
| Parser memory safety | AN, T9 | analyzer fuzz, fuzz_long |
| -P path longer than the 512-byte buffer | code review (main.c:180 snprintf) | rejected: truncation fails closed (key not found), no other file can be selected without control of the key dir path |
| Password-protected secret keys (kdfrounds) | code | rejected: usign refuses them by design (main.c:230) |
| Signature over stdin vs file differ | opkg-key uses `-m -` | covered by deployment smoke (stdin path) |
| Symlink/TOCTOU on -x/-s outputs | CWE-59 | rejected for now: outputs are chosen by the caller (build system) in its own tree; open question Q4 |
