# Open questions

- **Q1** Should usign reject small-order public keys (REQ-VER-2)? RFC 8032
  does not require it; strict verifiers (libsodium) do. The suite assumes
  yes.
- **Q2** Must the "untrusted comment:" header be enforced (REQ-VER-4)?
  signify does; usign never did. Assumed yes, low priority.
- **Q3** No issue tracker export or vendor (QSDK) bug list was provided;
  KB entries come from upstream history only.
- **Q4** Are -s/-p/-x outputs ever written into directories other users
  control (symlink attacks)? Not tested until a deployment shows it.
- **Q5** Device-side ownership of /etc/opkg/keys (root) is not assessed by
  the staged deployment (D4); needs a run on a real image (remote cfg).
