# usign-ts: usign package signature verification test suite

Target: usign, the ed25519 signify replacement that signs and verifies
OpenWrt/QSDK package-feed indexes — the trust decision behind `opkg`.

Pin (QSDK `win_qsdk.common.1.0.r50`): usign `f1f65026` (2020-05-23, the
same commit OpenWrt 21.02 ships) built `-DUSE_LIBUBOX=on`, libubox
`49056d17`. `scripts/build-dut.sh` builds it into `build-dut/` (release,
package, coverage and ASan/UBSan builds); the suite prologue runs it once.

## Groups

| Group | What it proves |
|---|---|
| host-baseline | accounts, account integrity, filesystem permissions, process owners of the agent |
| deployment | the OpenWrt recipes for usign/libubox/opkg-key/build key, reproduced and checked; `opkg-key verify` end to end |
| sig-safety | genuine signature accepted; tampered message/signature, wrong key, truncated signature rejected |
| security-verify | RFC 8032 strictness, key-ID binding, file format, read errors |
| security-keys | build key mode, corrupted keys, key files usign cannot read back |
| security-io | write errors, empty message |
| known-bugs | SHA-512 padding regression guard against the RFC 8032 reference |
| analyzer | every cppcheck/clang finding triaged with a run; parser fuzzing under ASan/UBSan |

Every case runs on the IUT agent (`probes/*.sh`), with the shipped binary
under strace (trace expectations checked) and the coverage build proving
the flagged lines ran. Requirements, threat model and findings: `docs/`.

## Findings at the pin (also in upstream master)

Expected FAILED in `conf/trc.xml`, details in `docs/findings-intake.md`:

- S+L accepted (RFC 8032 §5.1.7 malleability)
- small-order public key verifies any message
- key ID of signature and key not compared
- no "untrusted comment:" header check
- `-V` loops forever on a read error of the message
- secret key created 0644 under umask 022
- secret key checksum never checked by `-S`
- `-G` reports success for an unreadable key (newline in `-c`)
- `-S`/`-G` exit 0 when the output cannot be written
- an empty message cannot be signed

## Run

TE as a sibling checkout:

```
git clone https://github.com/interpretica-io/test-environment ../test-environment
./scripts/run.sh docker guess --cfg=localhost     # Docker (recommended)
./scripts/run.sh guess --cfg=localhost            # native Linux
./scripts/run.sh guess --cfg=remote               # IUT on TE_IUT over ssh
```

`--tester-req=FUZZ` adds the 20000-iteration fuzzing campaign.
