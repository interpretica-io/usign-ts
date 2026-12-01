# Threat model

**Assets.** Build secret key (key-build); integrity of feed indexes and
thus of every package installed on the device; the device key directory
`/etc/opkg/keys`; availability of `opkg update`.

**Entry points.**

| Entry point | Who reaches it | Privilege | Tested by |
|---|---|---|---|
| Feed index + signature fetched by opkg | feed/mirror operator, network attacker | before any authentication | sig-safety, security-verify, deployment smoke |
| Public key files in /etc/opkg/keys | device admin; attacker only after a write primitive | root | security-verify keyid_*, small_order_key; deployment files |
| Secret key file on the build host | other build-host users | local user | security-keys seckey_mode |
| Build pipeline (`usign -S` exit status) | disk full, broken FS | — | security-io |
| usign process on either side | — | caller's | strace expectations (REQ-DEP-4) |

**Threats (STRIDE) and controls.**

| Threat | CWE | Control claimed | Result |
|---|---|---|---|
| T1 Spoofing: forged feed signature | 347 | Ed25519 verify | holds: sig-safety all pass |
| T2 Tampering: modified index | 345 | signature over the index | holds |
| T3 Tampering: second valid signature for the same index (malleability) | 347 | none | **open**: S+L accepted |
| T4 Spoofing under a planted weak key | 347, 1240 | none | **open**: small-order key verifies anything |
| T5 Spoofing: key-ID / key mismatch | 347 | signify compares key IDs | **open**: not compared |
| T6 Info disclosure: build key readable by other users | 732 | signify creates 0600 | **open**: 0644 under umask 022 |
| T7 DoS: verification hangs on an unreadable message | 835 | none | **open**; not reachable through opkg-key (stdin pipe ends in EOF) |
| T8 Integrity of the pipeline: signing "succeeds" without a signature | 252 | exit status | **open**: fclose not checked |
| T9 Memory corruption from malformed files | 787/125 | bounds checks in b64_decode | holds: 0 sanitizer reports |
| T10 Elevation: usign runs helpers/net | 78 | none needed | holds: strace clean |

Agent roles: every threat here is either a file handed to usign or a
property of the build host / image, so one IUT agent covers them (see
topology.md). No network attacker position is needed: opkg's download is
outside usign; the attacker controls the files usign reads, which the
tests write over RPC.
