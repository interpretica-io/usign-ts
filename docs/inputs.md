# Step 1: inputs (usign-ts)

This suite is generated from the inputs below. The report records which inputs
were present.

1. **Suite name.** `usign-ts`. Environment suffix `TE_TS_USIGN`.
2. **Maintainer.** Aleksandr Terentev <aleksandr.terentev@interpretica.io>.
3. **Target configuration.** `localhost`. One IUT Test Agent runs on the engine
   host. No hardware. See `topology.md`.
4. **The DUT and how a caller reaches it.** The DUT is usign, the OpenWrt ed25519
   signify replacement that verifies package-feed signatures (the supply-chain
   trust decision behind opkg). The pin is `git.openwrt.org/project/usign.git` at
   `f1f65026` (2020-05-23), the revision QSDK `win_qsdk.common.1.0.r50` ships in
   `package/system/usign`, built with `-DUSE_LIBUBOX=on`. usign builds with cmake
   and links libubox (which needs json-c); the suite builds those static and
   links the libubox archive by full path. The untrusted-input entry under test
   is usign's signify base64 parser (`b64_decode` into a fixed `struct sig` /
   `struct pubkey`), reached when usign reads a signature file and a public-key
   file. The trust decision under test is usign's ed25519 verification
   (`edsign_verify` over the index).
5. **Security requirements.** The user stated none. This suite derives them from
   the threat model (`threat-model.md`). The agent (lasirena) is lab-crashable.
   This tool DUT needs no kernel probe.
6. **Deployment.** usign ships as source. A Yocto recipe compiles it and installs
   usign plus the trusted public key. The `deployment` group reproduces the cmake
   build of usign.bin and its static libubox link, compiles a minimal consumer
   from usign's verify primitives, and checks the produced artifacts. See
   `decisions.md`, decision D1.
7. **Known bugs.** None. This programme fuzzed usign's signature parser at the
   pinned revision and found no crash, and the internal findings log records no
   usign entry. The pre-rebuild suite's value was a feed-signature control
   (accept or reject), which is a conformance property, not a defect; it is
   guarded in the sig-verify group. The `known-bugs` group is therefore minimal
   and records the absence. See `findings-intake.md`.
8. **Analyzer report.** INPUT NOT PROVIDED. No static-analyzer report for the
   pinned revision was supplied. This suite runs no analyzer. The report
   therefore states that the suite was built with no analyzer intake. The
   `analyzer` security group stays empty and states the reason. It is not
   silently absent. See `findings-intake.md`, the analyzer section.
9. **Specifications.** The key and signature file format is the OpenBSD signify
   base64 record. The signature scheme is RFC 8032 Ed25519. usign's `edsign.h`
   and the on-disk struct layouts in its `main.c` define the interface.
