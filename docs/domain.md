# Domain

**Product.** usign: the ed25519 signature tool OpenWrt and Qualcomm QSDK
use to sign and verify opkg package-feed indexes. Tested: upstream
`master` (QSDK and OpenWrt 21.02 ship `f1f65026`, which differs from it in
CMakeLists only), built `-DUSE_LIBUBOX=on` against libubox `49056d17`;
optionally with the fixes of `patches/usign` (decisions.md D9). OpenWrt
25.12 moved package signing to apk; usign stays the trust decision of
every opkg-based OpenWrt up to 24.10 and of the vendor SDKs built on it.

**Class and environment.** A supply-chain trust component of embedded
Linux network devices (routers, CPE, access points). It runs on two sides:

- *build host* — `usign -G` makes the build key (`key-build`), `usign -S`
  signs every feed's `Packages`;
- *device* — opkg runs `opkg-key verify <sig> <list>`, which pipes the list
  into `usign -V -P /etc/opkg/keys -m -`.

A wrong accept installs attacker code as root on the device; a wrong
reject or a hang stops updates.

**Actors.** Build engineer (owns key-build), other users of a shared build
host, feed mirror / CDN operator, network attacker on the download path,
device administrator, local unprivileged user of the device.

**Interfaces.** Command line (`-V -S -F -G`, `-m -p -P -s -x -c -q`);
files: signature, public key, secret key, message (or stdin); the key
directory `/etc/opkg/keys`; exit status (the only result opkg-key and the
build read). No network, no IPC.

**Data.** Secret key (secret, integrity-critical), public keys and key
directory (integrity-critical), feed index and signature (untrusted input).

**Lifecycle.** Build key generation, feed signing, image build (key
installed by base-files), device verification on every `opkg update`,
key rotation (`opkg-key add/remove`).

**Standards.** RFC 8032 (Ed25519, §5.1.7 verification); signify file
format (OpenBSD); CRA Annex I (secure update, integrity) and ETSI EN
303 645 §5.3 (software update integrity) for the devices it ships in.

**Domain pitfalls.** Non-strict signature verification (malleability,
small-order keys), key files with loose permissions, unchecked I/O in
signing pipelines, fail-open on parse errors, hash padding bugs (usign had
one, OpenWrt still works around it).
