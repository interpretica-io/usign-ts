# Step 2.1: domain (usign-ts)

## Product class and operating environment

usign is a small OpenWrt program, an ed25519 replacement for OpenBSD's signify.
In QSDK it is the tool opkg calls to verify the signature over a package feed
index before it trusts the packages the feed lists. opkg downloads a `Packages`
index and its detached signature, and runs usign to check that the signature is
a genuine ed25519 signature made by a trusted key. The accept or reject verdict
decides whether the device installs software from that feed.

The gateway sits at the edge of the home network. The feed, and any
machine-in-the-middle on the download path, controls the index bytes, the
signature bytes and (if trust is misconfigured) the key bytes. A flaw in the
verification lets an attacker who controls the feed, or a MITM on the download,
ship forged packages to every device in a fleet and gain code execution as the
updater. A flaw in the signature or key file parser is a memory-safety defect on
attacker-controlled input.

## Actors and roles

- **Package feed and the download path.** They present a `Packages` index and a
  detached signature. They are not trusted: a hostile mirror or a MITM controls
  the bytes. usign must reject any signature that is not a genuine signature by
  the trusted key over the exact index.
- **opkg on the device.** It runs usign on each feed update and installs
  packages only when usign returns success. It trusts whatever usign accepts.
- **Attacker.** Anyone who controls a feed the device uses, or who sits on the
  download path. The attack is remote. It needs no device credential. It acts
  when the device refreshes its package lists.

## Interfaces

- **usign verify (`usign -V -m <index> -p <pubkey> -x <sig>`).** The trust
  decision under test. It decodes the signature and the public key from their
  signify base64 form, then verifies the ed25519 signature over the index. A
  genuine triple must be accepted; a tampered index, a wrong key or a tampered
  signature must be rejected.
- **The signify base64 parser (`b64_decode` into `struct sig` / `struct
  pubkey`).** The untrusted-input entry on the verify path. usign reads the
  signature file and the public-key file, strips the comment line, and decodes
  the base64 body into a fixed-size struct. This is the attack surface for memory
  safety.
- **`edsign_verify` / `edsign_verify_init` / `edsign_verify_add`.** The ed25519
  verification primitives the verdict rests on.
- No network, bus, HAL or SoC is on the verify or parse path in this suite: the
  signature, key and message bytes are handed to usign directly.

## Data

A signature file and a public-key file are signify records: an untrusted comment
line, then a base64 body that decodes into a fixed-size struct (a two-byte
algorithm tag, an eight-byte key fingerprint, and the 64-byte signature or
32-byte public key). usign copies the decoded bytes into a fixed stack struct and
checks the algorithm tag. A base64 body of the wrong length, or non-base64 bytes,
is where a decode defect would show. The index is the signed message; the
signature is verified over its exact bytes.

## Lifecycle

1. Build. The recipe pulls the pinned source. cmake builds usign and its one
   dependency.
2. Install. The image ships usign and the trusted public key.
3. Operation. opkg runs usign on each feed refresh, for the life of the device.

The lifecycle this suite tests is one verify: read the index, the key and the
signature, decode them, verify the signature, and exercise the reject paths
between those steps.

## Applicable standards and regulation

The product class (broadband CPE, sold in the EU) selects the standards.
`decisions.md` (D2) records the choice.

| Source | Why it applies | Clauses used |
|---|---|---|
| OpenBSD signify format | the key and signature file grammar usign implements | the base64 record format, as parse and negative requirements |
| RFC 8032 Ed25519 | the signature scheme usign verifies | the accept / reject semantics, as conformance and negative requirements |
| ETSI EN 303 645 | a consumer-premises networked device | 5.5 secure communication (the trust decision); 5.6 minimise attack surface; 5.13 resilience to invalid input |
| Cyber Resilience Act, Annex I | an EU product with digital elements | (1)(h) protect integrity and availability; (2)(a) no known exploitable vulnerabilities; (2)(b) process inputs safely |
| CWE | the defect taxonomy the threats map to | CWE-347 (improper verification of a signature), CWE-416, CWE-787, CWE-125, CWE-190 |

A standard is a source of requirement rows in `requirements.md`. It is not a
checkbox.

## Domain pitfalls

The DUT verifies an ed25519 signature over an attacker-controlled index, after
decoding attacker-controlled key and signature files. Each defect class below
feeds a derived requirement and a threat.

- **A wrong trust decision.** usign accepts a signature that was not made by the
  trusted key, or over a different index, or accepts a tampered signature. This
  lets a hostile feed ship forged packages with no memory error.
- **A base64 body of the wrong length into a fixed struct.** The decoder writes
  the decoded bytes into a fixed stack struct. A body that decodes to more than
  the struct size, or a length check that is wrong, is a stack write class.
- **A malformed base64 body.** Non-base64 bytes, an odd length, or embedded
  whitespace drive the decoder down an unexpected path.
- **An oversized input.** A base64 body far longer than any struct drives a read
  or a copy that must stop at the destination length, not run on.

These pitfalls drive the derived requirements in `requirements.md` (2.2) and the
threats in `threat-model.md`.
