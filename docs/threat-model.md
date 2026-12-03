# Step 3.1: threat model (usign-ts)

## Assets

- **The feed-signature trust decision.** The whole point of signing a package
  feed is that only packages signed by the trusted key are installed. A wrong
  accept lets a hostile feed ship forged packages and run code as the updater.
- **Integrity of the usign process.** An out-of-bounds write or a use-after-free
  in the signature or key parser corrupts the process that runs on every feed
  refresh and is a foothold on the gateway.
- **Availability of the update path.** A crafted signature or key file that
  crashes usign breaks the device's ability to update, including security
  updates.

## Trust boundaries and entry points

There are two entry points under test, both reached from attacker-controlled
files a feed refresh brings in.

- **EP-1: the signature and key bytes (parse).** usign reads the signature file
  and the public-key file, strips the comment line, and decodes the base64 body
  into a fixed struct with `b64_decode`. The bytes are attacker-controlled. No
  device credential is needed.
- **EP-2: the trust decision (verify).** After decoding, usign verifies the
  ed25519 signature over the index with `edsign_verify`. A tampered index, a
  wrong key, or a tampered signature must be rejected.

The download transport belongs to opkg, not to usign. This suite treats the
index, the key and the signature bytes as attacker-controlled and tests the
parser and the verifier from EP-1 and EP-2 inward.

## Threats per entry point (STRIDE)

| ID | STRIDE | Threat | CWE | Pitfall (domain.md) |
|---|---|---|---|---|
| T1 | Denial of service | A crafted signature or key file crashes usign's base64 parser (out-of-bounds read, over-read on a bad length), breaking the update path. | CWE-125, CWE-476 | wrong-length body into a fixed struct; malformed body |
| T2 | Elevation of privilege | A crafted signature or key file corrupts the process (out-of-bounds write, use-after-free) through the base64 parser, giving a foothold. | CWE-787, CWE-416 | wrong-length body into a fixed struct |
| T3 | Denial of service | An oversized base64 body drives a read or copy that runs past the destination. | CWE-190, CWE-789 | oversized input |
| T4 | Spoofing | usign accepts a signature not made by the trusted key, or over a different index, or a tampered signature, letting a hostile feed ship forged packages. | CWE-347 | wrong trust decision |
| T5 | Information disclosure | usign writes a key value or signature value to a log or stdout during a verification. | CWE-532 | logging on the verify path |

## Existing controls

- usign decodes the signify base64 with a length check (the decode must yield
  exactly the struct size) and verifies the ed25519 signature over the exact
  index. These are the controls for T1, T2, T3 (malformed or oversized input)
  and T4 (the trust decision). The suite proves they hold at the pin; it does not
  assume them. T1 and T2 are proven by the fuzz campaign under ASan; T4 is proven
  by the verification battery with known-bad controls.

A claimed control is a requirement row and a test target.

## Rating

| Threat | Impact | Likelihood | Rating | Depth |
|---|---|---|---|---|
| T4 | high (forged packages) | medium | critical | verification battery (genuine + 3 known-bad controls) |
| T2 | high (foothold) | low (small, stable tool) | high | fuzz under ASan |
| T1 | high (update DoS) | low | high | fuzz under ASan + boundary inputs |
| T3 | medium (DoS) | low | medium | oversized boundary input under ASan + fuzz |
| T5 | low (field leak) | low | low | deployment smoke trace |

The rating sets the depth. Every threat has a test. The likelihood of a
memory-safety defect is low on this small tool, so the suite proves it holds
rather than expecting a finding; the trust decision is the higher-rated asset and
gets the deterministic battery.
