# Step 3.2 / 3.3: findings intake (usign-ts)

## Known bugs

None. The internal findings log records no usign entry, and this suite's own
fuzzing of usign's signify base64 parser at the pinned revision (f1f65026)
produced no crash. usign is a small, stable ed25519 tool, so a reproduced
memory-safety finding was not expected and none was found.

The `known-bugs` group is therefore intentionally minimal: a single status test
records the absence, so the report states it rather than leaving it silent. No
reproduction is invented (the skill forbids inventing a finding). When a finding
against the pinned revision is reproduced later, it becomes a reproduce test here
with a stable verdict and a `conf/trc.xml` result="FAILED" entry while it is open
(decision D5); the crashing input is generated at run time and kept out of the
repo.

The pre-rebuild suite's value was not a crash. It was a feed-signature control:
usign must accept a genuine ed25519 signature by the trusted key and reject a
wrong-key, tampered-signature or malformed one. That is a conformance property,
not a defect, so it does not belong in `known-bugs`. It is guarded
deterministically in the sig-verify group (REQ-VERIFY-1), with the three bad
fixtures as known-bad controls.

## Analyzer findings

INPUT NOT PROVIDED. No static-analyzer report for the pinned revision was
supplied, and this suite runs no analyzer (`inputs.md` item 8). The `analyzer`
security group therefore has no tests and states this reason in its
`package.xml`. The final report counts this as "analyzer intake: not provided",
not as "no findings". If an analyzer report arrives later, each finding is
triaged here (reachability, dynamic confirmation, verdict) and the group fills.

## Other crashes observed by the fuzzer (D7)

The `parse-safety/fuzz_parse` campaign is expected to make progress and find no
crash on this pin. If a native run does surface a crash in a usign parse frame,
the campaign logs it (it does not fail the iteration, decision D7) and it is
recorded here for triage into a `known-bugs` reproduction. As of this intake
there is nothing to record.
