# Step 6: agent topology (usign-ts)

See decision D6 in `decisions.md`.

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | `Agt` | local (localhost) | root (for the host-baseline reads) | all groups | the machine under test |

The DUT is a signature verification tool. It has no network peer, no privileged
operation of its own, and no remote attacker position that a second agent would
hold. The threat model (EP-1, EP-2) is a signature, key and message handed to
usign as files. The test builds those files (or loads a committed fixture) and
runs usign, or the checker built from its primitives, on the IUT agent. That is
the real reachability, so one agent is correct here.

Tests take the agent by role through the `lib/` helper (the first agent RCF
reports), with the local agent as the default. No test hard-codes an agent name
or a loopback address.

What the localhost configuration cannot assess: nothing in this suite. The
verify and parse reachability is a local file read, so localhost assesses them
fully. The host-baseline group audits the IUT agent itself, which is the engine
host under localhost; that is correct for a posture baseline of the machine the
suite runs on.
