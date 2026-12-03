# Decisions (usign-ts)

One entry per non-trivial decision. Each entry gives the context, the options,
the choice, the reason, the consequences, and how a run verifies the choice.

## D1: The DUT is a small tool, so "deployment" means build and link

- **Context.** Step 5 wants the platform deployed through its official path and
  checked file by file. usign is not a long-running service. It is a small
  OpenWrt program that a Yocto recipe compiles with cmake and that opkg invokes
  to verify a feed signature.
- **Options.** (a) Skip the deployment group. This is forbidden; the group is
  mandatory. (b) Deploy a full QSDK image. This is out of scope; it needs a
  cross-build and hardware. (c) Reproduce usign's own cmake build the way QSDK
  builds it, link its one third-party dependency static, and also link a minimal
  consumer that uses usign's verify primitives, then check the produced
  artifacts.
- **Choice.** Option (c). The `deployment` group fetches the pinned usign source
  and its dependencies, builds json-c and libubox static, builds usign.bin with
  cmake and `-DUSE_LIBUBOX=on` the way the QSDK recipe builds it, links the
  libubox static archive by full path, compiles a minimal consumer from usign's
  verify primitives, and checks the manifest: the libubox archive, usign.bin and
  the consumer are present and non-empty, and a traced smoke run of usign.bin
  over a genuine signature returns success.
- **Reason.** This is the part of "how the product is assembled" that this repo
  owns and can reproduce with no hardware. The group catches a build regression,
  a link regression, or a missing dependency.
- **Consequences.** The install manifest is the build artifacts, not system
  files. A build failure is a deployment failure, not a skip, per Step 5. This
  group does not exercise the Yocto cross-build. `open-questions.md` records that
  limit.
- **Verification.** The deployment group runs in every dispatcher run. It fails
  if the build, the link, or the smoke verification fails.

## D2: Applicable standards

- **Choice.** OpenBSD signify format (the key and signature format usign
  implements), RFC 8032 Ed25519 (the signature scheme), ETSI EN 303 645 (5.5,
  5.6, 5.13), CRA Annex I ((1)(h), (2)(a), (2)(b)), and the CWE taxonomy. See
  `domain.md`.
- **Reason.** The DUT is broadband CPE middleware, sold in the EU, that makes the
  supply-chain trust decision behind opkg: it verifies an ed25519 signature over
  a package feed index. The signature scheme and the key and signature file
  grammar, and the input-resilience clauses, are the ones a verification tool
  meets. The rest of EN 303 645 (passwords, update transport) does not apply to a
  verification tool. `requirements.md` excludes those with a reason.
- **Verification.** Every applicable clause has a requirement row.

## D3: Modules used, and why not a script

- **Fuzzing.** Use `tapi_fuzz` (tsf-fuzz) with a sanitizer build through
  `tapi_cc` (tsf-devtool). Do not hand-roll a build script, a libFuzzer binary
  and a key-value parse. The pre-skill version of this suite drove the DUT from
  a shell probe (`sig-audit/run.sh`) that built usign, generated a keypair,
  signed an index, and parsed `conformant=yes/no` key-value output as test logic.
  This rebuild replaces that forbidden pattern.
- **Dependency build.** usign and its dependencies build with cmake, and the
  source fetch runs with git, curl and tar. One in-place edit of the DUT
  CMakeLists runs with sed. All run as programs through `tapi_job` with argv
  arrays and no shell, which is the deployment-provisioning class the hard rule
  exempts. The compile of the suite's own consumer, checker and fuzz harness
  goes through `tapi_cc`.
- **sig-verify.** The accept/reject assertion lives in a small C checker
  (`sig_check`) that exits 0 only when usign's verdict matches the expectation
  passed on its command line. The TE test reads the checker's exit code, not any
  key-value text. This reproduces the old probe's property without parsing tool
  output.
- **Host baseline.** Use `tapi_fs` (tsf-fs) for the account audit and the
  filesystem-permission audit. Use a `tapi_rpc` walk of `/proc/<pid>/status` on
  the agent for the per-process owning-user check. The walk is a native call
  over RPC. It does not scrape `ps`.
- **Binary input.** A crafted signature-file input is written to the agent with
  a raw-byte RPC write (`tsapi_agent_write_bytes`, over `tapi_rpc`), not with the
  text file helper.
- **Reporting.** Use one `tapi_cybersec_report` per fuzz test. Use
  `tapi_kernel_issues` where tsf-fs reports.
- **External chain declared.** tsf_devtool, tsf_kernel, tsf_cybersec, tsf_fs,
  tsf_fuzz (conf/external.yml and conf/builder.conf). A clean native build in
  Step 10 verifies the chain.

## D4: The tracing exception (the one accepted script)

- **Context.** Step 9 requires every scenario traced. There is no `tapi_strace`.
- **Choice.** Run `strace` as one program through `tapi_job`, with an argv array
  and no shell. Wrap the trace around the deployment smoke verification. Parse
  the output in one function in `lib/` (`tsapi_trace_*`). That function fails on
  any line it cannot parse.
- **Reason.** This is the one accepted exception class: the capability exists
  only as a program.
- **Consequences.** One parser, one decision entry. A trace it cannot read is a
  test error, never an empty-result pass.

## D5: No reproduced finding, so known-bugs is minimal

- **Context.** Step 3.2 requires each reproduced bug reproduced as a test, with a
  TRC `result="FAILED"` entry and a stable verdict while the bug is open. The
  internal findings log records no usign entry, and this suite's own fuzzing of
  the signature parser at the pin produced no crash.
- **Choice.** The `known-bugs` group stays minimal: one status test that records
  the absence of a reproduced finding, so the absence is explicit in the report.
  No reproduction is invented. When a finding against the pinned revision is
  reproduced, it becomes a reproduce test here with a stable verdict and a TRC
  FAILED entry (the pattern), and the crashing input is generated at run time and
  kept out of the repo.
- **Reason.** The skill forbids inventing a finding. The suite states the absence
  rather than hiding it.
- **Verification.** The status test passes and the report shows the absence
  explicitly.

## D6: Agent topology: one localhost IUT

- **Context.** usign reads a message, a public key and a signature from files and
  returns a verdict. It has no network peer of its own, no privileged operation,
  and no remote attacker position.
- **Choice.** Use one IUT agent on localhost. Model the remote attacker as the
  signature, key and message bytes that the test hands to usign. That is the real
  reachability. The host-baseline group audits the IUT agent itself.
- **Consequences.** The suite needs no peer, attacker or observer agent. This
  entry records that, so the report does not claim a remote test it did not run.
  See `topology.md`.

## D7: What the fuzz campaign fails on

- **Context.** usign's signature / public-key parser is driven by a libFuzzer
  campaign under ASan. The pinned revision is a small, stable ed25519 tool.
- **Options.** (a) Fail `parse-safety/fuzz_parse` on any crash and pin each crash
  signature in TRC. (b) Make the campaign assert only that it really fuzzed, and
  log (not fail on) any crash it finds, since a crash signature is
  nondeterministic and a new finding belongs in `known-bugs`, not in the general
  campaign's TRC.
- **Choice.** Option (b). `parse-safety/fuzz_parse` runs **single-process, not in
  fork mode**, and fails only when the campaign neither made progress
  (`tapi_fuzz_check_progress`) nor reached a usign parse defect (a saved
  crash-/oom-/leak- artifact, a reproduced fault, or a DUT-frame signature). The
  expected outcome on this pin is that the campaign makes progress and finds no
  defect, so progress alone passes it.
- **Why not fork.** Confirmed from the tsf-fuzz sources and the lasirena runs:
  the deployed `tapi_fuzz` does not parse the fork-mode periodic stats, and
  `-fork` does not persist the crashing inputs. A forked campaign over a clean
  tool would therefore show zero parseable progress and save no artifact, so the
  OR-criterion would fail a campaign that fuzzed fine. Single-process prints the
  final `stat::` block every tapi_fuzz build parses, saves any defect as a
  crash-/oom-/leak- artifact under the artifact prefix, and `tapi_fuzz_wait`
  ignores the non-zero exit of a fuzzer that found something. `-malloc_limit_mb`
  and `opt.rss_limit_mb` make an oversized-allocation class abort as an oom-
  artifact rather than hang.
- **Consequences.** A crash the fuzzer finds shows in the log, not as an
  iteration failure, and would be triaged into a `known-bugs` reproduction. The
  cleanup label frees everything exactly once; the fail branch only calls
  `TEST_VERDICT` and does not free first (a double free in cleanup cores the
  binary).
- **Verification.** `fuzz_parse` passes when the campaign fuzzed; `conf/trc.xml`
  expects it to PASS.

## D8: host-baseline audits are informational, controls are the guarantee

- **Context.** Each host-baseline check has an audit iteration over the live
  agent host and a control iteration over a crafted fixture. The audit result
  depends on the host the agent runs on.
- **Choice.** The committed `conf/trc.xml` expects the audit iterations to pass,
  which is the posture of a clean target. The control iterations (an audited
  fixture with one planted weakness each) are the regression guards that fail
  deterministically if a check stops working. On a host that is not hardened, the
  audit legitimately reports that host's posture as an unexpected result, which
  is a finding to review for that deployment, not a suite defect.
- **Reason.** Baking one host's state into a portable suite would carry
  irrelevant exceptions or hide a genuinely new finding.
- **Verification.** The control iterations pass; the audit iterations pass on a
  clean host and report that host's posture otherwise.

## D9: host-baseline is parked pending a skill correction

- **Context.** The owner of the internal-skill signalled that the host-baseline
  group should target the DUT, not the machine the agent runs on, and that Step 7
  as written may be wrong.
- **Choice.** Freeze the host-baseline group in its current working state, copied
  from the reference suite. Do not close its Step 7 gaps, because the group's
  subject is being redefined and that work would be thrown away. Keep the group
  present and passing its controls so the suite still builds and runs.
- **Reason.** Reworking host-baseline to the current Step 7 and then again to the
  correction is wasted effort. The rest of the suite is DUT-focused.
- **Consequences.** When the corrected skill lands, rework host-baseline to its
  new definition and sweep the change across the other suites. Until then the two
  audit iterations report the lab host (D8).
- **Verification.** Deferred to the corrected definition.

## D-parse: the fuzzed decoder is usign's in-tree base64.c

- **Context.** usign reads an attacker-controlled signature file as a signify
  base64 body that `b64_decode` writes into a fixed-size struct. QSDK builds
  usign with `-DUSE_LIBUBOX=on`, so at run time `b64_decode` comes from libubox;
  usign also ships an in-tree `base64.c` with the identical interface, used when
  it is built without libubox.
- **Options.** (a) Fuzz libubox's `b64_decode`, which needs a second
  ASan-instrumented libubox build. (b) Fuzz usign's in-tree `base64.c`, which is
  the same OpenBSD decoder and the same decode contract, compiled from source
  under ASan with no third-party build.
- **Choice.** Option (b). The parse-safety fuzz target and boundary driver
  compile usign's in-tree `base64.c` under `-fsanitize=fuzzer,address`, so the
  decoder's bounds handling is instrumented and self-contained. The deployment
  group separately builds the real usign.bin with libubox, so the faithful QSDK
  build and link are still exercised and checked.
- **Reason.** The in-tree decoder is usign's own code and the same signify base64
  contract, so a defect in the decode path shows here under a sanitizer with no
  libubox build to maintain.
- **Consequences.** The fuzzed decoder is the in-tree `base64.c`, not libubox's
  at-run-time decoder. `open-questions.md` records this fidelity note.
- **Verification.** parse-safety builds and drives the ASan target; the boundary
  driver exits 0 on every scenario.
