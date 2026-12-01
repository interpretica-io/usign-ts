# usign-ts

Test suite for **usign**, the Ed25519 signing tool behind OpenWrt and
Qualcomm QSDK package feeds. It runs on the
[Test Environment](https://github.com/interpretica-io/test-environment) (TE).

usign makes one decision that matters: is this package feed signed by a
trusted key? On a device, `opkg update` calls `opkg-key verify`, which pipes
the feed list into `usign -V`. On the build host, `usign -G` creates the
build key and `usign -S` signs every feed. If usign says "yes" when it
should say "no", an attacker installs code on the device as root. If it
says "no" or hangs, devices stop updating.

The suite checks that decision, the files around it, and the host it runs on.

## What is tested

The DUT is usign exactly as QSDK `win_qsdk.common.1.0.r50` ships it:
usign `f1f65026` (2020-05-23, the same commit as OpenWrt 21.02), built with
`-DUSE_LIBUBOX=on` against libubox `49056d17`.

| Group | Tests | What it proves |
|---|---|---|
| `host-baseline` | 4 | The agent host: accounts, a single UID 0, filesystem permissions, process owners |
| `deployment` | 4 | usign, libubox, `opkg-key` and the build key installed the way the OpenWrt recipes do it; files, libraries, and `opkg-key verify` end to end |
| `sig-safety` | 5 | A real signature is accepted. A changed message, a changed or cut signature, or a wrong key is rejected |
| `security-verify` | 6 | Strict Ed25519 checks (RFC 8032), key ID matching, file format, read errors |
| `security-keys` | 3 | Build key file mode, a damaged key, key files usign cannot read back |
| `security-io` | 3 | Write errors on outputs, an empty message |
| `known-bugs` | 1 | The old SHA-512 padding bug stays fixed (checked against the RFC 8032 reference code) |
| `analyzer` | 5 (+1) | Each cppcheck and clang analyzer finding is checked by a run. Parser fuzzing under ASan/UBSan |

The test-to-requirement mapping is in [`docs/traceability.md`](docs/traceability.md).

## Results at the pin

A full run gives **33 tests: 21 pass, 12 fail as expected, 0 unexpected**.

The 12 expected failures are 10 real usign defects. Each is recorded in
`conf/trc.xml`, so it reports as a known issue, not as a regression. All of
them are also in current upstream usign: after the pin, upstream changed
only CMakeLists.txt.

| Finding | Test (`case_name`) | Where |
|---|---|---|
| A signature with S+L in place of S is accepted (RFC 8032 §5.1.7) | `verify_abuse` `s_malleability` | `edsign.c:147` |
| A small-order public key verifies any message | `verify_abuse` `small_order_key` | `edsign.c:150` |
| The key ID of the signature is not compared with the key's (`-p`, `-P`) | `verify_abuse` `keyid_mismatch_file`, `keyid_mismatch_dir` | `main.c:172-192` |
| A file without the `untrusted comment:` line is accepted | `verify_abuse` `comment_header` | `main.c:118-128` |
| `-V` loops forever when the message cannot be read | `verify_abuse` `msg_read_error` | `main.c:194-197` |
| The secret key is created with mode 0644 | `key_handling` `seckey_mode` | `main.c:105` |
| A damaged secret key is used for signing without an error | `key_handling` `seckey_checksum` | `main.c:224-247` |
| `-G` reports success for a key it cannot read back (newline in `-c`) | `key_handling` `comment_newline` | `main.c:148-155` |
| `-S` and `-G` exit 0 when the output cannot be written | `io_errors` `sign_write_error`, `keygen_write_error` | `main.c:142-156` |
| An empty message cannot be signed | `io_errors` `sign_empty_msg` | `main.c:235-242` |

Severity, evidence and limits: [`docs/findings-intake.md`](docs/findings-intake.md).
None of these lets an attacker forge a signature for a new message. The
`-V` hang is not reachable through `opkg-key`: it pipes the list into
usign, and a read error there ends as end of file.

What came back clean:

- The basic trust decision. No tampered input is accepted.
- Parser fuzzing: no ASan or UBSan report.
- Signatures for message lengths 1 to 300 match the RFC 8032 reference.
- The deployed image.
- The usign process: no extra programs, no network, no privilege change,
  no writes outside its outputs.

## How a test works

Each test is a small C program on the engine. It runs a **probe** script
on the IUT Test Agent through `tapi_job`. The probe prints `key=value`
lines, and `usign-ts/lib/usign_probe.c` turns them into verdicts.

For every case, the probe:

1. **Sets up a known-good control.** For example, it checks that the
   genuine signature verifies. If the control fails, a later rejection
   proves nothing, so the case stops there.
2. **Runs the release usign under strace.** It checks the trace: usign
   runs no other programs, opens no sockets, does not change privilege,
   and writes only its own outputs. A deviation fails the test with a
   `trace.*` verdict.
3. **Runs the same case with the coverage build.** It checks that the code
   lines the case targets actually ran. If they did not, the test fails
   with `trace.target-not-reached`, because it did not test what it
   claims.

Probe output:

```
result=fail
verdict=non-canonical signature scalar S+L accepted
detail=S replaced with S+L (different signature bytes); usign accepted it
trace=clean
trace_detail=traced runs: 5
target=reached
target_detail=edsign.c:147=2 edsign.c:157=2
```

The `verdict` text is stable, and TRC matches it. The `detail` text is
specific to the run and goes to the log as an artifact.

The suite prologue builds the DUT once, with `scripts/build-dut.sh`, into
`build-dut/`:

| File | Purpose |
|---|---|
| `usign.bin` | Release build, as QSDK compiles it. All verdicts come from this build |
| `usign.pkg` | The same build without rpath. The deployment group installs it |
| `usign.cov` | `--coverage` build. Only proves the target lines ran |
| `usign.asan` | ASan + UBSan build, for the analyzer group |

Sources are fetched by commit, so a rebuild is reproducible.

## Running

### Requirements

- Docker (the recommended path), or a Linux host with the TE build
  dependencies plus `strace`, `gcov`, `clang`, `cppcheck`,
  `busybox-static`, `python3`, `cmake`.
- TE cloned next to this repository:

```bash
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

### Run

```bash
./scripts/run.sh docker guess --cfg=localhost
```

The first run builds TE, the external modules and the DUT, which takes
about 10 minutes. Later runs reuse `build-docker/` and take about 1 minute.

Other configurations:

```bash
./scripts/run.sh guess --cfg=localhost                        # native Linux, no Docker
TE_IUT=host ./scripts/run.sh guess --cfg=remote               # IUT agent on another host over ssh
./scripts/run.sh docker guess --cfg=localhost --tester-req=FUZZ   # adds a 20000-iteration fuzz run
```

With `--cfg=remote`, the agent uses the same name, so the tests do not
change. `run.sh` copies the suite to `TE_USIGN_PROBE_DIR` on the host
(default `/tmp/usign-ts`).

### Reading results

- `log.txt`: the plain-text log. Search for `Obtained result` and
  `Verdict`.
- `./scripts/html-log.sh`: the HTML report.
- The summary at the end of the console output. Only "unexpectedly"
  counts as a problem: an expected failure is a known usign defect.

To run one case by hand, outside TE:

```bash
bash scripts/build-dut.sh
bash probes/verify.sh s_malleability
```

## Layout

```
usign-ts/
├── usign-ts/                 # TE test sources
│   ├── prologue.c            # resolves agent roles, builds the DUT
│   ├── lib/usign_probe.[ch]  # runs probes, turns output into verdicts
│   ├── host-baseline/        # tapi_fs audits with known-bad controls
│   ├── deployment/ sig-safety/ security-verify/ security-keys/
│   ├── security-io/ known-bugs/ analyzer/
│   └── */package.xml         # iterations and requirement IDs
├── probes/                   # agent-side scripts, one per group
│   └── lib.sh                # fixtures, strace checks, coverage checks
├── deploy/                   # opkg-key from OpenWrt 21.02 and the recipe notes
├── docs/                     # requirements, threat model, findings, decisions
├── conf/
│   ├── trc.xml               # expected results, including the 10 known defects
│   ├── rcf.conf, env.localhost, run.conf.localhost
│   ├── rcf.conf.remote, env.remote, run.conf.remote
│   ├── external.yml          # tsf-devtool, tsf-kernel, tsf-fs
│   └── builder.conf.lock     # the commits of those modules that get built
└── scripts/
    ├── run.sh                # wrapper around TE dispatcher.sh
    ├── build-dut.sh          # builds usign and libubox at the pin
    └── docker/build/Dockerfile
```

## Documents

| File | Content |
|---|---|
| [`docs/domain.md`](docs/domain.md) | What usign is, where it runs, actors, interfaces, standards |
| [`docs/requirements.md`](docs/requirements.md) | Every requirement with its source, assessment and test |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, entry points, STRIDE threats, which controls hold |
| [`docs/findings-intake.md`](docs/findings-intake.md) | Known bugs, the 10 findings, analyzer triage |
| [`docs/security-ideas.md`](docs/security-ideas.md) | Test ideas, each implemented or rejected with a reason |
| [`docs/decisions.md`](docs/decisions.md) | Design decisions and their consequences |
| [`docs/open-questions.md`](docs/open-questions.md) | Assumptions and gaps |
| [`docs/traceability.md`](docs/traceability.md) | Requirement → test |
| [`docs/topology.md`](docs/topology.md) | Agent roles |

## Adding a case

1. Add a `case_<name>` function to the group's probe in `probes/`. It
   sets up its fixture and a known-good control, runs usign through
   `traced`, and calls `pass` or `fail "<stable verdict>" "<detail>"`.
2. Register it in the `case` statement at the end of the probe as
   `run_case case_<name> <file:line>...`. The lines listed are the ones
   the coverage build must show as executed.
3. Add the value to the `case_name` argument in the group's `package.xml`.
4. Add an `<iter>` for it to `conf/trc.xml`. Use `PASSED`, or `FAILED`
   with the exact verdict text.
5. Add the requirement to `docs/requirements.md` and
   `docs/traceability.md`.

## Limits

- The deployment group installs into a staged root, not into `/` of a
  real device. File modes are checked, ownership is not (see
  `docs/decisions.md` D4).
- The coverage build is `-O2`, because usign's own CMakeLists forces it.
  Coverage is used only to tell whether a line ran.
- So far only the Docker localhost configuration has been run. The
  remote configuration has not been run yet.
