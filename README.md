# usign-ts

A test suite for usign, the Ed25519 tool that OpenWrt uses to sign and
verify package feeds. It runs on the
[Test Environment](https://github.com/interpretica-io/test-environment) (TE).

## Why usign

On a device, `opkg update` checks every feed with `opkg-key verify`, and
`opkg-key` passes the feed list to `usign -V`. On the build host,
`usign -G` creates the build key and `usign -S` signs the feeds.

If usign accepts a bad signature, an attacker can install a package that
runs as root. If usign rejects a good signature or hangs, devices stop
getting updates.

The suite tests this check, the key and signature files, and the host
that usign runs on.

## What is tested

The device under test (DUT) is the `master` branch of upstream usign
(`git.openwrt.org/project/usign.git`), which the suite fetches on every
run and builds with `-DUSE_LIBUBOX=on`. libubox is only a dependency, so
the suite always builds it from commit `49056d17`. OpenWrt 21.02 ships
usign `f1f65026`; it differs from `master` only in CMakeLists.txt.

The suite has two modes:

| Configuration | DUT | Expected result |
|---|---|---|
| `--cfg=localhost` | usign `master` | The 10 open defects fail as known issues |
| `--cfg=localhost-fixes` | usign `master` with `patches/usign/*.patch` applied by `git am` | All tests pass. With the TRC tag `usign_fixes`, each defect that a patch fixes must pass |

| Group | Tests | What it checks |
|---|---|---|
| `host-baseline` | 4 | The agent host: accounts, only one UID 0, file permissions, process owners |
| `deployment` | 4 | usign, libubox, `opkg-key` and the build key, installed the same way as the OpenWrt recipes install them. Checks the files, the libraries, and `opkg-key verify` from start to end |
| `sig-safety` | 5 | usign accepts a correct signature. It rejects a changed message, a changed or short signature, and a wrong key |
| `security-verify` | 6 | Strict Ed25519 checks (RFC 8032), key ID match, file format, read errors |
| `security-keys` | 3 | File mode of the build key, a damaged key, key files that usign cannot read back |
| `security-io` | 3 | Write errors on output files, an empty message |
| `known-bugs` | 1 | The old SHA-512 padding bug is still fixed. The check uses the RFC 8032 reference code |
| `analyzer` | 5 (+1) | A test run for each cppcheck and clang analyzer finding. Parser fuzzing with ASan and UBSan |

[`docs/traceability.md`](docs/traceability.md) maps each requirement to
its test.

## Results

On usign `master` at `c4c72b1`, a full run gives 34 tests: 21 pass,
13 fail as expected, 0 unexpected. The 13 expected failures come from
the 10 usign defects in the table below. `conf/trc.xml` lists each of
them, so they show as known issues and not as regressions.

In the fixes mode, the 10 patches in `patches/usign/` fix all 10
defects, and all 34 tests pass.

| Patch (`patches/usign/`) | Tests that pass with it |
|---|---|
| `main: fail verification when the message cannot be read` | `msg_read_error` |
| `edsign: reject signatures with a non-canonical S` | `s_malleability` |
| `edsign: reject public keys of small order` | `small_order_key` |
| `main: compare the key IDs of signature and public key` | `keyid_mismatch_file`, `keyid_mismatch_dir` |
| `main: require the untrusted comment header` | `comment_header` |
| `main: create the secret key readable by its owner only` | `seckey_mode`, `seckey_mode_existing` |
| `main: fail when a key or signature file cannot be written` | `sign_write_error`, `keygen_write_error` |
| `main: check the secret key checksum before signing` | `seckey_checksum` |
| `main: reject a comment that spans several lines` | `comment_newline` |
| `main: allow signing an empty message` | `sign_empty_msg` |

The patches come from the `fix-found-issues` branch:
`git format-patch master..fix-found-issues`. When the branch changes,
make the patches again with the same command.

| Defect | Test (`case_name`) | Source |
|---|---|---|
| usign accepts a signature with S+L instead of S (RFC 8032 §5.1.7) | `verify_abuse` `s_malleability` | `edsign.c:147` |
| A public key of small order verifies any message | `verify_abuse` `small_order_key` | `edsign.c:150` |
| usign does not compare the key ID of the signature with the key ID of the key (`-p`, `-P`) | `verify_abuse` `keyid_mismatch_file`, `keyid_mismatch_dir` | `main.c:172-192` |
| usign accepts a file without the `untrusted comment:` line | `verify_abuse` `comment_header` | `main.c:118-128` |
| `-V` never stops when it cannot read the message | `verify_abuse` `msg_read_error` | `main.c:194-197` |
| usign creates the secret key with mode 0644. An existing key file keeps its old mode | `key_handling` `seckey_mode`, `seckey_mode_existing` | `main.c:105` |
| usign signs with a damaged secret key and reports no error | `key_handling` `seckey_checksum` | `main.c:224-247` |
| `-G` reports success for a key that usign cannot read back (a newline in `-c`) | `key_handling` `comment_newline` | `main.c:148-155` |
| `-S` and `-G` exit with 0 when they cannot write the output | `io_errors` `sign_write_error`, `keygen_write_error` | `main.c:142-156` |
| usign cannot sign an empty message | `io_errors` `sign_empty_msg` | `main.c:235-242` |

[`docs/findings-intake.md`](docs/findings-intake.md) gives the severity,
the evidence and the limits of each defect. None of them lets an attacker
make a valid signature for a new message. The `-V` hang does not occur
through `opkg-key`. `opkg-key` sends the list to usign through a pipe.
On a pipe, a read error looks like the end of the file.

The suite found no problems in these areas:

- The main check: usign rejected all changed input.
- Parser fuzzing: ASan and UBSan reported nothing.
- Signatures for messages of 1 to 300 bytes are the same as the RFC 8032
  reference signatures.
- The installed files.
- The usign process: it starts no other programs, uses no network, does
  not change its user or group, and writes only its output files.

## How a test works

Each test is a C program that runs on the TE engine. All actions on the
DUT go to the IUT Test Agent through TE and the tsf modules. The suite
uses no shell scripts and no `sh -c` command lines.

| Task | Tool |
|---|---|
| Run usign | `tapi_usign` (`usign-ts/lib/tapi_usign.c`): an option structure with `tapi_job_opt` binds, run by `tapi_devtool_run` |
| Files on the agent | `tapi_file` and RPC: `mkdir`, `chmod`, `symlink`, `readlink`, `unlink`, `opendir`/`readdir` |
| File modes, directory walks, accounts | `tapi_fs` |
| Build the DUT | `git` (through `tapi_devtool_run`) gets the sources, `tapi_cc` compiles usign and libubox on the agent |
| Installed binary | `tapi_binscan`: `DT_NEEDED`, rpath, hardening flags |
| Sanitizer output | `tapi_sanitizer` |
| Fuzzing | `tapi_fuzz` (libFuzzer), with `tapi_fuzz_check_progress` and crash collection |
| Findings | `tapi_cybersec_report` (traces, fuzzing), `tapi_kernel_issues` (host baseline) |
| Signature bytes, RFC 8032 reference | OpenSSL on the engine, on files copied from the agent |

A test is a table of cases (`tsapi_case_def`), and each case is a C
function. The driver `tsapi_case_main()` (`usign-ts/lib/tsapi_case.c`)
runs each case two times:

1. **Release build under strace.** The case creates its files and first
   checks that the correct signature verifies. Only then does it run its
   own check and report pass, fail (with a fixed verdict text) or skip.
   `tsapi_trace` reads every trace and checks that usign:
   - starts no unexpected programs;
   - opens no sockets;
   - does not change its user or group;
   - writes only into the directory of the case;
   - gets no secret key on its command line.

   Any other behaviour gives a `trace.*` verdict.
2. **Coverage build.** The case runs again, and `gcov -b` must show that
   the case called its target functions. If they were not
   called, the case did not reach the code it claims to test, and the
   verdict is `trace.target-not-reached`. Targets are function names and not line numbers, so they
   stay correct after upstream changes and patches.

A failed iteration in the log looks like this:

```
FAILED with verdicts:
non-canonical signature scalar S+L accepted;
Artifacts:
S replaced with S+L (different signature bytes); usign accepted it;
strace clean: 5 traced runs;
target reached: edsign.c:edsign_verify()=2
```

The verdict text is the same on every run, so TRC can match it exactly;
the details of each run go into the artifacts.

The suite prologue builds the DUT one time, with `tsapi_dut_build()`.
It puts the sources in `build-dut/src-<mode>/` and each build in
`build-dut/<usign revision>/`, so a new upstream commit gets a fresh
build and a revision seen before reuses the old one. In the fixes mode, `git am`
uses a fixed committer, so the patched revision and its build directory
are the same on every run.

| File | Purpose |
|---|---|
| `lib/libubox.so` | libubox, built as its CMakeLists.txt builds it |
| `usign.bin` | Release build with the flags from the usign CMakeLists.txt. All verdicts come from this build |
| `usign.pkg` | The same build without rpath. The deployment group installs it |
| `usign.cov`, `cov/` | Coverage build. It only shows that the target functions ran |
| `usign.asan` | ASan and UBSan build, for the analyzer group |
| `fuzz_verify` | libFuzzer harness (`fuzz/fuzz_verify.c`): decodes a signature and a key, then verifies |

To build everything again, remove `build-dut/`.

## Running

### Requirements

- Docker (recommended), or a Linux host with the TE build dependencies
  and `git`, `gcc`/`gcov`, `clang` (for the sanitizer and libFuzzer
  builds), `strace`, `cppcheck`, `gzip`, `busybox`. If a tool is
  missing, the suite skips the cases that need it and logs the reason.
- A TE clone next to this repository:

```bash
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

### Run

```bash
./scripts/run.sh docker guess --cfg=localhost
```

The first run builds TE, the external modules and the DUT. This takes
about 10 minutes. Later runs use `build-docker/` and `build-dut/` again
and take about 4.5 minutes. Each case runs two times (with trace and
with coverage). The libFuzzer run takes about 30 seconds.

Other configurations:

```bash
./scripts/run.sh guess --cfg=localhost                        # Linux host, no Docker
./scripts/run.sh docker guess --cfg=localhost-fixes           # usign master with patches/usign
TE_IUT=host ./scripts/run.sh guess --cfg=remote               # IUT agent on a different host, over ssh
./scripts/run.sh docker guess --cfg=localhost --tester-req=FUZZ   # adds a fuzz run of 20000 iterations
```

With `--cfg=remote`, the agent has the same name, so the tests are the
same. `run.sh` copies the suite to `TE_USIGN_AGENT_DIR` on the remote
host (default `/tmp/usign-ts`).

### Reading results

- `log.txt` is the text log. Search for `Obtained result` and `Verdict`.
- `./scripts/html-log.sh` makes the HTML report.
- The console output ends with a summary. Only results marked
  "unexpectedly" are problems. An expected failure is a known usign
  defect.

To run one test or one iteration, use the Tester options of
`dispatcher.sh`. For example:

```bash
./scripts/run.sh docker guess --cfg=localhost \
    --tester-run=usign-ts/security-verify/verify_abuse:case_name=s_malleability
```

## Layout

```
usign-ts/
├── usign-ts/                 # TE test sources
│   ├── prologue.c            # finds the agent roles, builds the DUT
│   ├── lib/
│   │   ├── tapi_usign.[ch]   # usign TAPI: option binds, tapi_devtool_run, strace
│   │   ├── tsapi_agent.[ch]  # agent by role, files over RPC/tapi_file, program runs
│   │   ├── tsapi_case.[ch]   # case driver: control, two runs, verdicts
│   │   ├── tsapi_trace.[ch]  # strace checks -> tapi_cybersec_report
│   │   ├── tsapi_dut.[ch]    # DUT build with tapi_cc, gcov coverage
│   │   └── tsapi_sigfile.[ch]# signify files, S+L, RFC 8032 reference (OpenSSL)
│   ├── host-baseline/        # tapi_fs checks, /proc walk over RPC
│   ├── deployment/           # OpenWrt recipes, tapi_binscan
│   ├── sig-safety/ security-verify/ security-keys/ security-io/
│   ├── known-bugs/           # SHA-512 padding check against RFC 8032
│   ├── analyzer/             # analyzer findings, tapi_sanitizer, tapi_fuzz
│   └── */package.xml         # iterations and requirement IDs
├── fuzz/fuzz_verify.c        # libFuzzer harness, compiled on the agent
├── patches/usign/            # fixes for the localhost-fixes mode
├── deploy/                   # opkg-key from OpenWrt 21.02 and notes on the recipes
├── docs/                     # requirements, threat model, findings, decisions
├── conf/
│   ├── trc.xml               # expected results, with the 10 known defects
│   ├── rcf.conf, env.localhost, run.conf.localhost
│   ├── env.fixes, run.conf.localhost-fixes   # the fixes mode
│   ├── rcf.conf.remote, env.remote, run.conf.remote
│   ├── external.yml          # tsf-devtool, tsf-kernel, tsf-cybersec, tsf-fs, tsf-fuzz
│   └── builder.conf.lock     # commits of these modules for the build
└── scripts/
    ├── run.sh                # wrapper for the TE dispatcher.sh
    └── docker/build/Dockerfile
```

## Documents

| File | Content |
|---|---|
| [`docs/domain.md`](docs/domain.md) | What usign is, where it runs, actors, interfaces, standards |
| [`docs/requirements.md`](docs/requirements.md) | All requirements, with source, assessment and test |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, entry points, STRIDE threats, controls that work |
| [`docs/findings-intake.md`](docs/findings-intake.md) | Known bugs, the 10 defects, analyzer findings |
| [`docs/security-ideas.md`](docs/security-ideas.md) | Test ideas, each one done or rejected with a reason |
| [`docs/decisions.md`](docs/decisions.md) | Design decisions and their results |
| [`docs/open-questions.md`](docs/open-questions.md) | Assumptions and gaps |
| [`docs/traceability.md`](docs/traceability.md) | Requirement → test |
| [`docs/topology.md`](docs/topology.md) | Agent roles |

## Adding a case

1. In the C file of the test, write
   `static te_errno case_<name>(tsapi_case *c)`:
   - create files with `tsapi_case_fixture()`, `tsapi_write()`,
     `tsapi_case_sigfile()` and `tsapi_case_put_sigfile()`;
   - run the control with `tsapi_case_control()`;
   - run usign with `tsapi_case_usign()` or `tsapi_case_verify()`;
   - finish with `tsapi_case_pass()`,
     `tsapi_case_fail(c, "<fixed verdict>", ...)` or `tsapi_case_skip()`.

   Return an error only if the case could not run.
2. Add the case to the `cases[]` table. Give the `file.c:function`
   names that the coverage build must show as called.
3. Add the case name to the `case_name` argument in the `package.xml` of
   the group.
4. Add an `<iter>` to `conf/trc.xml` with `PASSED`, or with `FAILED` and
   the exact verdict text. If a patch in `patches/usign` fixes the
   defect, use `PASSED` and add `<results tags="!usign_fixes">` with the
   failure.
5. Add the requirement to `docs/requirements.md` and
   `docs/traceability.md`.

## Limits

- The deployment group installs into a staging directory, not into `/`
  on a real device. The tests check file modes, but not file owners (see
  D4 in `docs/decisions.md`).
- `tapi_cc` compiles the DUT with the flags from its CMakeLists.txt.
  CMake itself is not used. The coverage build uses `-O2`, the same as
  the release build. The suite uses coverage only to see if a function
  ran.
- The fuzzing harness covers signature and key decoding and
  verification. It does not cover the file reading in `main.c`, because
  that code calls `exit()`.
- Only the Docker localhost configurations have run so far. The remote
  configuration has not run yet.
