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

The DUT is **upstream usign**, the `master` branch of
`git.openwrt.org/project/usign.git`, fetched on every run. It is built with
`-DUSE_LIBUBOX=on` against libubox `49056d17`, which stays fixed because
it is a dependency, not the DUT. The usign that QSDK
`win_qsdk.common.1.0.r50` and OpenWrt 21.02 ship (`f1f65026`) differs
from `master` only in CMakeLists.txt.

There are two modes:

| Configuration | DUT | Expected |
|---|---|---|
| `--cfg=localhost` | usign `master` | the 10 open defects fail as known issues |
| `--cfg=localhost-fixes` | usign `master` plus `patches/usign/*.patch` (`git am`) | everything passes: the TRC tag `usign_fixes` expects every defect a patch fixes to be fixed |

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

On usign `master` (`c4c72b1`), a full run gives **34 tests: 21 pass,
13 fail as expected, 0 unexpected**. The 13 expected failures are the 10
real usign defects below. Each is recorded in `conf/trc.xml`, so it
reports as a known issue, not as a regression.

In the fixes mode, the 10 patches of `patches/usign/` fix all 10
defects: **34 tests pass, 0 fail, 0 unexpected**.

| Patch (`patches/usign/`) | Tests that pass with it |
|---|---|
| `main: fail verification when the message cannot be read` | `msg_read_error` |
| `edsign: reject signatures with a non-canonical S` | `s_malleability` |
| `edsign: reject public keys of small order` | `small_order_key` |
| `main: check that the signature and the public key have the same key ID` | `keyid_mismatch_file`, `keyid_mismatch_dir` |
| `main: require the untrusted comment line in key and signature files` | `comment_header` |
| `main: create the secret key readable by its owner only` | `seckey_mode`, `seckey_mode_existing` |
| `main: fail when a key or signature file cannot be written` | `sign_write_error`, `keygen_write_error` |
| `main: check the secret key checksum before signing` | `seckey_checksum` |
| `main: reject a comment that spans several lines` | `comment_newline` |
| `main: allow signing an empty message` | `sign_empty_msg` |

The patches are the `fix-found-issues` series made with
`git format-patch master..fix-found-issues`. Refresh them the same way
when the series changes.

| Finding | Test (`case_name`) | Where |
|---|---|---|
| A signature with S+L in place of S is accepted (RFC 8032 §5.1.7) | `verify_abuse` `s_malleability` | `edsign.c:147` |
| A small-order public key verifies any message | `verify_abuse` `small_order_key` | `edsign.c:150` |
| The key ID of the signature is not compared with the key's (`-p`, `-P`) | `verify_abuse` `keyid_mismatch_file`, `keyid_mismatch_dir` | `main.c:172-192` |
| A file without the `untrusted comment:` line is accepted | `verify_abuse` `comment_header` | `main.c:118-128` |
| `-V` loops forever when the message cannot be read | `verify_abuse` `msg_read_error` | `main.c:194-197` |
| The secret key is created with mode 0644, and an existing key file keeps its mode | `key_handling` `seckey_mode`, `seckey_mode_existing` | `main.c:105` |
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

Every test is a C program on the engine. Everything that touches the DUT
runs on the IUT Test Agent through TE and the tsf modules. No shell
script and no `sh -c` command line runs anywhere.

| What | How |
|---|---|
| Run usign | `tapi_usign` (`usign-ts/lib/tapi_usign.c`): the command line as an option structure with `tapi_job_opt` binds, run by `tapi_devtool_run` |
| Files on the agent | `tapi_file` and RPC: `mkdir`, `chmod`, `symlink`, `readlink`, `unlink`, `opendir`/`readdir` |
| File modes, tree walks, accounts | `tapi_fs` |
| Build the DUT | `tapi_cc` compiles usign and libubox on the agent; `git` (run through `tapi_devtool_run`) fetches the sources |
| Deployed binary | `tapi_binscan`: `DT_NEEDED`, rpath, hardening |
| Sanitizer output | `tapi_sanitizer` |
| Fuzzing | `tapi_fuzz` (libFuzzer), with `tapi_fuzz_check_progress` and crash collection |
| Findings | `tapi_cybersec_report` (trace, fuzzing); `tapi_kernel_issues` (host baseline) |
| Signature bytes, RFC 8032 reference | Computed on the engine with OpenSSL, over files fetched from the agent |

The cases of a test are C functions (`tsapi_case_def` tables). The driver
`tsapi_case_main()` (`usign-ts/lib/tsapi_case.c`) runs each case twice:

1. **Release usign under strace.** First the case sets up its files and
   checks a known-good control: the genuine signature must verify. Then
   it says pass, fail (with a stable verdict) or skip. Every trace is
   checked by `tsapi_trace`: usign runs no unexpected programs, opens no
   sockets, does not switch to another user or group, writes only into
   the case's directory, and no secret key appears on a command line. A
   deviation is a `trace.*` verdict.
2. **Coverage build.** The same case runs again, and gcov must show that
   the target functions of the case were called (`gcov -b`). If they
   were not, the verdict is `trace.target-not-reached`, because the test
   did not test what it claims. The targets are functions, not line
   numbers, so they hold across upstream revisions and patches.

Example of a failing iteration in the log:

```
FAILED with verdicts:
non-canonical signature scalar S+L accepted;
Artifacts:
S replaced with S+L (different signature bytes); usign accepted it;
strace clean: 5 traced runs;
target reached: edsign.c:edsign_verify()=2
```

The verdict text is stable, and TRC matches it. Artifacts hold the
details of the run.

The suite prologue builds the DUT once, with `tsapi_dut_build()`. The
sources go to `build-dut/src-<mode>/`, and the builds go to
`build-dut/<usign revision>/`. A new upstream commit is therefore built
from scratch, and a revision that was already built is reused. In the
fixes mode the patches are applied with a fixed committer, so the patched
revision, and its build directory, are the same on every run.

| File | Purpose |
|---|---|
| `lib/libubox.so` | libubox, as its CMakeLists builds it |
| `usign.bin` | Release build, as QSDK compiles it. All verdicts come from this build |
| `usign.pkg` | The same build without rpath. The deployment group installs it |
| `usign.cov`, `cov/` | Coverage build. Only proves that the target lines ran |
| `usign.asan` | ASan + UBSan build, for the analyzer triage |
| `fuzz_verify` | libFuzzer harness (`fuzz/fuzz_verify.c`): signature and key decoding, then verify |

To rebuild everything, remove `build-dut/`.

## Running

### Requirements

- Docker (the recommended path), or a Linux host with the TE build
  dependencies plus `git`, `gcc`/`gcov`, `clang` (sanitizer and libFuzzer
  builds), `strace`, `cppcheck`, `gzip`, `busybox`. When a tool is
  missing, the cases that need it are skipped and report why.
- TE cloned next to this repository:

```bash
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

### Run

```bash
./scripts/run.sh docker guess --cfg=localhost
```

The first run builds TE, the external modules and the DUT, which takes
about 10 minutes. Later runs reuse `build-docker/` and `build-dut/` and
take about 4.5 minutes. Each case runs twice, traced and with coverage;
the libFuzzer campaign alone takes about 30 seconds.

Other configurations:

```bash
./scripts/run.sh guess --cfg=localhost                        # native Linux, no Docker
./scripts/run.sh docker guess --cfg=localhost-fixes           # usign master + patches/usign
TE_IUT=host ./scripts/run.sh guess --cfg=remote               # IUT agent on another host over ssh
./scripts/run.sh docker guess --cfg=localhost --tester-req=FUZZ   # adds a 20000-iteration fuzz run
```

With `--cfg=remote`, the agent uses the same name, so the tests do not
change. `run.sh` copies the suite to `TE_USIGN_AGENT_DIR` on the host
(default `/tmp/usign-ts`).

### Reading results

- `log.txt`: the plain-text log. Search for `Obtained result` and
  `Verdict`.
- `./scripts/html-log.sh`: the HTML report.
- The summary at the end of the console output. Only "unexpectedly"
  counts as a problem: an expected failure is a known usign defect.

To run one test or one iteration, use the Tester options of
`dispatcher.sh`, for example:

```bash
./scripts/run.sh docker guess --cfg=localhost \
    --tester-run=usign-ts/security-verify/verify_abuse:case_name=s_malleability
```

## Layout

```
usign-ts/
├── usign-ts/                 # TE test sources
│   ├── prologue.c            # resolves agent roles, builds the DUT
│   ├── lib/
│   │   ├── tapi_usign.[ch]   # usign TAPI: option binds, tapi_devtool_run, strace
│   │   ├── tsapi_agent.[ch]  # agent by role, files over RPC/tapi_file, program runs
│   │   ├── tsapi_case.[ch]   # case driver: control, two passes, verdicts
│   │   ├── tsapi_trace.[ch]  # strace expectations -> tapi_cybersec_report
│   │   ├── tsapi_dut.[ch]    # DUT build with tapi_cc, gcov coverage
│   │   └── tsapi_sigfile.[ch]# signify files, S+L, RFC 8032 reference (OpenSSL)
│   ├── host-baseline/        # tapi_fs audits, /proc walk over RPC
│   ├── deployment/           # OpenWrt recipes reproduced, tapi_binscan
│   ├── sig-safety/ security-verify/ security-keys/ security-io/
│   ├── known-bugs/           # SHA-512 padding guard against RFC 8032
│   ├── analyzer/             # analyzer triage, tapi_sanitizer, tapi_fuzz
│   └── */package.xml         # iterations and requirement IDs
├── fuzz/fuzz_verify.c        # libFuzzer harness, compiled on the agent
├── patches/usign/            # fixes, applied in the localhost-fixes mode
├── deploy/                   # opkg-key from OpenWrt 21.02 and the recipe notes
├── docs/                     # requirements, threat model, findings, decisions
├── conf/
│   ├── trc.xml               # expected results, including the 10 known defects
│   ├── rcf.conf, env.localhost, run.conf.localhost
│   ├── env.fixes, run.conf.localhost-fixes   # the fixes mode
│   ├── rcf.conf.remote, env.remote, run.conf.remote
│   ├── external.yml          # tsf-devtool, tsf-kernel, tsf-cybersec, tsf-fs, tsf-fuzz
│   └── builder.conf.lock     # the commits of those modules that get built
└── scripts/
    ├── run.sh                # wrapper around TE dispatcher.sh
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

1. Write `static te_errno case_<name>(tsapi_case *c)` in the test's C
   file:
   - set up files with `tsapi_case_fixture()`, `tsapi_write()`,
     `tsapi_case_sigfile()` and `tsapi_case_put_sigfile()`;
   - prove the control with `tsapi_case_control()`;
   - run usign with `tsapi_case_usign()` or `tsapi_case_verify()`;
   - end with `tsapi_case_pass()`, `tsapi_case_fail(c, "<stable verdict>", ...)`
     or `tsapi_case_skip()`.

   Return an error only when the case could not run.
2. Add it to the `cases[]` table with the `file.c:function` functions
   the coverage build must show as called.
3. Add the value to the `case_name` argument in the group's
   `package.xml`.
4. Add an `<iter>` to `conf/trc.xml`. Use `PASSED`, or `FAILED` with the
   exact verdict text. For a defect that a patch in `patches/usign`
   fixes, use `PASSED` plus `<results tags="!usign_fixes">` with the
   failure.
5. Add the requirement to `docs/requirements.md` and
   `docs/traceability.md`.

## Limits

- The deployment group installs into a staged root, not into `/` of a
  real device. File modes are checked, ownership is not (see
  `docs/decisions.md` D4).
- The DUT is compiled with `tapi_cc` using the flags from its
  CMakeLists, not by CMake itself. The coverage build is `-O2`, the same
  as the release build. Coverage is used only to tell whether a line
  ran.
- The fuzzing harness exercises signature and key decoding and verify.
  It does not cover `main.c`'s file reading, which calls `exit()`.
- So far only the Docker localhost configuration has been run. The
  remote configuration has not been run yet.
