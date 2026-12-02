# Decisions

**D1 Standards.** RFC 8032 (verification rules), signify format and
behaviour, ETSI EN 303 645 §5.3 / CRA Annex I for the update channel.
Why: usign implements Ed25519 and claims signify compatibility.

**D2 How the DUT is reached.** usign is a CLI, and its command line and
exit status are its contract with opkg-key and the build. The suite drives
it through its own TAPI, `tapi_usign` (option structure, tapi_job_opt
binds, run by tapi_devtool_run on the IUT agent), never through a shell.
Everything else is TE or tsf as well: files over tapi_file and RPC
(mkdir, chmod, symlink, readlink, unlink, opendir/readdir), modes over
tapi_fs, the DUT compiled on the agent with tapi_cc, the deployed ELF read
with tapi_binscan, sanitizer output read with tapi_sanitizer, fuzzing with
tapi_fuzz, findings in tapi_cybersec_report / tapi_kernel_issues. Signify
file editing and the RFC 8032 reference (OpenSSL) are engine-side
computation on data fetched from the agent. Considered: wrapping usign's
functions as TARPC RPCs - rejected, the contract under test is the
program.

**D3 One agent.** All entry points are files usign reads and the hosts it
runs on (threat-model.md); there is no network peer to put on another
agent. The localhost configuration assesses every requirement. Remote
configuration (`--cfg=remote`) runs the same agent on a real target host.

**D4 Deployment is staged, not installed into /.** The recipes of
OpenWrt 21.02 are reproduced into build-dut/rootfs with BusyBox for the
target shell; LD_LIBRARY_PATH stands for the target loader's /lib and the
documented OPKG_KEYS for /etc/opkg/keys. Why: the agent host is not an
OpenWrt device and must not be modified. Consequence: ownership (root) is
not assessed, only modes.

**D5 DUT build.** usign and libubox are compiled with tapi_cc from the
pinned sources with the flags of their CMakeLists (usign -O2 -std=gnu99
-DUSE_LIBUBOX; libubox -Os, shared), not through CMake. The coverage
build is one object per source with --coverage so gcov finds the notes;
line counts are used only as "executed / not executed". The fuzzing build
is -O2 with ASan only: under UBSan usign's byte-wise field arithmetic runs
a few verifies a second; the ASan build for triage keeps UBSan.

**D6 Process walk over RPC.** /proc is listed with rpc_opendir /
rpc_readdir and each status and cmdline file is read through RCF; no
helper program runs on the agent. The root control process is a copy of
sleep started with sudo through tapi_devtool_run and killed with its
process group.

**D7 Host-baseline verdicts are host-specific.** fs_perm/proc_owner
findings on the Docker agent are recorded in TRC as they are found; a
different host is expected to report its own.

**D8 F5 severity.** The read-error hang is real but not reachable through
opkg-key (the list is piped, a read error ends in EOF). Kept as a
robustness finding, not a security one.

**D9 Upstream master, and a fixes mode.** The DUT is usign `master`, not
the QSDK pin: the pin differs from it in CMakeLists only, and testing
`master` keeps the suite useful for the fixes. `--cfg=localhost-fixes`
applies `patches/usign` with `git am` and tags the TRC run
`usign_fixes`; each defect a patch fixes is expected to pass there and to
fail (with its verdict) otherwise. `patches/usign` holds the whole fix series (10 patches, one per
finding). `git am` runs with content-only stat checks
(core.checkStat=minimal, core.trustctime=false): on a Docker Desktop bind
mount git otherwise takes its own writes for local changes. Coverage
targets are functions
(`gcov -b` call counts) and analyzer findings are matched by file and
checker id, because the patches move line numbers.
