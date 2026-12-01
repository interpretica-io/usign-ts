# Decisions

**D1 Standards.** RFC 8032 (verification rules), signify format and
behaviour, ETSI EN 303 645 §5.3 / CRA Annex I for the update channel.
Why: usign implements Ed25519 and claims signify compatibility.

**D2 How the DUT is reached.** usign is a CLI; every case runs as a probe
script on the IUT agent through tapi_job (probes/*.sh), and the test reads
key=value output. Considered: a TARPC_FUNC wrapping usign's functions —
rejected, usign is a program whose contract is its command line and exit
status, which is exactly what opkg-key and the build use.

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

**D5 Coverage build.** usign's own `ADD_DEFINITIONS(-O2)` cannot be
overridden without editing its CMakeLists, so the coverage build is -O2
--coverage; line counts are used only as "executed / not executed".

**D6 Process walk by a job, not an RPC.** Step 7 prefers a native RPC for
the /proc walk. The suite has no agent library of its own; the walk is an
awk over /proc/*/status run on the agent (probes/baseline.sh). Still on the
agent, still typed by field. Revisit if an agent library is added.

**D7 Host-baseline verdicts are host-specific.** fs_perm/proc_owner
findings on the Docker agent are recorded in TRC as they are found; a
different host is expected to report its own.

**D8 F5 severity.** The read-error hang is real but not reachable through
opkg-key (the list is piped, a read error ends in EOF). Kept as a
robustness finding, not a security one.
