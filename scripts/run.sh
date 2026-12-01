#!/bin/bash
RUNDIR="$(pwd -P)"
export TS_TOPDIR="$(cd "$(dirname "$(which "$0")")"/.. ; pwd -P)"
export TE_TS_USIGN=${TS_TOPDIR}/usign-ts

function show_usage() {
    echo "Usage:"
    echo "    $0 [parameters] ..."
    echo
    echo "For the ease of use, you can use:"
    echo "    $0 guess [parameters] ..."
    echo "This variant expect the following folder structure:"
    echo " - usign-ts"
    echo " - test-environment"
    echo
}

function run_fail() {
    echo "Error:" $@ >&2
    exit 1
}

if [ -f /tmp/te.dhcpd.leases ] ; then
    sudo rm /tmp/te.dhcpd*.leases
fi

is_docker="0"
if [ "$1" == "docker" ] ; then
    is_docker="1"
    shift 1
fi

if [ "$1" == "guess" ] ; then
    . ${TS_TOPDIR}/scripts/env.sh
    shift 1
fi

if [ "$is_docker" == "1" ] ; then
    export TE_DOCKER_FILE_DIR="${TS_TOPDIR}/scripts/docker/build"
    export TE_DOCKER_TAG="usign-ts-build"
    export TE_DOCKER_MOUNT_PATHS="${TS_TOPDIR}:${TE_BASE}"
    export TE_DOCKER_WORK_DIR="$(pwd)"
    export TE_DOCKER_ENV="TE_BASE:TS_TOPDIR:TE_BUILD"
    # Separate the build tree per environment: the TE workspace hash is derived
    # from the build path only (not the toolchain), so a docker (Linux) build
    # and a native build must not share one, or the native run reuses the Linux
    # build tree (missing /usr/lib/<triple>/libbsd.so, incompatible ninja log,
    # ...). Propagate build-docker into the container; a native run below uses
    # build-host.
    : "${TE_BUILD:=${TS_TOPDIR}/build-docker}"
    export TE_BUILD
    ${TS_TOPDIR}/scripts/docker_env.sh ${TS_TOPDIR}/scripts/run.sh $@
    exit $?
fi

if [ -d "${TS_TOPDIR}/../test-environment" ] ; then
    export TE_BASE="${TS_TOPDIR}/../test-environment"
fi

if test -z "${TE_BASE}" ; then
    if test -e dispatcher.sh ; then
        export TE_BASE="${RUNDIR}"
    elif test -e "${TS_TOPDIR}/dispatcher.sh" ; then
        export TE_BASE="${TS_TOPDIR}"
    else
        show_usage
        run_fail "Path to TE sources MUST be specified in TE_BASE"
    fi
fi

usage() {
    cat <<EOF
USAGE: run.sh [run.sh options] [dispatcher.sh options]
Options:
    --cfg=<CFG>             Configuration to be used
EOF
${TE_BASE}/dispatcher.sh --help
exit 1
}

TS_OPTS=""
TS_CFG="localhost"
while test -n "$1" ; do
    case $1 in
        --help)
            usage
            ;;
        --cfg=*)
            TS_CFG=${1#--cfg=}
            ;;
        *)
            TS_OPTS+="$1 "
            ;;
    esac
    shift 1
done

source "${TE_BASE}/scripts/lib.meta"

te_meta_test_suite usign-ts ATS
te_meta_add "CFG" "$TS_CFG"

test -z "${TS_CFG}" || TS_OPTS+="--opts=run.conf.${TS_CFG} "

echo "Config is ${TS_CFG}"

if test -z "${TE_BUILD}" ; then
    if test "${TS_TOPDIR}" = "${RUNDIR}" ; then
        # Native (non-docker) build tree, kept separate from build-docker (set
        # in the docker branch) so the two toolchains never share a workspace.
        TE_BUILD="${TS_TOPDIR}/build-host"
        mkdir -p "${TE_BUILD}"
    else
        TE_BUILD="${RUNDIR}"
    fi
    export TE_BUILD
fi

if [ "${TE_WORKSPACE_DIR}" == "" ] ; then
    export TE_WORKSPACE_DIR="${TE_BUILD}/workspace"
fi
# The TE builder keeps its per-platform build trees and the ccache under
# TE_WORKSPACE_DIR, but only when the directory already exists; otherwise it
# falls back to /tmp/te_ws_<hash>, which lives inside the --rm container and is
# discarded, so ccache never hits and every run reconfigures and recompiles
# from scratch. Create it (a mounted path under TE_BUILD) so the cache
# survives between runs.
mkdir -p "${TE_WORKSPACE_DIR}"

TS_CONF_DIRS=
TS_CONF_DIRS+="\"${TS_TOPDIR}\"/conf:"

TS_DEFAULT_OPTS=

TS_DEFAULT_OPTS+="--conf-dirs=${TS_CONF_DIRS} "
TS_DEFAULT_OPTS+="--external=external.yml "
TS_DEFAULT_OPTS+="--build-parallel "
TS_DEFAULT_OPTS+="--trc-db=\"${TS_TOPDIR}\"/conf/trc.xml "
TS_DEFAULT_OPTS+="--trc-tag=trc_test1 --trc-tag=trc_test2 "

export TE_TMP="${TS_TOPDIR}/tmp"
mkdir -p "${TE_TMP}"

export TE_TS_SRC="${TS_TOPDIR}/usign-ts"

# A remote IUT agent runs the probes from its own filesystem: copy them.
if [ "${TS_CFG}" = "remote" ] ; then
    test -n "${TE_IUT}" || run_fail "--cfg=remote needs TE_IUT"
    rsync -a --delete --exclude 'build*' --exclude tmp --exclude .git \
        "${TS_TOPDIR}/" "${TE_IUT_USER:-root}@${TE_IUT}:${TE_USIGN_AGENT_DIR:-/tmp/usign-ts}/" \
        || run_fail "cannot sync the probes to ${TE_IUT}"
fi

eval "time ${TE_BASE}/dispatcher.sh ${TS_DEFAULT_OPTS} ${TS_OPTS} " \
    "--script=scripts/ta-def"
ts_status=$?
if [ "${ts_status}" == "0" ] ; then
    echo OK
else
    echo FAIL
fi

# Best-effort copy of the meson build logs out of the TE workspace. These live
# under TE_WORKSPACE_DIR/te_ws_<hash> (or /tmp/te_ws_<hash> when the builder
# fell back to /tmp); try both and never let a missing log fail the run.
mkdir -p ${TS_TOPDIR}/meson-logs
rm -rf ${TS_TOPDIR}/meson-logs/*
cp -R "${TE_WORKSPACE_DIR}"/te_ws*/build/meson-logs/* ${TS_TOPDIR}/meson-logs/ 2>/dev/null \
    || cp -R /tmp/te_ws*/build/meson-logs/* ${TS_TOPDIR}/meson-logs/ 2>/dev/null \
    || true

# Exit with the test run's result, not the log copy's.
exit ${ts_status}
