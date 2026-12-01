#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# host-baseline helpers that must run on the agent (Step 7). The audits
# themselves are tapi_fs calls from the test; this script only plants the
# known-bad controls and walks /proc.
# Usage:
#   baseline.sh plant_ww            plant a world-writable file, print dir=
#   baseline.sh remove:<dir>        remove a planted control dir
#   baseline.sh procs               walk /proc with a root control process
set -uo pipefail

case "${1:-}" in
    plant_ww)
        d="$(mktemp -d "${TMPDIR:-/tmp}/usign-ts-ctl.XXXXXX")" || exit 1
        chmod 0755 "$d"; : > "$d/world-writable"; chmod 0666 "$d/world-writable"
        echo "dir=$d"
        ;;
    remove:*)
        d="${1#remove:}"
        case "$d" in "${TMPDIR:-/tmp}"/usign-ts-ctl.*) rm -rf "$d" ;; *) exit 1 ;; esac
        ;;
    procs)
        [ -d /proc/self ] || { echo "proc=absent"; exit 0; }
        # known-bad control: a process left running as root that is on no
        # allow-list, under a name the test knows
        ctl=""
        cdir="$(mktemp -d "${TMPDIR:-/tmp}/usign-ts-ctl.XXXXXX")"
        cp "$(command -v sleep)" "$cdir/usign-ts-ctl"
        if [ "$(id -u)" = 0 ]; then
            "$cdir/usign-ts-ctl" 30 & ctl=$!
        elif sudo -n true 2>/dev/null; then
            sudo -n "$cdir/usign-ts-ctl" 30 & ctl=$!
        fi
        [ -n "$ctl" ] && sleep 0.5
        echo "control=$([ -n "$ctl" ] && echo started || echo unavailable)"
        for s in /proc/[0-9]*/status; do
            pid="${s#/proc/}"; pid="${pid%/status}"
            # kernel threads have no command line
            # (files in /proc report size 0, so read, do not test -s)
            [ -n "$(head -c1 "/proc/$pid/cmdline" 2>/dev/null | tr -d '\0')" ] || continue
            awk -v pid="$pid" '
                /^Name:/ { name = $2 }
                /^Uid:/  { uid = $2 "," $3 "," $4 "," $5 }
                END { if (name != "") print "proc=" pid ":" name ":" uid }' "$s" 2>/dev/null
        done
        if [ -n "$ctl" ]; then
            if [ "$(id -u)" = 0 ]; then kill "$ctl" 2>/dev/null; else sudo -n pkill -f "$cdir/usign-ts-ctl" 2>/dev/null; fi
            wait "$ctl" 2>/dev/null
        fi
        rm -rf "$cdir"
        ;;
    *) exit 1 ;;
esac
