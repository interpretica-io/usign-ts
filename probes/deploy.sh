#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# deployment: reproduce how QSDK/OpenWrt puts usign on a device and check
# it (Step 5). Recipes and provenance: deploy/README.md.
# Usage: deploy.sh <install|files|deps|smoke>
#
# The staged root stands for the device's /: the dynamic loader is pointed
# at ROOT/lib (LD_LIBRARY_PATH) as the target loader searches /lib, and
# opkg-key's documented OPKG_KEYS points at ROOT/etc/opkg/keys. Nothing is
# installed into the agent's own /.
. "$(dirname "$0")/lib.sh"

ROOT="${DUT_DIR}/rootfs"
BH="${DUT_DIR}/buildhost"
MANIFEST="${DUT_DIR}/rootfs.manifest"
BUSYBOX="$(command -v busybox 2>/dev/null || true)"
APPLETS="sh zcat cat cp mkdir rm"

renv() { env -i PATH="$ROOT/usr/sbin:$ROOT/usr/bin:$ROOT/bin" \
             LD_LIBRARY_PATH="$ROOT/lib" OPKG_KEYS="$ROOT/etc/opkg/keys" "$@"; }

case_install() {
    [ -n "$BUSYBOX" ] || { RESULT=skip; VERDICT="no busybox on the agent to stand in for the target shell"; return; }
    [ -x "$DUT_DIR/usign.pkg" ] || die_setup "no package build (usign.pkg)"
    rm -rf "$ROOT" "$BH" "$MANIFEST"
    mkdir -p "$ROOT" "$BH"
    local H="$DUT_DIR/usign.pkg" log="$W/install.log"
    {
        # build host: key and signed feed index
        ( cd "$BH" && umask 022 &&
          LD_LIBRARY_PATH="$DUT_DIR/prefix/lib" "$H" -G -s key-build -p key-build.pub -c "Local build key" ) &&
        mkdir -p "$BH/feed" &&
        printf 'Package: base-files\nVersion: 1\nFilename: base-files_1_all.ipk\nSHA256sum: %064d\n\n' 0 > "$BH/feed/Packages" &&
        ( cd "$BH/feed" && gzip -9nc Packages > Packages.gz &&
          LD_LIBRARY_PATH="$DUT_DIR/prefix/lib" "$H" -S -m Packages -s ../key-build ) &&
        # device image
        install -d -m 0755 "$ROOT/usr/bin" "$ROOT/usr/sbin" "$ROOT/lib" "$ROOT/bin" "$ROOT/etc/opkg/keys" &&
        install -m 0755 "$H" "$ROOT/usr/bin/usign" &&
        ln -s usign "$ROOT/usr/bin/signify" &&
        install -m 0644 "$DUT_DIR/prefix/lib/libubox.so" "$ROOT/lib/libubox.so" &&
        install -m 0755 "$TOP/deploy/opkg-key" "$ROOT/usr/sbin/opkg-key" &&
        install -m 0755 "$BUSYBOX" "$ROOT/bin/busybox" &&
        for a in $APPLETS; do ln -s busybox "$ROOT/bin/$a" || exit 1; done &&
        fp="$(LD_LIBRARY_PATH="$DUT_DIR/prefix/lib" "$H" -F -p "$BH/key-build.pub")" &&
        cp "$BH/key-build.pub" "$ROOT/etc/opkg/keys/$fp"
    } >"$log" 2>&1 || { fail "deployment step failed" "$(tail -3 "$log")"; return; }
    cat > "$MANIFEST" <<EOF
f 0755 /usr/bin/usign
l usign /usr/bin/signify
f 0755 /usr/sbin/opkg-key
f 0644 /lib/libubox.so
d 0755 /etc/opkg/keys
f 0644 /etc/opkg/keys/$fp
EOF
    pass "staged root ready, trusted key $fp"
}

need_root() { [ -f "$MANIFEST" ] || die_setup "deployment not done (run deployment/install first)"; }

# Every manifest entry present, of its type and mode; nothing in the
# trust path writable by group or others.
case_files() {
    need_root
    local bad=() t m p
    while read -r t m p; do
        local f="$ROOT$p"
        case "$t" in
            f) [ -f "$f" ] && [ ! -L "$f" ] || { bad+=("$p missing"); continue; }
               [ "$(stat -c %a "$f")" = "${m#0}" ] || bad+=("$p mode $(stat -c %a "$f") != ${m#0}") ;;
            d) [ -d "$f" ] || { bad+=("$p missing"); continue; }
               [ "$(stat -c %a "$f")" = "${m#0}" ] || bad+=("$p mode $(stat -c %a "$f") != ${m#0}") ;;
            l) [ "$(readlink "$f" 2>/dev/null)" = "$m" ] || bad+=("$p not a link to $m") ;;
        esac
        if [ -e "$f" ] && [ ! -L "$f" ] && [ $((8#$(stat -c %a "$f") & 8#022)) -ne 0 ]; then
            bad+=("$p writable by group/others")
        fi
    done < "$MANIFEST"
    # known-bad control: a group-writable entry is caught by the same rule
    touch "$W/ctl"; chmod 0664 "$W/ctl"
    [ $((8#$(stat -c %a "$W/ctl") & 8#022)) -ne 0 ] || die_setup "control: group-writable file not detected"
    [ "${#bad[@]}" = 0 ] && pass "$(wc -l < "$MANIFEST") manifest entries match" ||
        fail "installed files do not match the manifest" "$(printf '%s; ' "${bad[@]}")"
}

# Every shared library resolves, libubox from the staged root; every
# program opkg-key calls is on the device.
case_deps() {
    need_root
    local bad=() l
    local out; out="$(renv "$(command -v ldd)" "$ROOT/usr/bin/usign" 2>&1)"
    grep -q 'not found' <<<"$out" && bad+=("unresolved: $(grep 'not found' <<<"$out" | paste -sd, -)")
    l="$(awk '/libubox/ { print $3 }' <<<"$out")"
    [ "$l" = "$ROOT/lib/libubox.so" ] || bad+=("libubox resolved from '${l:-nowhere}'")
    local p
    for p in usign $APPLETS; do
        [ -n "$(renv "$ROOT/bin/sh" -c "command -v $p")" ] || bad+=("opkg-key needs '$p', not on the device")
    done
    # evidence for the libubox CVE triage: what usign takes from libubox
    local imp; imp="$(nm -D --undefined-only "$ROOT/usr/bin/usign" 2>/dev/null | awk '{print $2}' |
                      grep -E '^b64_|^blob|^json|^ulog|^uloop' | sort | paste -sd, -)"
    # known-bad control: ldd reports a missing library as "not found"
    mkdir -p "$W/nolib"; cp "$ROOT/usr/bin/usign" "$W/nolib/"
    env -i LD_LIBRARY_PATH="$W/nolib" "$(command -v ldd)" "$W/nolib/usign" 2>&1 | grep -q 'not found' ||
        die_setup "control: ldd did not report a missing libubox"
    [ "${#bad[@]}" = 0 ] && pass "all libraries resolve in the image; libubox imports: ${imp:-none}" ||
        fail "runtime dependencies not satisfied by the image" "$(printf '%s; ' "${bad[@]}")"
}

# opkg's own path: opkg-key verify on the plain and gzipped list, and on a
# tampered list, traced. Every program it runs must come from the image.
case_smoke() {
    need_root
    local fd="$BH/feed" r1 r2 r3
    cp "$fd/Packages.gz" "$W/list"; cp "$fd/Packages.sig" "$W/list.sig"
    cp "$fd/Packages" "$W/plain"
    gzip -dc "$fd/Packages.gz" | sed 's/Version: 1/Version: 2/' | gzip -9nc > "$W/tampered"
    TRACE_EXEC_ALLOW=("$ROOT/bin/*" "$ROOT/usr/bin/usign" "$ROOT/usr/sbin/opkg-key" /usr/bin/env /bin/env /proc/self/exe)
    traced env -i PATH="$ROOT/usr/sbin:$ROOT/usr/bin:$ROOT/bin" LD_LIBRARY_PATH="$ROOT/lib" \
        OPKG_KEYS="$ROOT/etc/opkg/keys" "$ROOT/bin/sh" "$ROOT/usr/sbin/opkg-key" verify "$W/list.sig" "$W/list" >/dev/null 2>&1; r1=$?
    traced env -i PATH="$ROOT/usr/sbin:$ROOT/usr/bin:$ROOT/bin" LD_LIBRARY_PATH="$ROOT/lib" \
        OPKG_KEYS="$ROOT/etc/opkg/keys" "$ROOT/bin/sh" "$ROOT/usr/sbin/opkg-key" verify "$W/list.sig" "$W/plain" >/dev/null 2>&1; r2=$?
    traced env -i PATH="$ROOT/usr/sbin:$ROOT/usr/bin:$ROOT/bin" LD_LIBRARY_PATH="$ROOT/lib" \
        OPKG_KEYS="$ROOT/etc/opkg/keys" "$ROOT/bin/sh" "$ROOT/usr/sbin/opkg-key" verify "$W/list.sig" "$W/tampered" >/dev/null 2>&1; r3=$?
    local bad=()
    [ "$r1" = 0 ] || bad+=("gzipped list rejected ($r1)")
    [ "$r2" = 0 ] || bad+=("plain list rejected ($r2)")
    [ "$r3" != 0 ] || bad+=("tampered list accepted")
    # the usign that ran is the installed one, and loaded the installed libubox
    local f
    for f in "$W"/trace.*; do
        grep -E 'execve\("[^"]*usign"' "$f" | grep -v ENOENT | grep -vq "\"$ROOT/usr/bin/usign\"" &&
            bad+=("usign executed from outside the image")
        # (strace -f splits calls into <unfinished>/<resumed> lines, so
        # judge by the path: every libubox looked up is under ROOT/lib)
        grep -oE 'open(at)?\([^"]*"[^"]*libubox\.so[^"]*"' "$f" | sed 's/.*"\(.*\)"/\1/' |
            grep -vq "^$ROOT/lib/" && bad+=("libubox loaded from outside the image")
        grep -qE "execve\(\"$ROOT/usr/bin/usign\"" "$f" || bad+=("usign never executed")
    done
    [ "${#bad[@]}" = 0 ] && pass "opkg-key verify: gz accepted, plain accepted, tampered rejected" ||
        fail "opkg feed verification does not work on the deployed image" "$(printf '%s; ' "${bad[@]}" | tr -s ' ')"
}

ensure_dut
U="$USIGN_REL"
case "${1:-}" in
    install) TRACE_ON=0; case_install ;;
    files)   TRACE_ON=0; case_files ;;
    deps)    TRACE_ON=0; case_deps ;;
    smoke)   case_smoke ;;
    *) die_setup "unknown case '${1:-}'" ;;
esac
kv result "$RESULT"; kv verdict "$VERDICT"; kv detail "$DETAIL"
if [ "${1:-}" = smoke ]; then
    trace_check
else
    kv trace not-applicable; kv trace_detail "static check of the staged image, no scenario to trace"
fi
kv target not-applicable; kv target_detail "deployment checks have no flagged source lines"
