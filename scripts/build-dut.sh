#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# Build the usign DUT from the QSDK pin, plus libubox, as QSDK/OpenWrt
# builds it: package/system/usign @ f1f65026 with -DUSE_LIBUBOX=on (the
# same pin OpenWrt 21.02 ships). Produces, under build-dut/:
#
#   usign.bin   release build, the DUT the verdicts are taken on; rpath to
#               the private libubox prefix. usign's own ADD_DEFINITIONS(-O2)
#               comes after CMAKE_C_FLAGS and wins, as it does over OpenWrt's
#               TARGET_CFLAGS, so this is the optimisation level QSDK ships.
#   usign.cov   the same build with --coverage, used only to prove the
#               flagged lines of a case were executed (target reached)
#   usign.pkg   the release build linked without an rpath, as the ipk
#               package ships it; the deployment group installs this one
#   usign.asan  ASan+UBSan build for the analyzer / fuzz group (clang)
#   prefix/     libubox + json-c
#   src/        the pinned sources (the analyzers run over src/usign)
#
# Everything is fetched by commit, so a rebuild is reproducible.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
TOP="$(cd "${HERE}/.." && pwd -P)"
BUILD="${TOP}/build-dut"; PFX="${BUILD}/prefix"; SRC="${BUILD}/src"
mkdir -p "$PFX" "$SRC"
export PKG_CONFIG_PATH="$PFX/lib/pkgconfig"
CMBASE="-DCMAKE_INSTALL_PREFIX=$PFX -DCMAKE_PREFIX_PATH=$PFX -DCMAKE_POLICY_VERSION_MINIMUM=3.5"
PG="https://git.openwrt.org/project"
USIGN_SHA=f1f65026a94137c91b5466b149ef3ea3f20091e9
LIBUBOX_SHA=49056d178f42da98048a5d4c23f83a6f6bc6dd80
clone(){ local url="$1" sha="$2" d="$SRC/$3"
  if [ ! -d "$d/.git" ]; then git init -q "$d"; git -C "$d" remote add origin "$url"; fi
  if [ "$(git -C "$d" rev-parse -q --verify HEAD 2>/dev/null)" != "$sha" ]; then
    git -C "$d" fetch -q --depth 1 origin "$sha"; git -C "$d" checkout -q FETCH_HEAD
  fi; }

# libubox (usign links it under -DUSE_LIBUBOX=on; needs json-c)
if [ ! -e "$PFX/lib/libjson-c.so" ] && [ ! -e "$PFX/lib/libjson-c.a" ]; then
  JC="$SRC/json-c"
  if [ ! -f "$JC/CMakeLists.txt" ]; then
    curl -fsSL -o "$SRC/jsonc.tgz" "https://github.com/json-c/json-c/archive/refs/tags/json-c-0.18-20240915.tar.gz"
    mkdir -p "$JC"; tar -xzf "$SRC/jsonc.tgz" -C "$JC" --strip-components=1
  fi
  cmake -S "$JC" -B "$JC/_b" $CMBASE -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF >/dev/null
  make -s -C "$JC/_b" -j"${JOBS:-2}" install >/dev/null
fi
clone "$PG/libubox.git" "$LIBUBOX_SHA" libubox
if [ ! -e "$PFX/lib/libubox.so" ]; then
  cmake -S "$SRC/libubox" -B "$SRC/libubox/_b" $CMBASE -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF >/dev/null
  make -s -C "$SRC/libubox/_b" -j"${JOBS:-2}" install >/dev/null
fi

# usign (QSDK pin). Drop -Werror so a 2020 tree builds on a modern
# toolchain; the source itself is not touched.
clone "$PG/usign.git" "$USIGN_SHA" usign
U="$SRC/usign"
[ -f "$U/CMakeLists.txt.orig" ] || sed -i.orig 's/-Werror//' "$U/CMakeLists.txt"
LDF="-L$PFX/lib -Wl,-rpath,$PFX/lib"

# Release.
cmake -S "$U" -B "$U/_b" $CMBASE -DUSE_LIBUBOX=on -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_EXE_LINKER_FLAGS="$LDF" >/dev/null
make -s -C "$U/_b" -j"${JOBS:-2}" >/dev/null
cp -f "$U/_b/usign" "$BUILD/usign.bin"

# Package build: no rpath, libubox comes from the loader path (/lib on
# the target, the staged rootfs/lib in the deployment group).
cmake -S "$U" -B "$U/_bpkg" $CMBASE -DUSE_LIBUBOX=on -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_EXE_LINKER_FLAGS="-L$PFX/lib" >/dev/null
make -s -C "$U/_bpkg" -j"${JOBS:-2}" >/dev/null
cp -f "$U/_bpkg/usign" "$BUILD/usign.pkg"

# Coverage build (target-reached evidence only).
cmake -S "$U" -B "$U/_bcov" $CMBASE -DUSE_LIBUBOX=on -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_C_FLAGS="--coverage" \
  -DCMAKE_EXE_LINKER_FLAGS="$LDF --coverage" >/dev/null
make -s -C "$U/_bcov" -j"${JOBS:-2}" >/dev/null
cp -f "$U/_bcov/usign" "$BUILD/usign.cov"

# Sanitizer build (analyzer group); optional when clang is missing.
if command -v clang >/dev/null 2>&1; then
  ( cd "$U" && clang -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
      -DUSE_LIBUBOX -I"$PFX/include" main.c ed25519.c edsign.c f25519.c fprime.c \
      sha512.c $LDF -lubox -o "$BUILD/usign.asan" )
fi
echo "build-dut: OK -> $BUILD/usign.bin"
