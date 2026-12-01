#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# Build the usign DUT from the QSDK pin, plus libubox, as QSDK builds it with
# -DUSE_LIBUBOX=on. QSDK win_qsdk.common.1.0.r50, package/system/usign @
# f1f65026. Produces build/usign.bin.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
TOP="$(cd "${HERE}/.." && pwd -P)"
BUILD="${TOP}/build"; PFX="${BUILD}/prefix"; SRC="${BUILD}/src"
mkdir -p "$PFX" "$SRC"
export PKG_CONFIG_PATH="$PFX/lib/pkgconfig"
CMBASE="-DCMAKE_INSTALL_PREFIX=$PFX -DCMAKE_PREFIX_PATH=$PFX -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_BUILD_TYPE=Release"
PG="https://git.openwrt.org/project"
clone(){ local url="$1" sha="$2" d="$SRC/$3"
  if [ ! -d "$d/.git" ]; then git init -q "$d"; git -C "$d" remote add origin "$url"; fi
  git -C "$d" fetch -q --depth 1 origin "$sha"; git -C "$d" checkout -q FETCH_HEAD; }

# libubox (usign links it under -DUSE_LIBUBOX=on; needs json-c)
if [ ! -e "$PFX/lib/libjson-c.so" ] && [ ! -e "$PFX/lib/libjson-c.a" ]; then
  JC="$SRC/json-c"
  if [ ! -f "$JC/CMakeLists.txt" ]; then
    curl -fsSL -o "$SRC/jsonc.tgz" "https://github.com/json-c/json-c/archive/refs/tags/json-c-0.18-20240915.tar.gz"
    mkdir -p "$JC"; tar -xzf "$SRC/jsonc.tgz" -C "$JC" --strip-components=1
  fi
  cmake -S "$JC" -B "$JC/_b" $CMBASE -DBUILD_TESTING=OFF >/dev/null
  make -s -C "$JC/_b" -j"${JOBS:-2}" install >/dev/null
fi
clone "$PG/libubox.git" 49056d178f42da98048a5d4c23f83a6f6bc6dd80 libubox
cmake -S "$SRC/libubox" -B "$SRC/libubox/_b" $CMBASE -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF >/dev/null
make -s -C "$SRC/libubox/_b" -j"${JOBS:-2}" install >/dev/null

# usign (QSDK pin). Drop -Werror so a 2020 tree builds on a modern toolchain.
clone "$PG/usign.git" f1f65026a94137c91b5466b149ef3ea3f20091e9 usign
U="$SRC/usign"
sed -i 's/-Werror//' "$U/CMakeLists.txt"
# usign's CMakeLists links a bare -lubox without a search path; point the
# linker at our prefix (and rpath it so the DUT runs in place).
cmake -S "$U" -B "$U/_b" $CMBASE -DUSE_LIBUBOX=on \
  -DCMAKE_EXE_LINKER_FLAGS="-L$PFX/lib -Wl,-rpath,$PFX/lib" >/dev/null
make -s -C "$U/_b" -j"${JOBS:-2}" >/dev/null
cp -f "$U/_b/usign" "$BUILD/usign.bin"
echo "build-dut: OK -> $BUILD/usign.bin"
