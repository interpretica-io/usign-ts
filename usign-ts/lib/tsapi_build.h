/** @file
 * @brief Shared build area and source fetch (decision D1)
 *
 * The deployment, parse-safety and sig-verify groups all build the pinned
 * usign sources on the IUT agent (localhost, D6). The pin, the build paths
 * and the build steps are defined once here so the groups cannot drift
 * apart. The source fetch (git, curl, tar), the cmake build of the DUT and
 * its dependencies, and one in-place edit of the DUT CMakeLists run one
 * program per step through tapi_job with an argv array and no shell; that is
 * deployment provisioning, which the hard rule exempts. The compile of the
 * suite's own consumer, checker and fuzz harness goes through tapi_cc
 * (tsf-devtool).
 *
 * usign is the OpenWrt ed25519 signify replacement that verifies package
 * feed signatures (the trust decision behind opkg). It is not a library: it
 * is a small program whose signature and public-key verification lives in a
 * handful of translation units (ed25519.c, edsign.c, f25519.c, fprime.c,
 * sha512.c) plus an in-tree base64 decoder (base64.c), with the command-line
 * driver and the verify glue in main.c.
 *
 * Two artifacts come from the one source tree:
 *  - usign.bin, the real executable, built with cmake the way the QSDK
 *    recipe builds it (-DUSE_LIBUBOX=on). Its only third-party dependency,
 *    libubox (which in turn needs json-c), is built static and linked by
 *    full archive path, so usign.bin carries no libubox.so.N runtime
 *    dependency (the pattern's static-dependency rule). The deployment group
 *    builds it and the traced smoke runs it. json-c is built static so the
 *    cmake configure of libubox finds it.
 *  - the suite's own consumer, checker and fuzz harness, compiled with
 *    tapi_cc directly from the DUT translation units (the in-tree base64
 *    decoder, no libubox), so the ed25519 verify and the signature/public-key
 *    parser are exercised and, for the fuzz target, instrumented under
 *    AddressSanitizer. decision D-parse records why the in-tree base64.c is
 *    the fuzzed decoder.
 *
 * The archive directory of a dependency is resolved at run time with
 * tapi_fs_stat (it may be lib or lib64), never hard-coded.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_BUILD_H__
#define __TSAPI_BUILD_H__

#include "te_errno.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Shared build area on the IUT agent. */
#define TSAPI_BUILD_ROOT    "/tmp/usign-ts-build"
#define TSAPI_BUILD_SRC     TSAPI_BUILD_ROOT "/src"
#define TSAPI_BUILD_OUT     TSAPI_BUILD_ROOT "/build"
#define TSAPI_BUILD_PREFIX  TSAPI_BUILD_ROOT "/prefix"

/* Source trees fetched into the build area. */
#define TSAPI_USIGN_SRC     TSAPI_BUILD_SRC "/usign"
#define TSAPI_LIBUBOX_SRC   TSAPI_BUILD_SRC "/libubox"
#define TSAPI_JSONC_SRC     TSAPI_BUILD_SRC "/json-c"

/* Pins (docs/inputs.md, README.md). QSDK win_qsdk.common.1.0.r50 ships usign
 * from package/system/usign at the revision below, built with
 * -DUSE_LIBUBOX=on. The dependencies are the libubox and json-c revisions the
 * old recipe pinned. Git pins are immutable commit SHAs; json-c is the
 * version-pinned upstream release tarball (immutable release asset). */
#define TSAPI_USIGN_URL     "https://git.openwrt.org/project/usign.git"
#define TSAPI_USIGN_SHA     "f1f65026a94137c91b5466b149ef3ea3f20091e9"
#define TSAPI_LIBUBOX_URL   "https://git.openwrt.org/project/libubox.git"
#define TSAPI_LIBUBOX_SHA   "49056d178f42da98048a5d4c23f83a6f6bc6dd80"
#define TSAPI_JSONC_VER     "0.18-20240915"
#define TSAPI_JSONC_URL \
    "https://github.com/json-c/json-c/archive/refs/tags/json-c-" \
    TSAPI_JSONC_VER ".tar.gz"

/* The real usign executable, built the QSDK way (deployment, smoke). */
#define TSAPI_USIGN_BIN     TSAPI_BUILD_OUT "/usign.bin"

/* The AddressSanitizer + libFuzzer target over the signature parser, built
 * from the DUT's in-tree base64 decoder. parse-safety builds and drives it. */
#define TSAPI_ASAN_TARGET   TSAPI_BUILD_OUT "/fuzz_sig"
/* The libFuzzer harness source, relative to TS_TOPDIR (the suite root). */
#define TSAPI_FUZZ_HARNESS_REL  "usign-ts/parse-safety/fuzz_sig.c"

/*
 * The DUT translation units the consumer and the checker compile in, so they
 * call usign's own ed25519 verify and signature/public-key parser from
 * source (base64.c is the in-tree decoder; no libubox, decision D-parse).
 * main.c is omitted: it holds the program's main().
 */
#define TSAPI_USIGN_CORE_SOURCES \
    TSAPI_USIGN_SRC "/edsign.c",  TSAPI_USIGN_SRC "/ed25519.c", \
    TSAPI_USIGN_SRC "/f25519.c",  TSAPI_USIGN_SRC "/fprime.c",  \
    TSAPI_USIGN_SRC "/sha512.c",  TSAPI_USIGN_SRC "/base64.c"
#define TSAPI_USIGN_CORE_N  6

/* The single DUT translation unit the fuzz target needs: the in-tree base64
 * decoder, the attacker-reachable entry of the signature-file parser. */
#define TSAPI_USIGN_BASE64_SRC  TSAPI_USIGN_SRC "/base64.c"

/**
 * Run one program with an argv array on the agent.
 *
 * @param[in]  factory  Job factory.
 * @param[in]  argv     NULL-terminated argv; argv[0] is the program.
 * @param[out] code     Exit code, or -1 if the program did not exit
 *                      normally (may be NULL).
 *
 * @return Status code of running the job, not of the program.
 */
extern te_errno tsapi_build_run_prog(tapi_job_factory_t *factory,
                                     const char **argv, int *code);

/**
 * Create the shared build area on the agent (idempotent).
 *
 * @param factory       Job factory.
 *
 * @return Status code. TE_ESHCMD when mkdir failed.
 */
extern te_errno tsapi_build_mkdirs(tapi_job_factory_t *factory);

/**
 * Fetch the pinned usign source (idempotent).
 *
 * A re-run finds the source already checked out and returns at once. The
 * fetch runs git as programs (init, remote add, fetch, checkout) through
 * tapi_job with argv arrays and no shell.
 *
 * @param[in] factory   Job factory on the agent.
 *
 * @return Status code. TE_ESHCMD when a step failed.
 */
extern te_errno tsapi_build_fetch_usign(tapi_job_factory_t *factory);

/**
 * Fetch the pinned libubox source and the json-c release tarball
 * (idempotent). Needed only to build the real usign.bin.
 *
 * @param[in] factory   Job factory on the agent.
 *
 * @return Status code. TE_ESHCMD when a step failed.
 */
extern te_errno tsapi_build_fetch_deps(tapi_job_factory_t *factory);

/**
 * Build the real usign.bin the QSDK way (idempotent).
 *
 * Fetches usign and its dependencies, builds json-c and libubox static with
 * cmake, edits the DUT CMakeLists in place to drop -Werror and to put the
 * libubox static archive (by full path) into the LIBS variable that
 * target_link_libraries places after the objects, and builds usign with
 * -DUSE_LIBUBOX=on. A re-run finds usign.bin and returns at once.
 *
 * @param[in] factory   Job factory on the agent.
 *
 * @return Status code. TE_ESHCMD when a build step failed.
 */
extern te_errno tsapi_build_usign_bin(tapi_job_factory_t *factory);

/**
 * Resolve the full path of one static archive under the shared prefix.
 *
 * cmake installs archives under @c <prefix>/lib or @c <prefix>/lib64, so this
 * stats the candidates with tapi_fs_stat (tsf-fs) and appends the first
 * regular file it finds to @p out. The caller links the archive by that path.
 *
 * @param[in]  factory  Job factory on the agent.
 * @param[in]  name     Library name without lib prefix or suffix, e.g. "ubox".
 * @param[out] out      String to append the archive path to.
 *
 * @return Status code. TE_ENOENT when no candidate archive exists.
 */
extern te_errno tsapi_build_prefix_archive(tapi_job_factory_t *factory,
                                           const char *name, te_string *out);

/**
 * Build the AddressSanitizer + libFuzzer target over the signature parser.
 *
 * Fetches the usign source and compiles @p harness_src together with the DUT's
 * in-tree base64 decoder under @c -fsanitize=fuzzer,address with clang.
 *
 * @param[in] factory      Job factory.
 * @param[in] harness_src  Absolute path of the libFuzzer harness on the agent
 *                         (reachable through TS_TOPDIR on localhost).
 * @param[in] out          Output path of the target on the agent.
 *
 * @return Status code. TE_ESHCMD when the build failed.
 */
extern te_errno tsapi_build_asan_target(tapi_job_factory_t *factory,
                                        const char *harness_src,
                                        const char *out);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_BUILD_H__ */
