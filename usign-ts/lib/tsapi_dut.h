/** @file
 * @brief usign-ts: the DUT on the agent
 *
 * The DUT is upstream usign (the master branch, fetched on every run;
 * the QSDK and OpenWrt 21.02 pin f1f65026 differs from it only in
 * CMakeLists) with libubox at a fixed commit, compiled on the IUT agent
 * with tapi_cc the way their CMakeLists compile them (-std=gnu99,
 * -DUSE_LIBUBOX, usign -O2, libubox -Os, libubox shared).
 *
 * With TE_USIGN_PATCHES set (a directory of the suite tree) the patches
 * in it are applied on top with git am: the "fixes" mode, which runs the
 * same tests against fixed usign. Builds go into a directory named after
 * the usign revision, so a new commit is built and an old one reused.
 * Variants:
 *
 * | Path | What |
 * |---|---|
 * | bin  | the release build every verdict is taken on (rpath to lib) |
 * | pkg  | the same without an rpath, as the ipk ships it |
 * | cov  | --coverage build, object files in cov_dir (target reached) |
 * | asan | clang ASan+UBSan build (analyzer group) |
 * | fuzz | libFuzzer harness over the parsers and verify (analyzer) |
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_DUT_H__
#define __TSAPI_DUT_H__

#include "te_errno.h"
#include "te_string.h"
#include "tsapi_agent.h"

#ifdef __cplusplus
extern "C" {
#endif

/** usign revision under test: upstream master. */
#define TSAPI_USIGN_REF     "master"
/** usign commit QSDK win_qsdk.common.1.0.r50 (and OpenWrt 21.02) ship. */
#define TSAPI_USIGN_QSDK_SHA "f1f65026a94137c91b5466b149ef3ea3f20091e9"
/** libubox commit of the QSDK release (a dependency, kept fixed). */
#define TSAPI_LIBUBOX_SHA   "49056d178f42da98048a5d4c23f83a6f6bc6dd80"

/** Where the DUT and its variants are on the agent. */
typedef struct tsapi_dut {
    const char *mode;       /**< "upstream" or "fixes" */
    te_string patches;      /**< patch directory in "fixes" mode */
    te_string rev;          /**< usign revision (HEAD) under test */
    te_string out;          /**< build directory of that revision */
    te_string src;          /**< sources root (src/libubox) */
    te_string usign_src;    /**< src-<mode>/usign */
    te_string lib;          /**< directory of libubox.so */
    te_string libubox;      /**< lib/libubox.so */
    te_string bin;          /**< release usign */
    te_string pkg;          /**< usign without rpath */
    te_string cov;          /**< coverage usign */
    te_string cov_dir;      /**< its object files and .gcda */
    te_string asan;         /**< ASan+UBSan usign */
    te_string fuzz;         /**< libFuzzer harness */
} tsapi_dut;

/** Static initializer for #tsapi_dut. */
#define TSAPI_DUT_INIT \
    { .patches = TE_STRING_INIT, .rev = TE_STRING_INIT,                \
      .out = TE_STRING_INIT,                                           \
      .src = TE_STRING_INIT, .usign_src = TE_STRING_INIT,              \
      .lib = TE_STRING_INIT, .libubox = TE_STRING_INIT,                \
      .bin = TE_STRING_INIT, .pkg = TE_STRING_INIT,                    \
      .cov = TE_STRING_INIT, .cov_dir = TE_STRING_INIT,                \
      .asan = TE_STRING_INIT, .fuzz = TE_STRING_INIT }

/**
 * Fill the paths of the DUT on the agent, for the revision checked out.
 *
 * @param ctx           Agent context.
 * @param dut           Paths, #TSAPI_DUT_INIT initialized.
 *
 * @return Status code.
 */
extern te_errno tsapi_dut_paths(tsapi_ctx *ctx, tsapi_dut *dut);

/**
 * Fetch usign (and apply the patches in "fixes" mode) and libubox, and
 * build every variant of that revision that is missing.
 * The ASan and fuzzing variants need clang and are skipped without it.
 *
 * @param ctx           Agent context.
 * @param dut           Paths (filled).
 *
 * @return Status code.
 */
extern te_errno tsapi_dut_build(tsapi_ctx *ctx, tsapi_dut *dut);

/**
 * Release the paths.
 *
 * @param dut           Paths.
 */
extern void tsapi_dut_free(tsapi_dut *dut);

/**
 * Forget the coverage of earlier runs (remove the .gcda files).
 *
 * @param ctx           Agent context.
 * @param dut           Paths.
 */
extern void tsapi_cov_reset(tsapi_ctx *ctx, const tsapi_dut *dut);

/**
 * Check that every target function was called by the coverage build
 * since the last tsapi_cov_reset() (gcov -b on the agent). Functions,
 * not line numbers, so the targets hold across revisions and patches.
 *
 * @param[in]  ctx      Agent context.
 * @param[in]  dut      Paths.
 * @param[in]  targets  "file.c:function" strings, @c NULL terminated.
 * @param[out] reached  Every function was called.
 * @param[out] detail   "file:function()=calls" of every target.
 *
 * @return Status code; @c TE_ENOENT when gcov is not on the agent.
 */
extern te_errno tsapi_cov_check(tsapi_ctx *ctx, const tsapi_dut *dut,
                                const char * const *targets, bool *reached,
                                te_string *detail);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_DUT_H__ */
