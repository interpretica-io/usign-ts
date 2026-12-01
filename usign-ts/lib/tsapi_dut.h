/** @file
 * @brief usign-ts: the DUT on the agent
 *
 * The DUT is usign at the QSDK pin with libubox, fetched by commit and
 * compiled on the IUT agent with tapi_cc, the way usign's and libubox's
 * CMakeLists compile them (-std=gnu99, -DUSE_LIBUBOX, usign -O2, libubox
 * -Os, libubox shared). Variants:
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

/** usign commit QSDK win_qsdk.common.1.0.r50 (and OpenWrt 21.02) ship. */
#define TSAPI_USIGN_SHA     "f1f65026a94137c91b5466b149ef3ea3f20091e9"
/** libubox commit of the same QSDK release. */
#define TSAPI_LIBUBOX_SHA   "49056d178f42da98048a5d4c23f83a6f6bc6dd80"

/** Where the DUT and its variants are on the agent. */
typedef struct tsapi_dut {
    te_string src;          /**< sources root (src/usign, src/libubox) */
    te_string usign_src;    /**< src/usign */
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
    { .src = TE_STRING_INIT, .usign_src = TE_STRING_INIT,              \
      .lib = TE_STRING_INIT, .libubox = TE_STRING_INIT,                \
      .bin = TE_STRING_INIT, .pkg = TE_STRING_INIT,                    \
      .cov = TE_STRING_INIT, .cov_dir = TE_STRING_INIT,                \
      .asan = TE_STRING_INIT, .fuzz = TE_STRING_INIT }

/**
 * Fill the paths of the DUT on the agent.
 *
 * @param ctx           Agent context.
 * @param dut           Paths, #TSAPI_DUT_INIT initialized.
 */
extern void tsapi_dut_paths(tsapi_ctx *ctx, tsapi_dut *dut);

/**
 * Fetch the pinned sources and build every variant that is missing.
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
 * Check that every target line was executed by the coverage build since
 * the last tsapi_cov_reset() (gcov on the agent).
 *
 * @param[in]  ctx      Agent context.
 * @param[in]  dut      Paths.
 * @param[in]  targets  "file.c:line" strings, @c NULL terminated.
 * @param[out] reached  Every line ran.
 * @param[out] detail   "file:line=count" of every target.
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
