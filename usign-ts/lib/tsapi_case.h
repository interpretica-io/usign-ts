/** @file
 * @brief usign-ts: one case of a test, run and judged the same way
 *
 * A case is a C function that sets up its files on the agent, proves a
 * known-good control, runs usign through the TAPI and says pass, fail
 * (with a stable verdict) or skip. The driver runs it twice:
 *
 * 1. with the release usign under strace, and checks every trace
 *    (tsapi_trace: trace.* findings);
 * 2. with the coverage build, and checks that the case's target lines
 *    ran (trace.target-not-reached otherwise).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_CASE_H__
#define __TSAPI_CASE_H__

#include "te_errno.h"
#include "te_string.h"
#include "te_vector.h"
#include "tsapi_agent.h"
#include "tsapi_dut.h"
#include "tsapi_sigfile.h"
#include "tapi_usign.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Outcome of a case. */
typedef enum tsapi_case_status {
    TSAPI_CASE_PASS,    /**< usign behaved as the requirement says */
    TSAPI_CASE_FAIL,    /**< it did not, or trace/coverage disagreed */
    TSAPI_CASE_SKIP,    /**< it could not be run here */
} tsapi_case_status;

/** One run of a case. */
typedef struct tsapi_case {
    /** Agent. */
    tsapi_ctx *ctx;
    /** DUT paths. */
    const tsapi_dut *dut;
    /** usign of this run (release or coverage build). */
    const char *usign;
    /** strace program, or @c NULL when this run is not traced. */
    const char *strace;
    /** Working directory on the agent. */
    te_string wd;
    /** Trace files written. */
    te_vec traces;
    /** Strings handed out by tsapi_case_path(). */
    te_vec paths;
    /** Programs a trace may execute besides usign (NULL terminated). */
    const char **exec_allow;
    /** Paths a trace may write besides the working directory. */
    const char **write_allow;
    /** Timeout of one usign run, ms (0: TSAPI_RUN_TIMEOUT_MS). */
    int timeout_ms;
    /** Secret key text that must not appear on a command line. */
    te_string secret;
    /** Outcome. */
    tsapi_case_status status;
    /** Stable verdict of a failure or a skip. */
    te_string verdict;
    /** Run-specific evidence. */
    te_string detail;
    /** Target evidence a case gives itself ("reached"...), if any. */
    te_string target;
    /** Its detail. */
    te_string target_detail;
} tsapi_case;

/** A case function. */
typedef te_errno (*tsapi_case_fn)(tsapi_case *c);

/** A case of a test. */
typedef struct tsapi_case_def {
    /** Name, the value of the case_name parameter. */
    const char *name;
    /** Function. */
    tsapi_case_fn fn;
    /** "file.c:function" functions the case must call, NULL terminated. */
    const char *targets[6];
} tsapi_case_def;

/**
 * Run the case @p name of @p defs and judge it.
 *
 * @param[in]  defs     Cases, terminated by an entry with @c NULL name.
 * @param[in]  name     Case to run.
 * @param[out] status   Outcome.
 * @param[out] verdict  Stable verdict text for a failure or skip.
 *
 * @return Status code; an error means the case could not be run.
 */
extern te_errno tsapi_case_main(const tsapi_case_def *defs, const char *name,
                                tsapi_case_status *status, te_string *verdict);

/** Path of @p name in the case's working directory (owned by @p c). */
extern const char *tsapi_case_path(tsapi_case *c, const char *name);

/** Run usign in the working directory, traced when the run is. */
extern te_errno tsapi_case_usign(tsapi_case *c, const tapi_usign_opt *opt,
                                 tsapi_run_res *res);

/** Run a program in the working directory, traced when the run is. */
extern te_errno tsapi_case_run(tsapi_case *c, const char *name,
                               const char **argv, const char **env,
                               int timeout_ms, tsapi_run_res *res);

/**
 * Verify: @p accepted is set when usign exits 0. Any of @p pubkey and
 * @p pubkey_dir may be @c NULL.
 */
extern te_errno tsapi_case_verify(tsapi_case *c, const char *msg,
                                  const char *pubkey, const char *pubkey_dir,
                                  const char *sig, bool *accepted);

/**
 * The fixture of most cases: "Packages" (a feed index), the key pair
 * "sk"/"pk", "Packages.sig", and an unrelated key pair "sk2"/"pk2".
 */
extern te_errno tsapi_case_fixture(tsapi_case *c);

/** The known-good control: the genuine triple must verify. */
extern te_errno tsapi_case_control(tsapi_case *c);

/** Read and parse a signify file of the working directory. */
extern te_errno tsapi_case_sigfile(tsapi_case *c, const char *name,
                                   tsapi_sigfile *file);

/** Write a signify file into the working directory. */
extern te_errno tsapi_case_put_sigfile(tsapi_case *c, const char *name,
                                       const tsapi_sigfile *file);

/** @name Outcome of a case. */
/**@{*/
extern void tsapi_case_pass(tsapi_case *c, const char *fmt, ...)
    TE_LIKE_PRINTF(2, 3);
extern void tsapi_case_fail(tsapi_case *c, const char *verdict,
                            const char *fmt, ...)
    TE_LIKE_PRINTF(3, 4);
extern void tsapi_case_skip(tsapi_case *c, const char *reason);
/**@}*/

/** strace on the agent, or @c NULL. */
extern const char *tsapi_strace(tsapi_ctx *ctx);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_CASE_H__ */
