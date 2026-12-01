/** @file
 * @brief TAPI for usign, the OpenWrt signify replacement
 *
 * usign's command line as an option structure: the test says what to
 * do (verify, sign, fingerprint, generate) and with which files, and the
 * TAPI builds the argument vector with tapi_job_opt binds and runs the
 * program on the agent with tapi_devtool_run. Optionally the run is
 * traced with strace into a file on the agent.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TAPI_USIGN_H__
#define __TAPI_USIGN_H__

#include "te_errno.h"
#include "tsapi_agent.h"

#ifdef __cplusplus
extern "C" {
#endif

/** usign command. */
typedef enum tapi_usign_cmd {
    TAPI_USIGN_VERIFY = 0,      /**< -V */
    TAPI_USIGN_SIGN,            /**< -S */
    TAPI_USIGN_FINGERPRINT,     /**< -F */
    TAPI_USIGN_GENERATE,        /**< -G */
} tapi_usign_cmd;

/** usign options; @c NULL strings are left out. */
typedef struct tapi_usign_opt {
    /** Command. */
    tapi_usign_cmd cmd;
    /** Comment for generated keys (-c). */
    const char *comment;
    /** Message file (-m), "-" for stdin. */
    const char *msg;
    /** Public key directory (-P). */
    const char *pubkey_dir;
    /** Public key file (-p). */
    const char *pubkey;
    /** Do not print the result, exit status only (-q). */
    bool quiet;
    /** Secret key file (-s). */
    const char *seckey;
    /** Signature file (-x). */
    const char *sig;
} tapi_usign_opt;

/** Default options: verify, nothing else set. */
extern const tapi_usign_opt tapi_usign_default_opt;

/** System calls a traced run records. */
#define TAPI_USIGN_TRACE_EVENTS \
    "trace=execve,open,openat,creat,connect,socket,setuid,setgid," \
    "setresuid,setresgid,setfsuid,setfsgid,chmod,fchmod,fchmodat"

/** How to trace a run. */
typedef struct tapi_usign_trace {
    /** strace program on the agent. */
    const char *strace;
    /** File on the agent the trace is written to. */
    const char *file;
} tapi_usign_trace;

/**
 * Build the argument vector of a usign run.
 *
 * @param[in]  usign    usign program on the agent.
 * @param[in]  opt      Options.
 * @param[out] args     Vector of @c char *, the program first; release
 *                      with te_vec_free().
 *
 * @return Status code.
 */
extern te_errno tapi_usign_args(const char *usign, const tapi_usign_opt *opt,
                                te_vec *args);

/**
 * Run usign on the agent and wait for it.
 *
 * @param[in]  ctx          Agent context.
 * @param[in]  usign        usign program on the agent.
 * @param[in]  opt          Options.
 * @param[in]  trace        Tracing, or @c NULL not to trace.
 * @param[in]  env          Environment, or @c NULL for the agent's.
 * @param[in]  workdir      Working directory.
 * @param[in]  timeout_ms   Timeout; a run still going is killed.
 * @param[out] res          Result.
 *
 * @return Status code; usign failing is not an error.
 */
extern te_errno tapi_usign_run(tsapi_ctx *ctx, const char *usign,
                               const tapi_usign_opt *opt,
                               const tapi_usign_trace *trace,
                               const char **env, const char *workdir,
                               int timeout_ms, tsapi_run_res *res);

/**
 * Run any program under strace on the agent and wait for it.
 *
 * @param[in]  ctx          Agent context.
 * @param[in]  name         Name for the log.
 * @param[in]  trace        Tracing (strace and output file).
 * @param[in]  argv         Traced program and arguments, @c NULL
 *                          terminated.
 * @param[in]  env          Environment, or @c NULL for the agent's.
 * @param[in]  workdir      Working directory.
 * @param[in]  timeout_ms   Timeout.
 * @param[out] res          Result.
 *
 * @return Status code.
 */
extern te_errno tapi_usign_traced(tsapi_ctx *ctx, const char *name,
                                  const tapi_usign_trace *trace,
                                  const char **argv, const char **env,
                                  const char *workdir, int timeout_ms,
                                  tsapi_run_res *res);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TAPI_USIGN_H__ */
