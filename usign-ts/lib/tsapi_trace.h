/** @file
 * @brief Traced run of a program (decision D4)
 *
 * Step 9 requires every scenario traced. There is no tapi_strace, so the
 * one accepted script exception (decision D4) runs strace as a single
 * program through tapi_job, with an argv array and no shell. strace
 * writes the trace to its standard error; this helper captures it and
 * parses it in one place. A line it cannot classify as a trace line is a
 * test error, never an empty-result pass.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_TRACE_H__
#define __TSAPI_TRACE_H__

#include "te_errno.h"
#include "te_string.h"
#include "tapi_job.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Run a program under strace and check the trace.
 *
 * Runs @c strace @c -f @c -qq over @p target_argv through tapi_job. The
 * target's own exit code is returned in @p target_exit. The trace, from
 * strace's standard error, is parsed line by line; the call fails if any
 * non-empty line is not a trace line.
 *
 * @param[in]  factory      RPC job factory on the agent.
 * @param[in]  target_argv  NULL-terminated argv of the program to trace.
 * @param[in]  timeout_ms   Timeout, ms.
 * @param[out] target_exit  Exit code of the traced program.
 * @param[out] n_syscalls   Number of trace lines seen (may be NULL).
 *
 * @return Status code. TE_EBADMSG when a line is not a trace line.
 */
extern te_errno tsapi_trace_run(tapi_job_factory_t *factory,
                                const char **target_argv,
                                int timeout_ms,
                                int *target_exit,
                                size_t *n_syscalls);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_TRACE_H__ */
