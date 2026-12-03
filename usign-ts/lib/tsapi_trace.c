/** @file
 * @brief Traced run of a program (decision D4)
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#include "te_config.h"

#include <ctype.h>
#include <string.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "logger_api.h"
#include "tapi_job.h"

#include "tsapi_trace.h"

/* strace's own argv prefix: follow children, no attach/detach noise. */
#define TSAPI_TRACE_PREFIX_N  3
static const char *const tsapi_trace_prefix[TSAPI_TRACE_PREFIX_N] = {
    "strace", "-f", "-qq",
};

/*
 * A strace stderr line is one of:
 *  - a syscall line, optionally prefixed with "[pid NNN] ", starting with
 *    a lowercase letter or underscore and containing '(';
 *  - a signal line "--- SIG...", or an exit line "+++ exited ...";
 *  - one of strace's own notices, which start with "strace:".
 * Anything else is not a trace line, and the caller fails.
 */
static bool
tsapi_trace_line_ok(const char *line)
{
    const char *p = line;

    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0')
        return true;                        /* blank line */
    if (strncmp(p, "strace:", 7) == 0)
        return true;
    if (p[0] == '+' || p[0] == '-')
        return true;                        /* +++ exited / --- SIG */
    if (p[0] == '[')                         /* [pid NNN] ... */
        p = strstr(p, "] ") != NULL ? strstr(p, "] ") + 2 : p;
    if (!(isalpha((unsigned char)*p) || *p == '_'))
        return false;
    return strchr(p, '(') != NULL;          /* syscall(args...) */
}

te_errno
tsapi_trace_run(tapi_job_factory_t *factory, const char **target_argv,
                int timeout_ms, int *target_exit, size_t *n_syscalls)
{
    te_vec             argv = TE_VEC_INIT(const char *);
    tapi_job_t        *job = NULL;
    tapi_job_channel_t *out_prim = NULL;
    tapi_job_channel_t *err_prim = NULL;
    tapi_job_channel_t *err_ch = NULL;
    tapi_job_status_t   status = { .type = TAPI_JOB_STATUS_UNKNOWN };
    tapi_job_buffer_t   buf = TAPI_JOB_BUFFER_INIT;
    te_string           trace = TE_STRING_INIT;
    te_errno            rc;
    size_t              i;
    size_t              lines = 0;
    const char         *nul = NULL;

    if (n_syscalls != NULL)
        *n_syscalls = 0;

    for (i = 0; i < TSAPI_TRACE_PREFIX_N; i++)
        TE_VEC_APPEND(&argv, tsapi_trace_prefix[i]);
    for (i = 0; target_argv[i] != NULL; i++)
        TE_VEC_APPEND(&argv, target_argv[i]);
    TE_VEC_APPEND(&argv, nul);

    {
        tapi_job_simple_desc_t desc = {
            .program = "strace",
            .argv = (const char **)argv.data.ptr,
            .job_loc = &job,
            .stdout_loc = &out_prim,
            .stderr_loc = &err_prim,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                { .use_stderr = true, .readable = true, .re = ".*",
                  .extract = 0, .filter_var = &err_ch }),
        };

        rc = tapi_job_simple_create(factory, &desc);
        if (rc != 0)
            goto out;
        rc = tapi_job_start(job);
        if (rc != 0)
            goto out;

        while (true)
        {
            te_string_reset(&buf.data);
            if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(err_ch), timeout_ms,
                                 &buf) != 0)
                break;
            if (buf.eos)
                break;
            if (buf.data.ptr != NULL)
                te_string_append(&trace, "%s\n", buf.data.ptr);
        }

        rc = tapi_job_wait(job, timeout_ms, &status);
        if (rc != 0)
            goto out;
    }

    /* Parse the trace: every non-blank line must be a trace line. */
    if (trace.ptr != NULL)
    {
        char *save = NULL;
        char *copy = strdup(trace.ptr);
        char *line;

        if (copy == NULL)
        {
            rc = TE_RC(TE_TAPI, TE_ENOMEM);
            goto out;
        }
        for (line = strtok_r(copy, "\n", &save); line != NULL;
             line = strtok_r(NULL, "\n", &save))
        {
            if (!tsapi_trace_line_ok(line))
            {
                ERROR("trace line not understood: %s", line);
                free(copy);
                rc = TE_RC(TE_TAPI, TE_EBADMSG);
                goto out;
            }
            lines++;
        }
        free(copy);
    }

    if (n_syscalls != NULL)
        *n_syscalls = lines;
    if (target_exit != NULL)
        *target_exit = (status.type == TAPI_JOB_STATUS_EXITED) ?
                       status.value : -1;
    rc = 0;

out:
    te_string_free(&buf.data);
    te_string_free(&trace);
    te_vec_free(&argv);
    if (job != NULL)
        (void)tapi_job_destroy(job, timeout_ms);
    return rc;
}
