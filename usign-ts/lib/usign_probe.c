/** @file
 * @brief usign-ts probe runner
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#include "te_config.h"

#include <stdlib.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_job_factory_rpc.h"

#include "usign_probe.h"

te_errno
usign_probe_first_ta(te_string *ta)
{
    char     list[1024] = { 0 };
    size_t   len = sizeof(list);
    te_errno rc;

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    if (list[0] == '\0')
        return TE_RC(TE_TAPI, TE_ENOENT);

    /* rcf_get_ta_list returns a NUL-separated list; take the first name. */
    te_string_append(ta, "%s", list);
    return 0;
}

te_errno
usign_probe_run(const char *ta, const char *script_rel, const char *arg,
                  int timeout_ms, te_string *out, int *exit_code)
{
    const char         *topdir = getenv("TS_TOPDIR");
    te_string           script = TE_STRING_INIT;
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out_prim = NULL;
    tapi_job_channel_t *out_ch = NULL;
    tapi_job_channel_t *err_ch = NULL;
    tapi_job_status_t   status = { .type = TAPI_JOB_STATUS_UNKNOWN };
    tapi_job_buffer_t   buf = TAPI_JOB_BUFFER_INIT;
    te_errno            rc;

    if (topdir == NULL)
        return TE_RC(TE_TAPI, TE_ENOENT);

    te_string_append(&script, "%s/%s", topdir, script_rel);

    {
        const char *argv[] = { "bash", script.ptr, arg, NULL };
        tapi_job_simple_desc_t desc = {
            .program = "bash",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out_prim,
            .stderr_loc = &err_ch,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                { .use_stdout = true, .readable = true, .re = ".*",
                  .extract = 0, .filter_var = &out_ch },
                { .use_stderr = true, .readable = false,
                  .log_level = TE_LL_WARN, .filter_name = "sig-audit stderr" }),
        };

        rc = rcf_rpc_server_create(ta, "pco_cert_audit", &rpcs);
        if (rc != 0)
            goto out;
        rc = tapi_job_factory_rpc_create(rpcs, &factory);
        if (rc != 0)
            goto out;
        rc = tapi_job_simple_create(factory, &desc);
        if (rc != 0)
            goto out;
        rc = tapi_job_start(job);
        if (rc != 0)
            goto out;

        while (true)
        {
            te_string_reset(&buf.data);
            if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(out_ch), timeout_ms,
                                 &buf) != 0)
                break;
            if (buf.eos)
                break;
            /* Readable ".*" filter strips the newline; re-add it so the
             * key=value parser can anchor keys to line starts. */
            if (buf.data.ptr != NULL)
                te_string_append(out, "%s\n", buf.data.ptr);
        }

        rc = tapi_job_wait(job, timeout_ms, &status);
        if (rc == 0 && exit_code != NULL)
            *exit_code = (status.type == TAPI_JOB_STATUS_EXITED) ?
                         status.value : -1;

        RING("%s %s:\n%s", script_rel, arg, out->ptr != NULL ? out->ptr : "");
    }

out:
    te_string_free(&buf.data);
    te_string_free(&script);
    if (job != NULL)
        (void)tapi_job_destroy(job, timeout_ms);
    if (factory != NULL)
        tapi_job_factory_destroy(factory);
    if (rpcs != NULL)
        (void)rcf_rpc_server_destroy(rpcs);
    return rc;
}
