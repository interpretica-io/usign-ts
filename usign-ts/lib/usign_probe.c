/** @file
 * @brief usign-ts probe runner
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "usign_probe"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_test_log.h"
#include "te_vector.h"

#include "usign_probe.h"

te_errno
usign_ts_agent(const char *role, te_string *ta)
{
    te_string   var = TE_STRING_INIT;
    char        list[4096] = { 0 };
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    te_string_append(&var, "TE_USIGN_TA_%s", role);
    name = getenv(var.ptr);
    te_string_free(&var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: TE_USIGN_TA_%s is not set", role, role);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;

    /* NUL-separated list */
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_string_append(ta, "%s", name);
            return 0;
        }
    }

    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

te_errno
usign_ts_factory(const char *ta, const char *name, rcf_rpc_server **rpcs,
                 tapi_job_factory_t **factory)
{
    te_errno rc;

    rc = rcf_rpc_server_create(ta, name, rpcs);
    if (rc != 0)
        return rc;
    rc = tapi_job_factory_rpc_create(*rpcs, factory);
    if (rc != 0)
    {
        (void)rcf_rpc_server_destroy(*rpcs);
        *rpcs = NULL;
    }
    return rc;
}

te_errno
usign_probe_run(const char *ta, const char *script_rel, const char *arg,
                int timeout_ms, te_string *out, int *exit_code)
{
    const char         *topdir = getenv("TE_USIGN_PROBE_DIR");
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

    if (topdir == NULL || *topdir == '\0')
        topdir = getenv("TS_TOPDIR");
    if (topdir == NULL)
        return TE_RC(TE_TAPI, TE_ENOENT);

    if (exit_code != NULL)
        *exit_code = -1;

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
                  .log_level = TE_LL_WARN, .filter_name = "probe stderr" }),
        };

        rc = usign_ts_factory(ta, "pco_usign_probe", &rpcs, &factory);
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
            /* The readable ".*" filter strips the newline; put it back so
             * keys can be anchored to line starts. */
            if (buf.data.ptr != NULL)
                te_string_append(out, "%s\n", buf.data.ptr);
        }

        rc = tapi_job_wait(job, timeout_ms, &status);
        if (rc == 0 && exit_code != NULL)
            *exit_code = (status.type == TAPI_JOB_STATUS_EXITED) ?
                         status.value : -1;

        RING("%s %s:\n%s", script_rel, arg != NULL ? arg : "",
             out->ptr != NULL ? out->ptr : "");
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

bool
usign_kv_get(const char *out, const char *key, te_string *val)
{
    const char *p = out;
    size_t      klen = strlen(key);

    while (p != NULL && *p != '\0')
    {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=')
        {
            const char *v = p + klen + 1;
            const char *e = strchr(v, '\n');

            te_string_append(val, "%.*s",
                             (int)(e != NULL ? (size_t)(e - v) : strlen(v)),
                             v);
            return true;
        }
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return false;
}

te_errno
usign_case_run(const char *script, const char *name,
               usign_case_status *status, te_string *verdict)
{
    te_string ta = TE_STRING_INIT;
    te_string out = TE_STRING_INIT;
    te_string result = TE_STRING_INIT;
    te_string v = TE_STRING_INIT;
    te_string detail = TE_STRING_INIT;
    te_string trace = TE_STRING_INIT;
    te_string trace_detail = TE_STRING_INIT;
    te_string target = TE_STRING_INIT;
    te_string target_detail = TE_STRING_INIT;
    int       exit_code = -1;
    te_errno  rc;

    *status = USIGN_CASE_FAIL;

    rc = usign_ts_agent(USIGN_ROLE_IUT, &ta);
    if (rc != 0)
        goto out;

    rc = usign_probe_run(ta.ptr, script, name, USIGN_PROBE_TIMEOUT_MS, &out,
                         &exit_code);
    if (rc != 0)
        goto out;

    if (!usign_kv_get(te_string_value(&out), "result", &result))
    {
        ERROR_ARTIFACT("probe %s %s exited %d without a result:\n%s", script,
                       name, exit_code, te_string_value(&out));
        te_string_append(verdict, "probe produced no result");
        rc = TE_RC(TE_TAPI, TE_EFAIL);
        goto out;
    }
    (void)usign_kv_get(out.ptr, "verdict", &v);
    (void)usign_kv_get(out.ptr, "detail", &detail);
    (void)usign_kv_get(out.ptr, "trace", &trace);
    (void)usign_kv_get(out.ptr, "trace_detail", &trace_detail);
    (void)usign_kv_get(out.ptr, "target", &target);
    (void)usign_kv_get(out.ptr, "target_detail", &target_detail);

    if (strcmp(te_string_value(&result), "pass") == 0)
    {
        *status = USIGN_CASE_PASS;
        TEST_ARTIFACT("%s", te_string_value(&detail));
    }
    else if (strcmp(te_string_value(&result), "skip") == 0)
    {
        *status = USIGN_CASE_SKIP;
        te_string_append(verdict, "%s", te_string_value(&v));
    }
    else
    {
        *status = USIGN_CASE_FAIL;
        ERROR_ARTIFACT("%s", te_string_value(&detail));
        te_string_append(verdict, "%s", te_string_value(&v));
    }

    /* Step 9: the trace is checked, not only stored. */
    if (strcmp(te_string_value(&trace), "clean") == 0 ||
        strcmp(te_string_value(&trace), "not-applicable") == 0)
    {
        TEST_ARTIFACT("strace %s: %s", te_string_value(&trace),
                      te_string_value(&trace_detail));
    }
    else if (strcmp(te_string_value(&trace), "not-assessed") == 0 ||
             trace.len == 0)
    {
        WARN_VERDICT("trace.not-assessed: strace");
        WARN_ARTIFACT("%s", te_string_value(&trace_detail));
    }
    else
    {
        ERROR_VERDICT("%s", te_string_value(&trace));
        ERROR_ARTIFACT("%s", te_string_value(&trace_detail));
        if (*status == USIGN_CASE_PASS)
        {
            *status = USIGN_CASE_FAIL;
            te_string_append(verdict, "%s", te_string_value(&trace));
        }
    }

    /* A case that did not execute its flagged lines tested nothing. */
    if (strcmp(te_string_value(&target), "reached") == 0 ||
        strcmp(te_string_value(&target), "not-applicable") == 0)
    {
        TEST_ARTIFACT("target %s: %s", te_string_value(&target),
                      te_string_value(&target_detail));
    }
    else if (strcmp(te_string_value(&target), "not-reached") == 0)
    {
        ERROR_ARTIFACT("%s", te_string_value(&target_detail));
        if (*status != USIGN_CASE_SKIP)
        {
            ERROR_VERDICT("trace.target-not-reached");
            if (*status == USIGN_CASE_PASS)
            {
                *status = USIGN_CASE_FAIL;
                te_string_append(verdict, "trace.target-not-reached");
            }
        }
    }
    else
    {
        WARN_VERDICT("trace.not-assessed: coverage");
        WARN_ARTIFACT("%s", te_string_value(&target_detail));
    }

out:
    te_string_free(&ta);
    te_string_free(&out);
    te_string_free(&result);
    te_string_free(&v);
    te_string_free(&detail);
    te_string_free(&trace);
    te_string_free(&trace_detail);
    te_string_free(&target);
    te_string_free(&target_detail);
    return rc;
}

bool
usign_issues_has(const tapi_kernel_issues *issues, const char *check,
                 const char *subject)
{
    const tapi_kernel_issue *it;

    TE_VEC_FOREACH(&issues->items, it)
    {
        if (strcmp(it->check, check) == 0 &&
            (subject == NULL ||
             (it->subject != NULL && strcmp(it->subject, subject) == 0)))
            return true;
    }
    return false;
}

bool
usign_issues_verdict(const tapi_kernel_issues *issues, te_string *verdict)
{
    const tapi_kernel_issue *it;

    TE_VEC_FOREACH(&issues->items, it)
    {
        ERROR_ARTIFACT("%s: %s: %s", it->check,
                       it->subject != NULL ? it->subject : "",
                       it->detail != NULL ? it->detail : "");
    }
    return tapi_kernel_issues_verdict(issues, verdict);
}
