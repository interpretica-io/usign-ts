/** @file
 * @brief usign-ts: one case of a test, run and judged the same way
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "tsapi_case"

#include "te_config.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "te_defs.h"
#include "te_string.h"
#include "te_vector.h"
#include "logger_api.h"
#include "tapi_test_log.h"
#include "tapi_cybersec.h"

#include "tsapi_case.h"
#include "tsapi_trace.h"

const char *
tsapi_strace(tsapi_ctx *ctx)
{
    static const char *c[] = { "/usr/bin/strace", "/bin/strace",
                               "/usr/local/bin/strace", NULL };

    return tsapi_which(ctx, c);
}

const char *
tsapi_case_path(tsapi_case *c, const char *name)
{
    te_string p = TE_STRING_INIT;

    te_string_append(&p, "%s/%s", c->wd.ptr, name);
    TE_VEC_APPEND_RVALUE(&c->paths, char *, p.ptr);
    return p.ptr;
}

te_errno
tsapi_case_run(tsapi_case *c, const char *name, const char **argv,
               const char **env, int timeout_ms, tsapi_run_res *res)
{
    if (c->strace != NULL)
    {
        te_string        f = TE_STRING_INIT;
        tapi_usign_trace t = { .strace = c->strace };

        te_string_append(&f, "%s/trace.%zu", c->wd.ptr,
                         te_vec_size(&c->traces));
        TE_VEC_APPEND_RVALUE(&c->traces, char *, f.ptr);
        t.file = f.ptr;
        return tapi_usign_traced(c->ctx, name, &t, argv, env, c->wd.ptr,
                                 timeout_ms, res);
    }
    return tsapi_run(c->ctx, name, argv, env, c->wd.ptr, timeout_ms, res);
}

te_errno
tsapi_case_usign(tsapi_case *c, const tapi_usign_opt *opt,
                 tsapi_run_res *res)
{
    te_vec      args = TE_VEC_INIT_AUTOPTR(char *);
    te_vec      argv = TE_VEC_INIT(const char *);
    char      **a;
    const char *nul = NULL;
    te_errno    rc;

    rc = tapi_usign_args(c->usign, opt, &args);
    if (rc != 0)
        return rc;
    TE_VEC_FOREACH(&args, a)
    {
        if (*a != NULL)
            TE_VEC_APPEND(&argv, *a);
    }
    TE_VEC_APPEND(&argv, nul);
    rc = tsapi_case_run(c, "usign", (const char **)argv.data.ptr, NULL,
                        c->timeout_ms > 0 ? c->timeout_ms :
                                            TSAPI_RUN_TIMEOUT_MS, res);
    te_vec_free(&argv);
    te_vec_free(&args);
    return rc;
}

te_errno
tsapi_case_verify(tsapi_case *c, const char *msg, const char *pubkey,
                  const char *pubkey_dir, const char *sig, bool *accepted)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    te_errno       rc;

    opt.cmd = TAPI_USIGN_VERIFY;
    opt.quiet = true;
    opt.msg = msg;
    opt.pubkey = pubkey;
    opt.pubkey_dir = pubkey_dir;
    opt.sig = sig;
    rc = tsapi_case_usign(c, &opt, &res);
    *accepted = (rc == 0 && res.exited && res.status == 0);
    tsapi_run_res_free(&res);
    return rc;
}

/** Run usign and require exit 0. */
static te_errno
usign_ok(tsapi_case *c, const tapi_usign_opt *opt, const char *what)
{
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    te_errno      rc;

    rc = tsapi_case_usign(c, opt, &res);
    if (rc == 0 && !(res.exited && res.status == 0))
    {
        ERROR("Fixture: %s failed: %s", what, te_string_value(&res.err));
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    tsapi_run_res_free(&res);
    return rc;
}

te_errno
tsapi_case_fixture(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    te_string      sk = TE_STRING_INIT;
    te_errno       rc;

    rc = tsapi_write(c->ctx, tsapi_case_path(c, "Packages"),
                     "Package: libc\nVersion: 1.2.3\nSHA256sum: deadbeef\n");
    if (rc != 0)
        return rc;

    opt.cmd = TAPI_USIGN_GENERATE;
    opt.seckey = tsapi_case_path(c, "sk");
    opt.pubkey = tsapi_case_path(c, "pk");
    opt.comment = "usign-ts key";
    if ((rc = usign_ok(c, &opt, "keygen")) != 0)
        return rc;

    opt = tapi_usign_default_opt;
    opt.cmd = TAPI_USIGN_SIGN;
    opt.msg = tsapi_case_path(c, "Packages");
    opt.seckey = tsapi_case_path(c, "sk");
    opt.sig = tsapi_case_path(c, "Packages.sig");
    if ((rc = usign_ok(c, &opt, "sign")) != 0)
        return rc;

    opt = tapi_usign_default_opt;
    opt.cmd = TAPI_USIGN_GENERATE;
    opt.seckey = tsapi_case_path(c, "sk2");
    opt.pubkey = tsapi_case_path(c, "pk2");
    opt.comment = "rogue key";
    if ((rc = usign_ok(c, &opt, "rogue keygen")) != 0)
        return rc;

    /* The secret key's base64 must never be on a command line. */
    if (tsapi_read(c->ctx, tsapi_case_path(c, "sk"), &sk) == 0)
    {
        const char *nl = strchr(te_string_value(&sk), '\n');

        if (nl != NULL)
            te_string_append(&c->secret, "%.40s", nl + 1);
    }
    te_string_free(&sk);
    return 0;
}

te_errno
tsapi_case_control(tsapi_case *c)
{
    bool     ok = false;
    te_errno rc;

    rc = tsapi_case_verify(c, tsapi_case_path(c, "Packages"),
                           tsapi_case_path(c, "pk"), NULL,
                           tsapi_case_path(c, "Packages.sig"), &ok);
    if (rc == 0 && !ok)
    {
        ERROR("Known-good control: the genuine signature was not accepted");
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    return rc;
}

te_errno
tsapi_case_sigfile(tsapi_case *c, const char *name, tsapi_sigfile *file)
{
    te_string text = TE_STRING_INIT;
    te_errno  rc;

    rc = tsapi_read(c->ctx, tsapi_case_path(c, name), &text);
    if (rc == 0)
        rc = tsapi_sigfile_parse(te_string_value(&text), file);
    te_string_free(&text);
    return rc;
}

te_errno
tsapi_case_put_sigfile(tsapi_case *c, const char *name,
                       const tsapi_sigfile *file)
{
    te_string text = TE_STRING_INIT;
    te_errno  rc;

    tsapi_sigfile_format(file, &text);
    rc = tsapi_write(c->ctx, tsapi_case_path(c, name), text.ptr);
    te_string_free(&text);
    return rc;
}

void
tsapi_case_pass(tsapi_case *c, const char *fmt, ...)
{
    va_list ap;

    c->status = TSAPI_CASE_PASS;
    te_string_reset(&c->detail);
    va_start(ap, fmt);
    te_string_append_va(&c->detail, fmt, ap);
    va_end(ap);
}

void
tsapi_case_fail(tsapi_case *c, const char *verdict, const char *fmt, ...)
{
    va_list ap;

    c->status = TSAPI_CASE_FAIL;
    te_string_reset(&c->verdict);
    te_string_append(&c->verdict, "%s", verdict);
    te_string_reset(&c->detail);
    va_start(ap, fmt);
    te_string_append_va(&c->detail, fmt, ap);
    va_end(ap);
}

void
tsapi_case_skip(tsapi_case *c, const char *reason)
{
    c->status = TSAPI_CASE_SKIP;
    te_string_reset(&c->verdict);
    te_string_append(&c->verdict, "%s", reason);
}

static void
case_init(tsapi_case *c, tsapi_ctx *ctx, const tsapi_dut *dut,
          const char *usign, const char *strace)
{
    memset(c, 0, sizeof(*c));
    c->ctx = ctx;
    c->dut = dut;
    c->usign = usign;
    c->strace = strace;
    c->wd = (te_string)TE_STRING_INIT;
    c->traces = (te_vec)TE_VEC_INIT_AUTOPTR(char *);
    c->paths = (te_vec)TE_VEC_INIT_AUTOPTR(char *);
    c->secret = (te_string)TE_STRING_INIT;
    c->verdict = (te_string)TE_STRING_INIT;
    c->detail = (te_string)TE_STRING_INIT;
    c->target = (te_string)TE_STRING_INIT;
    c->target_detail = (te_string)TE_STRING_INIT;
    c->status = TSAPI_CASE_FAIL;
}

static void
case_fini(tsapi_case *c)
{
    if (c->wd.len > 0)
        tsapi_tree_remove(c->ctx, c->wd.ptr);
    te_string_free(&c->wd);
    te_vec_free(&c->traces);
    te_vec_free(&c->paths);
    te_string_free(&c->secret);
    te_string_free(&c->verdict);
    te_string_free(&c->detail);
    te_string_free(&c->target);
    te_string_free(&c->target_detail);
}

/** Check every trace of @p c; findings go to @p report. */
static void
traces_check(tsapi_case *c, tapi_cybersec_report *report)
{
    char           **f;
    const char      *usign_allow[] = { c->dut->bin.ptr, c->dut->cov.ptr,
                                       NULL };
    te_vec           allow = TE_VEC_INIT(const char *);
    const char      *nul = NULL;
    const char     **a;

    for (a = usign_allow; *a != NULL; a++)
        TE_VEC_APPEND(&allow, *a);
    for (a = c->exec_allow; a != NULL && *a != NULL; a++)
        TE_VEC_APPEND(&allow, *a);
    TE_VEC_APPEND(&allow, nul);

    TE_VEC_FOREACH(&c->traces, f)
    {
        te_string          text = TE_STRING_INIT;
        tsapi_trace_expect e = {
            .workdir = c->wd.ptr,
            .exec_allow = (const char **)allow.data.ptr,
            .write_allow = c->write_allow,
            .secret = c->secret.len > 0 ? c->secret.ptr : NULL,
            .uid = c->ctx->uid,
            .gid = c->ctx->gid,
        };

        if (tsapi_read(c->ctx, *f, &text) == 0)
            (void)tsapi_trace_check(text.ptr != NULL ? text.ptr : "", &e,
                                    report);
        te_string_free(&text);
    }
    te_vec_free(&allow);
}

te_errno
tsapi_case_main(const tsapi_case_def *defs, const char *name,
                tsapi_case_status *status, te_string *verdict)
{
    tsapi_ctx            ctx = TSAPI_CTX_INIT;
    tsapi_dut            dut = TSAPI_DUT_INIT;
    tsapi_case           c;
    tsapi_case           cov;
    tapi_cybersec_report report;
    te_string            trace_v = TE_STRING_INIT;
    te_string            cov_detail = TE_STRING_INIT;
    const tsapi_case_def *d;
    bool                 reached = false;
    te_errno             rc;
    te_errno             cov_rc = 0;

    *status = TSAPI_CASE_FAIL;
    tapi_cybersec_report_init(&report);
    case_init(&c, &ctx, &dut, NULL, NULL);
    case_init(&cov, &ctx, &dut, NULL, NULL);

    for (d = defs; d->name != NULL; d++)
    {
        if (strcmp(d->name, name) == 0)
            break;
    }
    if (d->name == NULL)
    {
        ERROR("Unknown case '%s'", name);
        rc = TE_RC(TE_TAPI, TE_ENOENT);
        goto out;
    }

    rc = tsapi_ctx_open(&ctx, "pco_case");
    if (rc != 0)
        goto out;
    rc = tsapi_dut_paths(&ctx, &dut);
    if (rc != 0)
        goto out;

    /* 1. Shipped build, traced: the verdict. */
    case_init(&c, &ctx, &dut, dut.bin.ptr, tsapi_strace(&ctx));
    rc = tsapi_wd_create(&ctx, &c.wd);
    if (rc != 0)
        goto out;
    rc = d->fn(&c);
    if (rc != 0)
        goto out;

    if (c.strace != NULL)
        traces_check(&c, &report);

    /* 2. Coverage build: the case ran what it claims to test. */
    if (d->targets[0] != NULL)
    {
        tsapi_cov_reset(&ctx, &dut);
        case_init(&cov, &ctx, &dut, dut.cov.ptr, NULL);
        cov.exec_allow = c.exec_allow;
        rc = tsapi_wd_create(&ctx, &cov.wd);
        if (rc != 0)
            goto out;
        rc = d->fn(&cov);
        if (rc != 0)
            goto out;
        cov_rc = tsapi_cov_check(&ctx, &dut, d->targets, &reached,
                                 &cov_detail);
    }

    /* Judge. */
    *status = c.status;
    if (c.status == TSAPI_CASE_PASS)
    {
        TEST_ARTIFACT("%s", te_string_value(&c.detail));
    }
    else
    {
        if (c.status == TSAPI_CASE_FAIL)
            ERROR_ARTIFACT("%s", te_string_value(&c.detail));
        te_string_append(verdict, "%s", te_string_value(&c.verdict));
    }

    if (c.strace == NULL)
    {
        WARN_VERDICT("trace.not-assessed: strace");
    }
    else if (tapi_cybersec_report_verdict(&report, TAPI_CYBERSEC_SEV_INFO,
                                          &trace_v))
    {
        tapi_cybersec_report_log(&report);
        ERROR_VERDICT("%s", trace_v.ptr);
        if (*status == TSAPI_CASE_PASS)
        {
            *status = TSAPI_CASE_FAIL;
            te_string_append(verdict, "%s", trace_v.ptr);
        }
    }
    else
    {
        TEST_ARTIFACT("strace clean: %zu traced runs",
                      te_vec_size(&c.traces));
    }

    if (d->targets[0] != NULL)
    {
        if (cov_rc != 0)
        {
            WARN_VERDICT("trace.not-assessed: coverage");
        }
        else if (reached)
        {
            TEST_ARTIFACT("target reached: %s", cov_detail.ptr);
        }
        else
        {
            ERROR_ARTIFACT("target lines: %s", cov_detail.ptr);
            if (*status != TSAPI_CASE_SKIP)
            {
                ERROR_VERDICT("trace.target-not-reached");
                if (*status == TSAPI_CASE_PASS)
                {
                    *status = TSAPI_CASE_FAIL;
                    te_string_append(verdict, "trace.target-not-reached");
                }
            }
        }
    }
    else if (c.target.len > 0)
    {
        if (strcmp(c.target.ptr, "reached") == 0)
        {
            TEST_ARTIFACT("target reached: %s",
                          te_string_value(&c.target_detail));
        }
        else
        {
            ERROR_VERDICT("trace.target-not-reached");
            ERROR_ARTIFACT("%s", te_string_value(&c.target_detail));
            if (*status == TSAPI_CASE_PASS)
            {
                *status = TSAPI_CASE_FAIL;
                te_string_append(verdict, "trace.target-not-reached");
            }
        }
    }

out:
    case_fini(&c);
    case_fini(&cov);
    tapi_cybersec_report_free(&report);
    te_string_free(&trace_v);
    te_string_free(&cov_detail);
    tsapi_dut_free(&dut);
    tsapi_ctx_close(&ctx);
    return rc;
}
