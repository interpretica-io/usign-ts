/** @file
 * @brief TAPI for usign, the OpenWrt signify replacement
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "tapi_usign"

#include "te_config.h"

#include <stdlib.h>

#include "te_defs.h"
#include "te_enum.h"
#include "te_vector.h"
#include "logger_api.h"
#include "tapi_job_opt.h"

#include "tapi_usign.h"

const tapi_usign_opt tapi_usign_default_opt = {
    .cmd = TAPI_USIGN_VERIFY,
};

static const te_enum_map cmd_map[] = {
    { .name = "-V", .value = TAPI_USIGN_VERIFY },
    { .name = "-S", .value = TAPI_USIGN_SIGN },
    { .name = "-F", .value = TAPI_USIGN_FINGERPRINT },
    { .name = "-G", .value = TAPI_USIGN_GENERATE },
    TE_ENUM_MAP_END
};

static const tapi_job_opt_bind usign_binds[] = TAPI_JOB_OPT_SET(
    TAPI_JOB_OPT_ENUM(NULL, false, tapi_usign_opt, cmd, cmd_map),
    TAPI_JOB_OPT_STRING("-c", false, tapi_usign_opt, comment),
    TAPI_JOB_OPT_STRING("-m", false, tapi_usign_opt, msg),
    TAPI_JOB_OPT_STRING("-P", false, tapi_usign_opt, pubkey_dir),
    TAPI_JOB_OPT_STRING("-p", false, tapi_usign_opt, pubkey),
    TAPI_JOB_OPT_BOOL("-q", tapi_usign_opt, quiet),
    TAPI_JOB_OPT_STRING("-s", false, tapi_usign_opt, seckey),
    TAPI_JOB_OPT_STRING("-x", false, tapi_usign_opt, sig)
);

te_errno
tapi_usign_args(const char *usign, const tapi_usign_opt *opt, te_vec *args)
{
    return tapi_job_opt_build_args(usign, usign_binds, opt, args);
}

te_errno
tapi_usign_traced(tsapi_ctx *ctx, const char *name,
                  const tapi_usign_trace *trace, const char **argv,
                  const char **env, const char *workdir, int timeout_ms,
                  tsapi_run_res *res)
{
    te_vec       all = TE_VEC_INIT(const char *);
    const char  *head[] = { trace->strace, "-f", "-qq", "-s", "256",
                            "-o", trace->file, "-e",
                            TAPI_USIGN_TRACE_EVENTS };
    const char  *nul = NULL;
    size_t       i;
    te_errno     rc;

    for (i = 0; i < TE_ARRAY_LEN(head); i++)
        TE_VEC_APPEND(&all, head[i]);
    for (; *argv != NULL; argv++)
        TE_VEC_APPEND(&all, *argv);
    TE_VEC_APPEND(&all, nul);

    rc = tsapi_run(ctx, name, (const char **)all.data.ptr, env, workdir,
                   timeout_ms, res);
    te_vec_free(&all);
    return rc;
}

te_errno
tapi_usign_run(tsapi_ctx *ctx, const char *usign, const tapi_usign_opt *opt,
               const tapi_usign_trace *trace, const char **env,
               const char *workdir, int timeout_ms, tsapi_run_res *res)
{
    te_vec       args = TE_VEC_INIT_AUTOPTR(char *);
    te_vec       argv = TE_VEC_INIT(const char *);
    char       **a;
    const char  *nul = NULL;
    te_errno     rc;

    rc = tapi_usign_args(usign, opt, &args);
    if (rc != 0)
        return rc;

    TE_VEC_FOREACH(&args, a)
    {
        if (*a != NULL)
            TE_VEC_APPEND(&argv, *a);
    }
    TE_VEC_APPEND(&argv, nul);

    if (trace != NULL)
        rc = tapi_usign_traced(ctx, "usign", trace,
                               (const char **)argv.data.ptr, env, workdir,
                               timeout_ms, res);
    else
        rc = tsapi_run(ctx, "usign", (const char **)argv.data.ptr, env,
                       workdir, timeout_ms, res);

    te_vec_free(&argv);
    te_vec_free(&args);
    return rc;
}
