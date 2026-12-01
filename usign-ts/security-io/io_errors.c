/** @file
 * @brief Output errors and limits
 *
 * The feed build signs Packages with -S and checks only the exit status:
 * a success that wrote nothing ships a broken feed. Write errors on the
 * signature and key outputs, and an empty message (REQ-IO-1..2).
 *
 * @param case_name     sign_write_error, keygen_write_error,
 *                      sign_empty_msg.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "security-io/io_errors"

#include "te_config.h"

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_fs.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

static const char *dev_full[] = { "/dev/full", NULL };

/** /dev/full must be the character device that refuses every write. */
static te_errno
full_control(tsapi_case *c)
{
    uint32_t mode = 0;
    te_errno rc = tsapi_mode(c->ctx, "/dev/full", &mode);

    if (rc == 0 && TAPI_FS_TYPE(mode) != TAPI_FS_TYPE_CHR)
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    c->write_allow = dev_full;
    return rc;
}

static void
judge(tsapi_case *c, const tsapi_run_res *res, const char *what,
      const char *verdict)
{
    if (res->exited && res->status == 0)
        tsapi_case_fail(c, verdict, "%s (ENOSPC): exit 0, stderr '%.80s'",
                        what, te_string_value(&res->err));
    else
        tsapi_case_pass(c, "write error reported, exit %d", res->status);
}

/* REQ-IO-1: a signature that could not be written is a failure. */
static te_errno
case_sign_write_error(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    te_errno       rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = full_control(c)) != 0)
        return rc;
    opt.cmd = TAPI_USIGN_SIGN;
    opt.msg = tsapi_case_path(c, "Packages");
    opt.seckey = tsapi_case_path(c, "sk");
    opt.sig = "/dev/full";
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0)
        judge(c, &res, "-x /dev/full",
              "sign reports success when the signature cannot be written");
    tsapi_run_res_free(&res);
    return rc;
}

/* REQ-IO-1: a key that could not be written is a failure. */
static te_errno
case_keygen_write_error(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    te_errno       rc;

    if ((rc = full_control(c)) != 0)
        return rc;
    opt.cmd = TAPI_USIGN_GENERATE;
    opt.seckey = "/dev/full";
    opt.pubkey = tsapi_case_path(c, "pk");
    opt.comment = "k";
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0)
        judge(c, &res, "-s /dev/full",
              "keygen reports success when the secret key cannot be "
              "written");
    tsapi_run_res_free(&res);
    return rc;
}

/* REQ-IO-2: an empty message (empty feed index) can be signed. */
static te_errno
case_sign_empty_msg(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    bool           ok = false;
    te_errno       rc;

    if ((rc = tsapi_case_fixture(c)) != 0 ||
        (rc = tsapi_write(c->ctx, tsapi_case_path(c, "empty"), "")) != 0)
        return rc;
    opt.cmd = TAPI_USIGN_SIGN;
    opt.msg = tsapi_case_path(c, "empty");
    opt.seckey = tsapi_case_path(c, "sk");
    opt.sig = tsapi_case_path(c, "empty.sig");
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0 && res.exited && res.status == 0)
        rc = tsapi_case_verify(c, opt.msg, tsapi_case_path(c, "pk"), NULL,
                               opt.sig, &ok);
    if (rc == 0)
    {
        if (ok)
            tsapi_case_pass(c, "empty message signed and verified");
        else
            tsapi_case_fail(c, "empty message cannot be signed",
                            "sign exit %d: '%.80s'", res.status,
                            te_string_value(&res.err));
    }
    tsapi_run_res_free(&res);
    return rc;
}

static const tsapi_case_def cases[] = {
    { "sign_write_error", case_sign_write_error,
      { "main.c:154", "main.c:155", NULL } },
    { "keygen_write_error", case_keygen_write_error,
      { "main.c:154", "main.c:155", NULL } },
    { "sign_empty_msg", case_sign_empty_msg, { "main.c:237", NULL } },
    { NULL, NULL, { NULL } }
};

int
main(int argc, char **argv)
{
    const char        *case_name;
    te_string          verdict = TE_STRING_INIT;
    tsapi_case_status  st;

    TEST_START;
    TEST_GET_STRING_PARAM(case_name);

    tsapi_evo_analysis_hint("security-io/io_errors: output errors and limits.");

    TEST_STEP("Run case %s on the IUT agent", case_name);
    CHECK_RC(tsapi_case_main(cases, case_name, &st, &verdict));

    TEST_STEP("Verdict");
    if (st == TSAPI_CASE_SKIP)
        TEST_SKIP("%s", te_string_value(&verdict));
    if (st == TSAPI_CASE_FAIL)
        TEST_VERDICT("%s", te_string_value(&verdict));

    TEST_SUCCESS;

cleanup:
    te_string_free(&verdict);
    TEST_END;
}
