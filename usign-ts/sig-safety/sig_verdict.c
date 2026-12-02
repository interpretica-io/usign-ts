/** @file
 * @brief Signature trust decision
 *
 * The opkg feed-signature trust decision: the genuine (message, key,
 * signature) triple is accepted; a changed message, an unrelated key, a
 * changed or truncated signature are rejected (REQ-SIG-1..5).
 *
 * Each case runs on the IUT agent through tapi_usign: once with the
 * release usign under strace (trace checked), once with the coverage
 * build (target lines must run).
 *
 * @param case_name     valid, tampered_msg, wrong_key, tampered_sig,
 *                      truncated_sig.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "sig-safety/sig_verdict"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

/** Expect the triple to be rejected. */
static te_errno
expect_reject(tsapi_case *c, const char *msg, const char *pub,
              const char *sig, const char *what, const char *verdict)
{
    bool     ok;
    te_errno rc;

    rc = tsapi_case_verify(c, msg, pub, NULL, sig, &ok);
    if (rc != 0)
        return rc;
    if (ok)
        tsapi_case_fail(c, verdict, "%s; usign accepted it", what);
    else
        tsapi_case_pass(c, "%s rejected", what);
    return 0;
}

static te_errno
case_valid(tsapi_case *c)
{
    bool     ok;
    te_errno rc;

    if ((rc = tsapi_case_fixture(c)) != 0)
        return rc;
    rc = tsapi_case_verify(c, tsapi_case_path(c, "Packages"),
                           tsapi_case_path(c, "pk"), NULL,
                           tsapi_case_path(c, "Packages.sig"), &ok);
    if (rc != 0)
        return rc;
    if (ok)
        tsapi_case_pass(c, "genuine triple accepted");
    else
        tsapi_case_fail(c, "genuine signature rejected",
                        "usign rejected the genuine triple");
    return 0;
}

static te_errno
case_tampered_msg(tsapi_case *c)
{
    te_string text = TE_STRING_INIT;
    te_errno  rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    rc = tsapi_read(c->ctx, tsapi_case_path(c, "Packages"), &text);
    if (rc == 0)
    {
        text.ptr[9] = 'X';
        rc = tsapi_write(c->ctx, tsapi_case_path(c, "Packages.bad"), text.ptr);
    }
    te_string_free(&text);
    if (rc != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages.bad"),
                         tsapi_case_path(c, "pk"),
                         tsapi_case_path(c, "Packages.sig"),
                         "one byte of Packages changed",
                         "tampered feed index accepted");
}

static te_errno
case_wrong_key(tsapi_case *c)
{
    te_errno rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages"),
                         tsapi_case_path(c, "pk2"),
                         tsapi_case_path(c, "Packages.sig"),
                         "signature checked against an unrelated key",
                         "signature accepted under an unrelated key");
}

static te_errno
case_tampered_sig(tsapi_case *c)
{
    tsapi_sigfile f = TSAPI_SIGFILE_INIT;
    te_errno      rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    rc = tsapi_case_sigfile(c, "Packages.sig", &f);
    if (rc == 0)
    {
        f.bytes[TSAPI_SIG_R + 10] ^= 0x01;
        rc = tsapi_case_put_sigfile(c, "bad.sig", &f);
    }
    tsapi_sigfile_free(&f);
    if (rc != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages"),
                         tsapi_case_path(c, "pk"),
                         tsapi_case_path(c, "bad.sig"),
                         "one bit of R flipped",
                         "tampered signature accepted");
}

static te_errno
case_truncated_sig(tsapi_case *c)
{
    te_string text = TE_STRING_INIT;
    te_string cut = TE_STRING_INIT;
    char     *nl;
    te_errno  rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    rc = tsapi_read(c->ctx, tsapi_case_path(c, "Packages.sig"), &text);
    if (rc == 0 && (nl = strchr(text.ptr, '\n')) != NULL)
    {
        te_string_append(&cut, "%.*s\n%.60s\n", (int)(nl - text.ptr),
                         text.ptr, nl + 1);
        rc = tsapi_write(c->ctx, tsapi_case_path(c, "short.sig"), cut.ptr);
    }
    te_string_free(&text);
    te_string_free(&cut);
    if (rc != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages"),
                         tsapi_case_path(c, "pk"),
                         tsapi_case_path(c, "short.sig"),
                         "base64 line cut to 60 characters",
                         "truncated signature accepted");
}

static const tsapi_case_def cases[] = {
    { "valid", case_valid, { "edsign.c:edsign_verify", NULL } },
    { "tampered_msg", case_tampered_msg, { "edsign.c:edsign_verify", NULL } },
    { "wrong_key", case_wrong_key, { "edsign.c:edsign_verify", NULL } },
    { "tampered_sig", case_tampered_sig, { "edsign.c:edsign_verify", NULL } },
    { "truncated_sig", case_truncated_sig,
      { "main.c:get_base64_file", NULL } },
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

    tsapi_evo_analysis_hint("sig-safety/sig_verdict: the opkg feed "
                            "signature trust decision.");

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
