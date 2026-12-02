/** @file
 * @brief Known usign bugs
 *
 * KB-1 sha512_padding: before usign 5a52b37 (2019-08-06) sha512_final()
 * added a needless block when the last block held 110 or 111 bytes, so
 * the hash of R||A||M (64 + len bytes) was wrong for len % 128 in
 * {46, 47}, and usign's signatures did not verify anywhere else. OpenWrt
 * package/Makefile still pads Packages to dodge it. The pin has the fix;
 * this guard signs the lengths around every padding boundary up to 300
 * and compares each signature with the RFC 8032 reference (OpenSSL, on
 * the engine).
 *
 * @param case_name     sha512_padding.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "known-bugs/known_bug"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

/** Message lengths: around the 112-byte padding edge of each block. */
static bool
interesting(size_t n)
{
    size_t r = (64 + n) % 128;

    return n == 1 || n == 300 || (r >= 108 && r <= 114) || r <= 1 ||
           r == 127;
}

static te_errno
case_sha512_padding(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    tsapi_sigfile  sk = TSAPI_SIGFILE_INIT;
    tsapi_sigfile  pk = TSAPI_SIGFILE_INIT;
    tsapi_sigfile  sig = TSAPI_SIGFILE_INIT;
    te_string      bad = TE_STRING_INIT;
    te_string      border = TE_STRING_INIT;
    te_string      msg = TE_STRING_INIT;
    uint8_t        pub[32];
    uint8_t        ref[64];
    size_t         n;
    size_t         i;
    unsigned int   tried = 0;
    te_errno       rc;

    opt.cmd = TAPI_USIGN_GENERATE;
    opt.seckey = tsapi_case_path(c, "sk");
    opt.pubkey = tsapi_case_path(c, "pk");
    opt.comment = "k";
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0 && !(res.exited && res.status == 0))
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    if (rc == 0)
        rc = tsapi_case_sigfile(c, "sk", &sk);
    if (rc == 0)
        rc = tsapi_case_sigfile(c, "pk", &pk);
    if (rc == 0)
        rc = tsapi_ed25519_public(sk.bytes + TSAPI_SEC_SEED, pub);
    if (rc != 0)
        goto out;
    if (memcmp(pub, pk.bytes + TSAPI_PUB_KEY, 32) != 0)
    {
        ERROR("usign's public key is not the RFC 8032 key of its seed");
        rc = TE_RC(TE_TAPI, TE_EFAIL);
        goto out;
    }

    for (n = 1; n <= 300; n++)
    {
        if (!interesting(n))
            continue;
        if ((64 + n) % 128 == 110 || (64 + n) % 128 == 111)
            te_string_append(&border, "%zu ", n);

        te_string_reset(&msg);
        for (i = 0; i < n; i++)
            te_string_append(&msg, "%c", 'A' + (int)((i * 7 + n) % 26));
        rc = tsapi_write(c->ctx, tsapi_case_path(c, "m"), msg.ptr);
        if (rc != 0)
            goto out;

        opt = tapi_usign_default_opt;
        opt.cmd = TAPI_USIGN_SIGN;
        opt.msg = tsapi_case_path(c, "m");
        opt.seckey = tsapi_case_path(c, "sk");
        opt.sig = tsapi_case_path(c, "m.sig");
        /* the sweep is not traced: one traced keygen covers the flow */
        rc = tapi_usign_run(c->ctx, c->usign, &opt, NULL, NULL, c->wd.ptr,
                            TSAPI_RUN_TIMEOUT_MS, &res);
        if (rc == 0 && !(res.exited && res.status == 0))
            rc = TE_RC(TE_TAPI, TE_EFAIL);
        if (rc == 0)
            rc = tsapi_case_sigfile(c, "m.sig", &sig);
        if (rc == 0)
            rc = tsapi_ed25519_sign(sk.bytes + TSAPI_SEC_SEED, msg.ptr, n,
                                    ref);
        if (rc != 0)
            goto out;
        if (memcmp(sig.bytes + TSAPI_SIG_R, ref, 64) != 0)
            te_string_append(&bad, "%zu ", n);
        tried++;
    }

    if (bad.len == 0)
        tsapi_case_pass(c, "%u lengths up to 300 match RFC 8032, incl. the "
                        "old bug's lengths %s", tried, border.ptr);
    else
        tsapi_case_fail(c, "signature differs from RFC 8032 for some "
                        "message lengths",
                        "lengths %s (the old bug's lengths: %s)",
                        bad.ptr, border.ptr);
out:
    tsapi_run_res_free(&res);
    tsapi_sigfile_free(&sk);
    tsapi_sigfile_free(&pk);
    tsapi_sigfile_free(&sig);
    te_string_free(&bad);
    te_string_free(&border);
    te_string_free(&msg);
    return rc;
}

static const tsapi_case_def cases[] = {
    { "sha512_padding", case_sha512_padding, { "sha512.c:sha512_final", NULL } },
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

    tsapi_evo_analysis_hint("known-bugs/known_bug: regression guards of known usign bugs.");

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
