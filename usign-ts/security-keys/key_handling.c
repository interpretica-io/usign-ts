/** @file
 * @brief Signing key handling
 *
 * The OpenWrt/QSDK build key (key-build) is generated and used by exactly
 * these commands: its file mode, a corrupted secret key, and key files
 * usign cannot read back (REQ-KEY-1..3).
 *
 * @param case_name     seckey_mode, seckey_checksum, comment_newline.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "security-keys/key_handling"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "tapi_fs.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

/** Generate a key pair "sk"/"pk" with a comment; exit status out. */
static te_errno
keygen(tsapi_case *c, const char *comment, int *status)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    te_errno       rc;

    opt.cmd = TAPI_USIGN_GENERATE;
    opt.seckey = tsapi_case_path(c, "sk");
    opt.pubkey = tsapi_case_path(c, "pk");
    opt.comment = comment;
    rc = tsapi_case_usign(c, &opt, &res);
    *status = res.exited ? res.status : -1;
    tsapi_run_res_free(&res);
    return rc;
}

/** umask the jobs of the case run with (from /proc/<pid>/status). */
static unsigned int
job_umask(tsapi_case *c)
{
    te_string   path = TE_STRING_INIT;
    te_string   st = TE_STRING_INIT;
    const char *p;
    unsigned    m = 022;

    te_string_append(&path, "/proc/%d/status", (int)rpc_getpid(c->ctx->rpcs));
    if (tsapi_read(c->ctx, path.ptr, &st) == 0 &&
        (p = strstr(te_string_value(&st), "Umask:")) != NULL)
        m = (unsigned int)strtoul(p + 6, NULL, 8);
    te_string_free(&path);
    te_string_free(&st);
    return m;
}

/* REQ-KEY-1: a secret key is readable by its owner only (signify: 0600). */
static te_errno
case_seckey_mode(tsapi_case *c)
{
    unsigned int um = job_umask(c);
    uint32_t     mode = 0;
    int          status;
    te_errno     rc;

    /* Known-bad control: a 0644 file reads back as 0644. */
    if ((rc = tsapi_write(c->ctx, tsapi_case_path(c, "ctl"), "x")) != 0 ||
        (rc = tsapi_chmod(c->ctx, tsapi_case_path(c, "ctl"), 0644)) != 0 ||
        (rc = tsapi_mode(c->ctx, tsapi_case_path(c, "ctl"), &mode)) != 0)
        return rc;
    if (TAPI_FS_PERM(mode) != 0644)
        return TE_RC(TE_TAPI, TE_EFAIL);

    if ((um & 044) == 044)
    {
        tsapi_case_skip(c, "agent umask already hides keys from others");
        return 0;
    }

    if ((rc = keygen(c, "k", &status)) != 0)
        return rc;
    if (status != 0)
        return TE_RC(TE_TAPI, TE_EFAIL);
    if ((rc = tsapi_mode(c->ctx, tsapi_case_path(c, "sk"), &mode)) != 0)
        return rc;

    if ((TAPI_FS_PERM(mode) & 077) == 0)
        tsapi_case_pass(c, "secret key created %04o", TAPI_FS_PERM(mode));
    else
        tsapi_case_fail(c, "secret key file readable by group or others",
                        "usign -G under umask %03o created the secret key "
                        "with mode %04o", um, TAPI_FS_PERM(mode));
    return 0;
}

/* REQ-KEY-1, an existing file: generating a key over a file that is
 * already there (key-build regenerated, a world-readable leftover) must
 * also leave it readable by its owner only. */
static te_errno
case_seckey_mode_existing(tsapi_case *c)
{
    uint32_t mode = 0;
    int      status;
    te_errno rc;

    if ((rc = tsapi_write(c->ctx, tsapi_case_path(c, "sk"), "old")) != 0 ||
        (rc = tsapi_chmod(c->ctx, tsapi_case_path(c, "sk"), 0644)) != 0 ||
        (rc = tsapi_mode(c->ctx, tsapi_case_path(c, "sk"), &mode)) != 0)
        return rc;
    if (TAPI_FS_PERM(mode) != 0644)     /* known-bad control */
        return TE_RC(TE_TAPI, TE_EFAIL);

    if ((rc = keygen(c, "k", &status)) != 0)
        return rc;
    if (status != 0)
        return TE_RC(TE_TAPI, TE_EFAIL);
    if ((rc = tsapi_mode(c->ctx, tsapi_case_path(c, "sk"), &mode)) != 0)
        return rc;

    if ((TAPI_FS_PERM(mode) & 077) == 0)
        tsapi_case_pass(c, "existing 0644 secret key file now %04o",
                        TAPI_FS_PERM(mode));
    else
        tsapi_case_fail(c, "regenerated secret key keeps a mode readable by "
                        "group or others",
                        "usign -G over an existing 0644 file left mode %04o",
                        TAPI_FS_PERM(mode));
    return 0;
}

/* REQ-KEY-2: a corrupted secret key is refused. -G stores
 * SHA-512(seckey)[0..7] as a checksum; -S never checks it. */
static te_errno
case_seckey_checksum(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    tsapi_sigfile  sk = TSAPI_SIGFILE_INIT;
    bool           ok = false;
    int            status;
    te_errno       rc;

    if ((rc = tsapi_write(c->ctx, tsapi_case_path(c, "Packages"),
                          "Package: x\n")) != 0 ||
        (rc = keygen(c, "k", &status)) != 0)
        return rc;
    if (status != 0)
        return TE_RC(TE_TAPI, TE_EFAIL);

    rc = tsapi_case_sigfile(c, "sk", &sk);
    if (rc == 0)
    {
        sk.bytes[TSAPI_SEC_SEED] ^= 0x01;
        rc = tsapi_case_put_sigfile(c, "sk.bad", &sk);
    }
    tsapi_sigfile_free(&sk);
    if (rc != 0)
        return rc;

    opt.cmd = TAPI_USIGN_SIGN;
    opt.msg = tsapi_case_path(c, "Packages");
    opt.seckey = tsapi_case_path(c, "sk.bad");
    opt.sig = tsapi_case_path(c, "bad.sig");
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc != 0)
        goto out;

    if (!(res.exited && res.status == 0))
    {
        tsapi_case_pass(c, "corrupted secret key refused (exit %d)",
                        res.status);
        goto out;
    }
    rc = tsapi_case_verify(c, opt.msg, tsapi_case_path(c, "pk"), NULL,
                           opt.sig, &ok);
    if (rc == 0)
        tsapi_case_fail(c, "corrupted secret key used for signing without "
                        "error",
                        "secret seed byte flipped, checksum not checked; "
                        "sign exit 0, its signature is %s under the real "
                        "public key", ok ? "accepted" : "rejected");
out:
    tsapi_run_res_free(&res);
    return rc;
}

/* REQ-KEY-3: -G never reports success for key files it cannot read back. */
static te_errno
case_comment_newline(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    int            status;
    te_errno       rc;

    if ((rc = keygen(c, "build key\nRWQ", &status)) != 0)
        return rc;

    opt.cmd = TAPI_USIGN_FINGERPRINT;
    opt.pubkey = tsapi_case_path(c, "pk");
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0)
    {
        bool readable = res.exited && res.status == 0;

        if (status != 0 || readable)
            tsapi_case_pass(c, "keygen exit %d, key readable: %s", status,
                            readable ? "yes" : "no");
        else
            tsapi_case_fail(c, "key generation reports success for an "
                            "unreadable key",
                            "comment with a newline: -G exit 0, -F on the "
                            "new public key exit %d", res.status);
    }
    tsapi_run_res_free(&res);
    return rc;
}

static const tsapi_case_def cases[] = {
    { "seckey_mode", case_seckey_mode,
      { "main.c:generate", "main.c:write_file", NULL } },
    { "seckey_mode_existing", case_seckey_mode_existing,
      { "main.c:generate", "main.c:write_file", NULL } },
    { "seckey_checksum", case_seckey_checksum, { "main.c:sign", NULL } },
    /* fixed usign refuses the comment while parsing options */
    { "comment_newline", case_comment_newline, { "main.c:main", NULL } },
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

    tsapi_evo_analysis_hint("security-keys/key_handling: signing key handling.");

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
