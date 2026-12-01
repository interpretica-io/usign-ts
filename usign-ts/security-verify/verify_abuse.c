/** @file
 * @brief Verification under abuse
 *
 * The verify path beyond the basic triple: RFC 8032 strictness (S < L,
 * small-order keys), key-ID binding with -p and -P, the signify file
 * format, and a message that cannot be read (REQ-VER-1..5). Every case
 * first proves the genuine triple verifies.
 *
 * @param case_name     s_malleability, small_order_key,
 *                      keyid_mismatch_file, keyid_mismatch_dir,
 *                      comment_header, msg_read_error.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "security-verify/verify_abuse"

#include "te_config.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

/** Verify and fail the case with @p verdict if usign accepts. */
static te_errno
expect_reject(tsapi_case *c, const char *msg, const char *pub,
              const char *pubdir, const char *sig, const char *what,
              const char *verdict)
{
    bool     ok;
    te_errno rc;

    rc = tsapi_case_verify(c, msg, pub, pubdir, sig, &ok);
    if (rc != 0)
        return rc;
    if (ok)
        tsapi_case_fail(c, verdict, "%s; usign accepted it", what);
    else
        tsapi_case_pass(c, "%s rejected", what);
    return 0;
}

/* REQ-VER-1, RFC 8032 5.1.7: S must be < L; S + L is the same point
 * multiple, so a lax verifier takes a second signature for the message. */
static te_errno
case_s_malleability(tsapi_case *c)
{
    tsapi_sigfile f = TSAPI_SIGFILE_INIT;
    te_errno      rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    rc = tsapi_case_sigfile(c, "Packages.sig", &f);
    if (rc == 0)
    {
        tsapi_scalar_add_order(f.bytes + TSAPI_SIG_S);
        rc = tsapi_case_put_sigfile(c, "mall.sig", &f);
    }
    tsapi_sigfile_free(&f);
    if (rc != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages"),
                         tsapi_case_path(c, "pk"), NULL,
                         tsapi_case_path(c, "mall.sig"),
                         "S replaced with S+L (different signature bytes)",
                         "non-canonical signature scalar S+L accepted");
}

/* REQ-VER-2: with A = identity, R = identity and S = 0 the equation
 * sB = zA + R holds for every message. */
static te_errno
case_small_order_key(tsapi_case *c)
{
    tsapi_sigfile pk = TSAPI_SIGFILE_INIT;
    tsapi_sigfile sig = TSAPI_SIGFILE_INIT;
    te_errno      rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;

    te_string_append(&pk.header, "untrusted comment: weak key");
    memcpy(pk.bytes, "Ed", 2);
    memset(pk.bytes + TSAPI_PUB_FP, 0x11, 8);
    memset(pk.bytes + TSAPI_PUB_KEY, 0, 32);
    pk.bytes[TSAPI_PUB_KEY] = 1;            /* identity: y = 1 */
    pk.len = TSAPI_PUB_LEN;

    te_string_append(&sig.header, "untrusted comment: forged");
    memcpy(sig.bytes, "Ed", 2);
    memset(sig.bytes + TSAPI_SIG_FP, 0x11, 8);
    memset(sig.bytes + TSAPI_SIG_R, 0, 64);
    sig.bytes[TSAPI_SIG_R] = 1;             /* R = identity, S = 0 */
    sig.len = TSAPI_SIG_LEN;

    rc = tsapi_case_put_sigfile(c, "pk.weak", &pk);
    if (rc == 0)
        rc = tsapi_case_put_sigfile(c, "any.sig", &sig);
    if (rc == 0)
        rc = tsapi_write(c->ctx, tsapi_case_path(c, "evil"),
                         "Package: backdoor\n");
    tsapi_sigfile_free(&pk);
    tsapi_sigfile_free(&sig);
    if (rc != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "evil"),
                         tsapi_case_path(c, "pk.weak"), NULL,
                         tsapi_case_path(c, "any.sig"),
                         "A=identity, R=identity, S=0 over an arbitrary "
                         "message",
                         "small-order public key verifies any message");
}

/** Write "pk.otherid": the public key with another key ID. */
static te_errno
other_id_key(tsapi_case *c, const char *name)
{
    tsapi_sigfile f = TSAPI_SIGFILE_INIT;
    te_errno      rc;

    rc = tsapi_case_sigfile(c, "pk", &f);
    if (rc == 0)
    {
        f.bytes[TSAPI_PUB_FP] ^= 0xff;
        rc = tsapi_case_put_sigfile(c, name, &f);
    }
    tsapi_sigfile_free(&f);
    return rc;
}

/* REQ-VER-3: the key IDs of signature and key must match (-p). */
static te_errno
case_keyid_mismatch_file(tsapi_case *c)
{
    te_errno rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    if ((rc = other_id_key(c, "pk.otherid")) != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages"),
                         tsapi_case_path(c, "pk.otherid"), NULL,
                         tsapi_case_path(c, "Packages.sig"),
                         "-p key whose key ID differs from the signature's",
                         "key ID of signature and public key not compared");
}

/* REQ-VER-3, -P (the form opkg-key uses): the file found by the
 * signature's key ID must hold that key ID. */
static te_errno
case_keyid_mismatch_dir(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    te_string      fp = TE_STRING_INIT;
    te_string      path = TE_STRING_INIT;
    te_errno       rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;

    opt.cmd = TAPI_USIGN_FINGERPRINT;
    opt.sig = tsapi_case_path(c, "Packages.sig");
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0 && !(res.exited && res.status == 0))
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    if (rc == 0)
    {
        te_string_append(&fp, "%.16s", te_string_value(&res.out));
        rc = tsapi_mkdir(c->ctx, tsapi_case_path(c, "keys"), 0755);
    }
    if (rc == 0)
    {
        te_string_append(&path, "keys/%s", fp.ptr);
        rc = other_id_key(c, path.ptr);
    }
    if (rc == 0)
        rc = expect_reject(c, tsapi_case_path(c, "Packages"), NULL,
                           tsapi_case_path(c, "keys"),
                           tsapi_case_path(c, "Packages.sig"),
                           "-P file named by the signature's key ID holds "
                           "a key with another ID",
                           "key file in key directory not checked against "
                           "its key ID");
    tsapi_run_res_free(&res);
    te_string_free(&fp);
    te_string_free(&path);
    return rc;
}

/* REQ-VER-4: the signify format starts with "untrusted comment: ". */
static te_errno
case_comment_header(tsapi_case *c)
{
    tsapi_sigfile f = TSAPI_SIGFILE_INIT;
    te_errno      rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    rc = tsapi_case_sigfile(c, "Packages.sig", &f);
    if (rc == 0)
    {
        te_string_reset(&f.header);
        te_string_append(&f.header, "garbage");
        rc = tsapi_case_put_sigfile(c, "nohdr.sig", &f);
    }
    tsapi_sigfile_free(&f);
    if (rc != 0)
        return rc;
    return expect_reject(c, tsapi_case_path(c, "Packages"),
                         tsapi_case_path(c, "pk"), NULL,
                         tsapi_case_path(c, "nohdr.sig"),
                         "first line 'garbage'",
                         "signature file without untrusted comment header "
                         "accepted");
}

/** Number of read() calls in a trace that failed with EISDIR. */
static long
eisdir_count(const char *trace)
{
    const char *p;
    long        n = 0;

    for (p = strstr(trace, "EISDIR"); p != NULL; p = strstr(p + 1, "EISDIR"))
        n++;
    return n;
}

/* REQ-VER-5: an unreadable message fails promptly. A directory makes
 * fread() fail with EISDIR without ever reaching end of file. */
static te_errno
case_msg_read_error(tsapi_case *c)
{
    tapi_usign_opt   opt = tapi_usign_default_opt;
    tsapi_run_res    res = TSAPI_RUN_RES_INIT;
    tapi_devtool_run sum = TAPI_DEVTOOL_RUN_INIT;
    te_string        text = TE_STRING_INIT;
    te_errno         rc;

    if ((rc = tsapi_case_fixture(c)) != 0 || (rc = tsapi_case_control(c)) != 0)
        return rc;
    if ((rc = tsapi_mkdir(c->ctx, tsapi_case_path(c, "dirmsg"), 0755)) != 0)
        return rc;

    c->timeout_ms = 5000;
    opt.cmd = TAPI_USIGN_VERIFY;
    opt.quiet = true;
    opt.msg = tsapi_case_path(c, "dirmsg");
    opt.pubkey = tsapi_case_path(c, "pk");
    opt.sig = tsapi_case_path(c, "Packages.sig");
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc != 0)
        goto out;

    /* Evidence: the read() calls of one second of the loop, traced into a
     * file; the run is then killed with its process group. */
    if (c->strace != NULL)
    {
        const char *argv[] = { c->strace, "-qq", "-f", "-o",
                               tsapi_case_path(c, "read.trace"),
                               "-e", "trace=read", c->usign, "-V", "-q",
                               "-m", opt.msg, "-p", opt.pubkey,
                               "-x", opt.sig, NULL };

        rc = tsapi_start(c->ctx, "strace-read", argv, &sum);
        if (rc == 0)
        {
            long errors;

            te_motivated_sleep(1, "let the read loop spin");
            (void)tapi_job_killpg(sum.job, SIGKILL);
            (void)tapi_devtool_run_wait(&sum, 5000);
            rc = tsapi_read(c->ctx, tsapi_case_path(c, "read.trace"), &text);
            errors = eisdir_count(te_string_value(&text));
            te_string_append(&c->target, "%s",
                             errors > 0 ? "reached" : "not-reached");
            te_string_append(&c->target_detail,
                             "main.c:194-197 read loop: %ld read() calls "
                             "failed with EISDIR in 1 s", errors);
        }
        (void)tapi_devtool_run_fini(&sum);
        if (rc != 0)
            goto out;
    }

    if (res.timed_out)
        tsapi_case_fail(c, "verify hangs when the message cannot be read",
                        "message is a directory; usign was still running "
                        "after %d ms and was killed", c->timeout_ms);
    else if (res.exited && res.status == 0)
        tsapi_case_fail(c, "unreadable message accepted",
                        "exit 0 for a directory message");
    else
        tsapi_case_pass(c, "read error reported, exit %d", res.status);

out:
    tsapi_run_res_free(&res);
    te_string_free(&text);
    return rc;
}

static const tsapi_case_def cases[] = {
    { "s_malleability", case_s_malleability,
      { "edsign.c:147", "edsign.c:157", NULL } },
    { "small_order_key", case_small_order_key,
      { "edsign.c:150", "edsign.c:157", NULL } },
    { "keyid_mismatch_file", case_keyid_mismatch_file,
      { "main.c:192", NULL } },
    { "keyid_mismatch_dir", case_keyid_mismatch_dir,
      { "main.c:180", "main.c:192", NULL } },
    { "comment_header", case_comment_header,
      { "main.c:126", "main.c:200", NULL } },
    /* killed, so no coverage data: the strace summary is the evidence */
    { "msg_read_error", case_msg_read_error, { NULL } },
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

    tsapi_evo_analysis_hint("security-verify/verify_abuse: verification under abuse.");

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
