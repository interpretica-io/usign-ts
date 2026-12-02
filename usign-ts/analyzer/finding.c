/** @file
 * @brief Static analyzer findings and parser fuzzing
 *
 * Every finding group cppcheck and the clang static analyzer report on
 * the pinned usign tree is re-run here (the report is for this exact
 * revision) and then confirmed or refuted by a run: the ASan+UBSan build
 * drives the flagged code (tapi_sanitizer reads its output), and the
 * coverage build proves the flagged line ran (Step 3.3). The fuzz cases
 * run a libFuzzer campaign over usign's signature/key decoding and verify
 * (tapi_fuzz), checking that it really fuzzed and collecting crashes.
 *
 * @param case_name     alloca_escape, shift_negative, void_ptr_arith,
 *                      arg_order, fuzz, fuzz_long.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "analyzer/finding"

#include "te_config.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_cc.h"
#include "tapi_fuzz.h"
#include "tapi_fuzz_crash.h"
#include "tapi_sanitizer.h"
#include "tapi_cybersec.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

/** Static analyzer to re-run. */
typedef enum { AN_CPPCHECK, AN_CLANG } analyzer;

/** Output of one analyzer over the pinned tree into @p out. */
static te_errno
analyze(tsapi_case *c, analyzer which, te_string *out)
{
    static const char *srcs[] = { "main.c", "ed25519.c", "edsign.c",
                                  "f25519.c", "fprime.c", "sha512.c" };
    te_errno rc;

    if (which == AN_CPPCHECK)
    {
        static const char *cands[] = { "/usr/bin/cppcheck", NULL };
        const char   *cppcheck = tsapi_which(c->ctx, cands);
        const char   *argv[] = { NULL, "--enable=warning,portability",
                                 "--inline-suppr", "-q",
                                 "--template={file}:{line}:{id}",
                                 srcs[0], srcs[1], srcs[2], srcs[3], srcs[4],
                                 srcs[5], NULL };
        tsapi_run_res res = TSAPI_RUN_RES_INIT;

        if (cppcheck == NULL)
            return TE_RC(TE_TAPI, TE_ENOENT);
        argv[0] = cppcheck;
        rc = tsapi_run(c->ctx, "cppcheck", argv, NULL,
                       c->dut->usign_src.ptr, 300000, &res);
        te_string_append(out, "%s%s", te_string_value(&res.out),
                         te_string_value(&res.err));
        tsapi_run_res_free(&res);
    }
    else
    {
        static const char *cands[] = { "/usr/bin/clang", NULL };
        const char         *flags[] = { "--analyze" };
        const char         *def[] = { "USE_LIBUBOX" };
        const char         *inc[] = { c->dut->src.ptr };
        const char         *src[] = { "main.c" };
        tapi_cc_opt         o = tapi_cc_default_opt;
        tapi_cc_app        *app = NULL;
        tapi_devtool_output dout;

        if (tsapi_which(c->ctx, cands) == NULL)
            return TE_RC(TE_TAPI, TE_ENOENT);
        o.compiler = "clang";
        o.cflags = flags;
        o.n_cflags = 1;
        o.defines = def;
        o.n_defines = 1;
        o.include_dirs = inc;
        o.n_include_dirs = 1;
        o.sources = src;
        o.n_sources = 1;
        o.output = "/dev/null";
        o.workdir = c->dut->usign_src.ptr;
        rc = tapi_cc_create(c->ctx->factory, &o, &app);
        if (rc == 0)
            rc = tapi_cc_start(app);
        if (rc == 0)
            rc = tapi_cc_wait(app, 300000);
        if (app != NULL)
        {
            tapi_cc_get_output(app, &dout);
            te_string_append(out, "%s%s", dout.out, dout.err);
        }
        (void)tapi_cc_destroy(app);
        /* warnings make no non-zero exit; a real failure has no output */
        if (TE_RC_GET_ERROR(rc) == TE_ESHCMD)
            rc = 0;
    }
    return rc;
}

/** Does @p report hold "<file>:<line in [lo, hi]>" with @p id? */
static bool
reported(const char *report, const char *file, long lo, long hi,
         const char *id)
{
    const char *p;

    for (p = strstr(report, file); p != NULL; p = strstr(p + 1, file))
    {
        const char *e = strchr(p, '\n');
        long        line;

        if (p[strlen(file)] != ':')
            continue;
        line = strtol(p + strlen(file) + 1, NULL, 10);
        if (line < lo || line > hi)
            continue;
        if (e == NULL)
            e = p + strlen(p);
        if (memmem(p, e - p, id, strlen(id)) != NULL)
            return true;
    }
    return false;
}

/** Sign and verify with c->usign (gives the coverage build its run). */
static te_errno
sign_verify(tsapi_case *c)
{
    bool ok = false;
    te_errno rc;

    tapi_usign_opt opt = tapi_usign_default_opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;

    if ((rc = tsapi_case_fixture(c)) != 0)
        return rc;
    /* sign once more without -x: the signature name main() builds with
     * alloca (main.c:412) */
    opt.cmd = TAPI_USIGN_SIGN;
    opt.msg = tsapi_case_path(c, "Packages");
    opt.seckey = tsapi_case_path(c, "sk");
    rc = tsapi_case_usign(c, &opt, &res);
    if (rc == 0 && !(res.exited && res.status == 0))
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    tsapi_run_res_free(&res);
    if (rc == 0)
        rc = tsapi_case_verify(c, tsapi_case_path(c, "Packages"),
                               tsapi_case_path(c, "pk"), NULL,
                               tsapi_case_path(c, "Packages.sig"), &ok);
    if (rc == 0 && !ok)
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    return rc;
}

/** Drive sign (default -x name) and verify with the ASan+UBSan build. */
static te_errno
asan_drive(tsapi_case *c, te_string *found)
{
    const char *env[] = {
        "ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=1",
        "UBSAN_OPTIONS=print_stacktrace=1", "PATH=/usr/bin:/bin", NULL };
    tapi_usign_opt opt;
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    int            step;
    te_errno       rc = 0;

    if ((rc = tsapi_write(c->ctx, tsapi_case_path(c, "amsg"),
                          "Package: x\n")) != 0)
        return rc;
    for (step = 0; step < 3 && rc == 0; step++)
    {
        tapi_sanitizer_report rep;

        opt = tapi_usign_default_opt;
        if (step == 0)
        {
            opt.cmd = TAPI_USIGN_GENERATE;
            opt.seckey = tsapi_case_path(c, "ask");
            opt.pubkey = tsapi_case_path(c, "apk");
            opt.comment = "k";
        }
        else if (step == 1)
        {
            opt.cmd = TAPI_USIGN_SIGN;  /* -x defaults: the alloca'd name */
            opt.msg = tsapi_case_path(c, "amsg");
            opt.seckey = tsapi_case_path(c, "ask");
        }
        else
        {
            opt.cmd = TAPI_USIGN_VERIFY;
            opt.quiet = true;
            opt.msg = tsapi_case_path(c, "amsg");
            opt.pubkey = tsapi_case_path(c, "apk");
        }
        rc = tapi_usign_run(c->ctx, c->dut->asan.ptr, &opt, NULL, env,
                            c->wd.ptr, TSAPI_RUN_TIMEOUT_MS, &res);
        if (rc != 0)
            break;
        if (tapi_sanitizer_parse(te_string_value(&res.err), &rep))
        {
            tapi_sanitizer_report_log(&rep);
            te_string_append(found, "%s: %s; ",
                             tapi_sanitizer_kind2str(rep.kind),
                             rep.signature != NULL ? rep.signature : "");
        }
        else if (!(res.exited && res.status == 0))
        {
            te_string_append(found, "step %d exit %d; ", step, res.status);
        }
        tapi_sanitizer_report_free(&rep);
    }
    tsapi_run_res_free(&res);
    return rc;
}

/** Re-run the analyzer, triage dynamically, then give coverage its run. */
static te_errno
triage(tsapi_case *c, analyzer which, const char *file, long lo, long hi,
       const char *id, const char *name, const char *verdict,
       const char *why)
{
    te_string report = TE_STRING_INIT;
    te_string found = TE_STRING_INIT;
    te_errno  rc = 0;

    /* The static and sanitizer steps belong to the verdict run only. */
    if (strcmp(c->usign, c->dut->bin.ptr) == 0)
    {
        rc = analyze(c, which, &report);
        if (TE_RC_GET_ERROR(rc) == TE_ENOENT)
        {
            tsapi_case_skip(c, which == AN_CPPCHECK ?
                            "cppcheck is not available on the agent" :
                            "clang is not available on the agent");
            rc = 0;
            goto out;
        }
        if (rc != 0)
            goto out;
        if (!reported(report.ptr != NULL ? report.ptr : "", file, lo, hi, id))
        {
            tsapi_case_fail(c, "analyzer finding not reproduced on the "
                            "pinned tree", "%s is no longer reported", name);
            goto out;
        }
        if (!tsapi_exists(c->ctx, c->dut->asan.ptr))
        {
            tsapi_case_skip(c, "no sanitizer build on the agent");
            goto out;
        }
        if ((rc = asan_drive(c, &found)) != 0)
            goto out;
        if (found.len > 0)
            tsapi_case_fail(c, "sanitizer report on the flagged path",
                            "%s: %s", name, found.ptr);
        else
            tsapi_case_pass(c, "%s: %s - %s; ASan/UBSan clean on "
                            "sign/verify", name, verdict, why);
    }
    rc = sign_verify(c);
out:
    te_string_free(&report);
    te_string_free(&found);
    return rc;
}

static te_errno
case_alloca_escape(tsapi_case *c)
{
    return triage(c, AN_CLANG, "main.c", 0, LONG_MAX, "StackAddressEscape",
                  "clang core.StackAddressEscape main.c:412 (sigfile)",
                  "false positive",
                  "sigfile points into main()'s alloca buffer and is used "
                  "only by verify()/sign() called from main(); nothing "
                  "dereferences it after main returns");
}

static te_errno
case_shift_negative(tsapi_case *c)
{
    return triage(c, AN_CPPCHECK, "fprime.c", 0, LONG_MAX, "shiftNegativeLHS",
                  "cppcheck shiftNegativeLHS fprime.c:47", "not triggered",
                  "i is -1 only for an all-zero modulus; prime_msb() gets "
                  "the constant group order only (fprime.c:79,128)");
}

static te_errno
case_void_ptr_arith(tsapi_case *c)
{
    return triage(c, AN_CPPCHECK, "sha512.c", 0, LONG_MAX,
                  "arithOperationsOnVoidPointer",
                  "cppcheck arithOperationsOnVoidPointer edsign.c:147 "
                  "sha512.c:201,213", "false positive",
                  "GNU C byte arithmetic: usign builds with -std=gnu99, "
                  "only with gcc or clang");
}

static te_errno
case_arg_order(tsapi_case *c)
{
    return triage(c, AN_CPPCHECK, "fprime.c", 0, LONG_MAX, "funcArgOrderDifferent",
                  "cppcheck funcArgOrderDifferent fprime.c:75",
                  "false positive",
                  "names differ between prototype and definition; "
                  "positions and every call agree (out, in, len, modulus)");
}

/** A libFuzzer campaign over the harness. */
static te_errno
fuzz(tsapi_case *c, bool long_run)
{
    tapi_fuzz_opt        o = tapi_fuzz_default_opt;
    tapi_fuzz_app       *app = NULL;
    tapi_fuzz_stats      stats;
    tapi_cybersec_report rep;
    te_vec               crashes = TE_VEC_INIT(tapi_fuzz_crash);
    te_string            sig = TE_STRING_INIT;
    te_string            pk = TE_STRING_INIT;
    te_string            seed = TE_STRING_INIT;
    te_string            v = TE_STRING_INIT;
    const char          *save = getenv("TE_TMP");
    te_errno             rc;

    tapi_cybersec_report_init(&rep);
    if (!tsapi_exists(c->ctx, c->dut->fuzz.ptr))
    {
        tsapi_case_skip(c, "no fuzzing build on the agent (clang)");
        rc = 0;
        goto out;
    }
    if ((rc = tsapi_case_fixture(c)) != 0)
        goto out;

    /* Seed: the genuine signature, key and message, 0x01-separated. */
    if ((rc = tsapi_read(c->ctx, tsapi_case_path(c, "Packages.sig"),
                         &sig)) != 0 ||
        (rc = tsapi_read(c->ctx, tsapi_case_path(c, "pk"), &pk)) != 0)
        goto out;
    te_string_append(&seed, "%s\x01%s\x01Package: libc\n", sig.ptr, pk.ptr);
    if ((rc = tsapi_mkdir(c->ctx, tsapi_case_path(c, "corpus"), 0755)) != 0 ||
        (rc = tsapi_mkdir(c->ctx, tsapi_case_path(c, "out"), 0755)) != 0 ||
        (rc = tsapi_write(c->ctx, tsapi_case_path(c, "corpus/genuine"),
                          seed.ptr)) != 0)
        goto out;

    o.kind = TAPI_FUZZ_LIBFUZZER;
    o.target = c->dut->fuzz.ptr;
    o.corpus_dir = tsapi_case_path(c, "corpus");
    o.output_dir = tsapi_case_path(c, "out");
    o.max_len = 2048;
    o.seed = 20261201;
    o.max_total_time = long_run ? 300 : 20;
    o.runs = long_run ? 0 : 50000;
    o.workdir = c->wd.ptr;

    rc = tapi_fuzz_do(c->ctx->factory, &o, (o.max_total_time + 60) * 1000,
                      &app);
    /* a fuzzer that found a crash exits non-zero: judge by the artifacts */
    if (rc != 0 && TE_RC_GET_ERROR(rc) != TE_ESHCMD)
        goto out;
    rc = tapi_fuzz_get_stats(app, &stats);
    if (rc != 0)
        goto out;
    tapi_fuzz_stats_log(&stats);
    /* verify is slow (byte-wise field arithmetic under ASan): a real
     * 20 s campaign makes a few hundred runs, a broken one a handful */
    rc = tapi_fuzz_check_progress(&stats, long_run ? 5000 : 300, 1, &rep);
    if (rc == 0)
        rc = tapi_fuzz_crashes_collect(c->ctx->factory, &o,
                                       save != NULL ? save : "/tmp", 30000,
                                       &crashes);
    if (rc == 0)
        rc = tapi_fuzz_crashes_check(&crashes, &rep);
    if (rc != 0)
        goto out;
    tapi_fuzz_crashes_log(&crashes);

    if (tapi_cybersec_report_verdict(&rep, TAPI_CYBERSEC_SEV_LOW, &v))
    {
        tapi_cybersec_report_log(&rep);
        tsapi_case_fail(c, v.ptr, "%llu execs, coverage %llu, %zu crashes",
                        (unsigned long long)stats.execs,
                        (unsigned long long)stats.coverage,
                        te_vec_size(&crashes));
    }
    else
    {
        tsapi_case_pass(c, "%llu execs (%llu/s), coverage %llu, corpus "
                        "%llu, no crash", (unsigned long long)stats.execs,
                        (unsigned long long)stats.execs_per_sec,
                        (unsigned long long)stats.coverage,
                        (unsigned long long)stats.corpus_size);
    }
out:
    (void)tapi_fuzz_destroy(app);
    tapi_fuzz_crashes_free(&crashes);
    tapi_cybersec_report_free(&rep);
    te_string_free(&sig);
    te_string_free(&pk);
    te_string_free(&seed);
    te_string_free(&v);
    return rc;
}

static te_errno
case_fuzz(tsapi_case *c)
{
    return fuzz(c, false);
}

static te_errno
case_fuzz_long(tsapi_case *c)
{
    return fuzz(c, true);
}

static const tsapi_case_def cases[] = {
    { "alloca_escape", case_alloca_escape, { "main.c:main", NULL } },
    { "shift_negative", case_shift_negative, { "fprime.c:prime_msb", NULL } },
    { "void_ptr_arith", case_void_ptr_arith,
      { "edsign.c:edsign_verify", "sha512.c:sha512_add", NULL } },
    { "arg_order", case_arg_order, { "fprime.c:fprime_from_bytes", NULL } },
    { "fuzz", case_fuzz, { NULL } },
    { "fuzz_long", case_fuzz_long, { NULL } },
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

    tsapi_evo_analysis_hint("analyzer/finding: analyzer findings triaged with a run; parser fuzzing.");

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
