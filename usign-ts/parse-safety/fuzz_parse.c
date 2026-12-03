/** @file
 * @brief Parse-safety: the fuzzing campaign (REQ-SEC-1, REQ-SEC-2)
 *
 * Drives the libFuzzer target the prologue built, through tapi_fuzz
 * (tsf-fuzz), under AddressSanitizer. The campaign runs single-process, not
 * in fork mode (decision D7): the tapi_fuzz built on lasirena does not parse
 * the fork-mode periodic stats and -fork does not persist crashing inputs, so
 * a forked campaign can fuzz hard yet show zero progress and zero collected
 * artifacts. A single-process libFuzzer saves the first defect it hits as a
 * crash-/oom-/leak- artifact under the artifact prefix and prints the final
 * stat:: block that every tapi_fuzz build parses, and tapi_fuzz_wait ignores
 * the non-zero exit of a fuzzer that found something.
 *
 * The campaign "really fuzzed" when either the progress check passes (enough
 * execs and coverage) or a collected artifact is a real defect (its basename
 * is crash-/oom-/leak-, or the replay reproduced a fault, or the signature
 * names a usign parse frame or a resource fault). The pinned revision is a
 * small, stable ed25519 tool, so the expected outcome is a clean campaign that
 * makes progress and finds no defect; progress alone then passes. The
 * iteration fails only when the campaign neither progressed nor reached the
 * parser (a harness that never ran). Crashes are logged, never enumerated into
 * TRC (decision D7). No hand-rolled fuzzer, no parsed output.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "parse-safety/fuzz_parse"

#include "te_config.h"

#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "te_vector.h"
#include "tsapi_evo.h"
#include "tapi_fuzz.h"
#include "tapi_fuzz_crash.h"
#include "tapi_cybersec.h"
#include "tsapi_agent.h"

#include "psafety.h"

/* A real 60-second single-process libFuzzer campaign over a clean parser
 * executes far more than this. */
#define FUZZ_MIN_EXECS      1000
#define FUZZ_MIN_COVERAGE   1
#define FUZZ_SECONDS        60
#define FUZZ_RSS_LIMIT_MB   2048

/*
 * Whether any collected artifact proves the harness reached and ran usign's
 * parser. A clean pin is expected to produce none of these (progress alone
 * carries the pass), but if a defect is hit the campaign is still real when:
 *  - libFuzzer saved the input as a defect (a crash-, oom- or leak- artifact);
 *  - the replay reproduced a sanitizer error or a fatal signal
 *    (tapi_sanitizer_report::kind is not NONE);
 *  - the signature names a DUT parse frame (base64 / b64_decode / usign) or a
 *    resource fault the parser itself produces (stack overflow, OOM).
 * A non-reproducing non-defect (kind NONE, content-hash name) does not count.
 * No crash is enumerated into TRC; crashes stay logged (D7).
 */
static bool
fuzz_crash_reached_dut(te_vec *crashes)
{
    tapi_fuzz_crash *c;

    TE_VEC_FOREACH(crashes, c)
    {
        const char *sig = c->report.signature;
        const char *name = NULL;

        if (c->artifact != NULL)
        {
            name = strrchr(c->artifact, '/');
            name = (name != NULL) ? name + 1 : c->artifact;
        }

        if (name != NULL &&
            (strncmp(name, "crash-", 6) == 0 ||
             strncmp(name, "oom-", 4) == 0 ||
             strncmp(name, "leak-", 5) == 0))
            return true;

        if (c->report.kind != TAPI_SANITIZER_NONE)
            return true;

        if (sig != NULL &&
            (strstr(sig, "base64") != NULL ||
             strstr(sig, "b64_decode") != NULL ||
             strstr(sig, "usign") != NULL ||
             strstr(sig, "stack-overflow") != NULL ||
             strstr(sig, "out-of-memory") != NULL))
            return true;
    }
    return false;
}

int
main(int argc, char **argv)
{
    rcf_rpc_server      *rpcs = NULL;
    tapi_job_factory_t  *factory = NULL;
    tapi_fuzz_app       *app = NULL;
    tapi_fuzz_stats      stats;
    tapi_fuzz_opt        opt = tapi_fuzz_default_opt;
    tapi_cybersec_report progress;      /* a finding here fails the test */
    tapi_cybersec_report crashes_rep;   /* logged, never fails (D7) */
    te_vec               crashes = TE_VEC_INIT(tapi_fuzz_crash);
    te_string            verdict = TE_STRING_INIT;
    bool                 progressed;
    bool                 reached_dut;
    /*
     * Run single-process, not in fork mode (decision D7). -malloc_limit_mb
     * makes an oversized-allocation (OOM) class abort deterministically as a
     * saved oom- artifact; opt.rss_limit_mb catches a growing allocation.
     */
    const char          *extra_args[] = { "-malloc_limit_mb=2048" };

    TEST_START;

    tsapi_evo_analysis_hint(
        "Fuzzing campaign over usign's signature / public-key parser (its "
        "base64 decoder) under AddressSanitizer, single-process. The pinned "
        "revision is a small, stable tool, so the campaign is expected to make "
        "progress and find no defect. It really fuzzed if it progressed or "
        "reached a DUT defect; any crash is logged, not failed (decision D7).");

    tapi_cybersec_report_init(&progress);
    tapi_cybersec_report_init(&crashes_rep);

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_fuzz", &rpcs, &factory));

    TEST_STEP("Run the libFuzzer campaign (single-process)");
    opt.kind = TAPI_FUZZ_LIBFUZZER;
    opt.target = PSAFETY_TARGET;
    opt.corpus_dir = PSAFETY_CORPUS;
    opt.output_dir = PSAFETY_ARTIFACTS;
    opt.max_total_time = FUZZ_SECONDS;
    opt.max_len = 4096;
    opt.rss_limit_mb = FUZZ_RSS_LIMIT_MB;
    opt.extra_args = extra_args;
    opt.n_extra_args = TE_ARRAY_LEN(extra_args);
    opt.workdir = TSAPI_BUILD_OUT;
    CHECK_RC(tapi_fuzz_do(factory, &opt, (FUZZ_SECONDS + 60) * 1000, &app));

    TEST_STEP("Read the campaign statistics and the progress check");
    CHECK_RC(tapi_fuzz_get_stats(app, &stats));
    tapi_fuzz_stats_log(&stats);
    CHECK_RC(tapi_fuzz_check_progress(&stats, FUZZ_MIN_EXECS,
                                      FUZZ_MIN_COVERAGE, &progress));

    TEST_STEP("Collect and log the crashes (not a failure here, D7)");
    CHECK_RC(tapi_fuzz_crashes_collect(factory, &opt, NULL, 60000, &crashes));
    tapi_fuzz_crashes_log(&crashes);
    (void)tapi_fuzz_crashes_check(&crashes, &crashes_rep);
    tapi_cybersec_report_log(&crashes_rep);

    TEST_STEP("Verdict: the campaign really fuzzed if it progressed or reached "
              "a DUT defect");
    /* report_verdict returns true when the progress check recorded a finding,
     * i.e. the campaign did not progress. */
    progressed = !tapi_cybersec_report_verdict(&progress,
                                               TAPI_CYBERSEC_SEV_LOW,
                                               &verdict);
    reached_dut = fuzz_crash_reached_dut(&crashes);

    /* Fail only when the campaign neither progressed nor reached a DUT defect:
     * that is a harness that never ran the parser. TEST_VERDICT longjmps to
     * the single cleanup below, which frees everything exactly once. The fail
     * branch must not free any of them first: doing so double-frees and
     * re-destroys the RPC server and factory, which cores the test binary.
     * verdict.ptr is formatted before the jump. */
    if (!progressed && !reached_dut)
        TEST_VERDICT("parse-safety: the campaign neither progressed nor "
                     "reached a usign parse defect; the harness did not run "
                     "the parser: %s", verdict.ptr != NULL ? verdict.ptr : "");

    RING("parse-safety: campaign fuzzed (progressed=%s, dut-defect=%s), "
         "%llu execs, coverage %llu, %llu crash artifacts",
         progressed ? "yes" : "no", reached_dut ? "yes" : "no",
         (unsigned long long)stats.execs,
         (unsigned long long)stats.coverage,
         (unsigned long long)stats.crashes);

    TEST_SUCCESS;

cleanup:

    te_string_free(&verdict);
    tapi_fuzz_crashes_free(&crashes);
    tapi_cybersec_report_free(&progress);
    tapi_cybersec_report_free(&crashes_rep);
    (void)tapi_fuzz_destroy(app);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
