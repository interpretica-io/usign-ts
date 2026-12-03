/** @file
 * @brief Parse-safety group prologue: build the fuzz target
 *
 * Fetches the pinned usign source (lib/tsapi_build) and compiles the libFuzzer
 * harness with tapi_cc under -fsanitize=fuzzer,address against usign's in-tree
 * base64 decoder into the fuzz target that tapi_fuzz drives and the boundary
 * driver replays. The build goes through tapi_cc, not a shell script (decision
 * D3, which this rebuild exists to satisfy).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "parse-safety/prologue"

#include "te_config.h"

#include <stdlib.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tapi_cc.h"
#include "tapi_devtool.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "psafety.h"

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    te_string           harness_src = TE_STRING_INIT;

    TEST_START;

    tsapi_evo_analysis_hint(
        "Parse-safety group. It builds usign's signature / public-key parser "
        "(its in-tree base64 decoder) into a libFuzzer target under "
        "AddressSanitizer, drives it with tapi_fuzz, and replays crafted "
        "boundary inputs against it.");

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_psafety", &rpcs, &factory));

    TEST_STEP("Create the corpus directories");
    {
        const char *mk[] = { "mkdir", "-p", PSAFETY_CORPUS,
                             PSAFETY_ARTIFACTS, NULL };
        int code = -1;
        CHECK_RC(tsapi_build_run_prog(factory, mk, &code));
        if (code != 0)
            TEST_FAIL("parse-safety: cannot create the corpus directories");
    }

    TEST_STEP("Build the libFuzzer target under AddressSanitizer");
    if (topdir == NULL)
        TEST_FAIL("parse-safety: TS_TOPDIR is not set");
    te_string_append(&harness_src, "%s/%s", topdir, TSAPI_FUZZ_HARNESS_REL);
    CHECK_RC(tsapi_build_asan_target(factory, harness_src.ptr,
                                     PSAFETY_TARGET));

    TEST_SUCCESS;

cleanup:

    te_string_free(&harness_src);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
