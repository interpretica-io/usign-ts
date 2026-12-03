/** @file
 * @brief Sig-verify group prologue: build the checker
 *
 * Fetches the pinned usign source and compiles the ed25519 verification
 * checker from the DUT verify primitives (edsign.c and the rest, with the
 * in-tree base64 decoder) with tapi_cc (tsf-devtool). The checker encodes the
 * accept or reject expectation and exits accordingly, so the battery reads
 * only its exit code (decision D3). The build is idempotent and shares the
 * fetched source with the deployment group, so this group also runs on its
 * own.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "sig-verify/prologue"

#include "te_config.h"

#include <stdlib.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tapi_cc.h"
#include "tapi_devtool.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "sigver.h"

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    te_string           check_src = TE_STRING_INIT;

    TEST_START;

    tsapi_evo_analysis_hint(
        "Sig-verify group. It builds the ed25519 verification checker from "
        "usign's verify primitives and runs it over a battery of genuine and "
        "known-bad signature fixtures (REQ-VERIFY-1).");

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_sigver", &rpcs, &factory));

    TEST_STEP("Fetch the pinned usign source");
    CHECK_RC(tsapi_build_mkdirs(factory));
    CHECK_RC(tsapi_build_fetch_usign(factory));

    TEST_STEP("Compile the checker from the DUT verify primitives");
    if (topdir == NULL)
        TEST_FAIL("sig-verify: TS_TOPDIR is not set");
    te_string_append(&check_src, "%s/usign-ts/sig-verify/sig_check.c", topdir);
    {
        const char *sources[] = { check_src.ptr, TSAPI_USIGN_CORE_SOURCES };
        const char *includes[] = { TSAPI_USIGN_SRC };
        tapi_cc_opt opt = tapi_cc_default_opt;
        tapi_cc_app *app = NULL;

        opt.sources = sources;
        opt.n_sources = TE_ARRAY_LEN(sources);
        opt.include_dirs = includes;
        opt.n_include_dirs = TE_ARRAY_LEN(includes);
        opt.std = "gnu99";
        opt.output = SIGVER_CHECK;
        opt.workdir = TSAPI_BUILD_OUT;

        CHECK_RC(tapi_cc_do(factory, &opt, TAPI_DEVTOOL_TIMEOUT_MS, &app));
        (void)tapi_cc_destroy(app);
    }

    TEST_SUCCESS;

cleanup:

    te_string_free(&check_src);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
