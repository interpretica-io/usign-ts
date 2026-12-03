/** @file
 * @brief Deployment group prologue: fetch and build (decision D1)
 *
 * Reproduces the usign build on the IUT agent. It fetches the pinned usign
 * source and its dependencies, builds json-c and libubox static, and builds
 * usign.bin with cmake the way the QSDK recipe builds it (-DUSE_LIBUBOX=on),
 * linking the libubox static archive by full path so usign.bin carries no
 * libubox.so.N runtime dependency (the pattern's static-dependency rule). It
 * then compiles a minimal consumer from the DUT verify primitives with
 * tapi_cc (tsf-devtool), not a shell script (decision D3). A failure here is a
 * deployment failure, not a skip (decision D1, Step 5).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "deployment/prologue"

#include "te_config.h"

#include <stdlib.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tapi_cc.h"
#include "tapi_devtool.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "deploy.h"

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    te_string           consumer_src = TE_STRING_INIT;

    TEST_START;

    tsapi_evo_analysis_hint(
        "Deployment group. It reproduces the usign build on the IUT agent "
        "(decision D1): fetch the pinned source, build json-c and libubox "
        "static, build usign.bin the QSDK way with the libubox archive linked "
        "by full path, and compile a minimal consumer from the DUT verify "
        "primitives. A build or link failure fails the group.");

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_deploy", &rpcs, &factory));

    TEST_STEP("Fetch the pinned source and build usign.bin (QSDK way)");
    CHECK_RC(tsapi_build_usign_bin(factory));

    TEST_STEP("Compile the minimal consumer from the DUT verify primitives");
    if (topdir == NULL)
        TEST_FAIL("deployment: TS_TOPDIR is not set");
    te_string_append(&consumer_src, "%s/usign-ts/deployment/consumer.c",
                     topdir);
    {
        const char *sources[] = { consumer_src.ptr, TSAPI_USIGN_CORE_SOURCES };
        const char *includes[] = { TSAPI_USIGN_SRC };
        tapi_cc_opt opt = tapi_cc_default_opt;
        tapi_cc_app *app = NULL;

        opt.sources = sources;
        opt.n_sources = TE_ARRAY_LEN(sources);
        opt.include_dirs = includes;
        opt.n_include_dirs = TE_ARRAY_LEN(includes);
        opt.std = "gnu99";
        opt.output = DEPLOY_CONSUMER;
        opt.workdir = TSAPI_BUILD_OUT;

        CHECK_RC(tapi_cc_do(factory, &opt, TAPI_DEVTOOL_TIMEOUT_MS, &app));
        (void)tapi_cc_destroy(app);
    }

    TEST_SUCCESS;

cleanup:

    te_string_free(&consumer_src);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
