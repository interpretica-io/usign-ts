/** @file
 * @brief Deployment: traced smoke verification (REQ-VERIFY-1, REQ-OBS-1)
 *
 * Runs the real usign.bin the prologue built, the executable QSDK ships. It
 * verifies the committed genuine fixture: usign.bin -V -q over the message,
 * public key and signature must exit 0. The run is traced (decision D4):
 * tsapi_trace_run runs it under strace and parses the trace, so the scenario
 * is observed and a trace it cannot read is a test error. usign.bin links the
 * libubox archive statically, so a link or load failure fails here too. The
 * -q flag keeps the verification result off stdout and stderr, which the
 * trace confirms (no field value is written, REQ-OBS-1).
 *
 * The message, key and signature are the fixtures under the suite source,
 * reachable through TS_TOPDIR on the localhost agent (decision D6).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "deployment/smoke"

#include "te_config.h"

#include <stdlib.h>

#include "tapi_test.h"
#include "tsapi_evo.h"
#include "te_string.h"
#include "tapi_job.h"
#include "tapi_devtool.h"
#include "tsapi_agent.h"
#include "tsapi_trace.h"

#include "deploy.h"

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    te_string           msg = TE_STRING_INIT;
    te_string           pub = TE_STRING_INIT;
    te_string           sig = TE_STRING_INIT;
    int                 exit_code = -1;
    size_t              n_syscalls = 0;

    TEST_START;

    tsapi_evo_analysis_hint(
        "Traced smoke verification. The real usign.bin verifies the genuine "
        "fixture under strace; it must exit 0 and the trace must be readable "
        "(REQ-VERIFY-1, REQ-OBS-1).");

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_deploy_smoke", &rpcs, &factory));

    TEST_STEP("Compose the fixture paths under TS_TOPDIR");
    if (topdir == NULL)
        TEST_FAIL("deployment: TS_TOPDIR is not set");
    te_string_append(&msg, "%s/%s", topdir, DEPLOY_MSG_REL);
    te_string_append(&pub, "%s/%s", topdir, DEPLOY_PUB_REL);
    te_string_append(&sig, "%s/%s", topdir, DEPLOY_SIG_REL);

    TEST_STEP("Run usign.bin -V over the genuine fixture under strace");
    {
        const char *target[] = { DEPLOY_USIGN_BIN, "-V", "-q",
                                 "-m", msg.ptr, "-p", pub.ptr, "-x", sig.ptr,
                                 NULL };

        CHECK_RC(tsapi_trace_run(factory, target, TAPI_DEVTOOL_TIMEOUT_MS,
                                 &exit_code, &n_syscalls));
    }

    TEST_STEP("Check usign verified the genuine signature and was observed");
    if (exit_code != 0)
        TEST_VERDICT("deployment: usign.bin exited %d, not 0 (the genuine "
                     "signature did not verify, or the archive did not link)",
                     exit_code);
    if (n_syscalls == 0)
        TEST_VERDICT("deployment: the smoke verification produced no trace");

    RING("deployment: traced smoke verification clean, %zu trace lines",
         n_syscalls);

    TEST_SUCCESS;

cleanup:

    te_string_free(&msg);
    te_string_free(&pub);
    te_string_free(&sig);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
