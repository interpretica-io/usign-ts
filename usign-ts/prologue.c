/** @file
 * @brief Test suite prologue
 *
 * Resolves the agent roles, logs the topology, and builds the DUT once on
 * the IUT agent (tsapi_dut_build: usign and libubox fetched by commit and
 * compiled with tapi_cc into the release, package, coverage, sanitizer
 * and fuzzing variants), so the tests only run usign.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "prologue"

#include "te_config.h"

#include <stdlib.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_dut.h"

int
main(int argc, char **argv)
{
    tsapi_ctx   ctx = TSAPI_CTX_INIT;
    tsapi_dut   dut = TSAPI_DUT_INIT;
    const char *host = getenv("TE_IUT");

    TEST_START;

    tsapi_evo_analysis_hint("Suite prologue: agent topology and DUT build.");

    TEST_STEP("Resolve the IUT role");
    if (tsapi_ctx_open(&ctx, "pco_prologue") != 0)
        TEST_VERDICT("required role IUT has no running agent");
    TEST_ARTIFACT("topology: IUT -> %s (%s), uid %u gid %u, suite at %s",
                  ctx.ta.ptr, host != NULL && *host != '\0' ? host : "local",
                  ctx.uid, ctx.gid, ctx.top.ptr);

    TEST_STEP("Build the DUT on the IUT agent");
    if (tsapi_dut_build(&ctx, &dut) != 0)
        TEST_VERDICT("DUT build failed on the IUT agent");
    TEST_ARTIFACT("DUT: usign %s at %s%s%s", dut.mode, dut.rev.ptr,
                  dut.patches.len > 0 ? ", patches from " : "",
                  te_string_value(&dut.patches));

    TEST_SUCCESS;

cleanup:
    tsapi_dut_free(&dut);
    tsapi_ctx_close(&ctx);
    TEST_END;
}
