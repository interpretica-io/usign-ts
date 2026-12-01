/** @file
 * @brief Test suite prologue
 *
 * Resolves every agent role the suite needs, logs the topology, and
 * builds the DUT once on the IUT agent (scripts/build-dut.sh: release,
 * package, coverage and sanitizer builds of usign at the QSDK pin), so
 * the tests themselves only run usign.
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
#include "usign_probe.h"

int
main(int argc, char **argv)
{
    te_string ta = TE_STRING_INIT;
    te_string out = TE_STRING_INIT;
    int       ec = -1;

    TEST_START;

    tsapi_evo_analysis_hint("Suite prologue: agent topology and DUT build.");

    TEST_STEP("Resolve the IUT role");
    if (usign_ts_agent(USIGN_ROLE_IUT, &ta) != 0)
        TEST_VERDICT("required role IUT has no running agent");
    TEST_ARTIFACT("topology: IUT -> %s (%s)", ta.ptr,
                  getenv("TE_IUT") != NULL && *getenv("TE_IUT") != '\0' ?
                  getenv("TE_IUT") : "local");

    TEST_STEP("Build the DUT on the IUT agent");
    CHECK_RC(usign_probe_run(ta.ptr, "scripts/build-dut.sh", NULL,
                             USIGN_PROBE_TIMEOUT_MS, &out, &ec));
    if (ec != 0)
        TEST_VERDICT("DUT build failed on the IUT agent");

    TEST_SUCCESS;

cleanup:
    te_string_free(&ta);
    te_string_free(&out);
    TEST_END;
}
