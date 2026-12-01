/** @file
 * @brief Deployment as QSDK/OpenWrt does it
 *
 * Stages usign, libubox, opkg-key and the build key the way the OpenWrt 21.02 package recipes do (deploy/README.md), then checks files, dependencies and opkg's own verification path.
 *
 * The case runs on the IUT agent (probes/deploy.sh); the shipped usign binary
 * is run under strace and its trace is checked, then the coverage build
 * proves the flagged lines were executed. Requirements per case are in
 * package.xml and docs/traceability.md.
 *
 * @param case_name Probe case.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "deployment/deploy"

#include "te_config.h"

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "usign_probe.h"

int
main(int argc, char **argv)
{
    const char        *case_name;
    te_string          verdict = TE_STRING_INIT;
    te_string          hint = TE_STRING_INIT;
    usign_case_status  st;

    TEST_START;
    TEST_GET_STRING_PARAM(case_name);

    te_string_append(&hint, "deployment/deploy case=%s: see the probe and "
                     "docs/findings-intake.md for the expected behaviour "
                     "and the evidence of each case.", case_name);
    tsapi_evo_analysis_hint(te_string_value(&hint));

    TEST_STEP("Run case %s on the IUT agent", case_name);
    CHECK_RC(usign_case_run("probes/deploy.sh", case_name, &st, &verdict));

    TEST_STEP("Verdict");
    if (st == USIGN_CASE_SKIP)
        TEST_SKIP("%s", te_string_value(&verdict));
    if (st == USIGN_CASE_FAIL)
        TEST_VERDICT("%s", te_string_value(&verdict));

    TEST_SUCCESS;

cleanup:

    te_string_free(&verdict);
    te_string_free(&hint);

    TEST_END;
}
