/** @file
 * @brief Analyzer: status of the analyzer input
 *
 * The suite was built without a static-analyzer report for the pinned
 * revision (docs/inputs.md, docs/findings-intake.md: "input not
 * provided"). The analyzer group is therefore intentionally empty: there
 * are no analyzer findings to triage into tests. This single test
 * records that fact in the report, so the absence is explicit rather
 * than silent. When an analyzer report is supplied, each finding group
 * becomes a test here.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "analyzer/status"

#include "te_config.h"

#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "No static-analyzer report was provided for the pinned revision. "
        "The analyzer group is intentionally empty; this test records the "
        "absence so it is explicit in the report.");

    TEST_STEP("Record that no analyzer report was provided");
    RING("analyzer: no analyzer report was provided for the pinned revision "
         "(docs/inputs.md); the group is intentionally empty");

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
