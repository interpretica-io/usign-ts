/** @file
 * @brief Signature-verification Group
 *
 * sig-safety group prologue: make sure there is a Test Agent to run the
 * sig-audit probe on, and skip the group otherwise.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "sig-safety/prologue"

#include "te_config.h"

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "usign_probe.h"

int
main(int argc, char **argv)
{
    te_string ta = TE_STRING_INIT;

    TEST_START;

    tsapi_evo_analysis_hint(
        "sig-safety group prologue. Checking a Test Agent is available to "
        "run the sig-audit probe (sig-audit/run.sh).");

    TEST_STEP("Find a Test Agent");
    if (usign_probe_first_ta(&ta) != 0 || ta.ptr == NULL)
        TEST_SKIP("No Test Agent to run the sig-audit probe on");

    TEST_SUCCESS;

cleanup:

    te_string_free(&ta);

    TEST_END;
}
