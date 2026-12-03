/** @file
 * @brief Analyzer group prologue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "analyzer/prologue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint("Analyzer group prologue.");

    TEST_STEP("Prepare the analyzer group");
    /* No analyzer report was provided; nothing to set up. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
