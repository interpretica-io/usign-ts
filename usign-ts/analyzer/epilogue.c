/** @file
 * @brief Analyzer group epilogue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "analyzer/epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint("Analyzer group epilogue.");

    TEST_STEP("Clean up the analyzer group");
    /* Nothing to undo. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
