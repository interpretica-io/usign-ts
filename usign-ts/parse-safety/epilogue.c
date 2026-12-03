/** @file
 * @brief Parse-safety group epilogue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "parse-safety/epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint("Parse-safety group epilogue.");

    TEST_STEP("Clean up the parse-safety group");
    /* Any inputs the campaign saves stay on the agent under the build area
     * and are never copied into the repo (decision D5). Nothing to undo. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
