/** @file
 * @brief Deployment group epilogue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "deployment/epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint("Deployment group epilogue.");

    TEST_STEP("Clean up the deployment group");
    /* The build area under /tmp is left in place; a re-run reuses the
     * fetched source and rebuilds. Nothing to undo. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
