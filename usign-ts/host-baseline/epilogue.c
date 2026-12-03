/** @file
 * @brief Host-baseline group epilogue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "host-baseline/epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint("Host-baseline group epilogue.");

    TEST_STEP("Clean up the host-baseline group");
    /* The checks read the host and change nothing. No cleanup is required. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
