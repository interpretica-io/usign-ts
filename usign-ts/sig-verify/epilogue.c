/** @file
 * @brief Sig-verify group epilogue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "sig-verify/epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint("Sig-verify group epilogue.");

    TEST_STEP("Clean up the sig-verify group");
    /* The checker lives under the build area on the agent; nothing to undo. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
