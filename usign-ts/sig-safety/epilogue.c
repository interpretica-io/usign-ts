/** @file
 * @brief Signature-verification Group
 *
 * sig-safety group epilogue: the probe is stateless (it builds and tests
 * in its own build/ dir), so nothing is left to tear down.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "sig-safety/epilogue"

#include "te_config.h"

#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "sig-safety group epilogue. The probe is stateless; nothing to "
        "clean up at group level.");

    TEST_STEP("Finalize the sig-safety group");

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
