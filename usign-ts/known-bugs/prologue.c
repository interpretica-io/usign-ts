/** @file
 * @brief Known-bugs group prologue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "known-bugs/prologue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "Known-bugs group. No reproduced finding exists against usign at "
        "the pinned revision, so the group is minimal; nothing to set up.");

    TEST_STEP("Prepare the known-bugs group");
    /* No reproduced finding to build a target for; nothing to set up. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
