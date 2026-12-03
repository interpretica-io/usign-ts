/** @file
 * @brief Host-baseline group prologue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "host-baseline/prologue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "Host-baseline group. It audits the posture of the IUT agent host: "
        "the accounts, the filesystem permissions, and the per-process "
        "owning user. It is the first group of the suite.");

    TEST_STEP("Prepare the host-baseline group");
    /* The checks act on the live agent host. No setup is required. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
