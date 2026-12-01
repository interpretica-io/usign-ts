/** @file
 * @brief Host-posture baseline: account integrity
 *
 * Cross-check of the parsed accounts: more than one UID 0, and an account other than root with UID 0 or a login shell on UID 0. Kept apart from the hash audit so a duplicate root is told apart from a weak hash. Known-bad control: a fixture with two UID 0 accounts.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "host-baseline/account_integrity"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_fs.h"
#include "tapi_fs_perm.h"
#include "tapi_fs_secrets.h"
#include "tapi_kernel_issue.h"

#include "tsapi_evo.h"
#include "tsapi_agent.h"

/** Add an issue for every UID 0 account but root. */
static void
uid0_check(const tapi_fs_accounts *acc, tapi_kernel_issues *issues)
{
    const tapi_fs_account *a;

    TE_VEC_FOREACH(&acc->users, a)
    {
        if (a->uid == 0 && strcmp(a->name, "root") != 0)
            tapi_kernel_issues_add(issues, "accounts.extra-uid0", a->name,
                                   "account with user ID 0 besides root");
    }
}

int
main(int argc, char **argv)
{
    tsapi_ctx           ctx = TSAPI_CTX_INIT;
    te_string           verdict = TE_STRING_INIT;
    tapi_fs_accounts    acc = { .users = TE_VEC_INIT(tapi_fs_account), .gids = TE_VEC_INIT(uint32_t) };
    tapi_fs_accounts    fix = { .users = TE_VEC_INIT(tapi_fs_account), .gids = TE_VEC_INIT(uint32_t) };
    tapi_kernel_issues  ctl;
    tapi_kernel_issues  issues;

    TEST_START;
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/account_integrity: duplicate "
                            "UID 0 accounts on the IUT agent.");

    TEST_STEP("Resolve the IUT agent");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_baseline"));

    TEST_STEP("Known-bad control: two UID 0 accounts");
    CHECK_RC(tapi_fs_accounts_parse("root:x:0:0::/root:/bin/sh\n"
                                    "toor:x:0:0::/root:/bin/sh\n",
                                    NULL, &fix));
    uid0_check(&fix, &ctl);
    if (!tsapi_issues_has(&ctl, "accounts.extra-uid0", "toor"))
        TEST_VERDICT("control: duplicate UID 0 not reported");

    TEST_STEP("Read and cross-check the accounts of the agent");
    CHECK_RC(tapi_fs_accounts_read(ctx.factory, &acc));
    if (!acc.present)
        TEST_SKIP("the agent has no /etc/passwd");
    uid0_check(&acc, &issues);
    tapi_kernel_issues_log(&issues);

    TEST_STEP("Verdict");
    if (tsapi_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    tapi_fs_accounts_free(&acc);
    tapi_fs_accounts_free(&fix);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    tsapi_ctx_close(&ctx);
    te_string_free(&verdict);
    TEST_END;
}
