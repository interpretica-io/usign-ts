/** @file
 * @brief Host-posture baseline: /etc/passwd and the account database
 *
 * tapi_fs_accounts_audit() on the IUT agent: hashes in world-readable /etc/passwd, empty passwords, weak hashes, extra UID 0. Known-bad control: a fixture passwd with an inline hash must be reported.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "host-baseline/accounts"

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

int
main(int argc, char **argv)
{
    tsapi_ctx           ctx = TSAPI_CTX_INIT;
    te_string           verdict = TE_STRING_INIT;
    tapi_fs_accounts    acc = { .users = TE_VEC_INIT(tapi_fs_account), .gids = TE_VEC_INIT(uint32_t) };
    tapi_kernel_issues  ctl;
    tapi_kernel_issues  issues;

    TEST_START;
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/accounts: account database audit "
                            "of the IUT agent, with a fixture control.");

    TEST_STEP("Resolve the IUT agent");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_baseline"));

    TEST_STEP("Known-bad control: a passwd line with an inline hash");
    CHECK_RC(tapi_fs_accounts_audit_parse(
                 "root:x:0:0:root:/root:/bin/sh\n"
                 "ctl:$6$salt$hash:1000:1000::/home/ctl:/bin/sh\n",
                 NULL, &ctl));
    if (!tsapi_issues_has(&ctl, "fs.passwd-hash", NULL))
        TEST_VERDICT("control: inline hash in passwd not reported");

    TEST_STEP("Audit the accounts of the agent");
    CHECK_RC(tapi_fs_accounts_read(ctx.factory, &acc));
    if (!acc.present)
        TEST_SKIP("the agent has no /etc/passwd");
    CHECK_RC(tapi_fs_accounts_audit(ctx.factory, &issues));
    tapi_kernel_issues_log(&issues);

    TEST_STEP("Verdict");
    if (tsapi_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    tapi_fs_accounts_free(&acc);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    tsapi_ctx_close(&ctx);
    te_string_free(&verdict);
    TEST_END;
}
