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
#include "usign_probe.h"

int
main(int argc, char **argv)
{
    te_string           ta = TE_STRING_INIT;
    te_string           verdict = TE_STRING_INIT;
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    tapi_fs_accounts    acc = { .users = TE_VEC_INIT(tapi_fs_account), .gids = TE_VEC_INIT(uint32_t) };
    tapi_kernel_issues  ctl;
    tapi_kernel_issues  issues;

    TEST_START;
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/accounts: account database audit "
                            "of the IUT agent, with a fixture control.");

    TEST_STEP("Resolve the IUT agent");
    CHECK_RC(usign_ts_agent(USIGN_ROLE_IUT, &ta));
    CHECK_RC(usign_ts_factory(ta.ptr, "pco_baseline", &rpcs, &factory));

    TEST_STEP("Known-bad control: a passwd line with an inline hash");
    CHECK_RC(tapi_fs_accounts_audit_parse(
                 "root:x:0:0:root:/root:/bin/sh\n"
                 "ctl:$6$salt$hash:1000:1000::/home/ctl:/bin/sh\n",
                 NULL, &ctl));
    if (!usign_issues_has(&ctl, "fs.passwd-hash", NULL))
        TEST_VERDICT("control: inline hash in passwd not reported");

    TEST_STEP("Audit the accounts of the agent");
    CHECK_RC(tapi_fs_accounts_read(factory, &acc));
    if (!acc.present)
        TEST_SKIP("the agent has no /etc/passwd");
    CHECK_RC(tapi_fs_accounts_audit(factory, &issues));
    tapi_kernel_issues_log(&issues);

    TEST_STEP("Verdict");
    if (usign_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    tapi_fs_accounts_free(&acc);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    if (factory != NULL)
        tapi_job_factory_destroy(factory);
    if (rpcs != NULL)
        (void)rcf_rpc_server_destroy(rpcs);
    te_string_free(&ta);
    te_string_free(&verdict);
    TEST_END;
}
