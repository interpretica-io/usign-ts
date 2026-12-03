/** @file
 * @brief Host-baseline: account audit
 *
 * The audit reads @c /etc/passwd and @c /etc/shadow on the IUT agent
 * through tapi_fs_accounts_audit() (tsf-fs) and reports empty passwords,
 * weak hashes, hashes left in @c passwd, and non-root UID-0 accounts into
 * a tapi_kernel_issues list. The verdict is built from the stable check
 * ids, so conf/trc.xml can match a known finding (decision D3, no script
 * or parsed command output).
 *
 * Two iterations:
 *  - audit:   the live agent host. A finding fails the iteration.
 *  - control: a crafted passwd/shadow pair with one of each weakness,
 *             audited through tapi_fs_accounts_audit_parse(). The check
 *             must report all four, which proves it is not vacuous. The
 *             control uses no real account material.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "host-baseline/accounts"

#include "te_config.h"

#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tapi_kernel_issue.h"
#include "tapi_fs_secrets.h"
#include "tsapi_agent.h"

typedef enum accounts_scenario {
    ACCOUNTS_SCENARIO_AUDIT,
    ACCOUNTS_SCENARIO_CONTROL,
} accounts_scenario;

#define ACCOUNTS_SCENARIO_LIST \
    { "audit",   ACCOUNTS_SCENARIO_AUDIT   }, \
    { "control", ACCOUNTS_SCENARIO_CONTROL }

/*
 * A crafted account database for the control iteration. It holds one
 * instance of each weakness the audit must detect. It is invented text,
 * not a copy of any host's accounts, and the hashes are not real.
 */
static const char control_passwd[] =
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    /* a second UID-0 account: fs.uid0 */
    "backdoor:x:0:0:backdoor:/root:/bin/sh\n"
    /* a hash left in passwd, which anyone can read: fs.passwd-hash */
    "legacy:$1$abcdefgh$0123456789012345678901:1001:1001::/home/legacy:/bin/sh\n";

static const char control_shadow[] =
    "root:$6$abcdefghijklmnop$0123456789012345678901234567890123456789012345"
    "678901234567890:19000:0:99999:7:::\n"
    /* no password at all: fs.empty-password */
    "openacct::19000:0:99999:7:::\n"
    /* an MD5 hash, which falls fast: fs.weak-hash */
    "weakacct:$1$abcdefgh$0123456789012345678901:19000:0:99999:7:::\n";

/* The check ids the control must raise. */
static const char *const control_expected[] = {
    "fs.uid0",
    "fs.passwd-hash",
    "fs.empty-password",
    "fs.weak-hash",
};

static void
run_audit(void)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    tapi_kernel_issues  issues;
    te_string           verdict = TE_STRING_INIT;

    tapi_kernel_issues_init(&issues);

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_accounts", &rpcs, &factory));

    TEST_STEP("Audit the accounts of the agent host");
    CHECK_RC(tapi_fs_accounts_audit(factory, &issues));

    tapi_kernel_issues_log(&issues);

    if (tapi_kernel_issues_verdict(&issues, &verdict))
    {
        te_string            saved = TE_STRING_INIT;
        te_string_append(&saved, "%s", verdict.ptr);
        te_string_free(&verdict);
        tapi_kernel_issues_free(&issues);
        tsapi_agent_factory_free(rpcs, factory);
        TEST_VERDICT("account posture: %s", saved.ptr);
    }

    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    tsapi_agent_factory_free(rpcs, factory);
}

static void
run_control(void)
{
    tapi_kernel_issues issues;
    te_string          verdict = TE_STRING_INIT;
    size_t             i;

    tapi_kernel_issues_init(&issues);

    TEST_STEP("Audit a crafted account database with one of each weakness");
    CHECK_RC(tapi_fs_accounts_audit_parse(control_passwd, control_shadow,
                                          &issues));

    tapi_kernel_issues_log(&issues);
    (void)tapi_kernel_issues_verdict(&issues, &verdict);

    TEST_STEP("Check that every planted weakness was detected");
    if (verdict.ptr == NULL)
    {
        tapi_kernel_issues_free(&issues);
        TEST_VERDICT("control: the account audit reported nothing");
    }

    for (i = 0; i < TE_ARRAY_LEN(control_expected); i++)
    {
        if (strstr(verdict.ptr, control_expected[i]) == NULL)
        {
            te_string saved = TE_STRING_INIT;
            te_string_append(&saved, "%s", control_expected[i]);
            te_string_free(&verdict);
            tapi_kernel_issues_free(&issues);
            TEST_VERDICT("control: the account audit missed %s", saved.ptr);
        }
    }

    RING("control: all planted weaknesses detected (%s)", verdict.ptr);

    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
}

int
main(int argc, char **argv)
{
    accounts_scenario scenario;

    TEST_START;

    TEST_STEP("Parse the scenario parameter");
    TEST_GET_ENUM_PARAM(scenario, ACCOUNTS_SCENARIO_LIST);

    tsapi_evo_analysis_hint(
        "Account audit of the IUT agent host. The audit iteration fails on "
        "a real weakness; the control iteration proves the check detects "
        "a planted weakness.");

    switch (scenario)
    {
        case ACCOUNTS_SCENARIO_AUDIT:
            run_audit();
            break;

        case ACCOUNTS_SCENARIO_CONTROL:
            run_control();
            break;

        default:
            TEST_FAIL("unknown scenario value: %d", scenario);
    }

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
