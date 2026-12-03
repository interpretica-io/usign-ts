/** @file
 * @brief Host-baseline: filesystem-permission audit
 *
 * The audit walks the root filesystem of the IUT agent, reads its
 * accounts, and checks the permissions through tapi_fs_perm_audit
 * (tsf-fs). It reports setuid and setgid programs that are not expected,
 * files anyone can write, directories anyone can write without the
 * sticky bit, files nobody owns, device nodes out of place, and
 * sensitive paths that are too open, into a tapi_kernel_issues list. No
 * command output is parsed in the test (decision D3).
 *
 * Two iterations:
 *  - audit:   the live agent host. A finding fails the iteration.
 *  - control: one crafted world-writable file, parsed into an entry and
 *             checked through tapi_fs_perm_check. The check must report
 *             fs.world-writable, which proves it is not vacuous. The
 *             control touches no real file.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "host-baseline/fs_perms"

#include "te_config.h"

#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "te_vector.h"
#include "tsapi_evo.h"
#include "tapi_kernel_issue.h"
#include "tapi_fs.h"
#include "tapi_fs_perm.h"
#include "tsapi_agent.h"

typedef enum fs_perms_scenario {
    FS_PERMS_SCENARIO_AUDIT,
    FS_PERMS_SCENARIO_CONTROL,
} fs_perms_scenario;

#define FS_PERMS_SCENARIO_LIST \
    { "audit",   FS_PERMS_SCENARIO_AUDIT   }, \
    { "control", FS_PERMS_SCENARIO_CONTROL }

/*
 * One crafted entry in the stat format tapi_fs_walk uses:
 *   mode|uid|gid|size|nlink|inode|mtime|path
 * The mode 0x81b6 is a regular file (0100000) with 0666: anyone can
 * write it. The path is invented; no such file is created or read.
 */
static const char control_entry[] =
    "81b6|0|0|64|1|900001|1700000000|/etc/cron.d/wideopen\n";

/* The check id the control must raise. */
#define FS_PERMS_CONTROL_EXPECTED  "fs.world-writable"

static void
run_audit(void)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    tapi_kernel_issues  issues;
    te_string           verdict = TE_STRING_INIT;

    tapi_kernel_issues_init(&issues);

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_fs_perms", &rpcs, &factory));

    TEST_STEP("Walk the root filesystem and check its permissions");
    CHECK_RC(tapi_fs_perm_audit(factory, NULL, &issues));

    tapi_kernel_issues_log(&issues);

    if (tapi_kernel_issues_verdict(&issues, &verdict))
    {
        te_string saved = TE_STRING_INIT;
        te_string_append(&saved, "%s", verdict.ptr);
        te_string_free(&verdict);
        tapi_kernel_issues_free(&issues);
        tsapi_agent_factory_free(rpcs, factory);
        TEST_VERDICT("filesystem posture: %s", saved.ptr);
    }

    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    tsapi_agent_factory_free(rpcs, factory);
}

static void
run_control(void)
{
    te_vec             entries = TE_VEC_INIT(tapi_fs_entry);
    tapi_kernel_issues issues;
    te_string          verdict = TE_STRING_INIT;

    tapi_kernel_issues_init(&issues);

    TEST_STEP("Parse one crafted world-writable entry");
    CHECK_RC(tapi_fs_entries_parse(control_entry, &entries));

    TEST_STEP("Check the permissions of the crafted entry");
    CHECK_RC(tapi_fs_perm_check(&entries, NULL, &issues));

    tapi_kernel_issues_log(&issues);
    (void)tapi_kernel_issues_verdict(&issues, &verdict);

    TEST_STEP("Check that the planted permission was detected");
    if (verdict.ptr == NULL ||
        strstr(verdict.ptr, FS_PERMS_CONTROL_EXPECTED) == NULL)
    {
        te_string_free(&verdict);
        tapi_kernel_issues_free(&issues);
        tapi_fs_entries_free(&entries);
        TEST_VERDICT("control: the permission audit missed %s",
                     FS_PERMS_CONTROL_EXPECTED);
    }

    RING("control: planted permission detected (%s)", verdict.ptr);

    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    tapi_fs_entries_free(&entries);
}

int
main(int argc, char **argv)
{
    fs_perms_scenario scenario;

    TEST_START;

    TEST_STEP("Parse the scenario parameter");
    TEST_GET_ENUM_PARAM(scenario, FS_PERMS_SCENARIO_LIST);

    tsapi_evo_analysis_hint(
        "Filesystem-permission audit of the IUT agent host. The audit "
        "iteration fails on a real weakness; the control iteration proves "
        "the check detects a planted world-writable file.");

    switch (scenario)
    {
        case FS_PERMS_SCENARIO_AUDIT:
            run_audit();
            break;

        case FS_PERMS_SCENARIO_CONTROL:
            run_control();
            break;

        default:
            TEST_FAIL("unknown scenario value: %d", scenario);
    }

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
