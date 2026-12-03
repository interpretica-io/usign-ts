/** @file
 * @brief Host-baseline: per-process owning user
 *
 * The audit walks @c /proc on the IUT agent through tapi_rpc and reads
 * @c /proc/<pid>/status directly: @c rpc_opendir, @c rpc_readdir,
 * @c rpc_open and @c rpc_read are POSIX calls on the agent, not a
 * command whose output is parsed (decision D3). @c /proc/<pid>/status is
 * a kernel file with a stable format, read the way tsf-fs reads
 * @c /etc/passwd. For every process it takes the real owning user id and
 * reports, as @c base.proc-uid, any process whose owner is not an
 * account of @c /etc/passwd: whoever gets that id next owns the process.
 *
 * Two iterations:
 *  - audit:   the live agent host. A finding fails the iteration.
 *  - control: a crafted status text whose owner is absent from a crafted
 *             passwd, judged by the same function. The check must report
 *             base.proc-uid, which proves it is not vacuous. The control
 *             reads no real process.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "host-baseline/proc_users"

#include "te_config.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tapi_kernel_issue.h"
#include "tapi_fs.h"
#include "tapi_rpc.h"
#include "tapi_rpc_dirent.h"
#include "tsapi_agent.h"

typedef enum proc_users_scenario {
    PROC_USERS_SCENARIO_AUDIT,
    PROC_USERS_SCENARIO_CONTROL,
} proc_users_scenario;

#define PROC_USERS_SCENARIO_LIST \
    { "audit",   PROC_USERS_SCENARIO_AUDIT   }, \
    { "control", PROC_USERS_SCENARIO_CONTROL }

/* The check id the audit raises and the control must see. */
#define PROC_USERS_CHECK  "base.proc-uid"

/*
 * Judge one process from the text of its /proc/<pid>/status. The real
 * owning user id is the first field of the "Uid:" line. A process whose
 * owner is not an account of /etc/passwd is reported. The subject is the
 * process name, which is stable across runs; the pid goes in the detail.
 */
static void
judge_status(const char *status, const char *pid,
             const tapi_fs_accounts *accounts, tapi_kernel_issues *issues)
{
    const char   *p;
    char          name[64] = "?";
    unsigned long uid;

    p = strstr(status, "Name:");
    if (p != NULL)
        (void)sscanf(p, "Name:%63[^\n]", name);

    p = strstr(status, "Uid:");
    if (p == NULL)
        return;
    p += strlen("Uid:");
    while (*p == ' ' || *p == '\t')
        p++;
    uid = strtoul(p, NULL, 10);

    if (accounts != NULL && accounts->present &&
        tapi_fs_accounts_uid(accounts, (uint32_t)uid) == NULL)
    {
        tapi_kernel_issues_add(issues, PROC_USERS_CHECK, name,
                               "pid %s runs as uid %lu, which is not an "
                               "account in /etc/passwd", pid, uid);
    }
}

static void
run_audit(void)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    tapi_fs_accounts    accounts;
    tapi_kernel_issues  issues;
    te_string           verdict = TE_STRING_INIT;
    rpc_dir_p           dir;
    rpc_dirent         *de;

    memset(&accounts, 0, sizeof(accounts));
    tapi_kernel_issues_init(&issues);

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_proc_users", &rpcs, &factory));

    TEST_STEP("Read the accounts of the agent host");
    CHECK_RC(tapi_fs_accounts_read(factory, &accounts));

    TEST_STEP("Walk /proc and judge the owning uid of every process");
    RPC_AWAIT_ERROR(rpcs);
    dir = rpc_opendir(rpcs, "/proc");
    if (dir == RPC_NULL)
    {
        tapi_fs_accounts_free(&accounts);
        tapi_kernel_issues_free(&issues);
        tsapi_agent_factory_free(rpcs, factory);
        TEST_FAIL("cannot open /proc on the IUT agent");
    }

    while ((de = rpc_readdir(rpcs, dir)) != NULL)
    {
        char path[64];
        char buf[8192];
        int  fd;
        int  total = 0;
        int  n;

        if (!isdigit((unsigned char)de->d_name[0]))
            continue;

        snprintf(path, sizeof(path), "/proc/%s/status", de->d_name);

        /* The process can exit between readdir and open; a failed open
         * is not a test error, so await the error and skip. */
        RPC_AWAIT_ERROR(rpcs);
        fd = rpc_open(rpcs, path, RPC_O_RDONLY, 0);
        if (fd < 0)
            continue;

        do {
            RPC_AWAIT_ERROR(rpcs);
            n = rpc_read(rpcs, fd, buf + total,
                         (size_t)(sizeof(buf) - 1 - total));
            if (n > 0)
                total += n;
        } while (n > 0 && total < (int)sizeof(buf) - 1);
        buf[total < 0 ? 0 : total] = '\0';

        RPC_AWAIT_ERROR(rpcs);
        (void)rpc_close(rpcs, fd);

        if (total > 0)
            judge_status(buf, de->d_name, &accounts, &issues);
    }
    (void)rpc_closedir(rpcs, dir);

    tapi_kernel_issues_log(&issues);

    if (tapi_kernel_issues_verdict(&issues, &verdict))
    {
        te_string saved = TE_STRING_INIT;
        te_string_append(&saved, "%s", verdict.ptr);
        te_string_free(&verdict);
        tapi_fs_accounts_free(&accounts);
        tapi_kernel_issues_free(&issues);
        tsapi_agent_factory_free(rpcs, factory);
        TEST_VERDICT("process posture: %s", saved.ptr);
    }

    te_string_free(&verdict);
    tapi_fs_accounts_free(&accounts);
    tapi_kernel_issues_free(&issues);
    tsapi_agent_factory_free(rpcs, factory);
}

static void
run_control(void)
{
    /* A crafted status whose owner (uid 31337) is absent from the
     * crafted passwd below. Invented text; no real process is read. */
    static const char control_status[] =
        "Name:\torphaned\n"
        "State:\tS (sleeping)\n"
        "Uid:\t31337\t31337\t31337\t31337\n"
        "Gid:\t31337\t31337\t31337\t31337\n";
    static const char control_passwd[] =
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

    tapi_fs_accounts   accounts;
    tapi_kernel_issues issues;
    te_string          verdict = TE_STRING_INIT;

    memset(&accounts, 0, sizeof(accounts));
    tapi_kernel_issues_init(&issues);

    TEST_STEP("Parse a crafted passwd without the owner of the process");
    CHECK_RC(tapi_fs_accounts_parse(control_passwd, NULL, &accounts));

    TEST_STEP("Judge a crafted process owned by an absent uid");
    judge_status(control_status, "4242", &accounts, &issues);

    tapi_kernel_issues_log(&issues);
    (void)tapi_kernel_issues_verdict(&issues, &verdict);

    TEST_STEP("Check that the orphaned owner was detected");
    if (verdict.ptr == NULL ||
        strstr(verdict.ptr, PROC_USERS_CHECK) == NULL)
    {
        te_string_free(&verdict);
        tapi_fs_accounts_free(&accounts);
        tapi_kernel_issues_free(&issues);
        TEST_VERDICT("control: the process audit missed %s",
                     PROC_USERS_CHECK);
    }

    RING("control: orphaned owner detected (%s)", verdict.ptr);

    te_string_free(&verdict);
    tapi_fs_accounts_free(&accounts);
    tapi_kernel_issues_free(&issues);
}

int
main(int argc, char **argv)
{
    proc_users_scenario scenario;

    TEST_START;

    TEST_STEP("Parse the scenario parameter");
    TEST_GET_ENUM_PARAM(scenario, PROC_USERS_SCENARIO_LIST);

    tsapi_evo_analysis_hint(
        "Per-process owning-user check of the IUT agent host. The audit "
        "iteration fails on a process owned by a uid with no account; the "
        "control iteration proves the check detects a planted one.");

    switch (scenario)
    {
        case PROC_USERS_SCENARIO_AUDIT:
            run_audit();
            break;

        case PROC_USERS_SCENARIO_CONTROL:
            run_control();
            break;

        default:
            TEST_FAIL("unknown scenario value: %d", scenario);
    }

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
