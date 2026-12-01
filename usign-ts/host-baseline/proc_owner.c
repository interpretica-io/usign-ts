/** @file
 * @brief Host-posture baseline: the owning user of every process
 *
 * Walks /proc of the IUT agent over RPC (opendir/readdir, and the
 * status and cmdline files read through RCF) and reports every process
 * whose effective UID is 0 and whose name is not on the expected-root
 * allow-list, and every process whose real and effective UIDs differ
 * unless allowed. Kernel threads (no command line) are left out.
 * Known-bad control: a copy of sleep named usign-ts-ctl is started as
 * root (sudo) before the walk; it must be reported, and is then left
 * out of the verdict.
 *
 * @param expected_root  Comma-separated process names allowed to run as
 *                       root or with real != effective UID.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "host-baseline/proc_owner"

#include "te_config.h"

#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_rpc_dirent.h"
#include "tapi_kernel_issue.h"

#include "tsapi_evo.h"
#include "tsapi_agent.h"

#define CTL_NAME "usign-ts-ctl"

/** Is @p name in the comma-separated @p list? */
static bool
in_list(const char *list, const char *name)
{
    size_t      n = strlen(name);
    const char *p = list;

    while (p != NULL && *p != '\0')
    {
        const char *e = strchr(p, ',');
        size_t      l = (e != NULL) ? (size_t)(e - p) : strlen(p);

        if (l == n && strncmp(p, name, n) == 0)
            return true;
        p = (e != NULL) ? e + 1 : NULL;
    }
    return false;
}

/** Field "Name:" or "Uid:" of a status file. */
static const char *
field(const char *status, const char *name)
{
    const char *p = strstr(status, name);

    return p == NULL ? NULL : p + strlen(name);
}

int
main(int argc, char **argv)
{
    const char        *expected_root;
    tsapi_ctx          ctx = TSAPI_CTX_INIT;
    te_string          wd = TE_STRING_INIT;
    te_string          p = TE_STRING_INIT;
    te_string          verdict = TE_STRING_INIT;
    te_vec             pids = TE_VEC_INIT_AUTOPTR(char *);
    tapi_devtool_run   ctl_run = TAPI_DEVTOOL_RUN_INIT;
    bool               ctl_started = false;
    tapi_kernel_issues ctl;
    tapi_kernel_issues issues;
    rpc_dir_p          dir;
    rpc_dirent        *e;
    char             **pid;
    unsigned int       n_procs = 0;

    TEST_START;
    TEST_GET_STRING_PARAM(expected_root);
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/proc_owner: processes running as "
                            "root or setuid on the IUT agent.");

    TEST_STEP("Open the IUT agent");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_baseline"));
    if (!tsapi_exists(&ctx, "/proc/self/status"))
        TEST_SKIP("the agent has no /proc");

    TEST_STEP("Known-bad control: a root process on no allow-list");
    {
        static const char *sleeps[] = { "/bin/sleep", "/usr/bin/sleep", NULL };
        static const char *sudos[] = { "/usr/bin/sudo", "/bin/sudo", NULL };
        const char *slp = tsapi_which(&ctx, sleeps);
        const char *sudo = tsapi_which(&ctx, sudos);

        CHECK_RC(tsapi_wd_create(&ctx, &wd));
        if (slp != NULL &&
            tsapi_install(&ctx, slp, tsapi_path(&p, "%s/" CTL_NAME, wd.ptr),
                          0755) == 0)
        {
            const char *as_root[] = { p.ptr, "60", NULL };
            const char *via_sudo[] = { sudo, "-n", p.ptr, "60", NULL };

            if (ctx.uid == 0)
                ctl_started = tsapi_start(&ctx, "control", as_root,
                                          &ctl_run) == 0;
            else if (sudo != NULL)
                ctl_started = tsapi_start(&ctx, "control", via_sudo,
                                          &ctl_run) == 0;
            if (ctl_started)
                te_motivated_sleep(1, "let the control process start");
        }
    }

    TEST_STEP("Walk /proc on the agent over RPC");
    dir = rpc_opendir(ctx.rpcs, "/proc");
    while ((e = rpc_readdir(ctx.rpcs, dir)) != NULL)
    {
        if (isdigit((unsigned char)e->d_name[0]))
            TE_VEC_APPEND_RVALUE(&pids, char *, TE_STRDUP(e->d_name));
        free(e->d_name);
        free(e);
    }
    rpc_closedir(ctx.rpcs, dir);

    TE_VEC_FOREACH(&pids, pid)
    {
        te_string    st = TE_STRING_INIT;
        te_string    cmd = TE_STRING_INIT;
        char         name[64] = "";
        unsigned int ruid = 0, euid = 0;
        const char  *f;

        if (tsapi_read(&ctx, tsapi_path(&p, "/proc/%s/status", *pid),
                       &st) != 0)
            goto next;      /* gone meanwhile */
        /* kernel threads have no command line */
        if (tsapi_read(&ctx, tsapi_path(&p, "/proc/%s/cmdline", *pid),
                       &cmd) != 0 || cmd.len == 0)
            goto next;
        if ((f = field(st.ptr, "Name:")) != NULL)
            sscanf(f, " %63s", name);
        if ((f = field(st.ptr, "Uid:")) != NULL)
            sscanf(f, " %u %u", &ruid, &euid);
        n_procs++;

        if (strcmp(name, CTL_NAME) == 0)
        {
            if (euid == 0)
                tapi_kernel_issues_add(&ctl, "proc.unexpected-root", name,
                                       "pid %s", *pid);
            goto next;
        }
        if (in_list(expected_root, name))
            goto next;
        if (euid == 0)
            tapi_kernel_issues_add(&issues, "proc.unexpected-root", name,
                                   "pid %s runs with effective UID 0", *pid);
        else if (ruid != euid)
            tapi_kernel_issues_add(&issues, "proc.uid-mismatch", name,
                                   "pid %s real UID %u, effective UID %u",
                                   *pid, ruid, euid);
next:
        te_string_free(&st);
        te_string_free(&cmd);
    }
    RING("%u processes walked", n_procs);
    if (n_procs == 0)
        TEST_VERDICT("no process read from /proc");

    TEST_STEP("The known-bad control must have been reported");
    if (!ctl_started)
        TEST_SKIP("control: no way to start a root process on the agent "
                  "(neither root nor sudo)");
    if (!tsapi_issues_has(&ctl, "proc.unexpected-root", CTL_NAME))
        TEST_VERDICT("control: root control process not reported");

    TEST_STEP("Verdict");
    tapi_kernel_issues_log(&issues);
    if (tsapi_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    if (ctl_started)
    {
        (void)tapi_job_killpg(ctl_run.job, SIGKILL);
        (void)tapi_devtool_run_wait(&ctl_run, 5000);
    }
    (void)tapi_devtool_run_fini(&ctl_run);
    if (wd.len > 0)
        tsapi_tree_remove(&ctx, wd.ptr);
    te_vec_free(&pids);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    tsapi_ctx_close(&ctx);
    te_string_free(&wd);
    te_string_free(&p);
    te_string_free(&verdict);
    TEST_END;
}
