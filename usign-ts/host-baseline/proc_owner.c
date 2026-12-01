/** @file
 * @brief Host-posture baseline: the owning user of every process
 *
 * Walks /proc/<pid>/status on the IUT agent (probes/baseline.sh procs)
 * and reports every process whose effective UID is 0 and whose name is
 * not on the expected-root allow-list, and every process whose real and
 * effective UIDs differ (a setuid program running) unless allowed.
 * Known-bad control: the walk starts a root process named usign-ts-ctl,
 * which must be reported and is then left out of the verdict.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_kernel_issue.h"

#include "tsapi_evo.h"
#include "usign_probe.h"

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

int
main(int argc, char **argv)
{
    const char        *expected_root;
    te_string          ta = TE_STRING_INIT;
    te_string          out = TE_STRING_INIT;
    te_string          control = TE_STRING_INIT;
    te_string          verdict = TE_STRING_INIT;
    tapi_kernel_issues ctl;
    tapi_kernel_issues issues;
    const char        *p;
    unsigned int       n_procs = 0;
    int                ec;

    TEST_START;
    TEST_GET_STRING_PARAM(expected_root);
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/proc_owner: processes running as "
                            "root or setuid on the IUT agent.");

    TEST_STEP("Resolve the IUT agent");
    CHECK_RC(usign_ts_agent(USIGN_ROLE_IUT, &ta));

    TEST_STEP("Walk /proc on the agent, with a root control process");
    CHECK_RC(usign_probe_run(ta.ptr, "probes/baseline.sh", "procs",
                             USIGN_PROBE_TIMEOUT_MS, &out, &ec));
    if (strstr(te_string_value(&out), "proc=absent") != NULL)
        TEST_SKIP("the agent has no /proc");
    (void)usign_kv_get(out.ptr, "control", &control);

    for (p = out.ptr; p != NULL && *p != '\0'; p = strchr(p, '\n'), p = p ? p + 1 : NULL)
    {
        char         name[64];
        unsigned int pid, ruid, euid, suid, fsuid;

        if (sscanf(p, "proc=%u:%63[^:]:%u,%u,%u,%u", &pid, name, &ruid, &euid,
                   &suid, &fsuid) != 6)
            continue;
        n_procs++;

        if (strcmp(name, CTL_NAME) == 0)
        {
            if (euid == 0)
                tapi_kernel_issues_add(&ctl, "proc.unexpected-root", name,
                                       "pid %u", pid);
            continue;
        }
        if (in_list(expected_root, name))
            continue;
        if (euid == 0)
            tapi_kernel_issues_add(&issues, "proc.unexpected-root", name,
                                   "pid %u runs with effective UID 0", pid);
        else if (ruid != euid)
            tapi_kernel_issues_add(&issues, "proc.uid-mismatch", name,
                                   "pid %u real UID %u, effective UID %u",
                                   pid, ruid, euid);
    }
    RING("%u processes walked", n_procs);
    if (n_procs == 0)
        TEST_VERDICT("no process read from /proc");

    TEST_STEP("The known-bad control must have been reported");
    if (strcmp(te_string_value(&control), "started") != 0)
        TEST_SKIP("control: no way to start a root process on the agent "
                  "(neither root nor sudo)");
    if (!usign_issues_has(&ctl, "proc.unexpected-root", CTL_NAME))
        TEST_VERDICT("control: root control process not reported");

    TEST_STEP("Verdict");
    tapi_kernel_issues_log(&issues);
    if (usign_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    te_string_free(&ta);
    te_string_free(&out);
    te_string_free(&control);
    te_string_free(&verdict);
    TEST_END;
}
