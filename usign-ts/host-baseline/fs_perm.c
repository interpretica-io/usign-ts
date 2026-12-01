/** @file
 * @brief Host-posture baseline: filesystem permissions
 *
 * tapi_fs_walk() over the selected roots of the IUT agent, then
 * tapi_fs_perm_check() against the default rules (setuid/setgid,
 * world-writable files, world-writable dirs without the sticky bit,
 * device nodes outside /dev, files of no account, sensitive paths:
 * passwd/shadow/sudoers/SSH keys/cron/init/boot/load paths).
 * Known-bad control: a planted world-writable file must be reported.
 *
 * @param roots     smoke: /etc /bin /usr/bin /usr/sbin; full: the root
 *                  filesystem.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "host-baseline/fs_perm"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_fs.h"
#include "tapi_fs_perm.h"
#include "tapi_kernel_issue.h"

#include "tsapi_evo.h"
#include "usign_probe.h"

int
main(int argc, char **argv)
{
    const char         *roots;
    te_string           ta = TE_STRING_INIT;
    te_string           out = TE_STRING_INIT;
    te_string           ctl_dir = TE_STRING_INIT;
    te_string           verdict = TE_STRING_INIT;
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    te_vec              ctl_entries = TE_VEC_INIT(tapi_fs_entry);
    te_vec              entries = TE_VEC_INIT(tapi_fs_entry);
    tapi_fs_accounts    acc = { .users = TE_VEC_INIT(tapi_fs_account),
                                .gids = TE_VEC_INIT(uint32_t) };
    tapi_fs_perm_opt    opt = tapi_fs_perm_default_opt;
    tapi_kernel_issues  ctl;
    tapi_kernel_issues  issues;
    int                 ec;

    TEST_START;
    TEST_GET_STRING_PARAM(roots);
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/fs_perm: permission audit of the "
                            "IUT agent's filesystem with a planted control.");

    TEST_STEP("Resolve the IUT agent");
    CHECK_RC(usign_ts_agent(USIGN_ROLE_IUT, &ta));
    CHECK_RC(usign_ts_factory(ta.ptr, "pco_baseline", &rpcs, &factory));

    TEST_STEP("Known-bad control: plant a world-writable file on the agent");
    CHECK_RC(usign_probe_run(ta.ptr, "probes/baseline.sh", "plant_ww",
                             USIGN_PROBE_TIMEOUT_MS, &out, &ec));
    if (!usign_kv_get(te_string_value(&out), "dir", &ctl_dir))
        TEST_VERDICT("control: could not plant a world-writable file");
    {
        const char       *r[] = { ctl_dir.ptr };
        tapi_fs_walk_opt  w = { .roots = r, .n_roots = 1 };

        CHECK_RC(tapi_fs_walk(factory, &w, &ctl_entries));
        CHECK_RC(tapi_fs_perm_check(&ctl_entries, NULL, &ctl));
    }
    if (!usign_issues_has(&ctl, "fs.world-writable", NULL))
        TEST_VERDICT("control: planted world-writable file not reported");

    TEST_STEP("Walk the agent's filesystem (%s)", roots);
    if (strcmp(roots, "full") == 0)
    {
        CHECK_RC(tapi_fs_walk(factory, NULL, &entries));
    }
    else
    {
        const char       *r[] = { "/etc", "/bin", "/usr/bin", "/usr/sbin" };
        tapi_fs_walk_opt  w = { .roots = r, .n_roots = TE_ARRAY_LEN(r) };

        CHECK_RC(tapi_fs_walk(factory, &w, &entries));
    }
    RING("walked %zu entries", te_vec_size(&entries));

    TEST_STEP("Check permissions and owners");
    CHECK_RC(tapi_fs_accounts_read(factory, &acc));
    opt.accounts = &acc;
    CHECK_RC(tapi_fs_perm_check(&entries, &opt, &issues));
    tapi_kernel_issues_log(&issues);

    TEST_STEP("Verdict");
    if (usign_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    if (ctl_dir.len > 0)
    {
        te_string arg = TE_STRING_INIT;

        te_string_append(&arg, "remove:%s", ctl_dir.ptr);
        te_string_reset(&out);
        (void)usign_probe_run(ta.ptr, "probes/baseline.sh", arg.ptr,
                              USIGN_PROBE_TIMEOUT_MS, &out, NULL);
        te_string_free(&arg);
    }
    tapi_fs_entries_free(&ctl_entries);
    tapi_fs_entries_free(&entries);
    tapi_fs_accounts_free(&acc);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    if (factory != NULL)
        tapi_job_factory_destroy(factory);
    if (rpcs != NULL)
        (void)rcf_rpc_server_destroy(rpcs);
    te_string_free(&ta);
    te_string_free(&out);
    te_string_free(&ctl_dir);
    te_string_free(&verdict);
    TEST_END;
}
