/** @file
 * @brief Host-posture baseline: filesystem permissions
 *
 * tapi_fs_walk() over the selected roots of the IUT agent, then
 * tapi_fs_perm_check() against the default rules (setuid/setgid,
 * world-writable files, world-writable dirs without the sticky bit,
 * device nodes outside /dev, files of no account, sensitive paths).
 * Known-bad control: a world-writable file planted over RPC must be
 * reported.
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
#include "tsapi_agent.h"

int
main(int argc, char **argv)
{
    const char         *roots;
    tsapi_ctx           ctx = TSAPI_CTX_INIT;
    te_string           wd = TE_STRING_INIT;
    te_string           p = TE_STRING_INIT;
    te_string           verdict = TE_STRING_INIT;
    te_vec              ctl_entries = TE_VEC_INIT(tapi_fs_entry);
    te_vec              entries = TE_VEC_INIT(tapi_fs_entry);
    tapi_fs_accounts    acc = { .users = TE_VEC_INIT(tapi_fs_account),
                                .gids = TE_VEC_INIT(uint32_t) };
    tapi_fs_perm_opt    opt = tapi_fs_perm_default_opt;
    tapi_kernel_issues  ctl;
    tapi_kernel_issues  issues;

    TEST_START;
    TEST_GET_STRING_PARAM(roots);
    tapi_kernel_issues_init(&ctl);
    tapi_kernel_issues_init(&issues);

    tsapi_evo_analysis_hint("host-baseline/fs_perm: permission audit of the "
                            "IUT agent's filesystem with a planted control.");

    TEST_STEP("Open the IUT agent");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_baseline"));

    TEST_STEP("Known-bad control: plant a world-writable file over RPC");
    CHECK_RC(tsapi_wd_create(&ctx, &wd));
    CHECK_RC(tsapi_write(&ctx, tsapi_path(&p, "%s/world-writable", wd.ptr),
                         "x"));
    CHECK_RC(tsapi_chmod(&ctx, p.ptr, 0666));
    {
        const char       *r[] = { wd.ptr };
        tapi_fs_walk_opt  w = { .roots = r, .n_roots = 1 };

        CHECK_RC(tapi_fs_walk(ctx.factory, &w, &ctl_entries));
        CHECK_RC(tapi_fs_perm_check(&ctl_entries, NULL, &ctl));
    }
    if (!tsapi_issues_has(&ctl, "fs.world-writable", NULL))
        TEST_VERDICT("control: planted world-writable file not reported");

    TEST_STEP("Walk the agent's filesystem (%s)", roots);
    if (strcmp(roots, "full") == 0)
    {
        CHECK_RC(tapi_fs_walk(ctx.factory, NULL, &entries));
    }
    else
    {
        const char       *r[] = { "/etc", "/bin", "/usr/bin", "/usr/sbin" };
        tapi_fs_walk_opt  w = { .roots = r, .n_roots = TE_ARRAY_LEN(r) };

        CHECK_RC(tapi_fs_walk(ctx.factory, &w, &entries));
    }
    RING("walked %zu entries", te_vec_size(&entries));

    TEST_STEP("Check permissions and owners");
    CHECK_RC(tapi_fs_accounts_read(ctx.factory, &acc));
    opt.accounts = &acc;
    CHECK_RC(tapi_fs_perm_check(&entries, &opt, &issues));
    tapi_kernel_issues_log(&issues);

    TEST_STEP("Verdict");
    if (tsapi_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);

    TEST_SUCCESS;

cleanup:
    if (wd.len > 0)
        tsapi_tree_remove(&ctx, wd.ptr);
    tapi_fs_entries_free(&ctl_entries);
    tapi_fs_entries_free(&entries);
    tapi_fs_accounts_free(&acc);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    tsapi_ctx_close(&ctx);
    te_string_free(&wd);
    te_string_free(&p);
    te_string_free(&verdict);
    TEST_END;
}
