/** @file
 * @brief Deployment as QSDK/OpenWrt does it
 *
 * Reproduces the OpenWrt 21.02 recipes for usign, libubox, opkg-key and
 * the build key (deploy/README.md) in a staged root on the IUT agent, with
 * BusyBox standing for the target's shell, then checks it:
 *
 * - install: the build host makes key-build and signs a feed (gzip and
 *   usign -S), the image gets usign, the signify link, libubox, opkg-key
 *   and the trusted key, all over RPC and tapi_file;
 * - files: every manifest entry is there, of its type and mode, and
 *   nothing in the trust path is writable by group or others (tapi_fs);
 * - deps: tapi_binscan reads usign's ELF: every DT_NEEDED library is in
 *   the image or the base system, no rpath, and the hardening is logged;
 *   every program opkg-key runs is in the image;
 * - smoke: opkg's own path, opkg-key verify on the gzipped, plain and a
 *   tampered list, traced; every program it runs comes from the image.
 *
 * The staged root stands for the device's /: the loader is pointed at
 * ROOT/lib as the target's searches /lib, and opkg-key's documented
 * OPKG_KEYS at ROOT/etc/opkg/keys. Nothing is installed into the agent's /.
 *
 * @param case_name     install, files, deps, smoke.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "deployment/deploy"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "tapi_fs.h"
#include "tapi_binscan.h"

#include "tsapi_evo.h"
#include "tsapi_case.h"

/** The staged device root and the build host (kept across cases). */
#define ROOT "/tmp/usign-ts.rootfs"
#define BH   "/tmp/usign-ts.buildhost"

/** BusyBox applets opkg-key and its pipe need. */
static const char *applets[] = { "sh", "zcat", "cat", "cp", "mkdir", "rm" };

/** The image's manifest: type, mode, path (link target for 'l'). */
static const struct {
    char        type;
    unsigned    mode;
    const char *path;
    const char *target;
} manifest[] = {
    { 'f', 0755, "/usr/bin/usign", NULL },
    { 'l', 0, "/usr/bin/signify", "usign" },
    { 'f', 0755, "/usr/sbin/opkg-key", NULL },
    { 'f', 0644, "/lib/libubox.so", NULL },
    { 'd', 0755, "/etc/opkg/keys", NULL },
};

/** Run usign (the package build) on the build host; require exit 0. */
static te_errno
host_usign(tsapi_case *c, const tapi_usign_opt *opt, te_string *out)
{
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    te_string     ld = TE_STRING_INIT;
    te_errno      rc;

    /* The package build has no rpath: on the build host, as in the
     * OpenWrt staging dir, libubox comes from the loader path. */
    te_string_append(&ld, "LD_LIBRARY_PATH=%s", c->dut->lib.ptr);
    {
        const char *env[] = { ld.ptr, "PATH=/usr/bin:/bin", NULL };

        rc = tapi_usign_run(c->ctx, c->dut->pkg.ptr, opt, NULL, env, BH,
                            TSAPI_RUN_TIMEOUT_MS, &res);
    }
    te_string_free(&ld);
    if (rc == 0 && !(res.exited && res.status == 0))
    {
        ERROR("usign on the build host failed: %s",
              te_string_value(&res.err));
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    if (rc == 0 && out != NULL)
        te_string_append(out, "%.16s", te_string_value(&res.out));
    tsapi_run_res_free(&res);
    return rc;
}

/** gzip -9 -n -k (the index recipe); require exit 0. */
static te_errno
gzip_keep(tsapi_case *c, const char *file)
{
    const char    *argv[] = { "gzip", "-9", "-n", "-k", "-f", file, NULL };
    tsapi_run_res  res = TSAPI_RUN_RES_INIT;
    te_errno       rc;

    rc = tsapi_run(c->ctx, "gzip", argv, NULL, NULL, TSAPI_RUN_TIMEOUT_MS,
                   &res);
    if (rc == 0 && !(res.exited && res.status == 0))
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    tsapi_run_res_free(&res);
    return rc;
}

static const char *
busybox(tsapi_case *c)
{
    static const char *b[] = { "/bin/busybox", "/usr/bin/busybox", NULL };

    return tsapi_which(c->ctx, b);
}

static te_errno
case_install(tsapi_case *c)
{
    tapi_usign_opt opt = tapi_usign_default_opt;
    te_string      p = TE_STRING_INIT;
    te_string      q = TE_STRING_INIT;
    te_string      fp = TE_STRING_INIT;
    const char    *bb = busybox(c);
    size_t         i;
    te_errno       rc;

    if (bb == NULL)
    {
        tsapi_case_skip(c, "no busybox on the agent to stand in for the "
                        "target shell");
        return 0;
    }

    tsapi_tree_remove(c->ctx, ROOT);
    tsapi_tree_remove(c->ctx, BH);

    /* Build host: package/base-files Build/Configure, package/Makefile. */
    if ((rc = tsapi_mkdir(c->ctx, BH, 0755)) != 0)
        goto out;
    opt.cmd = TAPI_USIGN_GENERATE;
    opt.seckey = BH "/key-build";
    opt.pubkey = BH "/key-build.pub";
    opt.comment = "Local build key";
    if ((rc = host_usign(c, &opt, NULL)) != 0)
        goto out;
    rc = tsapi_write(c->ctx, BH "/Packages",
                     "Package: base-files\nVersion: 1\n"
                     "Filename: base-files_1_all.ipk\n"
                     "SHA256sum: 0000000000000000000000000000000000000000"
                     "000000000000000000000000\n\n");
    if (rc == 0)
        rc = gzip_keep(c, BH "/Packages");
    if (rc != 0)
        goto out;
    opt = tapi_usign_default_opt;
    opt.cmd = TAPI_USIGN_SIGN;
    opt.msg = BH "/Packages";      /* -x defaults to Packages.sig */
    opt.seckey = BH "/key-build";
    if ((rc = host_usign(c, &opt, NULL)) != 0)
        goto out;

    /* Image: usign, libubox, opkg, base-files install-key, BusyBox. */
    rc = tsapi_mkdir(c->ctx, ROOT "/usr/bin", 0755);
    if (rc == 0) rc = tsapi_mkdir(c->ctx, ROOT "/usr/sbin", 0755);
    if (rc == 0) rc = tsapi_mkdir(c->ctx, ROOT "/lib", 0755);
    if (rc == 0) rc = tsapi_mkdir(c->ctx, ROOT "/bin", 0755);
    if (rc == 0) rc = tsapi_mkdir(c->ctx, ROOT "/etc/opkg/keys", 0755);
    if (rc == 0)
        rc = tsapi_install(c->ctx, c->dut->pkg.ptr, ROOT "/usr/bin/usign",
                           0755);
    if (rc == 0)
    {
        RPC_AWAIT_ERROR(c->ctx->rpcs);
        if (rpc_symlink(c->ctx->rpcs, "usign", ROOT "/usr/bin/signify") != 0)
            rc = TE_RC(TE_TAPI, RPC_ERRNO(c->ctx->rpcs));
    }
    if (rc == 0)
        rc = tsapi_install(c->ctx, c->dut->libubox.ptr, ROOT "/lib/libubox.so",
                           0644);
    if (rc == 0)
        rc = tsapi_install(c->ctx,
                           tsapi_path(&p, "%s/deploy/opkg-key",
                                      c->ctx->top.ptr),
                           ROOT "/usr/sbin/opkg-key", 0755);
    if (rc == 0)
        rc = tsapi_install(c->ctx, bb, ROOT "/bin/busybox", 0755);
    for (i = 0; rc == 0 && i < TE_ARRAY_LEN(applets); i++)
    {
        RPC_AWAIT_ERROR(c->ctx->rpcs);
        if (rpc_symlink(c->ctx->rpcs, "busybox",
                        tsapi_path(&p, ROOT "/bin/%s", applets[i])) != 0)
            rc = TE_RC(TE_TAPI, RPC_ERRNO(c->ctx->rpcs));
    }
    if (rc != 0)
        goto out;

    opt = tapi_usign_default_opt;
    opt.cmd = TAPI_USIGN_FINGERPRINT;
    opt.pubkey = BH "/key-build.pub";
    if ((rc = host_usign(c, &opt, &fp)) != 0)
        goto out;
    rc = tsapi_install(c->ctx, BH "/key-build.pub",
                       tsapi_path(&q, ROOT "/etc/opkg/keys/%s", fp.ptr), 0644);
    if (rc == 0)
        tsapi_case_pass(c, "staged root ready, trusted key %s", fp.ptr);
out:
    if (rc != 0)
        tsapi_case_fail(c, "deployment step failed", "%s", te_rc_err2str(rc));
    te_string_free(&p);
    te_string_free(&q);
    te_string_free(&fp);
    return 0;
}

static te_errno
need_root(tsapi_case *c)
{
    if (!tsapi_exists(c->ctx, ROOT "/usr/bin/usign"))
    {
        ERROR("Deployment not done: run deployment/deploy install first");
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    return 0;
}

static te_errno
case_files(tsapi_case *c)
{
    te_string bad = TE_STRING_INIT;
    te_string p = TE_STRING_INIT;
    uint32_t  mode;
    size_t    i;
    te_errno  rc;

    if ((rc = need_root(c)) != 0)
        return rc;

    /* Known-bad control: a group-writable file is caught by the rule. */
    if ((rc = tsapi_write(c->ctx, tsapi_case_path(c, "ctl"), "x")) != 0 ||
        (rc = tsapi_chmod(c->ctx, tsapi_case_path(c, "ctl"), 0664)) != 0 ||
        (rc = tsapi_mode(c->ctx, tsapi_case_path(c, "ctl"), &mode)) != 0)
        return rc;
    if ((TAPI_FS_PERM(mode) & 022) == 0)
        return TE_RC(TE_TAPI, TE_EFAIL);

    for (i = 0; i < TE_ARRAY_LEN(manifest); i++)
    {
        tsapi_path(&p, ROOT "%s", manifest[i].path);
        if (tsapi_mode(c->ctx, p.ptr, &mode) != 0)
        {
            te_string_append(&bad, "%s missing; ", manifest[i].path);
            continue;
        }
        if (manifest[i].type == 'l')
        {
            char    link[256] = { 0 };
            ssize_t n;

            RPC_AWAIT_ERROR(c->ctx->rpcs);
            n = rpc_readlink(c->ctx->rpcs, p.ptr, link, sizeof(link) - 1);
            /* readlink() succeeds on a symbolic link only */
            if (n < 0 || strcmp(link, manifest[i].target) != 0)
                te_string_append(&bad, "%s is not a link to %s; ",
                                 manifest[i].path, manifest[i].target);
            continue;
        }
        if (TAPI_FS_TYPE(mode) != (manifest[i].type == 'd' ?
                                   TAPI_FS_TYPE_DIR : TAPI_FS_TYPE_REG))
            te_string_append(&bad, "%s has the wrong type; ",
                             manifest[i].path);
        if (TAPI_FS_PERM(mode) != manifest[i].mode)
            te_string_append(&bad, "%s mode %04o != %04o; ",
                             manifest[i].path, TAPI_FS_PERM(mode),
                             manifest[i].mode);
        if ((TAPI_FS_PERM(mode) & 022) != 0)
            te_string_append(&bad, "%s writable by group or others; ",
                             manifest[i].path);
    }

    if (bad.len == 0)
        tsapi_case_pass(c, "%zu manifest entries match",
                        TE_ARRAY_LEN(manifest));
    else
        tsapi_case_fail(c, "installed files do not match the manifest",
                        "%s", bad.ptr);
    te_string_free(&bad);
    te_string_free(&p);
    return 0;
}

/** Library the target's base system (libc) provides. */
static bool
base_system_lib(const char *name)
{
    return strncmp(name, "libc.so", 7) == 0 || strncmp(name, "ld-", 3) == 0 ||
           strncmp(name, "libm.so", 7) == 0;
}

static te_errno
case_deps(tsapi_case *c)
{
    tapi_binscan_info info = { 0 };
    tapi_binscan_info ctl = { 0 };
    te_string         bad = TE_STRING_INIT;
    te_string         p = TE_STRING_INIT;
    size_t            i;
    te_errno          rc;

    if ((rc = need_root(c)) != 0)
        return rc;

    /* Known-bad control: the release build carries an rpath. */
    rc = tapi_binscan_inspect(c->ctx->ta.ptr, c->dut->bin.ptr, &ctl);
    if (rc != 0)
        return rc;
    if (ctl.rpath == NULL && ctl.runpath == NULL)
    {
        tapi_binscan_info_free(&ctl);
        ERROR("Control: binscan saw no rpath in the release build");
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    tapi_binscan_info_free(&ctl);

    rc = tapi_binscan_inspect(c->ctx->ta.ptr, ROOT "/usr/bin/usign", &info);
    if (rc != 0)
        return rc;
    tapi_binscan_info_log(&info, ROOT "/usr/bin/usign");

    for (i = 0; i < info.n_needed; i++)
    {
        if (base_system_lib(info.needed[i]))
            continue;
        if (!tsapi_exists(c->ctx, tsapi_path(&p, ROOT "/lib/%s",
                                             info.needed[i])))
            te_string_append(&bad, "%s is not in the image; ",
                             info.needed[i]);
    }
    if (info.rpath != NULL || info.runpath != NULL)
        te_string_append(&bad, "rpath/runpath '%s' points outside the "
                         "image; ", info.rpath != NULL ? info.rpath :
                                                         info.runpath);
    for (i = 0; i < TE_ARRAY_LEN(applets); i++)
    {
        if (!tsapi_exists(c->ctx, tsapi_path(&p, ROOT "/bin/%s",
                                             applets[i])))
            te_string_append(&bad, "opkg-key needs %s, not in the image; ",
                             applets[i]);
    }

    if (bad.len == 0)
    {
        te_string needed = TE_STRING_INIT;

        for (i = 0; i < info.n_needed; i++)
            te_string_append(&needed, "%s ", info.needed[i]);
        tsapi_case_pass(c, "DT_NEEDED %sresolve in the image; hardening: "
                        "canary=%d fortify=%d nx=%d relro=%s",
                        needed.ptr, info.canary, info.fortify, info.nx,
                        tapi_binscan_relro2str(info.relro));
        te_string_free(&needed);
    }
    else
    {
        tsapi_case_fail(c, "runtime dependencies not satisfied by the image",
                        "%s", bad.ptr);
    }
    tapi_binscan_info_free(&info);
    te_string_free(&bad);
    te_string_free(&p);
    return 0;
}

/** opkg-key verify <sig> <list> in the image, traced; exit status out. */
static te_errno
opkg_key_verify(tsapi_case *c, const char *sig, const char *list, int *status)
{
    const char *env[] = { "PATH=" ROOT "/usr/sbin:" ROOT "/usr/bin:" ROOT "/bin",
                          "LD_LIBRARY_PATH=" ROOT "/lib",
                          "OPKG_KEYS=" ROOT "/etc/opkg/keys", NULL };
    const char *argv[] = { ROOT "/bin/sh", ROOT "/usr/sbin/opkg-key",
                           "verify", sig, list, NULL };
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    te_errno      rc;

    rc = tsapi_case_run(c, "opkg-key", argv, env, TSAPI_RUN_TIMEOUT_MS, &res);
    *status = res.exited ? res.status : -1;
    tsapi_run_res_free(&res);
    return rc;
}

static te_errno
case_smoke(tsapi_case *c)
{
    static const char *allow[] = { ROOT "/bin/*", ROOT "/usr/bin/usign",
                                   ROOT "/usr/sbin/opkg-key",
                                   "/proc/self/exe", NULL };
    te_string  bad = TE_STRING_INIT;
    te_string  text = TE_STRING_INIT;
    char     **f;
    int        r_gz, r_plain, r_bad;
    te_errno   rc;

    if ((rc = need_root(c)) != 0)
        return rc;
    c->exec_allow = allow;

    /* What opkg downloads: the list (gzipped) and its signature. */
    rc = tsapi_install(c->ctx, BH "/Packages.gz", tsapi_case_path(c, "list"),
                       0644);
    if (rc == 0)
        rc = tsapi_install(c->ctx, BH "/Packages.sig",
                           tsapi_case_path(c, "list.sig"), 0644);
    if (rc == 0)
        rc = tsapi_install(c->ctx, BH "/Packages",
                           tsapi_case_path(c, "plain"), 0644);
    if (rc == 0)
        rc = tsapi_write(c->ctx, tsapi_case_path(c, "tampered"),
                         "Package: base-files\nVersion: 2\n"
                         "Filename: base-files_1_all.ipk\n"
                         "SHA256sum: 0000000000000000000000000000000000000000"
                         "000000000000000000000000\n\n");
    if (rc == 0)
        rc = gzip_keep(c, tsapi_case_path(c, "tampered"));
    if (rc != 0)
        return rc;

    if ((rc = opkg_key_verify(c, tsapi_case_path(c, "list.sig"),
                              tsapi_case_path(c, "list"), &r_gz)) != 0 ||
        (rc = opkg_key_verify(c, tsapi_case_path(c, "list.sig"),
                              tsapi_case_path(c, "plain"), &r_plain)) != 0 ||
        (rc = opkg_key_verify(c, tsapi_case_path(c, "list.sig"),
                              tsapi_case_path(c, "tampered.gz"), &r_bad)) != 0)
        return rc;

    if (r_gz != 0)
        te_string_append(&bad, "gzipped list rejected (%d); ", r_gz);
    if (r_plain != 0)
        te_string_append(&bad, "plain list rejected (%d); ", r_plain);
    if (r_bad == 0)
        te_string_append(&bad, "tampered list accepted; ");

    /* The usign that ran is the image's and loaded the image's libubox. */
    TE_VEC_FOREACH(&c->traces, f)
    {
        const char *l;

        te_string_reset(&text);
        if (tsapi_read(c->ctx, *f, &text) != 0)
            continue;
        if (strstr(text.ptr, "execve(\"" ROOT "/usr/bin/usign\"") == NULL)
            te_string_append(&bad, "usign never executed; ");
        for (l = strstr(text.ptr, "libubox.so"); l != NULL;
             l = strstr(l + 1, "libubox.so"))
        {
            const char *q = l;

            while (q > text.ptr && q[-1] != '"')
                q--;
            if (strncmp(q, ROOT "/lib/", strlen(ROOT "/lib/")) != 0)
            {
                te_string_append(&bad, "libubox looked up outside the "
                                 "image; ");
                break;
            }
        }
    }

    if (bad.len == 0)
        tsapi_case_pass(c, "opkg-key verify: gz accepted, plain accepted, "
                        "tampered rejected");
    else
        tsapi_case_fail(c, "opkg feed verification does not work on the "
                        "deployed image", "%s", bad.ptr);
    te_string_free(&bad);
    te_string_free(&text);
    return 0;
}

static const tsapi_case_def cases[] = {
    { "install", case_install, { NULL } },
    { "files", case_files, { NULL } },
    { "deps", case_deps, { NULL } },
    { "smoke", case_smoke, { NULL } },
    { NULL, NULL, { NULL } }
};

int
main(int argc, char **argv)
{
    const char        *case_name;
    te_string          verdict = TE_STRING_INIT;
    tsapi_case_status  st;

    TEST_START;
    TEST_GET_STRING_PARAM(case_name);

    tsapi_evo_analysis_hint("deployment/deploy: usign deployed the QSDK/OpenWrt way.");

    TEST_STEP("Run case %s on the IUT agent", case_name);
    CHECK_RC(tsapi_case_main(cases, case_name, &st, &verdict));

    TEST_STEP("Verdict");
    if (st == TSAPI_CASE_SKIP)
        TEST_SKIP("%s", te_string_value(&verdict));
    if (st == TSAPI_CASE_FAIL)
        TEST_VERDICT("%s", te_string_value(&verdict));

    TEST_SUCCESS;

cleanup:
    te_string_free(&verdict);
    TEST_END;
}
