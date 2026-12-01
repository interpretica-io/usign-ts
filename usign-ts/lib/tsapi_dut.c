/** @file
 * @brief usign-ts: the DUT on the agent
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "tsapi_dut"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "te_defs.h"
#include "te_string.h"
#include "te_vector.h"
#include "logger_api.h"
#include "tapi_rpc_unistd.h"
#include "tapi_cc.h"

#include "tsapi_dut.h"

#define OPENWRT_GIT "https://git.openwrt.org/project"

/** usign sources (CMakeLists SOURCES without base64.c: USE_LIBUBOX). */
static const char *usign_sources[] = {
    "ed25519.c", "edsign.c", "f25519.c", "fprime.c", "sha512.c", "main.c",
};

/** libubox sources of the shared library (CMakeLists SOURCES). */
static const char *libubox_sources[] = {
    "avl.c", "avl-cmp.c", "blob.c", "blobmsg.c", "uloop.c", "usock.c",
    "ustream.c", "ustream-fd.c", "vlist.c", "utils.c", "safe_list.c",
    "runqueue.c", "md5.c", "kvlist.c", "ulog.c", "base64.c", "udebug.c",
    "udebug-remote.c",
};

#define BUILD_TIMEOUT_MS 600000

void
tsapi_dut_paths(tsapi_ctx *ctx, tsapi_dut *dut)
{
    const char *d = ctx->dut.ptr;

    tsapi_path(&dut->src, "%s/src", d);
    tsapi_path(&dut->usign_src, "%s/src/usign", d);
    tsapi_path(&dut->lib, "%s/lib", d);
    tsapi_path(&dut->libubox, "%s/lib/libubox.so", d);
    tsapi_path(&dut->bin, "%s/usign.bin", d);
    tsapi_path(&dut->pkg, "%s/usign.pkg", d);
    tsapi_path(&dut->cov, "%s/usign.cov", d);
    tsapi_path(&dut->cov_dir, "%s/cov", d);
    tsapi_path(&dut->asan, "%s/usign.asan", d);
    tsapi_path(&dut->fuzz, "%s/fuzz_verify", d);
}

void
tsapi_dut_free(tsapi_dut *dut)
{
    te_string_free(&dut->src);
    te_string_free(&dut->usign_src);
    te_string_free(&dut->lib);
    te_string_free(&dut->libubox);
    te_string_free(&dut->bin);
    te_string_free(&dut->pkg);
    te_string_free(&dut->cov);
    te_string_free(&dut->cov_dir);
    te_string_free(&dut->asan);
    te_string_free(&dut->fuzz);
}

/** Run git with arguments in @p dir; fail on a non-zero exit. */
static te_errno
git(tsapi_ctx *ctx, const char *dir, const char **args)
{
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    te_vec        argv = TE_VEC_INIT(const char *);
    const char   *g = "git";
    const char   *c = "-C";
    const char   *nul = NULL;
    te_errno      rc;

    TE_VEC_APPEND(&argv, g);
    TE_VEC_APPEND(&argv, c);
    TE_VEC_APPEND(&argv, dir);
    for (; *args != NULL; args++)
        TE_VEC_APPEND(&argv, *args);
    TE_VEC_APPEND(&argv, nul);

    rc = tsapi_run(ctx, "git", (const char **)argv.data.ptr, NULL, NULL,
                   BUILD_TIMEOUT_MS, &res);
    if (rc == 0 && !(res.exited && res.status == 0))
    {
        ERROR("git in %s failed: %s", dir, te_string_value(&res.err));
        rc = TE_RC(TE_TAPI, TE_ESHCMD);
    }
    te_vec_free(&argv);
    tsapi_run_res_free(&res);
    return rc;
}

/** Make @p dir a checkout of @p url at @p sha. */
static te_errno
fetch(tsapi_ctx *ctx, const char *dir, const char *url, const char *sha)
{
    te_string head = TE_STRING_INIT;
    te_string p = TE_STRING_INIT;
    te_errno  rc = 0;

    if (tsapi_exists(ctx, tsapi_path(&p, "%s/.git/HEAD", dir)) &&
        tsapi_read(ctx, p.ptr, &head) == 0 &&
        strncmp(te_string_value(&head), sha, strlen(sha)) == 0)
        goto out;

    if (!tsapi_exists(ctx, tsapi_path(&p, "%s/.git", dir)))
    {
        const char *init[] = { "init", "-q", ".", NULL };
        const char *remote[] = { "remote", "add", "origin", url, NULL };

        rc = tsapi_mkdir(ctx, dir, 0755);
        if (rc == 0)
            rc = git(ctx, dir, init);
        if (rc == 0)
            rc = git(ctx, dir, remote);
        if (rc != 0)
            goto out;
    }
    {
        const char *f[] = { "fetch", "-q", "--depth", "1", "origin", sha, NULL };
        const char *co[] = { "checkout", "-q", "FETCH_HEAD", NULL };

        rc = git(ctx, dir, f);
        if (rc == 0)
            rc = git(ctx, dir, co);
    }
out:
    te_string_free(&head);
    te_string_free(&p);
    return rc;
}

/** Absolute paths of @p n sources under @p dir into @p vec. */
static void
abs_sources(const char *dir, const char **names, size_t n, te_vec *vec)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        te_string s = TE_STRING_INIT;

        te_string_append(&s, "%s/%s", dir, names[i]);
        TE_VEC_APPEND_RVALUE(vec, char *, s.ptr);
    }
}

static te_errno
cc(tsapi_ctx *ctx, const tapi_cc_opt *opt, const char *what)
{
    tapi_cc_app *app = NULL;
    te_errno     rc;

    rc = tapi_cc_do(ctx->factory, opt, BUILD_TIMEOUT_MS, &app);
    if (rc != 0)
    {
        tapi_devtool_output o;

        if (app != NULL)
        {
            tapi_cc_get_output(app, &o);
            ERROR("Building %s failed:\n%s", what, o.err);
        }
    }
    (void)tapi_cc_destroy(app);
    return rc;
}

static bool
have_clang(tsapi_ctx *ctx)
{
    static const char *c[] = { "/usr/bin/clang", "/usr/local/bin/clang", NULL };

    return tsapi_which(ctx, c) != NULL;
}

te_errno
tsapi_dut_build(tsapi_ctx *ctx, tsapi_dut *dut)
{
    te_string    p = TE_STRING_INIT;
    te_string    rpath = TE_STRING_INIT;
    te_string    ubox_dir = TE_STRING_INIT;
    te_vec       ubox = TE_VEC_INIT_AUTOPTR(char *);
    te_vec       us = TE_VEC_INIT_AUTOPTR(char *);
    te_vec       objs = TE_VEC_INIT_AUTOPTR(char *);
    const char  *inc[1];
    const char  *ubox_lib[] = { "ubox" };
    const char  *gnu[] = { "-D_GNU_SOURCE" };
    const char  *def[] = { "USE_LIBUBOX" };
    te_errno     rc;
    size_t       i;

    tsapi_dut_paths(ctx, dut);
    tsapi_path(&ubox_dir, "%s/libubox", dut->src.ptr);
    tsapi_path(&rpath, "-Wl,-rpath,%s", dut->lib.ptr);

    rc = tsapi_mkdir(ctx, ctx->dut.ptr, 0755);
    if (rc == 0)
        rc = fetch(ctx, dut->usign_src.ptr, OPENWRT_GIT "/usign.git",
                   TSAPI_USIGN_SHA);
    if (rc == 0)
        rc = fetch(ctx, ubox_dir.ptr, OPENWRT_GIT "/libubox.git",
                   TSAPI_LIBUBOX_SHA);
    if (rc != 0)
        goto out;

    abs_sources(ubox_dir.ptr, libubox_sources, TE_ARRAY_LEN(libubox_sources),
                &ubox);
    abs_sources(dut->usign_src.ptr, usign_sources, TE_ARRAY_LEN(usign_sources),
                &us);
    inc[0] = dut->src.ptr;      /* <libubox/utils.h> */

    /* libubox.so, as libubox's CMakeLists builds it. */
    if (!tsapi_exists(ctx, dut->libubox.ptr))
    {
        tapi_cc_opt o = tapi_cc_default_opt;

        rc = tsapi_mkdir(ctx, dut->lib.ptr, 0755);
        if (rc != 0)
            goto out;
        o.std = "gnu99";
        o.opt_level = "s";
        o.debug = true;
        o.pic = true;
        o.shared = true;
        o.output = dut->libubox.ptr;
        /* not the libubox directory itself: its assert.h includes
         * <assert.h>, which must be the system one (as with CMake) */
        o.include_dirs = inc;
        o.n_include_dirs = 1;
        o.cflags = gnu;
        o.n_cflags = 1;
        o.sources = (const char **)ubox.data.ptr;
        o.n_sources = te_vec_size(&ubox);
        rc = cc(ctx, &o, "libubox.so");
        if (rc != 0)
            goto out;
    }

    /* usign, as its CMakeLists builds it, with and without an rpath. */
    for (i = 0; i < 2; i++)
    {
        const char  *out = (i == 0) ? dut->bin.ptr : dut->pkg.ptr;
        const char  *ld[] = { rpath.ptr };
        const char  *lib_dirs[] = { dut->lib.ptr };
        tapi_cc_opt  o = tapi_cc_default_opt;

        if (tsapi_exists(ctx, out))
            continue;
        o.std = "gnu99";
        o.opt_level = "2";
        o.debug = true;
        o.warn_all = true;
        o.output = out;
        o.include_dirs = inc;
        o.n_include_dirs = 1;
        o.defines = def;
        o.n_defines = 1;
        o.sources = (const char **)us.data.ptr;
        o.n_sources = te_vec_size(&us);
        o.lib_dirs = lib_dirs;
        o.n_lib_dirs = 1;
        o.libs = ubox_lib;
        o.n_libs = 1;
        o.ldflags = ld;
        o.n_ldflags = (i == 0) ? 1 : 0;
        rc = cc(ctx, &o, out);
        if (rc != 0)
            goto out;
    }

    /* Coverage build: one object per source, so gcov finds main.gcno. */
    if (!tsapi_exists(ctx, dut->cov.ptr))
    {
        const char  *covf[] = { "--coverage" };
        const char  *ld[] = { "--coverage", rpath.ptr };
        const char  *lib_dirs[] = { dut->lib.ptr };
        tapi_cc_opt  o;

        rc = tsapi_mkdir(ctx, dut->cov_dir.ptr, 0755);
        if (rc != 0)
            goto out;
        for (i = 0; i < TE_ARRAY_LEN(usign_sources); i++)
        {
            te_string   obj = TE_STRING_INIT;
            const char *src[] = { TE_VEC_GET(char *, &us, i) };

            te_string_append(&obj, "%s/%.*s.o", dut->cov_dir.ptr,
                             (int)(strlen(usign_sources[i]) - 2),
                             usign_sources[i]);
            o = tapi_cc_default_opt;
            o.std = "gnu99";
            o.opt_level = "2";
            o.debug = true;
            o.compile_only = true;
            o.output = obj.ptr;
            o.include_dirs = inc;
            o.n_include_dirs = 1;
            o.defines = def;
            o.n_defines = 1;
            o.cflags = covf;
            o.n_cflags = 1;
            o.sources = src;
            o.n_sources = 1;
            rc = cc(ctx, &o, obj.ptr);
            TE_VEC_APPEND_RVALUE(&objs, char *, obj.ptr);
            if (rc != 0)
                goto out;
        }
        o = tapi_cc_default_opt;
        o.output = dut->cov.ptr;
        o.sources = (const char **)objs.data.ptr;
        o.n_sources = te_vec_size(&objs);
        o.lib_dirs = lib_dirs;
        o.n_lib_dirs = 1;
        o.libs = ubox_lib;
        o.n_libs = 1;
        o.ldflags = ld;
        o.n_ldflags = 2;
        rc = cc(ctx, &o, dut->cov.ptr);
        if (rc != 0)
            goto out;
    }

    if (!have_clang(ctx))
    {
        WARN("No clang on %s: no sanitizer or fuzzing build", ctx->ta.ptr);
        goto out;
    }

    /* ASan + UBSan build. */
    if (!tsapi_exists(ctx, dut->asan.ptr))
    {
        const char  *san[] = { "-fsanitize=address,undefined",
                               "-fno-omit-frame-pointer" };
        const char  *ld[] = { "-fsanitize=address,undefined", rpath.ptr };
        const char  *lib_dirs[] = { dut->lib.ptr };
        tapi_cc_opt  o = tapi_cc_default_opt;

        o.compiler = "clang";
        o.std = "gnu99";
        o.opt_level = "1";
        o.debug = true;
        o.output = dut->asan.ptr;
        o.include_dirs = inc;
        o.n_include_dirs = 1;
        o.defines = def;
        o.n_defines = 1;
        o.cflags = san;
        o.n_cflags = 2;
        o.sources = (const char **)us.data.ptr;
        o.n_sources = te_vec_size(&us);
        o.lib_dirs = lib_dirs;
        o.n_lib_dirs = 1;
        o.libs = ubox_lib;
        o.n_libs = 1;
        o.ldflags = ld;
        o.n_ldflags = 2;
        rc = cc(ctx, &o, dut->asan.ptr);
        if (rc != 0)
            goto out;
    }

    /* libFuzzer harness: usign's crypto and libubox's base64 decoder. */
    if (!tsapi_exists(ctx, dut->fuzz.ptr))
    {
        te_vec       fs = TE_VEC_INIT_AUTOPTR(char *);
        te_string    h = TE_STRING_INIT;
        /* ASan only, at -O2: UBSan over usign's byte-wise field
         * arithmetic brings verify down to a few runs a second; the
         * asan build above keeps UBSan for the triage cases */
        const char  *san[] = { "-fsanitize=fuzzer,address" };
        const char  *finc[] = { dut->src.ptr, dut->usign_src.ptr };
        tapi_cc_opt  o = tapi_cc_default_opt;

        te_string_append(&h, "%s/fuzz/fuzz_verify.c", ctx->top.ptr);
        TE_VEC_APPEND_RVALUE(&fs, char *, h.ptr);
        /* every usign source but main.c */
        abs_sources(dut->usign_src.ptr, usign_sources,
                    TE_ARRAY_LEN(usign_sources) - 1, &fs);
        tsapi_path(&p, "%s/base64.c", ubox_dir.ptr);
        TE_VEC_APPEND_RVALUE(&fs, char *, TE_STRDUP(p.ptr));

        o.compiler = "clang";
        o.std = "gnu99";
        o.opt_level = "2";
        o.debug = true;
        o.output = dut->fuzz.ptr;
        o.include_dirs = finc;
        o.n_include_dirs = 2;
        o.cflags = san;
        o.n_cflags = 1;
        o.sources = (const char **)fs.data.ptr;
        o.n_sources = te_vec_size(&fs);
        rc = cc(ctx, &o, dut->fuzz.ptr);
        te_vec_free(&fs);
    }

out:
    te_vec_free(&ubox);
    te_vec_free(&us);
    te_vec_free(&objs);
    te_string_free(&p);
    te_string_free(&rpath);
    te_string_free(&ubox_dir);
    return rc;
}

void
tsapi_cov_reset(tsapi_ctx *ctx, const tsapi_dut *dut)
{
    te_string p = TE_STRING_INIT;
    size_t    i;

    for (i = 0; i < TE_ARRAY_LEN(usign_sources); i++)
    {
        tsapi_path(&p, "%s/%.*s.gcda", dut->cov_dir.ptr,
                   (int)(strlen(usign_sources[i]) - 2), usign_sources[i]);
        RPC_AWAIT_ERROR(ctx->rpcs);
        (void)rpc_unlink(ctx->rpcs, p.ptr);
    }
    te_string_free(&p);
}

/** Execution count of @p line in gcov -t output, 0 if not executed. */
static long
gcov_count(const char *text, long line)
{
    const char *p = text;

    while (p != NULL && *p != '\0')
    {
        char  *end;
        long   count = 0;
        long   n;
        const char *c = p;

        while (*c == ' ')
            c++;
        if (*c == '-' || *c == '#' || *c == '=')
            count = 0;
        else
            count = strtol(c, NULL, 10);

        c = strchr(p, ':');
        if (c != NULL)
        {
            n = strtol(c + 1, &end, 10);
            if (end != c + 1 && n == line)
                return count;
        }
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return 0;
}

te_errno
tsapi_cov_check(tsapi_ctx *ctx, const tsapi_dut *dut, const char * const *targets,
                bool *reached, te_string *detail)
{
    static const char *gcovs[] = { "/usr/bin/gcov", "/usr/local/bin/gcov",
                                   NULL };
    const char *gcov = tsapi_which(ctx, gcovs);
    te_string   file = TE_STRING_INIT;
    te_string   src = TE_STRING_INIT;
    te_errno    rc = 0;

    *reached = true;
    if (gcov == NULL)
        return TE_RC(TE_TAPI, TE_ENOENT);

    for (; *targets != NULL; targets++)
    {
        const char    *colon = strchr(*targets, ':');
        tsapi_run_res  res = TSAPI_RUN_RES_INIT;
        long           line;
        long           count;

        if (colon == NULL)
            continue;
        te_string_reset(&file);
        te_string_append(&file, "%.*s", (int)(colon - *targets), *targets);
        line = strtol(colon + 1, NULL, 10);
        tsapi_path(&src, "%s/%s", dut->usign_src.ptr, file.ptr);
        {
            const char *argv[] = { gcov, "-t", "-o", dut->cov_dir.ptr,
                                   src.ptr, NULL };

            rc = tsapi_run(ctx, "gcov", argv, NULL, dut->cov_dir.ptr,
                           TSAPI_RUN_TIMEOUT_MS, &res);
        }
        if (rc != 0)
        {
            tsapi_run_res_free(&res);
            break;
        }
        count = gcov_count(te_string_value(&res.out), line);
        te_string_append(detail, "%s=%ld ", *targets, count);
        if (count <= 0)
            *reached = false;
        tsapi_run_res_free(&res);
    }

    te_string_free(&file);
    te_string_free(&src);
    return rc;
}
