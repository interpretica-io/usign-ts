/** @file
 * @brief Shared build area and source fetch (decision D1)
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#include "te_config.h"

#include <string.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "logger_api.h"
#include "tapi_job.h"
#include "tapi_cc.h"
#include "tapi_devtool.h"
#include "tapi_fs.h"

#include "tsapi_agent.h"
#include "tsapi_build.h"

/* A cmake build of the DUT and its dependencies is slow; borrow generously. */
#define TSAPI_BUILD_TIMEOUT_MS  300000

/* pkg-config path where json-c installs its .pc, so libubox's cmake finds it. */
#define TSAPI_PKGCONFIG_ARG \
    "PKG_CONFIG_PATH=" TSAPI_BUILD_PREFIX "/lib/pkgconfig"

te_errno
tsapi_build_run_prog(tapi_job_factory_t *factory, const char **argv,
                     int *code)
{
    tapi_job_t             *job = NULL;
    tapi_job_status_t       status = { .type = TAPI_JOB_STATUS_UNKNOWN };
    tapi_job_simple_desc_t  desc = {
        .program = argv[0],
        .argv = argv,
        .job_loc = &job,
    };
    te_errno rc;

    rc = tapi_job_simple_create(factory, &desc);
    if (rc != 0)
        return rc;
    rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, TSAPI_BUILD_TIMEOUT_MS, &status);
    if (rc == 0 && code != NULL)
        *code = (status.type == TAPI_JOB_STATUS_EXITED) ? status.value : -1;
    (void)tapi_job_destroy(job, TSAPI_BUILD_TIMEOUT_MS);
    return rc;
}

/* Run one program and treat a non-zero exit as a build failure. */
static te_errno
run_checked(tapi_job_factory_t *factory, const char **argv, const char *what)
{
    int      code = -1;
    te_errno rc;

    rc = tsapi_build_run_prog(factory, argv, &code);
    if (rc != 0)
        return rc;
    if (code != 0)
    {
        ERROR("%s exited %d", what, code);
        return TE_RC(TE_TAPI, TE_ESHCMD);
    }
    return 0;
}

/* True into @p is_reg if @p path is a regular file on the agent. A missing
 * path is not an error (is_reg is false); any other stat error propagates. */
static te_errno
stat_is_reg(tapi_job_factory_t *factory, const char *path, bool *is_reg)
{
    tapi_fs_entry entry;
    te_errno      rc;

    *is_reg = false;
    memset(&entry, 0, sizeof(entry));
    rc = tapi_fs_stat(factory, path, &entry);
    if (rc == 0)
    {
        *is_reg = (TAPI_FS_TYPE(entry.mode) == TAPI_FS_TYPE_REG);
        tapi_fs_entry_free(&entry);
        return 0;
    }
    if (TE_RC_GET_ERROR(rc) == TE_ENOENT)
        return 0;
    return rc;
}

te_errno
tsapi_build_mkdirs(tapi_job_factory_t *factory)
{
    const char *argv[] = { "mkdir", "-p", TSAPI_BUILD_SRC, TSAPI_BUILD_OUT,
                           TSAPI_BUILD_PREFIX, NULL };

    return run_checked(factory, argv, "mkdir of the build area");
}

/* git-clone one repository at a pinned commit into @p dir (idempotent): init,
 * remote add, shallow fetch of the SHA, checkout FETCH_HEAD. Guarded by
 * @p sentinel, a file that exists once the checkout succeeded. */
static te_errno
git_clone(tapi_job_factory_t *factory, const char *url, const char *sha,
          const char *dir, const char *sentinel)
{
    const char *init[]   = { "git", "init", "-q", dir, NULL };
    const char *remote[] = { "git", "-C", dir, "remote", "add", "origin",
                             url, NULL };
    const char *fetch[]  = { "git", "-C", dir, "fetch", "-q", "--depth", "1",
                             "origin", sha, NULL };
    const char *co[]     = { "git", "-C", dir, "checkout", "-q", "FETCH_HEAD",
                             NULL };
    bool        present = false;
    te_errno    rc;

    rc = stat_is_reg(factory, sentinel, &present);
    if (rc != 0)
        return rc;
    if (present)
        return 0;

    rc = run_checked(factory, init, "git init");
    if (rc != 0)
        return rc;
    /* remote add is non-fatal if the remote already exists from a prior
     * partial run; ignore its exit and let fetch/checkout carry the result. */
    (void)tsapi_build_run_prog(factory, remote, NULL);
    rc = run_checked(factory, fetch, "git fetch of the pinned revision");
    if (rc != 0)
        return rc;
    return run_checked(factory, co, "git checkout of the pinned revision");
}

te_errno
tsapi_build_fetch_usign(tapi_job_factory_t *factory)
{
    return git_clone(factory, TSAPI_USIGN_URL, TSAPI_USIGN_SHA,
                     TSAPI_USIGN_SRC, TSAPI_USIGN_SRC "/CMakeLists.txt");
}

te_errno
tsapi_build_fetch_deps(tapi_job_factory_t *factory)
{
    const char *tarball = TSAPI_BUILD_SRC "/json-c.tar.gz";
    const char *curl[]  = { "curl", "-fsSL", "-o", tarball, TSAPI_JSONC_URL,
                            NULL };
    const char *mk[]    = { "mkdir", "-p", TSAPI_JSONC_SRC, NULL };
    const char *untar[] = { "tar", "-xzf", tarball, "-C", TSAPI_JSONC_SRC,
                            "--strip-components=1", NULL };
    bool        present = false;
    te_errno    rc;

    rc = git_clone(factory, TSAPI_LIBUBOX_URL, TSAPI_LIBUBOX_SHA,
                   TSAPI_LIBUBOX_SRC, TSAPI_LIBUBOX_SRC "/CMakeLists.txt");
    if (rc != 0)
        return rc;

    rc = stat_is_reg(factory, TSAPI_JSONC_SRC "/CMakeLists.txt", &present);
    if (rc != 0)
        return rc;
    if (present)
        return 0;

    rc = run_checked(factory, curl, "curl of the json-c tarball");
    if (rc != 0)
        return rc;
    rc = run_checked(factory, mk, "mkdir of the json-c source dir");
    if (rc != 0)
        return rc;
    return run_checked(factory, untar, "tar of the json-c tarball");
}

te_errno
tsapi_build_prefix_archive(tapi_job_factory_t *factory, const char *name,
                           te_string *out)
{
    const char *const subdirs[] = { "lib", "lib64" };
    size_t i;

    for (i = 0; i < TE_ARRAY_LEN(subdirs); i++)
    {
        te_string cand = TE_STRING_INIT;
        bool      present = false;
        te_errno  rc;

        te_string_append(&cand, "%s/%s/lib%s.a", TSAPI_BUILD_PREFIX,
                         subdirs[i], name);
        rc = stat_is_reg(factory, cand.ptr, &present);
        if (rc != 0)
        {
            te_string_free(&cand);
            return rc;
        }
        if (present)
        {
            te_string_append(out, "%s", cand.ptr);
            te_string_free(&cand);
            return 0;
        }
        te_string_free(&cand);
    }

    ERROR("static archive lib%s.a not found under %s", name,
          TSAPI_BUILD_PREFIX);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

/* Build json-c as a static library and install it into the shared prefix,
 * so libubox's cmake configure finds it through pkg-config (idempotent). */
static te_errno
build_jsonc(tapi_job_factory_t *factory)
{
    const char *configure[] = {
        "cmake", "-S", TSAPI_JSONC_SRC, "-B", TSAPI_JSONC_SRC "/_b",
        "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_SHARED_LIBS=OFF",
        "-DBUILD_TESTING=OFF",
        "-DCMAKE_INSTALL_PREFIX=" TSAPI_BUILD_PREFIX,
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", NULL
    };
    const char *build[] = {
        "cmake", "--build", TSAPI_JSONC_SRC "/_b", "-j", "2", "--target",
        "install", NULL
    };
    bool     present = false;
    te_errno rc;

    rc = stat_is_reg(factory, TSAPI_BUILD_PREFIX "/lib/libjson-c.a", &present);
    if (rc != 0)
        return rc;
    if (present)
        return 0;

    rc = run_checked(factory, configure, "cmake configure of json-c");
    if (rc != 0)
        return rc;
    return run_checked(factory, build, "cmake build/install of json-c");
}

/* Build libubox as a static archive and install it into the shared prefix
 * (idempotent). cmake configure needs PKG_CONFIG_PATH to find json-c, so it
 * runs through the env program (no shell). */
static te_errno
build_libubox(tapi_job_factory_t *factory)
{
    const char *configure[] = {
        "env", TSAPI_PKGCONFIG_ARG,
        "cmake", "-S", TSAPI_LIBUBOX_SRC, "-B", TSAPI_LIBUBOX_SRC "/_b",
        "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_LUA=OFF",
        "-DBUILD_EXAMPLES=OFF",
        "-DCMAKE_INSTALL_PREFIX=" TSAPI_BUILD_PREFIX,
        "-DCMAKE_PREFIX_PATH=" TSAPI_BUILD_PREFIX,
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", NULL
    };
    const char *build[] = {
        "cmake", "--build", TSAPI_LIBUBOX_SRC "/_b", "-j", "2", "--target",
        "install", NULL
    };
    bool     present = false;
    te_errno rc;

    rc = stat_is_reg(factory, TSAPI_BUILD_PREFIX "/lib/libubox.a", &present);
    if (rc != 0)
        return rc;
    if (present)
        return 0;

    rc = run_checked(factory, configure, "cmake configure of libubox");
    if (rc != 0)
        return rc;
    return run_checked(factory, build, "cmake build/install of libubox");
}

/* Build the real usign.bin the QSDK way (idempotent). The DUT CMakeLists is
 * edited in place to drop -Werror (a 2020 tree on a modern toolchain) and to
 * replace the bare -lubox with the libubox static archive by full path. The
 * archive goes into the LIBS variable that feeds target_link_libraries(usign
 * ${LIBS}), which cmake places AFTER the objects on the link line. A static
 * archive only contributes the members referenced by objects that precede it,
 * so the archive must sit after main.c.o (which references b64_decode /
 * b64_encode); placing it through CMAKE_EXE_LINKER_FLAGS would put it before
 * the objects and leave those symbols undefined (the static-archive link-order
 * case of the static-dependency rule). usign uses only the base64 members of
 * libubox, so no json-c symbol is needed at this link. */
static te_errno
build_usign(tapi_job_factory_t *factory)
{
    const char *cmakelists = TSAPI_USIGN_SRC "/CMakeLists.txt";
    const char *drop_werror[] = { "sed", "-i", "s/-Werror//g", cmakelists,
                                  NULL };
    te_string   ubox = TE_STRING_INIT;
    te_string   sed_libs = TE_STRING_INIT;
    bool        present = false;
    te_errno    rc;

    rc = stat_is_reg(factory, TSAPI_USIGN_BIN, &present);
    if (rc != 0)
        return rc;
    if (present)
        return 0;

    rc = tsapi_build_prefix_archive(factory, "ubox", &ubox);
    if (rc != 0)
        goto out;

    rc = run_checked(factory, drop_werror, "sed -Werror out of usign");
    if (rc != 0)
        goto out;

    /* Put the full archive path in LIBS (the post-object link slot). The path
     * holds no '|', so use '|' as the sed delimiter; parens are literal in a
     * basic regular expression. */
    te_string_append(&sed_libs, "s|SET(LIBS ubox)|SET(LIBS %s)|", ubox.ptr);
    {
        const char *set_libs[] = { "sed", "-i", sed_libs.ptr, cmakelists,
                                   NULL };
        const char *configure[] = {
            "cmake", "-S", TSAPI_USIGN_SRC, "-B", TSAPI_USIGN_SRC "/_b",
            "-DUSE_LIBUBOX=on", "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_PREFIX_PATH=" TSAPI_BUILD_PREFIX,
            "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", NULL
        };
        const char *build[] = {
            "cmake", "--build", TSAPI_USIGN_SRC "/_b", "-j", "2", NULL
        };
        const char *install[] = {
            "cp", "-f", TSAPI_USIGN_SRC "/_b/usign", TSAPI_USIGN_BIN, NULL
        };

        rc = run_checked(factory, set_libs, "sed libubox archive into usign "
                         "LIBS");
        if (rc != 0)
            goto out;
        rc = run_checked(factory, configure, "cmake configure of usign");
        if (rc != 0)
            goto out;
        rc = run_checked(factory, build, "cmake build of usign");
        if (rc != 0)
            goto out;
        rc = run_checked(factory, install, "install of usign.bin");
    }

out:
    te_string_free(&ubox);
    te_string_free(&sed_libs);
    return rc;
}

te_errno
tsapi_build_usign_bin(tapi_job_factory_t *factory)
{
    te_errno rc;

    rc = tsapi_build_mkdirs(factory);
    if (rc != 0)
        return rc;
    rc = tsapi_build_fetch_usign(factory);
    if (rc != 0)
        return rc;
    rc = tsapi_build_fetch_deps(factory);
    if (rc != 0)
        return rc;
    rc = build_jsonc(factory);
    if (rc != 0)
        return rc;
    rc = build_libubox(factory);
    if (rc != 0)
        return rc;
    return build_usign(factory);
}

te_errno
tsapi_build_asan_target(tapi_job_factory_t *factory, const char *harness_src,
                        const char *out)
{
    const char  *sources[] = { harness_src, TSAPI_USIGN_BASE64_SRC };
    const char  *includes[] = { TSAPI_USIGN_SRC };
    const char  *cflags[] = {
        "-fsanitize=fuzzer,address", "-fno-omit-frame-pointer",
    };
    tapi_cc_opt  opt = tapi_cc_default_opt;
    tapi_cc_app *app = NULL;
    te_errno     rc;

    rc = tsapi_build_mkdirs(factory);
    if (rc != 0)
        return rc;
    rc = tsapi_build_fetch_usign(factory);
    if (rc != 0)
        return rc;

    opt.sources = sources;
    opt.n_sources = TE_ARRAY_LEN(sources);
    opt.include_dirs = includes;
    opt.n_include_dirs = TE_ARRAY_LEN(includes);
    opt.cflags = cflags;
    opt.n_cflags = TE_ARRAY_LEN(cflags);
    opt.compiler = "clang";      /* -fsanitize=fuzzer is a clang feature */
    opt.std = "gnu99";
    opt.debug = true;
    opt.opt_level = "1";
    opt.output = out;
    opt.workdir = TSAPI_BUILD_OUT;

    rc = tapi_cc_do(factory, &opt, TAPI_DEVTOOL_TIMEOUT_MS, &app);
    (void)tapi_cc_destroy(app);
    return rc;
}
