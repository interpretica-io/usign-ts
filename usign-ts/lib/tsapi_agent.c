/** @file
 * @brief IUT agent resolver
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#include "te_config.h"

#include "te_defs.h"
#include "te_errno.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "rcf_rpc.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_rpc_unistd.h"

#include "tsapi_agent.h"

te_errno
tsapi_agent_iut_ta(te_string *ta)
{
    char     list[1024] = { 0 };
    size_t   len = sizeof(list);
    te_errno rc;

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    if (list[0] == '\0')
        return TE_RC(TE_TAPI, TE_ENOENT);

    /* rcf_get_ta_list returns a NUL-separated list; the first name is
     * the IUT agent (decision D6). */
    te_string_append(ta, "%s", list);
    return 0;
}

te_errno
tsapi_agent_iut_factory(const char *rpcs_name, rcf_rpc_server **rpcs,
                        tapi_job_factory_t **factory)
{
    char     list[1024] = { 0 };
    size_t   len = sizeof(list);
    te_errno rc;

    *rpcs = NULL;
    *factory = NULL;

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    if (list[0] == '\0')
        return TE_RC(TE_TAPI, TE_ENOENT);

    /* rcf_get_ta_list returns a NUL-separated list; the first name is
     * the IUT agent (decision D6). */
    rc = rcf_rpc_server_create(list, rpcs_name, rpcs);
    if (rc != 0)
        return rc;

    rc = tapi_job_factory_rpc_create(*rpcs, factory);
    if (rc != 0)
    {
        (void)rcf_rpc_server_destroy(*rpcs);
        *rpcs = NULL;
        return rc;
    }

    return 0;
}

te_errno
tsapi_agent_write_bytes(rcf_rpc_server *rpcs, const char *path,
                        const void *buf, size_t len)
{
    const uint8_t *p = buf;
    size_t         off = 0;
    int            fd;

    RPC_AWAIT_ERROR(rpcs);
    fd = rpc_open(rpcs, path, RPC_O_WRONLY | RPC_O_CREAT | RPC_O_TRUNC, 0644);
    if (fd < 0)
    {
        ERROR("cannot open %s on the agent for writing", path);
        return TE_RC(TE_TAPI, TE_EIO);
    }

    while (off < len)
    {
        int n;

        RPC_AWAIT_ERROR(rpcs);
        n = rpc_write(rpcs, fd, p + off, len - off);
        if (n <= 0)
        {
            RPC_AWAIT_ERROR(rpcs);
            (void)rpc_close(rpcs, fd);
            ERROR("short write to %s on the agent", path);
            return TE_RC(TE_TAPI, TE_EIO);
        }
        off += (size_t)n;
    }

    RPC_AWAIT_ERROR(rpcs);
    (void)rpc_close(rpcs, fd);
    return 0;
}

void
tsapi_agent_factory_free(rcf_rpc_server *rpcs, tapi_job_factory_t *factory)
{
    if (factory != NULL)
        tapi_job_factory_destroy(factory);
    if (rpcs != NULL)
        (void)rcf_rpc_server_destroy(rpcs);
}
