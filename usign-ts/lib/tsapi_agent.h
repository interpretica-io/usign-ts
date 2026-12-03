/** @file
 * @brief IUT agent resolver
 *
 * The suite has one IUT agent on localhost (decision D6). This helper
 * finds it and builds a job factory on it, so a test does not repeat the
 * RCF boilerplate. A test that needs the agent host calls
 * tsapi_agent_iut_factory(), uses the factory, then calls
 * tsapi_agent_factory_free().
 *
 * It also writes a raw byte buffer to a file on the agent. A crafted
 * signature-file input can hold arbitrary bytes, including embedded NUL, so
 * the text helper tapi_file_create_ta is not enough. The write goes through
 * tapi_rpc POSIX calls on the agent (open, write, close), not a shell.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_AGENT_H__
#define __TSAPI_AGENT_H__

#include "te_errno.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Get the name of the IUT agent (the first agent RCF reports, D6).
 *
 * @param[out] ta   String to append the agent name to.
 *
 * @return Status code. TE_ENOENT when no agent is registered.
 */
extern te_errno tsapi_agent_iut_ta(te_string *ta);

/**
 * Build a job factory on the IUT agent.
 *
 * The IUT agent is the first agent RCF reports (decision D6: one
 * localhost IUT). The call creates an RPC server on it and a job factory
 * over that server.
 *
 * @param[in]  rpcs_name    RPC server name to create on the agent.
 * @param[out] rpcs         RPC server, for tsapi_agent_factory_free().
 * @param[out] factory      Job factory on the IUT agent.
 *
 * @return Status code. TE_ENOENT when no agent is registered.
 */
extern te_errno tsapi_agent_iut_factory(const char *rpcs_name,
                                        rcf_rpc_server **rpcs,
                                        tapi_job_factory_t **factory);

/**
 * Write a raw byte buffer to a file on the agent.
 *
 * Writes @p len bytes of @p buf to @p path through tapi_rpc (open with
 * O_WRONLY | O_CREAT | O_TRUNC, write, close). The bytes may hold NUL,
 * so a crafted DER input is written exactly as given.
 *
 * @param[in] rpcs      RPC server on the agent.
 * @param[in] path      Destination path on the agent.
 * @param[in] buf       Byte buffer.
 * @param[in] len       Number of bytes to write.
 *
 * @return Status code. TE_EIO when the open or a write failed.
 */
extern te_errno tsapi_agent_write_bytes(rcf_rpc_server *rpcs,
                                        const char *path,
                                        const void *buf, size_t len);

/**
 * Release the factory and the RPC server from
 * tsapi_agent_iut_factory().
 *
 * @param rpcs      RPC server (may be @c NULL).
 * @param factory   Job factory (may be @c NULL).
 */
extern void tsapi_agent_factory_free(rcf_rpc_server *rpcs,
                                     tapi_job_factory_t *factory);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_AGENT_H__ */
