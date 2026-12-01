/** @file
 * @brief usign-ts probe runner
 *
 * The engine side of the suite. Every check that touches the DUT runs on
 * a Test Agent: a probe script under probes/ is started there with
 * tapi_job over RPC and prints key=value lines; this module runs it,
 * parses the lines, and turns the outcome, the strace expectations and
 * the coverage of the flagged lines into verdicts and artifacts.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __USIGN_PROBE_H__
#define __USIGN_PROBE_H__

#include "te_errno.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Role of the agent the DUT is on. */
#define USIGN_ROLE_IUT "IUT"

/** Default timeout of one probe run, ms (the first run builds the DUT). */
#define USIGN_PROBE_TIMEOUT_MS 900000

/**
 * Resolve an agent role to a running Test Agent: the name comes from
 * @c TE_USIGN_TA_<role> (set by @c conf/env.<cfg>) and must be in
 * the RCF agent list. Tests never name an agent.
 *
 * @param[in]  role     Role, e.g. #USIGN_ROLE_IUT.
 * @param[out] ta       Agent name.
 *
 * @return Status code; @c TE_ENOENT when the role is not configured or
 *         its agent is not running.
 */
extern te_errno usign_ts_agent(const char *role, te_string *ta);

/**
 * Create an RPC server and a job factory on an agent.
 *
 * @param[in]  ta       Agent.
 * @param[in]  name     RPC server name.
 * @param[out] rpcs     RPC server.
 * @param[out] factory  Job factory.
 *
 * @return Status code.
 */
extern te_errno usign_ts_factory(const char *ta, const char *name,
                                 rcf_rpc_server **rpcs,
                                 tapi_job_factory_t **factory);

/**
 * Run a probe script on an agent and collect its standard output.
 *
 * The script path is relative to the suite tree as the agent sees it:
 * @c TE_USIGN_PROBE_DIR when set (a remote agent), else @c TS_TOPDIR.
 *
 * @param[in]  ta           Agent.
 * @param[in]  script_rel   Script, e.g. @c "probes/sig.sh".
 * @param[in]  arg          Its argument (may be @c NULL).
 * @param[in]  timeout_ms   Timeout.
 * @param[out] out          Standard output, line by line.
 * @param[out] exit_code    Exit status, or @c -1 (may be @c NULL).
 *
 * @return Status code.
 */
extern te_errno usign_probe_run(const char *ta, const char *script_rel,
                                const char *arg, int timeout_ms,
                                te_string *out, int *exit_code);

/**
 * Get the value of a @c key=value line.
 *
 * @param out   Probe output.
 * @param key   Key.
 * @param val   String to append the value to.
 *
 * @return @c true if the key is there.
 */
extern bool usign_kv_get(const char *out, const char *key, te_string *val);

/** Outcome of a probe case. */
typedef enum usign_case_status {
    USIGN_CASE_PASS,    /**< usign behaved as the requirement says */
    USIGN_CASE_FAIL,    /**< it did not, or the trace/coverage disagreed */
    USIGN_CASE_SKIP,    /**< the case could not run here */
} usign_case_status;

/**
 * Run one probe case on the IUT agent and judge it.
 *
 * Logs the run-specific evidence as artifacts, and emits a verdict for
 * every trace deviation (@c trace.*), for a flagged line that was not
 * executed (@c trace.target-not-reached) and for a tracing layer that
 * could not be used (@c trace.not-assessed: ...). The main verdict is
 * returned for the caller to end the test with.
 *
 * @param[in]  script   Probe script, e.g. @c "probes/verify.sh".
 * @param[in]  name     Case name.
 * @param[out] status   Outcome.
 * @param[out] verdict  Stable verdict text for a failure or a skip.
 *
 * @return Status code; an error means the probe could not be run.
 */
extern te_errno usign_case_run(const char *script, const char *name,
                               usign_case_status *status,
                               te_string *verdict);

/**
 * Check whether an issue list has an issue of a check.
 *
 * @param issues    Issue list.
 * @param check     Check identifier, e.g. @c "fs.world-writable".
 * @param subject   Subject to match, or @c NULL for any.
 *
 * @return @c true if it has.
 */
extern bool usign_issues_has(const tapi_kernel_issues *issues,
                             const char *check, const char *subject);

/**
 * End a host-baseline check: log the issues, and build the verdict.
 *
 * @param issues    Issue list.
 * @param verdict   String to append the verdict to.
 *
 * @return @c true if the test must fail.
 */
extern bool usign_issues_verdict(const tapi_kernel_issues *issues,
                                 te_string *verdict);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__USIGN_PROBE_H__ */
