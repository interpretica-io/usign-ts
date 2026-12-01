/** @file
 * @brief usign-ts probe runner
 *
 * Thin TE wrapper that runs a suite-level shell probe (e.g. sig-audit/run.sh)
 * on a Test Agent via tapi_job and hands back its key=value stdout.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __USIGN_TS_PROBE_H__
#define __USIGN_TS_PROBE_H__

#include "te_errno.h"
#include "te_string.h"

/** Append the name of the first Test Agent to @p ta (TE_ENOENT if none). */
extern te_errno usign_probe_first_ta(te_string *ta);

/**
 * Run @c ${TS_TOPDIR}/<script_rel> <arg> on agent @p ta via tapi_job and
 * collect its stdout as key=value lines (newline-kept).
 *
 * @param[in]  ta          Test Agent name.
 * @param[in]  script_rel  Probe path relative to TS_TOPDIR (e.g. "sig-audit/run.sh").
 * @param[in]  arg         Single argument passed to the probe.
 * @param[in]  timeout_ms  Per-receive / wait budget (covers the DUT build).
 * @param[out] out         Accumulated key=value stdout.
 * @param[out] exit_code   Probe exit code, or -1 if not exited cleanly.
 */
extern te_errno usign_probe_run(const char *ta, const char *script_rel,
                                  const char *arg, int timeout_ms,
                                  te_string *out, int *exit_code);

#endif /* __USIGN_TS_PROBE_H__ */
