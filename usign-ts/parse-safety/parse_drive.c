/** @file
 * @brief Parse-safety: deterministic boundary and negative inputs
 *
 * Replays crafted signature-file inputs against the AddressSanitizer target
 * one at a time. A libFuzzer binary given a file argument runs that one input
 * and exits: 0 when the parser handled it, non-zero when ASan or a crash
 * fired. These are the resilience cases usign's signature / public-key parser
 * must survive on the pinned revision (REQ-ROB-1, REQ-RES-1): a genuine
 * signature file, an empty buffer, a short base64 body of invalid length, an
 * oversized base64 body far longer than the destination struct, and non-base64
 * junk. Each must be decoded (or rejected) without a crash and without an
 * out-of-bounds access.
 *
 * The crafted input is written to the agent as raw bytes with
 * tsapi_agent_write_bytes and the target is run as one program with an argv
 * array; no shell, no parsed output (D3). The valid scenario replays the
 * committed genuine signature fixture directly.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "parse-safety/parse_drive"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "psafety.h"

typedef enum drive_scenario {
    DRIVE_VALID,
    DRIVE_EMPTY,
    DRIVE_TRUNCATED_B64,
    DRIVE_BIG_B64,
    DRIVE_JUNK,
} drive_scenario;

#define DRIVE_SCENARIO_LIST \
    { "valid",         DRIVE_VALID         }, \
    { "empty",         DRIVE_EMPTY         }, \
    { "truncated-b64", DRIVE_TRUNCATED_B64 }, \
    { "big-b64",       DRIVE_BIG_B64       }, \
    { "junk",          DRIVE_JUNK          }

/* A comment line and a base64 body of invalid length (not a multiple of 4,
 * and far short of a signature): the decoder must reject it, not over-read. */
static const char truncated_b64[] = "untrusted comment: x\nRWQ\n";
/* A comment line and a base64 body far longer than any struct: the decoder
 * must stop at the destination length, not write past it. */
static const char junk_b64[] = "untrusted comment: x\n!!!! not base64 @@@@\n";

static const char *
scenario_name(drive_scenario s)
{
    switch (s)
    {
        case DRIVE_VALID:         return "valid";
        case DRIVE_EMPTY:         return "empty";
        case DRIVE_TRUNCATED_B64: return "truncated-b64";
        case DRIVE_BIG_B64:       return "big-b64";
        case DRIVE_JUNK:          return "junk";
        default:                  return "?";
    }
}

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    drive_scenario      scenario;
    te_string           valid_path = TE_STRING_INIT;
    te_string           big = TE_STRING_INIT;
    const char         *input_path = PSAFETY_INPUT;
    int                 code = -1;

    TEST_START;

    TEST_STEP("Parse the scenario parameter");
    TEST_GET_ENUM_PARAM(scenario, DRIVE_SCENARIO_LIST);

    tsapi_evo_analysis_hint(
        "Deterministic boundary and negative signature-file inputs. usign's "
        "parser must survive each one on the pinned revision (exit 0 under "
        "ASan).");

    TEST_STEP("Resolve the IUT agent and a factory");
    CHECK_RC(tsapi_agent_iut_factory("pco_drive", &rpcs, &factory));

    TEST_STEP("Prepare the input for the scenario");
    switch (scenario)
    {
        case DRIVE_VALID:
            /* Replay the committed genuine signature fixture directly. */
            if (topdir == NULL)
                TEST_FAIL("parse-safety: TS_TOPDIR is not set");
            te_string_append(&valid_path, "%s/%s", topdir,
                             PSAFETY_GENUINE_SIG_REL);
            input_path = valid_path.ptr;
            break;

        case DRIVE_EMPTY:
            /* Write zero bytes: an empty input file. */
            CHECK_RC(tsapi_agent_write_bytes(rpcs, PSAFETY_INPUT, "", 0));
            break;

        case DRIVE_TRUNCATED_B64:
            CHECK_RC(tsapi_agent_write_bytes(rpcs, PSAFETY_INPUT,
                                             truncated_b64,
                                             strlen(truncated_b64)));
            break;

        case DRIVE_BIG_B64:
            /* A comment line, then a base64 body far longer than any struct. */
            te_string_append(&big, "untrusted comment: x\n");
            {
                size_t i;
                for (i = 0; i < 4096; i++)
                    te_string_append(&big, "A");
                te_string_append(&big, "\n");
            }
            CHECK_RC(tsapi_agent_write_bytes(rpcs, PSAFETY_INPUT, big.ptr,
                                             big.len));
            break;

        case DRIVE_JUNK:
            CHECK_RC(tsapi_agent_write_bytes(rpcs, PSAFETY_INPUT, junk_b64,
                                             strlen(junk_b64)));
            break;

        default:
            TEST_FAIL("unknown scenario value: %d", scenario);
    }

    TEST_STEP("Replay the input against the ASan target");
    {
        const char *target_argv[] = { PSAFETY_TARGET, input_path, NULL };

        CHECK_RC(tsapi_build_run_prog(factory, target_argv, &code));
    }

    TEST_STEP("The parser must have survived the input");
    if (code != 0)
        TEST_VERDICT("parse-safety: usign's parser did not survive the %s "
                     "input (exit %d under ASan)", scenario_name(scenario),
                     code);

    RING("parse-safety: usign's parser survived the %s input (exit 0)",
         scenario_name(scenario));

    TEST_SUCCESS;

cleanup:

    te_string_free(&valid_path);
    te_string_free(&big);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
