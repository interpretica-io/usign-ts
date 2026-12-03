/** @file
 * @brief Sig-verify: the ed25519 verification battery (REQ-VERIFY-1)
 *
 * Reproduces the behavioural property the pre-rebuild suite asserted: the
 * opkg feed-signature trust decision. For each fixture, the checker the
 * prologue built decodes the signature and the public key and verifies the
 * signature over the message, and exits 0 only when usign's accept/reject
 * verdict matches the expectation. This test runs the checker and reads its
 * exit code (no key-value output is parsed, the hard rule). The three bad
 * fixtures are the known-bad controls: they prove the check can trip, so a
 * clean verdict on the genuine triple is trustworthy.
 *
 *  - genuine:      the genuine key and signature     -> must be accepted
 *  - wrong-key:    an unrelated public key           -> must be rejected
 *  - tampered-sig: one byte of the signature flipped -> must be rejected
 *  - malformed:    a signature file that will not decode -> must be rejected
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "sig-verify/verify"

#include "te_config.h"

#include <stdlib.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "sigver.h"

typedef enum vrf_scenario {
    VRF_GENUINE,
    VRF_WRONG_KEY,
    VRF_TAMPERED_SIG,
    VRF_MALFORMED,
} vrf_scenario;

#define VRF_SCENARIO_LIST \
    { "genuine",      VRF_GENUINE      }, \
    { "wrong-key",    VRF_WRONG_KEY    }, \
    { "tampered-sig", VRF_TAMPERED_SIG }, \
    { "malformed",    VRF_MALFORMED    }

static void
scenario_fixture(vrf_scenario s, const char **pub_rel, const char **sig_rel,
                 const char **expect, const char **name)
{
    switch (s)
    {
        case VRF_WRONG_KEY:
            *pub_rel = SIGVER_WRONG_PUB_REL;
            *sig_rel = SIGVER_GENUINE_SIG_REL;
            *expect = "reject"; *name = "wrong-key"; return;
        case VRF_TAMPERED_SIG:
            *pub_rel = SIGVER_GENUINE_PUB_REL;
            *sig_rel = SIGVER_TAMPERED_SIG_REL;
            *expect = "reject"; *name = "tampered-sig"; return;
        case VRF_MALFORMED:
            *pub_rel = SIGVER_GENUINE_PUB_REL;
            *sig_rel = SIGVER_MALFORMED_SIG_REL;
            *expect = "reject"; *name = "malformed"; return;
        case VRF_GENUINE:
        default:
            *pub_rel = SIGVER_GENUINE_PUB_REL;
            *sig_rel = SIGVER_GENUINE_SIG_REL;
            *expect = "accept"; *name = "genuine"; return;
    }
}

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    vrf_scenario        scenario;
    const char         *pub_rel = NULL;
    const char         *sig_rel = NULL;
    const char         *expect = NULL;
    const char         *name = NULL;
    te_string           msg = TE_STRING_INIT;
    te_string           pub = TE_STRING_INIT;
    te_string           sig = TE_STRING_INIT;
    int                 code = -1;

    TEST_START;

    TEST_STEP("Parse the scenario parameter");
    TEST_GET_ENUM_PARAM(scenario, VRF_SCENARIO_LIST);
    scenario_fixture(scenario, &pub_rel, &sig_rel, &expect, &name);

    tsapi_evo_analysis_hint(
        "ed25519 verification battery over usign. A genuine signature must be "
        "accepted; the wrong-key, tampered-signature and malformed fixtures "
        "are the known-bad controls that must be rejected (REQ-VERIFY-1).");

    TEST_STEP("Resolve the IUT agent and a factory");
    CHECK_RC(tsapi_agent_iut_factory("pco_verify", &rpcs, &factory));

    TEST_STEP("Compose the fixture paths under TS_TOPDIR");
    if (topdir == NULL)
        TEST_FAIL("sig-verify: TS_TOPDIR is not set");
    te_string_append(&msg, "%s/%s", topdir, SIGVER_MSG_REL);
    te_string_append(&pub, "%s/%s", topdir, pub_rel);
    te_string_append(&sig, "%s/%s", topdir, sig_rel);

    TEST_STEP("Run the checker and read its exit code");
    {
        const char *check_argv[] = { SIGVER_CHECK, msg.ptr, pub.ptr, sig.ptr,
                                     expect, NULL };

        CHECK_RC(tsapi_build_run_prog(factory, check_argv, &code));
    }

    TEST_STEP("usign's verdict must match the expectation");
    if (code != 0)
        TEST_VERDICT("sig-verify: usign mis-verified the %s signature "
                     "(expected it to be %sed)", name, expect);

    RING("sig-verify: usign %sed the %s signature as expected", expect, name);

    TEST_SUCCESS;

cleanup:

    te_string_free(&msg);
    te_string_free(&pub);
    te_string_free(&sig);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
