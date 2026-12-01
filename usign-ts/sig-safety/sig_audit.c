/** @file
 * @brief Signature-verification Group
 *
 * Run the sig-audit probe against the QSDK usign (ed25519 signify) DUT and
 * report whether it enforces the opkg feed-signature trust decision: a genuine
 * (message, key, signature) triple must be accepted, and the three known-bad
 * controls — tampered message, wrong public key, tampered signature — must be
 * rejected. conformant=yes means usign got all four right.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "sig-safety/sig_audit"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "usign_probe.h"

/** Read the value of a `key=value` line from @p out into @p val (vlen). */
static bool
kv_get(const char *out, const char *key, char *val, size_t vlen)
{
    const char *p = out;
    size_t      klen = strlen(key);

    while (p != NULL && *p != '\0')
    {
        if ((p == out || p[-1] == '\n') &&
            strncmp(p, key, klen) == 0 && p[klen] == '=')
        {
            const char *v = p + klen + 1;
            const char *e = strchr(v, '\n');
            size_t      n = (e != NULL) ? (size_t)(e - v) : strlen(v);

            if (n >= vlen)
                n = vlen - 1;
            memcpy(val, v, n);
            val[n] = '\0';
            return true;
        }
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return false;
}

int
main(int argc, char **argv)
{
    te_string ta = TE_STRING_INIT;
    te_string out = TE_STRING_INIT;
    char      conformant[16] = { 0 };
    char      valid[16] = { 0 };
    char      tamp[16] = { 0 };
    int       exit_code = -1;

    TEST_START;

    tsapi_evo_analysis_hint(
        "sig-safety: run the sig-audit probe over QSDK usign. A genuine triple "
        "must be accepted; the tampered-message, wrong-key and tampered-signature "
        "cases are the known-bad controls that must be rejected (conformant=yes).");

    TEST_STEP("Find a Test Agent");
    if (usign_probe_first_ta(&ta) != 0 || ta.ptr == NULL)
        TEST_SKIP("No Test Agent to run the sig-audit probe on");

    TEST_STEP("Run the sig-audit probe (builds usign on first run)");
    CHECK_RC(usign_probe_run(ta.ptr, "sig-audit/run.sh", "default", 900000,
                             &out, &exit_code));

    if (!kv_get(out.ptr != NULL ? out.ptr : "", "conformant", conformant,
                sizeof(conformant)))
        TEST_FAIL("sig-audit probe produced no conformant result "
                  "(did the usign build fail? see scripts/build-dut.sh)");

    (void)kv_get(out.ptr ? out.ptr : "", "valid", valid, sizeof(valid));
    (void)kv_get(out.ptr ? out.ptr : "", "tampered_sig", tamp, sizeof(tamp));

    RING("sig-safety: valid=%s tampered_sig=%s conformant=%s",
         valid, tamp, conformant);

    TEST_STEP("Verdict");
    if (strcmp(conformant, "yes") != 0)
        TEST_FAIL("usign mis-verified a signature: valid=%s tampered_sig=%s "
                  "(genuine must be accepted; tampered must be rejected)",
                  valid, tamp);

    TEST_SUCCESS;

cleanup:

    te_string_free(&ta);
    te_string_free(&out);

    TEST_END;
}
