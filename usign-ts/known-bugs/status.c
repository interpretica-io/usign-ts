/** @file
 * @brief Known-bugs: status of the reproduced-finding set
 *
 * The internal findings log records no reproduced memory-safety or
 * behavioural finding against usign at the pinned revision: this suite's own
 * fuzzing of the signature / public-key parser produced no crash, and the
 * pre-rebuild suite's value was a feed-signature control (accept/reject),
 * which is a conformance property, not a defect. That property is guarded
 * deterministically in the sig-verify group, so there is nothing to reproduce
 * here.
 *
 * The known-bugs group is therefore intentionally minimal: this single test
 * records the absence of a reproduced finding, so the absence is explicit in
 * the report rather than silent. When a finding against the pinned revision is
 * reproduced, it becomes a reproduce test here with a stable verdict and a
 * conf/trc.xml result="FAILED" entry while it is open (decision D5).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "known-bugs/status"

#include "te_config.h"

#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "No reproduced memory-safety or behavioural finding exists against "
        "usign at the pinned revision. The known-bugs group is intentionally "
        "minimal; this test records the absence so it is explicit in the "
        "report (decision D5).");

    TEST_STEP("Record that no reproduced finding exists for the pinned "
              "revision");
    RING("known-bugs: no reproduced finding against usign at the pin "
         "(f1f65026); the group is intentionally minimal and the sig-verify "
         "control guards the feed-signature trust-decision property");

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
