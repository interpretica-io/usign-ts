#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# Mechanical conformance gate for the internal-create-ts standard. It checks
# what a grep can check, so the result does not depend on anyone's word. It is
# not the whole gate: the final gate is a dispatcher run with the expected
# pass/fail pattern (Step 10). This script states each check and exits non-zero
# on any violation.
#
# Run from the suite root: bash scripts/check-conformance.sh
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
note() { printf '%s %s\n' "$1" "$2"; }
bad()  { fail=1; note "FAIL" "$1"; }
ok()   { note "ok  " "$1"; }

# 1. no-slop prose: no em-dash, no honest/honestly framing, in docs and README.
if grep -rl $'\xe2\x80\x94' docs README.md 2>/dev/null | grep -q .; then
    bad "no-slop: em-dash present in docs/README ($(grep -rl $'\xe2\x80\x94' docs README.md | tr '\n' ' '))"
else ok "no-slop: no em-dash in docs/README"; fi
if grep -rinE 'honest' docs README.md 2>/dev/null | grep -q .; then
    bad "no-slop: honest/honestly framing present"
else ok "no-slop: no honest framing"; fi

# 2. the hard rule: no shell scripts or parsed tool output as test logic.
#    Checked over the inner suite source and lib, not the dispatcher scripts.
SRC=$(find . -path ./scripts -prune -o -name '*.c' -print 2>/dev/null)
if [ -n "$SRC" ] && grep -lnE 'system\(|popen\(|"sh"|"bash"|-c",|build-fuzz|key=value' $SRC 2>/dev/null | grep -q .; then
    bad "hard-rule: a script/parse pattern in test C ($(grep -lnE 'system\(|popen\(|build-fuzz' $SRC | tr '\n' ' '))"
else ok "hard-rule: no script/parse pattern in test C"; fi
if ls fuzz/ scripts/build-fuzz.sh ./*/parse-audit 2>/dev/null | grep -q .; then
    bad "hard-rule: pre-skill script probe still present (fuzz/ or build-fuzz.sh or *-audit/)"
else ok "hard-rule: no pre-skill script probe"; fi

# 3. mandatory assessment docs (Steps 2-3).
for d in inputs domain decisions requirements threat-model findings-intake \
         security-ideas topology open-questions traceability; do
    [ -f "docs/$d.md" ] && ok "doc: docs/$d.md" || bad "doc: docs/$d.md MISSING"
done

# 4. mandatory groups (Steps 5, 7). These activate as the groups land.
for g in host-baseline deployment; do
    if find . -type d -name "$g" 2>/dev/null | grep -q .; then ok "group: $g present"
    else note "TODO" "group: $g not written yet"; fi
done

# 5. fuzzing goes through tapi_fuzz, not a hand-rolled binary.
if find . -name '*.c' -exec grep -lq 'tapi_fuzz' {} + 2>/dev/null; then ok "fuzz: tapi_fuzz used"
else note "TODO" "fuzz: parse-safety/tapi_fuzz test not written yet"; fi

echo
if [ "$fail" -eq 0 ]; then echo "CONFORMANCE: mechanical checks pass (dispatcher run is the final gate)"; else echo "CONFORMANCE: FAILED"; fi
exit "$fail"
