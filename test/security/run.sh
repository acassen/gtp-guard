#!/bin/sh
# gtp-guard security regression runner (C-1..C-4, M-4).
# Thin wrapper: the harness (harness.py) manages the daemon lifecycle per
# trigger (start -> trigger -> verdict -> stop) because ASan abort_on_error
# kills the process on the first report.
#
# Exit 0: all findings reproduced (vulnerable build, pre-fix expectation)
# Exit 1: at least one trigger did NOT reproduce (patched build, or broken
#         harness -> check harness.out / asan-*.log in /results)
set -u

RESULTS=/results
mkdir -p "$RESULTS"

python3 /opt/gtpguard/test/security/harness.py 2>&1 | tee /tmp/harness.out
HRC=${PIPESTATUS:-0}
HRC=$(echo "$HRC" | tail -1)

# artifacts
cp /tmp/gtpguard.log "$RESULTS/gtpguard.log" 2>/dev/null || true
cp /tmp/harness.out "$RESULTS/harness.out" 2>/dev/null || true

exit "$HRC"
