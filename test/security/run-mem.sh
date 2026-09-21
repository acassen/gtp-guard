#!/bin/sh
# gtp-guard long-run memcheck runner (runtime memory-growth detection).
# Runs INSIDE the container. Sustained M-5 xlat-fail workload (1 pkt/s)
# under valgrind while sampling VTY session count + RSS; linear growth
# = leak present.
#
# Duration configurable: MEM_RUN_SECONDS (default 300) via docker -e.
# Exit 0: runtime growth confirmed (vulnerable, pre-fix expectation)
# Exit 1: plateau (patched)   Exit 2: harness broken (check results/)
set -u

RESULTS=/results
mkdir -p "$RESULTS"

python3 /opt/gtpguard/test/security/harness-mem.py 2>&1 | tee /tmp/mem-harness.out
HRC=${PIPESTATUS:-0}
HRC=$(echo "$HRC" | tail -1)

cp /tmp/mem-harness.out "$RESULTS/mem-harness.out" 2>/dev/null || true
cp /tmp/gtpguard.log "$RESULTS/mem-gtpguard.log" 2>/dev/null || true
exit "$HRC"
