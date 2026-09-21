#!/bin/sh
# gtp-guard valgrind regression runner (leak/uninit findings).
# Runs INSIDE the container against the PLAIN build (bin/gtp-guard-vg).
#
# Complements the ASan+poison bounds suite: memcheck sees what intra-buffer
# bounds checks cannot — uninitialised-value reads, definitely-lost leaks on
# error paths (M-5 xlat-fail leak, M-6 retransmit conn leak), and UAF on
# session teardown. It cannot see C-1..C-4 intra-buffer OOB writes.
#
# Exit 0: all expected valgrind findings confirmed (vulnerable build)
# Exit 1: findings missing (patched, or broken harness — check results/)
set -u

RESULTS=/results
mkdir -p "$RESULTS"
: > /tmp/vg-harness.out

MODE="${1:-vg}"

if [ "$MODE" = "asan" ]; then
	exec /bin/sh /opt/gtpguard/test/security/run.sh
fi

python3 /opt/gtpguard/test/security/harness-vg.py > /tmp/vg-harness.out 2>&1
HRC=$?
cat /tmp/vg-harness.out
cp /tmp/vg-harness.out "$RESULTS/harness-vg.out" 2>/dev/null || true
exit "$HRC"
