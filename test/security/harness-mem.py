#!/usr/bin/env python3
"""gtp-guard long-run memcheck harness — runtime memory-growth detection.

Runs the PLAIN build under valgrind memcheck (with the epoll_pwait2 LD_PRELOAD
shim, see epoll_shim.c) for a sustained M-5 xlat-fail workload, and samples the VTY
session count over time. Complements sec-vg-test: the trigger suite proves
the M-5/M-6 leak MECHANISMS with single packets; this long run shows the
same leaks as a sustained runtime-growth phenomenon — the DoS condition
that matters in production — while memcheck simultaneously records every
memory error during the run (repeat invalid reads, uninit uses that only
appear with packet-history variance) and the end-of-run leak summary.

Why VTY session count and not memcheck exit-deltas: known from the
trigger-suite work — the shutdown walks and frees the global tables, so
"in use at exit" cannot show runtime growth. The session counter is the
in-process observable; a linear increase over the run window is the leak.

Workload: M-5 xlat-fail shapes only, one packet per SEND_INTERVAL. Valid
create-sessions are deliberately NOT mixed in: without a PGW answering,
they also leak pre-fix, so a mixed workload would mask the fix — pre and
post-fix slopes would be identical. The 1 pkt/s rate is what memcheck
reliably digests: at higher rates the UDP rcvbuf overflows and the
session curve freezes at the queue limit — a workload artifact, not a
daemon limit (observed in the first run: plateau at 359 sessions while
the generator kept sending).

Artifacts: the full memcheck report (HEAP/LEAK SUMMARY, loss records
with stacks, ERROR SUMMARY) is written to /results/mem-vg-run.log after
the clean SIGTERM shutdown; the harness verdict references it.

Verdict: least-squares slope of the session-count series > threshold
(linear growth = leak present, exit 0 on the vulnerable build) vs.
plateau (fixed, exit 1).
"""
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import telnetlib
import time

BIN = "/opt/gtpguard/bin/gtp-guard-vg"
SHIM = "/opt/gtpguard/epoll_shim.so"
CONF = "/opt/gtpguard/test/security/harness.conf"
VG_LOG = "/tmp/vg-memcheck.log"
LOG = "/tmp/gtpguard.log"

PROXY = ("127.0.0.2", 2123)
SGW_BIND = ("127.0.0.4", 0)
VTY_HOST, VTY_PORT = "127.0.0.1", 18888
VTY_PASSWORD = "testpw"

RUN_SECONDS = int(os.environ.get("MEM_RUN_SECONDS", "300"))  # 5 min default; 900 = 15 min
SAMPLE_INTERVAL = 10          # seconds between VTY samples
SEND_INTERVAL = 1.0           # seconds between workload packets (M-5 only:
                              # 1 pkt/s is what memcheck reliably digests;
                              # higher rates overflow the UDP rcvbuf and the
                              # session curve freezes at the queue limit —
                              # a workload artifact, not a daemon limit)
SLOPE_THRESHOLD = 0.02         # sessions/second -> sustained growth verdict

def gtpv2_hdr(msg_type, sqn):
    return (bytes([0x40, msg_type]) + b"\x00\x00"
            + struct.pack("!I", sqn)[:3] + b"\x00")

def ie2(ie_type, body):
    return bytes([ie_type]) + struct.pack("!H", len(body)) + b"\x00" + body

def bcd_encode(digits):
    digits = digits.ljust(((len(digits) + 1) // 2) * 2, "F")
    return bytes(int(digits[i:i+2][::-1], 16) for i in range(0, len(digits), 2))

APN_V2 = b"\x04test\x06mnc001\x06mcc262\x04gprs"

def fteid_body(teid, ipv4, iface=7):
    return bytes([0x40 | (iface & 0x3f)]) + struct.pack("!I", teid) + socket.inet_aton(ipv4)


def pkt_xlat_fail(sqn, imsi):
    """M-5 shape: F-TEID ipv4 == proxy ingress, unknown TEID -> leaked session."""
    return (gtpv2_hdr(32, sqn) + ie2(1, bcd_encode(imsi))
            + ie2(71, APN_V2) + ie2(83, b"\x62\xf2\x20")
            + ie2(87, fteid_body(0xdead0000 + (sqn & 0xffff), "127.0.0.2")))

# --------------------------------------------------------------- daemon

def start_daemon():
    open(LOG, "wb").close()
    open(VG_LOG, "wb").close()
    env = dict(os.environ)
    env["GTP_GUARD_PID_FILE"] = "/tmp/gtp-guard.pid"
    env["LD_PRELOAD"] = SHIM
    logf = open(LOG, "ab")
    # daemon logs via --log-console to STDERR -> stderr must go to LOG
    proc = subprocess.Popen(
        ["valgrind", "--leak-check=full", "--track-origins=yes",
         "--log-file=" + VG_LOG, BIN,
         "--dont-fork", "--log-console", "--log-detail", "-f", CONF],
        stdout=logf, stderr=logf, env=env)
    deadline = time.time() + 60
    while time.time() < deadline:
        if proc.poll() is not None:
            return None
        try:
            if b"Vty start listening" in open(LOG, "rb").read():
                return proc
        except FileNotFoundError:
            pass
        time.sleep(0.3)
    return None

def stop_daemon(proc):
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=90)  # leak summary on a grown heap takes a while
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

# --------------------------------------------------------------- vty + rss

def vty_session_count():
    try:
        tn = telnetlib.Telnet(VTY_HOST, VTY_PORT, timeout=5)
    except OSError:
        return None
    try:
        tn.expect([b"assword"], timeout=3)
        tn.write(VTY_PASSWORD.encode() + b"\n")
        tn.expect([b"#", b">"], timeout=3)
        tn.write(b"show gtp session\n")
        time.sleep(1.0)
        out = tn.read_very_eager().decode(errors="replace")
        return out.count("session-id:")
    except Exception:
        return None
    finally:
        try:
            tn.write(b"quit\n")
            tn.close()
        except Exception:
            pass

def daemon_pid():
    try:
        with open("/tmp/gtp-guard.pid") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None

def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            m = re.search(r"VmRSS:\s+(\d+)\s+kB", f.read())
        return int(m.group(1)) if m else None
    except OSError:
        return None

# --------------------------------------------------------------- main

def main():
    os.makedirs("/results", exist_ok=True)
    print(f"=== gtp-guard long-run memcheck harness "
          f"({RUN_SECONDS}s run, 1 pkt / {SEND_INTERVAL}s) ===\n")
    print("workload: M-5 xlat-fail shapes only (valid create-sessions are")
    print("          covered by sec-vg-test; keeping them here would mask")
    print("          the fix — they also leak pre-fix, so pre/post-fix")
    print("          verdicts would be identical)")
    print("sample: VTY session count + RSS every "
          f"{SAMPLE_INTERVAL}s\n")

    proc = start_daemon()
    if proc is None:
        print("FATAL: daemon under valgrind failed to start")
        sys.exit(2)

    sgw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sgw.bind(SGW_BIND)

    samples = []   # (t, session_count, rss_kb)
    pid = None
    t0 = time.time()
    sqn = 0x1000
    imsi_n = 0

    next_sample = t0
    next_burst = t0
    while time.time() - t0 < RUN_SECONDS:
        now = time.time()

        if now >= next_burst:
            sqn += 1
            imsi_n += 1
            imsi = f"26242{imsi_n:010d}"
            sgw.sendto(pkt_xlat_fail(sqn, imsi), PROXY)
            next_burst += SEND_INTERVAL

        if now >= next_sample:
            if pid is None:
                pid = daemon_pid()
            sc = vty_session_count()
            r = rss_kb(pid) if pid else None
            elapsed = int(now - t0)
            samples.append((elapsed, sc, r))
            rss_s = f"{r} kB" if r else "n/a"
            print(f"  t={elapsed:>4}s  sessions={sc}  rss={rss_s}", flush=True)
            next_sample += SAMPLE_INTERVAL

        time.sleep(0.05)

    stop_daemon(proc)
    sgw.close()

    # ---- verdict: least-squares slope over the session-count series ----
    pts = [(t, sc) for (t, sc, _) in samples if sc is not None]
    if len(pts) < 4:
        print("\nFATAL: not enough samples for a trend verdict")
        sys.exit(2)

    n = len(pts)
    sum_t = sum(p[0] for p in pts)
    sum_s = sum(p[1] for p in pts)
    sum_ts = sum(p[0] * p[1] for p in pts)
    sum_t2 = sum(p[0] * p[0] for p in pts)
    denom = n * sum_t2 - sum_t * sum_t
    slope = (n * sum_ts - sum_t * sum_s) / denom if denom else 0.0

    first, last = pts[0][1], pts[-1][1]

    print("\n=== growth analysis ===")
    print(f"  samples: {n}   sessions: start={first} end={last} "
          f"(+{last - first if last is not None and first is not None else '?'})")
    print(f"  least-squares slope: {slope:.4f} sessions/s "
          f"(threshold {SLOPE_THRESHOLD})")

    # memcheck errors during the run (invalid reads etc.)
    try:
        vg = open(VG_LOG, "rb").read()
    except FileNotFoundError:
        vg = b""
    m = re.search(rb"ERROR SUMMARY: (\d+) errors from (\d+) contexts", vg)
    err_summary = (f"{m.group(1).decode()} errors / {m.group(2).decode()} contexts"
                   if m else "unavailable")
    print(f"  memcheck ERROR SUMMARY: {err_summary}")
    print(f"  full memcheck report: results/mem-vg-run.log "
          f"(HEAP/LEAK SUMMARY + loss-record stacks)")
    if b"no leaks are possible" in vg:
        lost = "0 bytes / 0 blocks"
    else:
        m = re.search(rb"definitely lost: (\d+) bytes in (\d+) blocks", vg)
        lost = (f"{m.group(1).decode()} bytes / {m.group(2).decode()} blocks"
                if m else "unavailable")
    print(f"  definitely lost at exit: {lost}")
    print("  note: session leaks are freed at shutdown (global tables"
          " walked), so")
    print("        the runtime curve above is the session-leak evidence")
    try:
        with open("/results/mem-vg-run.log", "wb") as f:
            f.write(vg)
    except OSError:
        pass

    leaking = slope > SLOPE_THRESHOLD
    if leaking:
        print("\nverdict: RUNTIME MEMORY GROWTH CONFIRMED "
              "(linear session growth, leak present — pre-fix expectation)")
        sys.exit(0)
    else:
        print("\nverdict: session count plateaus — appears PATCHED")
        sys.exit(1)

if __name__ == "__main__":
    main()
