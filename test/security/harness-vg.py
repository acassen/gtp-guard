#!/usr/bin/env python3
"""gtp-guard valgrind regression harness (M-5/M-6).

Runs the PLAIN (uninstrumented) build under valgrind memcheck with an
LD_PRELOAD epoll_pwait2 shim (valgrind 3.19 lacks the syscall wrapper).

Why VTY session-count and not memcheck deltas: the leaked conn/session
objects stay referenced from global hash tables WHILE RUNNING (that is
the DoS point of M-5/M-6), but the shutdown path walks and frees the
global lists — so "in use at exit" deltas are 0 and definitely-lost
records only ever show the baseline pkt_buffer config leak (2x4088B).
The observable in-process symptom is the session counter: sessions
created by a trigger that nothing ever tears down remain counted until
shutdown. We count 'show gtp session' entries before/after each trigger
via the VTY (telnet, loopback, password from harness.conf).

Uninitialised-value reads are NOT attempted here: bcd_to_int64 (M-1)
early-exits on the first nibble>9, so over-reads usually stop on defined
bytes; buffer reuse makes the tail defined. The truncated-IE reads are
already proven by the ASan+poison suite (C-1/C-4); see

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
PGW_BIND = ("127.0.0.5", 2123)
SGW_BIND = ("127.0.0.4", 0)
VTY_HOST, VTY_PORT = "127.0.0.1", 18888
VTY_PASSWORD = "testpw"

# --------------------------------------------------------------- encoders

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

def valid_create_session(sqn, imsi, fteid):
    return (gtpv2_hdr(32, sqn) + ie2(1, bcd_encode(imsi))
            + ie2(71, APN_V2) + ie2(83, b"\x62\xf2\x20")
            + ie2(87, fteid_body(fteid, "127.0.0.4")))

# --------------------------------------------------------------- daemon

class VgDaemon:
    def __init__(self):
        self.proc = None

    def start(self):
        open(LOG, "wb").close()
        open(VG_LOG, "wb").close()
        env = dict(os.environ)
        env["GTP_GUARD_PID_FILE"] = "/tmp/gtp-guard.pid"
        env["LD_PRELOAD"] = SHIM  # epoll_pwait2 shim, see epoll_shim.c
        logf = open(LOG, "ab")
        # NB: valgrind's own output goes to --log-file; the daemon logs via
        # --log-console to STDERR -> stderr must go to LOG as well, or the
        # readiness loop never sees the vty banner.
        self.proc = subprocess.Popen(
            ["valgrind", "--leak-check=full", "--track-origins=yes",
             "--log-file=" + VG_LOG, BIN,
             "--dont-fork", "--log-console", "--log-detail", "-f", CONF],
            stdout=logf, stderr=logf, env=env)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                with open(LOG, "rb") as f:
                    if b"Vty start listening" in f.read():
                        return True
            except FileNotFoundError:
                pass
            time.sleep(0.3)
        return False

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=40)  # leak summary takes a while
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None

# --------------------------------------------------------------- vty

def vty_session_count():
    """Login via telnet VTY and count 'session-id:' lines in the
    'show gtp session' output. Returns int or None on error."""
    try:
        tn = telnetlib.Telnet(VTY_HOST, VTY_PORT, timeout=5)
    except OSError:
        return None
    try:
        tn.expect([b"assword"], timeout=3)
        tn.write(VTY_PASSWORD.encode() + b"\n")
        tn.expect([b"#", b">"], timeout=3)
        tn.write(b"show gtp session\n")
        time.sleep(1.0)  # generous under valgrind speed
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

# --------------------------------------------------------------- triggers

def trigger_m5(sgw, pgw):
    """M-5: xlat-fail conn+session leak. F-TEID ipv4 == proxy ingress with
    unknown TEID -> gtp_create_teid NULL -> handler 'goto end' WITHOUT
    gtp_session_destroy -> session stays counted forever."""
    pkt = (gtpv2_hdr(32, 0x0301) + ie2(1, bcd_encode("262420123456789"))
           + ie2(71, APN_V2) + ie2(83, b"\x62\xf2\x20")
           + ie2(87, fteid_body(0xdeadbeef, "127.0.0.2")))
    sgw.sendto(pkt, PROXY)

def imsi_info_probe(imsi):
    """Query the request channel (pdn request-channel, harness.conf) for a
    conn by IMSI. Returns True if a conn EXISTS ('sgw-ip-address' in the
    JSON response), False if 'Unknown IMSI'. None on transport error."""
    try:
        s = socket.create_connection(("127.0.0.1", 18080), timeout=3)
    except OSError:
        return None
    try:
        req = ('{"cmd":"imsi_info","apn":"test.mnc001.mcc262.gprs",'
               f'"imsi":"{imsi}"}}\r\n').encode()
        s.sendall(req)
        s.settimeout(3)
        data = b""
        while b"}" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return b"sgw-ip-address" in data
    except OSError:
        return None
    finally:
        s.close()

def trigger_m6(sgw, pgw):
    """M-6: retransmit conn leak. Valid create-session first (establishes
    the session the retransmit detector will match), then a REPLAY with the
    same F-TEID+SQN but a DIFFERENT IMSI.

    Verdict is NOT the session count: the +1 session from the setup create
    is present pre- AND post-fix, so it cannot discriminate. The clean
    observable is the conn-table state of the REPLAY IMSI, probed via the
    request channel (imsi_info): pre-fix the retransmit path allocates an
    orphan conn for the replay IMSI -> probe finds it; post-fix the
    handler reuses the existing session's conn -> probe returns 'Unknown
    IMSI' for the replay IMSI.

    Returns 'leak' | 'fixed' | None (probe unavailable)."""
    sgw.sendto(valid_create_session(0x0401, "262420123456789", 0x11111111), PROXY)
    time.sleep(0.3)
    pkt = (gtpv2_hdr(32, 0x0401) + ie2(1, bcd_encode("262420987654321"))
           + ie2(71, APN_V2) + ie2(83, b"\x62\xf2\x20")
           + ie2(87, fteid_body(0x11111111, "127.0.0.4")))
    sgw.sendto(pkt, PROXY)
    time.sleep(0.5)

    # give the daemon a moment under valgrind, then probe the replay IMSI
    exists = imsi_info_probe("262420987654321")
    if exists is None:
        return None
    return "leak" if exists else "fixed"

def liveness_probe(sock, timeout=5.0):
    sock.sendto(gtpv2_hdr(1, 0x1234), PROXY)
    sock.settimeout(timeout)
    try:
        return len(sock.recvfrom(2048)[0]) > 0
    except socket.timeout:
        return False

# --------------------------------------------------------------- main

TRIGGERS = [
    ("M-5 xlat-fail session leak", trigger_m5),
    ("M-6 retransmit session leak", trigger_m6),
]

def run_one(name, fn):
    """Fresh daemon -> baseline session count -> trigger (result captured) ->
    count again -> stop. Returns (count_before, count_after, trigger_result)
    or (None, None, None) on FATAL."""
    d = VgDaemon()
    if not d.start():
        print(f"[{name}] FATAL: daemon under valgrind failed to start")
        return None, None, None

    sgw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sgw.bind(SGW_BIND)
    pgw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    pgw.bind(PGW_BIND)

    if not liveness_probe(sgw):
        print(f"[{name}] FATAL: daemon not answering echo")
        d.stop()
        sgw.close(); pgw.close()
        return None, None, None

    before = vty_session_count()
    time.sleep(0.2)
    trig_result = fn(sgw, pgw)
    time.sleep(2.0)  # handlers settle under valgrind speed

    after = vty_session_count()
    d.stop()
    sgw.close()
    pgw.close()

    # save memcheck log for the record (baseline shutdown leak visible)
    try:
        with open(VG_LOG, "rb") as f:
            vg = f.read()
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60]
        with open(f"/results/vg-{safe}.log", "wb") as f:
            f.write(vg)
    except OSError:
        pass
    return before, after, trig_result

def main():
    os.makedirs("/results", exist_ok=True)
    print("=== gtp-guard valgrind harness (leak detection) ===\n")
    summary = []
    results = []
    for name, fn in TRIGGERS:
        before, after, trig = run_one(name, fn)
        if before is None:
            print(f"[{name}] FATAL: measurement unavailable")
            summary.append((name, "FATAL"))
            results.append(False)
            continue
        if fn is trigger_m6:
            # M-6 verdict comes from the imsi_info probe on the replay
            # IMSI (conn present = leak, 'Unknown IMSI' = fixed). The
            # session count is setup noise here: the valid create that
            # the retransmit detector needs stays open in both pre- and
            # post-fix builds.
            if trig == "leak":
                status = "REPRODUCED"
                results.append(True)
            elif trig == "fixed":
                status = "not reproduced"
                results.append(False)
            else:
                status = "FATAL"
                results.append(False)
            print(f"[{name}] {status}  [replay-IMSI conn probe: {trig}]")
            summary.append((name, status))
            continue
        delta = after - before
        ok = delta > 0
        status = "REPRODUCED" if ok else "not reproduced"
        print(f"[{name}] {status}  [sessions: {before} -> {after}, +{delta}]")
        results.append(ok)
        summary.append((name, status))

    print("\n=== summary ===")
    for name, status in summary:
        print(f"  {status:>16}  {name}")
    reproduced_n = sum(1 for ok in results if ok)
    total = len(results)
    print(f"\n{reproduced_n}/{total} valgrind findings reproduced")
    print("verdict: VULNERABLE (leaks confirmed)"
          if reproduced_n == total
          else f"verdict: appears PATCHED or partial ({total - reproduced_n} not reproduced)")
    sys.exit(0 if reproduced_n == total else 1)

if __name__ == "__main__":
    main()
