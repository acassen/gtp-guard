# gtp-guard security regression suite

This directory contains a self-contained regression suite for the GTP
control-plane security findings fixed in this branch. It builds gtp-guard
twice inside a Docker image — once under ASan with datagram-tail poisoning,
once as a plain build for valgrind — drives crafted GTPv1/v2 datagrams at
the proxy over loopback, and reports per finding whether the defect still
reproduces or is patched.

## The findings

Each suite trigger proves one finding from the security review; a fixed
finding flips its verdict from *REPRODUCED* to *not reproduced*.

- **C-1** — OOB read/write past a truncated top-level F-TEID IE in a
  GTPv2 Create-Session-Request (masquerade path).
- **C-2** — OOB write past a nested F-TEID IE with a forged short length
  inside a Bearer Context (GTP-U append path).
- **C-3** — OOB write past a truncated GSN-Address IE in a GTPv1
  Update-PDP-Context-Request (masquerade path).
- **C-4** — OOB read (and conditional OOB write) from a truncated
  GSN-Address IE in a GTPv1 Create-PDP-Context-Request (teid restore path).
- **H-2** — heap over-read via an APN IE whose declared length reaches
  past the received datagram (v1 label extraction).
- **M-1** — up-to-64 KB over-read via a forged IMSI IE length (BCD decode).
- **M-4** — one-past-the-table dispatch on GTP version 7.
- **M-5** — permanent session leak when session translation fails
  (create-session error path).
- **M-6** — orphan conn leak when a retransmitted create-session replays
  a different IMSI.

## Layout

| File | Purpose |
|------|---------|
| `Dockerfile` | Builds the ASan image (`bin/gtp-guard`), the plain valgrind build (`bin/gtp-guard-vg`), and the epoll shim. |
| `harness.conf` | Control-plane-only daemon config for the container (all endpoints on loopback, no BPF, no interfaces — runs unprivileged). |
| `harness.py` | ASan trigger harness: one fresh daemon per trigger, verdict = daemon alive + no ASan report. |
| `harness-vg.py` | Valgrind harness for the leak findings; probes the conn table via the request channel as its M-6 oracle. |
| `harness-mem.py` | Soak harness: sustained create-session workload under memcheck, samples session count + RSS, least-squares slope = leak growth. |
| `run.sh` / `run-vg.sh` / `run-mem.sh` | Entry points for the three suites (run *inside* the container). |
| `packet_poison.c` | Test-only linker wrapper: poisons the packet tail beyond the received datagram around the ingress callback, so ASan flags any access past the datagram end inside the persistent 4064-byte receive buffer. Linked via `-Wl,--wrap`, never in production. |
| `packet_buffer_wrap.c` | Test-only linker wrappers around `pkt_buffer_put_zero`/`pkt_buffer_pad`: unpoison exactly the bytes legitimate response builders extend into. |
| `epoll_shim.c` | `epoll_pwait2` → `epoll_pwait` LD_PRELOAD shim; valgrind 3.19 (bookworm) lacks the syscall wrapper and busy-loops without it. |

## Building the image

```sh
docker build -t gtpguard-sectest -f test/security/Dockerfile .
```

Two caveats carried over from the field:

- If the build host's container DNS is broken, pass `--network=host`.
  On CI runners without host networking, fall back to `--add-host` pins for
  deb.debian.org / github.com / codeload.github.com (IPs rotate).
- Bookworm's libbpf-dev (1:1.1.0) is older than the required >=1.5, so
  meson's wrap fallback clones libbpf and libxdp from GitHub and builds
  them from source; that is why `git` is in the image.

The ASan build keeps the proxy and buffer wrappers in separate archive
members so tools/selftests that only use `pkt_buffer` do not acquire a
dependency on the proxy handler. Valgrind cannot sanely run an ASan
binary, hence the separate plain build.

## Running the suites

All three runners execute inside the container and write their artifacts
to `/results` (mount a host directory to keep them):

```sh
# 1. Bounds suite (C-1..C-4, M-4) — ASan + datagram-tail poisoning
docker run --rm -v "$(pwd)/results:/results" gtpguard-sectest

# 2. Leak suite (M-5, M-6) — valgrind memcheck
docker run --rm -v "$(pwd)/results:/results" \
    gtpguard-sectest /bin/sh /opt/gtpguard/test/security/run-vg.sh

# 3. Memory-growth soak — sustained workload, session-count slope
docker run --rm -e MEM_RUN_SECONDS=90 \
    -v "$(pwd)/results:/results" \
    gtpguard-sectest /bin/sh /opt/gtpguard/test/security/run-mem.sh
```

Exit codes are shared across the suites:

| Exit | Meaning |
|------|---------|
| 0 | Every finding reproduced — the build is vulnerable. |
| 1 | At least one finding did not reproduce — patched, or the harness could not decide; check the artifacts in `results/`. |
| 2 | (soak suite only) harness broken — check `results/`. |

So on a fixed build the expected result is **exit 1** for every suite.

Artifacts land in `results/`: per-trigger ASan reports (`asan-*.log`),
valgrind logs (`vg-*.log`), the daemon log, and the harness outputs. The
soak duration defaults to 300s and is tunable via `MEM_RUN_SECONDS`.

## Why ASan alone is not enough

The received datagram lives in a persistent 4064-byte receive buffer, so
a plain ASan build only sees the allocation boundary — every intra-buffer
overrun looks like a legitimate access. The `--wrap` linker wrappers
poison the tail beyond the received datagram during ingress processing
(and unpoison exactly what legitimate response builders append), which is
what turns the C-1..C-4 intra-buffer overruns into hard ASan reports.
Conversely, memcheck sees what intra-buffer bounds checks cannot:
definite-loss leaks on error paths and runtime growth. The bounds suite
and the valgrind suites are complementary by design.

## Harness topology

All endpoints live on loopback inside the container; nothing is
privileged:

```
harness SGW socket   127.0.0.4:<ephemeral>   (source of trigger packets)
proxy GTP-C ingress 127.0.0.2:2123           (gtpc-tunnel-endpoint)
proxy GTP-C egress  127.0.0.3:2123           (gtpc-egress-tunnel-endpoint)
fake PGW            127.0.0.5:2123           (force-pgw-selection target)
proxy VTY           127.0.0.1:18888          (session-count source)
request channel     127.0.0.1:18080          (M-6 conn-table probe)
```
