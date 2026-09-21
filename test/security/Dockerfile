# gtp-guard security regression image (criticals C-1..C-4, M-4).
# See test/security/README.md for build caveats and suite usage.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential clang llvm libclang-rt-14-dev libelf-dev libpcap-dev \
        pkg-config python3 git ca-certificates valgrind \
    && rm -rf /var/lib/apt/lists/*

# libbpf/libxdp come from meson's wrap fallback (see README).
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3-pip \
    && pip3 install --break-system-packages --no-cache-dir meson ninja \
    || apt-get install -y --no-install-recommends meson ninja-build

WORKDIR /opt/gtpguard
COPY . .

# Build A: ASan + test-only linker wrappers (bounds suite -> bin/gtp-guard).
# Keep proxy and buffer hooks in separate archive members so selftests that
# only use pkt_buffer do not acquire a dependency on the proxy handler.
RUN clang -D_GNU_SOURCE -Ilib -Isrc/include -g -O1 -fsanitize=address -fno-omit-frame-pointer \
        -c test/security/packet_poison.c -o /tmp/packet_poison.o \
    && clang -D_GNU_SOURCE -Ilib -Isrc/include -g -O1 -fsanitize=address -fno-omit-frame-pointer \
        -c test/security/packet_buffer_wrap.c -o /tmp/packet_buffer_wrap.o \
    && ar rcs /opt/gtpguard/packet_poison.a /tmp/packet_poison.o /tmp/packet_buffer_wrap.o \
    && CC=clang meson setup build \
        -Db_sanitize=address \
        -Db_lundef=false \
        -Db_lto=false \
        -Dc_args="-fno-omit-frame-pointer -g" \
        -Dc_link_args="/opt/gtpguard/packet_poison.a -Wl,--wrap=gtp_proxy_ingress_process,--wrap=pkt_buffer_put_zero,--wrap=pkt_buffer_pad" \
    && ninja -C build \
    && mkdir -p bin \
    && ln -f build/gtp-guard bin/gtp-guard \
    && for f in build/src/bpf/*.bpf; do ln -f "$f" bin/; done

# Build B: plain build, uninstrumented, for valgrind memcheck (leak/uninit
# suite -> bin/gtp-guard-vg). Valgrind cannot sanely run an ASan binary.
RUN CC=gcc meson setup build-vg \
        -Dc_args="-fno-omit-frame-pointer -g -O1" \
    && ninja -C build-vg \
    && ln -f build-vg/gtp-guard bin/gtp-guard-vg

# valgrind 3.19 (bookworm) lacks an epoll_pwait2 syscall wrapper (added in
# valgrind 3.20): the scheduler gets ENOSYS and busy-loops. Shim it onto
# epoll_pwait() for memcheck runs only.
RUN gcc -shared -fPIC -O2 -o /opt/gtpguard/epoll_shim.so \
        test/security/epoll_shim.c

CMD ["/bin/sh", "/opt/gtpguard/test/security/run.sh"]
