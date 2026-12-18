---
title: "5G UPF: Full Data-Path Hardware Offload"
subtitle: Moving GTP-U and MAP-E into the ConnectX-7
description: GTP-Guard runs the full data-path of its 5G UPF in a ConnectX-7 pipeline, GTP-U for mobile and MAP-E for FWA, while XDP handles the corner cases.
image: images/hardware-offload-card.png
cover: assets/gtp-guard-upf-hw-offload-cover.png
---
*Alexandre Cassen*, <<acassen@gmail.com>>

---

Traditional high-performance data-paths rely on DPDK or XDP. They bypass the
kernel stack, hence the name fast-path. But they still process packets on the
host CPU. The usual design binds each rx queue of the NIC to a CPU core, and
that core burns like hell processing every packet.

This design is flexible because software can do anything with a packet. Its
capacity comes from the CPU, so it depends on how many cores you have and how
powerful they are. More traffic takes more cores, and more sessions take more
cache. In our lab, an XDP port falls from 99 to 73 Gbit/s as its host goes from
2000 to a million sessions, because the lookups wait on memory.

CPU, memory and power all get scarcer these days. A system that uses
every feature of its hardware carries more traffic with fewer resources, and a
ConnectX-7 has plenty to offer. You can build a flexible hardware pipeline on
it with the standard Linux tc subsystem. It can encap, decap, route, filter and
much more. With the right pipeline design, the full data-path can fit in the
card. The true fast-path comes from what the hardware can do, not from how
many CPU cores you can add.

<p style="text-align: center" markdown>![GTP-Guard 5G UPF hardware offload](../assets/gtp-guard-upf-hw-offload-cover.png)</p>

We designed such a pipeline for GTP-Guard. It offloads the full data-path of a
5G UPF to the ConnectX-7, with GTP-U for mobile and MAP-E for FWA. XDP is
still used, but only for corner cases such as IP fragmentation, so most of the
traffic never reaches a host core. In the same lab, our traffic generator
stops before the card does, from 2000 sessions to a million.

This design also removes the speed limit of a session. With DPDK or XDP, a
session can't go faster than the core it is bound to. In the card, no core sits
on its path, so a single session can run at the line rate of the port.

## Big Picture

<p style="text-align: center" markdown>![GTP-U and MAP-E in the ConnectX-7](../assets/gtp-guard-upf-hw-offload-overview.png)</p>

GTP-Guard runs two data-paths under one control plane. The control plane
stores every PFCP session in XDP maps and adds tc flower rules in the card
for each direction it offloads.

In the card, GTP-U takes a few rules per session, while MAP-E takes a few
rules per port, whatever the number of CEs. A plain UPF port runs the GTP-U
rules alone. An FWA port adds the MAP-E stages (dashed on the diagram), which
encap IPv4 into IPv6 inside GTP-U.

A packet that no rule matches falls to XDP. Because XDP holds every session, a
direction can move between both paths at any time.


## The Hardware Pipeline

<p style="text-align: center" markdown>![5G UPF forwarding pipeline in the ConnectX-7](../assets/gtp-guard-upf-hw-offload-pipeline.png)</p>

The card forwards packets like the ASIC of a router. A packet enters on p0,
crosses a parser and a few match-action stages, waits in a queue, then crosses
the egress stage of the card port it is routed to. A hairpin back to p0 gives
the best performance. GTP-Guard programs the stages with tc flower. Each
ingress stage is a tc chain, and each rule pairs a match with its actions.

The parser reads every packet, down to the inner IP header when it carries
GTP-U. The front stage then adds MAP-E to the downlink and filters the MAP-E
traffic of the uplink. The session stage holds the rules of every session. The
back stage removes MAP-E from the uplink.

Between ingress and egress, the hairpin plays the part of the traffic manager.
It hands each packet from a receive queue to a send queue inside the card, so
the host never sees it. The egress stage then adds GTP-U to the downlink, while
the uplink leaves as is.

XDP sits below the pipeline, like the CPU of a router. A packet that no session
rule matches falls to the flow steering rules, which send it to the core of its
session, as explained in
[From Flow Steering to Session Affinity](5g-upf-from-flow-steering-to-session-affinity.md).
The front stage also punts the uplink MAP-E traffic that the card can't map,
such as IP fragments, before any header changes. What XDP sends crosses the
same egress stage, which leaves it unchanged.


## GTP-U in the Card

<p style="text-align: center" markdown>![GTP-U downlink and uplink rules in the ConnectX-7](../assets/gtp-guard-upf-hw-offload-gtpu.png)</p>

On the downlink, an ingress rule matches the destination of the packet against
the UE address, a /32 or a /64, and hairpins it to the same port. A second
rule on the egress of the port then encaps it into GTP-U toward the gNB. It
adds the TEID and a PDU session container that carries the QFI. The encap
happens on egress for a reason. The FDB of current ConnectX firmware cannot
fill the length field of a GTP-U header, a documented limitation, while the
transmit domain of the port can.

On the uplink, one rule matches the TEID and the UE as inner source, but not
the QFI. It decaps GTP-U, writes the Ethernet header of the N6 next hop with
its VLAN, and hairpins the inner packet. On the egress, a pass rule per next
hop lets that frame leave at its first hit. Without it, every frame would walk
all the matchers of the encap rules, at the cost of one steering memory access
each.

The rules follow the signalling of the SMF. The card runs in hardware steering
mode, which inserts rules fast enough to keep pace with it.


## MAP-E for FWA

An FWA port puts every session between the two MAP-E stages, whether the
session uses MAP-E or not. Their order follows the nesting of the headers. On
the downlink, the front stage adds MAP-E before the egress stage adds GTP-U.
On the uplink, the session rule removes GTP-U before the back stage removes
MAP-E.

<p style="text-align: center" markdown>![MAP-E downlink in the ConnectX-7](../assets/gtp-guard-upf-hw-offload-mape-downlink.png)</p>

The downlink follows the example of the MAP-E article. A TCP segment for
198.51.100.7 port 20500 arrives on N6. The front stage matches the IPv4
prefix of the rule and encaps the packet into IPv6 toward the CE. It rebuilds
the CE address from the IPv4 suffix and the PSID of the destination port. The
packet is now plain IPv6 for the /64 of the CE, so the session rule handles it
like any IPv6 UE. The front stage only encaps whole TCP and UDP packets. ICMP
and IPv4 fragments continue unchanged, miss the session rules and reach XDP,
which encaps fragments one by one.

<p style="text-align: center" markdown>![MAP-E uplink in the ConnectX-7](../assets/gtp-guard-upf-hw-offload-mape-uplink.png)</p>

On the uplink, the front stage looks inside each G-PDU to the N3 address and
removes nothing. A whole 4in6 packet to the BR continues to the session
rules. Anything else to the BR, such as a fragment or an ICMPv6 message for
the BR itself, reaches XDP as the original G-PDU. This split has to happen
before the session rule removes GTP-U, because XDP needs the G-PDU to find the
session and rebuild the fragments.

The session rule then decaps GTP-U and writes the Ethernet header of the N6
next hop, as on a plain UPF port. But it jumps to the back stage instead of
leaving. The back stage decaps the MAP-E IPv6 header and writes the IPv4
address that the CE prefix names over the source, so a CE cannot send from
the address of another one. Native IPv6 from a CE leaves unchanged, and a
session without MAP-E hairpins straight from its rule.

A port gives each BR address a filter for up to eight N3 addresses, and each
rule a decap toward up to sixteen next hops. The mapping rule also needs a
shape that the card can run, an IPv6 prefix of /32 or longer, plus an IPv4
suffix and a PSID that complete it to a /64. The rule of the MAP-E article
fits, since its /52, 8 suffix bits and 4 PSID bits make 64.


## Keeping Control

<p style="text-align: center" markdown>![Session offload control loop](../assets/gtp-guard-upf-hw-offload-control.png)</p>

The offload decision runs per direction and per address family. XDP keeps any
direction whose FAR does more than add or remove the tunnel, such as
buffering, dropping or duplicating. Every other direction goes to the card.
GTP-Guard decides again whenever the SMF modifies the session, the
configuration changes or a route moves.

Usage reporting still works, because the card counts what it forwards. Each
port spreads its sessions over a set of workers. A worker dumps the counters
of its sessions at most once a second, and less often as its session count
grows. GTP-Guard adds these counters to the URRs that XDP feeds, so a usage
report sums both paths.

The counters lag behind the traffic, so XDP handles the sessions near a limit
when high accuracy is needed. A direction close to its volume quota stays in
XDP, which stops it at the last byte. The rate follows the same logic with an
xdp policer. The card then holds no meter, which keeps the rule insertion rate
high, since most sessions never reach their AMBR. A direction that reaches a
threshold of its rate, 80 % for example, goes back to XDP, which polices it
with the full QER model. It returns to the card after a hold time below a
lower mark, for example 30 seconds in a row under 50 %.


## Results

<p style="text-align: center" markdown>![No drop rate per port, XDP against the card](../assets/gtp-guard-upf-hw-offload-results.png)</p>

Our lab runs both use cases on a host with two Xeon Gold 6342 and a
ConnectX-7. It only uses NUMA node 0, with two 100G ports and 8 worker cores
per port. A second host runs pfcp-bench, which establishes the sessions over
PFCP and sends the traffic on both ports.

The chart and the mobile profile run on the MNO iMix, a traffic pattern
captured on a mobile backhaul. Sizes are frames on the radio side, GTP-U
included, and shares count packets.

| Class | Smallest | Small | Medium | Large | Largest | All sizes |
|---|---|---|---|---|---|---|
| 4G | 120 B, 10.4 % | 218 B, 5.6 % | 438 B, 1.8 % | 1075 B, 3.5 % | 1398 B, 34.7 % | 56.1 % |
| 5G | 112 B, 4.7 % | 221 B, 2.0 % | 437 B, 0.9 % | 1034 B, 1.9 % | 1367 B, 34.3 % | 43.9 % |

Every session sends the same rate, the worst case for the caches. With the
whole mix in both directions, line rate is about 11.8 Mpps per port.

The traffic generator sends at most 99 Gbit/s per port, and in both use cases
it reaches its limit before the card does. XDP falls with the session count,
because each lookup waits on two dependent cache misses once the session maps
outgrow the CPU cache. MAP-E costs XDP another 8 % at 100k and 400k sessions,
while it costs the card nothing we can measure. Latency shows the same split,
with a p99 of 21 to 28 us on the card against 100 to 280 us in XDP.

Production profiles show the same gap. The FWA profile runs on a mix of FWA
production averages. Sizes are IPv4 packets at the CE, and the port adds
102 bytes of MAP-E, GTP-U and Ethernet to each.

| Direction | Smallest | Small | Medium | Large | Largest | All sizes |
|---|---|---|---|---|---|---|
| Downlink | 52 B, 14.6 % | 200 B, 4.1 % | 600 B, 4.5 % | 1378 B, 24.6 % | 1460 B, 34.1 % | 82.0 % |
| Uplink | 52 B, 9.5 % | 200 B, 2.2 % | 600 B, 1.4 % | 1200 B, 1.6 % | 1460 B, 3.3 % | 18.0 % |

Native IPv6 makes up 66 % of the packets and skips MAP-E. Line rate is
11.56 Mpps per port, and a port of 50k sessions, sized at 1.5 Mbit/s of
downlink each, needs 10.4 Mpps. The card carries 10.99 Mpps there, 95 % of
line rate, while XDP stops at 10.10 Mpps.

On the mobile side, a port holds a million sessions with 400k of them sending,
while pfcp-bench modifies 30k sessions a second over both ports. The card
carries 11.06 Mpps, or 94.0 Gbit/s. XDP stops at 7.85 Mpps. At the production
target, the p99 of the card sits at 15 to 16 us, against 168 to 196 us for XDP.

XDP has plenty of room for the corner cases. Its extra latency stays under a
millisecond, while a radio round trip takes 10 ms or more, so nobody notices
it. One XDP worker also carries 2.8 Mpps, far more than the 0.1 Mpps of a
1 Gbit/s download. XDP can even absorb sessions during a network failover, such
as a BGP reroute.


## Conclusion

The fast-path of this UPF is now the card. In every test, a port carries
94 Gbit/s or more with a p99 under 30 us, and no host core touches that
traffic. XDP keeps every session and handles the corner cases. The data-path
of a session can run in the card, in XDP or in both at once. This hybrid
design makes the most of every available resource. It stays transparent to
the SMF, which sees a single UPF with the same usage reports on both paths.
