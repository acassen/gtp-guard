---
title: "5G UPF: MAP-E Border Relay"
subtitle: Stateless IPv4 over an IPv6-only 5G Network
description: A stateless MAP-E border relay inside the GTP-Guard 5G UPF gives IPv6-only FWA customers IPv4.
image: images/mape-border-relay-card.png
cover: assets/gtp-guard-upf-mape-cover.png
---
*Alexandre Cassen*, <<acassen@gmail.com>> |
*Olivier Gournet*, <<gournet.olivier@gmail.com>>

---

In fixed wireless access (FWA), the home router uses a 5G modem as its
broadband connection. A growing number of operators run that access in IPv6
only. But their customers need IPv4, since part of the Internet still runs on
IPv4 only. The traditional approach is to install a carrier-grade NAT (CGN) to
handle IPv4 traffic. This legacy telco design keeps state for every flow of
every customer. Moreover, tracing a public address and port back to a
subscriber means logging every translation (debugging quickly becomes a
nightmare).

MAP-E, defined in [RFC 7597](https://www.rfc-editor.org/rfc/rfc7597), takes
the opposite road. The home router, called the customer edge (CE), derives a
shared IPv4 address and its own range of ports from its IPv6 prefix. It
translates its LAN traffic into that address and those ports, then carries the
IPv4 packets in IPv6 to a border relay (BR). The BR is stateless per CE,
because a single mapping rule gives every address and every port. GTP-Guard
runs this MAP-E border relay feature inside the UPF.

<p style="text-align: center"><img src="/assets/gtp-guard-upf-mape-cover.png" alt="GTP-Guard 5G UPF with MAP-E"></p>

## Big Picture

<p style="text-align: center"><img src="/assets/gtp-guard-upf-mape-border-relay.png" alt="MAP-E border relay in the GTP-Guard UPF"></p>

The 5G modem, the UE, only receives an IPv6 prefix, a /64, so the radio never
carries native IPv4. The LAN host behind the CE runs dual stack. Its IPv6
traffic uses an address of that /64 and routed via the UPF like any other IPv6
traffic. Its IPv4 traffic takes a longer path.

The CE first translates the private source of the host into its shared address
and one of its ports via an IPv4 NAT rule restricted to its MAP-E port range.
In the diagram, 192.168.1.10 port 51000 becomes 198.51.100.7 port 20500. The
CE then encaps the packet into IPv6 with its own address to the BR address,
which gives a 4in6 packet. Finally, the gNB encaps into GTP-U on N3, as it does
for every packet of the session.

Each hop encaps or decaps, while the IPv4 and TCP headers stay the same from
the CE to N6. On the uplink, the UPF decaps GTP-U, the BR decaps the MAP-E
IPv6 header, and the IPv4 packet is routed via the N6 interface as if the CE
sat on the Internet.


## Stateless Operations

Everything comes from a `mape-rule`. In the diagram, the rule maps the IPv6
prefix 2001:db8:a000::/52 onto the IPv4 prefix 198.51.100.0/24, with a share
ratio of 16. The 12 bits between the /52 and a /64 are the embedded address
bits, or EA bits. The first 8 complete the IPv4 address, and the last 4 hold
the port set identifier (PSID). Every /64 under the rule prefix therefore
belongs to one CE, and it tells that CE its address and its ports.

Take the CE that holds 2001:db8:a000:75::/64. Its EA bits read 0x075, so its
IPv4 suffix is 7 and its PSID is 5. Its address is 198.51.100.7, which it
shares with 15 other CEs. The PSID takes the high bits of the port, so PSID 5
owns every port from 20480 to 24575. That makes 4096 ports for each CE.

The CE also builds its IPv6 address from these values. It completes its /64
with the IPv4 address and the PSID, which gives 2001:db8:a000:75:0:c633:6407:5,
the source of its 4in6 packets. Both sides compute the same values from the same
rule, so neither the CE nor the BR needs a state table.


## Uplink

A GTP-U packet are routed to the UPF on N3, and the UPF finds its session by the
TEID. Once GTP-U is decap, a 4in6 packet sent to the BR address goes to the
BR, which checks the source first. The inner IPv4 source must match the IPv6
source, since the rule links them. A packet that fails the check is a spoof,
and the BR drops it.

A packet that passes is decap, and the UPF routes the IPv4 packet like any
other uplink. IPv6 sent to any other address stays plain IPv6, so a subscriber
can still run its own tunnels. When a CE fragments a 4in6 packet, the BR
rebuilds it before the check.


## Downlink

The downlink shows why the BR needs no state. A TCP segment for 198.51.100.7
port 20500 arrives on N6. Its destination belongs to the IPv4 prefix of the
rule, so the BR takes the PSID from the destination port, 5 here. With the
suffix 7 of the address and the PSID, the BR rebuilds the EA bits, and so the
/64 and the address of the CE. It then adds an IPv6 header from its own
address to the CE. The packet is now an IPv6 packet for that /64, so the UPF
finds the session as it does for any IPv6 UE and encaps it into GTP-U to the
gNB.

The PSID sits inside the /64 that keys the session, so the rule and the
session table do the whole job. A packet without a port works too when it
carries an equivalent, such as the identifier of an ICMP echo reply. Anything
else has no PSID, and the BR drops it. Fragments work as well, because the BR
remembers the PSID of a first fragment for the ones that follow.


## Configuration

Here is a conf example for the rule of the diagram with its pool and its APN:

```
ip pool ue-v6
 prefix 2001:db8:a000::/52
 no shutdown
!
mape-rule mape-r1
 bpf-program upf
 border-relay-address 2001:db8:ffff::1
 ipv6-prefix 2001:db8:a000::/52
 ipv4-prefix 198.51.100.0/24
 port-parameters share-ratio 16
 psid-allocation imsi
 interface core n6
 ip pool ue-v6
!
access-point-name fwa
 ip pool ue-v6
!
```

`bpf-program` names the data path of the UPF, which runs in XDP or in the NIC
with hardware offload. Either way, the rule stays the same. A share ratio of
16 gives 4 bits of PSID, and the /24 leaves 8 bits of suffix. With the /52,
that makes the 64 bits of a CE prefix. `interface core` limits the MAP-E
downlink to the core interfaces it names.

The `psid-allocation imsi` command pins the PSID of a subscriber. This is our
adaptation of MAP-E to the mobile world. When the UPF picks a /64 for a
session, it takes one whose PSID equals the low bits of the IMSI. So a
subscriber keeps its port set from one session to the next, even if its IPv4
address changes.

## Benefits

With MAP-E inside the UPF, IPv4 costs the operator a rule instead of a flow
table. The operator logs no translation and adds no box on the path. Tracing a
public address and port back to a subscriber only takes the rule and the
prefix of the session. The NAT moves to the CE, where it serves a single home,
and the access network between the CE and the UPF stays IPv6 only.

Incoming connections work too, in IPv6 and in IPv4. Unlike a CGN, the BR
forwards any packet for the ports of a CE, so a port forward on that CE is
enough to run a server at home.
