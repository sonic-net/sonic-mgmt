# EVPN-VXLAN Test Plan

## Table of Contents

- [Overview](#overview)
- [Scope](#scope)
- [Introduction](#introduction)
- [Features Under Test](#features-under-test)
- [Abbreviations](#abbreviations)
- [Testbed](#testbed)
  - [Topology](#topology)
  - [Prerequisites](#prerequisites)
- [Experimental Setup Configuration](#experimental-setup-configuration)
  - [Reference addressing](#reference-addressing)
  - [Port map](#port-map)
  - [PTF underlay](#ptf-underlay)
  - [Configuration A - leaf underlay and VXLAN](#configuration-a---leaf-underlay-and-vxlan)
  - [Configuration B - EVPN BGP](#configuration-b---evpn-bgp)
  - [Configuration C - anycast gateway](#configuration-c---anycast-gateway)
  - [Configuration D - static FDB](#configuration-d---static-fdb)
  - [PTF EVPN peer](#ptf-evpn-peer)
  - [Polling and cleanup](#polling-and-cleanup)
- [Automation Mapping](#automation-mapping)
- [Test Cases](#test-cases)
  - [Group D - Static VXLAN data plane (DUT = leaf, no BGP)](#group-d---static-vxlan-data-plane-dut--leaf-no-bgp)
    - [Test Case # 1 (TC-01): Unknown VNI is dropped](#test-case--1-tc-01-unknown-vni-is-dropped)
    - [Test Case # 2 (TC-02): Outer UDP port and destination IP must match](#test-case--2-tc-02-outer-udp-port-and-destination-ip-must-match)
    - [Test Case # 3 (TC-03): VNI encoding, two independent maps and boundary values](#test-case--3-tc-03-vni-encoding-two-independent-maps-and-boundary-values)
    - [Test Case # 4 (TC-04): L2 decapsulation preserves the inner frame](#test-case--4-tc-04-l2-decapsulation-preserves-the-inner-frame)
    - [Test Case # 5 (TC-05): Encapsulation overhead and MTU](#test-case--5-tc-05-encapsulation-overhead-and-mtu)
    - [Test Case # 6 (TC-06): Map lifecycle and persistence](#test-case--6-tc-06-map-lifecycle-and-persistence)
  - [Group E - EVPN L2VNI control plane (DUT = leaf, PTF = EVPN peer)](#group-e---evpn-l2vni-control-plane-dut--leaf-ptf--evpn-peer)
    - [Test Case # 7 (TC-07): EVPN session negotiates l2vpn evpn](#test-case--7-tc-07-evpn-session-negotiates-l2vpn-evpn)
    - [Test Case # 8 (TC-08): DUT advertises one Type-3 route per mapped VNI](#test-case--8-tc-08-dut-advertises-one-type-3-route-per-mapped-vni)
    - [Test Case # 9 (TC-09): Cold-start ARP is replicated to every Type-3 member](#test-case--9-tc-09-cold-start-arp-is-replicated-to-every-type-3-member)
    - [Test Case # 10 (TC-10): Type-2 route turns flooding into single-copy unicast](#test-case--10-tc-10-type-2-route-turns-flooding-into-single-copy-unicast)
    - [Test Case # 11 (TC-11): BUM traffic stays inside its VLAN](#test-case--11-tc-11-bum-traffic-stays-inside-its-vlan)
    - [Test Case # 12 (TC-12): DUT advertises locally learned MACs as Type-2 routes](#test-case--12-tc-12-dut-advertises-locally-learned-macs-as-type-2-routes)
    - [Test Case # 13 (TC-13): MAC clear and aging withdraw the Type-2 route](#test-case--13-tc-13-mac-clear-and-aging-withdraw-the-type-2-route)
    - [Test Case # 14 (TC-14): Only routes with the configured route target are installed](#test-case--14-tc-14-only-routes-with-the-configured-route-target-are-installed)
    - [Test Case # 15 (TC-15): Session flap and hold-timer expiry](#test-case--15-tc-15-session-flap-and-hold-timer-expiry)
  - [Group G - Central gateway (CRB) routed path (DUT = gateway VTEP with anycast gateway)](#group-g---central-gateway-crb-routed-path-dut--gateway-vtep-with-anycast-gateway)
    - [Test Case # 16 (TC-16): Anycast gateway answers ARP received over VXLAN](#test-case--16-tc-16-anycast-gateway-answers-arp-received-over-vxlan)
    - [Test Case # 17 (TC-17): Inter-VNI routing from VNI 10000 to VNI 20000](#test-case--17-tc-17-inter-vni-routing-from-vni-10000-to-vni-20000)
    - [Test Case # 18 (TC-18): Reverse routed path from VNI 20000 to VNI 10000](#test-case--18-tc-18-reverse-routed-path-from-vni-20000-to-vni-10000)
    - [Test Case # 19 (TC-19): Routed packet to an unresolved host](#test-case--19-tc-19-routed-packet-to-an-unresolved-host)
    - [Test Case # 20 (TC-20): Anycast gateway disable, enable and duplicate VIP](#test-case--20-tc-20-anycast-gateway-disable-enable-and-duplicate-vip)
  - [Group U - VXLAN across a transit router (DUT = routed hop)](#group-u---vxlan-across-a-transit-router-dut--routed-hop)
    - [Test Case # 21 (TC-21): Transit VXLAN packets are forwarded untouched](#test-case--21-tc-21-transit-vxlan-packets-are-forwarded-untouched)
    - [Test Case # 22 (TC-22): Transit VXLAN packet at the MTU limit](#test-case--22-tc-22-transit-vxlan-packet-at-the-mtu-limit)
- [How to Run](#how-to-run)
- [Verification Commands](#verification-commands)
- [Out of scope](#out-of-scope)
- [TODO](#todo)
- [Open questions](#open-questions)
- [References](#references)

## Overview

This plan tests EVPN-VXLAN on a SONiC DUT using only the PTF. The PTF emulates remote VTEPs by writing outer VXLAN headers and, for the control plane, a small iBGP EVPN speaker. It covers 22 cases that the community `tests/vxlan` suite does not cover.

## Scope

- Static VXLAN data plane on a leaf VTEP (Group D).
- EVPN L2VNI control plane: Type-2 and Type-3 routes (Group E).
- Central gateway: anycast gateway and inter-VNI routing (Group G).
- VXLAN transit through a routed hop (Group U).

Out of scope items are listed in [Out of scope](#out-of-scope).

## Introduction

VXLAN carries L2 frames in UDP port 4789 with a 24-bit VNI. Encapsulation adds 50 bytes (Ethernet 14 + IPv4 20 + UDP 8 + VXLAN 8). With EVPN the DUT learns remote VTEPs and MACs from BGP instead of flooding. The cases use VNI 10000 (`00 27 10`) and VNI 20000 (`00 4E 20`).

## Features Under Test

| Feature | Description | Cases |
|---|---|---|
| VXLAN decap/encap | UDP 4789, VNI to VLAN map, outer header checks, MTU | TC-01 to TC-06 |
| EVPN session | iBGP l2vpn evpn, advertise-all-vni | TC-07, TC-15 |
| Type-3 route | Inclusive multicast, BUM replication | TC-08, TC-09, TC-11 |
| Type-2 route | MAC and MAC+IP learning and advertisement | TC-10, TC-12, TC-13 |
| Route target | Import filtering | TC-14 |
| Anycast gateway | SAG MAC, ARP reply, inter-VNI routing | TC-16 to TC-20 |
| Transit | VXLAN packets routed, not decapsulated | TC-21, TC-22 |

## Abbreviations

| Term | Meaning |
|---|---|
| VTEP | VXLAN tunnel endpoint |
| VNI | VXLAN network identifier |
| EVPN | Ethernet VPN (BGP address family l2vpn evpn) |
| RT | Route target |
| SAG | Static anycast gateway |
| CRB | Centrally routed bridging |
| BUM | Broadcast, unknown unicast, multicast |
| PTF | Packet test framework host |
| DUT | Device under test |

## Testbed

### Topology

Groups D, E and G (topology `t0`):

```text
+---------------------------------+                    +-------------------------------------------+
| PTF (eth ports carry no IP)     |                    | DUT QFX5120-48Y (T0)                      |
+---------------------------------+                    +-------------------------------------------+
| eth1 acc1_port  H1 21.1.0.10    |   <-- access -->   | Ethernet1 untagged, Vlan100 <-> VNI 10000 |
| eth2 acc2_port  H4 21.1.1.20    |   <-- access -->   | Ethernet2 untagged, Vlan200 <-> VNI 20000 |
| eth3 ul_port  (emulates R1, R2) |  <-- underlay -->  | Ethernet3 172.16.1.1/30, Loopback1 VTEP   |
| lo 2.2.2.2  EVPN peer (E, G)    | <-- iBGP 65100 --> | l2vpn evpn, RT 64512:1111                 |
+---------------------------------+                    +-------------------------------------------+
```

Group U (topology `t1`):

```text
+-----------------------------+                  +-------------------------+
| PTF (eth ports carry no IP) |                  | DUT QFX5120-48Y (T1)    |
+-----------------------------+                  +-------------------------+
| eth5 in_port                | -- VXLAN pkt --> | Ethernet5 172.16.2.1/30 |
| eth6 out_port               | <-- forwarded -- | Ethernet6 172.16.3.1/30 |
+-----------------------------+                  +-------------------------+
```

R1 12.12.12.12, R2 13.13.13.13 and H2/H3 are not interfaces: they are outer or inner addresses written by the PTF.

### Prerequisites

| Item | Requirement |
|---|---|
| DUT | QFX5120-48Y T0 (T1 for group U); image with VXLAN, FRR l2vpn evpn, `VXLAN_EVPN_NVO`, `static-anycast-gateway` for groups E and G |
| PTF | `eth1`, `eth2`, `eth3` (and `eth5`, `eth6` for U) cabled to DUT `Ethernet1`..`Ethernet6` |
| Ports | `Ethernet1-3` (and `5-6`) removed from Vlan1000 first: `sudo config vlan member del 1000 EthernetN` |
| PTF tooling | PTF library, `evpn_peer.py` for groups E and G |
| Management | Testbed credentials stay out of git |

## Experimental Setup Configuration

### Reference addressing

| Name | Address | MAC | Location |
|---|---|---|---|
| DUT leaf VTEP | 11.11.11.11/32 (Loopback1) | 54:bf:55:77:46:00 | D, E |
| DUT gateway VTEP | 1.1.1.1/32 (Loopback1) | 54:bf:55:77:46:00 | G |
| R1 / R2 / foreign | 12.12.12.12 / 13.13.13.13 / 14.14.14.14 | - | emulated VTEPs |
| EVPN peer | 2.2.2.2 (PTF `lo`) | - | E, G |
| Underlay | DUT 172.16.1.1/30; 172.16.1.2 is a next hop only | PTF eth3 `42:a6:b7:96:40:03` | D, E, G |
| H1 | 21.1.0.10 | 00:aa:00:00:01:10 | Ethernet1, Vlan100 |
| H2 | 21.1.0.11 | 00:aa:00:00:01:11 | behind R1 |
| H3 | 21.1.1.10 | 00:aa:00:00:02:10 | behind R2 |
| H4 | 21.1.1.20 | 00:aa:00:00:02:20 | Ethernet2, Vlan200 (cases 1, 3, 11 only) |
| SAG | MAC 02:00:00:00:00:01; VIP 21.1.0.254, 21.1.1.254 | - | G |
| BGP | ASN 65100, RT 64512:1111 (foreign 64512:9999), timers 3/9 | - | E, G |

### Port map

| PTF port | Name | DUT port | Role in the tests |
|---|---|---|---|
| eth1 | acc1_port | Ethernet1 | Access port 1: untagged in Vlan100 (VNI 10000), connects H1. The PTF sends plain host frames in and receives the decapsulated frames the DUT delivers. |
| eth2 | acc2_port | Ethernet2 | Access port 2: untagged in Vlan200 (VNI 20000), connects H4. Used in the inter-VNI and isolation cases; in many cases it is only checked for silence. |
| eth3 | ul_port | Ethernet3 | Underlay (uplink) port: routed, DUT 172.16.1.1/30. Carries all VXLAN traffic (UDP 4789) and the BGP/EVPN session. The PTF sends packets that look like they come from R1/R2 and captures the DUT's encapsulated output here. |
| eth5 | in_port | Ethernet5 | Group U ingress: the PTF sends the VXLAN packet to be forwarded here. |
| eth6 | out_port | Ethernet6 | Group U egress: the PTF captures the forwarded VXLAN packet here. |

Access = plain untagged host traffic (`acc1_port`, `acc2_port`). Underlay = VXLAN-encapsulated traffic between VTEPs (`ul_port`, and `in_port`/`out_port` in group U).

PTF MACs are `42:a6:b7:96:40:0N` (locally administered) because the PTF NIC drops frames with its real MAC.

### PTF underlay

The PTF ports carry no IP. Static neighbor and onlink route (use `1.1.1.1/32` for group G):

```text
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route replace 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
ip addr add 2.2.2.2/32 dev lo                     # groups E and G
```

### Configuration A - leaf underlay and VXLAN

```text
sudo config vlan member del 1000 Ethernet1 ; ... Ethernet2 ; ... Ethernet3
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32          # 1.1.1.1/32 for group G
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2     # groups E and G
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
sudo config vlan add 100 ; sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11                        # 1.1.1.1 for group G
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

### Configuration B - EVPN BGP

```text
sudo vtysh -c 'configure terminal' -c 'router bgp 65100'   -c ' neighbor 2.2.2.2 remote-as 65100' -c ' neighbor 2.2.2.2 update-source 11.11.11.11'   -c ' neighbor 2.2.2.2 timers 3 9' -c ' address-family l2vpn evpn'   -c '  neighbor 2.2.2.2 activate' -c '  advertise-all-vni'   -c '  vni 10000' -c '   route-target import 64512:1111' -c '   route-target export 64512:1111' -c '  exit-vni'   -c '  vni 20000' -c '   route-target import 64512:1111' -c '   route-target export 64512:1111' -c '  exit-vni'   -c ' exit-address-family'
```

For group G use `update-source 1.1.1.1`.

### Configuration C - anycast gateway

```text
sudo config static-anycast-gateway mac_address add 02:00:00:00:00:01
sudo config interface ip add Vlan100 21.1.0.254/24
sudo config interface ip add Vlan200 21.1.1.254/24
sudo config vlan static-anycast-gateway enable 100
sudo config vlan static-anycast-gateway enable 200
```

### Configuration D - static FDB

```text
redis-cli -n 0 HSET "VXLAN_REMOTE_VNI_TABLE:Vlan100:12.12.12.12" vni 10000
redis-cli -n 0 HSET "VXLAN_FDB_TABLE:Vlan100:00:aa:00:00:01:11" remote_vtep 12.12.12.12 type static vni 10000
```

### PTF EVPN peer

`evpn_peer.py` is a stdlib iBGP EVPN speaker (ExaBGP cannot originate EVPN). It listens on 2.2.2.2:179 and takes JSON commands on 127.0.0.1:5090.

```text
python3 /root/evpn_peer.py --local-address 2.2.2.2 --asn 65100 --hold 9 --log /tmp/evpn_peer_rx.jsonl &
```

Helpers in `tests/common/evpn_utils.py`: `evpn_announce`, `evpn_withdraw`, `evpn_received`, `evpn_received_clear`, `evpn_peer_mute`, `evpn_peer_flap`.

### Polling and cleanup

Tests poll with `wait_until timeout interval 'cmd'` instead of fixed sleeps. Cleanup after each case:

```text
sudo vtysh -c 'configure terminal' -c 'router bgp 65100' -c ' no neighbor 2.2.2.2'
sudo config reload -y
sudo ip neigh del 172.16.1.2 dev Ethernet3
redis-cli -n 0 DEL "VXLAN_REMOTE_VNI_TABLE:Vlan100:12.12.12.12" "VXLAN_FDB_TABLE:Vlan100:00:aa:00:00:01:11"
```

Stop `evpn_peer.py` and remove the PTF address and route. A LogAnalyzer match for `(?i)(orchagent|syncd|vxlanmgr|fdbsyncd|bgpd|zebra).*(error|critical|fatal|exception|assert|crash|segmentation fault|core dump)` fails the test.

## Automation Mapping

| TC | Title | Class | Function |
|---|---|---|---|
| TC-01 | Unknown VNI is dropped | `TestVxlanStaticDataplane` | `test_unknown_vni_dropped` |
| TC-02 | Outer UDP port and destination IP must match | `TestVxlanStaticDataplane` | `test_outer_header_match` |
| TC-03 | VNI encoding, two independent maps and boundary values | `TestVxlanStaticDataplane` | `test_vni_encoding_and_boundaries` |
| TC-04 | L2 decapsulation preserves the inner frame | `TestVxlanStaticDataplane` | `test_decap_preserves_inner_frame` |
| TC-05 | Encapsulation overhead and MTU | `TestVxlanStaticDataplane` | `test_encap_overhead_and_mtu` |
| TC-06 | Map lifecycle and persistence | `TestVxlanStaticDataplane` | `test_map_lifecycle_and_persistence` |
| TC-07 | EVPN session negotiates l2vpn evpn | `TestEvpnVxlanLeaf` | `test_session_negotiates_evpn` |
| TC-08 | DUT advertises one Type-3 route per mapped VNI | `TestEvpnVxlanLeaf` | `test_type3_per_vni` |
| TC-09 | Cold-start ARP is replicated to every Type-3 member | `TestEvpnVxlanLeaf` | `test_cold_start_arp_replication` |
| TC-10 | Type-2 route turns flooding into single-copy unicast | `TestEvpnVxlanLeaf` | `test_type2_unicast` |
| TC-11 | BUM traffic stays inside its VLAN | `TestEvpnVxlanLeaf` | `test_bum_vlan_isolation` |
| TC-12 | DUT advertises locally learned MACs as Type-2 routes | `TestEvpnVxlanLeaf` | `test_type2_local_learning` |
| TC-13 | MAC clear and aging withdraw the Type-2 route | `TestEvpnVxlanLeaf` | `test_type2_withdraw_on_clear_and_aging` |
| TC-14 | Only routes with the configured route target are installed | `TestEvpnVxlanLeaf` | `test_route_target_filter` |
| TC-15 | Session flap and hold-timer expiry | `TestEvpnVxlanLeaf` | `test_session_flap_and_hold_timer` |
| TC-16 | Anycast gateway answers ARP received over VXLAN | `TestEvpnVxlanGateway` | `test_anycast_gateway_arp_reply` |
| TC-17 | Inter-VNI routing from VNI 10000 to VNI 20000 | `TestEvpnVxlanGateway` | `test_inter_vni_routing_10000_to_20000` |
| TC-18 | Reverse routed path from VNI 20000 to VNI 10000 | `TestEvpnVxlanGateway` | `test_inter_vni_routing_20000_to_10000` |
| TC-19 | Routed packet to an unresolved host | `TestEvpnVxlanGateway` | `test_routed_unresolved_host` |
| TC-20 | Anycast gateway disable, enable and duplicate VIP | `TestEvpnVxlanGateway` | `test_sag_disable_enable_duplicate_vip` |
| TC-21 | Transit VXLAN packets are forwarded untouched | `TestVxlanTransit` | `test_transit_forwarding` |
| TC-22 | Transit VXLAN packet at the MTU limit | `TestVxlanTransit` | `test_transit_mtu_limit` |

Modules: D `tests/vxlan/test_vxlan_static_dataplane.py`; E `tests/vxlan/test_evpn_vxlan_leaf.py`; G `tests/vxlan/test_evpn_vxlan_gateway.py`; U `tests/vxlan/test_vxlan_transit.py`. PTF test: `ptftests/py3/evpn_vxlan.py`. Marks: `topology('t0')` for D/E/G and `topology('t1')` for U, with a skip on unsupported ASICs. Groups E and G are skipped when `show bgp l2vpn evpn summary` is unavailable. Platform-dependent steps (2d, 5 step 4, 22) only record the outcome.

## Test Cases

### Group D - Static VXLAN data plane (DUT = leaf, no BGP)

The DUT is a leaf with Configuration A and no BGP.

#### Test Case # 1 (TC-01): Unknown VNI is dropped

**Objective:** A VXLAN packet whose VNI has no VLAN map must be dropped; a mapped VNI is delivered.

**Diagram:**

```text
 +--------------------------------------+                  +------------------------------------------------+
 | PTF eth3 = ul_port  (sends)          |                  | DUT                  |
 |   no IP   MAC 42:a6:b7:96:40:03      |  <== cable ==>   | Ethernet3  172.16.1.1/30   (underlay)          |
 |   (172.16.1.2 is NOT on the PTF)     |  172.16.1.0/30   |   MAC 54:bf:55:77:46:00                        |
 |                                      |                  | Loopback1  11.11.11.11/32  (tunnel vtep1)      |
 | Emulated VTEPs (outer src IP only):  |                  | Static routes via 172.16.1.2 (Ethernet3):      |
 |   R1 12.12.12.12  host H2 21.1.0.11  |  --- (1) --->    |   12.12.12.12/32   13.13.13.13/32              |
 |   R2 13.13.13.13  host H3 21.1.1.10  |  --- (2) --->    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03 |
 +--------------------------------------+                  |                                                |
                                                           | VNI 10000 <-> Vlan100   [present]              |
                                                           | VNI 20000 <-> Vlan200   [REMOVED]              |
                                                           |                                                |                  +--------------------------------+
                                                           | Ethernet1  no IP, untagged in Vlan100          |  --- (1) --->    | PTF eth1 = acc1_port  (no IP)  |
                                                           |   decapsulated frame leaves here               |                  |   MAC 42:a6:b7:96:40:01        |
                                                           |                                                |                  |   host H1 21.1.0.10            |
                                                           | (2) stops here: no VLAN for VNI 20000          |                  |   MAC 00:aa:00:00:01:10        |
                                                           |                                                |                  +--------------------------------+
                                                           |                                                |                  +--------------------------------+
                                                           | Ethernet2  no IP, untagged in Vlan200          |    X  (2)        | PTF eth2 = acc2_port  (no IP)  |
                                                           |   nothing is sent out                          |                  |   MAC 42:a6:b7:96:40:02        |
                                                           +------------------------------------------------+                  |   host H4 21.1.1.20            |
                                                                                                                               |   MAC 00:aa:00:00:02:20        |
                                                                                                                               |   receives NOTHING             |
                                                                                                                               +--------------------------------+

 Packets (1) and (2) both leave PTF eth3 (which has no IP) and arrive on DUT Ethernet3 over the one cable.
 172.16.1.2 is only the next hop of the two static routes; the permanent neighbor entry maps it to the PTF eth3 MAC.
 R1 and R2 are not interfaces: 12.12.12.12 and 13.13.13.13 are only outer source IPs written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 10000
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: decapsulated, inner frame leaves Ethernet1 untagged -> acc1_port           (PASS: delivered)

 Packet (2)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 13.13.13.13 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 20000
             inner  00:aa:00:00:02:10 -> 00:aa:00:00:02:20 | IP 21.1.1.10 -> 21.1.1.20
             Result: DROPPED in the DUT. Nothing on acc1_port, acc2_port or ul_port.            (PASS: silent)

 What the DUT does with packet (2):
   [1] dst IP 11.11.11.11 = own Loopback1, UDP 4789      -> accepted as VXLAN for vtep1   (not routed on)
   [2] look up VNI 20000 in the VNI-to-VLAN map          -> NO ENTRY (removed in test setup)
   [3] no VLAN to bridge the inner frame into            -> DROP  (not sent to Vlan200 / H4, not flooded to H1, not sent back to R2)
```

**DUT configuration:**

Device: T0 DUT , ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1), `Ethernet2` (H4), `Ethernet3` (underlay to the PTF). Apply in this order.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs (172.16.1.2 is only a next-hop address; the PTF has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - the case-1 change (applied during the test, test step 3; this is what makes packet (2) drop):

```text
sudo config vxlan map del vtep1 200 20000
```

**CLI:**

```text
# Setup: Configuration A (leaf, no BGP)
show vxlan vlanvnimap
sudo config vxlan map del vtep1 200 20000
show vxlan vlanvnimap                     # only Vlan100 10000 left
sudo config vxlan map add vtep1 200 20000
```

- Test steps
  1. Apply Configuration A.
  2. Send VNI 10000 (outer 12.12.12.12 -> 11.11.11.11, UDP 4789, inner H2 -> H1) on `ul_port`; the inner frame must appear on `acc1_port`.
  3. Delete the Vlan200 map (`config vxlan map del vtep1 200 20000`).
  4. Send VNI 20000 (outer 13.13.13.13 -> 11.11.11.11, inner H3 -> H4) on `ul_port`; nothing may appear on `acc1_port`, `acc2_port` or `ul_port`.
  5. Re-add the map and repeat step 2.

- Pass/Fail Criteria
  - The test passes if:
    - Step 2 and step 5 deliver exactly one inner frame on `acc1_port`.
    - Step 4 produces no packet on any port.
  - The test fails if:
    - The VNI 20000 packet is delivered or flooded anywhere after its map was removed.
    - The VNI 10000 packet is not delivered.

**Automation:** `TestVxlanStaticDataplane::test_unknown_vni_dropped`

---

#### Test Case # 2 (TC-02): Outer UDP port and destination IP must match

**Objective:** Only a packet with UDP destination port 4789 and outer destination IP 11.11.11.11 is decapsulated.

**Diagram:**

```text
 +--------------------------------------+                  +------------------------------------------------+
 | PTF eth3 = ul_port  (sends)          |                  | DUT                 |
 |   no IP   MAC 42:a6:b7:96:40:03      |  <== cable ==>   | Ethernet3  172.16.1.1/30   (underlay)          |
 |   (172.16.1.2 is NOT on the PTF)     |  172.16.1.0/30   |   MAC 54:bf:55:77:46:00                        |
 |                                      |                  | Loopback1  11.11.11.11/32  (tunnel vtep1)      |
 | Emulated VTEP (outer src IP only):   |  --- (a) --->    | Static routes via 172.16.1.2 (Ethernet3):      |
 |   R1 12.12.12.12  host H2 21.1.0.11  |  --- (b) --->    |   12.12.12.12/32   13.13.13.13/32              |
 |   inner 21.1.0.11 -> 21.1.0.10       |  --- (c) --->    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03 |
 |   VNI 10000 in all four variants     |  --- (d) --->    |                                                |
 +--------------------------------------+                  | VNI 10000 <-> Vlan100   [present]              |
                                                           | VNI 20000 <-> Vlan200   [present, unused]      |
                                                           |                                                |                  +--------------------------------+
                                                           | Ethernet1  no IP, untagged in Vlan100          |  --- (a) --->    | PTF eth1 = acc1_port  (no IP)  |
                                                           |   (a) decapsulated frame leaves here           |                  |   MAC 42:a6:b7:96:40:01        |
                                                           |   (b) (c) (d) not decapsulated                 |                  |   host H1 21.1.0.10            |
                                                           |                                                |                  |   MAC 00:aa:00:00:01:10        |
                                                           |                                                |                  +--------------------------------+
                                                           |                                                |                  +--------------------------------+
                                                           | Ethernet2  no IP, untagged in Vlan200          |  X (b)(c)(d)     | PTF eth2 = acc2_port  (no IP)  |
                                                           |   nothing is sent out                          |                  |   MAC 42:a6:b7:96:40:02        |
                                                           +------------------------------------------------+                  |   host: none                   |
                                                                                                                               |   (port stays silent)          |
                                                                                                                               |   receives NOTHING             |
                                                                                                                               +--------------------------------+

 All four packets leave PTF eth3 (which has no IP) and arrive on DUT Ethernet3 over the one cable. Only the UDP destination port and the outer destination IP differ.
 172.16.1.2 is only the next hop of the two static routes; the permanent neighbor entry maps it to the PTF eth3 MAC.
 R1 is not an interface: 12.12.12.12 is only the outer source IP written by the PTF.

 Packet (a)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 10000
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: decapsulated, inner frame leaves Ethernet1 untagged -> acc1_port           (PASS: delivered)

 Packet (b)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.11 | UDP 49152 -> 4790 | VNI 10000
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: not VXLAN (wrong UDP port). Nothing on acc1_port or acc2_port.            (PASS: silent)

 Packet (c)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.12 | UDP 49152 -> 4789 | VNI 10000
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: not addressed to the DUT. Nothing on acc1_port or acc2_port.               (PASS: silent)

 Packet (d)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 172.16.1.1 | UDP 49152 -> 4789 | VNI 10000
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: DUT address, but not the VTEP source address. Nothing on acc1_port or acc2_port.
                     (PASS: silent; ASIC dependent, a platform that decapsulates it is an exception)

 What the DUT does with each variant:
   (a) dst IP 11.11.11.11 = own Loopback1, UDP 4789      -> accepted as VXLAN for vtep1; VNI 10000 -> Vlan100 -> Ethernet1
   (b) dst IP 11.11.11.11 = own Loopback1, UDP 4790      -> UDP port is not 4789, so it is not tunnel traffic; no VXLAN decapsulation, no VLAN lookup
   (c) dst IP 11.11.11.12 = no DUT interface owns it     -> not terminated here; never decapsulated, so no inner frame reaches Ethernet1 or Ethernet2
   (d) dst IP 172.16.1.1  = Ethernet3, not the VTEP IP   -> expected not to terminate the tunnel (ASIC dependent)
```

**DUT configuration:**

Device: T0 DUT , ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, the only delivery port), `Ethernet2` (no host, must stay silent), `Ethernet3` (underlay to the PTF). Configuration A is steps 1-3; case 2 has no case-specific step 4, both VNI maps stay in place.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs (172.16.1.2 is only a next-hop address; the PTF has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps (only VNI 10000 is used by this case):

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

**CLI:**

```text
# Setup: Configuration A (leaf, no BGP)
show vxlan tunnel
ip addr show Loopback1                    # 11.11.11.11/32 is the only VTEP address
```

- Test steps
  1. Apply Configuration A.
  2. Send variant (a): outer 12.12.12.12 -> 11.11.11.11, UDP 4789, VNI 10000, inner H2 -> H1.
  3. Send variant (b): same, UDP destination port 4790.
  4. Send variant (c): same as (a), outer destination 11.11.11.12.
  5. Send variant (d): same as (a), outer destination 172.16.1.1 (the Ethernet3 address); record the result.

- Pass/Fail Criteria
  - The test passes if:
    - Only variant (a) is delivered on `acc1_port`.
    - Variants (b) and (c) produce nothing on `acc1_port` and `acc2_port`.
  - The test fails if:
    - Any of (b) or (c) is decapsulated and delivered.
    - Variant (a) is not delivered.

**Automation:** `TestVxlanStaticDataplane::test_outer_header_match`

---

#### Test Case # 3 (TC-03): VNI encoding, two independent maps and boundary values

**Objective:** Each VNI reaches only its own VLAN, the VNI is encoded as 24 bits, and the VNI range limits are enforced.

**Diagram:**

```text
 +--------------------------------------+                  +------------------------------------------------+
 | PTF eth3 = ul_port  (sends)          |                  | DUT                    |
 |   no IP   MAC 42:a6:b7:96:40:03      |  <== cable ==>   | Ethernet3  172.16.1.1/30   (underlay)          |
 |   (172.16.1.2 is NOT on the PTF)     |  172.16.1.0/30   |   MAC 54:bf:55:77:46:00                        |
 |                                      |                  | Loopback1  11.11.11.11/32  (tunnel vtep1)      |
 | Emulated VTEPs (outer src IP only):  |                  | Static routes via 172.16.1.2 (Ethernet3):      |
 |   R1 12.12.12.12  host H2 21.1.0.11  |  --- (1) --->    |   12.12.12.12/32   13.13.13.13/32              |
 |   R2 13.13.13.13  host H3 21.1.1.10  |  --- (2) --->    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03 |
 +--------------------------------------+                  |                                                |
                                                           | VNI 10000 <-> Vlan100   [present]              |
                                                           | VNI 20000 <-> Vlan200   [present]              |
                                                           |                                                |                  +-----------------------------------+
                                                           | Ethernet1  no IP, untagged in Vlan100          |  --- (1) --->    | PTF eth1 = acc1_port  (no IP)     |
                                                           |   (1) decapsulated frame leaves here           |                  |   MAC 42:a6:b7:96:40:01           |
                                                           |   (2) never arrives here                       |                  |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                           |                                                |                  |   receives only (1)               |
                                                           |                                                |                  +-----------------------------------+
                                                           |                                                |                  +-----------------------------------+
                                                           | Ethernet2  no IP, untagged in Vlan200          |  --- (2) --->    | PTF eth2 = acc2_port  (no IP)     |
                                                           |   (2) decapsulated frame leaves here           |                  |   MAC 42:a6:b7:96:40:02           |
                                                           |   (1) never arrives here                       |                  |   H4 21.1.1.20  00:aa:00:00:02:20 |
                                                           +------------------------------------------------+                  |   receives only (2)               |
                                                                                                                               +-----------------------------------+


 Both packets leave PTF eth3 (which has no IP) and arrive on DUT Ethernet3 over the one cable. Only the outer source IP, the VNI and the inner frame differ.
 172.16.1.2 is only the next hop of the two static routes; the permanent neighbor entry maps it to the PTF eth3 MAC.
 R1 and R2 are not interfaces: 12.12.12.12 and 13.13.13.13 are only outer source IPs written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 10000 (00 27 10)
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: VNI 10000 -> Vlan100, inner frame leaves Ethernet1 untagged -> acc1_port only   (PASS: acc2_port silent)

 Packet (2)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 13.13.13.13 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 20000 (00 4E 20)
             inner  00:aa:00:00:02:10 -> 00:aa:00:00:02:20 | IP 21.1.1.10 -> 21.1.1.20
             Result: VNI 20000 -> Vlan200, inner frame leaves Ethernet2 untagged -> acc2_port only   (PASS: acc1_port silent)

 What the DUT does with each packet:
   (1) dst IP 11.11.11.11 = own Loopback1, UDP 4789, VNI 10000 -> map vtep1 Vlan100 <-> 10000 -> bridged to Ethernet1 only
   (2) dst IP 11.11.11.11 = own Loopback1, UDP 4789, VNI 20000 -> map vtep1 Vlan200 <-> 20000 -> bridged to Ethernet2 only
   The outer source IP (R1 or R2) is not used to choose the VLAN; the VNI alone selects the map.
```

**DUT configuration:**

Device: T0 DUT , ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, delivery port of flow 1), `Ethernet2` (H4, delivery port of flow 2), `Ethernet3` (underlay to the PTF). Configuration A is steps 1-3; case 3 has no case-specific step 4 in the base configuration, both VNI maps stay in place and both are used. The boundary-value check (test procedure step 3) adds temporary Vlan300 and Vlan301 and removes them again.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs (172.16.1.2 is only a next-hop address; the PTF has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps (both are used by this case):

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

**CLI:**

```text
# Setup: Configuration A (leaf, no BGP)
show vxlan vlanvnimap
sudo config vlan add 300 ; sudo config vlan add 301
sudo config vxlan map add vtep1 300 1
sudo config vxlan map add vtep1 301 16777215
sudo config vxlan map add vtep1 300 0           # must be rejected
sudo config vxlan map add vtep1 301 16777216    # must be rejected
sudo config vxlan map del vtep1 300 1 ; sudo config vxlan map del vtep1 301 16777215
sudo config vlan del 300 ; sudo config vlan del 301
```

- Test steps
  1. Apply Configuration A.
  2. Send VNI 10000 and VNI 20000 packets on `ul_port`; VNI 10000 must reach `acc1_port` only and VNI 20000 `acc2_port` only.
  3. Check the VXLAN header bytes of both packets: `08 00 00 00 00 27 10 00` and `08 00 00 00 00 4e 20 00`.
  4. Add the boundary maps VNI 1 and 16777215 on VLANs 300 and 301; both must be accepted.
  5. Try VNI 0 and VNI 16777216; both must be rejected and no map created.
  6. Delete the boundary maps and VLANs.

- Pass/Fail Criteria
  - The test passes if:
    - Each VNI is delivered to its own VLAN port only.
    - VNI 1 and 16777215 are accepted; VNI 0 and 16777216 are rejected.
  - The test fails if:
    - A VNI reaches the wrong port or both ports.
    - An out-of-range VNI is accepted.

**Automation:** `TestVxlanStaticDataplane::test_vni_encoding_and_boundaries`

---

#### Test Case # 4 (TC-04): L2 decapsulation preserves the inner frame

**Objective:** Decapsulated frames are bridged unchanged: same MACs, same TTL, same TOS, no VLAN tag.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------+
 | PTF eth3 = ul_port  (sends/receives) |                    | DUT                  |
 |   no IP   MAC 42:a6:b7:96:40:03      |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)          |
 |   (172.16.1.2 is NOT on the PTF)     |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                        |
 |                                      |                    | Loopback1  11.11.11.11/32  (tunnel vtep1)      |
 | Emulated VTEP (outer src IP only):   |                    | Static routes via 172.16.1.2 (Ethernet3):      |
 |   R1 12.12.12.12  host H2 21.1.0.11  |  --- (1) --->      |   12.12.12.12/32   13.13.13.13/32              |
 +--------------------------------------+                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03 |
                                                             |                                                |
                                                             | VNI 10000 <-> Vlan100   [present]              |
                                                             | VNI 20000 <-> Vlan200   [present]              |
                                                             |                                                |                    +-------------------------------------+
                                                             | Ethernet1  no IP, untagged in Vlan100          |  --- (1) --->      | PTF eth1 = acc1_port  (no IP)       |
                                                             |   (1) decapsulated frame leaves here           |                    |   MAC 42:a6:b7:96:40:01             |
                                                             |   (0) step 2: H1 frame arrives here            |  <--- (0) ---      |   H1 21.1.0.10  00:aa:00:00:01:10   |
                                                             |                                                |                    |   receives (1); sends (0) in step 2 |
                                                             +------------------------------------------------+                    +-------------------------------------+

 Packet (1) arrives on DUT Ethernet3 over the cable; frame (1) leaves Ethernet1 untagged and must be identical to the inner frame.
 172.16.1.2 is only the next hop of the static routes; R1 12.12.12.12 is only an outer source IP written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 10000 (00 27 10)
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10 | TTL 37, TOS 0x28 | UDP 1234 -> 5678 | 200 B
             Result: inner frame leaves Ethernet1 untagged, byte-identical (TTL stays 37)   (PASS: acc2_port silent)

 Packet (0)  (step 2 only) sent by the PTF on acc1_port, untagged
             eth 00:aa:00:00:01:10 -> 00:aa:00:00:01:11 | IP 21.1.0.10 -> 21.1.0.11
             Result: the DUT learns H1 00:aa:00:00:01:10 on Ethernet1 in Vlan100, so (1) is known unicast, not flooded

 What the DUT does with the packet:
   (1) dst IP 11.11.11.11 = own Loopback1, UDP 4789, VNI 10000 -> map vtep1 Vlan100 <-> 10000 -> inner frame bridged in Vlan100 (L2 only, no routing, TTL not decremented)
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, delivery port), `Ethernet3` (underlay to the PTF). Configuration A is steps 1-3; case 4 has no case-specific step. Both VNI maps stay in place; only VNI `10000` is used.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs (172.16.1.2 is only a next-hop address; the PTF has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

**CLI:**

```text
# Setup: Configuration A (leaf, no BGP)
show mac | grep 00:aa:00:00:01:10            # H1 learned on Ethernet1 after step 3
show vxlan tunnel
```

- Test steps
  1. Apply Configuration A.
  2. Send packet (1) on `ul_port`; capture on `acc1_port`.
  3. Send an untagged frame from H1 on `acc1_port` so the DUT learns H1, then repeat step 2.

- Pass/Fail Criteria
  - The test passes if:
    - The frame on `acc1_port` is byte-identical to the inner frame (TTL 37, TOS 0x28, no VLAN tag).
    - Nothing appears on `acc2_port` (also after H1 is learned).
  - The test fails if:
    - TTL is decremented or any inner field changes.
    - A second copy is sent to any other port.

**Automation:** `TestVxlanStaticDataplane::test_decap_preserves_inner_frame`

---

#### Test Case # 5 (TC-05): Encapsulation overhead and MTU

**Objective:** Encapsulation adds exactly 50 bytes; a smaller underlay MTU drops or fragments the packet (recorded).

**Diagram:**

```text
 +--------------------------------------+                    +--------------------------------------------------+
 | PTF eth3 = ul_port  (sends/receives) |                    | DUT                    |
 |   no IP   MAC 42:a6:b7:96:40:03      |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)            |
 |   (172.16.1.2 is NOT on the PTF)     |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                          |
 |                                      |                    | Loopback1  11.11.11.11/32  (tunnel vtep1)        |
 | Emulated VTEP (outer dst only):      |                    | Static routes via 172.16.1.2 (Ethernet3):        |
 |   R1 12.12.12.12  host H2 21.1.0.11  |  <--- (1) ---      |   12.12.12.12/32   13.13.13.13/32                |
 +--------------------------------------+                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03   |
                                                             |                                                  |
                                                             | VNI 10000 <-> Vlan100   [present]                |
                                                             | VNI 20000 <-> Vlan200   [present]                |
                                                             | Static FDB (config D, APPL_DB):                  |
                                                             |   H2 00:aa:00:00:01:11 -> 12.12.12.12, VNI 10000 |
                                                             |                                                  |                    +-----------------------------------+
                                                             | Ethernet1  no IP, untagged in Vlan100            |  <--- (1) ---      | PTF eth1 = acc1_port  (no IP)     |
                                                             |   (1) H1 frame arrives here                      |                    |   MAC 42:a6:b7:96:40:01           |
                                                             |   step 3: Ethernet3 MTU lowered to 1500          |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                             |                                                  |                    |   sends (1)                       |
                                                             +--------------------------------------------------+                    +-----------------------------------+

 The H1 frame (1) goes the other way compared with case 4: it enters on Ethernet1 and the encapsulated packet leaves Ethernet3 towards the PTF.
 172.16.1.2 is only the next hop of the static route; R1 12.12.12.12 is only the outer destination IP.

 Packet (1)  sent by the PTF on acc1_port, untagged: eth 00:aa:00:00:01:10 -> 00:aa:00:00:01:11 | IP 21.1.0.10 -> 21.1.0.11 | UDP
             sizes: 100 B (step 1) and 1514 B (steps 2-3)
             Result: encapsulated by the DUT and sent on ul_port:
             eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 11.11.11.11 -> 12.12.12.12 | UDP 4789 | VNI 10000 (00 27 10)
             100 B inner -> 150 B on the wire (+50 B);  1514 B inner -> 1564 B on the wire, outer IP length 1550
             Step 3 (Ethernet3 MTU 1500): no 1564 B frame leaves (dropped or fragmented)

 What the DUT does with the packet:
   (1) dst MAC 00:aa:00:00:01:11 is in the static FDB (config D) -> remote VTEP 12.12.12.12, VNI 10000 -> outer 11.11.11.11 -> 12.12.12.12
       -> route 12.12.12.12/32 via 172.16.1.2 (Ethernet3) -> dst MAC 42:a6:b7:96:40:03 from the static neighbor
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (underlay to the PTF). Configuration A is steps 1-3; case 5 adds the static FDB entry of configuration D (step 4) and changes the MTU of `Ethernet3` during the test.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs (172.16.1.2 is only a next-hop address; the PTF has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - static FDB entry (configuration D; H2 is placed behind the remote VTEP 12.12.12.12 so the frame from H1 is encapsulated as known unicast, without an EVPN session):

```text
redis-cli -n 0 HSET "VXLAN_REMOTE_VNI_TABLE:Vlan100:12.12.12.12" vni 10000
redis-cli -n 0 HSET "VXLAN_FDB_TABLE:Vlan100:00:aa:00:00:01:11" remote_vtep 12.12.12.12 type static vni 10000
```

**CLI:**

```text
# Setup: Configuration A (leaf, no BGP)
# Configuration D (static FDB, APPL_DB)
redis-cli -n 0 HSET "VXLAN_REMOTE_VNI_TABLE:Vlan100:12.12.12.12" vni 10000
redis-cli -n 0 HSET "VXLAN_FDB_TABLE:Vlan100:00:aa:00:00:01:11" remote_vtep 12.12.12.12 type static vni 10000
sudo config interface mtu Ethernet3 1500
sudo config interface mtu Ethernet3 9100
redis-cli -n 0 DEL "VXLAN_REMOTE_VNI_TABLE:Vlan100:12.12.12.12" "VXLAN_FDB_TABLE:Vlan100:00:aa:00:00:01:11" 
```

- Test steps
  1. Apply Configuration A and Configuration D.
  2. Send a 100 B frame from H1 on `acc1_port`; capture on `ul_port`.
  3. Send a 1514 B frame; capture on `ul_port`.
  4. Set the MTU of `Ethernet3` to 1500 and send the 1514 B frame again; record whether the packet is dropped or fragmented.
  5. Restore the MTU to 9100 and remove Configuration D.

- Pass/Fail Criteria
  - The test passes if:
    - The 100 B frame is 150 B on the wire and the 1514 B frame is 1564 B (outer IP length 1550) with the correct outer header.
    - Step 4 produces no 1564 B frame (drop or fragmentation is logged).
  - The test fails if:
    - The overhead is not 50 B or the outer header is wrong.
    - A 1564 B frame leaves Ethernet3 with MTU 1500.

**Automation:** `TestVxlanStaticDataplane::test_encap_overhead_and_mtu`

---

#### Test Case # 6 (TC-06): Map lifecycle and persistence

**Objective:** Changing or deleting a VLAN-VNI map takes effect immediately and a saved map survives reload.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------+
 | PTF eth3 = ul_port  (sends/receives) |                    | DUT               |
 |   no IP   MAC 42:a6:b7:96:40:03      |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)          |
 |   (172.16.1.2 is NOT on the PTF)     |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                        |
 |                                      |                    | Loopback1  11.11.11.11/32  (tunnel vtep1)      |
 | Emulated VTEP (outer src IP only):   |                    | Static routes via 172.16.1.2 (Ethernet3):      |
 |   R1 12.12.12.12  host H2 21.1.0.11  |  --- (1) --->      |   12.12.12.12/32   13.13.13.13/32              |
 +--------------------------------------+                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03 |
                                                             |                                                |
                                                             | Step 1: Vlan100 <-> VNI 10000 becomes 10001    |
                                                             | Step 2: Vlan200 <-> VNI 20000 removed          |
                                                             | Step 3: config save + config reload            |
                                                             |   (only Vlan100 <-> 10001 remains)             |
                                                             |                                                |                    +-----------------------------------+
                                                             | Ethernet1  no IP, untagged in Vlan100          |  --- (1) --->      | PTF eth1 = acc1_port  (no IP)     |
                                                             |   (1) decapsulated frame leaves here           |                    |   MAC 42:a6:b7:96:40:01           |
                                                             |                                                |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                             |                                                |                    |   receives (1) only for VNI 10001 |
                                                             +------------------------------------------------+                    +-----------------------------------+

 Packet (1) is sent twice in step 1 (VNI 10001, then the old VNI 10000) and once more after the reload (VNI 10001).
 172.16.1.2 is only the next hop of the static routes; R1 12.12.12.12 is only an outer source IP written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 11.11.11.11 | UDP 49152 -> 4789 | VNI 10001 or 10000
             inner  00:aa:00:00:01:11 -> 00:aa:00:00:01:10 | IP 21.1.0.11 -> 21.1.0.10
             Result: VNI 10001 -> delivered on acc1_port (also after config save + config reload)   (PASS)
                     VNI 10000 (old, after the remap) -> not delivered anywhere                      (PASS: acc1_port silent)

 Hardware check: ASIC_STATE TUNNEL_MAP_ENTRY count N0 (before) -> N0 (after the remap) -> N0 - 1 (after removing the Vlan200 map)

 What the DUT does with the packet:
   (1) dst IP 11.11.11.11 = own Loopback1, UDP 4789, VNI 10001 -> map vtep1 Vlan100 <-> 10001 -> bridged to Ethernet1
       VNI 10000 no longer has a map -> no VLAN is selected -> dropped
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, delivery port), `Ethernet3` (underlay to the PTF). Configuration A is steps 1-3; case 6 then changes and removes VLAN-VNI maps, saves and reloads the configuration.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs (172.16.1.2 is only a next-hop address; the PTF has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Case-specific preparation (before the test) - the test overwrites `config_db.json` with `config save`, so keep a backup:

```text
sudo cp /etc/sonic/config_db.json /etc/sonic/config_db.json.orig
```

**CLI:**

```text
# Setup: Configuration A (leaf, no BGP)
sudo cp /etc/sonic/config_db.json /etc/sonic/config_db.json.orig
sudo config vxlan map del vtep1 100 10000 ; sudo config vxlan map add vtep1 100 10001
sudo config vxlan map del vtep1 200 20000
redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY*" | wc -l
sudo config save -y ; sudo config reload -y
sudo cp /etc/sonic/config_db.json.orig /etc/sonic/config_db.json ; sudo config reload -y
```

- Test steps
  1. Apply Configuration A and back up `config_db.json`; record the TUNNEL_MAP_ENTRY count N0.
  2. Remap Vlan100 from VNI 10000 to 10001; VNI 10001 must be delivered on `acc1_port`, VNI 10000 must not.
  3. Delete the Vlan200 map; the TUNNEL_MAP_ENTRY count must be N0 - 1.
  4. `config save -y` and `config reload -y`; VNI 10001 must be delivered again.
  5. Restore the backup and reload.

- Pass/Fail Criteria
  - The test passes if:
    - The new VNI is delivered, the old VNI is dropped, the hardware count drops by one and the map survives reload.
  - The test fails if:
    - The old VNI is still delivered, the count is unchanged or the map is lost after reload.

**Automation:** `TestVxlanStaticDataplane::test_map_lifecycle_and_persistence`

---

### Group E - EVPN L2VNI control plane (DUT = leaf, PTF = EVPN peer)

The DUT is a leaf with Configuration A and B; the PTF is the EVPN peer.

#### Test Case # 7 (TC-07): EVPN session negotiates l2vpn evpn

**Objective:** The iBGP session to 2.2.2.2 is established with the l2vpn evpn address family and advertises every mapped VNI.

**Diagram:**

```text
 +----------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)      |                    | DUT                         |
 |   MAC 42:a6:b7:96:40:03          |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)  |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF) |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                  |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                  |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                  |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                  |                    |                                                       |
 | EVPN peer 2.2.2.2         |  <== BGP (1) ==>   | BGP neighbor 2.2.2.2 (iBGP, l2vpn evpn)               |
 |   BGP TCP 179, timers 3/9        |                    |   update-source 11.11.11.11, timers 3 9               |
 +----------------------------------+                    | VNI 10000 <-> Vlan100   [present]                     |
                                                         | VNI 20000 <-> Vlan200   [present]                     |
                                                         |                                                       |                    +-----------------------------------+
                                                         | Ethernet1  no IP, untagged in Vlan100                 |                    | PTF eth1 = acc1_port  (no IP)     |
                                                         |   idle (no host traffic)                              |                    |   MAC 42:a6:b7:96:40:01           |
                                                         |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                         |                                                       |                    |   idle                            |
                                                         |                                                       |                    +-----------------------------------+
                                                         |                                                       |                    +-----------------------------------+
                                                         | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                         |   idle (no host traffic)                              |                    |   MAC 42:a6:b7:96:40:02           |
                                                         |                                                       |                    |   no host on this port            |
                                                         |                                                       |                    |   idle                            |
                                                         +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 BGP session (1)  TCP 179: DUT 11.11.11.11 (Loopback1) <-> PTF 2.2.2.2 (lo), carried inside the Ethernet3 cable
                  eth 42:a6:b7:96:40:03 <-> 54:bf:55:77:46:00 | IP 11.11.11.11 <-> 2.2.2.2 | TCP 179 | timers 3 / 9
                  Result: Established, address family l2VpnEvpn negotiated, Local host 11.11.11.11,
                          VNIs 10000 and 20000 known (type L2), advertise-all-vni enabled

 No host traffic is sent: acc1_port and acc2_port stay idle.

 What the DUT does:
   (1) neighbor 2.2.2.2 is reached through the static route 2.2.2.2/32 via 172.16.1.2 (Ethernet3) -> dst MAC 42:a6:b7:96:40:03
       -> the session is opened from Loopback1 (update-source 11.11.11.11); iBGP ASN 65100 on both sides
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet3` (underlay and BGP transport); `Ethernet1` and `Ethernet2` stay idle. Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; case 7 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
sudo vtysh -c 'show bgp l2vpn evpn summary'
sudo vtysh -c 'show bgp neighbors 2.2.2.2 json'     # l2VpnEvpn, Local host 11.11.11.11
sudo vtysh -c 'show bgp l2vpn evpn vni'              # 10000 and 20000
sudo vtysh -c 'show running-config' | grep advertise-all-vni
```

- Test steps
  1. Apply Configuration A and B; start the PTF EVPN peer.
  2. Wait up to 60 s for the session with 2.2.2.2 to reach `Established`.
  3. Read `show bgp neighbors 2.2.2.2 json`: the l2VpnEvpn address family is negotiated and the local host is 11.11.11.11.
  4. Read `show bgp l2vpn evpn vni`: VNI 10000 and 20000 are listed and `advertise-all-vni` is configured.

- Pass/Fail Criteria
  - The test passes if:
    - Session is Established within 60 s with l2vpn evpn negotiated and both VNIs present.
  - The test fails if:
    - The session does not establish, l2vpn evpn is not negotiated or a VNI is missing.

**Automation:** `TestEvpnVxlanLeaf::test_session_negotiates_evpn`

---

#### Test Case # 8 (TC-08): DUT advertises one Type-3 route per mapped VNI

**Objective:** The DUT originates an inclusive multicast (Type-3) route for each mapped VNI and withdraws it with the map.

**Diagram:**

```text
 +----------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)      |                    | DUT                          |
 |   MAC 42:a6:b7:96:40:03          |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)  |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF) |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                  |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                  |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                  |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                  |                    |                                                       |
 |                                  |                    | BGP neighbor 2.2.2.2 (iBGP, l2vpn evpn)               |
 |                                  |                    |   update-source 11.11.11.11, timers 3 9               |
 | EVPN peer 2.2.2.2         |  <--- (1a) ---     | Type-3 for VNI 10000 and VNI 20000                    |
 |   evpn_received(3)               |  <--- (1b) ---     |   PMSI tunnel type 6 (ingress replication)            |
 +----------------------------------+                    | VNI 10000 <-> Vlan100   [present]                     |
                                                         | VNI 20000 <-> Vlan200   [present]                     |
                                                         |                                                       |                    +-----------------------------------+
                                                         | Ethernet1  no IP, untagged in Vlan100                 |                    | PTF eth1 = acc1_port  (no IP)     |
                                                         |   idle                                                |                    |   MAC 42:a6:b7:96:40:01           |
                                                         |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                         |                                                       |                    |   idle                            |
                                                         |                                                       |                    +-----------------------------------+
                                                         |                                                       |                    +-----------------------------------+
                                                         | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                         |   step 2: map for VNI 20000 removed                   |                    |   MAC 42:a6:b7:96:40:02           |
                                                         |   (Vlan200 stays, map re-added in step 3)             |                    |   no host on this port            |
                                                         |                                                       |                    |   idle                            |
                                                         +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Route (1a)  Type-3 (inclusive multicast), VNI 10000: originator and next hop 11.11.11.11, RT 64512:1111, PMSI tunnel type 6, tunnel endpoint 11.11.11.11, label 10000
 Route (1b)  Type-3, VNI 20000: same attributes, label 20000
 Step 2      `config vxlan map del vtep1 200 20000` -> the Type-3 for VNI 20000 is withdrawn (VNI 10000 stays)
 Step 3      `config vxlan map add vtep1 200 20000` -> the Type-3 for VNI 20000 is announced again

 What the DUT does:
   (1) FRR advertises one Type-3 route per VNI it learned from the VXLAN configuration; the route carries the VNI as MPLS label and the DUT as tunnel endpoint
   (2) removing a VLAN-VNI map removes the VNI from FRR, so its Type-3 route is withdrawn
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet3` (BGP transport); `Ethernet1` and `Ethernet2` carry no traffic. Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; step 2 and step 3 of the test change the VLAN-VNI map of `Vlan200`.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
# PTF helper (evpn_utils.py): evpn_received(3)
sudo config vxlan map del vtep1 200 20000      # withdraws the VNI 20000 route
sudo config vxlan map add vtep1 200 20000      # announces it again
```

- Test steps
  1. Apply Configuration A and B and bring the session up.
  2. Read the routes received by the PTF peer: exactly two Type-3 routes (VNI 10000 and 20000) with originator and next hop 11.11.11.11, RT 64512:1111, PMSI type 6, label equal to the VNI.
  3. Delete the Vlan200 map; the VNI 20000 route is withdrawn.
  4. Add the map again; the route is announced again.

- Pass/Fail Criteria
  - The test passes if:
    - One Type-3 route per mapped VNI with correct attributes; withdraw and re-announce follow the map.
  - The test fails if:
    - A route is missing, duplicated or has wrong attributes, or is not withdrawn with its map.

**Automation:** `TestEvpnVxlanLeaf::test_type3_per_vni`

---

#### Test Case # 9 (TC-09): Cold-start ARP is replicated to every Type-3 member

**Objective:** Without Type-2 routes a broadcast is replicated to every remote VTEP that announced a Type-3 route for the VNI.

**Diagram:**

```text
 +---------------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)           |                    | DUT                         |
 |   MAC 42:a6:b7:96:40:03               |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)       |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF)      |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                       |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                       |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                       |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                       |                    |                                                       |
 |                                       |                    | VNI 10000 <-> Vlan100   [present]                     |
 | Emulated VTEPs (outer dst only):      |                    | VNI 20000 <-> Vlan200   [present]                     |
 |   R1 12.12.12.12  (Type-3, VNI 10000) |  <--- (2) ---      | Flood list VNI 10000 (from Type-3):                   |
 |   R2 13.13.13.13  (Type-3, VNI 10000) |  <--- (3) ---      |   12.12.12.12 and 13.13.13.13                         |
 +---------------------------------------+                    |                                                       |                    +-----------------------------------+
                                                              | Ethernet1  no IP, untagged in Vlan100                 |  <--- (1) ---      | PTF eth1 = acc1_port  (no IP)     |
                                                              |   (1) H1 ARP request arrives here                     |                    |   MAC 42:a6:b7:96:40:01           |
                                                              |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                              |                                                       |                    |   sends (1)                       |
                                                              |                                                       |                    +-----------------------------------+
                                                              |                                                       |                    +-----------------------------------+
                                                              | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                              |   idle                                                |                    |   MAC 42:a6:b7:96:40:02           |
                                                              |                                                       |                    |   no host on this port            |
                                                              |                                                       |                    |   idle                            |
                                                              +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  sent by the PTF on acc1_port, untagged: eth 00:aa:00:00:01:10 -> ff:ff:ff:ff:ff:ff | ARP request 21.1.0.10 asks 21.1.0.11
 Packet (2)  to R1: eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 11.11.11.11 -> 12.12.12.12 | UDP 4789 | VNI 10000 (00 27 10) | inner = packet (1)
 Packet (3)  to R2: identical, outer IP 11.11.11.11 -> 13.13.13.13
 After evpn_withdraw(3, "13.13.13.13", 10000) only packet (2) is sent; nothing is sent on acc2_port.

 What the DUT does with the packet:
   (1) broadcast MAC in Vlan100 -> flood to the local ports and to every remote VTEP in the VNI 10000 flood list (ingress replication)
   (2)(3) one encapsulated copy per remote VTEP, outer source 11.11.11.11, route 12.12.12.12/32 and 13.13.13.13/32 via 172.16.1.2 (Ethernet3)
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (underlay). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; case 9 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
# PTF helper: evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 10000)
show vxlan remotevtep
sudo vtysh -c 'show evpn vni 10000'
# PTF helper: evpn_withdraw(3, "13.13.13.13", 10000)
```

- Test steps
  1. Apply Configuration A and B; announce Type-3 routes for 12.12.12.12 and 13.13.13.13 (VNI 10000).
  2. Wait until `show vxlan remotevtep` lists both VTEPs.
  3. Send a broadcast ARP request from H1 on `acc1_port`; two VXLAN copies (VNI 10000) leave `ul_port`, one to each VTEP.
  4. Withdraw the Type-3 route of 13.13.13.13 and resend; only one copy (to 12.12.12.12) is sent.

- Pass/Fail Criteria
  - The test passes if:
    - One copy per announced VTEP; a withdrawn VTEP no longer receives a copy.
  - The test fails if:
    - A VTEP without a Type-3 route receives a copy, or a member is skipped.

**Automation:** `TestEvpnVxlanLeaf::test_cold_start_arp_replication`

---

#### Test Case # 10 (TC-10): Type-2 route turns flooding into single-copy unicast

**Objective:** A MAC (or MAC+IP) learned from a Type-2 route is forwarded as one unicast VXLAN packet instead of being flooded.

**Diagram:**

```text
 +-------------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)         |                    | DUT                          |
 |   MAC 42:a6:b7:96:40:03             |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)     |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF)    |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                     |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                     |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                     |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                     |                    |                                                       |
 |                                     |                    | VNI 10000 <-> Vlan100   [present]                     |
 | Emulated VTEPs (outer dst only):    |                    | VNI 20000 <-> Vlan200   [present]                     |
 |   R1 12.12.12.12  host H2 21.1.0.11 |  <--- (2) ---      | Flood list: R1 and R2 (Type-3)                        |
 |   R2 13.13.13.13                    |  <--- (3) ---      | Type-2: H2 00:aa:00:00:01:11 -> R1                    |
 +-------------------------------------+                    |   (only during step 2)                                |
                                                            |                                                       |                    +-----------------------------------+
                                                            | Ethernet1  no IP, untagged in Vlan100                 |  <--- (1) ---      | PTF eth1 = acc1_port  (no IP)     |
                                                            |   (1) unicast H1 -> H2 arrives here                   |                    |   MAC 42:a6:b7:96:40:01           |
                                                            |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                            |                                                       |                    |   sends (1)                       |
                                                            |                                                       |                    +-----------------------------------+
                                                            |                                                       |                    +-----------------------------------+
                                                            | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                            |   idle                                                |                    |   MAC 42:a6:b7:96:40:02           |
                                                            |                                                       |                    |   no host on this port            |
                                                            |                                                       |                    |   idle                            |
                                                            +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  sent by the PTF on acc1_port, untagged: eth 00:aa:00:00:01:10 -> 00:aa:00:00:01:11 | IP 21.1.0.10 -> 21.1.0.11 | UDP
 Packet (2)  to R1: eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 11.11.11.11 -> 12.12.12.12 | UDP 4789 | VNI 10000 | inner = packet (1)
 Packet (3)  to R2: identical, outer IP 11.11.11.11 -> 13.13.13.13

 Before the Type-2 route:   H2 is unknown -> (1) is flooded -> copies (2) and (3)
 With the Type-2 route:     H2 is known behind R1 -> ONE copy (2), nothing for R2 (3)     (MAC only, then MAC+IP)
 After the withdrawal:      H2 is unknown again -> flooded to R1 and R2 again

 What the DUT does with the packet:
   (1) dst MAC 00:aa:00:00:01:11 unknown -> flood list (Type-3 routes of R1 and R2); known via Type-2 from 12.12.12.12 -> remote FDB entry, VNI 10000, one VXLAN copy
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (underlay). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; case 10 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
# PTF helper: evpn_announce(3, ...) for both VTEPs
# PTF helper: evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:11")            # MAC only
# PTF helper: evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:11", "21.1.0.11") # MAC+IP
sudo vtysh -c 'show evpn mac vni 10000'
show vxlan remotevtep
```

- Test steps
  1. Apply Configuration A and B; announce Type-3 routes for 12.12.12.12 and 13.13.13.13.
  2. Announce a Type-2 MAC route for H2 behind 12.12.12.12; send a frame from H1 to H2: exactly one copy goes to 12.12.12.12 and none to 13.13.13.13.
  3. Replace it by a MAC+IP route; the result is the same.
  4. Withdraw the Type-2 route; the frame is flooded again to both VTEPs.

- Pass/Fail Criteria
  - The test passes if:
    - Single copy to the owning VTEP with a Type-2 route; flooding returns after the withdrawal.
  - The test fails if:
    - The frame is flooded while the Type-2 route exists, or goes to the wrong VTEP.

**Automation:** `TestEvpnVxlanLeaf::test_type2_unicast`

---

#### Test Case # 11 (TC-11): BUM traffic stays inside its VLAN

**Objective:** Broadcast traffic is replicated only to the VTEPs of the same VNI.

**Diagram:**

```text
 +----------------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)            |                    | DUT                          |
 |   MAC 42:a6:b7:96:40:03                |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)        |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF)       |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                        |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                        |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                        |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                        |                    |                                                       |
 |                                        |                    | VNI 10000 <-> Vlan100   [present]                     |
 | Emulated VTEPs (outer dst only):       |                    | VNI 20000 <-> Vlan200   [present]                     |
 |   R1 12.12.12.12  Type-3 for VNI 10000 |  <--- (1b) ---     | Flood list VNI 10000: R1 only                         |
 |   R2 13.13.13.13  Type-3 for VNI 20000 |  <--- (2b) ---     | Flood list VNI 20000: R2 only                         |
 +----------------------------------------+                    |                                                       |                    +-----------------------------------+
                                                               | Ethernet1  no IP, untagged in Vlan100                 |  <--- (1a) ---     | PTF eth1 = acc1_port  (no IP)     |
                                                               |   (1a) ARP in Vlan100 arrives here                    |                    |   MAC 42:a6:b7:96:40:01           |
                                                               |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                               |                                                       |                    |   sends (1a)                      |
                                                               |                                                       |                    +-----------------------------------+
                                                               |                                                       |                    +-----------------------------------+
                                                               | Ethernet2  no IP, untagged in Vlan200                 |  <--- (2a) ---     | PTF eth2 = acc2_port  (no IP)     |
                                                               |   (2a) ARP in Vlan200 arrives here                    |                    |   MAC 42:a6:b7:96:40:02           |
                                                               |                                                       |                    |   H4 21.1.1.20  00:aa:00:00:02:20 |
                                                               |                                                       |                    |   sends (2a)                      |
                                                               +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1a)  sent on acc1_port: eth 00:aa:00:00:01:10 -> ff:ff:ff:ff:ff:ff | ARP request 21.1.0.10 asks 21.1.0.11
 Packet (1b)  to R1: outer 11.11.11.11 -> 12.12.12.12 | UDP 4789 | VNI 10000 | inner = (1a); nothing on acc2_port, nothing to R2
 Packet (2a)  sent on acc2_port: eth 00:aa:00:00:02:20 -> ff:ff:ff:ff:ff:ff | ARP request 21.1.1.20 asks 21.1.1.10
 Packet (2b)  to R2: outer 11.11.11.11 -> 13.13.13.13 | UDP 4789 | VNI 20000 | inner = (2a); nothing on acc1_port, nothing to R1

 What the DUT does with the packet:
   (1a) Vlan100 flood list = {R1} -> one VXLAN copy with VNI 10000      (2a) Vlan200 flood list = {R2} -> one VXLAN copy with VNI 20000
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender in Vlan100), `Ethernet2` (H4, sender in Vlan200), `Ethernet3` (underlay). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; case 11 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
# PTF helper: evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 20000)
show vxlan remotevtep
show vxlan vlanvnimap
```

- Test steps
  1. Apply Configuration A and B; announce the two Type-3 routes above.
  2. Send a broadcast on `acc1_port`: one VNI 10000 copy to 12.12.12.12 and no copy for VNI 20000.
  3. Send a broadcast on `acc2_port`: one VNI 20000 copy to 13.13.13.13 and no copy for VNI 10000.

- Pass/Fail Criteria
  - The test passes if:
    - Each broadcast produces copies only for its own VNI and VTEP.
  - The test fails if:
    - Any copy crosses into the other VNI.

**Automation:** `TestEvpnVxlanLeaf::test_bum_vlan_isolation`

---

#### Test Case # 12 (TC-12): DUT advertises locally learned MACs as Type-2 routes

**Objective:** A MAC learned on an access port is advertised as a Type-2 MAC route, and as MAC+IP when an ARP entry exists.

**Diagram:**

```text
 +----------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)      |                    | DUT                      |
 |   MAC 42:a6:b7:96:40:03          |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)  |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF) |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                  |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                  |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                  |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                  |                    |                                                       |
 |                                  |                    | VNI 10000 <-> Vlan100   [present]                     |
 |                                  |                    | VNI 20000 <-> Vlan200   [present]                     |
 | EVPN peer 2.2.2.2         |  <--- (2) ---      | FDB (step 1): H1 00:aa:00:00:01:10                    |
 |   evpn_received(2, 10000)        |  <--- (4) ---      |   learned on Ethernet1, Vlan100                       |
 +----------------------------------+                    | Step 2: Vlan100 21.1.0.1/24 added                     |
                                                         |   DUT learns H1 IP 21.1.0.10 (ARP)                    |
                                                         |                                                       |                    +-----------------------------------+
                                                         | Ethernet1  no IP, untagged in Vlan100                 |  <--- (1) ---      | PTF eth1 = acc1_port  (no IP)     |
                                                         |   (1) H1 frame arrives here                           |                    |   MAC 42:a6:b7:96:40:01           |
                                                         |   (3) ARP for 21.1.0.1 arrives here                   |  <--- (3) ---      |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                         |                                                       |                    |   sends (1) and (3)               |
                                                         |                                                       |                    +-----------------------------------+
                                                         |                                                       |                    +-----------------------------------+
                                                         | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                         |   idle                                                |                    |   MAC 42:a6:b7:96:40:02           |
                                                         |                                                       |                    |   no host on this port            |
                                                         |                                                       |                    |   idle                            |
                                                         +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  sent on acc1_port: eth 00:aa:00:00:01:10 -> 00:aa:00:00:01:11 | IP 21.1.0.10 -> 21.1.0.11 | UDP   (the DUT learns the MAC)
 Route (2)   Type-2, MAC 00:aa:00:00:01:10, no IP: label 10000, next hop 11.11.11.11, RT 64512:1111
 Packet (3)  sent on acc1_port (step 2): eth 00:aa:00:00:01:10 -> ff:ff:ff:ff:ff:ff | ARP request 21.1.0.10 asks 21.1.0.1
 Route (4)   Type-2, MAC 00:aa:00:00:01:10 + IP 21.1.0.10: same label, next hop and RT; withdrawn when Vlan100 21.1.0.1/24 is removed (step 3)
 No Type-2 route for VNI 20000 (Vlan200 has no active host).

 What the DUT does:
   (1) source MAC learned on Ethernet1 in Vlan100 -> FRR advertises it as a Type-2 route with the VNI as label
   (3) with an SVI address the DUT answers/learns the ARP and records the host IP -> the route gets the IP
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (BGP transport). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; step 2 of the test temporarily gives `Vlan100` the address `21.1.0.1/24` and step 3 removes it again.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
sonic-clear fdb all
show mac
sudo config interface ip add Vlan100 21.1.0.1/24
show arp
sudo config interface ip remove Vlan100 21.1.0.1/24
# PTF helper: evpn_received(2, vni=10000)
```

- Test steps
  1. Apply Configuration A and B; clear the FDB and the received-route log.
  2. Send a frame from H1 on `acc1_port`; the peer receives a Type-2 MAC route (label 10000, next hop 11.11.11.11, RT 64512:1111).
  3. Add Vlan100 21.1.0.1/24 and let H1 answer an ARP request; a MAC+IP route for 21.1.0.10 is received.
  4. Remove the Vlan100 address; the MAC+IP route is withdrawn and the MAC route stays.
  5. No route is advertised for VNI 20000 while Vlan200 has no learned MAC.

- Pass/Fail Criteria
  - The test passes if:
    - The Type-2 routes appear with correct attributes and the MAC+IP route is withdrawn with the address.
  - The test fails if:
    - No route is advertised, attributes are wrong or the MAC+IP route is not withdrawn.

**Automation:** `TestEvpnVxlanLeaf::test_type2_local_learning`

---

#### Test Case # 13 (TC-13): MAC clear and aging withdraw the Type-2 route

**Objective:** Removing a learned MAC, by clear or by aging, withdraws its Type-2 route.

**Diagram:**

```text
 +-------------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)         |                    | DUT                          |
 |   MAC 42:a6:b7:96:40:03             |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)     |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF)    |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                     |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                     |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                     |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                     |                    |                                                       |
 |                                     |                    | VNI 10000 <-> Vlan100   [present]                     |
 |                                     |                    | VNI 20000 <-> Vlan200   [present]                     |
 | EVPN peer 2.2.2.2            |  <--- (2) ---      | FDB: H1 00:aa:00:00:01:10                             |
 |   announce / withdraw of the Type-2 |  <--- (3) ---      |   learned on Ethernet1, Vlan100                       |
 +-------------------------------------+                    | sonic-clear fdb all -> MAC removed                    |
                                                            | aging_time 10 -> MAC ages out                         |
                                                            |                                                       |                    +-----------------------------------+
                                                            | Ethernet1  no IP, untagged in Vlan100                 |  <--- (1) ---      | PTF eth1 = acc1_port  (no IP)     |
                                                            |   (1) H1 frame arrives here                           |                    |   MAC 42:a6:b7:96:40:01           |
                                                            |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                            |                                                       |                    |   sends (1)                       |
                                                            |                                                       |                    +-----------------------------------+
                                                            |                                                       |                    +-----------------------------------+
                                                            | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                            |   idle                                                |                    |   MAC 42:a6:b7:96:40:02           |
                                                            |                                                       |                    |   no host on this port            |
                                                            |                                                       |                    |   idle                            |
                                                            +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  sent on acc1_port: eth 00:aa:00:00:01:10 -> 00:aa:00:00:01:11 | IP 21.1.0.10 -> 21.1.0.11 | UDP   (the DUT learns the MAC)
 Route (2)   Type-2 for MAC 00:aa:00:00:01:10: VNI 10000, next hop 11.11.11.11, RT 64512:1111   (announced after the MAC is learned)
 Route (3)   withdrawal of that route after `sonic-clear fdb all`, and again after the MAC ages out (it is relearned in between)

 What the DUT does:
   (1) MAC learned -> Type-2 announced;  FDB entry removed (clear or aging) -> FRR withdraws the Type-2 route
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (BGP transport). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; the test sets the MAC aging time to `10` seconds and restores `600`.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
sudo config mac aging_time 10
sonic-clear fdb all
show mac
sudo config mac aging_time 600
# PTF helper: evpn_received(2, vni=10000)
```

- Test steps
  1. Apply Configuration A and B; set `mac aging_time` to 10 s.
  2. Send a frame from H1; the Type-2 route is announced.
  3. `sonic-clear fdb all`; the route is withdrawn.
  4. Send the frame again (route announced), stop traffic and wait; the route is withdrawn once the MAC ages out (limit 60 s).
  5. Restore aging_time 600.

- Pass/Fail Criteria
  - The test passes if:
    - Each removal causes a withdrawal and each relearn causes a new announcement.
  - The test fails if:
    - The route remains after the MAC is gone.

**Automation:** `TestEvpnVxlanLeaf::test_type2_withdraw_on_clear_and_aging`

---

#### Test Case # 14 (TC-14): Only routes with the configured route target are installed

**Objective:** Routes whose route target does not match the VNI import RT are ignored.

**Diagram:**

```text
 +-----------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)       |                    | DUT                        |
 |   MAC 42:a6:b7:96:40:03           |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)   |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF)  |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                   |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                   |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                   |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                   |                    |                                                       |
 |                                   |                    | VNI 10000 <-> Vlan100   [present]                     |
 |                                   |                    | VNI 20000 <-> Vlan200   [present]                     |
 | VTEP 14.14.14.14  (RT 64512:9999) |  --- (1) --->  X   | VNI 10000 imports RT 64512:1111                       |
 |   H3 21.1.1.10  00:aa:00:00:02:10 |                    |   14.14.14.14 / H3: NOT installed                     |
 | VTEP 12.12.12.12  (RT 64512:1111) |  --- (2) --->      |   12.12.12.12 / H2: installed                         |
 |   H2 21.1.0.11  00:aa:00:00:01:11 |  <--- (4b) ---     |                                                       |                    +-----------------------------------+
 +-----------------------------------+                    | Ethernet1  no IP, untagged in Vlan100                 |                    | PTF eth1 = acc1_port  (no IP)     |
                                                          |   (3) frame toward H3 arrives here                    |  <--- (3) ---      |   MAC 42:a6:b7:96:40:01           |
                                                          |   (4) frame toward H2 arrives here                    |  <--- (4a) ---     |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                          |                                                       |                    |   sends (3) and (4)               |
                                                          |                                                       |                    +-----------------------------------+
                                                          |                                                       |                    +-----------------------------------+
                                                          | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                          |   idle                                                |                    |   MAC 42:a6:b7:96:40:02           |
                                                          |                                                       |                    |   no host on this port            |
                                                          |                                                       |                    |   idle                            |
                                                          +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Routes (1)  Type-3 + Type-2 from the EVPN peer: VTEP 14.14.14.14, H3 21.1.1.10 00:aa:00:00:02:10, RT 64512:9999  ->  not imported
 Routes (2)  Type-3 + Type-2: VTEP 12.12.12.12, H2 21.1.0.11 00:aa:00:00:01:11, RT 64512:1111  ->  installed
 Packet (3)  sent on acc1_port toward H3: eth 00:aa:00:00:02:10 <- 00:aa:00:00:01:10 | IP 21.1.0.10 -> 21.1.1.10   Result: no VXLAN frame to 14.14.14.14
 Packet (4a) sent on acc1_port toward H2: eth 00:aa:00:00:01:11 <- 00:aa:00:00:01:10 | IP 21.1.0.10 -> 21.1.0.11
 Packet (4b) to R1: outer 11.11.11.11 -> 12.12.12.12 | UDP 4789 | VNI 10000 (ONE frame)

 What the DUT does:
   routes whose RT is not in the VNI import list are kept in the BGP table only; the VTEP and MAC are not installed, so (3) is not encapsulated toward 14.14.14.14
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (BGP transport). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; case 14 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
# PTF helper: evpn_announce(3, "14.14.14.14", 10000, rt="64512:9999")
# PTF helper: evpn_announce(2, "14.14.14.14", 10000, "00:aa:00:00:02:10", rt="64512:9999")
# PTF helper: evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:11")
show vxlan remotevtep
sudo vtysh -c 'show evpn mac vni 10000'
```

- Test steps
  1. Apply Configuration A and B; announce Type-3 and Type-2 routes from 14.14.14.14 with RT 64512:9999: nothing is installed.
  2. Announce the same kind of routes from 12.12.12.12 with RT 64512:1111: they are installed.
  3. Send a frame to H2: one copy goes to 12.12.12.12 only; a frame to H3 is never sent to 14.14.14.14.

- Pass/Fail Criteria
  - The test passes if:
    - Only the matching-RT VTEP is installed and used.
  - The test fails if:
    - The foreign-RT VTEP appears in the remote VTEP list or receives traffic.

**Automation:** `TestEvpnVxlanLeaf::test_route_target_filter`

---

#### Test Case # 15 (TC-15): Session flap and hold-timer expiry

**Objective:** Remote state is removed when the session drops and is restored when it comes back.

**Diagram:**

```text
 +-------------------------------------+                    +-------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)         |                    | DUT                         |
 |   MAC 42:a6:b7:96:40:03             |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                 |
 |   lo  2.2.2.2/32  (EVPN peer)     |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                               |
 |   (172.16.1.2 is NOT on the PTF)    |                    | Loopback1  11.11.11.11/32  (tunnel vtep1, BGP source) |
 |                                     |                    | Static routes via 172.16.1.2 (Ethernet3):             |
 |                                     |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32          |
 |                                     |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03        |
 |                                     |                    |                                                       |
 |                                     |                    | VNI 10000 <-> Vlan100   [present]                     |
 |                                     |                    | VNI 20000 <-> Vlan200   [present]                     |
 | EVPN peer 2.2.2.2            |  <=== (1) ===>     | Remote state from EVPN:                               |
 |   R1 12.12.12.12  host H2 21.1.0.11 |  <--- (3) ---      |   VTEP 12.12.12.12 (Type-3)                           |
 +-------------------------------------+                    |   MAC 00:aa:00:00:01:11 (Type-2)                      |
                                                            | (1) clear bgp -> state removed                        |
                                                            | (4) SIGSTOP -> hold timer 9 s                         |
                                                            |                                                       |                    +-----------------------------------+
                                                            | Ethernet1  no IP, untagged in Vlan100                 |  <--- (2) ---      | PTF eth1 = acc1_port  (no IP)     |
                                                            |   (2) frame toward H2 arrives here                    |                    |   MAC 42:a6:b7:96:40:01           |
                                                            |                                                       |                    |   H1 21.1.0.10  00:aa:00:00:01:10 |
                                                            |                                                       |                    |   sends (2)                       |
                                                            |                                                       |                    +-----------------------------------+
                                                            |                                                       |                    +-----------------------------------+
                                                            | Ethernet2  no IP, untagged in Vlan200                 |                    | PTF eth2 = acc2_port  (no IP)     |
                                                            |   idle                                                |                    |   MAC 42:a6:b7:96:40:02           |
                                                            |                                                       |                    |   no host on this port            |
                                                            |                                                       |                    |   idle                            |
                                                            +-------------------------------------------------------+                    +-----------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 R1 12.12.12.12 and R2 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Session (1)  `clear bgp l2vpn evpn 2.2.2.2`: remote VTEP 12.12.12.12 and the MAC of H2 are removed within 15 s
 Packet (2)   sent on acc1_port while the session is down: eth 00:aa:00:00:01:10 -> 00:aa:00:00:01:11 | IP 21.1.0.10 -> 21.1.0.11   Result: no VXLAN frame on ul_port
 Routes (3)   session back: the PTF routes return, the DUT sends Type-3 (VNI 10000, 20000) and the Type-2 route of H1
 Step 4       `mute` of the EVPN peer: no keepalives, the session drops within the hold time 9 s (+6 s margin); `mute off` lets it come back

 What the DUT does:
   (1) session lost -> every EVPN route learned from 2.2.2.2 is removed (no flood list, no remote MAC) -> (2) cannot be encapsulated
   (3) session re-established -> the DUT re-sends its own routes and installs the PTF routes again
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Ports used: `Ethernet1` (H1, sender), `Ethernet3` (BGP transport). Configurations A (steps 1-3) and B (step 4) plus the PTF configuration; step 4 mutes and unmutes the EVPN peer keepalives on the PTF.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, loopback and static routes to the PTF-side VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 11.11.11.11/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports and the VXLAN tunnel with both VNI maps:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 11.11.11.11
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - EVPN control plane on the existing bgpd instance (configuration B; the IPv4/IPv6 BGP configuration is not changed):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 11.11.11.11' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback, and the static neighbor and onlink route are how the PTF reaches the DUT loopback without an address on eth3; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 11.11.11.11/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A + B (leaf, EVPN session to PTF peer 2.2.2.2)
# PTF helper: evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:11")
sudo vtysh -c 'clear bgp l2vpn evpn 2.2.2.2'
sudo vtysh -c 'show bgp l2vpn evpn summary'
show vxlan remotevtep
# PTF helper: evpn_peer_mute(True) ... evpn_peer_mute(False)
```

- Test steps
  1. Apply Configuration A and B; install the routes of 12.12.12.12.
  2. `clear bgp l2vpn evpn 2.2.2.2`; within 15 s `show vxlan remotevtep` is empty and a frame to H2 produces no VXLAN frame.
  3. The session re-establishes; the peer sends its routes again and the DUT sends Type-3 x2 and Type-2 H1.
  4. Mute the peer (no keepalives); the session goes down within 9 + 6 s; unmute and the session recovers.

- Pass/Fail Criteria
  - The test passes if:
    - State is removed on session loss and fully restored after recovery.
  - The test fails if:
    - Stale remote state forwards traffic, or the DUT does not re-advertise after recovery.

**Automation:** `TestEvpnVxlanLeaf::test_session_flap_and_hold_timer`

---

### Group G - Central gateway (CRB) routed path (DUT = gateway VTEP with anycast gateway)

The DUT is a gateway VTEP 1.1.1.1 with Configuration A, B and C.

#### Test Case # 16 (TC-16): Anycast gateway answers ARP received over VXLAN

**Objective:** The DUT answers an ARP request for the anycast VIP with the SAG MAC, and ignores other addresses.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)          |                    | DUT  (gateway VTEP)         |
 |   MAC 42:a6:b7:96:40:03              |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                |
 |   lo  2.2.2.2/32  (EVPN peer)      |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                              |
 |   (172.16.1.2 is NOT on the PTF)     |                    | Loopback1  1.1.1.1/32  (tunnel vtep1, BGP source)    |
 |                                      |                    | Static routes via 172.16.1.2 (Ethernet3):            |
 |                                      |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32         |
 |                                      |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03       |
 |                                      |                    |                                                      |
 |                                      |                    | VNI 10000 <-> Vlan100   [present]                    |
 | Leaf1 12.12.12.12  host H1 21.1.0.10 |                    | VNI 20000 <-> Vlan200   [present]                    |
 |   (1) ARP request for the VIP        |  --- (1) --->      | Vlan100 21.1.0.254/24  anycast MAC 02:00:00:00:00:01 |
 |   (2) ARP reply from the SAG MAC     |  <--- (2) ---      | Vlan200 21.1.1.254/24  anycast MAC 02:00:00:00:00:01 |
 |   (3) ARP for 21.1.0.77: no reply    |  --- (3) ---> X    | Remote hosts (Type-2 from the PTF):                  |
 +--------------------------------------+                    |   H1 21.1.0.10 behind 12.12.12.12 (VNI 10000)        |
                                                             |   H3 21.1.1.10 behind 13.13.13.13 (VNI 20000)        |
                                                             |                                                      |
                                                             | Ethernet1  Vlan100 member, idle                      |
                                                             | Ethernet2  Vlan200 member, idle                      |
                                                             +------------------------------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 Leaf1 12.12.12.12 and Leaf3 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 1.1.1.1 | UDP 4789 | VNI 10000 (00 27 10)
             inner  00:aa:00:00:01:10 -> ff:ff:ff:ff:ff:ff | ARP request: who has 21.1.0.254, tell 21.1.0.10
 Packet (2)  eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 1.1.1.1 -> 12.12.12.12 | UDP 4789 | VNI 10000
             inner  02:00:00:00:00:01 -> 00:aa:00:00:01:10 | ARP reply: 21.1.0.254 is at 02:00:00:00:00:01
 Packet (3)  as (1) but the ARP target is 21.1.0.77 (not a gateway address)   Result: no reply (PASS: nothing on ul_port)

 What the DUT does with the packet:
   (1) dst IP 1.1.1.1 = own Loopback1, UDP 4789, VNI 10000 -> Vlan100 -> ARP request for the SVI address 21.1.0.254 -> the DUT answers with the anycast MAC
   (2) reply encapsulated to the VTEP that sent the request: outer 1.1.1.1 -> 12.12.12.12 via 172.16.1.2 (Ethernet3)
   (3) 21.1.0.77 is not a DUT address -> no reply
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Port used: `Ethernet3` (underlay to the PTF); `Ethernet1` and `Ethernet2` stay idle. Configurations A (steps 1-3), C (step 4) and B (step 5) plus the PTF configuration; the common setup announces the remote routes. Case 16 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, gateway loopback and static routes to the leaf VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 1.1.1.1/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports (kept so the VLANs stay up) and the VXLAN tunnel with both VNI maps, sourced from the gateway loopback:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 1.1.1.1
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - anycast gateway (configuration C):

```text
sudo config static-anycast-gateway mac_address add 02:00:00:00:00:01
sudo config interface ip add Vlan100 21.1.0.254/24
sudo config interface ip add Vlan200 21.1.1.254/24
sudo config vlan static-anycast-gateway enable 100
sudo config vlan static-anycast-gateway enable 200
```

Step 5 - EVPN control plane on the existing bgpd instance (configuration B with the gateway address as source):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 1.1.1.1' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT, 1.1.1.1, connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 1.1.1.1/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A (VTEP 1.1.1.1) + B + C (anycast gateway) + common routes below
# PTF helpers (common to cases 16-20)
evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 20000)
evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:10", "21.1.0.10")
evpn_announce(2, "13.13.13.13", 20000, "00:aa:00:00:02:10", "21.1.1.10")
show vxlan remotevtep
sudo vtysh -c 'show evpn vni 10000'
show ip interfaces | grep Vlan100
```

- Test steps
  1. Apply Configuration A (1.1.1.1), B and C; announce the common routes and wait for `show vxlan remotevtep` to list both VTEPs.
  2. Send the ARP request for 21.1.0.254 as Leaf1 (VNI 10000, outer 12.12.12.12 -> 1.1.1.1); capture on `ul_port`.
  3. Send an ARP request for 21.1.0.77 (not a gateway address).

- Pass/Fail Criteria
  - The test passes if:
    - Step 2 returns one VXLAN-encapsulated ARP reply carrying MAC 02:00:00:00:00:01 to 12.12.12.12.
    - Step 3 gets no reply.
  - The test fails if:
    - No reply to the VIP, the wrong MAC, or a reply for 21.1.0.77.

**Automation:** `TestEvpnVxlanGateway::test_anycast_gateway_arp_reply`

---

#### Test Case # 17 (TC-17): Inter-VNI routing from VNI 10000 to VNI 20000

**Objective:** A packet sent to the gateway MAC is routed from VNI 10000 into VNI 20000.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)          |                    | DUT   (gateway VTEP)         |
 |   MAC 42:a6:b7:96:40:03              |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                |
 |   lo  2.2.2.2/32  (EVPN peer)      |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                              |
 |   (172.16.1.2 is NOT on the PTF)     |                    | Loopback1  1.1.1.1/32  (tunnel vtep1, BGP source)    |
 |                                      |                    | Static routes via 172.16.1.2 (Ethernet3):            |
 |                                      |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32         |
 |                                      |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03       |
 |                                      |                    |                                                      |
 |                                      |                    | VNI 10000 <-> Vlan100   [present]                    |
 | Leaf1 12.12.12.12  host H1 21.1.0.10 |                    | VNI 20000 <-> Vlan200   [present]                    |
 |   (1) routed packet toward H3        |  --- (1) --->      | Vlan100 21.1.0.254/24  anycast MAC 02:00:00:00:00:01 |
 | Leaf3 13.13.13.13  host H3 21.1.1.10 |                    | Vlan200 21.1.1.254/24  anycast MAC 02:00:00:00:00:01 |
 |   (2) routed packet delivered here   |  <--- (2) ---      | Remote hosts (Type-2 from the PTF):                  |
 +--------------------------------------+                    |   H1 21.1.0.10 behind 12.12.12.12 (VNI 10000)        |
                                                             |   H3 21.1.1.10 behind 13.13.13.13 (VNI 20000)        |
                                                             | Route 21.1.1.0/24: connected Vlan200                 |
                                                             |   H3 neighbor learned from Type-2                    |
                                                             |                                                      |
                                                             | Ethernet1  Vlan100 member, idle                      |
                                                             | Ethernet2  Vlan200 member, idle                      |
                                                             +------------------------------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 Leaf1 12.12.12.12 and Leaf3 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 1.1.1.1 | UDP 4789 | VNI 10000 (00 27 10)
             inner  dst MAC 02:00:00:00:00:01 (SAG), src 00:aa:00:00:01:10 | IP 21.1.0.10 -> 21.1.1.10 | TTL 64
 Packet (2)  eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 1.1.1.1 -> 13.13.13.13 | UDP 4789 | VNI 20000 (00 4E 20)
             inner  dst MAC 00:aa:00:00:02:10 (H3), src 02:00:00:00:00:01 (SAG) | IP 21.1.0.10 -> 21.1.1.10 | TTL 63
             Result: nothing is sent back to 12.12.12.12

 What the DUT does with the packet:
   (1) VNI 10000 -> Vlan100; inner dst MAC = SAG, so the DUT routes the packet: dst 21.1.1.10 is in Vlan200 (connected), neighbor from the Type-2 route of H3
   (2) TTL 64 -> 63, new inner MACs, re-encapsulated with VNI 20000 toward 13.13.13.13 via 172.16.1.2 (Ethernet3)
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Port used: `Ethernet3` (underlay to the PTF); `Ethernet1` and `Ethernet2` stay idle. Configurations A (steps 1-3), C (step 4) and B (step 5) plus the PTF configuration; the common setup announces the remote routes. Case 17 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, gateway loopback and static routes to the leaf VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 1.1.1.1/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports (kept so the VLANs stay up) and the VXLAN tunnel with both VNI maps, sourced from the gateway loopback:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 1.1.1.1
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - anycast gateway (configuration C):

```text
sudo config static-anycast-gateway mac_address add 02:00:00:00:00:01
sudo config interface ip add Vlan100 21.1.0.254/24
sudo config interface ip add Vlan200 21.1.1.254/24
sudo config vlan static-anycast-gateway enable 100
sudo config vlan static-anycast-gateway enable 200
```

Step 5 - EVPN control plane on the existing bgpd instance (configuration B with the gateway address as source):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 1.1.1.1' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT, 1.1.1.1, connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 1.1.1.1/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A (VTEP 1.1.1.1) + B + C (anycast gateway) + common routes below
# PTF helpers (common to cases 16-20)
evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 20000)
evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:10", "21.1.0.10")
evpn_announce(2, "13.13.13.13", 20000, "00:aa:00:00:02:10", "21.1.1.10")
show arp | grep 21.1.1.10
show ip route 21.1.1.0/24
```

- Test steps
  1. Apply Configurations A, B, C and the common routes; wait until `show arp` lists 21.1.1.10.
  2. Send packet (1) on `ul_port`.
  3. Capture on `ul_port`.

- Pass/Fail Criteria
  - The test passes if:
    - Exactly one VNI 20000 packet to 13.13.13.13, outer source 1.1.1.1, inner destination H3, inner source the SAG MAC, TTL 63.
    - No packet to 12.12.12.12.
  - The test fails if:
    - TTL is not decremented, the VNI or outer address is wrong, or the packet is bridged or flooded.

**Automation:** `TestEvpnVxlanGateway::test_inter_vni_routing_10000_to_20000`

---

#### Test Case # 18 (TC-18): Reverse routed path from VNI 20000 to VNI 10000

**Objective:** The reverse direction is routed from VNI 20000 into VNI 10000.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)          |                    | DUT   (gateway VTEP)         |
 |   MAC 42:a6:b7:96:40:03              |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                |
 |   lo  2.2.2.2/32  (EVPN peer)      |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                              |
 |   (172.16.1.2 is NOT on the PTF)     |                    | Loopback1  1.1.1.1/32  (tunnel vtep1, BGP source)    |
 |                                      |                    | Static routes via 172.16.1.2 (Ethernet3):            |
 |                                      |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32         |
 |                                      |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03       |
 |                                      |                    |                                                      |
 |                                      |                    | VNI 10000 <-> Vlan100   [present]                    |
 | Leaf3 13.13.13.13  host H3 21.1.1.10 |                    | VNI 20000 <-> Vlan200   [present]                    |
 |   (1) routed packet toward H1        |  --- (1) --->      | Vlan100 21.1.0.254/24  anycast MAC 02:00:00:00:00:01 |
 | Leaf1 12.12.12.12  host H1 21.1.0.10 |                    | Vlan200 21.1.1.254/24  anycast MAC 02:00:00:00:00:01 |
 |   (2) routed packet delivered here   |  <--- (2) ---      | Remote hosts (Type-2 from the PTF):                  |
 +--------------------------------------+                    |   H1 21.1.0.10 behind 12.12.12.12 (VNI 10000)        |
                                                             |   H3 21.1.1.10 behind 13.13.13.13 (VNI 20000)        |
                                                             | Route 21.1.0.0/24: connected Vlan100                 |
                                                             |   H1 neighbor learned from Type-2                    |
                                                             |                                                      |
                                                             | Ethernet1  Vlan100 member, idle                      |
                                                             | Ethernet2  Vlan200 member, idle                      |
                                                             +------------------------------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 Leaf1 12.12.12.12 and Leaf3 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 13.13.13.13 -> 1.1.1.1 | UDP 4789 | VNI 20000 (00 4E 20)
             inner  dst MAC 02:00:00:00:00:01 (SAG), src 00:aa:00:00:02:10 | IP 21.1.1.10 -> 21.1.0.10 | TTL 64
 Packet (2)  eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 1.1.1.1 -> 12.12.12.12 | UDP 4789 | VNI 10000 (00 27 10)
             inner  dst MAC 00:aa:00:00:01:10 (H1), src 02:00:00:00:00:01 (SAG) | IP 21.1.1.10 -> 21.1.0.10 | TTL 63

 What the DUT does with the packet:
   (1) VNI 20000 -> Vlan200; inner dst MAC = SAG, so the DUT routes the packet: dst 21.1.0.10 is in Vlan100 (connected), neighbor from the Type-2 route of H1
   (2) TTL 64 -> 63, new inner MACs, re-encapsulated with VNI 10000 toward 12.12.12.12 via 172.16.1.2 (Ethernet3)
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Port used: `Ethernet3` (underlay to the PTF); `Ethernet1` and `Ethernet2` stay idle. Configurations A (steps 1-3), C (step 4) and B (step 5) plus the PTF configuration; the common setup announces the remote routes. Case 18 has no case-specific step.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, gateway loopback and static routes to the leaf VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 1.1.1.1/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports (kept so the VLANs stay up) and the VXLAN tunnel with both VNI maps, sourced from the gateway loopback:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 1.1.1.1
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - anycast gateway (configuration C):

```text
sudo config static-anycast-gateway mac_address add 02:00:00:00:00:01
sudo config interface ip add Vlan100 21.1.0.254/24
sudo config interface ip add Vlan200 21.1.1.254/24
sudo config vlan static-anycast-gateway enable 100
sudo config vlan static-anycast-gateway enable 200
```

Step 5 - EVPN control plane on the existing bgpd instance (configuration B with the gateway address as source):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 1.1.1.1' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT, 1.1.1.1, connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 1.1.1.1/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A (VTEP 1.1.1.1) + B + C (anycast gateway) + common routes below
# PTF helpers (common to cases 16-20)
evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 20000)
evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:10", "21.1.0.10")
evpn_announce(2, "13.13.13.13", 20000, "00:aa:00:00:02:10", "21.1.1.10")
show arp | grep 21.1.0.10
```

- Test steps
  1. Apply Configurations A, B, C and the common routes; wait until `show arp` lists 21.1.0.10.
  2. Send packet (1) on `ul_port` and capture on `ul_port`.

- Pass/Fail Criteria
  - The test passes if:
    - One VNI 10000 packet to 12.12.12.12, inner destination H1, TTL 63.
  - The test fails if:
    - Wrong VNI, wrong VTEP, TTL unchanged, or no packet.

**Automation:** `TestEvpnVxlanGateway::test_inter_vni_routing_20000_to_10000`

---

#### Test Case # 19 (TC-19): Routed packet to an unresolved host

**Objective:** The gateway resolves an unknown destination with ARP before it forwards the routed packet.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)          |                    | DUT  (gateway VTEP)         |
 |   MAC 42:a6:b7:96:40:03              |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                |
 |   lo  2.2.2.2/32  (EVPN peer)      |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                              |
 |   (172.16.1.2 is NOT on the PTF)     |                    | Loopback1  1.1.1.1/32  (tunnel vtep1, BGP source)    |
 |                                      |                    | Static routes via 172.16.1.2 (Ethernet3):            |
 |                                      |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32         |
 |                                      |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03       |
 |                                      |                    |                                                      |
 |                                      |                    | VNI 10000 <-> Vlan100   [present]                    |
 | Leaf1 12.12.12.12  host H1 21.1.0.10 |                    | VNI 20000 <-> Vlan200   [present]                    |
 |   (1) first packet toward 21.1.1.10  |  --- (1) --->      | Vlan100 21.1.0.254/24  anycast MAC 02:00:00:00:00:01 |
 |   (4) same packet again              |  --- (4) --->      | Vlan200 21.1.1.254/24  anycast MAC 02:00:00:00:00:01 |
 | Leaf3 13.13.13.13  (VNI 20000)       |                    | Remote hosts (Type-2 from the PTF):                  |
 |   (2) DUT ARP request arrives here   |  <--- (2) ---      |   H1 21.1.0.10 behind 12.12.12.12 (VNI 10000)        |
 |   H3 21.1.1.10  00:aa:00:00:02:10    |                    |   H3 00:aa:00:00:02:10 behind 13.13.13.13 (VNI 20000)|
 |   (3) ARP reply from H3              |  --- (3) --->      |   (H3 Type-2 carries the MAC only, no IP)            |
 |   (5) routed packet delivered here   |  <--- (5) ---      |   21.1.1.10 has no ARP entry: (1) triggers ARP (2)   |
 +--------------------------------------+                    |   after (3) the neighbor is learned                  |
                                                             |                                                      |
                                                             | Ethernet1  Vlan100 member, idle                      |
                                                             | Ethernet2  Vlan200 member, idle                      |
                                                             +------------------------------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 Leaf1 12.12.12.12 and Leaf3 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 1.1.1.1 | UDP 4789 | VNI 10000
             inner  dst MAC 02:00:00:00:00:01 (SAG), src 00:aa:00:00:01:10 | IP 21.1.0.10 -> 21.1.1.10 (H3, MAC known, no ARP entry)
 Packet (2)  DUT -> Leaf3: outer 1.1.1.1 -> 13.13.13.13 | UDP 4789 | VNI 20000 | inner ARP request: who has 21.1.1.10, tell 21.1.1.254 (SAG MAC)
 Packet (3)  PTF -> DUT: outer 13.13.13.13 -> 1.1.1.1 | VNI 20000 | inner ARP reply: 21.1.1.10 is at 00:aa:00:00:02:10 (H3)
 Packet (4)  the packet of (1) is sent again
 Packet (5)  DUT -> Leaf3: outer 1.1.1.1 -> 13.13.13.13 | VNI 20000 | inner dst MAC 00:aa:00:00:02:10, src SAG, TTL 63

 What the DUT does with the packet:
   (1) route 21.1.1.0/24 is connected, but 21.1.1.10 has no neighbor entry -> ARP request flooded in VNI 20000 (2)
   (3) neighbor 21.1.1.10 learned -> (4) is routed as in case 17: VNI 20000, dst MAC 00:aa:00:00:02:10, TTL 63
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Port used: `Ethernet3` (underlay to the PTF); `Ethernet1` and `Ethernet2` stay idle. Configurations A (steps 1-3), C (step 4) and B (step 5) plus the PTF configuration; the common setup announces the remote routes. Case 19 has no case-specific step; host H3 is announced with its MAC only (no IP), so the DUT must ARP for it.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, gateway loopback and static routes to the leaf VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 1.1.1.1/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports (kept so the VLANs stay up) and the VXLAN tunnel with both VNI maps, sourced from the gateway loopback:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 1.1.1.1
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - anycast gateway (configuration C):

```text
sudo config static-anycast-gateway mac_address add 02:00:00:00:00:01
sudo config interface ip add Vlan100 21.1.0.254/24
sudo config interface ip add Vlan200 21.1.1.254/24
sudo config vlan static-anycast-gateway enable 100
sudo config vlan static-anycast-gateway enable 200
```

Step 5 - EVPN control plane on the existing bgpd instance (configuration B with the gateway address as source):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 1.1.1.1' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT, 1.1.1.1, connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 1.1.1.1/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A (VTEP 1.1.1.1) + B + C (anycast gateway) + common routes below
# PTF helpers (common to cases 16-20)
evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 20000)
evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:10", "21.1.0.10")
evpn_announce(2, "13.13.13.13", 20000, "00:aa:00:00:02:10")   # MAC only, no IP
show arp | grep 21.1.1.10
```

- Test steps
  1. Apply Configurations A, B, C and the common routes.
  2. Send a routed packet to 21.1.1.10 (H3 has a MAC route but no ARP entry); an ARP request for 21.1.1.10 appears in VNI 20000 to 13.13.13.13.
  3. Answer as H3 (`00:aa:00:00:02:10`); `show arp` lists 21.1.1.10.
  4. The routed packet is forwarded in VNI 20000 with TTL 63.

- Pass/Fail Criteria
  - The test passes if:
    - ARP request is sent first, the entry is learned and the packet is then forwarded.
  - The test fails if:
    - The packet is dropped without an ARP request or is forwarded before resolution.

**Automation:** `TestEvpnVxlanGateway::test_routed_unresolved_host`

---

#### Test Case # 20 (TC-20): Anycast gateway disable, enable and duplicate VIP

**Objective:** Disabling the anycast gateway stops ARP replies and routing; enabling restores them; a second address does not break the VIP.

**Diagram:**

```text
 +--------------------------------------+                    +------------------------------------------------------+
 | PTF eth3 = ul_port  (no IP)          |                    | DUT   (gateway VTEP)         |
 |   MAC 42:a6:b7:96:40:03              |  <== cable ==>     | Ethernet3  172.16.1.1/30   (underlay)                |
 |   lo  2.2.2.2/32  (EVPN peer)      |  172.16.1.0/30     |   MAC 54:bf:55:77:46:00                              |
 |   (172.16.1.2 is NOT on the PTF)     |                    | Loopback1  1.1.1.1/32  (tunnel vtep1, BGP source)    |
 |                                      |                    | Static routes via 172.16.1.2 (Ethernet3):            |
 |                                      |                    |   12.12.12.12/32  13.13.13.13/32  2.2.2.2/32         |
 |                                      |                    | Static neighbor 172.16.1.2 = 42:a6:b7:96:40:03       |
 |                                      |                    |                                                      |
 |                                      |                    | VNI 10000 <-> Vlan100   [present]                    |
 | Leaf1 12.12.12.12  host H1 21.1.0.10 |                    | VNI 20000 <-> Vlan200   [present]                    |
 |   (1) ARP request for 21.1.0.254     |  --- (1) --->      | Vlan100 21.1.0.254/24  anycast MAC 02:00:00:00:00:01 |
 |   (2) ARP reply, only while enabled  |  <--- (2) ---      | Vlan200 21.1.1.254/24  anycast MAC 02:00:00:00:00:01 |
 +--------------------------------------+                    | Remote hosts (Type-2 from the PTF):                  |
                                                             |   H1 21.1.0.10 behind 12.12.12.12 (VNI 10000)        |
                                                             |   H3 21.1.1.10 behind 13.13.13.13 (VNI 20000)        |
                                                             | Step 1: SAG enabled on Vlan100 -> reply (2)          |
                                                             | Step 2: SAG disabled on Vlan100 -> no reply          |
                                                             | Step 3: Vlan100 21.1.0.1/24 added, then removed      |
                                                             |                                                      |
                                                             | Ethernet1  Vlan100 member, idle                      |
                                                             | Ethernet2  Vlan200 member, idle                      |
                                                             +------------------------------------------------------+

 172.16.1.2 is only the next hop of the static routes (permanent neighbor entry to the PTF eth3 MAC); the BGP session and every VXLAN packet ride the Ethernet3 cable.
 Leaf1 12.12.12.12 and Leaf3 13.13.13.13 are not interfaces: they are only outer IP addresses and route next hops written by the PTF.

 Packet (1)  eth 42:a6:b7:96:40:03 -> 54:bf:55:77:46:00 | IP 12.12.12.12 -> 1.1.1.1 | UDP 4789 | VNI 10000
             inner  00:aa:00:00:01:10 -> ff:ff:ff:ff:ff:ff | ARP request: who has 21.1.0.254, tell 21.1.0.10
 Packet (2)  eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:03 | IP 1.1.1.1 -> 12.12.12.12 | VNI 10000 | inner ARP reply from 02:00:00:00:00:01
             enabled: the reply is sent;  disabled (`static-anycast-gateway disable 100`): no reply with the SAG MAC
 Step 3      `config interface ip add Vlan100 21.1.0.1/24` returns rc=0 and the VIP 21.1.0.254 is still answered; the address is removed afterwards

 What the DUT does with the packet:
   (1) answers for 21.1.0.254 with the anycast MAC only while the static anycast gateway is enabled on Vlan100
```

**DUT configuration:**

Device: T0 DUT, ASN `65100`, existing BGP sessions untouched. Port used: `Ethernet3` (underlay to the PTF); `Ethernet1` and `Ethernet2` stay idle. Configurations A (steps 1-3), C (step 4) and B (step 5) plus the PTF configuration; the common setup announces the remote routes. Case 20 disables and re-enables the anycast gateway on `Vlan100`, and step 3 temporarily adds the address `21.1.0.1/24` to `Vlan100`.

Step 1 - free the ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet1
sudo config vlan member del 1000 Ethernet2
sudo config vlan member del 1000 Ethernet3
```

Step 2 - underlay, gateway loopback and static routes to the leaf VTEPs and to the EVPN peer (172.16.1.2 is only a next-hop address; the PTF eth3 has no IP, so the permanent neighbor entry maps it to the PTF eth3 MAC):

```text
sudo config interface ip add Ethernet3 172.16.1.1/30
sudo config loopback add Loopback1
sudo config interface ip add Loopback1 1.1.1.1/32
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.1.2
sudo config route add prefix 13.13.13.13/32 nexthop 172.16.1.2
sudo config route add prefix 2.2.2.2/32 nexthop 172.16.1.2
sudo ip neigh replace 172.16.1.2 lladdr 42:a6:b7:96:40:03 dev Ethernet3 nud permanent
```

Step 3 - VLANs, access ports (kept so the VLANs stay up) and the VXLAN tunnel with both VNI maps, sourced from the gateway loopback:

```text
sudo config vlan add 100
sudo config vlan add 200
sudo config vlan member add -u 100 Ethernet1
sudo config vlan member add -u 200 Ethernet2
sudo config vxlan add vtep1 1.1.1.1
sudo config vxlan map add vtep1 100 10000
sudo config vxlan map add vtep1 200 20000
sudo config vxlan evpn_nvo add nvo1 vtep1
```

Step 4 - anycast gateway (configuration C):

```text
sudo config static-anycast-gateway mac_address add 02:00:00:00:00:01
sudo config interface ip add Vlan100 21.1.0.254/24
sudo config interface ip add Vlan200 21.1.1.254/24
sudo config vlan static-anycast-gateway enable 100
sudo config vlan static-anycast-gateway enable 200
```

Step 5 - EVPN control plane on the existing bgpd instance (configuration B with the gateway address as source):

```text
sudo vtysh -c 'configure terminal' \
  -c 'router bgp 65100' \
  -c ' neighbor 2.2.2.2 remote-as 65100' \
  -c ' neighbor 2.2.2.2 update-source 1.1.1.1' \
  -c ' neighbor 2.2.2.2 timers 3 9' \
  -c ' address-family l2vpn evpn' \
  -c '  neighbor 2.2.2.2 activate' \
  -c '  advertise-all-vni' \
  -c '  vni 10000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c '  vni 20000' \
  -c '   route-target import 64512:1111' \
  -c '   route-target export 64512:1111' \
  -c '  exit-vni' \
  -c ' exit-address-family'
```

PTF configuration (container ptf_vms1-1; eth3 keeps no IP, the BGP address 2.2.2.2 lives on the loopback; start `evpn_peer.py --local-address 2.2.2.2` afterwards (see "PTF EVPN peer"; the DUT, 1.1.1.1, connects to it)):

```text
ip addr add 2.2.2.2/32 dev lo
ip neigh replace 172.16.1.1 lladdr 54:bf:55:77:46:00 dev eth3 nud permanent
ip route add 1.1.1.1/32 via 172.16.1.1 dev eth3 onlink
```

**CLI:**

```text
# Setup: Configuration A (VTEP 1.1.1.1) + B + C (anycast gateway) + common routes below
# PTF helpers (common to cases 16-20)
evpn_announce(3, "12.12.12.12", 10000) ; evpn_announce(3, "13.13.13.13", 20000)
evpn_announce(2, "12.12.12.12", 10000, "00:aa:00:00:01:10", "21.1.0.10")
evpn_announce(2, "13.13.13.13", 20000, "00:aa:00:00:02:10", "21.1.1.10")
sudo config vlan static-anycast-gateway disable 100
sudo config vlan static-anycast-gateway enable 100
sudo config interface ip add Vlan100 21.1.0.1/24
sudo config interface ip remove Vlan100 21.1.0.1/24
```

- Test steps
  1. Apply Configurations A, B, C and the common routes.
  2. Disable the anycast gateway on Vlan100; ARP for 21.1.0.254 gets no reply and a routed packet is not forwarded.
  3. Enable it again; the ARP reply and routing return.
  4. Add Vlan100 21.1.0.1/24 beside the VIP; the VIP still answers ARP (result recorded); remove the address.

- Pass/Fail Criteria
  - The test passes if:
    - Disable removes the function, enable restores it and the VIP keeps answering.
  - The test fails if:
    - The gateway still answers while disabled, does not recover, or the VIP stops answering.

**Automation:** `TestEvpnVxlanGateway::test_sag_disable_enable_duplicate_vip`

---

### Group U - VXLAN across a transit router (DUT = routed hop)

The DUT is only a routed hop; no VXLAN configuration.

#### Test Case # 21 (TC-21): Transit VXLAN packets are forwarded untouched

**Objective:** A VXLAN packet not addressed to the DUT is routed like any UDP packet and not decapsulated.

**Diagram:**

```text
 +----------------------------------------+                    +------------------------------------------------------+
 | PTF eth5 = in_port  (no IP)            |                    | DUT  (T1 transit, no VXLAN) |
 |   MAC 42:a6:b7:96:40:05                |  <== cable ==>     | Ethernet5  172.16.2.1/30   MAC 54:bf:55:77:46:00     |                    +---------------------------------------+
 |   VTEP A 11.11.11.11 (outer src only)  |  172.16.2.0/30     | Ethernet6  172.16.3.1/30   MAC 54:bf:55:77:46:00     |  --- (2) --->      | PTF eth6 = out_port  (no IP)          |
 |                                        |                    | Static routes:                                       |                    |   MAC 42:a6:b7:96:40:06               |
 | VTEP A 11.11.11.11 sends (1)           |  --- (1) --->      |   11.11.11.11/32 via 172.16.2.2 (Ethernet5)          |                    |   VTEP B 12.12.12.12 (outer dst only) |
 |   VNI 10000, 20000 and 30000           |                    |   12.12.12.12/32 via 172.16.3.2 (Ethernet6)          |                    |   receives (2)                        |
 |   inner 21.1.0.10 -> 21.1.0.11, TTL 37 |                    | Static neighbors (permanent):                        |                    +---------------------------------------+
 +----------------------------------------+                    |   172.16.2.2 = 42:a6:b7:96:40:05 (Ethernet5)         |
                                                               |   172.16.3.2 = 42:a6:b7:96:40:06 (Ethernet6)         |
                                                               |                                                      |
                                                               | (1) arrives on Ethernet5, routed                     |
                                                               |   lookup 12.12.12.12/32 -> 172.16.3.2                |
                                                               |   outer TTL 64 -> 63, checksum recomputed            |
                                                               | (2) leaves on Ethernet6                              |
                                                               +------------------------------------------------------+

 The DUT is a plain IP router for this traffic: it has no VXLAN configuration. Packet (1) enters on Ethernet5 and leaves on Ethernet6.
 172.16.2.2 and 172.16.3.2 are only next-hop addresses (permanent neighbor entries to the PTF port MACs). VTEP A 11.11.11.11 and VTEP B 12.12.12.12 are only addresses written into the outer header.

 Packet (1)  in_port eth5: eth 42:a6:b7:96:40:05 -> 54:bf:55:77:46:00 | IP 11.11.11.11 -> 12.12.12.12, TTL 64 | UDP 4789 | VNI 10000, 20000 or 30000
             inner  IP 21.1.0.10 -> 21.1.0.11, TTL 37
 Packet (2)  out_port eth6: eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:06 | IP 11.11.11.11 -> 12.12.12.12, TTL 63, valid checksum | UDP, VXLAN and inner frame byte-identical to (1)

 What the DUT does with the packet:
   (1) dst IP 12.12.12.12 is not a DUT address -> route 12.12.12.12/32 via 172.16.3.2 (Ethernet6) -> dst MAC 42:a6:b7:96:40:06 from the static neighbor
   (2) only the outer Ethernet header and the outer TTL/checksum change; the VXLAN header and the inner frame are not touched
```

**DUT configuration:**

Device: T1 DUT, existing BGP sessions untouched. Ports used: `Ethernet5` (from VTEP A) and `Ethernet6` (to VTEP B). Configuration is steps 1-3; case 21 has no case-specific step.

Step 1 - free the two routed ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet5
sudo config vlan member del 1000 Ethernet6
```

Step 2 - routed ports and permanent neighbors (the PTF ports have no IP, so the neighbor entries map 172.16.2.2 and 172.16.3.2 to the PTF port MACs):

```text
sudo config interface ip add Ethernet5 172.16.2.1/30
sudo config interface ip add Ethernet6 172.16.3.1/30
sudo ip neigh replace 172.16.2.2 lladdr 42:a6:b7:96:40:05 dev Ethernet5 nud permanent
sudo ip neigh replace 172.16.3.2 lladdr 42:a6:b7:96:40:06 dev Ethernet6 nud permanent
```

Step 3 - static routes for the VTEP addresses (the DUT has no VXLAN configuration in this group):

```text
sudo config route add prefix 11.11.11.11/32 nexthop 172.16.2.2
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.3.2
wait_until 30 2 'show ip route 12.12.12.12 | grep -q 172.16.3.2'
```

**CLI:**

```text
# Setup: DUT configuration above (transit routing only, no VXLAN, no BGP)
show ip route 12.12.12.12
```

- Test steps
  1. Apply the transit routing setup.
  2. For VNI 10000, 20000 and 30000 send the packet on `in_port`.
  3. Capture on `out_port`.

- Pass/Fail Criteria
  - The test passes if:
    - Exactly one frame per packet on `out_port`: outer TTL 63, valid checksum, new Ethernet addresses, UDP/VXLAN/inner bytes identical.
  - The test fails if:
    - The packet is decapsulated, dropped, duplicated or altered beyond TTL/MAC.

**Automation:** `TestVxlanTransit::test_transit_forwarding`

---

#### Test Case # 22 (TC-22): Transit VXLAN packet at the MTU limit

**Objective:** A packet with a 1514 B inner frame (1564 B outer) is forwarded when the egress MTU allows it.

**Diagram:**

```text
 +---------------------------------------------+                    +------------------------------------------------------+
 | PTF eth5 = in_port  (no IP)                 |                    | DUT  (T1 transit, no VXLAN) |
 |   MAC 42:a6:b7:96:40:05                     |  <== cable ==>     | Ethernet5  172.16.2.1/30   MAC 54:bf:55:77:46:00     |                    +---------------------------------------+
 |   VTEP A 11.11.11.11 (outer src only)       |  172.16.2.0/30     | Ethernet6  172.16.3.1/30   MAC 54:bf:55:77:46:00     |  --- (2) --->      | PTF eth6 = out_port  (no IP)          |
 |                                             |                    | Static routes:                                       |                    |   MAC 42:a6:b7:96:40:06               |
 | VTEP A 11.11.11.11 sends (1)                |  --- (1) --->      |   11.11.11.11/32 via 172.16.2.2 (Ethernet5)          |                    |   VTEP B 12.12.12.12 (outer dst only) |
 |   inner frame 1514 B (outer IP length 1550) |                    |   12.12.12.12/32 via 172.16.3.2 (Ethernet6)          |                    |   receives (2) only with MTU 9100     |
 |   (3) may receive ICMP fragmentation needed |  <--- (3) ---      | Static neighbors (permanent):                        |                    +---------------------------------------+
 +---------------------------------------------+                    |   172.16.2.2 = 42:a6:b7:96:40:05 (Ethernet5)         |
                                                                    |   172.16.3.2 = 42:a6:b7:96:40:06 (Ethernet6)         |
                                                                    |                                                      |
                                                                    | (1) arrives on Ethernet5, routed                     |
                                                                    |   lookup 12.12.12.12/32 -> 172.16.3.2                |
                                                                    |   outer TTL 64 -> 63, checksum recomputed            |
                                                                    | (2) leaves on Ethernet6                              |
                                                                    | Step 2: Ethernet6 MTU 9100 -> forwarded              |
                                                                    | Step 2: Ethernet6 MTU 1500 -> not forwarded          |
                                                                    +------------------------------------------------------+

 The DUT has no VXLAN configuration; it routes the large outer IP packet. Only the egress MTU of Ethernet6 changes during the test.
 172.16.2.2 and 172.16.3.2 are only next-hop addresses; VTEP A and VTEP B are only addresses written into the outer header.

 Packet (1)  in_port eth5: eth 42:a6:b7:96:40:05 -> 54:bf:55:77:46:00 | IP 11.11.11.11 -> 12.12.12.12 | UDP 4789 | VNI 10000
             inner frame 1514 B, outer frame 1564 B, outer IP length 1550
 Packet (2)  out_port eth6 (egress MTU 9100): eth 54:bf:55:77:46:00 -> 42:a6:b7:96:40:06 | same packet, forwarded unchanged (outer TTL decremented)
             with `config interface mtu Ethernet6 1500`: the 1564 B frame is NOT forwarded
 Packet (3)  with MTU 1500 the DUT may send ICMP "fragmentation needed" to 11.11.11.11 on in_port; both outcomes pass (the MTU is restored to 9100 afterwards)

 What the DUT does with the packet:
   (1) outer IP length 1550 <= egress MTU 9100 -> routed via 172.16.3.2 (Ethernet6); with MTU 1500 the packet no longer fits -> dropped (and possibly ICMP back to 11.11.11.11)
```

**DUT configuration:**

Device: T1 DUT, existing BGP sessions untouched. Ports used: `Ethernet5` (from VTEP A) and `Ethernet6` (to VTEP B). Configuration is steps 1-3; case 22 changes the MTU of `Ethernet6` during the test.

Step 1 - free the two routed ports from `Vlan1000`:

```text
sudo config vlan member del 1000 Ethernet5
sudo config vlan member del 1000 Ethernet6
```

Step 2 - routed ports and permanent neighbors (the PTF ports have no IP, so the neighbor entries map 172.16.2.2 and 172.16.3.2 to the PTF port MACs):

```text
sudo config interface ip add Ethernet5 172.16.2.1/30
sudo config interface ip add Ethernet6 172.16.3.1/30
sudo ip neigh replace 172.16.2.2 lladdr 42:a6:b7:96:40:05 dev Ethernet5 nud permanent
sudo ip neigh replace 172.16.3.2 lladdr 42:a6:b7:96:40:06 dev Ethernet6 nud permanent
```

Step 3 - static routes for the VTEP addresses (the DUT has no VXLAN configuration in this group):

```text
sudo config route add prefix 11.11.11.11/32 nexthop 172.16.2.2
sudo config route add prefix 12.12.12.12/32 nexthop 172.16.3.2
wait_until 30 2 'show ip route 12.12.12.12 | grep -q 172.16.3.2'
```

**CLI:**

```text
# Setup: transit routing only (no VXLAN, no BGP), T1 topology
sudo config interface mtu Ethernet6 1500
sudo config interface mtu Ethernet6 9100
```

- Test steps
  1. Apply the transit routing setup.
  2. With MTU 9100, send the 1564 B packet on `in_port`; it is forwarded on `out_port`.
  3. Set the MTU of `Ethernet6` to 1500 and send again; record the result (silent drop or ICMP are both acceptable).
  4. Restore MTU 9100.

- Pass/Fail Criteria
  - The test passes if:
    - Forwarded unchanged (TTL 63) with MTU 9100; no 1564 B frame with MTU 1500.
  - The test fails if:
    - The packet is dropped with MTU 9100, or a 1564 B frame leaves with MTU 1500.

**Automation:** `TestVxlanTransit::test_transit_mtu_limit`


## Verification Commands

```bash
show vxlan tunnel
show vxlan vlanvnimap
show vxlan remotevtep
sudo vtysh -c 'show evpn mac vni 10000'
sudo vtysh -c 'show bgp l2vpn evpn vni'
sudo vtysh -c 'show bgp l2vpn evpn summary'
show ip route
ip neigh show 172.16.1.2
show mac
show arp
redis-cli -n 4 HGETALL "VXLAN_TUNNEL|vtep1"
```

## Out of scope

- Type-5 routes, L3VNI and VRF isolation.
- ESI multihoming and multi-box convergence.
- Underlay eBGP local-as/replace-as and LACP PortChannel underlay.
- UDP source-port range and ECMP balance (covered by the DASH source-port, Generic-Hash and ECMP-Balance plans).

## TODO

- Implement `tests/common/evpn_utils.py` and `ptftests/py3/evpn_vxlan_lib.py`; run `evpn_peer.py` against an FRR DUT once.
- PR order: group D + TC-21, then the helper + group E, then group G + TC-22.

## Open questions

- Does the image include FRR l2vpn evpn, `VXLAN_EVPN_NVO` and `static-anycast-gateway`?
- Does FRR accept the encoding of the custom EVPN speaker? (ExaBGP cannot originate EVPN, so the custom speaker was chosen.)
- Confirm the EVPN peer address 2.2.2.2 and the DUT port cabling (PTF ethN = DUT EthernetN).

## References

- [SONiC VXLAN HLD](https://github.com/sonic-net/SONiC/blob/master/doc/vxlan/Vxlan_hld.md)
- [SONiC EVPN VXLAN HLD](https://github.com/sonic-net/SONiC/blob/master/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md)
- [SONiC static anycast gateway HLD](https://github.com/sonic-net/SONiC/blob/master/doc/sag/sag-HLD.md)

None of these is a test specification.

