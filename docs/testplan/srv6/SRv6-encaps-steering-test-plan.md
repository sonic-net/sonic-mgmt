# SRv6 H.Encaps Traffic Steering Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/23/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/23/2026 | Khozema Miyaji | Address review: leaked SID lists use run-unique SIDs and a cache-aware recovery (fpmsyncd keeps its refcount), also in TC-2.4, TC-6.2 and TC-8.5; routes that orchagent did not program are completed before removal (tunnel created before the SID-list check); section 7 runs only on an exclusive testbed with explicit restore of CONFIG_DB, FRR running config and warm-restart flags; VPP global encap source restored; VPP ECMP over SID lists is a gap (G-3), not run; TC-2.5 `bgp_takes_over` removes the steering first; the ECMP description of [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) corrected and the `staticd` delimiter citation fixed; TC-8.11 adds its `fcbb:bbbb:2::/48` route; `PTF_SRC` chosen by topology role |
| 0.3 | 12/30/2026 | Khozema Miyaji | Address review: B-1 and B-5 link [sonic-swss issue 5351](https://github.com/sonic-net/sonic-swss/issues/5351) and B-4 links [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939) (Bugs and Gaps Found, Q9, marks of TC-2.5, TC-7.3 and TC-4.2); TC-4.1 and TC-4.2 use the address filter of the encoder (every address except `scope host` and `scope link`), and note 4 names `eth0`, else `docker0` (`fd00::1`); TC-8.12 runs only on an exclusive testbed with the section 7 preconditions and restore (own matrix row); the HW runs of TC-7.6 and TC-7.3 `warm_reboot` use the skip condition of `srv6/test_srv6_warmboot.py`; the modules skip multi-ASIC DUTs |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed and Applicability](#testbed-and-applicability)
- [Setup and Restore](#setup-and-restore)
- [Test Cases](#test-cases)
- [HLD Traceability](#hld-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Bugs and Gaps Found](#bugs-and-gaps-found)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| SID | SRv6 Segment Identifier, an IPv6 address |
| SID list | Ordered list of SIDs that a head-end pushes. APPL_DB `SRV6_SID_LIST_TABLE`, SAI `SAI_OBJECT_TYPE_SRV6_SIDLIST` |
| Steering | Mapping an IPv4 or IPv6 prefix to a SID list, so that matching packets are encapsulated at the head-end |
| H.Encaps | Head-end behavior with encapsulation in an SR policy ([RFC 8986 section 5.1](https://www.rfc-editor.org/rfc/rfc8986.html#section-5.1)): new outer IPv6 header with an SRH that holds all SIDs |
| H.Encaps.Red | Reduced H.Encaps ([RFC 8986 section 5.2](https://www.rfc-editor.org/rfc/rfc8986.html#section-5.2)): the first SID is only in the outer destination address; with one SID there is no SRH |
| uSID carrier | One IPv6 address that holds several micro-SIDs (for example `fcbb:bbbb:20:21::`); for steering it is one SID |
| `seg_src` | APPL_DB `ROUTE_TABLE` field with the outer IPv6 source address; SAI `SAI_TUNNEL_ATTR_ENCAP_SRC_IP` |
| FRR path | Steering configured in FRR `staticd` (`ip route ... segments ...`), sent by the SONiC zebra module `dplane_fpm_sonic` over FPM, written to APPL_DB by `fpmsyncd` |
| APPL_DB path | Steering written directly to APPL_DB (with `swssconfig`), the controller path of the HLD phase 1 |
| vs | The virtual SAI of KVM testbeds (`asic_type` `vs`) |
| VPP | The SONiC-VPP virtual switch (`asic_type` `vpp`), whose SAI programs the VPP data plane |

## Introduction

SONiC can act as an SRv6 head-end: it steers IPv4 and IPv6 prefixes over a SID list and encapsulates the matching packets with H.Encaps.Red (phase 1 of the [SRv6 HLD](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md), [L84-L92](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L84-L92)). Two inputs exist on current images:

1. FRR: a static route with `segments` (IPv6 in upstream FRR; IPv4 added by [sonic-buildimage PR 21707](https://github.com/sonic-net/sonic-buildimage/pull/21707), merge commit [a693520](https://github.com/sonic-net/sonic-buildimage/commit/a693520be482b6461b8a7561a7db5d09f31acbbd), 03/06/2025, as an FRR patch; the FRR 10.3 upgrade, [sonic-buildimage PR 22267](https://github.com/sonic-net/sonic-buildimage/pull/22267), removed the patch, and FRR 10.4.1, 10.5.4 and 10.7.1 have the IPv4 keyword upstream, see [Branches](#branches)). `dplane_fpm_sonic` sends the route to `fpmsyncd` ([sonic-swss PR 3123](https://github.com/sonic-net/sonic-swss/pull/3123), merged 11/15/2024), which writes APPL_DB `SRV6_SID_LIST_TABLE` and `ROUTE_TABLE` `segment`/`seg_src`. [sonic-swss PR 3860](https://github.com/sonic-net/sonic-swss/pull/3860) (merge commit [d0b2561](https://github.com/sonic-net/sonic-swss/commit/d0b25613fb41bfb5224a10c991368a3b28353138), 11/11/2025) lets prefixes share one SID list with a reference count.
2. APPL_DB: a controller writes the same two tables directly ([HLD L135](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L135)). This path also reaches the parts of `srv6orch` that FRR does not use (several SIDs, the `type` field, ECMP, several sources).

`srv6orch` and `routeorch` then create the SAI SID list, an SRv6 tunnel, an SRv6 next hop and the route entry.

This plan validates on a sonic-mgmt testbed that:

1. FRR steering of IPv4, IPv6 and VRF prefixes over one SID (or one uSID carrier) reaches APPL_DB and ASIC_DB with exact fields and objects, and that removal cleans every object;
2. SID lists are shared and reference counted when prefixes are added, removed and changed;
3. SID lists with several SIDs, ECMP over SID lists and the FRR `encap-behavior` keyword behave as the HLD says (three of these do not, see [Bugs and Gaps Found](#bugs-and-gaps-found));
4. the encapsulation source address is the intended one;
5. the APPL_DB interface handles H.Encaps and H.Encaps.Red, several SIDs, ECMP, several sources, ordering, updates and invalid input;
6. steering coexists with uN endpoint SIDs and with BGP routes for the same prefix;
7. the state is correct after bgp restart, bgp warm restart, swss restart, `config reload`, warm reboot and cold reboot;
8. on VPP and SRv6-capable hardware the packets leave with the right outer header (H.Encaps and H.Encaps.Red, one and three SIDs, ECMP).

The open test PR [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) by Carmine Scarpitta (the author of the fpmsyncd code) checks part of item 1 in APPL_DB. This plan credits it, builds on it and does not repeat it (see [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)).

## Feature Overview

### Programming flow

```text
FRR path
  vtysh: ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20::
  staticd -> zebra -> dplane_fpm_sonic (netlink_srv6_vpn_route_msg_encode)
       RTM_NEWROUTE, RTA_ENCAP_TYPE 101 (FPM_ROUTE_ENCAP_SRV6), nested:
         ENCAP_SRC_ADDR (2) = an IPv6 address of the default VRF, not ::1 or link-local (see note 4)
         VPN_SID (1)        = seg6_segs->seg[0] (the first SID only, see note 2)
  fpmsyncd (raw path, onSrv6SteerRouteMsg)
       APPL_DB SRV6_SID_LIST_TABLE:<SID> {path: <SID>}        (once per SID, refcount per prefix)
       APPL_DB ROUTE_TABLE:[<vrf>:]<prefix> {segment: <SID>, seg_src: <src>}
APPL_DB path
  swssconfig: SRV6_SID_LIST_TABLE:<name> {path: <s1>,<s2>,..., type: encaps|encaps.red}
              ROUTE_TABLE:<prefix> {segment: <name>[,<name>], seg_src: <src>[,<src>]}
orchagent
  srv6orch: SAI_OBJECT_TYPE_SRV6_SIDLIST {TYPE, SEGMENT_LIST}
  routeorch -> srv6orch: SAI_OBJECT_TYPE_TUNNEL {TYPE SRV6, ENCAP_SRC_IP <src>, UNDERLAY_INTERFACE}
                         SAI_OBJECT_TYPE_NEXT_HOP {TYPE SRV6_SIDLIST, SRV6_SIDLIST_ID, TUNNEL_ID}
                         (several SID lists: NEXT_HOP_GROUP with one member per SID list)
  routeorch: SAI_OBJECT_TYPE_ROUTE_ENTRY {NEXT_HOP_ID}
ASIC: push the outer IPv6 header (DA = first SID, SA = <src>), then route on the outer DA
```

### Data model

| DB | Key | Field / attribute | Value | Source |
| -- | --- | ----------------- | ----- | ------ |
| APPL_DB | `SRV6_SID_LIST_TABLE:<name>` | `path` | SIDs separated by `,`. FRR path: name = path = the one SID | [HLD L275-L289](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L275-L289), [routesync.cpp L1628-L1658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1628-L1658), [srv6orch.h L161](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.h#L161) |
| APPL_DB | same | `type` | `insert`, `insert.red`, `encaps`, `encaps.red`; absent or unknown = `encaps.red`. fpmsyncd never writes it | [srv6orch.cpp L78-L84, L1134-L1143](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L78-L1143) |
| APPL_DB | `ROUTE_TABLE:[<vrf>:]<prefix>` | `segment`, `seg_src` | Lists separated by `,`, the same length (one entry per ECMP member). FRR path: exactly these two fields, no `nexthop`/`ifname` (northbound ZMQ off) | [HLD L311-L329](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L311-L329), [routesync.cpp L1252-L1293, L1660-L1670](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1252-L1670), [routeorch.cpp L788-L797, L1068-L1095](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L788-L1095) |
| ASIC_DB | `SAI_OBJECT_TYPE_SRV6_SIDLIST` | `SAI_SRV6_SIDLIST_ATTR_TYPE` (create only), `SAI_SRV6_SIDLIST_ATTR_SEGMENT_LIST` (create and set) | `SAI_SRV6_SIDLIST_TYPE_ENCAPS_RED` / `_ENCAPS`; `<n>:<s1>,...,<sn>` in path order | [srv6orch.cpp L1097-L1170](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1097-L1170), [saisrv6.h L39-L56, L162-L193](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saisrv6.h#L39-L193) |
| ASIC_DB | `SAI_OBJECT_TYPE_TUNNEL` | `SAI_TUNNEL_ATTR_TYPE`, `SAI_TUNNEL_ATTR_ENCAP_SRC_IP`, `SAI_TUNNEL_ATTR_UNDERLAY_INTERFACE` | `SAI_TUNNEL_TYPE_SRV6`, `<seg_src>`, the underlay RIF. One tunnel per source; removed with its last next hop. Encap DSCP and TTL mode are not set (SAI default `UNIFORM_MODEL`) | [srv6orch.cpp L757-L795, L942-L1018](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L757-L1018), [saitunnel.h L522-L568](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saitunnel.h#L522-L568) |
| ASIC_DB | `SAI_OBJECT_TYPE_NEXT_HOP` | `SAI_NEXT_HOP_ATTR_TYPE`, `SAI_NEXT_HOP_ATTR_SRV6_SIDLIST_ID`, `SAI_NEXT_HOP_ATTR_TUNNEL_ID` | `SAI_NEXT_HOP_TYPE_SRV6_SIDLIST`, the SID list, the tunnel. One next hop per (SID list, source): prefixes that share both share the next hop | [srv6orch.cpp L857-L940](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L857-L940), [sainexthop.h L51, L100-L137](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/sainexthop.h#L51-L137) |
| ASIC_DB | `SAI_OBJECT_TYPE_ROUTE_ENTRY` | `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` | The SRv6 next hop, or a next hop group for ECMP | [routeorch.cpp L2455-L2550](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2455-L2550) |

The FRR-to-fpmsyncd message is not described in an HLD: the FPM module HLD ([frr_sonic_communication_channel.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sonic-fpm-module/frr_sonic_communication_channel.md)) covers only local SIDs. The attribute layout above is taken from [dplane_fpm_sonic.c L125, L144-L153](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L125-L153) and [routesync.cpp L129-L135, L471-L497](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L129-L497).

### Source references

| Component | What | Pinned source |
| --------- | ---- | ------------- |
| HLD | Phase 1 requirements (H.Encaps.Red, steering), H.Encaps in a later phase | [srv6_hld.md L84-L92](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L84-L92) |
| HLD | Warm boot requirement; BGP/fpmsyncd warm restart reconciles `ROUTE_TABLE` and `SRV6_MY_SID_TABLE` | [L121-L125](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L121-L125), [L767-L796](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L767-L796) |
| HLD | CONFIG_DB `SRV6_SID_LIST`, `SRV6_POLICY`, `SRV6_STEER`; phase 1 writes APPL_DB directly | [L129-L270](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L129-L270) |
| HLD | APPL_DB schema and the `ROUTE_TABLE` example; orchagent (ECMP over segments); `NextHopKey`; SAI calls | [L273-L409](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L273-L409), [L423-L441](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L423-L441), [L460-L480](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L460-L480), [L531-L593](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L531-L593) |
| FRR `staticd` | `ip route`/`ipv6 route ... segments WORD [encap-behavior <H_Encaps\|H_Encaps_Red>]`; SIDs split on `/` | [static_vty.c L383-L394, L402-L410, L659-L743](https://github.com/FRRouting/frr/blob/frr-10.7.1/staticd/static_vty.c#L383-L743), [static_nb_config.c L454-L506](https://github.com/FRRouting/frr/blob/frr-10.7.1/staticd/static_nb_config.c#L454-L506) |
| FRR zebra | `dplane_ctx_get_ng()` is the new next hop group, `dplane_ctx_get_old_ng()` the old one | [zebra_dplane.c L2423-L2445](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/zebra_dplane.c#L2423-L2445) |
| FRR lib | `FOR_ALL_INTERFACES` walks interfaces in name order; the order compares the letters first (`strcmp`, upper case before lower case), so `eth0` sorts after `docker0`, and both sort after `Vlan1000`, `PortChannel101`, `Loopback0` and `Ethernet0` | [if.h L394-L396](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/if.h#L394-L396), [if.c L71-L105](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/if.c#L71-L105) |
| `dplane_fpm_sonic` | SRv6 route op: an UPDATE is sent as DEL + NEW; both are encoded from the same context | [dplane_fpm_sonic.c L3874-L3948](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3874-L3948), [L2782-L2824](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2782-L2824) |
| `dplane_fpm_sonic` | Steering route encoder: multipath, encap source loop, first SID only | [L2572-L2774](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2572-L2774) (multipath [L2661-L2711](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2661-L2711), source [L2741-L2761](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2741-L2761), SID [L2767-L2770](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2767-L2770)) and the multipath member encoder [L2502-L2564](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2502-L2564) |
| fpmsyncd | Raw path for routes with an encap type; dispatch to the steering handler | [fpmlink.cpp L37-L148](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmlink.cpp#L37-L148), [routesync.cpp L2143-L2214, L2676-L2692](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2143-L2692) |
| fpmsyncd | Steering handler: multipath rejected; DEL decrements the SID list named in the message; NEW creates or reuses the SID list (refcount in memory) | [routesync.cpp L1180-L1217](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1180-L1217), [L1432-L1674](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1432-L1674), [routesync.h L333](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.h#L333) |
| fpmsyncd | Warm start helper: `ROUTE_TABLE` plus registered tables; `SRV6_SID_LIST_TABLE` is written with `setTable()` and is not registered | [routesync.cpp L183-L194, L280-L331](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L183-L331) |
| srv6orch | SID list create/update/delete; delete waits while next hops use the list | [srv6orch.cpp L1097-L1239](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1097-L1239), [L2860-L2913](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L2860-L2913) |
| srv6orch | Tunnel per source, SRv6 next hop, removal with the last next hop | [srv6orch.cpp L730-L1095](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L730-L1095) |
| routeorch | `segment`/`seg_src` parsing, equal-length check, single next hop and ECMP paths | [routeorch.cpp L745-L797, L1068-L1095](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L745-L1095), [L2455-L2550](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2455-L2550) |
| swss start | A cold swss start flushes APPL_DB and ASIC_DB; bgp is a dependent service of swss | [swss.sh L428-L432, L610-L619, L671](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L671) |
| bgp start | `separated` routing config mode regenerates `/etc/frr/staticd.conf` from the template at every bgp start; `split` keeps the saved FRR files | [docker_init.sh L72-L103](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L72-L103) |
| bgp unit | `StartLimitIntervalSec=1200`, `StartLimitBurst=3` (swss the same) | [bgp.service.j2 L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/bgp.service.j2#L13-L14), [swss.service.j2 L18-L19](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/swss.service.j2#L18-L19) |
| CONFIG_DB / YANG | Only `SRV6_MY_LOCATORS` and `SRV6_MY_SIDS`; no steering table | [sonic-srv6.yang L26-L169](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-srv6.yang#L26-L169) |
| VPP SAI | `ENCAPS` and `ENCAPS_RED` both map to `is_encap`; the encap source is one global VPP setting | [SwitchVppSRv6.cpp L288-L299, L426-L436](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppSRv6.cpp#L288-L436) |
| route_check | Compares APPL_DB `ROUTE_TABLE` with ASIC_DB routes; skips `static` FRR routes in the offload check | [route_check.py L308-L327, L430-L442](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/route_check.py#L308-L442) |
| sonic-mgmt | Restart with start-limit guard; reboot loss limits | [dut_utils.py L170-L200](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L170-L200), [advanced_reboot.py L148-L155](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/fixtures/advanced_reboot.py#L148-L155) |

### Branches

All links above are pinned to the code that sonic-buildimage master [c4acde9](https://github.com/sonic-net/sonic-buildimage/commit/c4acde99bbdad4015ed285f8a040208fd2a58b61) builds (checked on 12/23/2026). The release branches were checked at the submodule commits of each branch head on the same day.

| Item | master | `202611` | `202605` | `202511` |
| ---- | ------ | -------- | -------- | -------- |
| sonic-buildimage head | [c4acde9](https://github.com/sonic-net/sonic-buildimage/commit/c4acde99bbdad4015ed285f8a040208fd2a58b61) | [b7a43d4](https://github.com/sonic-net/sonic-buildimage/commit/b7a43d412bdf41211335d00b2890b9ade61db980) | [ba93c34](https://github.com/sonic-net/sonic-buildimage/commit/ba93c34e15f23163390a338d0b6c088584cacc49) | [55f3b56](https://github.com/sonic-net/sonic-buildimage/commit/55f3b56dfbd1494d40085c954949607bdfeb2d24) |
| sonic-swss | [7bccf36](https://github.com/sonic-net/sonic-swss/commit/7bccf36f21bad27895f52c6872675f07a3640fb5) | [77f2a9c](https://github.com/sonic-net/sonic-swss/commit/77f2a9c663ed60c3da00e71e604d0d211f56263d) | [4adc1f7](https://github.com/sonic-net/sonic-swss/commit/4adc1f713fdcc57a9241a6786ad13c895f06f661) | [177c7a0](https://github.com/sonic-net/sonic-swss/commit/177c7a009f5e91a74665c9059773a0d6eff210d0) |
| sonic-sairedis | [72a1b69](https://github.com/sonic-net/sonic-sairedis/commit/72a1b69deb871b7cedbd4c450cf5a7c457787904) | [18d5724](https://github.com/sonic-net/sonic-sairedis/commit/18d5724e4df8d18d38ad55f750a0e51ce08324e2) | [3a898d3](https://github.com/sonic-net/sonic-sairedis/commit/3a898d3115f4ab120dccb330d2b5b83c20022099) | [a1451b4](https://github.com/sonic-net/sonic-sairedis/commit/a1451b4e4f0d59d561922bd934af540ce07991dc) |
| FRR (`rules/frr.mk`) | 10.7.1 | 10.7.1 | 10.5.4 | 10.4.1 |
| FRR IPv4 and IPv6 `segments` with `encap-behavior` | Yes ([L677](https://github.com/FRRouting/frr/blob/frr-10.7.1/staticd/static_vty.c#L677)) | Yes (same FRR) | Yes ([L598](https://github.com/FRRouting/frr/blob/frr-10.5.4/staticd/static_vty.c#L598)) | Yes ([L598](https://github.com/FRRouting/frr/blob/frr-10.4.1/staticd/static_vty.c#L598)) |
| fpmsyncd steering handler with SID-list refcount | Yes | Yes ([L1412](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fpmsyncd/routesync.cpp#L1412)) | Yes ([L1207](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/fpmsyncd/routesync.cpp#L1207)) | Yes ([L1134](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/fpmsyncd/routesync.cpp#L1134)) |
| fpmsyncd rejects multipath steering routes (B-3) | Yes | Yes ([L1195](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fpmsyncd/routesync.cpp#L1195)) | Yes ([L960](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/fpmsyncd/routesync.cpp#L960)) | Yes ([L920](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/fpmsyncd/routesync.cpp#L920)) |
| fpmsyncd DEL decrements the SID list in the message (B-1) | Yes | Yes ([L1603](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fpmsyncd/routesync.cpp#L1603)) | Yes ([L1398](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/fpmsyncd/routesync.cpp#L1398)) | Yes ([L1325](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/fpmsyncd/routesync.cpp#L1325)) |
| `SRV6_SID_LIST_TABLE` not in the warm start helper (B-5) | Yes | Yes | Yes | Yes |
| `dplane_fpm_sonic` sends only the first SID (B-2) | Yes | Yes ([L2743](https://github.com/sonic-net/sonic-buildimage/blob/b7a43d412bdf41211335d00b2890b9ade61db980/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2743)) | Yes ([L1799](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1799)) | Yes ([L1788](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1788)) |
| Encap source loop (B-4) | Yes | Yes ([L2717](https://github.com/sonic-net/sonic-buildimage/blob/b7a43d412bdf41211335d00b2890b9ade61db980/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2717)) | Yes ([L1773](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1773)) | Yes ([L1762](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1762)) |
| srv6orch default type `ENCAPS_RED` | Yes | Yes ([L1136](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/orchagent/srv6orch.cpp#L1136)) | Yes ([L1084](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/srv6orch.cpp#L1084)) | Yes ([L1081](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/orchagent/srv6orch.cpp#L1081)) |
| routeorch `segment`/`seg_src` equal-length check | Yes | Yes ([L1079](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/orchagent/routeorch.cpp#L1079)) | Yes ([L941](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/routeorch.cpp#L941)) | Yes ([L942](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/orchagent/routeorch.cpp#L942)) |
| VPP SAI SID list type mapping | Yes | Yes ([L293](https://github.com/sonic-net/sonic-sairedis/blob/18d5724e4df8d18d38ad55f750a0e51ce08324e2/vslib/vpp/SwitchVppSRv6.cpp#L293)) | Yes ([L292](https://github.com/sonic-net/sonic-sairedis/blob/3a898d3115f4ab120dccb330d2b5b83c20022099/vslib/vpp/SwitchVppSRv6.cpp#L292)) | Yes ([L287](https://github.com/sonic-net/sonic-sairedis/blob/a1451b4e4f0d59d561922bd934af540ce07991dc/vslib/vpp/SwitchVppSRv6.cpp#L287)) |

So the module runs on all four branches with the same expected results. No case expects a branch-specific result. The HW runs of TC-7.6 and TC-7.3 `warm_reboot` use the skip condition of `srv6/test_srv6_warmboot.py` (Spectrum-5 or newer with a master or `202611`+ image, [Testbed](#testbed-and-applicability)), so on HW they are skipped on `202605` and `202511` images.

## Existing Coverage and Gap Analysis

Checked on sonic-mgmt master [c94588a](https://github.com/sonic-net/sonic-mgmt/commit/c94588a7f539024de2b1074d4b3097a3cda4a0d4) on 12/23/2026. `git grep -n -i -E "H\.Encaps|h_encaps|encaps\.red|SRV6_SID_LIST|SRV6_SIDLIST|sidlist|seg_src|segments "` over `tests`, `docs` and `ansible/roles` finds no steering test or plan (the only `segments` hits are unrelated: LPM, TCP, BGP confederation, GCU paths). A GitHub search of open sonic-mgmt pull requests for `srv6` (44 results) and for `"H.Encaps" OR "sid list" OR sidlist OR "SID-list" OR "encaps.red" OR "head-end"` finds one related PR, [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689), and the stale SR-TE policy test [sonic-mgmt PR 15846](https://github.com/sonic-net/sonic-mgmt/pull/15846) (2024). No test plan PR exists.

| Source | What it covers | Gap that this plan fills |
| ------ | -------------- | ------------------------ |
| [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) (open since 12/13/2025, head [d2ae185](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py), 1 file, t0 and t1, control plane only, no plan) | Six tests: IPv4 and IPv6 over one SID, over three SIDs, over two SID lists (ECMP). Each configures FRR with `vtysh`, checks that the APPL_DB `SRV6_SID_LIST_TABLE` key and `path` and the `ROUTE_TABLE` key exist, and after cleanup that the `ROUTE_TABLE` key is gone | See the table below. No ASIC_DB, no exact field values, no SID-list removal, no sharing, change, VRF, negative, restart or data plane checks |
| [SRv6-static-ptf-testplan.md](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/srv6/SRv6-static-ptf-testplan.md) and `tests/srv6` (`test_srv6_static_config.py`, `test_srv6_dataplane.py`, `test_srv6_qos.py`, `test_srv6_warmboot.py`, `test_srv6_vlan_forwarding.py`) | Endpoint behaviors only (uN, uA, uDT46 MY_SID entries from CONFIG_DB), their data plane, QoS, warm reboot | The DUT is never a head-end there. Section 6 of this plan reuses their uN setup for coexistence |
| [SRv6-phoenixwing-ptf-testplan.md](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/srv6/SRv6-phoenixwing-ptf-testplan.md) and `tests/srv6/test_srv6_basic_sanity.py` | SRv6 VPN, SR-TE policies with candidate paths and S-BFD, end to end on the 7-node vSONiC testbed | Policies there are named SID lists of an SR-TE policy (a different FRR message, see Out of scope), checked by end-to-end traffic only. No DUT-level check of the static `segments` path, `SRV6_SID_LIST_TABLE`, the refcount or the SAI objects |
| Our [SRv6 Path Tracing Midpoint plan](https://github.com/sonic-net/sonic-mgmt/pull/30151) (open) | PT midpoint on ports | No overlap |
| sonic-swss DVS [tests/test_srv6.py L1492-L1740](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_srv6.py#L1492-L1740), [L460-L640](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_srv6.py#L460-L640) | One IPv4 and one IPv6 steering route in a VRF (a kernel route `encap seg6` on a dummy `sr0`), APPL_DB and ASIC_DB; APPL_DB-written SID lists and routes for orchagent | The ASIC_DB checks are inside `for fv in fvs: if fv[0] == ...` loops, so a missing attribute passes. The encap source is on `lo`, so it does not show B-4. No sharing, change, ECMP, restart or traffic |

How this plan uses [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) (line numbers at head [d2ae185](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py)):

| Test in that PR | What it already automates | This plan |
| ------------- | ------------------------- | --------- |
| `test_ipv4_single_sid_steering`, `test_ipv6_single_sid_steering` ([L24-L153](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L24-L153)) | APPL_DB SID-list key and `path`, `ROUTE_TABLE` key, `ROUTE_TABLE` key removed after cleanup | TC-1.1 and TC-1.2 step 2 (APPL_DB presence) are **already automated** there and are not repeated. This plan adds the exact field sets (the PR checks `segment` only when `hget` succeeds, [L66-L71](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L66-L71)), `seg_src`, the ASIC_DB chain, and the removal of the SID list and of every SAI object (TC-1.5) |
| `test_ipv4_multi_sid_steering`, `test_ipv6_multi_sid_steering` ([L156-L298](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L156-L298)) | Intended: a SID list of three SIDs | Not reused as is. The PR passes the SIDs comma-separated in one `segments` word ([L184-L185](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L184-L185)); `staticd` splits the `segments` word on `/` ([static_vty.c L383-L394](https://github.com/FRRouting/frr/blob/frr-10.7.1/staticd/static_vty.c#L383-L394)), so the word is one string that is not an IPv6 address. With `/`, `dplane_fpm_sonic` still sends only the first SID (B-2). TC-3.1 uses `/` and checks the full list |
| `test_ipv4_multi_sid_list_steering`, `test_ipv6_multi_sid_list_steering` ([L301-L450](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L301-L450)) | Intended: ECMP over two SID lists (two static next hops) | The PR adds the first route, waits 5 s, then adds the second ([L327-L332](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L327-L332)). The first route is single-path and is programmed (SID list `fc00:0:1:e010::`, `ROUTE_TABLE:10.3.1.0/24`). The second makes the route multipath; `dplane_fpm_sonic` sends a multipath UPDATE and fpmsyncd drops it (B-3), so APPL_DB keeps the first entry. The `ROUTE_TABLE` presence check ([L343-L344](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L343-L344)) and the `segment` check, which accepts either SID ([L350-L354](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L350-L354)), still pass; the assertion that fails is the second SID list `SRV6_SID_LIST_TABLE:fc00:0:1:e020::` ([L338-L340](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L338-L340)) (derived from code, not run). TC-3.2 requires both lists in `segment` and keeps the scenario as its own case, so that a mark covers only it |
| All six | Each writes CONFIG_DB `SRV6_MY_LOCATORS\|loc1` and an FRR uN SID, and deletes `loc1` at the end ([L38](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L38), [L82](https://github.com/cscarpitta/sonic-mgmt/blob/d2ae185ba737437270159bc38473464135e611d1/tests/srv6/test_srv6_steering.py#L82)) | The steering path does not read locators. This plan creates no locator, and leaves `loc1` (also used by the `tests/srv6` uN fixture) alone (Q2) |

The plan is written so that its section 1 to 3 cases can be added to `tests/srv6/test_srv6_steering.py` of [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) once it merges, instead of a second module (see [Automation Notes](#automation-notes)).

## Scope

### In scope

- FRR static steering (`ip route`/`ipv6 route ... segments`) in the default VRF and in a VRF: APPL_DB, ASIC_DB, removal.
- SID-list sharing, reference counting, SID change, segment removal, BGP fallback.
- SID lists with several SIDs, ECMP over SID lists, `encap-behavior` from FRR.
- The encapsulation source address.
- The APPL_DB controller interface: `type` `encaps` and `encaps.red`, several SIDs, ECMP, several sources, ordering, in-place updates, invalid input that orchagent rejects with a log.
- Coexistence with uN MY_SIDs and with a BGP route for the same prefix.
- bgp restart, bgp warm restart, swss restart, `config reload`, warm reboot, cold reboot; `split` routing config mode persistence (own testbed).
- Data plane on VPP and SRv6-capable hardware: H.Encaps.Red and H.Encaps, IPv4 and IPv6 payload, one and three SIDs, uSID carrier, ECMP, outer DSCP.

### Out of scope

- SR-TE policies (`pathd`, named SID lists). `dplane_fpm_sonic` sends them as `RTM_NEWSIDLIST`/`RTM_DELSIDLIST` ([dplane_fpm_sonic.c L119-L120, L3366-L3420](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L119-L3420)); fpmsyncd has no handler for these types. Covered by the Phoenixwing plan end to end.
- SRv6 VPN (BGP `vpn_sid`, PIC context) and END.B6 behaviors.
- FRR next-hop-group mode (`DEVICE_METADATA|localhost` `nexthop_group` `enabled`): with it, `dplane_fpm_sonic` sends steering routes through the VPN encoder ([L2805-L2816](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2805-L2816)), a different path. All cases run with the default (disabled).
- Northbound ZMQ between fpmsyncd and orchagent (fpmsyncd then writes every field, also empty ones, [routesync.cpp L1252-L1293](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1252-L1293)). All cases run with the default (off).
- APPL_DB input that is not a valid IPv6 address in `path` or `seg_src`: orchagent parses it with `IpPrefix`/`IpAddress`, which throw ([ipaddress.cpp L14-L30](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/ipaddress.cpp#L14-L30)), and `Srv6Orch::doTask` has no `try` ([srv6orch.cpp L2860-L2913](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L2860-L2913)). The plan does not run a step that may stop orchagent on a shared DUT (Q6).
- Multi-ASIC (the modules skip multi-ASIC DUTs, see [Automation Notes](#automation-notes)) and VOQ chassis (see the matrix).

## Current Implementation Notes

These notes come from reading the code at the pinned commits. B-x items are listed in [Bugs and Gaps Found](#bugs-and-gaps-found).

1. **No CONFIG_DB path, so FRR running config only.** The HLD CONFIG_DB tables `SRV6_SID_LIST`, `SRV6_POLICY` and `SRV6_STEER` ([HLD L137-L270](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L137-L270)) have no YANG model ([sonic-srv6.yang L26-L169](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-srv6.yang#L26-L169)), no bgpcfgd manager and no swss consumer; `STATIC_ROUTE` has no `segments` field. This matches the HLD phase 1 ("Controller will update SRV6 related tables in APPL_DB directly", [L135](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L135)), so it is not listed as a bug. In the default `separated` routing config mode a `vtysh` steering route is lost at every bgp start ([docker_init.sh L72-L99](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L72-L99)). Section 7 therefore checks that the state is cleaned, not kept; TC-7.7 checks persistence in `split` mode.
2. **Only the first SID reaches SONiC (B-2).** Both steering encoders put `seg6_segs->seg[0]` in the one `VPN_SID` attribute ([L2555-L2556](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2555-L2556), [L2767-L2770](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2767-L2770)), and fpmsyncd reads one address ([routesync.cpp L471-L497](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L471-L497)). `segments A/B/C` becomes the SID list `A`, and routes over `A/B/C` and `A/D` share the list `A`. A uSID carrier is one address, so it is passed whole (TC-1.3).
3. **Multipath is dropped (B-3).** `dplane_fpm_sonic` encodes a route with two SRv6 next hops as `RTA_MULTIPATH` ([L2661-L2711](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2661-L2711)); fpmsyncd logs NOTICE `Multipath SRv6 routes aren't supported` and then NOTICE `SRv6 Route issue with RouteTable msg: ...` and writes nothing ([routesync.cpp L1209-L1214, L1576-L1583](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1209-L1583)). The same applies to the DEL half of an UPDATE, so APPL_DB keeps the previous state of the prefix. routeorch and srv6orch do support ECMP over SID lists from APPL_DB ([routeorch.cpp L2522-L2550](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2522-L2550)), TC-5.3.
4. **Encap source (B-4, [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939)).** The comment says "by default, we use the loopback address as encap source address", but the loop walks every interface of the default VRF and keeps overwriting the result; `break` leaves only the inner loop ([L2741-L2761](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2741-L2761)). The loop takes any IPv6 address except `::1` and link-local `fe80::/10` ([L2753-L2755](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2753-L2755)), so site-local `fec0::/10` and ULA addresses count too; in kernel terms, every address except `scope host` and `scope link`. The result is the first such address of the interface that sorts last ([if.c L71-L105](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/if.c#L71-L105)) among those that have one: `eth0` if the management port has such an address (on KVM the site-local `ansible_hostv6` of the minigraph, for example `fec0::ffff:afa:1` on vlab-01, [veos_vtb L148](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/veos_vtb#L148), [minigraph_dpg.j2 L81, L93-L100](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/templates/minigraph_dpg.j2#L81-L100)), else `docker0` with `fd00::1` (dockerd runs with `--ipv6=true --fixed-cidr-v6=fd00::/80`, [docker.service.conf L14](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/docker/docker.service.conf#L14)) when `eth0` has none or is in the management VRF. Both sort after `Loopback0`, `Vlan1000` and the `PortChannel` interfaces, so neither of these is the source. `lo` has only `::1` on SONiC. If no interface has such an address, `seg_src` is `::`. In the DVS test the address is on `lo`, which sorts last there, so the test passes.
5. **SID-list leak on route change (B-1).** For an UPDATE, the DEL half is encoded from `dplane_ctx_get_ng()`, which is the **new** next hop group ([dplane_fpm_sonic.c L3885-L3917](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3885-L3917), [L2666](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2666), [zebra_dplane.c L2423-L2429](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/zebra_dplane.c#L2423-L2429)). fpmsyncd decrements the SID list named in the DEL ([routesync.cpp L1591-L1627](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1591-L1627)). So: SID `A` to SID `B` decrements `B` (WARN `SID list 'B' not found in the map.`) and never `A`; removing the segments, or a BGP route taking over the prefix, sends a plain DEL that never decrements `A`. `A` stays in APPL_DB with refcount 1 and orchagent keeps the SAI SID list. If `B` is already shared by another prefix with refcount 1, the DEL drops it to 0 and fpmsyncd deletes `B` from APPL_DB before it sets it again.
6. **SID lists are not reconciled after a warm restart (B-5).** `m_srv6SidListTable` is not registered with the warm start helper ([routesync.cpp L183-L194](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L183-L194)) and the refcount map is in memory ([routesync.h L333](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.h#L333)). After a bgp warm restart or a warm reboot, a steering route that zebra does not replay is removed from `ROUTE_TABLE` by the reconciliation, but its SID list stays in APPL_DB and ASIC_DB and nothing deletes it later. The HLD lists only `ROUTE_TABLE` and `SRV6_MY_SID_TABLE` for reconciliation ([L767-L796](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L767-L796)) but requires warm restart of the BGP container in general ([L121-L125](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L121-L125)).
7. **`encap-behavior` is ignored (G-1).** FRR accepts `encap-behavior H_Encaps` and `H_Encaps_Red` ([static_nb_config.c L454-L506](https://github.com/FRRouting/frr/blob/frr-10.7.1/staticd/static_nb_config.c#L454-L506)), but `dplane_fpm_sonic` sends no behavior, fpmsyncd writes no `type`, and srv6orch uses `ENCAPS_RED` for an absent type ([srv6orch.cpp L1134-L1143](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1134-L1143)). The HLD puts H.Encaps in a later phase ([L90](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L90)); the gap is that FRR accepts the keyword and SONiC silently programs the other behavior.
8. **`ROUTE_TABLE` fields.** fpmsyncd writes no `nexthop`/`ifname`, so routeorch builds the next hop key with address `0.0.0.0` and uses the per-source tunnel ([routeorch.cpp L1084-L1093](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1084-L1093), [srv6orch.cpp L1020-L1054](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1020-L1054)). The interface in the `vtysh` command does not reach the ASIC; the ASIC routes the packet on the outer destination (the first SID). The data plane cases add a route for the SID block for this reason.
9. **Type change in place is ignored.** `SAI_SRV6_SIDLIST_ATTR_TYPE` is create-only and the update path sets only `SEGMENT_LIST` ([srv6orch.cpp L1153-L1167](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1153-L1167)). TC-5.8 records this.
10. **Deleting a SID list in use.** `deleteSidList()` returns `task_need_retry` with NOTICE `segment object <name> referenced by other nexthops: count <n>, not deleting`, and `doTaskSidTable()` then logs ERR `Failed to delete sid <name>` on every retry until the last next hop goes ([srv6orch.cpp L1182-L1187, L1224-L1233](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1182-L1233)).

## Testbed and Applicability

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t0` or `vms-kvm-t1-lag` (vs) | Sections 1 to 7 (control plane). The vs SAI accepts the SRv6 SID list, tunnel and next hop objects, as the DVS test shows on vs. No data plane: KVM forwarding is the Linux kernel, which uses the zebra kernel route (encap via the `vtysh` interface), not the ASIC_DB objects. `tests/srv6` skips its data plane module on vs for the same reason ([tests_mark_conditions.yaml L5741-L5750](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5741-L5750)) |
| KVM t0 with SONiC-VPP (`asic_type` `vpp`) | Sections 1 to 8. The VPP SAI turns the SID list, tunnel and route into a VPP SR policy and steering entry ([SwitchVppSRv6.cpp](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppSRv6.cpp#L277-L562)). Two VPP limits from code: `ENCAPS` and `ENCAPS_RED` are not told apart, and the encap source is one global value (the last tunnel source set wins). The cases that depend on them are their own cases (TC-8.6, TC-8.7, TC-8.10). Every steering route add and delete also sets the global encap source ([SwitchVppSRv6.cpp L426-L436, L494-L512](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppSRv6.cpp#L426-L512)), so the module restores it (restore table). ECMP over SID lists is not programmed by the VPP SAI (G-3): TC-5.3 and TC-8.8 do not run on VPP. Section 7 needs an exclusive VPP testbed |
| Physical t0 or t1 with an SRv6-capable ASIC | All sections. The platforms that run `tests/srv6` today are Mellanox SPC4 and later and Broadcom TH5, TH6 and Q3D SKUs (same mark conditions); whether each SAI supports the head-end objects (SID list, SRv6 tunnel, `SRV6_SIDLIST` next hop) was not verified (Q1). The warm-reboot runs (TC-7.6, TC-7.3 `warm_reboot`) use the skip condition of `srv6/test_srv6_warmboot.py`: they run only on Mellanox/NVIDIA Spectrum-5 or newer (`asic_gen` not `spc1` to `spc4`) with a master or `202611`+ image ([tests_mark_conditions.yaml L5802-L5808](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5802-L5808), [test_srv6_warmboot.py L34-L36](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/test_srv6_warmboot.py#L34-L36)), so a platform limit does not show as a steering failure |
| PTF | Section 8 sends from a downstream port and captures on the upstream ports, as `tests/srv6` does |

Config mode for every case (R-15): `docker_routing_config_mode` `separated` (the default; TC-7.7 alone uses `split`), FRR next-hop-group mode disabled, northbound ZMQ off, no `SRV6_MY_LOCATORS` needed. Neighbor type (EOS, cEOS, vSONiC) does not matter: the cases use only the BGP sessions and PTF ports of the topology.

## Setup and Restore

### Test constants

| Item | Value | Why |
| ---- | ----- | --- |
| `UP_A`, `UP_B` | Two upstream BGP neighbors chosen by `minigraph_neighbors` role (t0: T1 neighbors over PortChannels; t1: T2 neighbors), with their DUT L3 interface `IF_A`/`IF_B`, neighbor IPv6 address `NBR6_A`/`NBR6_B`, neighbor IPv4 address `NBR4_A` and PTF ports `PTF_A`/`PTF_B` (all members). Both interfaces oper up at start | The SID block routes and the `vtysh` interface |
| `PTF_SRC` | A downstream PTF port chosen by topology role: t0, the PTF port of a `Vlan1000` member (`minigraph_vlans` and `minigraph_ptf_indices`); t1, the PTF port of an interface whose `minigraph_neighbors` entry is a T0. It must not be in `PTF_A`, `PTF_B` or the uN ports of TC-8.11. `get_ptf_src_port_and_dut_port_and_neighbor()` is not used for it: it returns the first interface with an LLDP neighbor, which is an upstream port on t0 ([srv6_utils.py L730-L752](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/srv6_utils.py#L730-L752)) | Section 8 sender |
| SIDs | `SID_A` `fcbb:bbbb:20::`, `SID_B` `fcbb:bbbb:21::`, `SID_C` `fcbb:bbbb:22::`, `SID_D` `fcbb:bbbb:30::`, `SID_E` `fcbb:bbbb:31::`, carrier `USID` `fcbb:bbbb:20:21:22::` | Inside the `fcbb:bbbb::/32` block of `tests/srv6`, outside its `fcbb:bbbb:1::/48` and `fcbb:bbbb:2::/48` ([conftest.py L186-L199](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/conftest.py#L186-L199)) |
| Leaked-list SIDs | `LEAK_1`..`LEAK_6`, see [Leaked SID lists](#leaked-sid-lists) | B-1 isolation |
| SID block routes (`FRR_UNDERLAY`) | `ipv6 route fcbb:bbbb:20::/44 <NBR6_A>` and `ipv6 route fcbb:bbbb:30::/44 <NBR6_B>` in `vtysh` | Encapsulated packets leave on a known port (note 8) |
| FRR prefixes | `P4_1` `198.51.100.0/26`, `P4_2` `198.51.100.64/26`, `P4_3` `198.51.100.128/26`; `P6_1` `2001:db8:5e:1::/64`, `P6_2` `2001:db8:5e:2::/64` | Documentation ranges, not in any route table of the topology |
| APPL_DB prefixes | `Q4_1` `203.0.113.0/26`, `Q4_2` `203.0.113.64/26`, `Q6_1` `2001:db8:5f:1::/64` | Never configured in FRR, so fpmsyncd never touches them |
| APPL_DB SID list names | `srv6steer_l1`, `srv6steer_l2`, `srv6steer_l3` | Names, as in the HLD (`seg1`); they cannot collide with fpmsyncd keys, which are IPv6 strings |
| `SRC_LO` | The IPv6 address of `Loopback0` (from `LOOPBACK_INTERFACE`); `seg_src` of every APPL_DB route | Stable source |
| `SRC_2` | `fc00:10::5`, not a DUT address | Second source in TC-5.4 |
| `VRF_T` | The first unused name in `Vrf_srv6steer0`..`Vrf_srv6steer9` (not a `VRF` key and no kernel netdev at start) | TC-1.4. fpmsyncd needs the `Vrf` prefix ([routesync.cpp L1512-L1522](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1512-L1522)) |
| Poll limits (this plan's choice) | FRR and APPL_DB 30 s, ASIC_DB 60 s, polled every 1 s with `wait_until`; restart cases 300 s for the services and for `reconciled` | As in our other plans |
| Packets (this plan's choice) | 100 per check, all must arrive (PTF, no other traffic); ECMP 200 flows with different UDP source ports | |

Preflight (fails the module, it does not skip): none of the prefixes, SIDs, block routes or names above is in `show ip route`/`show ipv6 route`, APPL_DB `ROUTE_TABLE`, `SRV6_SID_LIST_TABLE`, `SRV6_MY_SID_TABLE` or CONFIG_DB `VRF`; `IF_A` and `IF_B` are oper up; `nexthop_group` is not `enabled`.

### Standard checks

| Check | How |
| ----- | --- |
| **B0 baseline** | Before each case: the sets of ASIC_DB keys `SAI_OBJECT_TYPE_SRV6_SIDLIST`, `SAI_OBJECT_TYPE_TUNNEL` with `SAI_TUNNEL_ATTR_TYPE` `SAI_TUNNEL_TYPE_SRV6`, `SAI_OBJECT_TYPE_NEXT_HOP` with `SAI_NEXT_HOP_ATTR_TYPE` `SAI_NEXT_HOP_TYPE_SRV6_SIDLIST`, `SAI_OBJECT_TYPE_NEXT_HOP_GROUP`, and the APPL_DB `SRV6_SID_LIST_TABLE` keys. Later checks compare with B0 only (other SRv6 state on the DUT is recorded, not asserted) |
| **S1 FRR(prefix, n)** | `vtysh -c "show ip route <prefix> json"` (`show ipv6 route` for IPv6): the prefix has a route with `protocol` `static`, `selected` `true` and n next hops |
| **S2 APPL route(key, seg, src)** | `sonic-db-cli APPL_DB hgetall "ROUTE_TABLE:<key>"` returns exactly `{segment: <seg>, seg_src: <src>}`. Key: `<prefix>` in the default VRF, `<vrf>:<prefix>` in a VRF |
| **S3 APPL SID lists(set)** | The `SRV6_SID_LIST_TABLE` keys added since B0 are exactly `set`; each FRR-path key has exactly `{path: <key>}` |
| **S4 ASIC chain(prefix, vrf, segs, type, src)** | The `SAI_OBJECT_TYPE_ROUTE_ENTRY` key with `"dest":"<prefix>"` and the VRF's virtual router OID exists; its `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` is a `NEXT_HOP` with `SAI_NEXT_HOP_ATTR_TYPE` `SAI_NEXT_HOP_TYPE_SRV6_SIDLIST`; its `SAI_NEXT_HOP_ATTR_SRV6_SIDLIST_ID` is an `SRV6_SIDLIST` with `SAI_SRV6_SIDLIST_ATTR_SEGMENT_LIST` `<n>:<segs>` and `SAI_SRV6_SIDLIST_ATTR_TYPE` `<type>`; its `SAI_NEXT_HOP_ATTR_TUNNEL_ID` is a `TUNNEL` with `SAI_TUNNEL_ATTR_TYPE` `SAI_TUNNEL_TYPE_SRV6` and `SAI_TUNNEL_ATTR_ENCAP_SRC_IP` `<src>`. A missing attribute fails the check |
| **S5 ASIC count(l, t, h)** | Objects added since B0: l SID lists, t SRv6 tunnels, h SRv6 next hops |
| **S6 clean** | S5(0, 0, 0); no added `NEXT_HOP_GROUP`; no test prefix in FRR, `ROUTE_TABLE` or ASIC_DB `ROUTE_ENTRY`; `SRV6_SID_LIST_TABLE` keys equal to B0 |
| **S7 logs** | LogAnalyzer around each case: no ERR or WARN from `orchagent`, `syncd` or `fpmsyncd` except those the case lists. Levels: orchagent and fpmsyncd log NOTICE and above by default; INFO lines (for example `Use default sidlist type: ENCAPS_RED`, [srv6orch.cpp L1136](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1136)) are not used |
| **S8 route_check** | `sudo route_check.py` exits 0 (APPL_DB and ASIC_DB routes agree; static FRR routes are not in its offload check) |

### Restore on a shared DUT

| Artifact written | Restore step | Verified by |
| ---------------- | ------------ | ----------- |
| FRR steering and block routes (list `FRR_ADDED`, each command added to the list before it is sent) | In `finally`, the `no` form of each command in reverse order. Never `write memory` (sections 1 to 7) | S6; `vtysh -c "show running-config"` static lines equal to the start snapshot |
| APPL_DB rows (list `APPL_ADDED`) | `swssconfig` with `"OP": "DEL"`, `ROUTE_TABLE` rows first and then `SRV6_SID_LIST_TABLE` rows (the other order makes orchagent retry, note 10) | S6 |
| CONFIG_DB `VRF\|<VRF_T>` (only if the case created it) | `sonic-db-cli CONFIG_DB del "VRF\|<VRF_T>"` after its routes are gone | No `VRF_TABLE:<VRF_T>` in APPL_DB, virtual router count as at B0 |
| CONFIG_DB uN entries of TC-6.1 (`SRV6_MY_LOCATORS\|srv6steer_loc`, `SRV6_MY_SIDS\|srv6steer_loc\|fcbb:bbbb:1::/48`, `STATIC_ROUTE` rows), written directly and only when absent at start | `del` of exactly these keys; no `config save` (the `tests/srv6` fixture runs `config save -y`, [conftest.py L200, L223](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/conftest.py#L200-L223), so it is not reused) | Keys absent; no added `MY_SID_ENTRY` in ASIC_DB |
| STATE_DB `WARM_RESTART_ENABLE_TABLE\|system`, `\|swss` and `\|bgp` `enable` (section 7, TC-8.12) | Record value and presence at module start. The service scripts take the warm path when the system or the service flag is `true` ([swss.sh L53-L62](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L53-L62), [bgp.sh L9-L18](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/bgp.sh#L9-L18)), so cold cases delete the `enable` field of `system` and of the restarted service first, and TC-7.2 and TC-7.3 `bgp_warm_restart` set `\|bgp` to `true`. In `finally` write each recorded value back, or `hdel` the field if it was absent (`config warm_restart disable` writes `false`, it does not restore absence) | Value and presence as recorded |
| VPP global SR encap source (KVM VPP) | At module start record it with the VPP CLI `show sr encaps source addr` (`vppctl` in the container that runs VPP); in teardown `set sr encaps source addr <recorded>`. If the CLI is not available on the image, the VPP runs need an exclusive VPP testbed (Q10) | `show sr encaps source addr` as recorded |
| APPL_DB route that orchagent did not program (TC-5.5 stopped before step 2, TC-5.10 `empty_path`) | Write the owned SID list with a valid path (`fcbb:bbbb:20::`) first, wait for S4, then delete the route row and the list. `createSrv6NexthopWithoutVpn()` creates the tunnel before it checks the list ([srv6orch.cpp L1020-L1049](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1020-L1049)) and deleting a route that was never programmed returns early ([routeorch.cpp L3262-L3288](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L3262-L3288)), so deleting the row alone leaves the tunnel | S6 |
| Running CONFIG_DB and saved `/etc/sonic/config_db.json` | At module start (section 7 and TC-8.12 also check before each case, see the section 7 preconditions): `sonic-cfggen -d --print-data > /home/admin/srv6steer_running.json` and the SHA-256 of the saved file. TC-7.5 reloads the running snapshot (`config reload -y -f /home/admin/srv6steer_running.json`), not the saved file, so unsaved config of other users is kept. No `config save` except in TC-7.7. At the end: saved-file hash as recorded, snapshot file removed | Hash; `sonic-cfggen -d --print-data` equal to the snapshot, table by table |
| TC-7.7 only: `DEVICE_METADATA\|localhost` `docker_routing_config_mode` (value and presence), `/etc/sonic/frr/*.conf`, saved `config_db.json` | Back up all three before the case (files copied to `/home/admin/srv6steer_backup/` with their hashes); in `finally` copy them back and `config reload -y -f /home/admin/srv6steer_running.json` | Hashes; mode as recorded; S6 |
| Service restarts | Every bgp and swss restart uses `restart_service_with_startlimit_guard()`, which runs `systemctl reset-failed` first ([dut_utils.py L170-L200](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L170-L200)). The leak recovery adds one bgp restart at the end of the section 1 to 6 module on an exclusive testbed. Section 7 starts bgp 5 times without a reboot in between (TC-7.1, TC-7.2, TC-7.3 `bgp_warm_restart`, and TC-7.4 and TC-7.5 as a swss dependent), which can be within 1200 s on a fast DUT, above `StartLimitBurst=3`. TC-8.12 (exclusive, section 8 module) adds one swss start with bgp as a dependent | `systemctl is-active bgp swss` = `active` after each case |

### Leaked SID lists

B-1 leaves the old SID list of a changed route in APPL_DB and ASIC_DB, and fpmsyncd keeps its in-memory count of 1 for it ([routesync.h L333](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.h#L333)). When the count is not zero, a new route over the same SID only increments it and fpmsyncd does not write the list again ([routesync.cpp L1635-L1656](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1635-L1656)). So deleting the leaked APPL_DB row cleans APPL_DB and ASIC_DB but not fpmsyncd: a later route over that SID would point to a list that is never written. The cases that change a route (TC-2.4, TC-2.5, TC-6.2, TC-8.5) therefore use their own SIDs, which no other case and no later run uses:

| Name | Old SID (leaks) | New SID | Case |
| ---- | --------------- | ------- | ---- |
| `LEAK_1` | `fcbb:bbbb:23:<RUN_ID>::` | `fcbb:bbbb:24:<RUN_ID>::` | TC-2.4 |
| `LEAK_2` | `fcbb:bbbb:25:<RUN_ID>::` | `fcbb:bbbb:26:<RUN_ID>::` | TC-2.5 `sid_change` |
| `LEAK_3` | `fcbb:bbbb:27:<RUN_ID>::` | none (plain next hop) | TC-2.5 `segments_removed` |
| `LEAK_4` | `fcbb:bbbb:28:<RUN_ID>::` | none (BGP route) | TC-2.5 `bgp_takes_over` |
| `LEAK_5` | `fcbb:bbbb:29:<RUN_ID>::` | none (BGP route) | TC-6.2 |
| `LEAK_6` | `fcbb:bbbb:2a:<RUN_ID>::` | `fcbb:bbbb:2b:<RUN_ID>::` | TC-8.5 |

`RUN_ID` is a random value in `1`..`ffff`, chosen at module start and logged; all these SIDs are inside `fcbb:bbbb:20::/44`, so the block route covers them.

Recovery, in the restore of each of these cases:

1. `swssconfig` DEL of `SRV6_SID_LIST_TABLE:<old SID>`; orchagent removes the SAI list (no next hop uses it any more). Then S6.
2. Add the SID to `LEAKED_SIDS` (logged). No later step uses it.
3. On an exclusive testbed, the module teardown restarts bgp once (`restart_service_with_startlimit_guard()`) when `LEAKED_SIDS` is not empty; the new fpmsyncd starts with an empty count. On a shared DUT it does not restart bgp (a bgp start drops the `vtysh` config of other users, note 1); the stale counts stay until the next fpmsyncd restart and affect only these run-unique SIDs.

After a warm restart (TC-7.3) fpmsyncd is a new process with an empty count, so step 1 alone is a full recovery there.

## Test Cases

Each case records B0 first, runs S7 around its steps and S8 after them (unless it says otherwise), and ends with its own restore and S6. Expected results are derived from the code at the pinned commits; none was run on a device.

### 1. FRR steering, control plane

KVM vs, KVM VPP, HW.

#### TC-1.1 IPv4 prefix over one SID

1. `vtysh -c "configure terminal" -c "ipv6 route fcbb:bbbb:20::/44 <NBR6_A>" -c "ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20::"`.
2. S1(`P4_1`, 1); APPL_DB key `ROUTE_TABLE:198.51.100.0/26` and `SRV6_SID_LIST_TABLE:fcbb:bbbb:20::` exist. This step is **already automated** by `test_ipv4_single_sid_steering` of [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689); this plan does not add a second copy.
3. S2(`198.51.100.0/26`, `fcbb:bbbb:20::`, `SRC_FRR`), where `SRC_FRR` is the `seg_src` value read here and checked in section 4. S3({`fcbb:bbbb:20::`}).
4. S4(`198.51.100.0/26`, default, `fcbb:bbbb:20::`, `SAI_SRV6_SIDLIST_TYPE_ENCAPS_RED`, `SRC_FRR`); S5(1, 1, 1).

Expected: all checks pass. The case fails if fpmsyncd adds `nexthop` or `ifname`, writes no `seg_src`, uses another key for the SID list, or if any object of the ASIC chain is missing or has another value.

#### TC-1.2 IPv6 prefix over one SID

1. As TC-1.1 with `ipv6 route 2001:db8:5e:1::/64 <IF_A> segments fcbb:bbbb:20::`.

Expected: as TC-1.1 for key `ROUTE_TABLE:2001:db8:5e:1::/64`. Step 2 is already automated by `test_ipv6_single_sid_steering` of the same PR.

#### TC-1.3 uSID carrier

1. `ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20:21:22::`.

Expected: S3({`fcbb:bbbb:20:21:22::`}) with `path` `fcbb:bbbb:20:21:22::`; S4 with `SEGMENT_LIST` `1:fcbb:bbbb:20:21:22::`. A carrier is one IPv6 address, so it is passed whole (note 2). The case fails if the carrier is split or shortened.

#### TC-1.4 Prefix in a VRF

1. Create `VRF_T` (CONFIG_DB `VRF|<VRF_T>`), wait for `VRF_TABLE:<VRF_T>` in APPL_DB.
2. `vtysh -c "configure terminal" -c "vrf <VRF_T>" -c "ip route 198.51.100.0/26 <IF_A> nexthop-vrf default segments fcbb:bbbb:20::"`.

Expected: S2 for key `<VRF_T>:198.51.100.0/26` ([routesync.cpp L1494-L1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1494-L1537)); S4 with the virtual router OID of `VRF_T`; the default VRF has no route for `P4_1`; `seg_src` is the same `SRC_FRR` as in TC-1.1 (the source loop reads the default VRF only, note 4).

#### TC-1.5 Removal cleans every object

1. From TC-1.1 and TC-1.2 together (both prefixes over `SID_A`), remove the IPv4 route, then the IPv6 route.

Expected: after the first removal the IPv4 `ROUTE_TABLE` key and route entry are gone and `SRV6_SID_LIST_TABLE:fcbb:bbbb:20::` stays (refcount 1); after the second, S6. [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) checks only that the `ROUTE_TABLE` key is gone; a leaked SID list, tunnel or next hop fails this case.

### 2. SID-list sharing and life cycle

KVM vs, KVM VPP, HW. Covers [sonic-swss PR 3860](https://github.com/sonic-net/sonic-swss/pull/3860).

#### TC-2.1 Prefixes share one SID list

1. Steer `P4_1`, `P4_2`, `P6_1` and `P6_2` over `SID_A`.

Expected: S3({`fcbb:bbbb:20::`}); four S2 with segment `fcbb:bbbb:20::`; S5(1, 1, 1) and the four route entries have the same `NEXT_HOP_ID` (one next hop per SID list and source, [srv6orch.cpp L863-L867](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L863-L867)). Before [sonic-swss PR 3860](https://github.com/sonic-net/sonic-swss/pull/3860) there was one list per prefix; that state fails the case.

#### TC-2.2 Partial removal keeps the shared list

1. From TC-2.1, remove `P4_1`, `P6_1` and `P4_2`, checking after each removal.
2. Remove `P6_2`.

Expected: after each step 1 removal the SID list, next hop and tunnel stay and only that prefix is gone; after step 2, S6. The case fails if the first removal deletes the list (refcount not counted) or if the last leaves it.

#### TC-2.3 Scale: 200 prefixes on one list (P2)

1. Steer 100 IPv4 /32 prefixes `198.51.100.1`..`198.51.100.100` and 100 IPv6 /128 prefixes over `SID_A` in one `vtysh` call each.
2. Remove them in a different order (descending).

Expected: step 1: one SID list, S5(1, 1, 1), 200 route entries on that next hop within 60 s. fpmsyncd writes host routes without the prefix length ([routesync.cpp L1525-L1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1525-L1537)), so the keys are `ROUTE_TABLE:198.51.100.1` and so on. Step 2: S6.

#### TC-2.4 Changing the SID of a route programs the new list

1. Steer `P4_1` over `LEAK_1` (`fcbb:bbbb:23:<RUN_ID>::`). Then `ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:24:<RUN_ID>::` (same next hop, new SID).

Expected: S1(`P4_1`, 1) with the new SID; S2 segment `fcbb:bbbb:24:<RUN_ID>::`; S4 with `SEGMENT_LIST` `1:fcbb:bbbb:24:<RUN_ID>::`. Expected log (note 5): WARN `SID list 'fcbb:bbbb:24:<RUN_ID>::' not found in the map.` from fpmsyncd ([routesync.cpp L1623](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1623)). This case does not check the old list (TC-2.5). Its restore removes the route, then recovers `LEAK_1` as in [Leaked SID lists](#leaked-sid-lists), so its S6 does not fail because of B-1.

#### TC-2.5 The old SID list is removed after a route change

Parametrized; each parameter is one route change with its own SIDs ([Leaked SID lists](#leaked-sid-lists)):

- `sid_change`: as TC-2.4 with `LEAK_2`, new SID `fcbb:bbbb:26:<RUN_ID>::`.
- `segments_removed`: steer `P4_1` over `LEAK_3`; then `ip route 198.51.100.0/26 <NBR4_A>` (plain next hop) and `no ip route 198.51.100.0/26 <IF_A> segments <LEAK_3>` in one `vtysh` call.
- `bgp_takes_over`: TC-6.2 steps 1 to 3 with `LEAK_4`: the steering route is added for `P_BGP` and then removed, so the BGP route takes the prefix back. The check runs after step 3.

Expected: after the last step of the parameter, `SRV6_SID_LIST_TABLE:<old SID>` is absent within 30 s, and ASIC_DB has no SID list with `SEGMENT_LIST` `1:<old SID>` and no SRv6 next hop on it. From code this fails for all three parameters (B-1): the old list stays with refcount 1. Only this check is in the case, so a mark for B-1 covers only it. The restore recovers the old SID as in [Leaked SID lists](#leaked-sid-lists).

#### TC-2.6 Adding segments to an existing plain static route

1. `ip route 198.51.100.0/26 <NBR4_A>`; wait for a plain `ROUTE_TABLE` entry with `nexthop` `<NBR4_A>`.
2. `no ip route 198.51.100.0/26 <NBR4_A>` and `ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20::` in one `vtysh` call.

Expected: S2 exactly `{segment, seg_src}` (no `nexthop` left from step 1, because fpmsyncd deletes the key before it sets it); S4; WARN `SID list 'fcbb:bbbb:20::' not found in the map.` is expected when zebra sends the change as one UPDATE (note 5).

### 3. Several SIDs, ECMP and encap behavior from FRR

KVM vs, KVM VPP, HW. Each case holds only the check that the named finding breaks.

#### TC-3.1 A SID list with three SIDs (B-2)

1. `ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20::/fcbb:bbbb:21::/fcbb:bbbb:22::`; S1(`P4_1`, 1).

Expected (HLD [L285-L289](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L285-L289), [L537-L555](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L537-L555)): the SID list referenced by `ROUTE_TABLE:198.51.100.0/26` has `path` `fcbb:bbbb:20::,fcbb:bbbb:21::,fcbb:bbbb:22::` and S4 `SEGMENT_LIST` `3:fcbb:bbbb:20::,fcbb:bbbb:21::,fcbb:bbbb:22::`. From code (note 2) the list is `fcbb:bbbb:20::` with one SID, so the case fails until B-2 is fixed.

#### TC-3.2 ECMP over two SID lists (B-3)

1. `ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20::`; wait for S2 (single-path route on `SID_A`).
2. `ip route 198.51.100.0/26 <IF_B> segments fcbb:bbbb:30::`; S1(`P4_1`, 2).

Expected (HLD [L441](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L441)): `ROUTE_TABLE:198.51.100.0/26` `segment` names both SID lists (`fcbb:bbbb:20::` and `fcbb:bbbb:30::`, in either order) and `seg_src` has two equal entries; both lists exist in `SRV6_SID_LIST_TABLE`; the ASIC_DB route entry is on a `NEXT_HOP_GROUP` with two members, each an SRv6 next hop. A `ROUTE_TABLE` entry alone is not enough: from code (note 3) fpmsyncd drops the multipath UPDATE with NOTICE `Multipath SRv6 routes aren't supported`, so APPL_DB keeps the step 1 entry with `segment` `fcbb:bbbb:20::` only and `fcbb:bbbb:30::` is never written. The case fails until B-3 is fixed. Restore: remove the second route first (the route becomes single-path again and is rewritten), then the first; S6.

#### TC-3.3 `encap-behavior` keyword (G-1)

Parametrized:

- `H_Encaps_Red`: `ip route 198.51.100.0/26 <IF_A> segments fcbb:bbbb:20:: encap-behavior H_Encaps_Red`. Expected: S4 type `SAI_SRV6_SIDLIST_TYPE_ENCAPS_RED`. Passes from code.
- `H_Encaps`: the same with `encap-behavior H_Encaps`. Expected: S4 type `SAI_SRV6_SIDLIST_TYPE_ENCAPS`, or the command is rejected with no APPL_DB change (Q4 asks which). From code FRR accepts it and SONiC programs `ENCAPS_RED` (note 7), so this parameter fails until G-1 is resolved.

### 4. Encapsulation source

KVM vs, KVM VPP, HW.

#### TC-4.1 `seg_src` is a DUT address and matches the tunnel

1. From TC-1.1, read `seg_src` (`SRC_FRR`). Read every IPv6 address of the default-VRF interfaces with `ip -6 -o addr show` and drop those with `scope host` or `scope link`: this is the filter of the encoder, which skips only `::1` and `fe80::/10` (note 4). `scope global` alone is not used: it hides the site-local `fec0::/10` address that the minigraph puts on `eth0` of KVM testbeds. Skip interfaces enslaved to a VRF, including the management VRF.

Expected: `SRC_FRR` is one of these addresses, it is not `::`, and it equals `SAI_TUNNEL_ATTR_ENCAP_SRC_IP` of the steering tunnel. The case fails if no address was found (`::`, the zero value of the encoder) or if the tunnel uses another source.

#### TC-4.2 `seg_src` is the `Loopback0` address (B-4)

1. From TC-4.1, compare `SRC_FRR` with `SRC_LO`. Also compute the value that note 4 predicts (the first address of the TC-4.1 list on the interface that sorts last in FRR order) and log both.

Expected (the intent stated in the code comment, [L2742-L2744](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2742-L2744)): `SRC_FRR` = `SRC_LO`. From code this fails on every standard topology (B-4, [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939)): `SRC_FRR` is the `eth0` address (on KVM vs and VPP the site-local `fec0` address of the minigraph), or `docker0` `fd00::1` when `eth0` has none or is in the management VRF; both interfaces sort after `Loopback0`, `Vlan1000` and the `PortChannel` interfaces. The logged prediction tells a reviewer whether the failure is B-4 or something else.

### 5. APPL_DB interface

KVM vs, KVM VPP, HW. Rows are written with `docker exec -i swss swssconfig /dev/stdin < <file>`, as `tests/bfd` does ([test_bfd.py L284](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/bfd/test_bfd.py#L284)). Example:

```json
[
  {"SRV6_SID_LIST_TABLE:srv6steer_l1": {"path": "fcbb:bbbb:20::,fcbb:bbbb:21::,fcbb:bbbb:22::"}, "OP": "SET"},
  {"ROUTE_TABLE:203.0.113.0/26": {"segment": "srv6steer_l1", "seg_src": "<SRC_LO>"}, "OP": "SET"}
]
```

#### TC-5.1 H.Encaps.Red with three SIDs

Parametrized on the `type` field: absent, `encaps.red`.

1. Write `srv6steer_l1` with `path` `fcbb:bbbb:20::,fcbb:bbbb:21::,fcbb:bbbb:22::` and the `type` of the parameter, then `ROUTE_TABLE:203.0.113.0/26` {`segment` `srv6steer_l1`, `seg_src` `<SRC_LO>`}.

Expected: S4(`203.0.113.0/26`, default, `fcbb:bbbb:20::,fcbb:bbbb:21::,fcbb:bbbb:22::`, `SAI_SRV6_SIDLIST_TYPE_ENCAPS_RED`, `SRC_LO`) with the SIDs in path order; S5(1, 1, 1); S8.

#### TC-5.2 H.Encaps

Parametrized: `one_sid` (`path` `fcbb:bbbb:21::`), `three_sids` (as TC-5.1).

1. As TC-5.1 with `type` `encaps`.

Expected: S4 with `SAI_SRV6_SIDLIST_TYPE_ENCAPS`. The case fails if the type falls back to `ENCAPS_RED`.

#### TC-5.3 ECMP over two SID lists

1. Write `srv6steer_l1` (`fcbb:bbbb:20::`) and `srv6steer_l2` (`fcbb:bbbb:30::`), then `ROUTE_TABLE:203.0.113.0/26` {`segment` `srv6steer_l1,srv6steer_l2`, `seg_src` `<SRC_LO>,<SRC_LO>`}.
2. Delete the route row, then both lists.

Expected: step 1: the route entry's `NEXT_HOP_ID` is a `NEXT_HOP_GROUP` with exactly two members; each member's next hop is an SRv6 next hop on a different SID list; S5(2, 1, 2) (one tunnel for the one source). Step 2: S6, the group removed. This is the orchagent side of the HLD ECMP statement ([L441](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L441)); TC-3.2 is the FRR side. Not run on VPP (G-3): the VPP SAI programs a SID-list route only through a direct `NEXT_HOP` ([SwitchVppRoute.cpp L600-L634](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppRoute.cpp#L600-L634)) and fails a group whose member is an `SRV6_SIDLIST` next hop ([SwitchVppNexthop.cpp L91-L93, L176-L182](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppNexthop.cpp#L91-L182)), so the route create would fail and orchagent would run its SAI failure handling (ERR and a SAI dump, [saihelper.cpp L645-L684, L837-L869](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L645-L869)).

#### TC-5.4 One SID list, two sources

1. Write `srv6steer_l1` (`fcbb:bbbb:20::`), `ROUTE_TABLE:203.0.113.0/26` {`srv6steer_l1`, `<SRC_LO>`} and `ROUTE_TABLE:203.0.113.64/26` {`srv6steer_l1`, `fc00:10::5`}.
2. Delete `ROUTE_TABLE:203.0.113.64/26`.

Expected: step 1: S5(1, 2, 2); the two tunnels have `ENCAP_SRC_IP` `SRC_LO` and `fc00:10::5`; both next hops point to the one SID list. Step 2: the `fc00:10::5` tunnel and its next hop are removed ([srv6orch.cpp L985-L1004](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L985-L1004)); the other route, tunnel and the SID list are unchanged. Data plane: TC-8.10.

#### TC-5.5 Route before its SID list

1. Write only `ROUTE_TABLE:203.0.113.0/26` {`srv6steer_l1`, `<SRC_LO>`}; wait 10 s.
2. Write `srv6steer_l1` (`fcbb:bbbb:20::`).

Expected: step 1: no route entry and no SRv6 next hop in ASIC_DB, but the SRv6 tunnel for `SRC_LO` already exists (S5(0, 1, 0) when B0 had no tunnel for `SRC_LO`), because `createSrv6NexthopWithoutVpn()` creates the tunnel before it checks the list ([srv6orch.cpp L1020-L1049](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1020-L1049)). Expected ERR lines (repeated while orchagent retries): `Segment srv6steer_l1 does not exist` ([srv6orch.cpp L881](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L881)) and the caller lines that start with `Failed to create SRV6 nexthop` or `Failed to create SRv6 nexthop` ([srv6orch.cpp L1046-L1050, L1064-L1068](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1046-L1068), [routeorch.cpp L2506-L2510](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2506-L2510)). S8 is not run in step 1. Step 2: S4 within 60 s (the retry picks the route up), S5(1, 1, 1), S8, and no more `does not exist` lines after S4 passes. Restore: if the case stops before step 2, the restore writes the list first (restore table), so the tunnel is removed with the next hop.

#### TC-5.6 Deleting a SID list in use

1. From TC-5.1 (`type` absent), delete only `SRV6_SID_LIST_TABLE:srv6steer_l1`.
2. Delete `ROUTE_TABLE:203.0.113.0/26`.

Expected: step 1: the APPL_DB key is gone, the SAI SID list stays and S4 still passes; expected NOTICE `segment object srv6steer_l1 referenced by other nexthops: count 1, not deleting` and ERR `Failed to delete sid srv6steer_l1`, repeated (note 10). Step 2: S6 within 60 s and the ERR stops. The case fails if the SID list is removed under a live route, or if it is never removed.

#### TC-5.7 Changing the SIDs of a list in place

1. From TC-5.1 (`type` absent), write `srv6steer_l1` with `path` `fcbb:bbbb:20::,fcbb:bbbb:22::`.

Expected: the same SID list OID, `SEGMENT_LIST` `2:fcbb:bbbb:20::,fcbb:bbbb:22::`; no ERR `Failed to set srv6 sidlist object with new segments` ([srv6orch.cpp L1153-L1167](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1153-L1167)). If a platform SAI rejects the set, the ERR appears and the case fails on that platform (Q1).

#### TC-5.8 Changing the type of a list in place

1. From TC-5.2 `one_sid` (`type` `encaps`), write the same `path` with `type` `encaps.red`.

Expected (current code, note 9): the same SID list OID and `SAI_SRV6_SIDLIST_ATTR_TYPE` still `SAI_SRV6_SIDLIST_TYPE_ENCAPS`; no log line. This records that a type change needs a delete and a new list (Q5).

#### TC-5.9 Invalid route fields

Parametrized:

- `no_seg_src`: `ROUTE_TABLE:203.0.113.0/26` {`segment` `srv6steer_l1`} (no `seg_src`).
- `hld_example`: `segment` `srv6steer_l1,srv6steer_l2` with one `seg_src`, the form of the HLD example ([L397-L406](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L397-L406)).

Both lists exist before the route row is written.

Expected: ERR `inconsistent number of srv6_segv and srv6_srcs.` ([routeorch.cpp L1077-L1081](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1077-L1081)); no route entry and no SRv6 next hop in ASIC_DB; orchagent drops the row once (no retry), so the line appears once. The APPL_DB row stays until the restore deletes it; S8 is not run. `hld_example` is G-2.

#### TC-5.10 Empty path and unknown type

Parametrized:

- `empty_path`: `srv6steer_l3` with `path` `""`, then a route on it.
- `unknown_type`: `srv6steer_l3` with `path` `fcbb:bbbb:20::` and `type` `bogus`, then a route on it.

Expected: `empty_path`: ERR `segment list count is zero, skip` ([srv6orch.cpp L1104-L1108](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1104-L1108)), no SAI SID list, and the route behaves as TC-5.5 step 1, including the tunnel. Restore as in the restore table: write `srv6steer_l3` with `path` `fcbb:bbbb:20::`, wait for S4, then delete the route row and the list. `unknown_type`: S4 with `SAI_SRV6_SIDLIST_TYPE_ENCAPS_RED` and no NOTICE or ERR (the fallback logs at INFO only).

### 6. Interaction

#### TC-6.1 Coexistence with a uN endpoint SID

KVM vs, KVM VPP, HW. Runs only when no MY_SID for `fcbb:bbbb:1::/48` exists at start; otherwise it uses the existing one read-only and skips steps 1 and 4.

1. Write CONFIG_DB `SRV6_MY_LOCATORS|srv6steer_loc` {`prefix` `fcbb:bbbb:1::`, `func_len` `0`} and `SRV6_MY_SIDS|srv6steer_loc|fcbb:bbbb:1::/48` {`action` `uN`, `decap_dscp_mode` `pipe`}, as the `tests/srv6` fixture does but with an own name and no `config save`. Wait for the `MY_SID_ENTRY` in ASIC_DB; record its key and attributes.
2. Run TC-2.1 step 1 and its checks.
3. Remove the steering routes.
4. Remove the uN entries (restore table).

Expected: the `MY_SID_ENTRY` key and attributes are unchanged after steps 2 and 3; the steering checks pass as in TC-2.1; after step 3, S6 for the steering objects while the MY_SID entry (and any IP-in-IP decap tunnel of its DSCP mode, [srv6orch.cpp L601-L648](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L601-L648)) stays. The case fails if steering removal deletes a tunnel that the MY_SID uses, or the reverse.

#### TC-6.2 A BGP route for the same prefix

KVM vs, KVM VPP, HW (P2).

1. Pick an IPv4 prefix `P_BGP` that the DUT learns from the upstream neighbors with at least 2 next hops (not the default route). Record its `ROUTE_TABLE` `nexthop` and `ifname` lists and its ASIC route entry.
2. `ip route <P_BGP> <IF_A> segments <LEAK_5>` (static, distance 1, wins over eBGP, distance 20).
3. Remove the static route.

Expected: step 2: S1 shows the static route selected; S2 exactly `{segment, seg_src}` (no `nexthop` left from BGP); S4; expected WARN `SID list '<LEAK_5>' not found in the map.` when zebra sends the change as one UPDATE (note 5). Step 3: `ROUTE_TABLE:<P_BGP>` has the recorded `nexthop` and `ifname` lists again (compared as sorted pairs) and the ASIC route entry points to a next hop group again within 60 s. The SID-list check of this change is TC-2.5 `bgp_takes_over`; this case does not check it, and its restore recovers `LEAK_5` as in [Leaked SID lists](#leaked-sid-lists). On a shared HW DUT, traffic to `P_BGP` is encapsulated for the length of the case; `P_BGP` is a route announced by the test neighbors, not a production prefix.

#### TC-6.3 CRM SRv6 next hop resource

HW only (P3).

1. Record the CRM polling interval ([srv6_utils.py L593-L613](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/srv6_utils.py#L593-L613)) and set it to 1 s; record `crm_stats_srv6_nexthop_available` from `COUNTERS_DB` `CRM:STATS`.
2. Run TC-2.1 step 1; wait 5 s.

Expected: `crm_stats_srv6_nexthop_available` is lower than in step 1 by at least 1 (crmorch reads it with an availability query for next hops of type `SRV6_SIDLIST`, [crmorch.cpp L791-L795, L906-L911](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L791-L911)). Restore the polling interval. If the field is absent, the case fails with that reason (it does not skip).

### 7. Persistence and Restart

**Exclusive testbed only** (command-line option `--srv6steer_exclusive`, off by default). Each case drops state that other users may own: a bgp start regenerates the FRR files in `separated` mode ([docker_init.sh L72-L99](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L72-L99)), so `vtysh`-only config is lost; a cold swss start flushes APPL_DB ([swss.sh L428-L432](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L432)), including rows that another controller wrote; a cold reboot loads the saved `/etc/sonic/config_db.json` ([configdb-load.sh L8-L15](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/configdb-load.sh#L8-L15)), so unsaved running CONFIG_DB is lost. On the exclusive testbed the module still restores explicitly:

- Preconditions, checked before each case (they fail, they do not skip): the running CONFIG_DB equals the saved file (`sonic-cfggen -j /etc/sonic/config_db.json --print-data` compared with the running snapshot, table by table); APPL_DB has no `SRV6_SID_LIST_TABLE` key and no `ROUTE_TABLE` row with `segment` that the module does not own (a flush would lose them and the module cannot rewrite another controller's rows).
- Snapshots before each case: `vtysh -c "show running-config"` (saved to `/home/admin/srv6steer_frr_running.conf`), running CONFIG_DB (`/home/admin/srv6steer_running.json`), saved-file hash, warm-restart flags (restore table).
- After each case: CONFIG_DB equal to the snapshot, else `config reload -y -f /home/admin/srv6steer_running.json` and compare again; the FRR running config, without the test's own lines, equal to the snapshot, else apply the snapshot again with `vtysh -f` in the bgp container and compare again; saved-file hash unchanged; flags as recorded; S6.
- Warm-restart flags: cold cases (TC-7.1, TC-7.4, TC-7.5, TC-7.8) delete the `enable` field of `WARM_RESTART_ENABLE_TABLE|system` and of the restarted service first, so the scripts take the cold path; TC-7.2 and TC-7.3 `bgp_warm_restart` set `|bgp` `enable` `true`; `warm-reboot` sets the system flag itself.

Each case starts with `P4_1` and `P6_1` steered over `SID_A` and the block routes, all in FRR running config (`separated` mode, note 1), unless it says otherwise. OIDs are compared only where orchagent was not restarted (TC-7.2). This section is its own module and runs after the others. TC-8.12, which runs the TC-7.4 swss restart in the section 8 module, takes the same option, preconditions, snapshots and restore.

#### TC-7.1 bgp restart

Exclusive: KVM vs, KVM VPP, HW.

1. Delete the `enable` field of `WARM_RESTART_ENABLE_TABLE|system` and `|bgp` (recorded before). `restart_service_with_startlimit_guard(duthost, "bgp")`; wait (300 s at most) until all BGP sessions of the topology are established.
2. Record (not assert) whether `ROUTE_TABLE` and `SRV6_SID_LIST_TABLE` still have the test keys (Q3).
3. Check S1: no steering route for `P4_1` or `P6_1` (the `vtysh` config was not kept). This shows that the restart really dropped the config, so the next steps can fail.
4. Apply the two steering commands and the block routes again.
5. Remove `P4_1`, then `P6_1`.

Expected: step 4: S2, S3({`fcbb:bbbb:20::`}) and S4 for both prefixes, S5(1, 1, 1). Step 5: after the first removal the list stays, after the second S6. This checks that the in-memory refcount of the new fpmsyncd counts both prefixes again.

#### TC-7.2 bgp warm restart removes the steering routes

Exclusive: KVM vs (best effort), KVM VPP, HW.

1. Record the warm-restart flags (value or absent) and the ASIC_DB keys of all `ROUTE_ENTRY`, `NEXT_HOP` and `NEXT_HOP_GROUP` objects at B0. `sonic-db-cli STATE_DB hset "WARM_RESTART_ENABLE_TABLE|bgp" enable true`.
2. `restart_service_with_startlimit_guard(duthost, "bgp")`; wait (300 s at most) for STATE_DB `WARM_RESTART_TABLE|bgp` `state` `reconciled`.

Expected: no steering route in FRR (the restart regenerated the FRR files); the test `ROUTE_TABLE` keys removed by the reconciliation as stale ([HLD L767-L796](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L767-L796)) and their ASIC route entries removed; every recorded route entry, next hop and next hop group other than the test ones still exists with the same key (orchagent was not restarted, and the warm restart must not reprogram unchanged BGP routes). Restore the flags as recorded. The SID list is checked in TC-7.3, not here.

#### TC-7.3 No SID list is left after a warm restart (B-5)

Exclusive. Parametrized: `bgp_warm_restart` (as TC-7.2, KVM VPP and HW; KVM vs best effort), `warm_reboot` (as TC-7.6, HW t0 with the TC-7.6 skip condition; KVM best effort).

1. Steer only `P4_1` over `SID_A`. Run the restart or reboot of the parameter and wait for `reconciled` (bgp) or for the warm reboot to finish.

Expected: `SRV6_SID_LIST_TABLE:fcbb:bbbb:20::` absent, and no SAI SID list, SRv6 next hop or SRv6 tunnel for it. From code (note 6) the list stays in APPL_DB and ASIC_DB for both parameters, so the case fails until B-5 is fixed; the case contains only this check. Its restore deletes the leaked list with `swssconfig`; the fpmsyncd started by the restart has an empty count, so this is a full recovery ([Leaked SID lists](#leaked-sid-lists)).

#### TC-7.4 swss restart

Exclusive: KVM vs, KVM VPP, HW.

1. Delete the `enable` field of `WARM_RESTART_ENABLE_TABLE|system` and `|swss` (recorded before). `restart_service_with_startlimit_guard(duthost, "swss")`; wait (300 s at most) for the critical services and BGP sessions.
2. Apply the steering commands and block routes again; then remove them.

Expected: after step 1: S6 (a cold swss start flushes APPL_DB and ASIC_DB and restarts bgp as a dependent, [swss.sh L428-L432, L610-L619](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L619)); no steering route in FRR. Step 2: as TC-7.1 steps 4 and 5.

#### TC-7.5 `config reload`

Exclusive: KVM vs, KVM VPP, HW.

1. Delete the `enable` field of `WARM_RESTART_ENABLE_TABLE|system` (recorded before). `config reload -y -f /home/admin/srv6steer_running.json` (the running snapshot of the module start); wait (300 s at most) for the critical services and BGP sessions.
2. As TC-7.4 step 2.

Expected: as TC-7.4; `sonic-cfggen -d --print-data` equal to the snapshot; saved-file hash unchanged.

#### TC-7.6 Warm reboot

Exclusive: HW t0 (KVM best effort). Uses the advanced-reboot fixture with its traffic. On HW the case uses the skip condition of `srv6/test_srv6_warmboot.py`: it runs only on Mellanox/NVIDIA Spectrum-5 or newer with a master or `202611`+ image ([tests_mark_conditions.yaml L5802-L5808](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5802-L5808)), the platforms where SRv6 is expected to survive a warm reboot ([test_srv6_warmboot.py L34-L36](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/test_srv6_warmboot.py#L34-L36)). TC-7.3 `warm_reboot` uses the same condition.

1. `warm-reboot`.

Expected: the advanced-reboot data plane check passes within its loss limit (0 s for `warm-reboot` on hardware, 215 s on KVM, or the `--reboot_limit` of the run, [advanced_reboot.py L148-L155](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/fixtures/advanced_reboot.py#L148-L155)); after `reconciled`: no steering route in FRR, no test `ROUTE_TABLE` key and no test route entry. The SID list is TC-7.3 `warm_reboot`.

#### TC-7.7 Persistence in `split` mode

Exclusive (P3), KVM vs or HW.

1. Back up per the restore table. Set `DEVICE_METADATA|localhost` `docker_routing_config_mode` `split`, `config save -y`, `config reload -y`.
2. Apply the steering commands and block routes; `vtysh -c "write memory"`.
3. `config reload -y`; then repeat the checks. Then `sudo reboot`; repeat the checks.

Expected: after each of step 3's reload and reboot: S1, S2, S3({`fcbb:bbbb:20::`}), S4 and S5(1, 1, 1) for both prefixes (in `split` mode the saved FRR files are used at bgp start, [docker_init.sh L100-L103](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L100-L103)). This shows that a persistent configuration exists for operators who need it.

#### TC-7.8 Cold reboot

Exclusive: KVM vs, KVM VPP, HW. The precondition (running CONFIG_DB equals the saved file) is what makes the reboot lose nothing.

1. Delete the `enable` field of `WARM_RESTART_ENABLE_TABLE|system` (recorded before). `sudo reboot`; wait for the critical services and BGP sessions.

Expected: as TC-7.4 after step 1 (nothing of the steering state is left), then as TC-7.4 step 2.

### 8. Data Plane

KVM VPP and SRv6-capable HW only (not KVM vs, see [Testbed](#testbed-and-applicability)). Each case adds the block routes `FRR_UNDERLAY` first, so packets to `fcbb:bbbb:20::/44` leave on `PTF_A` and to `fcbb:bbbb:30::/44` on `PTF_B`.

#### Packets

```text
Sent on PTF_SRC:
  Ether(dst=<router MAC>) / IP(src=<PTF_SRC host>, dst=198.51.100.10, ttl=64, tos=0) / UDP(sport=1234+i, dport=5000) / payload
  (IPv6 payload: IPv6(src=..., dst=2001:db8:5e:1::10, hlim=64) / UDP / payload)
Expected on PTF_A (H.Encaps.Red, one SID):
  Ether / IPv6(src=<SRC_FRR or SRC_LO>, dst=<SID>, nh=4 (IPv4) or 41 (IPv6)) / <sent IP packet>
Expected with an SRH (RFC 8986 sections 5.1 and 5.2):
  Ether / IPv6(src, dst=<first SID>, nh=43) / IPv6ExtHdrSegmentRouting(addresses=<list>, segleft, lastentry, nh=4 or 41) / <sent IP packet>
```

- Masked: Ether source and destination, outer hop limit, outer flow label, outer traffic class (except TC-8.9), inner TTL or hop limit and the inner IPv4 checksum (RFC 8986 leaves the inner TTL to the implementation, Q7).
- Not masked: outer source and destination, next header, payload length, SRH fields, the inner packet otherwise.
- Count: 100 packets per check, all received on the expected port set; none on other ports.

#### TC-8.1 IPv4 payload, H.Encaps.Red, one SID (FRR)

1. TC-1.1 config. Send 100 IPv4 packets.

Expected: 100 on `PTF_A` with outer `dst` `fcbb:bbbb:20::`, `src` `SRC_FRR`, `nh` 4, no SRH. Fails if the packet goes out plain (default route), is dropped, has an SRH, or has another outer address.

#### TC-8.2 IPv6 payload

1. TC-1.2 config. Send 100 IPv6 packets to `2001:db8:5e:1::10`.

Expected: as TC-8.1 with `nh` 41.

#### TC-8.3 uSID carrier

1. TC-1.3 config. Send 100 IPv4 packets.

Expected: outer `dst` `fcbb:bbbb:20:21:22::` (inside `fcbb:bbbb:20::/44`), no SRH.

#### TC-8.4 Removal restores plain forwarding

1. From TC-8.1, remove the steering route; wait for S6. Send 100 IPv4 packets.

Expected: 100 received not encapsulated (the sent packet with TTL 63) on the upstream ports of the default route. Fails if any packet is still encapsulated (stale ASIC state).

#### TC-8.5 SID change

1. Steer `P4_1` over `LEAK_6` (`fcbb:bbbb:2a:<RUN_ID>::`); send 100 IPv4 packets. Change the SID to `fcbb:bbbb:2b:<RUN_ID>::` as in TC-2.4; send 100 IPv4 packets.

Expected: the first 100 with outer `dst` `LEAK_6`, the second 100 with `fcbb:bbbb:2b:<RUN_ID>::` (the forwarding part works even while B-1 leaks the old list). The restore recovers `LEAK_6` as in [Leaked SID lists](#leaked-sid-lists).

#### TC-8.6 H.Encaps (APPL_DB)

Parametrized: `one_sid` (TC-5.2 `one_sid`, `fcbb:bbbb:21::`), `three_sids` (TC-5.2 `three_sids`). Packets to `203.0.113.10`.

Expected: `one_sid`: outer `dst` `fcbb:bbbb:21::`, SRH with `addresses` [`fcbb:bbbb:21::`], `segleft` 0, `lastentry` 0. `three_sids`: outer `dst` `fcbb:bbbb:20::`, SRH `addresses` [`fcbb:bbbb:22::`, `fcbb:bbbb:21::`, `fcbb:bbbb:20::`] (reverse order), `segleft` 2, `lastentry` 2. On VPP both types map to the same SR policy (Testbed row); the parameter that VPP does not match fails there and is recorded per platform.

#### TC-8.7 H.Encaps.Red with three SIDs (APPL_DB)

1. TC-5.1 (`type` absent). Packets to `203.0.113.10`.

Expected: outer `dst` `fcbb:bbbb:20::`, SRH `addresses` [`fcbb:bbbb:22::`, `fcbb:bbbb:21::`] (the first SID only in the destination), `segleft` 2, `lastentry` 1 ([RFC 8986 section 5.2](https://www.rfc-editor.org/rfc/rfc8986.html#section-5.2)). Fails if the first SID is also in the SRH (H.Encaps) or if `segleft` is 1.

#### TC-8.8 ECMP over two SID lists (APPL_DB)

1. TC-5.3 config. Send 200 IPv4 flows to `203.0.113.10` with UDP source ports 1234 to 1433.

Expected: every packet received encapsulated: outer `dst` `fcbb:bbbb:20::` on `PTF_A` or `fcbb:bbbb:30::` on `PTF_B`; both seen (200 flows over 2 members); no plain packet. HW only: not run on VPP, whose SAI does not program a next hop group of SRv6 next hops (G-3, TC-5.3).

#### TC-8.9 Outer DSCP

P2.

1. TC-8.1 config. Send 100 IPv4 packets with `tos` `0xb8` (DSCP 46).

Expected: outer traffic class DSCP 46. orchagent does not set `SAI_TUNNEL_ATTR_ENCAP_DSCP_MODE`, so the SAI default `SAI_TUNNEL_DSCP_MODE_UNIFORM_MODEL` applies ([saitunnel.h L560-L568](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saitunnel.h#L560-L568)). A platform that copies nothing (DSCP 0) fails and is recorded.

#### TC-8.10 Two sources

1. TC-5.4 step 1 config. Send 100 packets to `203.0.113.10` and 100 to `203.0.113.74`.

Expected: outer `src` `SRC_LO` for the first prefix and `fc00:10::5` for the second. On VPP the encap source is one global value ([SwitchVppSRv6.cpp L426-L436](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppSRv6.cpp#L426-L436)), so this case fails on VPP by design of that SAI; it holds only this check.

#### TC-8.11 Coexistence with uN traffic

1. TC-6.1 steps 1 and 2. Select the uN neighbor as the `tests/srv6` fixture does ([conftest.py L157-L181](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/conftest.py#L157-L181)): interface `UN_IF` (the PortChannel if the port is a member), PTF ports `UN_PTF`, neighbor IPv6 `UN_NBR6`. `UN_PTF` must not contain `PTF_SRC`.
2. If CONFIG_DB `STATIC_ROUTE|default|fcbb:bbbb:2::/48` is absent, write it with `nexthop` `<UN_NBR6>` and `ifname` `<UN_IF>` and record that this case created it; if it exists, use it read-only. The helper expects the shifted destination `fcbb:bbbb:2::` back on `UN_PTF` ([srv6_utils.py L789-L795](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/srv6_utils.py#L789-L795)), which needs this route ([conftest.py L191-L199](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/conftest.py#L191-L199)). Wait for the route in ASIC_DB.
3. Send steered IPv4 packets (TC-8.1) and uN packets with `run_srv6_traffic_test()` ([srv6_utils.py L758-L795](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/srv6/srv6_utils.py#L758-L795)).

Expected: both results as in their own tests in the same run. Restore: delete `STATIC_ROUTE|default|fcbb:bbbb:2::/48` only if this case created it, then the TC-6.1 restore; no `config save`.

#### TC-8.12 Data plane after persistence

Exclusive: KVM VPP, HW. Step 1 is the TC-7.4 cold swss start, which flushes APPL_DB and restarts bgp, so `vtysh` config of other users is lost ([swss.sh L428-L432, L610-L619](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L619)). The case runs only with `--srv6steer_exclusive`, with the section 7 preconditions, snapshots and restore ([7. Persistence and Restart](#7-persistence-and-restart)).

1. Run TC-7.4 step 1 (on HW also TC-7.7 up to step 3, without its removal). Apply the TC-1.1 config if it is not there, then repeat TC-8.1.

Expected: as TC-8.1.

## HLD Traceability

| HLD item ([srv6_hld.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md)) | Test cases |
| --------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| Phase 1: H.Encaps.Red ([L86](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L86)) | TC-1.1 to TC-1.4, TC-5.1, TC-8.1 to TC-8.3, TC-8.7 |
| Phase 1: traffic steering on SID list ([L87](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L87)) | Sections 1 to 3, 5 |
| Later phase: H.Encaps ([L90](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L90)) | TC-3.3, TC-5.2, TC-5.8, TC-8.6 (orchagent already supports the type) |
| Configure a SID list and a steering policy ([L103-L109](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L103-L109)) | FRR `segments` (sections 1 to 3), APPL_DB (section 5); no CLI or CONFIG_DB exists (note 1) |
| Warm reboot and BGP container warm restart ([L121-L125](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L121-L125)), reconciliation ([L767-L796](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L767-L796)) | TC-7.2, TC-7.3, TC-7.6 |
| Phase 1 controller writes APPL_DB ([L135](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L135)) | Section 5 |
| CONFIG_DB `SRV6_SID_LIST`, `SRV6_POLICY`, `SRV6_STEER` ([L137-L270](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L137-L270)) | Not testable: not implemented on any branch (note 1) |
| APPL_DB `SRV6_SID_LIST_TABLE` ([L275-L289](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L275-L289)) | S3 in sections 1 to 3; TC-3.1, TC-5.1, TC-5.7, TC-5.10 |
| `ROUTE_TABLE` `segment` and `seg_src` ([L311-L329](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L311-L329)) | S2; TC-4.1, TC-4.2, TC-5.3, TC-5.4, TC-5.9 |
| `ROUTE_TABLE` example and the "high priority" rule ([L349-L409](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L349-L409)) | TC-5.9 `hld_example` (G-2); TC-6.2 checks the FRR-side priority (static over BGP); the orchagent-side priority flag is not in the code |
| Srv6Orch SID list, next hop and ECMP group ([L437-L441](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L437-L441)) | S4, S5; TC-2.1, TC-3.2, TC-5.3, TC-5.6, TC-5.7, TC-8.8 |
| `NextHopKey` with segment and source ([L460-L480](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L460-L480)) | TC-2.1 (shared next hop), TC-5.4 (two sources) |
| SAI head-end calls ([L531-L593](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L531-L593)) | S4 |
| Unit tests ([L817-L819](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L817-L819)) | This plan is the system test plan |

## Topology Applicability Matrix

**DB** = DB checks only. **PTF** = needs PTF traffic. **Own** = disruptive or global change, run only on a testbed of one user. **Multi-ASIC**: the modules skip multi-ASIC DUTs (the KVM `t1-8-lag` testbed of PR testing and multi-ASIC HW), see [Automation Notes](#automation-notes).

| Cases | KVM t0 / t1-lag (vs) | KVM VPP t0 | HW t0 / t1 (SRv6-capable) | Multi-ASIC | Needs | Priority |
| ----- | -------------------- | ---------- | ------------------------- | ---------- | ----- | -------- |
| TC-1.1 to TC-1.5 | Yes | Yes | Yes | Not planned (per-namespace `vtysh -n` and `sonic-db-cli -n` would be needed) | DB | P1 |
| TC-2.1, TC-2.2, TC-2.4, TC-2.6 | Yes | Yes | Yes | Not planned | DB | P1 |
| TC-2.3 | Yes | Yes | Yes | Not planned | DB | P2 |
| TC-2.5 (B-1) | Yes | Yes | Yes | Not planned | DB | P1 |
| TC-3.1 (B-2), TC-3.2 (B-3), TC-3.3 | Yes | Yes | Yes | Not planned | DB | P1 |
| TC-4.1, TC-4.2 (B-4) | Yes | Yes | Yes | Not planned | DB | P1 |
| TC-5.1, TC-5.2, TC-5.4 to TC-5.10 | Yes | Yes | Yes | Not planned | DB | P1 (TC-5.8, TC-5.10 P2) |
| TC-5.3 | Yes | No (G-3) | Yes | Not planned | DB | P1 |
| TC-6.1 | Yes | Yes | Yes | Not planned | DB | P1 |
| TC-6.2 | Yes | Yes | Yes | Not planned | DB | P2 |
| TC-6.3 | No | No | Yes | Not planned | DB | P3 |
| TC-7.1, TC-7.4, TC-7.5, TC-7.8 | Own | Own | Own | Not planned | DB, Own | P1 |
| TC-7.2, TC-7.3 `bgp_warm_restart` | Own, best effort | Own | Own | Not planned | DB, Own | P1 |
| TC-7.3 `warm_reboot`, TC-7.6 | Own, best effort | Own, best effort | Own (t0; Spectrum-5 or newer with a master or `202611`+ image, as `srv6/test_srv6_warmboot.py`) | Not planned | DB, PTF, Own | P2 |
| TC-7.7 | Own | No | Own | Not planned | DB, Own | P3 |
| TC-8.1 to TC-8.7, TC-8.11 | No (kernel data plane) | Yes | Yes | Not planned | PTF | P1 |
| TC-8.12 | No (kernel data plane) | Own | Own | Not planned | PTF, Own | P1 |
| TC-8.8 | No | No (G-3) | Yes | Not planned | PTF | P1 |
| TC-8.9 | No | Yes | Yes | Not planned | PTF | P2 |
| TC-8.10 | No | Yes (fails by VPP design, recorded) | Yes | Not planned | PTF | P2 |

Dual-ToR, VOQ chassis and DPU: not planned. On dual-ToR the steering route would be programmed on each ToR independently; that adds nothing to the fpmsyncd and orchagent paths tested here.

## Automation Notes

- Sections 1 to 3: add the cases to `tests/srv6/test_srv6_steering.py` of [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) after it merges, with its author; until then, a new module `tests/srv6/test_srv6_steering_lifecycle.py` that does not repeat the PR's APPL_DB presence checks. The PR's multi-SID and ECMP tests are replaced by TC-3.1 and TC-3.2 (see the coverage section).
- Sections 4 to 6: `tests/srv6/test_srv6_steering_appl_db.py`. Section 7: `tests/srv6/test_srv6_steering_restart.py`, run last. Section 8: `tests/srv6/test_srv6_steering_dataplane.py`.
- `pytest.mark.topology("t0", "t1")`. Add the control-plane modules to the t0 KVM and t0 VPP lists of `pr_test_scripts.yaml`; the data plane module to t0 VPP. Data plane gating: `asic_type` in (`vpp`, and the HW list of Q1), not `vs`.
- Multi-ASIC: PR testing also runs the `t1_checker` scripts on the multi-ASIC KVM testbed `t1-8-lag` ([constant.py L68, L106](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L68-L106)), and the cases use no `vtysh -n` or `sonic-db-cli -n`. Add the four modules to `tests_mark_conditions_vs_t1_multiasic.yaml` with the skip that `srv6/test_srv6_dataplane.py` and `srv6/test_srv6_static_config.py` have there (`asic_type in ['vs'] and 't1-8-lag' in topo_name`, [L526-L535](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions_vs_t1_multiasic.yaml#L526-L535)), and skip multi-ASIC HW DUTs in a module fixture with `duthost.is_multi_asic`.
- Warm reboot on HW: TC-7.6 and TC-7.3 `warm_reboot` get a conditional skip with the condition of `srv6/test_srv6_warmboot.py` ([tests_mark_conditions.yaml L5802-L5808](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5802-L5808)), limited to HW: `asic_type not in ['vs', 'vpp'] and (asic_type != 'mellanox' or asic_gen in ['spc1', 'spc2', 'spc3', 'spc4'] or (release != 'master' and release < '202611'))`, with the reason of that mark.
- DB access with `sonic-db-cli` (local sockets), APPL_DB writes with `swssconfig`, FRR with `vtysh`; no `redis-cli -n`, no `config save` outside TC-7.7, no `write memory` outside TC-7.7.
- Marks: each finding has its own case or parameter (TC-2.5, TC-3.1, TC-3.2, TC-3.3 `H_Encaps`, TC-4.2, TC-7.3, TC-8.10 on VPP); TC-5.3 and TC-8.8 are skipped on VPP with the G-3 reason. Cases that leak a SID list by B-1 without checking it (TC-2.4, TC-6.2, TC-8.5) recover it in their restore ([Leaked SID lists](#leaked-sid-lists)).
- Exclusive cases (section 7, TC-7.7, TC-8.12, the leak-recovery bgp restart) run only with `--srv6steer_exclusive`; TC-8.12 uses the section 7 preconditions, snapshots and restore. A conditional mark for a finding names the open issue URL and covers only that case or parameter: TC-2.5 (B-1) and TC-7.3 (B-5) [sonic-swss issue 5351](https://github.com/sonic-net/sonic-swss/issues/5351), TC-4.2 (B-4) [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939). TC-3.1 (B-2), TC-3.2 (B-3), TC-3.3 `H_Encaps` (G-1) and TC-8.10 on VPP (G-3) have no issue, so they carry no mark and fail.
- Restore: a module fixture records the state of [Setup and Restore](#setup-and-restore), every case restores in `finally`, and S6 runs after the restore and fails the teardown.

## Bugs and Gaps Found

Found by reading the code at the pinned commits; not reproduced on a device. B-1 and B-5 are filed as [sonic-swss issue 5351](https://github.com/sonic-net/sonic-swss/issues/5351) and B-4 as [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939); B-2, B-3 and the gaps have no issue (Q9). The same code is on `202511`, `202605`, `202611` and master ([Branches](#branches)).

| ID | Kind | Finding | Evidence | Test |
| -- | ---- | ------- | -------- | ---- |
| B-1 | Bug | A route change leaks the old SID list in APPL_DB and ASIC_DB: SID change, segments removed, or a BGP route taking over the prefix. The DEL half of the UPDATE is encoded from the new next hop group, so fpmsyncd decrements the new list (or none) and never the old one. This defeats the reference counting of [sonic-swss PR 3860](https://github.com/sonic-net/sonic-swss/pull/3860) | Note 5: [dplane_fpm_sonic.c L3885-L3917](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3885-L3917), [L2666](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2666), [zebra_dplane.c L2423-L2429](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/zebra_dplane.c#L2423-L2429), [routesync.cpp L1591-L1627](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1591-L1627) | TC-2.5, mark [sonic-swss issue 5351](https://github.com/sonic-net/sonic-swss/issues/5351) |
| B-2 | HLD mismatch | A SID list with several SIDs is programmed as a list of its first SID only. The HLD SID list holds a list of SIDs and its SAI example has three | Note 2: [dplane_fpm_sonic.c L2555-L2556, L2767-L2770](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2555-L2770), [routesync.cpp L471-L497](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L471-L497); [HLD L285-L289, L537-L555](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L285-L555) | TC-3.1 |
| B-3 | HLD mismatch | ECMP over SID lists from FRR is dropped by fpmsyncd (no APPL_DB change), although `dplane_fpm_sonic` encodes it and orchagent supports it. The HLD says the orchagent builds an ECMP group over segments | Note 3: [routesync.cpp L1209-L1214](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1209-L1214), [dplane_fpm_sonic.c L2661-L2711](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2661-L2711), [HLD L441](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L441) | TC-3.2 |
| B-4 | Bug | The encap source is not the loopback address that the code comment names: the loop keeps the address of the interface that sorts last (`eth0`, else `docker0` with `fd00::1`, on standard topologies) | Note 4: [dplane_fpm_sonic.c L2741-L2761](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2741-L2761) (the same loop in the multipath encoder, [L2527-L2550](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L2527-L2550)), [if.c L71-L105](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/if.c#L71-L105), [docker.service.conf L14](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/docker/docker.service.conf#L14) | TC-4.2, mark [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939) |
| B-5 | HLD mismatch | After a bgp warm restart or a warm reboot, the SID list of a steering route that is not replayed stays in APPL_DB and ASIC_DB forever: `SRV6_SID_LIST_TABLE` is not reconciled and the refcount is in memory. The HLD requires warm restart of the BGP container | Note 6: [routesync.cpp L183-L194, L325-L330](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L183-L330), [routesync.h L333](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.h#L333); [HLD L121-L125](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L121-L125) | TC-7.3, mark [sonic-swss issue 5351](https://github.com/sonic-net/sonic-swss/issues/5351) |
| G-1 | Gap | FRR accepts `encap-behavior H_Encaps`; SONiC programs H.Encaps.Red without a log | Note 7 | TC-3.3 |
| G-2 | HLD mismatch (example) | The HLD `ROUTE_TABLE` example (`segment` `seg1,seg2`, one `seg_src`) is rejected by routeorch, which needs one source per segment | [HLD L397-L406](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md#L397-L406), [routeorch.cpp L1077-L1081](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1077-L1081) | TC-5.9 `hld_example` |
| G-3 | Gap (VPP SAI) | SONiC-VPP programs a SID-list route only through a direct `NEXT_HOP`; a next hop group whose members are `SRV6_SIDLIST` next hops fails, so ECMP over SID lists (HLD) cannot be programmed on VPP, and every steering route add and delete overwrites the one global VPP encap source | [SwitchVppRoute.cpp L600-L634](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppRoute.cpp#L600-L634), [SwitchVppNexthop.cpp L91-L93, L176-L182](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppNexthop.cpp#L91-L182), [SwitchVppSRv6.cpp L426-L436, L494-L512](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppSRv6.cpp#L426-L512) | TC-5.3, TC-8.8 (not run on VPP), TC-8.10 |

## Open Questions for Reviewers

1. **Hardware.** Which SONiC platforms support the head-end objects (SID list, SRv6 tunnel, `SRV6_SIDLIST` next hop) and the in-place `SEGMENT_LIST` set of TC-5.7? The `tests/srv6` marks list Mellanox SPC4+ and Broadcom TH5/TH6/Q3D for endpoint behaviors only.
2. **[sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689).** Would the author take sections 1 to 3 into that module, use `/` between SIDs, keep the ECMP tests as separate cases for B-3, and drop the locator and uN SID setup (not needed for steering, and `loc1` is also the `tests/srv6` locator)?
3. **bgp cold restart.** Does zebra send route deletes over FPM when bgp stops, or do the test `ROUTE_TABLE` and `SRV6_SID_LIST_TABLE` rows stay until the config is applied again? TC-7.1 records it. fpmsyncd has no cold-start cleanup ([fpmsyncd.cpp L213-L245](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp#L213-L245)).
4. **`H_Encaps` from FRR.** Should SONiC program `SAI_SRV6_SIDLIST_TYPE_ENCAPS` (fpmsyncd writes `type`) or reject the keyword until the later phase? TC-3.3 accepts either.
5. **Type change in place.** Should srv6orch recreate a SID list when `type` changes (TC-5.8)?
6. **Invalid addresses in APPL_DB.** Is an exception from `IpPrefix`/`IpAddress` in `srv6orch` caught anywhere above `Srv6Orch::doTask`? If not, a bad `path` or `seg_src` from a controller stops orchagent. A DVS or unit test is the safe place for it.
7. **Inner TTL.** Should the inner TTL or hop limit be decremented at the head-end? The plan masks it.
8. **Kernel route.** zebra also installs the steering route in the kernel through the `vtysh` interface. Is `installed` expected in `show ip route json` on all platforms? S1 uses only `selected`.
9. **Filing.** B-1 and B-5 are filed as [sonic-swss issue 5351](https://github.com/sonic-net/sonic-swss/issues/5351) and B-4 as [sonic-buildimage issue 31939](https://github.com/sonic-net/sonic-buildimage/issues/31939); the marks of TC-2.5, TC-7.3 and TC-4.2 use them. B-2 (sonic-buildimage `dplane_fpm_sonic`) and B-3 (sonic-swss fpmsyncd) have no issue, so TC-3.1 and TC-3.2 carry no mark and fail.
10. **VPP encap source.** Is `vppctl` (`show sr encaps source addr`, `set sr encaps source addr`) available in the SONiC-VPP image, so that the module can restore the global encap source? If not, the VPP runs need an exclusive testbed. Should the VPP SAI support a per-steering source and SRv6 next hops in a group (G-3)?

## References

- HLD: [SRv6 HLD](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/srv6_hld.md), [SRv6 uSID](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/srv6/SRv6_uSID.md), [FRR-SONiC communication channel](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sonic-fpm-module/frr_sonic_communication_channel.md) ([SONiC PR 1620](https://github.com/sonic-net/SONiC/pull/1620))
- Implementation: [sonic-swss PR 3123](https://github.com/sonic-net/sonic-swss/pull/3123) (fpmsyncd SRv6), [sonic-swss PR 3860](https://github.com/sonic-net/sonic-swss/pull/3860) (SID-list sharing), [sonic-buildimage PR 21707](https://github.com/sonic-net/sonic-buildimage/pull/21707) (FRR IPv4 steering CLI), [sonic-buildimage PR 22267](https://github.com/sonic-net/sonic-buildimage/pull/22267) (FRR 10.3, drops that patch)
- Existing tests: [sonic-mgmt PR 21689](https://github.com/sonic-net/sonic-mgmt/pull/21689) (open), [sonic-mgmt PR 15846](https://github.com/sonic-net/sonic-mgmt/pull/15846) (open, stale), sonic-swss DVS [tests/test_srv6.py](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_srv6.py#L1492-L1740), existing plans [SRv6-static-ptf-testplan.md](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/srv6/SRv6-static-ptf-testplan.md) and [SRv6-phoenixwing-ptf-testplan.md](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/srv6/SRv6-phoenixwing-ptf-testplan.md)
- SAI: [saisrv6.h](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saisrv6.h#L39-L193), [saitunnel.h](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saitunnel.h#L522-L568), [sainexthop.h](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/sainexthop.h#L51-L137) (SAI commit used by sonic-sairedis [72a1b69](https://github.com/sonic-net/sonic-sairedis/commit/72a1b69deb871b7cedbd4c450cf5a7c457787904))
- [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) (SRv6 network programming: H.Encaps, H.Encaps.Red), [RFC 8754](https://www.rfc-editor.org/rfc/rfc8754.html) (SRH)
