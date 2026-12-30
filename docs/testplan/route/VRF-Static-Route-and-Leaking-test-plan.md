# VRF Static Route and Route Leaking Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/23/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/23/2026 | Khozema Miyaji | Review: snapshots and session-finish check around the [sonic-mgmt PR 26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) mode fixture; TC-7.3 only on an isolated DUT; complete route-map and redistribution snapshot and restore; module skips with unrelated static routes; TC-9.3 has its own restart and an unmarked setup; TC-4.3 per-branch delete result; VRF-aware traffic helper; TC-9.5 not on t1-lag; TC-7.2 expected lines |
| 0.3 | 12/30/2026 | Khozema Miyaji | Review: TC-10.4 expects the `sonic_yang` ERR line of the `config reload` YANG check on master and 202611; S8 states that LogAnalyzer flags ERR lines of every process; the module skips on multi-ASIC DUTs (PR testing also runs `t1-lag` modules on `t1-8-lag`) |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Scope](#scope)
- [Feature Overview](#feature-overview)
- [Branch Presence](#branch-presence)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed](#testbed)
- [Setup Configuration](#setup-configuration)
- [Setup and Restore](#setup-and-restore)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Estimated Run Time](#estimated-run-time)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [Bugs and Gaps Found](#bugs-and-gaps-found)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| Route VRF | The VRF in the `STATIC_ROUTE` key (`<vrf>\|<prefix>`); `default` when the key has no VRF |
| Next-hop VRF | The VRF of one next hop (`nexthop-vrf` entry). When it differs from the route VRF, the route is leaked |
| Route leak | A route in one VRF whose next hop is in another VRF (VRF to VRF, VRF to default, default to VRF) |
| VR | SAI virtual router. The default VRF uses the switch default VR; each named VRF has its own VR (VRFOrch) |
| bgpcfgd mode | `DEVICE_METADATA\|localhost` `frr_mgmt_framework_config` absent or not `true`. bgpcfgd `StaticRouteMgr` renders `STATIC_ROUTE` to FRR with vtysh. This is the minigraph default |
| frrcfgd mode | `frr_mgmt_framework_config` = `true`. frrcfgd renders `STATIC_ROUTE` at run time, and `staticd.db.conf.j2` renders it into `frr.conf` at FRR start |
| N1, N2 | The first and the second T1 neighbor of a `t0` DUT (T0 neighbors on `t1-lag`) in PortChannel name order, from minigraph facts. `<PC1>` and `<N1_v4>`/`<N1_v6>` are the PortChannel and the peer addresses of N1 |
| P1, P2 | The first two `Vlan1000` member ports (natural sort) that are up and have a PTF index. The test removes them from the VLAN and makes them routed ports (see [Setup Configuration](#setup-configuration)) |

## Introduction

### Objective

`STATIC_ROUTE` in CONFIG_DB configures static routes in the default VRF and in named VRFs. A next hop may be in another VRF (`nexthop-vrf`), which leaks the route between VRFs. bgpcfgd `StaticRouteMgr` (or frrcfgd in frrcfgd mode) renders each row to FRR `ip route ... [nexthop-vrf <vrf>] [vrf <vrf>]`, zebra installs the route in the kernel VRF table and sends it to fpmsyncd, fpmsyncd writes `APPL_DB ROUTE_TABLE:<vrf>:<prefix>`, and RouteOrch programs a SAI route in the VR of the route VRF with next hops whose router interfaces are in the VR of the next-hop VRF.

This test plan validates, on a sonic-mgmt testbed:

1. the key shapes `<vrf>|<prefix>`, `default|<prefix>` and `<prefix>`, and the per-next-hop lists `nexthop`, `ifname`, `nexthop-vrf`, `distance` and `blackhole`, from CONFIG_DB to FRR, the kernel, APPL_DB, ASIC_DB and the data plane;
2. route leaking VRF to VRF, VRF to default and default to VRF, for IPv4 and IPv6, with gateway, interface-only and recursive next hops;
3. ECMP with next hops in different VRFs, per-next-hop distance (backup paths) and blackhole, update and delete;
4. the CLI `config route add/del prefix [vrf <vrf>] ... nexthop [vrf <vrf>] ...`;
5. YANG validation through GCU, and the input validation of bgpcfgd, per branch;
6. the BGP redistribution that bgpcfgd adds for static routes in each VRF;
7. VRF and interface lifecycle: route before VRF, VRF delete while routes and leaks exist, rebind;
8. the differences between bgpcfgd mode and frrcfgd mode;
9. persistence across bgp service restart, `config reload` and warm reboot, and an invalid row in the saved configuration.

## Scope

### In scope

- `STATIC_ROUTE` rows with a VRF in the key or in `nexthop-vrf`, written with `sonic-db-cli`, GCU and `config route`.
- FRR rendering in bgpcfgd mode and in frrcfgd mode, and the startup rendering of each mode.
- APPL_DB `ROUTE_TABLE` keys with a VRF prefix, ASIC_DB route entries in the VR of the route VRF, and next hops, next-hop groups and router interfaces in the VR of the next-hop VRF.
- Data plane checks with PTF on `t0` (KVM `vs` and hardware).
- Negative input, ordering and persistence cases for every new input (route VRF, next-hop VRF, list shapes).

### Out of scope

- **BFD for static routes.** The `bfd` field, `staticroutebfd`, BFD sessions and the `APPL_DB STATIC_ROUTE_TABLE` that `staticroutebfd` writes are covered by the merged [Static Route BFD test plan](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/BFD/Static-Route-BFD-test-plan.md) ([sonic-mgmt PR 29717](https://github.com/sonic-net/sonic-mgmt/pull/29717)), including its non-default VRF case [TC-1.7](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/BFD/Static-Route-BFD-test-plan.md#L424-L436), and by its open update [sonic-mgmt PR 30088](https://github.com/sonic-net/sonic-mgmt/pull/30088). No test case of this plan writes `bfd`. The YANG gap for `bfd` with a VRF key is [sonic-buildimage issue 31417](https://github.com/sonic-net/sonic-buildimage/issues/31417), with the fix [sonic-buildimage PR 31791](https://github.com/sonic-net/sonic-buildimage/pull/31791) (open); this plan only names it.
- Default-VRF static routes without any VRF field: `tests/route/test_static_route.py` covers them. This plan uses default-VRF routes only as leak sources or targets, and for the key shape and redistribution checks.
- BGP route leaking (`import vrf`, route targets), VNET routes, EVPN.
- The management VRF (`mgmt`). fpmsyncd skips its routes ([routesync.cpp L2776-L2790](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2776-L2790)), so they are kernel only. See Q7.
- Multi-ASIC (`config route -n`), scale, cold reboot (the `config reload` case covers the file path), and `split`/`split-unified` modes (no automation exists for them; see [Feature Overview](#config-modes)).
- Data plane on `t1-lag`: no port can be moved into a VRF there without a BGP neighbor (see [Testbed](#testbed) and Q3).

## Feature Overview

### Configuration schema

| Field | Per next hop | Meaning | bgpcfgd | frrcfgd |
| ----- | ------------ | ------- | ------- | ------- |
| key `<vrf>\|<prefix>`, `default\|<prefix>`, `<prefix>` | - | Route VRF and prefix; `<prefix>` alone is the default VRF | [split_key L169-L213](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L169-L213) | [frrcfgd.py L2973-L2974](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2973-L2974) |
| `nexthop` | yes | Gateway; `0.0.0.0`/`::` or empty = none | yes | yes |
| `ifname` | yes | Egress interface; empty = none | yes | yes |
| `nexthop-vrf` | yes | VRF of the next hop; empty = route VRF | yes | yes |
| `distance` | yes | Administrative distance; `0` = FRR default (1) | yes, `0` not rendered | yes, `0` not rendered |
| `blackhole` | yes | `true` = drop; gateway, `ifname` and `nexthop-vrf` of that hop are ignored | yes ([L296-L297](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L296-L297)) | yes ([L1769-L1770](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1769-L1770)) |
| `tag` | yes | Route tag | ignored | rendered as `tag <n>` |
| `track` | yes | Track object | ignored | rendered as `track <n>` |
| `advertise` | no | `false` = do not redistribute to BGP | `tag 2` instead of `tag 1` ([L54](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L54)) | ignored |
| `bfd` | no | Out of scope (BFD plan) | route skipped when `true` ([L56-L63](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L56-L63)) | ignored |

The HLD defines the same lists, indexed together: entry *i* of every list is next hop *i* ([HLD L79-L119](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L79-L119)). Example 1 of the HLD is a route in `Vrf-RED` with next hops in `default`, in `Vrf-RED` (empty entry) and in `Vrf-GREEN`.

### Data path

```text
CONFIG_DB STATIC_ROUTE|Vrf_srlA|198.51.100.0/24
          {nexthop: 10.212.2.2, ifname: <P2>, nexthop-vrf: Vrf_srlB}
  -> bgpcfgd StaticRouteMgr (bgpcfgd mode):
       ip route 198.51.100.0/24 10.212.2.2 <P2> nexthop-vrf Vrf_srlB vrf Vrf_srlA tag 1
       + first route of Vrf_srlA: route-map STATIC_ROUTE_FILTER, router bgp <asn> vrf Vrf_srlA,
         redistribute static route-map STATIC_ROUTE_FILTER (ipv4 and ipv6)
     frrcfgd (frrcfgd mode): vrf Vrf_srlA / ip route 198.51.100.0/24 10.212.2.2 <P2> nexthop-vrf Vrf_srlB
  -> staticd -> zebra: route in VRF Vrf_srlA, next hop 10.212.2.2 on <P2> in VRF Vrf_srlB
  -> kernel: table of Vrf_srlA, "via 10.212.2.2 dev <P2>"
  -> fpmsyncd: APPL_DB ROUTE_TABLE:Vrf_srlA:198.51.100.0/24 {nexthop: 10.212.2.2, ifname: <P2>}
  -> RouteOrch: SAI route {dest 198.51.100.0/24, vr VR(Vrf_srlA)}
       NEXT_HOP_ID -> next hop {ip 10.212.2.2, RIF(<P2>)}, RIF(<P2>) is in VR(Vrf_srlB)
```

- bgpcfgd command format: [generate_command L241-L249](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L241-L249) and [IpNextHop.__format__ L335-L347](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L335-L347): `[no ]ip[v6] route <prefix>[ blackhole][ <gw>][ <ifname>][ <distance>][ nexthop-vrf <vrf>][ vrf <route vrf>] tag <1|2>`.
- FRR shows a non-default VRF route inside `vrf <vrf>` ... `exit-vrf` ([static_vty.c L1588-L1605](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/staticd/static_vty.c#L1588-L1605)) with one leading space, as `ip route <prefix> <gw> <ifname>[ tag <t>][ <distance>][ nexthop-vrf <vrf>]`. `tag 0` and distance 1 are not shown, and `nexthop-vrf` is shown only when it differs from the route VRF ([static_vty.c L1740-L1748, L1780-L1782](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/staticd/static_vty.c#L1740-L1782)).
- `show ip route vrf <vrf> <prefix> json`: a next hop in another VRF has the field `vrf` ([lib/nexthop.c L1314-L1315](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/lib/nexthop.c#L1314-L1315)); the text output appends `(vrf <name>)` ([zebra_vty.c L260-L264](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vty.c#L260-L264)).
- fpmsyncd keys a VRF route `<vrf>:<prefix>` and requires the VRF name to start with `Vrf` ([routesync.cpp L2770-L2793](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2770-L2793)). The prefix comes from `nl_addr2str`, so a /32 or /128 key has no mask (as for EVPN routes). A blackhole route gets `blackhole` `true` ([L2833-L2840](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2833-L2840)). The `ifname` list comes from the kernel ifindex of each next hop, so a leaked next hop carries the interface of the other VRF ([getNextHopList L3564-L3657](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3564-L3657)). With `DEVICE_METADATA` `nexthop_group` `enabled`, ECMP routes carry `nexthop_group` instead of the lists.
- RouteOrch takes the VR from the key prefix; a SET for a VRF that VRFOrch does not know waits ([routeorch.cpp L710-L735](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L710-L735)). A single interface next hop (subnet or "vrf leaked route") points the route to the router interface ([L1158-L1199](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1158-L1199), [L2420-L2454](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2420-L2454)); a gateway next hop uses the neighbor next hop keyed by IP and interface alias, with no VRF check ([L2455-L2470](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2455-L2470)). An interface next hop whose name starts with `Vrf` (a VRF device) is skipped ([L1171-L1175](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1171-L1175)).
- VRFOrch does not remove a VRF while routes or interfaces reference it, and retries ([vrforch.cpp L231-L245](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/vrforch.cpp#L231-L245)).

### Config modes

The runtime daemon is chosen only by `frr_mgmt_framework_config` ([supervisord.conf.common.j2 L167-L173](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L167-L173)). The startup files depend on `docker_routing_config_mode` ([docker_init.sh L72-L121](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L72-L121)).

| `docker_routing_config_mode` | `frr_mgmt_framework_config` | `STATIC_ROUTE` at FRR start | Runtime daemon | In this plan |
| ---------------------------- | --------------------------- | --------------------------- | -------------- | ------------ |
| `separated` (minigraph default) or `unified` | not `true` | not rendered ([staticd.conf.j2 L1-L12](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/staticd/staticd.conf.j2#L1-L12)); bgpcfgd replays CONFIG_DB after start | bgpcfgd | Sections 1 to 8, 10 |
| `separated` or `unified` | `true` | rendered into `frr.conf` by [staticd.db.conf.j2](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/staticd/staticd.db.conf.j2#L30-L153) | frrcfgd | Section 9 |
| `split`, `split-unified` | any | not rendered; [sonic-buildimage issue 27014](https://github.com/sonic-net/sonic-buildimage/issues/27014) (open) reports that split-unified does not apply CONFIG_DB at start | bgpcfgd or frrcfgd | Out of scope |

## Branch Presence

Checked on 12/23/2026. The sonic-buildimage heads and the submodules they build:

| Item | master | 202611 | 202605 | 202511 |
| ---- | ------ | ------ | ------ | ------ |
| sonic-buildimage head | `c4acde99` | `b7a43d41` | `ba93c34e` | `55f3b56d` |
| sonic-utilities / sonic-swss | `52f86e86` / `7bccf36f` | `e01741e3` / `77f2a9c6` | `0767ce9c` / `4adc1f71` | `61e324d0` / `177c7a00` |
| FRR (`rules/frr.mk`) | 10.7.1 | 10.7.1 | 10.5.4 | 10.4.1 |
| bgpcfgd key and identifier validation ([sonic-buildimage PR 29228](https://github.com/sonic-net/sonic-buildimage/pull/29228)) | yes | yes (same file as master) | no ([split_key L157-L182](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L157-L182)) | no (same file as 202605) |
| YANG revision 2026-11-25 ([sonic-buildimage PR 28578](https://github.com/sonic-net/sonic-buildimage/pull/28578)): count rules, one key shape, `ifname` pattern, empty `nexthop-vrf` entries, `tag`, and `distance`/`nexthop-vrf`/`blackhole` for the `<prefix>` key | yes ([YANG L15-L20](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L15-L20)) | yes (same file) | no ([YANG L24-L128](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/src/sonic-yang-models/yang-models/sonic-static-route.yang#L24-L128)) | no ([YANG L32-L133](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/src/sonic-yang-models/yang-models/sonic-static-route.yang#L32-L133)) |
| frrcfgd static route handler and `staticd.db.conf.j2` | yes | same code | same code | same code |
| CLI duplicate next-hop check in `config route add` | yes ([main.py L9089-L9102](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9089-L9102)) | yes | no ([main.py L7972-L7988](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L7972-L7988)) | no |
| `config reload` YANG check of `/etc/sonic/config_db.json` when `-f` is not given | yes ([main.py L2414-L2456](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2456)) | yes | no | no |
| RouteOrch drops a route DEL for a VRF it does not know | yes | yes | no, keeps it queued ([routeorch.cpp L703-L715](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/routeorch.cpp#L703-L715)) | no |

The module runs on all four branches. Cases whose result differs give one expected result per branch, as a parametrized expectation (not a mark). Cases that need a change that a branch does not have are skipped there with a `release in [...]` condition; no issue is needed because the feature is absent.

## Existing Coverage and Gap Analysis

Checked on sonic-mgmt master `c94588a7f` on 12/23/2026 with `git grep -il -E "nexthop-vrf|nexthop_vrf|route leak|inter-vrf|vrf leak|leaked route" -- tests docs spytest`, and with the open PR searches `repo:sonic-net/sonic-mgmt is:open "static route" vrf`, `is:open "route leak" OR "nexthop-vrf" OR "inter-vrf" OR "vrf leak"`, `is:open testplan vrf` and `STATIC_ROUTE`.

| Source | What it covers | VRF static routes or static leaking? |
| ------ | -------------- | ------------------------------------ |
| [tests/route/test_static_route.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/route/test_static_route.py#L41) | Default VRF static routes, ECMP, warm reboot, `config reload`, blackhole, BGP churn; topologies `t0`, `m0`, `mx` | No. The only VRF text is `nexthop-vrf ""` and the key `default\|<prefix>` ([L932-L934](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/route/test_static_route.py#L932-L934)) |
| [tests/generic_config_updater/test_static_route.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/generic_config_updater/test_static_route.py#L33-L34) | GCU add, update, remove and one invalid prefix, key `default\|<prefix>` | No |
| tests/vrf/* | VRF create and bind, forwarding, capacity, ACL redirect, warm reboot; skipped on `vs` ([tests_mark_conditions.yaml L6182-L6189](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L6182-L6189)) | No `STATIC_ROUTE` |
| [tests/dhcp_relay/test_dhcpv4_relay.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/dhcp_relay/test_dhcpv4_relay.py#L574-L575) | `config route add prefix vrf ... nexthop vrf <same vrf>` as setup | No check of the route itself |
| [tests/vxlan/test_vnet_route_leak.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/vxlan/test_vnet_route_leak.py#L158) | VNET routes leaked to BGP neighbors | No (VNET, not `STATIC_ROUTE`) |
| SpyTest [test_vrf.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/spytest/tests/routing/VRF/test_vrf.py#L376-L425) | The case titled "static route leak" (FtRtVrfFun020/024) configures BGP `import vrf` | No |
| SpyTest [test_vrf_scale.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/spytest/tests/routing/VRF/test_vrf_scale.py#L382-L396) | `ip route ... nexthop-vrf` typed into vtysh, with traffic | No CONFIG_DB, bgpcfgd, APPL_DB or ASIC_DB check (the `click` UI also uses vtysh, [ip.py L1780-L1803](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/spytest/apis/routing/ip.py#L1780-L1803)) |
| [Static Route BFD test plan](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/BFD/Static-Route-BFD-test-plan.md#L424-L436) | BFD-gated static routes; TC-1.7 is one BFD route in `Vrf1` with a next hop in the same VRF | No leaking, no `nexthop-vrf` |
| Open PRs: [sonic-mgmt PR 30088](https://github.com/sonic-net/sonic-mgmt/pull/30088), [sonic-mgmt PR 30089](https://github.com/sonic-net/sonic-mgmt/pull/30089) (ours, BFD), [sonic-mgmt PR 23491](https://github.com/sonic-net/sonic-mgmt/pull/23491) (wait in `test_static_route.py`), [sonic-mgmt PR 26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) (dual-mode bgpcfgd/frrcfgd fixture) | - | No plan or test for VRF static routes |
| sonic-swss DVS [test_RouteAndNexthopInDifferentVrf](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_route.py#L804-L871) | Route in `Vrf_1` with a next hop in `Vrf_2`, typed into vtysh | Skipped since FRR 7.5 ([sonic-buildimage issue 6359](https://github.com/sonic-net/sonic-buildimage/issues/6359), open) |
| bgpcfgd unit tests `tests/test_static_rt.py` | Command strings for VRF keys and `nexthop-vrf` (mock FRR) | Unit level only |

No plan or test for `STATIC_ROUTE` in a VRF or for static route leaking exists on master or in open PRs.

## Current Implementation Notes

Each note is derived from the code at the pinned SHAs. Notes 1, 2 and 4 were also run offline: the master `StaticRouteMgr` with the unit-test `swsscommon` mock, and `staticd.db.conf.j2` with jinja2 (see [Bugs and Gaps Found](#bugs-and-gaps-found)). Nothing here was run on a device.

1. **bgpcfgd adds BGP configuration for every VRF with static routes.** For the first route of a VRF, bgpcfgd adds `route-map STATIC_ROUTE_FILTER permit 10` / `match tag 1` and `router bgp <asn> vrf <vrf>` with `redistribute static route-map STATIC_ROUTE_FILTER` for IPv4 and IPv6 ([L75-L80](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L75-L80), [L251-L266](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L251-L266)). This creates a BGP instance in the VRF if none exists. When the last route of the VRF is deleted, it removes the `redistribute` lines and the global route map, but not the BGP instance ([L155-L159](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L155-L159), [L268-L282](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L268-L282)). The route map removal is B-1. The restore must remove the BGP instances that the test caused (see [Setup and Restore](#setup-and-restore)).
2. **One cache entry per (VRF, prefix).** `split_key` maps `<prefix>` and `default|<prefix>` to the same (`default`, prefix) ([L182-L196](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L182-L196)). If both keys exist, the later SET replaces the next hops of the other, and a DEL of either removes the FRR route while the other key stays. The master YANG rejects both keys together ([YANG L228-L232](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L228-L232)); 202605 and 202511 do not, and `sonic-db-cli` bypasses YANG (B-6).
3. **No VRF dependency in bgpcfgd.** `StaticRouteMgr` has no dependency ([L23-L28](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L23-L28)), so a route in a VRF that does not exist yet is pushed to FRR at once. FRR keeps it in an inactive VRF until the VRF device exists. The YANG has no reference from `vrf_name` or `nexthop-vrf` to the `VRF` table, so GCU accepts such a row too.
4. **Invalid rows.** On master and 202611, an invalid key or identifier is logged at ERR and the row is ignored; the last FRR state of the key is kept ([L65-L70](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L65-L70), [L198-L211](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L198-L211), [L301-L310](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L301-L310)). Lists of different lengths log `Lists of next-hop attribute have different sizes` (ERR) and `Got an exception` (CRIT); `set_handler` returns `False`, the row waits in the queue and FRR keeps the last next hops ([L356-L361](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L356-L361), [L71-L73](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L71-L73), [manager.py L41-L50](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/manager.py#L41-L50)). A hop without gateway and `ifname` logs `Mandatory attribute not found for nexthop` and is skipped; the other hops are installed ([L313-L315](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L313-L315), [L364-L371](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L364-L371)). bgpcfgd logs with the syslog ident `bgpcfgd` ([main.py L171](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/main.py#L171)).
5. **VRF name length.** `swss::isVrfNameValid` allows at most 15 characters (`IFNAMSIZ - 1`) and the characters `[A-Za-z0-9_.-]`, `-` not first ([vrf.h L10-L38](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/vrf.h#L10-L38)); the HLD says `1*15VCHAR` ([HLD L80](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L80)). The YANG patterns have no length limit (B-4).
6. **The CLI writes full lists and the `default|` key.** `config route add` writes `distance` `0` and `blackhole` `false` for each hop, and `nexthop-vrf` = the route VRF when `nexthop vrf` is not given ([main.py L9038-L9081](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9038-L9081)). Without `prefix vrf`, the key is `default|<prefix>` ([L1649-L1652, L1702-L1705](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1649-L1705)). The VRF names are checked against the CONFIG_DB `VRF` table ([is_vrf_exists L443-L454](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L443-L454)), which has no `default` row on most images (B-2).
7. **`config vrf del` does not touch `STATIC_ROUTE`.** It removes the addresses and bindings of the member interfaces and the `VRF` row ([main.py L8883-L8921](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L8883-L8921), [L696-L708](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L696-L708)). The HLD says that such routes become inactive, stay in CONFIG_DB and in FRR, and become active again when the interface is bound again ([HLD L94](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L94)).
8. **Distance 0.** The HLD gives distance `0..255` with `0` as default ([HLD L84-L86](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L84-L86)) and the CLI section `1..255` ([HLD L242](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L242)). Both daemons do not render `0`, so FRR uses its default distance 1.
9. **frrcfgd differences.** frrcfgd always uses `configure terminal` / `vrf <vrf>` (also `vrf default`) ([frrcfgd.py L4198-L4209](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L4198-L4209)), renders `tag` and `track` but not `advertise` ([L2127-L2130](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2127-L2130)), adds no BGP redistribution, and normalizes the prefix ([L3010-L3014](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L3010-L3014)). For lists of different lengths, `IpNextHopSet` returns an empty set ([L1814-L1819](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1814-L1819)) and `hdl_static_route` then deletes every cached next hop ([L1475-L1492](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1475-L1492)), where bgpcfgd keeps them (B-7). Two interface-only hops written by the CLI (`nexthop` `,`) fail in frrcfgd ([sonic-buildimage issue 22870](https://github.com/sonic-net/sonic-buildimage/issues/22870), open; fix [sonic-buildimage PR 22892](https://github.com/sonic-net/sonic-buildimage/pull/22892), open).
10. **bgpcfgd does not clean up FRR on exit.** [sonic-buildimage PR 22876](https://github.com/sonic-net/sonic-buildimage/pull/22876) added a cleanup of static routes on exit and [sonic-buildimage PR 23024](https://github.com/sonic-net/sonic-buildimage/pull/23024) removed it. After a bgp restart in bgpcfgd mode, FRR starts without `STATIC_ROUTE` and bgpcfgd replays CONFIG_DB.

## Testbed

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t0` (`vs`) | All sections. On `vs` the DUT kernel forwards the test packets (the `vs` SAI does not forward), so the traffic checks validate the FRR and kernel path, and the ASIC_DB checks validate the SAI programming. `tests/route/test_static_route.py` runs on this testbed in PR testing ([pr_test_scripts.yaml L256](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/pr_test_scripts.yaml#L256)), and its warm reboot case is not skipped on `vs` ([tests_mark_conditions.yaml L5305-L5313](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5305-L5313)) |
| KVM `t0-vpp` | Expected to run all sections with the VPP data plane, which uses the SAI programming. Not verified; VRF support in the VPP SAI is not checked here (Q6) |
| Physical `t0` | All sections; the traffic checks validate the ASIC |
| `t1-lag` (KVM and physical) | The cases marked CP in the [Topology Applicability Matrix](#topology-applicability-matrix), without data plane, with routes in a VRF that has no interface and next hops toward the T0 neighbors in the default VRF (VRF to default leak). See Q3 |
| Dual ToR, `m0`, `mx`, multi-ASIC | Not covered. The module skips on a multi-ASIC DUT, also on the KVM `t1-8-lag` testbed of PR testing (see [Automation Notes](#automation-notes)) |

### Ports and packet delivery on t0

The test needs one routed port in each of two VRFs, without a BGP neighbor on it. On `t0` the `Vlan1000` member ports connect only to the PTF. The setup takes P1 and P2 out of `Vlan1000`, binds P1 to `Vrf_srlA` and P2 to `Vrf_srlB`, and gives them the test addresses. The default VRF side uses the existing T1 neighbors N1 and N2 and their PortChannels, unchanged. The test does not move a BGP-facing interface into a VRF; `tests/dhcp_relay/test_dhcpv4_relay.py` documents the FRR `FAILED_INSTALL` state that this causes ([L120-L170](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/dhcp_relay/test_dhcpv4_relay.py#L120-L170)).

On the T1 links, OVS sends IPv4 packets from the DUT to the PTF only, and IPv6 packets to the VM and the PTF ([vm_topology.py L1356-L1365](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/roles/vm_set/library/vm_topology.py#L1356-L1365)). The checks count only packets received by the PTF.

```text
            PTF eth(P1)            PTF eth(P2)        PTF ports of <PC1>, <PC2>
           10.212.1.2/24          10.212.2.2/24        (T1 links, default VRF)
                |                      |                     |        |
         +------+------+        +------+------+        +-----+--------+-----+
         | P1          |        | P2          |        | <PC1> N1  <PC2> N2 |
         | Vrf_srlA    |        | Vrf_srlB    |        | default VRF        |
         | 10.212.1.1  |        | 10.212.2.1  |        | (unchanged)        |
         +-------------+--------+-------------+--------+--------------------+
                                      DUT (t0)
```

## Setup Configuration

### Test constants

| Item | Value |
| ---- | ----- |
| VRFs | `Vrf_srlA`, `Vrf_srlB`; `Vrf_srlC` (created late in TC-8.1). The names are 8 characters and no name is a prefix of another |
| P1 in `Vrf_srlA` | `10.212.1.1/24`, `fc00:212:1::1/64`; PTF `10.212.1.2`, `fc00:212:1::2` |
| P2 in `Vrf_srlB` | `10.212.2.1/24`, `fc00:212:2::1/64`; PTF `10.212.2.2`, `10.212.2.3`, `fc00:212:2::2`, `fc00:212:2::3` |
| R1, VRF to VRF | `Vrf_srlA\|198.51.100.0/24` and `Vrf_srlA\|2001:db8:21::/64`, next hop `10.212.2.2`/`fc00:212:2::2` on P2, `nexthop-vrf` `Vrf_srlB` |
| R2, VRF to default | `Vrf_srlA\|203.0.113.0/24` and `Vrf_srlA\|2001:db8:22::/64`, next hop `<N1_v4>`/`<N1_v6>` on `<PC1>`, `nexthop-vrf` `default` |
| R3, default to VRF | `default\|192.0.2.0/24` and `default\|2001:db8:23::/64`, next hop `10.212.1.2`/`fc00:212:1::2` on P1, `nexthop-vrf` `Vrf_srlA` |
| R4, blackhole | `Vrf_srlA\|198.18.0.0/24` and `Vrf_srlA\|2001:db8:24::/64`, `blackhole` `true`, `distance` `20` |
| R5, same prefix in another VRF | `Vrf_srlB\|198.51.100.0/24`, next hop `10.212.2.3` on P2 (own VRF) |
| R6, VRF without interfaces | `Vrf_srlC\|203.0.113.0/24`, next hop `<N1_v4>` on `<PC1>`, `nexthop-vrf` `default` |

All prefixes are documentation or benchmarking prefixes. The preflight fails the module (it does not skip) if any of them, `10.212.0.0/16` or `fc00:212::/32` is in any routing table of the DUT, if a test VRF name exists, or if a `STATIC_ROUTE` key with a test prefix exists.

### Base configuration (module setup)

```text
config vlan member del 1000 <P1>; config vlan member del 1000 <P2>
config vrf add Vrf_srlA; config vrf add Vrf_srlB
config interface vrf bind <P1> Vrf_srlA; config interface vrf bind <P2> Vrf_srlB
config interface ip add <P1> 10.212.1.1/24; config interface ip add <P1> fc00:212:1::1/64
config interface ip add <P2> 10.212.2.1/24; config interface ip add <P2> fc00:212:2::1/64
PTF: add the PTF addresses on eth(P1) and eth(P2)
DUT: ping each PTF address in its VRF (sudo ip vrf exec <vrf> ping -c 3 ...), wait for the neighbors (limit 30 s)
```

Routes are written per test case with `sonic-db-cli CONFIG_DB hmset 'STATIC_ROUTE|<key>' ...` unless the case tests the CLI or GCU.

### Standard checks

| Check | How | Fails when |
| ----- | --- | ---------- |
| **S1 VR map** | VR(`Vrf_srlA`), VR(`Vrf_srlB`): `SAI_ROUTER_INTERFACE_ATTR_VIRTUAL_ROUTER_ID` of the RIF whose `SAI_ROUTER_INTERFACE_ATTR_PORT_ID` is the port OID of P1, P2 (`COUNTERS_PORT_NAME_MAP`). VR(default): the `vr` of the `0.0.0.0/0` route entry. VR(`Vrf_srlC`): the `SAI_OBJECT_TYPE_VIRTUAL_ROUTER` key that appears after `config vrf add Vrf_srlC`. The three or four values must differ | P1 or P2 is still in the default VR |
| **S2 FRR config** | `vtysh -c "show running-config"`: the exact line, inside `vrf <vrf>` ... `exit-vrf` for a named route VRF, at the top level for `default` | missing or extra next hop, wrong `nexthop-vrf`, `tag`, distance |
| **S3 FRR RIB** | `show ip[v6] route vrf <vrf> <prefix> json`: `protocol` `static`, `selected` and `installed` true, `distance`, each next hop `ip`, `interfaceName`, `active`, `fib`, and `vrf` for a leaked hop | not installed, wrong next hop |
| **S4 kernel** | `ip [-6] route show vrf <vrf> <prefix>` (`ip route show <prefix>` for `default`): `via <gw> dev <ifname>`, or `blackhole` | the kernel has no route or the wrong device |
| **S5 APPL_DB** | `ROUTE_TABLE:<vrf>:<prefix>` (no VRF part for `default`; no mask for /32 and /128): `nexthop` and `ifname` as pairs in any order, or `blackhole` `true`. With `nexthop_group` enabled: `nexthop_group` and its `NEXTHOP_GROUP_TABLE` entry instead | missing key, wrong VRF part, wrong pairs |
| **S6 ASIC_DB** | Exactly one `SAI_OBJECT_TYPE_ROUTE_ENTRY` with `dest` = prefix and `vr` = VR(route VRF). Its `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` resolves to: a `NEXT_HOP` with `SAI_NEXT_HOP_ATTR_IP` = gw and a `SAI_NEXT_HOP_ATTR_ROUTER_INTERFACE_ID` whose VR = VR(next-hop VRF); or a `ROUTER_INTERFACE` (interface next hop); or a `NEXT_HOP_GROUP` whose members resolve as above. Blackhole: `SAI_ROUTE_ENTRY_ATTR_PACKET_ACTION` = `SAI_PACKET_ACTION_DROP`. No route entry with this `dest` in any other VR, unless the case adds one there | route in the wrong VR, next hop in the wrong VR, stale entry |
| **S7 traffic** | A new VRF-aware helper `send_vrf_flows(ingress_port, dst_ips, flows, expected_ports)`: the PTF sends from the given ingress PTF port (eth(P1) for a route in `Vrf_srlA`, a PTF port of `<PC2>` for the default VRF), with the DUT router MAC, one packet per flow; the flows are UDP to the first host of the prefix plus 9 more addresses, source ports 1000 to 1099 (100 flows). For each flow the helper records on which PTF port it arrived (`verify_packet_any_port` returns the port index) and fails if any flow is missing or arrives on another port. ECMP: 1000 flows, each next hop gets at least 10% (a choice of this plan, as in the BFD plan). "Not forwarded": no packet of any flow on any PTF port within 2 s (a choice of this plan). `generate_and_verify_traffic()` of `test_static_route.py` is not reused: it always sends from a random upstream port in the default VRF and checks one packet ([L154-L160](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/route/test_static_route.py#L154-L160)) | wrong egress, drops, leak where none is configured |
| **S8 logs** | LogAnalyzer for each case: no ERR line, except the lines that the case expects. The common match list flags every line that matches `s, " ERR "`, from any process ([loganalyzer_common_match.txt L6](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_match.txt#L6)), not only from bgpcfgd, frrcfgd, zebra, staticd, fpmsyncd, orchagent or syncd. So a case also lists the lines that it expects from other processes, for example `sonic_yang` in TC-10.4 | unexpected error |

The checks S3 to S6 poll every 2 s for up to 30 s (a choice of this plan). An absent check (for example "no route entry") polls the same 30 s and also proves that it can see the entry: it reads the same key with the same command in the step before the delete.

## Setup and Restore

The DUT is shared. Every artifact that the module writes has a restore step and a check of the restore.

| Artifact | Written by | Restore | Restore check |
| -------- | ---------- | ------- | ------------- |
| Running CONFIG_DB | all cases | Function teardown deletes the test rows. Module teardown compares a full dump (`sonic-db-cli CONFIG_DB keys '*'` and each hash) with the snapshot taken before setup; on any difference it runs `config reload -y -f <snapshot file>` | the dump equals the snapshot |
| `/etc/sonic/config_db.json` | TC-10.2, TC-10.3, TC-10.4 (`config save` or file edit) | Backup before the first `config save`; copy back in `finally` | `md5sum` equals the value before setup |
| `STATIC_ROUTE` rows with test prefixes | every case | Function teardown in `finally`, also after an xfail or partial setup | no test key; S2 to S6 show no test prefix |
| VRFs `Vrf_srlA`, `Vrf_srlB`, `Vrf_srlC` | setup, TC-8.x | `config vrf del` of the VRFs that the test created only | `ip -br link show type vrf` and the S1 VR count equal the baseline |
| P1, P2: `Vlan1000` membership (with the recorded tagging mode), addresses, VRF binding, admin state | setup, TC-3.2, TC-3.3, TC-8.x | remove the addresses, unbind, `config vlan member add [-u] 1000 <port>`, `config interface startup` if it was up | `show vlan brief` and `show ip interfaces` equal the snapshot; port oper up |
| PTF addresses | setup | remove from eth(P1), eth(P2) | `ip addr` on the PTF |
| FRR `router bgp <asn> vrf Vrf_srl*` | bgpcfgd, note 1 | `vtysh -c "configure terminal" -c "no router bgp <asn> vrf <vrf>"` for each test VRF that had no BGP instance at setup | `show running-config` has no such block |
| FRR `route-map STATIC_ROUTE_FILTER` (every sequence and every line in it) and every `redistribute static ...` line of every BGP instance and address family | bgpcfgd (B-1 deletes the whole map, [L281](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L281)) | Snapshot at setup: the complete `route-map STATIC_ROUTE_FILTER` blocks and the `redistribute static` lines from `show running-config`, or their absence. After each case and at module teardown: if the map existed, remove it and add all its blocks again exactly; if it did not exist, remove it when present; add or remove `redistribute static` lines until they equal the snapshot | the route-map blocks and the `redistribute static` lines in `show running-config` equal the snapshot text, including absence |
| `DEVICE_METADATA\|localhost` `docker_routing_config_mode` and `frr_mgmt_framework_config`, `golden_config_db.json` and its origin file (only with the [sonic-mgmt PR 26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) fixture) | section 9 | snapshots taken before the fixture is requested; the fixture restores at session finish; this plan does not write them (see [section 9](#9-frrcfgd-mode)) | a `trylast` session-finish check: value and presence of both fields, and hash and presence of the files, equal the snapshots |
| bgp service restarts | TC-9.2, TC-9.3 (frrcfgd mode), TC-10.1 (bgpcfgd mode) | `restart_service_with_startlimit_guard()` ([dut_utils.py L170](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L170)); a run is in one mode, so at most 2 explicit restarts per module (TC-9.2 and TC-9.3, or TC-10.1), below `StartLimitBurst=3` in `StartLimitIntervalSec=1200` ([bgp.service.j2 L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/bgp.service.j2#L13-L14)) | `systemctl is-active bgp` |

Ownership: the preflight records the existing `STATIC_ROUTE` keys, VRFs, BGP VRF instances, and the route-map and redistribution snapshot above. The teardown deletes only what the test created, also after a partial setup. Every delete of the last test route of a VRF removes the shared route map (B-1) until the restore adds it again, which would withdraw the BGP advertisements of static routes that the test does not own. So the module skips when CONFIG_DB has `STATIC_ROUTE` rows that the test does not own; TC-7.3 has stricter conditions.

Fixture order: `vrfsr_restore` (module, requested first, torn down last: snapshots, backup, final compare), `vrfsr_setup` (module: base configuration), `vrfsr_case` (function: per-case rows, port states and FRR lines). No swss daemon is restarted alone.

## Related DUT CLI Commands

| Command | Use |
| ------- | --- |
| `config route add prefix [vrf <vrf>] <prefix> nexthop [vrf <vrf>] <gw>\|dev <ifname>\|<gw> dev <ifname>` | Add a route or a next hop |
| `config route del prefix [vrf <vrf>] <prefix> [nexthop [vrf <vrf>] ...]` | Delete a next hop or the route |
| `show ip route vrf <vrf>`, `show ipv6 route vrf <vrf>` | FRR RIB of a VRF |
| `config vrf add/del <vrf>`, `config interface vrf bind/unbind <ifname> [<vrf>]` | VRF lifecycle |
| `config apply-patch <file>` | GCU |
| `vtysh -c "show running-config"`, `vtysh -c "show ip bgp vrf <vrf> <prefix>"` | FRR configuration and BGP redistribution |

## Test Cases

Unless a case says otherwise: bgpcfgd mode, IPv4 and IPv6 (parametrized), on all testbeds of the [Topology Applicability Matrix](#topology-applicability-matrix). "S2-S7" means the standard checks with the values of the case. Each case lists what makes it fail.

### 1. Key Shapes and Rendering

#### TC-1.1 Route in a VRF with a next hop in the same VRF

1. Write `Vrf_srlB|198.51.100.0/24` with `nexthop` `10.212.2.3`, `ifname` P2 (R5, no `nexthop-vrf`).
2. Run S2 to S6.

Expected:

- S2: inside `vrf Vrf_srlB`: ` ip route 198.51.100.0/24 10.212.2.3 <P2> tag 1` (no `nexthop-vrf`).
- S5: `ROUTE_TABLE:Vrf_srlB:198.51.100.0/24` with `nexthop` `10.212.2.3`, `ifname` P2.
- S6: route entry in VR(`Vrf_srlB`) only, next hop IP `10.212.2.3`, RIF of P2.
- Fails when: the route is in the default VR or in no VR, or the key has no VRF part.

#### TC-1.2 Same prefix in three routing tables

1. Write R1 (`Vrf_srlA`, next hop in `Vrf_srlB`), R5 (`Vrf_srlB`) and `default|198.51.100.0/24` with next hop `<N1_v4>` on `<PC1>`.
2. Delete R5.

Expected:

- Step 1: three FRR lines in three places, three APPL_DB keys (`Vrf_srlA:`, `Vrf_srlB:`, none), and three ASIC route entries with the same `dest` and three different `vr` values with their own next hops (S6 for each).
- Step 2: only the `Vrf_srlB` entries are gone; the other two are unchanged (same next hop attributes).
- Fails when: one VRF overwrites another, or a delete removes the route of another VRF.

#### TC-1.3 `default|<prefix>` and `<prefix>` keys

Parametrized over the two key shapes, one at a time: `default|192.0.2.0/24` or `192.0.2.0/24`, next hop `<N1_v4>` on `<PC1>`, no `nexthop-vrf`.

Expected for both: S2 top-level `ip route 192.0.2.0/24 <N1_v4> <PC1> tag 1` without leading space; S5 `ROUTE_TABLE:192.0.2.0/24`; S6 in VR(default). Fails when: a key shape is ignored or lands in another VRF.

#### TC-1.4 Host routes in a VRF

1. Write `Vrf_srlA|198.51.100.7/32` and `Vrf_srlA|2001:db8:21::7/128`, next hop in `Vrf_srlB` as R1.

Expected: S5 keys `ROUTE_TABLE:Vrf_srlA:198.51.100.7` and `ROUTE_TABLE:Vrf_srlA:2001:db8:21::7` (no mask); no key with `/32` or `/128`; S6 `dest` `198.51.100.7/32` and `2001:db8:21::7/128` in VR(`Vrf_srlA`). Fails when: the key format changes (consumers of `ROUTE_TABLE` would miss the route).

#### TC-1.5 Both default key shapes written for one prefix (bypassing YANG)

Records B-6. Runs on all branches (the rows are written with `sonic-db-cli`).

1. Write `192.0.2.0/24` with next hop `<N1_v4>` on `<PC1>`; then `default|192.0.2.0/24` with next hop `<N2_v4>` on `<PC2>`.
2. Delete `default|192.0.2.0/24`.

Expected (current code, derived): step 1 ends with only the `<N2_v4>` next hop in FRR, APPL_DB and ASIC_DB (the second SET replaces the first). Step 2 removes the route from FRR, APPL_DB and ASIC_DB although `STATIC_ROUTE|192.0.2.0/24` is still in CONFIG_DB. Fails when the behavior changes; then B-6 and this case must be updated together.

### 2. Route Leaking

#### TC-2.1 VRF to VRF

1. Write R1.
2. S2 to S7, with traffic from eth(P1).
3. Send the same packets from a PTF port of `<PC2>` (default VRF).

Expected:

- S2: inside `vrf Vrf_srlA`: ` ip route 198.51.100.0/24 10.212.2.2 <P2> tag 1 nexthop-vrf Vrf_srlB` (IPv6: ` ipv6 route 2001:db8:21::/64 fc00:212:2::2 <P2> tag 1 nexthop-vrf Vrf_srlB`).
- S3: next hop `interfaceName` P2 with `vrf` `Vrf_srlB`.
- S4: `ip route show vrf Vrf_srlA 198.51.100.0/24` has `via 10.212.2.2 dev <P2>`.
- S5: `ROUTE_TABLE:Vrf_srlA:198.51.100.0/24` with `nexthop` `10.212.2.2`, `ifname` P2.
- S6: route entry in VR(`Vrf_srlA`); next hop RIF in VR(`Vrf_srlB`); no entry for the prefix in VR(`Vrf_srlB`) or VR(default).
- Step 2: every packet on eth(P2). Step 3: no packet on eth(P2) (the default VRF has no leak).
- Fails when: the leak is not programmed, the next hop is created in the route VR, or the default VRF also forwards to P2.

#### TC-2.2 VRF to default

1. Write R2. S2 to S7 with traffic from eth(P1), expected on the PTF ports of `<PC1>`.

Expected: S2 ` ip route 203.0.113.0/24 <N1_v4> <PC1> tag 1 nexthop-vrf default` in `vrf Vrf_srlA`; S5 `ifname` `<PC1>`; S6 next hop RIF of `<PC1>` in VR(default). The existing BGP neighbor of N1 is reused; its neighbor entry is not changed. Fails when: the route resolves in `Vrf_srlA` (no route) or the packets leave on P1.

#### TC-2.3 Default to VRF

1. Write R3. S2 to S7 with traffic from a PTF port of `<PC2>`, expected on eth(P1).

Expected: S2 top-level `ip route 192.0.2.0/24 10.212.1.2 <P1> tag 1 nexthop-vrf Vrf_srlA` without leading space; S5 `ROUTE_TABLE:192.0.2.0/24`; S6 route in VR(default), next hop RIF of P1 in VR(`Vrf_srlA`). Fails when: the route is installed in `Vrf_srlA` instead, or not at all.

#### TC-2.4 Recursive next hop in the next-hop VRF

1. Write `Vrf_srlA|203.0.113.0/24` with `nexthop` `<N1_v4>` and `nexthop-vrf` `default`, without `ifname`.
2. Pick a BGP-learned prefix of the default VRF other than the default route (`show ip route bgp json`); write `Vrf_srlA|198.51.100.0/24` with `nexthop` = its first host address, `nexthop-vrf` `default`.

Expected:

- Step 1: S3 resolves to `<N1_v4>` on `<PC1>`; S5 `ifname` `<PC1>`; traffic from eth(P1) on the PTF ports of `<PC1>`.
- Step 2: S3 shows the recursive next hop resolved through the BGP route; S5 lists the resolved T1 next hops of that BGP route; S6 points to the next hop or next-hop group of those T1 next hops in VR(default); traffic from eth(P1) arrives on the PTF ports of those T1 links.
- Fails when: next-hop tracking does not resolve in the next-hop VRF.

#### TC-2.5 Interface-only next hop in another VRF

1. Write `Vrf_srlA|198.51.100.0/24` with `ifname` P2 and `nexthop-vrf` `Vrf_srlB`, no `nexthop`.
2. Send one packet to `198.51.100.10` from eth(P1).

Expected:

- S2: ` ip route 198.51.100.0/24 <P2> tag 1 nexthop-vrf Vrf_srlB`.
- S5: `nexthop` `0.0.0.0` (IPv6 `::`), `ifname` P2.
- S6: `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` = the RIF OID of P2 (in VR(`Vrf_srlB`)).
- Step 2: an ARP request (IPv6: neighbor solicitation) for `198.51.100.10` (`2001:db8:21::10`) is received on eth(P2) within 5 s (a choice of this plan).
- Fails when: RouteOrch drops the "vrf leaked route" ([routeorch.cpp L1190-L1199](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1190-L1199)) or points it to a RIF of the wrong VR.

#### TC-2.6 Next hop in another VRF without `nexthop-vrf`

1. Write `Vrf_srlA|198.51.100.0/24` with `nexthop` `10.212.2.2` and `ifname` P2, without `nexthop-vrf`.
2. Add `nexthop-vrf` `Vrf_srlB` to the same row (`hset`).

Expected:

- Step 1: S2 has the line without `nexthop-vrf`; S3 shows the route not installed (P2 is not in `Vrf_srlA`); no S5 key and no S6 entry; traffic from eth(P1) is not forwarded. No ERR from orchagent.
- Step 2: the route is installed as in TC-2.1 (bgpcfgd deletes the old line and adds the new one, [L215-L239](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L215-L239)).
- Fails when: a next hop in another VRF is used without `nexthop-vrf`, or the update is not applied.

### 3. Multiple Next Hops, Distance, Blackhole, Update and Delete

#### TC-3.1 ECMP with next hops in two VRFs

1. Write `Vrf_srlA|198.51.100.0/24` with `nexthop` `10.212.2.2,<N1_v4>`, `ifname` `<P2>,<PC1>`, `nexthop-vrf` `Vrf_srlB,default`.
2. S2 to S7 with 1000 flows from eth(P1).
3. Rewrite the row with only the first hop (all lists with one entry).

Expected:

- S2: two lines, one with `nexthop-vrf Vrf_srlB` and one with `nexthop-vrf default`.
- S5: two (`nexthop`, `ifname`) pairs. S6: a `NEXT_HOP_GROUP` with two members; one member next hop has a RIF in VR(`Vrf_srlB`), the other in VR(default).
- Step 2: each of eth(P2) and the PTF ports of `<PC1>` gets at least 10% of the flows; no flow is lost.
- Step 3: one next hop; the group member of `<N1_v4>` is removed; all flows on eth(P2).
- Fails when: one VRF's hop is dropped from the group, or the group is built in one VR.

#### TC-3.2 Per-next-hop distance (backup path)

1. Write `Vrf_srlA|198.51.100.0/24` with `nexthop` `10.212.2.2,<N1_v4>`, `ifname` `<P2>,<PC1>`, `nexthop-vrf` `Vrf_srlB,default`, `distance` `10,20`.
2. `config interface shutdown <P2>`.
3. `config interface startup <P2>`.

Expected:

- Step 1: S2 lines end with `tag 1 10 nexthop-vrf Vrf_srlB` and `tag 1 20 nexthop-vrf default`; S3 shows the distance 10 route selected and installed; S5 and S6 have only `10.212.2.2`; traffic on eth(P2).
- Step 2: S3 selects the distance 20 route; S5 and S6 move to `<N1_v4>` on `<PC1>` in VR(default); traffic on the PTF ports of `<PC1>`.
- Step 3: back to step 1.
- Fails when: the distances are ignored (ECMP of both hops), or the backup is not used.

#### TC-3.3 Blackhole backup next hop (HLD example 2 shape)

1. Write `Vrf_srlA|198.51.100.0/24` with `nexthop` `10.212.2.2,` (empty second entry), `ifname` `<P2>,`, `nexthop-vrf` `Vrf_srlB,`, `distance` `10,40`, `blackhole` `false,true`.
2. Shut down P2; then start it up.

Expected: step 1 as TC-2.1 plus the S2 line ` ip route 198.51.100.0/24 blackhole tag 1 40`; with P2 down, S5 `blackhole` `true`, S6 `SAI_PACKET_ACTION_DROP` in VR(`Vrf_srlA`), and traffic from eth(P1) is not forwarded (in particular not to the default route of the default VRF); after startup, back to step 1. Fails when: the blackhole hop is lost or installed in the wrong VR.

#### TC-3.4 Blackhole-only route in a VRF

1. Write R4 and, in the same row, `nexthop-vrf` `Vrf_srlB` (bgpcfgd ignores `nexthop-vrf` of a blackhole hop, [L296-L297](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L296-L297)).

Expected: S2 ` ip route 198.18.0.0/24 blackhole tag 1 20` in `vrf Vrf_srlA`, without `nexthop-vrf`; S3 next hop `blackhole` true; S4 `blackhole 198.18.0.0/24`; S5 `blackhole` `true`; S6 `SAI_PACKET_ACTION_DROP` in VR(`Vrf_srlA`), no entry in VR(`Vrf_srlB`) or VR(default); S7 not forwarded. Fails when: the blackhole is installed in the default VR or traffic leaves the DUT.

#### TC-3.5 In-place update of the next-hop VRF

1. Write R1 and start a continuous send from eth(P1) (100 packets per second, a choice of this plan).
2. `hmset` the row to `nexthop` `<N1_v4>`, `ifname` `<PC1>`, `nexthop-vrf` `default` (one command).

Expected: after step 2, S2 has only the new line (bgpcfgd sends the `no` line first, [L236-L237](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L236-L237)); S5 and S6 show only `<N1_v4>` in VR(default); within 30 s all packets arrive on the PTF ports of `<PC1>` and none on eth(P2). The loss during the change is recorded, not asserted (Q5). Fails when: the old next hop stays (stale FRR line, ASIC next hop or traffic on eth(P2)).

#### TC-3.6 Route delete

1. Write R1, R2, R3, R4 and R5. Delete R1.

Expected: R1 is gone from S2 to S6 and traffic from eth(P1) to R1 is not forwarded; R2 to R5 keep their S5 and S6 state. Then delete the others: no test prefix remains in FRR, the kernel tables of the three VRFs, APPL_DB or ASIC_DB. Fails when: a stale entry remains, or a delete removes another route.

### 4. CLI

#### TC-4.1 Add a leaked route with the CLI

1. `config route add prefix vrf Vrf_srlA 198.51.100.0/24 nexthop vrf Vrf_srlB 10.212.2.2 dev <P2>`.
2. `show ip route vrf Vrf_srlA`.

Expected: exit 0; CONFIG_DB `STATIC_ROUTE|Vrf_srlA|198.51.100.0/24` = `{nexthop: 10.212.2.2, ifname: <P2>, nexthop-vrf: Vrf_srlB, distance: 0, blackhole: false}`; S2 to S7 as TC-2.1; the show output has the route with the next hop through P2. Fails when: the CLI writes another key or field set.

#### TC-4.2 Next hop in the route VRF (no `nexthop vrf`)

1. `config route add prefix vrf Vrf_srlA 198.51.100.0/24 nexthop 10.212.1.2 dev <P1>`.

Expected: CONFIG_DB `nexthop-vrf` = `Vrf_srlA` (the route VRF, [main.py L9041-L9046](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9041-L9046)); S2 line has no `nexthop-vrf` (FRR hides it when it equals the route VRF); S6 next hop RIF of P1 in VR(`Vrf_srlA`). Fails when: the route is treated as leaked.

#### TC-4.3 Second next hop, duplicate, and per-hop delete

1. `config route add prefix vrf Vrf_srlA 198.51.100.0/24 nexthop vrf Vrf_srlB 10.212.2.2 dev <P2>`, then the same with `10.212.2.3`.
2. Repeat the `10.212.2.3` command.
3. `config route del prefix vrf Vrf_srlA 198.51.100.0/24 nexthop vrf Vrf_srlB 10.212.2.3 dev <P2>`; then the same for `10.212.2.2`.
4. 202605 and 202511 only: delete the remaining `10.212.2.3` entry with the step 3 command.

Expected:

- Step 1: lists `10.212.2.2,10.212.2.3`, `<P2>,<P2>`, `Vrf_srlB,Vrf_srlB`, `0,0`, `false,false`; S5 and S6 have two next hops in VR(`Vrf_srlB`).
- Step 2: master and 202611: exit 2, `Nexthop ('10.212.2.3', 'Vrf_srlB', '<P2>') already exists for route Vrf_srlA|198.51.100.0/24`, CONFIG_DB unchanged. 202605 and 202511: exit 0 and a third, duplicate entry (no duplicate check, [main.py L7972-L7988](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L7972-L7988)); FRR still has two lines.
- Step 3: master and 202611: the first command leaves one entry; the second deletes the key (`nexthop` and `ifname` empty, [main.py L9188-L9191](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9188-L9191)); S2 to S6 empty. 202605 and 202511: each command deletes only the first matching entry ([main.py L8046-L8073](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L8046-L8073)), so one `10.212.2.3` entry remains: lists `10.212.2.3`, `<P2>`, `Vrf_srlB`, `0`, `false`; S5 and S6 have one next hop `10.212.2.3`.
- Step 4 (202605, 202511): the key is deleted; S2 to S6 empty.
- Fails when: the lists get out of step (index mix-up between hops).

#### TC-4.4 CLI negative input

| Command | Expected (exit 2, CONFIG_DB unchanged) |
| ------- | -------------------------------------- |
| `config route add prefix vrf Vrf_srlC 198.51.100.0/24 nexthop 10.212.2.2` (no `Vrf_srlC`) | `VRF Vrf_srlC does not exist!` |
| `config route add prefix vrf Vrf_srlA 198.51.100.0/24 nexthop vrf Vrf_srlC 10.212.2.2` | `Nexthop VRF Vrf_srlC does not exist!` |
| `config route add prefix vrf Vrf_srlA 198.51.100.1/24 nexthop vrf Vrf_srlB 10.212.2.2` (host bits) | `ip address is not valid.` |
| `config route del prefix vrf Vrf_srlA 198.51.100.0/24 nexthop vrf Vrf_srlB 10.212.2.9` (route exists, hop does not) | `Not found ('10.212.2.9', 'Vrf_srlB', '') in Vrf_srlA\|198.51.100.0/24` |
| `config route del prefix vrf Vrf_srlB 203.0.113.0/24` (no such route) | `Route Vrf_srlB\|203.0.113.0/24 doesn't exist` |

Source: [main.py L1621-L1707](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1621-L1707) and [L9117-L9199](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9117-L9199). Same code on all four branches ([cli_sroute_to_config](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L1442-L1528) on 202605 is identical). Assert only the quoted tokens. Fails when: an invalid command writes CONFIG_DB.

#### TC-4.5 `nexthop vrf default` with the CLI

Own test case, because it is expected to fail on current images (B-2, R-06).

1. Record whether CONFIG_DB has a `VRF|default` row. Skip the case if it has one (then the CLI check passes for another reason).
2. `config route add prefix vrf Vrf_srlA 203.0.113.0/24 nexthop vrf default <N1_v4> dev <PC1>`.

Expected (YANG allows `default` in `nexthop-vrf` ([YANG L71-L78](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L71-L78)) and HLD example 1 uses it): exit 0 and the row of TC-2.2 with `nexthop-vrf` `default`. Current code: exit 2, `Nexthop VRF default does not exist!`. This case gets its own `xfail` with the B-2 issue URL when that issue exists; nothing else is checked in it.

### 5. YANG and GCU

#### TC-5.1 GCU add, replace and remove of leaked routes

1. `config apply-patch` with `add` of `/STATIC_ROUTE/Vrf_srlA|198.51.100.0~124` (R1 values) and `/STATIC_ROUTE/default|192.0.2.0~124` (R3 values).
2. `replace` `/STATIC_ROUTE/Vrf_srlA|198.51.100.0~124/nexthop-vrf` with `default`, and `nexthop`/`ifname` with `<N1_v4>`/`<PC1>` in the same patch.
3. `remove` both keys; if they are the only `STATIC_ROUTE` rows, remove `/STATIC_ROUTE` (as [tests/generic_config_updater/test_static_route.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/generic_config_updater/test_static_route.py#L124-L139) does).

Expected: each patch succeeds; after step 1 S2 to S6 as TC-2.1 and TC-2.3; after step 2 as TC-2.2; after step 3 nothing. On 202605 and 202511 step 1 needs the `default|` key (the `<prefix>` list has no `nexthop-vrf` there), which this case already uses. Fails when: GCU rejects a valid leak, or the daemons do not follow a GCU change.

#### TC-5.2 YANG validation table

Each row is one parametrized GCU `add` of one new key. "Reject" means: `config apply-patch` exits non-zero, CONFIG_DB, FRR and APPL_DB are unchanged. On master and 202611 the error contains the quoted `error-message`; on 202605 and 202511 only the failure is asserted.

| Row | Patch value (key `Vrf_srlA\|198.51.100.0/24` unless stated) | master, 202611 | 202605, 202511 | Source |
| --- | ----------------------------------------------------------- | -------------- | -------------- | ------ |
| a | `nexthop` `10.212.2.2,10.212.1.2`, `ifname` `<P2>,<P1>`, `nexthop-vrf` `Vrf_srlB,` (empty = route VRF) | accept; S5 two hops in two VRFs | reject (pattern has no empty entry) | [YANG L71-L78](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L71-L78), [202605 L113-L119](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/src/sonic-yang-models/yang-models/sonic-static-route.yang#L113-L119) |
| b | two `nexthop`, one `nexthop-vrf` | reject, `nexthop-vrf must have one comma-separated entry per nexthop.` | accept (then bgpcfgd as TC-6.3) | [YANG L204-L209](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L204-L209) |
| c | two `nexthop`, `distance` `10` | reject, `distance must have one comma-separated entry per nexthop.` | accept | [YANG L210-L215](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L210-L215) |
| d | key `default\|192.0.2.0/24` while `192.0.2.0/24` exists | reject, `This prefix is configured twice` | accept | [YANG L228-L232](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L228-L232) |
| e | `ifname` `Vrf_srlB` (a VRF device), no `nexthop` | reject (pattern) | accept; no S6 entry (RouteOrch never programs an interface next hop named `Vrf...`, [routeorch.cpp L1171-L1175](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1171-L1175)) | [YANG L35-L61](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L35-L61) |
| f | `nexthop-vrf` `vrf_srlB` (not `Vrf...`, `default` or `mgmt`) | reject | reject | YANG `static-route-vrf-list` |
| g | `distance` `256` | reject | reject | [YANG L63-L69](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L63-L69) |
| h | `tag` `100` | accept; bgpcfgd ignores it (S2 still `tag 1`) | reject (no `tag` leaf) | [YANG L291-L295](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L291-L295) |
| i | key `192.0.2.0/24` (no VRF) with `nexthop-vrf` `Vrf_srlA` | accept; S2 as TC-2.3 | reject (no leaf in `STATIC_ROUTE_TEMPLATE_LIST`) | [YANG L175-L179](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L175-L179) |
| j | key `Vrf_srlLongName01\|198.51.100.0/24` (17 characters) | accept (B-4); bgpcfgd logs `Invalid VRF in static route key` and FRR is unchanged | accept; bgpcfgd pushes it to FRR (no check) | [YANG L233-L247](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L233-L247) |
| k | key `Vrf_srlC\|...` while no `VRF\|Vrf_srlC` exists | accept (no reference to `VRF`); TC-8.1 covers the result | accept | note 3 |

Fails when: a branch accepts what its model rejects, or the reverse. On 202605 and 202511, rows a, h and i reject valid configurations of the master model; the case records this per branch, it does not mark it.

### 6. bgpcfgd Input Validation

These rows are written with `sonic-db-cli`, which bypasses YANG. After each row: bgpcfgd still runs with the same PID (`docker exec bgp supervisorctl status bgpcfgd`), and a valid route written afterwards (R1) is installed within 30 s. The expected log lines are matched as `.*bgpcfgd.*<text>.*` at the given level.

#### TC-6.1 Invalid key components (master and 202611)

Skipped on 202605 and 202511, which do not have [sonic-buildimage PR 29228](https://github.com/sonic-net/sonic-buildimage/pull/29228).

| Key | Expected ERR line | FRR |
| --- | ----------------- | --- |
| `Vrf_srlA\|not-a-prefix` | `Invalid prefix in static route key` | unchanged |
| `Vrf_srlLongName01\|198.51.100.0/24` (17 characters) | `Invalid VRF in static route key` | unchanged |
| `Vrf srl\|198.51.100.0/24` (space) | `Invalid VRF in static route key` | unchanged |

Source: [split_key L169-L213](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L169-L213). Fails when: an invalid key reaches FRR or stops bgpcfgd.

#### TC-6.2 Invalid next-hop identifiers keep the last good state (master and 202611)

1. Write R1. Then `hmset` the same key with `nexthop-vrf` `Vrf srl` (space); then with `ifname` `Ethernet0 x`.

Expected: ERR `Invalid VRF name for nexthop` and `Invalid interface name for nexthop`; S2 to S6 still show R1 unchanged ([L65-L70](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L65-L70), [L301-L310](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L301-L310)). Skipped on 202605 and 202511. Fails when: the route is removed or an unsafe string is sent to vtysh.

#### TC-6.3 Lists of different lengths (all branches)

1. Write R1. Then `hmset` the key with `nexthop` `10.212.2.2,10.212.2.3` and `nexthop-vrf` `Vrf_srlB` (one entry).
2. Write a valid row for the same key: `nexthop` `10.212.2.2,10.212.2.3`, `ifname` `<P2>,<P2>`, `nexthop-vrf` `Vrf_srlB,Vrf_srlB`.

Expected: step 1: ERR `Lists of next-hop attribute have different sizes` and CRIT `Got an exception`; S2 to S6 still show R1 (bgpcfgd keeps the last next hops, note 4). Step 2: two next hops installed (the queued row is replaced, [manager.py L41-L50](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/manager.py#L41-L50)). Fails when: the route is removed in step 1 or the valid row is not applied in step 2. frrcfgd behaves differently (TC-9.4).

#### TC-6.4 One hop without gateway and interface

1. Write `Vrf_srlA|198.51.100.0/24` with `nexthop` `10.212.2.2,0.0.0.0`, `ifname` `<P2>,`, `nexthop-vrf` `Vrf_srlB,Vrf_srlB`.

Expected: ERR `Mandatory attribute not found for nexthop`; the first hop is installed (S2 to S6 as TC-2.1). Fails when: the whole route is dropped.

### 7. BGP Redistribution of VRF Static Routes

`t0`: the default VRF advertises to the T1 neighbors; the test VRFs have no BGP neighbor, so the checks read the BGP table of the VRF.

#### TC-7.1 First and last static route of a VRF

1. Record the BGP instances of the DUT. Write R1 (first route of `Vrf_srlA`).
2. `vtysh -c "show ip bgp vrf Vrf_srlA 198.51.100.0/24"`.
3. Delete R1 (last route of `Vrf_srlA`).

Expected:

- Step 1: `show running-config` has `route-map STATIC_ROUTE_FILTER permit 10` with `match tag 1`, and `router bgp <asn> vrf Vrf_srlA` with `redistribute static route-map STATIC_ROUTE_FILTER` under `address-family ipv4 unicast` and `ipv6 unicast`.
- Step 2: the prefix is in the BGP table of `Vrf_srlA`, sourced from `0.0.0.0` (redistributed).
- Step 3: the `redistribute static` lines of `Vrf_srlA` are gone; the prefix is gone from the BGP table; the `router bgp <asn> vrf Vrf_srlA` block stays (note 1; the restore removes it).
- Fails when: VRF static routes are not redistributed, or the redistribution stays after the last delete.

#### TC-7.2 `advertise` `false`

1. Write R1 with `advertise` `false`. 2. `hset` `advertise` `true`.

Expected: step 1: the S2 line is ` ip route 198.51.100.0/24 10.212.2.2 <P2> tag 2 nexthop-vrf Vrf_srlB` (FRR prints the tag before `nexthop-vrf`, [static_vty.c L1740-L1748, L1780-L1782](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/staticd/static_vty.c#L1740-L1782)); S3 to S6 installed; the prefix is not in `show ip bgp vrf Vrf_srlA`. Step 2: that line is replaced by ` ip route 198.51.100.0/24 10.212.2.2 <P2> tag 1 nexthop-vrf Vrf_srlB` and the prefix is in the BGP table. Fails when: `advertise` has no effect.

#### TC-7.3 Deleting the last route of one VRF keeps the other VRFs advertised

Own test case, because it is expected to fail on current images (B-1, R-06). Reproducing B-1 removes the shared route map, which withdraws every static route that the DUT redistributes. So this case runs only on an isolated DUT; it is skipped unless all of these hold at setup: CONFIG_DB has no `STATIC_ROUTE` row that the test does not own, no BGP instance has a `redistribute static` line, `route-map STATIC_ROUTE_FILTER` is absent, and the test server reaches the DUT through the management interface `eth0` (not through a route that the DUT advertises, so a withdrawal cannot cut access).

1. Write R3 (default VRF) and wait until `show ip bgp neighbors <N1_v4> advertised-routes` has `192.0.2.0/24` (as `check_route_redistribution()`, [test_static_route.py L170](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/route/test_static_route.py#L170)).
2. Write R1, then delete R1 (the last route of `Vrf_srlA`).
3. Wait 60 s (a choice of this plan; it covers the FRR route-map update delay) and check step 1 again.

Expected: `192.0.2.0/24` is still advertised to N1, and `route-map STATIC_ROUTE_FILTER` is still in the running configuration. Current code (derived): the delete of R1 sends `no route-map STATIC_ROUTE_FILTER`, FRR re-evaluates the redistribution with a missing route map and withdraws `192.0.2.0/24`. This case gets its own `xfail` with the B-1 issue URL when that issue exists. The function teardown deletes R3 and restores the route map and redistribution configuration to the setup snapshot (absent).

### 8. VRF and Interface Lifecycle

#### TC-8.1 Route before its VRF

1. Write R6 while `Vrf_srlC` does not exist.
2. `config vrf add Vrf_srlC`.
3. `config vrf del Vrf_srlC`.

Expected:

- Step 1: S2 has the `vrf Vrf_srlC` block with ` ip route 203.0.113.0/24 <N1_v4> <PC1> tag 1 nexthop-vrf default` (note 3); no kernel route, no S5 key, no S6 entry; no ERR.
- Step 2: within 30 s, S5 `ROUTE_TABLE:Vrf_srlC:203.0.113.0/24` and S6 a route entry in the new VR(`Vrf_srlC`) with the next hop of `<PC1>` in VR(default). The VRF has no interface.
- Step 3: S5 and S6 entries removed; VR(`Vrf_srlC`) removed (VR count back to the step 1 value); the `STATIC_ROUTE` row and the FRR lines stay.
- Fails when: the route is not installed when the VRF appears, or the VRF cannot be removed (`VRF_OBJECT_TABLE|Vrf_srlC` stays in STATE_DB).

#### TC-8.2 Delete the next-hop VRF while routes leak into it

1. Write R1 (`Vrf_srlA` to `Vrf_srlB`) and R5 (in `Vrf_srlB`).
2. `config vrf del Vrf_srlB`.
3. `config vrf add Vrf_srlB`, `config interface vrf bind <P2> Vrf_srlB`, add the P2 addresses again, ping the PTF.

Expected:

- Step 2: the CLI prints `VRF Vrf_srlB deleted and all associated IP addresses removed.`; within 30 s R1 and R5 are gone from S5 and S6, VR(`Vrf_srlB`) is gone, `STATE_DB VRF_OBJECT_TABLE|Vrf_srlB` is gone, and `ip link show Vrf_srlB` fails. The two `STATIC_ROUTE` rows and their FRR lines stay (note 7). No ERR from orchagent or syncd. `route_check.py` exits 0 within 60 s (a choice of this plan).
- Step 3: R1 and R5 are installed again with the new VR(`Vrf_srlB`) (S5, S6, S7) without any change to `STATIC_ROUTE` (HLD L94).
- Fails when: a leaked route keeps a next hop whose RIF is gone, the VRF is stuck in VRFOrch, or the routes do not come back.

#### TC-8.3 Delete the route VRF while the default VRF leaks into it

1. Write R3 (default to `Vrf_srlA`), R1, R2 and R4.
2. `config vrf del Vrf_srlA`; then recreate it as in TC-8.2 step 3 with P1.

Expected: after the delete, R3 is gone from VR(default) in S5 and S6, R1, R2 and R4 are gone from S5 and S6, VR(`Vrf_srlA`) is removed (VRFOrch waits until no route references it, [vrforch.cpp L243-L244](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/vrforch.cpp#L243-L244)); after the re-create, all four are installed again. Fails when: R3 stays in the default VR pointing to a removed RIF, or the VRF delete never completes.

#### TC-8.4 Next-hop interface rebound to another VRF

1. Write R1. 2. `config interface vrf unbind <P2>`, add the P2 addresses (default VRF). 3. Bind P2 to `Vrf_srlB` again and add the addresses.

Expected: step 2: R1 is not installed (S3 inactive, no S5, no S6; traffic from eth(P1) not forwarded), the row and FRR line stay. Step 3: R1 installed again. Fails when: R1 follows P2 into the default VRF (a next hop used in the wrong VRF).

### 9. frrcfgd Mode

Runs only when the DUT runs frrcfgd (`frr_mgmt_framework_config` `true`). Until [sonic-mgmt PR 26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) (open) merges, the section runs only on a DUT that is natively in frrcfgd mode, and does not switch modes. Otherwise it is skipped. The S5 to S7 expectations are the same as in bgpcfgd mode.

When the section uses the `frr_config_mode` fixture of that PR, the fixture runs `config save -y` before it backs up `config_db.json`, writes `docker_routing_config_mode` and `frr_mgmt_framework_config` into `config_db.json`, `golden_config_db.json` and the golden origin file, and restores them only at session finish ([frr_config_mode_migrator.py L105-L108](https://github.com/bhouse-nexthop/sonic-mgmt/blob/afc3033ba9f9aa6d87dd0a40962b14a9701f5995/tests/common/helpers/frr/frr_config_mode_migrator.py#L105-L108), [L122-L175](https://github.com/bhouse-nexthop/sonic-mgmt/blob/afc3033ba9f9aa6d87dd0a40962b14a9701f5995/tests/common/helpers/frr/frr_config_mode_migrator.py#L122-L175), [frr_config_mode.py L633-L634](https://github.com/bhouse-nexthop/sonic-mgmt/blob/afc3033ba9f9aa6d87dd0a40962b14a9701f5995/tests/common/fixtures/frr_config_mode.py#L633-L634), at the PR head `afc3033b`). So:

- `vrfsr_restore` is requested before `frr_config_mode` and takes its snapshots first: the running CONFIG_DB, `/etc/sonic/config_db.json`, `/etc/sonic/golden_config_db.json` and the golden origin file (content hash and presence of each), and the value and presence of both mode fields in `DEVICE_METADATA|localhost`.
- The module teardown restores only the objects of this plan (rows, VRFs, ports, FRR lines) and does not write the mode fields or the files that the fixture owns, so it does not undo or race the fixture's session restore.
- A `pytest_sessionfinish` hook with `trylast=True` (so that it runs after the fixture's restore) compares the three files and both mode fields (value and presence) with the snapshots and fails the session on a difference.

#### TC-9.1 Rendering

1. Write R1, R2, R3, R4 and `Vrf_srlB|198.51.100.0/24` (R5) with `tag` `100`.

Expected: S2 lines as in sections 1 to 3 but without `tag 1`; R5 has ` tag 100`; no `route-map STATIC_ROUTE_FILTER` and no `redistribute static` is added; S3 to S7 as TC-1.1, TC-2.1, TC-2.2, TC-2.3 and TC-3.4. Fails when: frrcfgd renders a VRF route in the default VRF or drops `nexthop-vrf`.

#### TC-9.2 Startup rendering after a bgp restart

1. Write R1, R2, R3, R4; restart bgp.

Expected: `/etc/frr/frr.conf` in the bgp container has the `vrf Vrf_srlA` block with the R1, R2 and R4 lines and the top-level R3 line, as rendered by `staticd.db.conf.j2` ([L126-L150](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/staticd/staticd.db.conf.j2#L126-L150)); after the restart S2 to S7 as before. Fails when: a VRF route is lost at FRR start.

#### TC-9.3 Multi-hop route with `advertise` survives a bgp restart

Own test case (B-3, R-06), with its own bgp restart.

1. Unmarked setup fixture of the case: write `Vrf_srlA|198.51.101.0/24` with `nexthop` `10.212.2.2,<N1_v4>`, `ifname` `<P2>,<PC1>`, `nexthop-vrf` `Vrf_srlB,default`, `advertise` `false` (one value, as the master YANG requires), and check S2 to S6 (frrcfgd does not read `advertise`, so the route is installed). A failure here is a setup error, not an xfail.
2. Test body: restart bgp (`restart_service_with_startlimit_guard()`), wait for BGP and S3, and check S2 to S6 for the route.

Expected: the route is installed after the restart. Current code (derived, rendered offline): it is absent from `frr.conf` and from FRR after the restart, because the template requires every field to have the same number of entries ([L42-L56](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/staticd/staticd.db.conf.j2#L42-L56)). Own `xfail` with the B-3 issue URL when that issue exists; the mark covers only the test body.

#### TC-9.4 Lists of different lengths in frrcfgd mode

1. Write R1; then `hmset` it with two `nexthop` entries and one `nexthop-vrf` entry (as TC-6.3).

Expected (derived, B-7): frrcfgd logs `Lists of next-hop attribute have different sizes` (ERR) and removes all next hops of R1: S2 to S6 show no R1. This records the mode difference against TC-6.3; on master and 202611 the YANG model rejects such a row (TC-5.2 b), so only a direct write reaches it. Fails when: the behavior changes without B-7 being updated.

#### TC-9.5 Two interface-only next hops written by the CLI

Own test case. `xfail` with condition `https://github.com/sonic-net/sonic-buildimage/issues/22870` (open; its scope is exactly two interface-only hops in frrcfgd mode).

1. `config route add prefix vrf Vrf_srlA 198.51.100.0/24 nexthop vrf Vrf_srlB dev <P2>`; then the same with `dev <P1>` and `nexthop vrf Vrf_srlA`.

Expected: two interface next hops installed (S2 two lines; S5 two pairs). Current code: the second add writes `nexthop` `,` and frrcfgd fails on it ([sonic-buildimage issue 22870](https://github.com/sonic-net/sonic-buildimage/issues/22870)). bgpcfgd treats an empty entry as no gateway ([L298](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L298)); that mode is not checked in this case.

### 10. Persistence

#### TC-10.1 bgp service restart (bgpcfgd mode)

1. Write R1, R2, R3, R4 and R5. Record S2, S5 and the S6 attributes (VR by S1, next-hop IP, RIF port).
2. Restart bgp with `restart_service_with_startlimit_guard()`; wait for BGP sessions and for S3.

Expected: S2 lines, S5 values and S6 attributes equal the record (no OID comparison); S7 for R1, R2, R3; FRR got the routes from the bgpcfgd replay (the `staticd.conf` in the container has no test prefix, note 10). Fails when: a VRF route is not replayed, or is replayed into the default VRF.

#### TC-10.2 `config save` and `config reload`

1. Write R1, R2, R3 and R4; `config save -y` (after the backup).
2. Write `Vrf_srlA|198.51.101.0/24` (next hop as R1) without saving.
3. `config_reload(duthost, safe_reload=True, wait_for_bgp=True)`.

Expected: VRFs, bindings and R1 to R4 are restored with the same S2, S5 and S6 attributes and S7; `Vrf_srlA|198.51.101.0/24` is gone from CONFIG_DB, FRR, APPL_DB and ASIC_DB (it proves that the reload read the file). Fails when: a saved VRF route is lost or an unsaved one survives.

#### TC-10.3 Warm reboot

Skipped where `test_static_route_warmboot` is skipped (dual ToR, `m0`, `m1`, `mx`, VPP, the platforms listed at [tests_mark_conditions.yaml L5305-L5313](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5305-L5313)) and when the HWSKU has no ISSU, as that test does.

1. Write R1, R2, R3 and R4; `config save -y`.
2. `reboot(duthost, localhost, reboot_type='warm', wait_warmboot_finalizer=True, safe_reboot=True)` (as `test_static_route_warmboot`).

Expected: after the finalizer, S2, S5 and the S6 attributes equal the record and S7 passes for R1, R2 and R3. On warm reboot, CONFIG_DB comes from the Redis dump; both the dump and the saved file have the rows, so the result does not depend on the path. OIDs are not compared across the reboot. Fails when: a VRF route or a leak is lost or changed by the warm reboot.

#### TC-10.4 Invalid row in the saved configuration

1. Back up `/etc/sonic/config_db.json`. Write to it the running configuration (`sonic-cfggen -d --print-data`, so that a reload does not lose running changes that were never saved) plus the row `STATIC_ROUTE|Vrf_srlA|198.51.100.0/24` with two `nexthop` entries and one `nexthop-vrf` entry (as TC-5.2 b).
2. `config reload -y` (without `-f`).
3. Restore the file from the backup and check its `md5sum`.

Expected:

- master and 202611: step 2 prints `/etc/sonic/config_db.json fails YANG validation!`, aborts with a non-zero exit code, and does not stop any service (the check runs before the service stop, [main.py L2414-L2466](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2466), and `config_file_yang_validation()` raises the abort, [L1924-L1955](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955)); CONFIG_DB and FRR are unchanged. S8 expects one ERR line `.*ERR sonic_yang: (Data Loading Failed|Failed to validate data tree).*`: `config_file_yang_validation()` calls `loadData()` without `quiet` ([main.py L1943-L1944](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1943-L1944)), which logs `Data Loading Failed:...` at ERR when the parse fails ([sonic_yang_ext.py L997-L1001](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L997-L1001)); when the parse passes, `validate_data_tree()` logs `Failed to validate data tree` at ERR ([sonic_yang.py L413-L419](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang.py#L413-L419)). 202611 has the same calls ([main.py L1903-L1904](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L1903-L1904), [sonic_yang_ext.py L973-L977](https://github.com/sonic-net/sonic-buildimage/blob/b7a43d412bdf41211335d00b2890b9ade61db980/src/sonic-yang-mgmt/sonic_yang_ext.py#L973-L977)). `tests/configlet/test_add_rack.py` already ignores both lines in this form ([L40-L41](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/configlet/test_add_rack.py#L40-L41)).
- 202605 and 202511: `config reload` validates only a file given on the command line ([main.py L2215-L2221](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L2215-L2221)); the reload loads the row; bgpcfgd logs as TC-6.3 and installs nothing for the row. The module then deletes the row from CONFIG_DB (the running configuration is otherwise the one from step 1).
- Fails when: a YANG-invalid saved row is loaded on master, or a reload stops services and then aborts.

## Requirements Traceability

| Requirement (source) | Test cases |
| -------------------- | ---------- |
| Key `STATIC_ROUTE\|vrf-name\|prefix` (HLD L79) and the `<prefix>` shape (bgpcfgd `split_key`) | TC-1.1, TC-1.2, TC-1.3, TC-1.4, TC-1.5 |
| `nexthop-vrf` creates a leaked route (HLD L87-L93) | TC-2.1 to TC-2.6, TC-4.1, TC-4.5, TC-5.1 |
| Per-index next-hop sets, distance, blackhole (HLD L96-L119) | TC-3.1 to TC-3.4, TC-4.3, TC-6.3, TC-6.4 |
| Inactive routes after interface moves, active again after rebind (HLD L94) | TC-8.2, TC-8.3, TC-8.4 |
| CLI `config route` with `vrf` (sonic-utilities) | TC-4.1 to TC-4.5 |
| YANG model and GCU (sonic-static-route.yang, per branch) | TC-5.1, TC-5.2, TC-10.4 |
| bgpcfgd validation ([sonic-buildimage PR 29228](https://github.com/sonic-net/sonic-buildimage/pull/29228)) | TC-6.1, TC-6.2 |
| bgpcfgd redistribution and `advertise` | TC-7.1, TC-7.2, TC-7.3 |
| frrcfgd rendering and startup template | TC-9.1 to TC-9.5 |
| Warm boot with static routes (HLD L55-L56) | TC-10.3 |
| Persistence and restart | TC-10.1, TC-10.2, TC-10.4 |

## Topology Applicability Matrix

Y = runs, N = does not run, CP = control plane only (S2 to S6 and logs, no S7). The `t1-lag` column is single-ASIC; on multi-ASIC `t1-8-lag` the module skips (see [Automation Notes](#automation-notes)).

| Test case | KVM `vs` t0 | KVM `t0-vpp` (not verified) | Physical t0 | `t1-lag` (KVM and physical) |
| --------- | ----------- | --------------------------- | ----------- | --------------------------- |
| TC-1.1, TC-1.2, TC-1.4 | Y | Y | Y | N (need P2) |
| TC-1.3, TC-1.5 | Y | Y | Y | CP |
| TC-2.1, TC-2.3, TC-2.5, TC-2.6 | Y | Y | Y | N |
| TC-2.2, TC-2.4 | Y | Y | Y | CP, with a VRF without interfaces as in TC-8.1 |
| Section 3 | Y | Y | Y | N |
| Section 4 | Y | Y | Y | N (the CLI checks `ifname` and the next hops in the test VRFs) |
| Section 5 | Y | Y | Y | CP (rows with P1/P2 values use `<PC1>` and `default` instead) |
| Section 6 | Y | Y | Y | CP |
| Section 7 | Y | Y | Y | CP (TC-7.3 checks the T0 neighbors) |
| TC-8.1 | Y | Y | Y | CP |
| TC-8.2, TC-8.3, TC-8.4 | Y | Y | Y | N |
| TC-9.1 to TC-9.4 | Y if frrcfgd | Y if frrcfgd | Y if frrcfgd | CP if frrcfgd, with routes whose next hops are toward the T0 neighbors in the default VRF (no P1/P2) |
| TC-9.5 | Y if frrcfgd | Y if frrcfgd | Y if frrcfgd | N (the CLI rejects an interface that does not exist, [main.py L1688-L1700](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1688-L1700); `t1-lag` has no P1/P2) |
| TC-10.1, TC-10.2, TC-10.4 | Y | Y | Y | CP |
| TC-10.3 | Y | N (warm reboot skipped on VPP) | Y if warm reboot is supported | CP if warm reboot is supported |

## Estimated Run Time

Estimates for KVM `vs` t0, from the polling limits above (a choice of this plan, to be measured in the first run): setup 3 min; sections 1 to 8 about 40 min (about 30 cases with IPv4 and IPv6, each under 1.5 min); TC-10.1 5 min; TC-10.2 10 min; TC-10.3 15 min; TC-10.4 5 min; module teardown and final compare 5 min.

## Automation Notes

- New module `tests/route/test_static_route_vrf.py`, `pytest.mark.topology('t0', 't1-lag')`; cases that need P1/P2 skip on `t1-lag` by a fixture that reports the reason.
- The module skips on a multi-ASIC DUT (`duthost.is_multi_asic`), with the reason in the skip message. The `t1-lag` mark puts the module into `t1_checker` ([get_test_scripts.py L46-L47](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/get_test_scripts.py#L46-L47)), and PR testing also runs those scripts on the multi-ASIC KVM testbed `t1-8-lag` ([constant.py L68](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L68), [L106](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L106); job `impacted_area_multi_asic_t1_elastictest` with `NUM_ASIC: 4`, [pr_test_template.yml L438-L476](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/pr_test_template.yml#L438-L476)). The steps of this plan use no namespace (`sonic-db-cli CONFIG_DB`, `vtysh`), and `config route` requires `-n` on a multi-ASIC DUT ([main.py L9001-L9004](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9001-L9004)). Multi-ASIC is out of [scope](#out-of-scope).
- One test function per case; the IPv4/IPv6 split is a parameter. Every `xfail` covers one test function that contains only the failing check (TC-4.5, TC-7.3, TC-9.3, TC-9.5).
- Branch-specific expected values are parameters with the release as input, not marks.
- The traffic check uses the new `send_vrf_flows()` helper of S7 (explicit ingress port, per-flow accounting). `check_route_redistribution()` of `tests/route/test_static_route.py` is reused for TC-7.3.
- After the module passes on KVM, add it to the `t0` list of `pr_test_scripts.yaml`, next to `route/test_static_route.py`.

## Open Questions for Reviewers

1. **B-1.** Should `StaticRouteMgr` remove `route-map STATIC_ROUTE_FILTER` only when no VRF has static routes left? TC-7.3 expects that.
2. **B-2.** Should `config route ... nexthop vrf default` and `prefix vrf default` work without a `VRF|default` row, as YANG and the HLD allow? TC-4.5 expects that.
3. **t1-lag data plane.** Is a data plane variant on `t1-lag` wanted, for example with a PortChannel sub-interface in the VRF fed by tagged PTF packets (as `tests/sub_port_interfaces` does)? This plan keeps `t1-lag` control plane only.
4. **B-3 and B-7.** Should frrcfgd and its startup template ignore one-per-route fields (`advertise`, `bfd`) when counting next hops, and should a malformed update keep the last good next hops, as bgpcfgd does?
5. **Loss during an update.** Should TC-3.5 assert zero loss during an in-place change of the next-hop VRF? The bgpcfgd order (delete, then add) may cause a short gap; this plan records the loss only.
6. **VPP.** Does the `t0-vpp` SAI support VRFs and leaked next hops? If not, the KVM VPP column should be N.
7. **Management VRF.** fpmsyncd skips `mgmt` routes. Should `STATIC_ROUTE|mgmt|<prefix>` (allowed by YANG) be covered (kernel only)?
8. **B-4 and B-5.** Should the YANG model limit VRF names to 15 characters, and should the `advertise` default in the model match bgpcfgd?

## Bugs and Gaps Found

Found while writing this plan, by reading the code at the pinned SHAs. B-1, B-6 and B-7 (bgpcfgd part) were also run offline: the master `StaticRouteMgr` with the bgpcfgd unit-test `swsscommon` mock, and `staticd.db.conf.j2` with jinja2 for B-3. None was reproduced on a device. None is filed yet; each test case that depends on one names it.

| ID | Gap | Evidence | Test case |
| -- | --- | -------- | --------- |
| B-1 | Deleting the last static route of one VRF removes the global `route-map STATIC_ROUTE_FILTER`, which the other VRFs (and the default VRF) still use for `redistribute static`. FRR then denies all redistributed static routes: a missing route map matches nothing. bgpcfgd re-creates the route map only for the first route of a VRF. Offline run: after "SET `default\|192.0.2.0/24`, SET `Vrf_srlA\|...`, DEL `Vrf_srlA\|...`" the last command list ends with `no route-map STATIC_ROUTE_FILTER`, and a following default-VRF SET sends no route map | [managers_static_rt.py L155-L159](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L155-L159), [L268-L282](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L268-L282), [L75-L80](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L75-L80); FRR [bgp_routemap.c L5003-L5035](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/bgpd/bgp_routemap.c#L5003-L5035), [bgp_route.c L10885-L10906](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/bgpd/bgp_route.c#L10885-L10906), [routemap.c L2601-L2606](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/lib/routemap.c#L2601-L2606). Same code on all four branches | TC-7.3 |
| B-2 | `config route add ... nexthop vrf default` (and `prefix vrf default`) fails with `Nexthop VRF default does not exist!` (`VRF default does not exist!`) unless CONFIG_DB has a `VRF\|default` row. So a VRF to default leak cannot be configured with the CLI, although YANG accepts `default` and HLD example 1 uses it. No CLI unit test covers `vrf default` | [is_vrf_exists L443-L454](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L443-L454), [cli_sroute_to_config L1643-L1663](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1643-L1663); [YANG L71-L78](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L71-L78); [HLD L104-L108](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L104-L108). Same CLI code on all four branches | TC-4.5 |
| B-3 | frrcfgd startup template drops a multi-hop route that has a one-value field (`advertise`, `bfd`, which the master model defines as one value per route), because it requires every field of the row to have the same entry count. frrcfgd installs the same row at run time, so the route disappears at the next FRR start. Offline render: of a two-hop row with `advertise` `false`, no line is rendered; the rows without it are | [staticd.db.conf.j2 L42-L56](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/staticd/staticd.db.conf.j2#L42-L56); [frrcfgd.py L2127-L2130](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2127-L2130); [YANG L15-L20](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L15-L20) | TC-9.3 |
| B-4 | The YANG patterns for the route VRF and `nexthop-vrf` have no length limit, but VRF names have at most 15 characters (HLD `1*15VCHAR`, `swss::isVrfNameValid`). GCU accepts a key that bgpcfgd (master, 202611) ignores with only an ERR line | [YANG L71-L78](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L71-L78), [L233-L247](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L233-L247); [vrf.h L10-L17](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/vrf.h#L10-L17); [HLD L80](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md#L80) | TC-5.2 j, TC-6.1 |
| B-5 | The model gives `advertise` the default `false`, but bgpcfgd treats a row without `advertise` as advertised (`tag 1`). A reader of the model expects the opposite | [YANG L159-L163](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L159-L163), [L265-L269](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L265-L269); [managers_static_rt.py L54](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L54) | TC-7.1, TC-7.2 |
| B-6 | `<prefix>` and `default\|<prefix>` share one bgpcfgd cache entry; with both keys, a SET of one replaces the next hops of the other and a DEL of one removes the route that the other still configures. The master and 202611 model forbid both keys; 202605 and 202511 do not, and direct writes bypass YANG. Offline run: SET `203.0.113.0/24` then SET `default\|203.0.113.0/24` sends `no ip route 203.0.113.0/24 10.0.0.1 tag 1`; DEL `default\|203.0.113.0/24` removes the remaining route | [split_key L182-L196](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L182-L196); [YANG L228-L232](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang#L228-L232) | TC-1.5, TC-5.2 d |
| B-7 | For a row whose lists have different lengths, bgpcfgd keeps the last next hops and frrcfgd removes them all. Reachable on master and 202611 only by a direct write; on 202605 and 202511 also through GCU (no count rule) | [managers_static_rt.py L65-L73](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L65-L73), [L356-L361](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py#L356-L361); [frrcfgd.py L1814-L1819](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1814-L1819), [L1475-L1492](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1475-L1492) | TC-6.3, TC-9.4 |
| B-8 | Coverage gap: the only component test of a route with a next hop in another VRF (sonic-swss DVS) has been skipped since FRR 7.5 | [test_route.py L804-L871](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_route.py#L804-L871); [sonic-buildimage issue 6359](https://github.com/sonic-net/sonic-buildimage/issues/6359) (open) | Section 2 |

Related issues and PRs that are already filed: [sonic-buildimage issue 31417](https://github.com/sonic-net/sonic-buildimage/issues/31417) and [sonic-buildimage PR 31791](https://github.com/sonic-net/sonic-buildimage/pull/31791) (`bfd` with a VRF key; BFD plan scope), [sonic-buildimage issue 22870](https://github.com/sonic-net/sonic-buildimage/issues/22870) and [sonic-buildimage PR 22892](https://github.com/sonic-net/sonic-buildimage/pull/22892) (frrcfgd interface-only ECMP, TC-9.5), [sonic-buildimage issue 27014](https://github.com/sonic-net/sonic-buildimage/issues/27014) and [sonic-buildimage PR 29846](https://github.com/sonic-net/sonic-buildimage/pull/29846) (split-unified startup), [sonic-buildimage issue 28482](https://github.com/sonic-net/sonic-buildimage/issues/28482) (frrcfgd parity), [sonic-buildimage issue 27514](https://github.com/sonic-net/sonic-buildimage/issues/27514) (unresolved static route next hop on ToR), and the closed [sonic-buildimage issue 22420](https://github.com/sonic-net/sonic-buildimage/issues/22420), [sonic-buildimage issue 21352](https://github.com/sonic-net/sonic-buildimage/issues/21352) and [sonic-utilities issue 2690](https://github.com/sonic-net/sonic-utilities/issues/2690) (earlier `config route` fixes for VRF rows).

## References

- HLD: [SONiC_static_route_hdl.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/static-route/SONiC_static_route_hdl.md) (SONiC `692b056b`).
- bgpcfgd: [managers_static_rt.py](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py), [main.py L113-L114](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-bgpcfgd/bgpcfgd/main.py#L113-L114) (CONFIG_DB and APPL_DB managers); history: [sonic-buildimage PR 7233](https://github.com/sonic-net/sonic-buildimage/pull/7233) (StaticRouteMgr), [sonic-buildimage PR 29228](https://github.com/sonic-net/sonic-buildimage/pull/29228) (key validation), [sonic-buildimage PR 22876](https://github.com/sonic-net/sonic-buildimage/pull/22876) and [sonic-buildimage PR 23024](https://github.com/sonic-net/sonic-buildimage/pull/23024) (cleanup on exit, added and removed).
- YANG: [sonic-static-route.yang](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-static-route.yang) ([sonic-buildimage PR 28578](https://github.com/sonic-net/sonic-buildimage/pull/28578)).
- frrcfgd: [frrcfgd.py](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py), [staticd.db.conf.j2](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/staticd/staticd.db.conf.j2).
- CLI: [sonic-utilities config/main.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9001-L9199).
- SWSS: [fpmsyncd/routesync.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2762-L2958), [orchagent/routeorch.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L700-L735), [orchagent/vrforch.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/vrforch.cpp#L231-L245).
- FRR (the master and 202611 submodule): [staticd/static_vty.c](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/staticd/static_vty.c#L1662-L1782).
- Related plans: [Static Route BFD test plan](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/BFD/Static-Route-BFD-test-plan.md), [sonic-mgmt PR 30088](https://github.com/sonic-net/sonic-mgmt/pull/30088).
