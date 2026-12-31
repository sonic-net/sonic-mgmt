# FRR Next-Hop Group Offload (fpmsyncd NHG) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/23/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/23/2026 | Khozema Miyaji | Address review: cold swss path checked and warm/fast flags recorded (value and presence), `FAST_RESTART_ENABLE_TABLE` restored after each swss restart; bgp and syncd start counters reset before each swss restart; neighbors shut in FRR only, interfaces restored with value and presence, CRM interval not changed; semantic per-mode baselines instead of key IDs; expectations by rendering mode (R-Z, R-F) and branch; S5 separates retained, live and leftover keys; TC-3.3 and TC-6.2 use the largest group of the topology; TC-6.1 sets the balancing count; TC-1.1 applies each parameter; FRR 10.4.1 JSON fields |
| 0.3 | 12/30/2026 | Khozema Miyaji | Address review: `sudo systemctl reset-failed` (all units) before each swss restart, also in TC-5.2, and `teamd` and `radv` checked after it; TC-1.5 expects the `sonic_yang` ERR line; TC-4.2 step 2 accepts the shrunk SAI group or a new key; multi-ASIC DUTs skipped; G-1, G-2, G-6, Q1, Q2 and TC-1.6 link their issues and PRs; TC-4.3 R-F wait from the recorded keep line |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Overview](#overview)
- [Scope](#scope)
- [References](#references)
- [Existing Coverage and Duplicate Check](#existing-coverage-and-duplicate-check)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed and Applicability](#testbed-and-applicability)
- [Setup and Restore](#setup-and-restore)
- [Test Cases](#test-cases)
- [HLD Traceability](#hld-traceability)
- [Open Questions](#open-questions)
- [Bugs and Gaps Found](#bugs-and-gaps-found)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| NHG | Next-hop group |
| NHE | Next-hop hash entry: the object that zebra keeps for one next hop or one group, with a numeric ID |
| NHG mode | `DEVICE_METADATA\|localhost` `nexthop_group` = `enabled`, so zebra runs with `fpm use-next-hop-groups` |
| Inline mode | The default: `no fpm use-next-hop-groups`; `ROUTE_TABLE` rows carry `nexthop` and `ifname` |
| Group | An NHE with two or more members (netlink `NHA_GROUP`). fpmsyncd writes it to `NEXTHOP_GROUP_TABLE` |
| Singleton | An NHE with one next hop (`NHA_GATEWAY` and/or `NHA_OIF`). fpmsyncd keeps it in memory only |
| Key `K` | The `NEXTHOP_GROUP_TABLE` key that fpmsyncd writes: the zebra NHE ID as a decimal string |
| Installed ID | `installedNexthopGroupId` in `vtysh -c "show ip route <prefix> json"`: the NHE ID that zebra sent with the route |
| ZMQ mode | fpmsyncd sends routes to orchagent over ZMQ: `SYSTEM_DEFAULTS\|swss_zmq` `status` `enabled` on master and `202611`; `DEVICE_METADATA\|localhost` `orch_northbond_route_zmq_enabled` `true` on `202605` and `202511` |
| Separated mode (R-Z) | `zebra.conf` is rendered from `zebra.conf.j2` (keep timer 1 s); see [Rendering mode](#rendering-mode-selects-the-expectations) for the branch and field combinations |
| frrcfgd mode (R-F) | `frr.conf` is rendered from the frrcfgd `frr.conf.j2` (no keep line, 180 s); see [Rendering mode](#rendering-mode-selects-the-expectations) |

## Overview

### Feature

With NHG mode, zebra sends each next-hop group to fpmsyncd as `RTM_NEWNEXTHOP`/`RTM_DELNEXTHOP` and sends each route with only the group ID (`RTA_NH_ID`). fpmsyncd writes the group to APPL_DB `NEXTHOP_GROUP_TABLE` and writes the route to `ROUTE_TABLE` with `nexthop_group` instead of `nexthop`/`ifname`. orchagent `NhgOrch` turns each group into one SAI next-hop group that all routes naming the key share. The feature is disabled by default and is read when the bgp container starts.

```text
CONFIG_DB DEVICE_METADATA|localhost nexthop_group=enabled
  -> bgp container start: docker_init.sh renders zebra.conf.j2 (separated) or frr.conf.j2 (frrcfgd)
       "fpm use-next-hop-groups", "fpm address 127.0.0.1", separated only: "zebra nexthop-group keep 1"
  -> zebra (-M dplane_fpm_sonic): RTM_NEWNEXTHOP id=<n> (singleton: gateway/oif; group: NHA_GROUP ids)
       then RTM_NEWROUTE <prefix> RTA_NH_ID=<n>
  -> fpmsyncd: group -> APPL_DB NEXTHOP_GROUP_TABLE:<n> {nexthop, ifname, weight}
               route on a group     -> ROUTE_TABLE:<prefix> {protocol, nexthop_group=<n>}
               route on a singleton -> ROUTE_TABLE:<prefix> {protocol, nexthop, ifname}
  -> orchagent NhgOrch: SAI_OBJECT_TYPE_NEXT_HOP_GROUP + one NEXT_HOP_GROUP_MEMBER per member
     orchagent RouteOrch: ROUTE_ENTRY SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID = the group OID of <n>
```

### Objective

This plan checks on a sonic-mgmt testbed that:

1. the CONFIG_DB field turns the feature on and off as the template and the YANG model say, in separated mode and frrcfgd mode, and that invalid input is rejected or ignored;
2. fpmsyncd writes `NEXTHOP_GROUP_TABLE` and `ROUTE_TABLE` as the code says, for ECMP, single next hop, static and recursive routes, in inline and ZMQ mode, with no orphan or dangling key;
3. NhgOrch programs one SAI group per key with the right members, and all routes that name a key share its OID;
4. a BGP neighbor flap and a link flap update the groups, and the old groups go away after the zebra keep timer;
5. the state is rebuilt after a bgp restart, a swss restart, `config reload` and a cold reboot, and the disable path leaves no group behind;
6. on hardware, traffic to NHG routes is forwarded and shared over the members as in inline mode.

## Scope

### In scope

- `DEVICE_METADATA|localhost` `nexthop_group`: absent, `disabled`, `enabled`, invalid values (runtime and saved file).
- Rendering of the zebra FPM configuration in separated mode and frrcfgd mode, and the FPM status in zebra.
- fpmsyncd `RTM_NEWNEXTHOP`/`RTM_DELNEXTHOP`/`RTM_NEWROUTE` handling: groups, singletons, static ECMP routes, recursive routes (next-hop tracking), IPv4 and IPv6, inline and ZMQ field sets.
- NhgOrch and RouteOrch programming in ASIC_DB, sharing of groups, CRM counters.
- BGP neighbor down/up, link down/up, group lifetime (keep timer).
- bgp restart, swss restart, `config reload`, cold reboot, the disable path.
- Data plane forwarding and ECMP load sharing on hardware.

### Out of scope

| Item | Reason |
| ---- | ------ |
| Warm reboot, fast reboot, bgp warm restart with NHG mode | The HLD says NHG mode has no warm boot support ([hld_fpmsyncd.md L563-L577](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L563-L577), [L758-L761](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L758-L761)). See G-3 and Q5 |
| Toggle at run time with `vtysh -c "configure terminal" -c "fpm use-next-hop-groups"` | The HLD says the setting cannot change at run time ([L319](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L319), [L763-L766](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L763-L766)), although dplane_fpm_sonic accepts it and resyncs (note 4). See Q6 |
| `split`, `split-unified`, and `unified` without frrcfgd | The operator owns the FRR files there; `nexthop_group` is not rendered (note 2) |
| EVPN type-5 routes in NHG mode ([sonic-buildimage PR 29981](https://github.com/sonic-net/sonic-buildimage/pull/29981)) | EVPN belongs to the L3VNI and EVPN plans |
| SRv6 VPN and PIC context groups (`PIC_CONTEXT_TABLE`) | Covered by the open [sonic-mgmt PR 29205](https://github.com/sonic-net/sonic-mgmt/pull/29205) on the 7-node SRv6 testbed |
| Protection NHG, class-based NHG, fine-grained NHG | Other features ([sonic-mgmt PR 28757](https://github.com/sonic-net/sonic-mgmt/pull/28757) for protection NHG) |
| `NEXTHOP_GROUP_TABLE` written directly into APPL_DB, recursive `nexthop_group` field of a group | No fpmsyncd path writes it (note 6); the Next-hop-split plan and the sonic-swss DVS `tests/test_nhg.py` cover direct writers |
| MPLS label routes, VOQ chassis, NHG table exhaustion (temporary groups) | Not reachable on the target testbeds; Q8 |
| Multi-ASIC DUTs (per-namespace bgp, swss and databases) | The commands use no namespace; the module skips multi-ASIC DUTs (see [Testbed and Applicability](#testbed-and-applicability)) |
| BFD | A BFD session down brings the BGP session down; the route result is the BGP neighbor-down case TC-4.1. BFD itself is covered by `docs/testplan/BFD/BFD-BGP-test-plan.md` |

## References

All code links are pinned. Branch heads read on 12/23/2026:

| Branch | sonic-buildimage | sonic-swss | FRR | sonic-utilities |
| ------ | ---------------- | ---------- | --- | --------------- |
| master | [c4acde99](https://github.com/sonic-net/sonic-buildimage/commit/c4acde99bbdad4015ed285f8a040208fd2a58b61) | [7bccf36f](https://github.com/sonic-net/sonic-swss/commit/7bccf36f21bad27895f52c6872675f07a3640fb5) | 10.7.1 ([rules/frr.mk L3](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/rules/frr.mk#L3)), [f8c0b08d](https://github.com/FRRouting/frr/commit/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1) | [52f86e86](https://github.com/sonic-net/sonic-utilities/commit/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8) |
| `202611` | [b7a43d41](https://github.com/sonic-net/sonic-buildimage/commit/b7a43d412bdf41211335d00b2890b9ade61db980) | [77f2a9c6](https://github.com/sonic-net/sonic-swss/commit/77f2a9c663ed60c3da00e71e604d0d211f56263d) | 10.7.1 ([rules/frr.mk L3](https://github.com/sonic-net/sonic-buildimage/blob/b7a43d412bdf41211335d00b2890b9ade61db980/rules/frr.mk#L3)) | [e01741e3](https://github.com/sonic-net/sonic-utilities/commit/e01741e3786770d35d4d98562f51cbf10896978c) |
| `202605` | [ba93c34e](https://github.com/sonic-net/sonic-buildimage/commit/ba93c34e15f23163390a338d0b6c088584cacc49) | [4adc1f71](https://github.com/sonic-net/sonic-swss/commit/4adc1f713fdcc57a9241a6786ad13c895f06f661) | 10.5.4 ([rules/frr.mk L3](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/rules/frr.mk#L3)), [4cb6d9e6](https://github.com/FRRouting/frr/commit/4cb6d9e6bfe4ad503d1fab21e6f665804b0649ac) | [0767ce9c](https://github.com/sonic-net/sonic-utilities/commit/0767ce9cbdedc0369d6134dbeccb01160e519455) |
| `202511` | [55f3b56d](https://github.com/sonic-net/sonic-buildimage/commit/55f3b56dfbd1494d40085c954949607bdfeb2d24) | [177c7a00](https://github.com/sonic-net/sonic-swss/commit/177c7a009f5e91a74665c9059773a0d6eff210d0) | 10.4.1 ([rules/frr.mk L3](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/rules/frr.mk#L3)), [88f5c06c](https://github.com/FRRouting/frr/commit/88f5c06cbc1cc4d62e1cba3e7791f5cea4179ba5) | [61e324d0](https://github.com/sonic-net/sonic-utilities/commit/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa) |

### Design and feature changes

| Item | Link |
| ---- | ---- |
| HLD (fpmsyncd NHG) | [doc/pic/hld_fpmsyncd.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md), [SONiC PR 1425](https://github.com/sonic-net/SONiC/pull/1425), update [SONiC PR 1602](https://github.com/sonic-net/SONiC/pull/1602) |
| HLD (APPL_DB `NEXTHOP_GROUP_TABLE` and NhgOrch) | [doc/ip/next_hop_group_hld.md L70-L136](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/ip/next_hop_group_hld.md#L70-L136), [SONiC PR 712](https://github.com/sonic-net/SONiC/pull/712) |
| fpmsyncd NHG | [sonic-swss PR 2919](https://github.com/sonic-net/sonic-swss/pull/2919), commit [515af60d](https://github.com/sonic-net/sonic-swss/commit/515af60d4d50c6f3688ff9c47253a47b251d6ea4) |
| Template, YANG leaf, libnl `RTA_NH_ID` | [sonic-buildimage PR 16762](https://github.com/sonic-net/sonic-buildimage/pull/16762) |
| fpmsyncd writes groups on receive (`202605` and later) | [sonic-swss PR 3605](https://github.com/sonic-net/sonic-swss/pull/3605), commit [25647cd](https://github.com/sonic-net/sonic-swss/commit/25647cd) |
| NhgOrch keeps the SAI ID on 1 to N changes (master, `202611`) | [sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969) |
| RouteOrch alias of a one-interface named group (master, `202611`) | [sonic-swss PR 5244](https://github.com/sonic-net/sonic-swss/pull/5244) |
| EVPN routes inline in NHG mode (master, `202611`) | [sonic-buildimage PR 29981](https://github.com/sonic-net/sonic-buildimage/pull/29981) |

### Source references

| Component | Behaviour used by this plan | Pinned source (master unless noted) |
| --------- | --------------------------- | ----------------------------------- |
| zebra template | `nexthop_group` == `enabled` renders `fpm use-next-hop-groups`, else `no fpm use-next-hop-groups`; `fpm address 127.0.0.1`; `zebra nexthop-group keep 1`. Same lines on all four branches | [zebra.conf.j2 L18-L30](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/zebra/zebra.conf.j2#L18-L30), [202511 L18-L30](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/dockers/docker-fpm-frr/frr/zebra/zebra.conf.j2#L18-L30) |
| frrcfgd template | Same `fpm` block, no `zebra nexthop-group keep` line | [frrcfgd frr.conf.j2 L13-L23](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/frr/frr.conf.j2#L13-L23) |
| docker_init.sh | separated renders `zebra.conf.j2`; separated with frrcfgd renders the frrcfgd `frr.conf.j2` (master, `202611`, `202605`); split modes append `no fpm use-next-hop-groups` | [docker_init.sh L57-L121](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L57-L121), [202605 L59-L86](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/dockers/docker-fpm-frr/docker_init.sh#L59-L86), [202511 L44-L98](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/dockers/docker-fpm-frr/docker_init.sh#L44-L98) |
| zebra command line | `-M dplane_fpm_sonic` | [supervisord.conf.common.j2 L29-L30](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L29-L30) |
| YANG | `leaf nexthop_group`, enum `enabled`/`disabled`, default `disabled`, "only takes effect during boot time" | [sonic-device_metadata.yang L332-L339](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-device_metadata.yang#L332-L339), [202605 L343-L350](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/src/sonic-yang-models/yang-models/sonic-device_metadata.yang#L343-L350), [202511 L284-L291](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/src/sonic-yang-models/yang-models/sonic-device_metadata.yang#L284-L291) |
| dplane_fpm_sonic | `[no] fpm use-next-hop-groups` toggles and reconnects | [dplane_fpm_sonic.c L418-L446](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L418-L446), [L4799-L4803](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L4799-L4803) |
| dplane_fpm_sonic | `show fpm status json`: `connected`, `useNHG`, `useRouteReplace`, `disabled`, `address`, `port`; also on `202511` | [L460-L530](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L460-L530), [202511 L433-L476](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L433-L476) |
| dplane_fpm_sonic | Running config shows `no fpm use-next-hop-groups` only when disabled | [L640-L643](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L640-L643) |
| dplane_fpm_sonic | NH operations are dropped when disabled; module default `use_nhg` = true, FPM disabled until `fpm address` | [L3818-L3836](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3818-L3836), [L4832-L4850](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L4832-L4850) |
| dplane_fpm_sonic | On reconnect, all NHEs are sent before the routes | [L4285-L4309](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L4285-L4309) |
| zebra | Route carries `RTA_NH_ID` = `dplane_ctx_get_nhe_id()` when FPM uses NHGs; NH messages are encoded for FPM even without kernel nexthops | [rt_netlink.c L2706-L2716](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/rt_netlink.c#L2706-L2716), [L3160-L3170](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/rt_netlink.c#L3160-L3170) |
| zebra | The ID sent is the resolved NHE; zebra stores it as `installedNexthopGroupId` | [zebra_dplane.c L4117-L4121](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_dplane.c#L4117-L4121), [zebra_rib.c L2140](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_rib.c#L2140), [zebra_vty.c L639-L641](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vty.c#L639-L641) |
| zebra | Group member weight sent as weight - 1 | [rt_netlink.c L3014-L3024](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/rt_netlink.c#L3014-L3024) |
| zebra | A group lists only valid and installed members; recursive members are replaced by their resolution | [zebra_nhg.c L3329-L3393](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_nhg.c#L3329-L3393) |
| zebra | An unused installed NHE is kept for `nhg_keep` seconds (default 180) before it is removed | [zebra_nhg.c L1808-L1836](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_nhg.c#L1808-L1836), [zebra_router.h L232](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_router.h#L232), [zebra_vty.c L3803-L3826](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vty.c#L3803-L3826) |
| zebra | `show nexthop-group rib <id> json`: `refCount`, `timeToDeletion`, `nexthopCount`, `valid`, `installed`, `depends`, `nexthops`; `keepAround` and `fpm` from FRR 10.5 | [10.7.1 zebra_vty.c L1146-L1262](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vty.c#L1146-L1262), [10.5.4 L1188-L1197](https://github.com/FRRouting/frr/blob/4cb6d9e6bfe4ad503d1fab21e6f665804b0649ac/zebra/zebra_vty.c#L1188-L1197), [10.4.1 L1089-L1136](https://github.com/FRRouting/frr/blob/88f5c06cbc1cc4d62e1cba3e7791f5cea4179ba5/zebra/zebra_vty.c#L1089-L1136) |
| fpmsyncd | `NEXTHOP_GROUP_TABLE` is a plain producer table (not ZMQ); route tables may use ZMQ | [routesync.cpp L171-L195](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L171-L195) |
| fpmsyncd | Route with an NH ID: unknown ID drops the route (ERR); singleton -> inline `nexthop`/`ifname`; group -> `nexthop_group` = decimal ID | [routesync.cpp L2860-L2890](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2860-L2890), [L3989-L3992](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3989-L3992) |
| fpmsyncd | `RTM_NEWNEXTHOP` group -> written at once (master, `202611`, `202605`); singleton -> memory only, an existing ID is not overwritten; `RTM_DELNEXTHOP` -> delete | [routesync.cpp L2976-L3093](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2976-L3093) |
| fpmsyncd | `202511`: a group is written only once a route names it, and updated only then | [202511 routesync.cpp L2031-L2044](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/fpmsyncd/routesync.cpp#L2031-L2044) |
| fpmsyncd | Delete removes the APPL_DB key only when a route named the group (`installed`) | [routesync.cpp L3999-L4042](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3999-L4042) |
| fpmsyncd | Group fields: `nexthop` (empty gateway -> `0.0.0.0` or `::`), `ifname`, `weight` (zebra weight) | [routesync.cpp L4069-L4160](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L4069-L4160), [L3028](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3028) |
| fpmsyncd | Non-ZMQ: each write is DEL then SET, so a route that moves to a group keeps no old field; ZMQ: all fields, empty ones as `""` | [routesync.h L73-L88](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.h#L73-L88), [routesync.cpp L1252-L1293](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1252-L1293), [L1362-L1384](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L1362-L1384) |
| fpmsyncd | ZMQ route table persists to APPL_DB (`dbPersistence` default true) | [swss-common zmqproducerstatetable.h L20](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/zmqproducerstatetable.h#L20) |
| fpmsyncd | ZMQ knob: `SYSTEM_DEFAULTS\|swss_zmq` (master, `202611`); `orch_northbond_route_zmq_enabled` (`202605`, `202511`) | [orch_zmq_config.cpp L122-L156](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/lib/orch_zmq_config.cpp#L122-L156), [202605 routesync.cpp L155](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/fpmsyncd/routesync.cpp#L155) |
| fpmsyncd | Warm restart reconciles route, label route, SRv6 and EVPN tables, not `NEXTHOP_GROUP_TABLE` | [routesync.cpp L186-L195](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L186-L195), [fpmsyncd.cpp L212-L257](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp#L212-L257) |
| NhgOrch | Fields `nexthop`, `ifname`, `weight`, `mpls_nh`, `seg_src`, `nexthop_group`; table full -> temporary group | [nhgorch.cpp L53-L300](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L53-L300) |
| NhgOrch | DEL waits while a route references the group | [nhgorch.cpp L426-L462](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L426-L462) |
| NhgOrch | A next hop that goes down is removed from every group that has it, and added back when it is up | [nhgorch.cpp L493-L614](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L493-L614) |
| NhgOrch | Group of one member uses the next hop OID; more members -> `SAI_NEXT_HOP_GROUP_TYPE_ECMP` group, CRM counted | [nhgorch.cpp L821-L903](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L821-L903), [nhgorch.h L85-L93](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.h#L85-L93) |
| NhgOrch | Member attributes: group ID, next hop ID, `WEIGHT` when not 0 | [nhgorch.cpp L1410-L1436](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L1410-L1436) |
| NhgOrch | Master and `202611`: a shrink to one member keeps the SAI group; a SAI ID change moves the routes first ([sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969)). `202605`, `202511`: the group is rebuilt on 1 to N changes | [nhgorch.cpp L991-L1052](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L991-L1052), [L1297-L1332](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L1297-L1332), [202605 L1002-L1021](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/nhgorch.cpp#L1002-L1021) |
| RouteOrch | `nexthop_group` field; both group and inline fields -> ERR and drop; missing group -> ERR and retry | [routeorch.cpp L785-L786](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L785-L786), [L830-L835](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L830-L835), [L1139-L1150](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1139-L1150) |
| RouteOrch | Inline mode: groups are shared by their member set | [routeorch.cpp L296-L305](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L296-L305) |
| orchagent | RouteOrch consumer priority 5, NhgOrch default priority 0 | [orchdaemon.cpp L372-L383](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L372-L383) |
| swss.sh | Cold swss start flushes APPL_DB and ASIC_DB; swss starts its peer syncd and its dependent services: bgp, `radv` when its feature is enabled, `teamd` when ports are present and its feature is enabled | [swss.sh L429-L439](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L429-L439), [L341-L364](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L341-L364), [L610-L619](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L610-L619), [L654-L656](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L654-L656), [L676-L678](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L676-L678) |
| systemd | bgp, swss, `teamd` and `radv`: `StartLimitBurst=3` in `StartLimitIntervalSec=1200` | [bgp.service.j2 L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/bgp.service.j2#L13-L14), [teamd.service.j2 L14-L15](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/teamd.service.j2#L14-L15), [radv.service.j2 L7-L8](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/radv.service.j2#L7-L8) |
| `config reload` | YANG check of the given file: abort with `fails YANG validation!`; the default file is checked on master and `202611` only | [config/main.py L1924-L1955](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955), [L2414-L2463](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2463), [202511 L2076-L2093](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L2076-L2093) |

## Existing Coverage and Duplicate Check

Checked on sonic-mgmt master [c94588a7](https://github.com/sonic-net/sonic-mgmt/commit/c94588a7f539024de2b1074d4b3097a3cda4a0d4) on 12/23/2026 with `git grep -n -i -E "use-next-hop-groups|NEXTHOP_GROUP_TABLE|nexthop_group.*enabled|nhgorch"` and a search of the open and closed sonic-mgmt PRs (`"nexthop group" OR "next hop group" OR nhg`, `fpmsyncd OR "use-next-hop-groups" OR "NEXTHOP_GROUP_TABLE" OR nhgorch`). No plan or test for this feature exists.

| Source | What it covers | This feature? |
| ------ | -------------- | ------------- |
| [tests/snappi_tests/bgp/files/fine-tunings.yml L32-L40](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/snappi_tests/bgp/files/fine-tunings.yml#L32-L40) | `nexthop_group: "enabled"` as one tuning of a snappi route-performance run | No checks of the groups |
| [ansible/vars/configdb_jsons/7nodes_cisco/PE1.json L151-L153](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/vars/configdb_jsons/7nodes_cisco/PE1.json#L151-L153) (and the other 7-node profiles) | 7-node SRv6 testbed runs `unified` + frrcfgd with NHG mode | `tests/srv6` on master does not check the groups; open [sonic-mgmt PR 29205](https://github.com/sonic-net/sonic-mgmt/pull/29205) adds SRv6 PIC tests that read APP_DB NHG state on special images |
| [docs/testplan/Next-hop-split-test-plan.md L14-L18](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/Next-hop-split-test-plan.md#L14-L18) | 2021 plan for direct APP_DB writes of `NEXT_HOP_GROUP_TABLE`; it says fpmsyncd has no support. No test implements it | No (no FRR, no fpmsyncd) |
| `tests/crm/test_crm.py` `test_crm_nexthop_group` | Counts SAI groups created by inline routes | No |
| `tests/ipfwd/test_nhop_group.py`, `tests/ecmp/*`, `tests/fib/*` | Inline-mode ECMP, member order, hashing | No (inline mode) |
| Open [sonic-mgmt PR 28757](https://github.com/sonic-net/sonic-mgmt/pull/28757) | Protection NHG switchover | No (another feature) |
| sonic-swss DVS `tests/test_nhg.py` | NhgOrch with direct APP_DB writes | Component level; no FRR or fpmsyncd |

This plan is distinct from the merged BFD for BGP plan and the BGP routing policy (frrcfgd) plan: it does not test BFD sessions or route policy; frrcfgd appears here only as a rendering mode of the `fpm` block.

## Current Implementation Notes

1. **Present on all four branches.** The template, the YANG leaf, the libnl patch (`src/libnl3/patch/0003-Adding-support-for-RTA_NH_ID-attribute.patch`), fpmsyncd and NhgOrch exist on master, `202611`, `202605` and `202511`. Branch differences that a test sees:

   | Difference | master, `202611` | `202605` | `202511` |
   | ---------- | ---------------- | -------- | -------- |
   | fpmsyncd writes a group | on receive | on receive | when a route names it |
   | Group that no route named, after `RTM_DELNEXTHOP` | key stays (G-2) | key stays (G-2) | never written |
   | NhgOrch 1 to N change of a key | SAI ID kept or routes moved ([sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969)) | group rebuilt, routes not moved (G-4) | group rebuilt, routes not moved (G-4) |
   | EVPN routes in NHG mode | inline ([sonic-buildimage PR 29981](https://github.com/sonic-net/sonic-buildimage/pull/29981)) | by ID | by ID |
   | FRR | 10.7.1 | 10.5.4 | 10.4.1 |
   | `keepAround`, `fpm` in `show nexthop-group rib json` | yes | yes | no (no `flags` field either; use `timeToDeletion`, `refCount`, `installed`) |
   | separated + frrcfgd renders | R-F: frrcfgd `frr.conf.j2` (no keep line) | R-F: frrcfgd `frr.conf.j2` (no keep line) | R-Z: `zebra.conf.j2` (keep 1), `frr.conf` removed |
   | `config reload -y` checks the default file with YANG | yes | no | no |
   | ZMQ knob | `SYSTEM_DEFAULTS\|swss_zmq` | `orch_northbond_route_zmq_enabled` | `orch_northbond_route_zmq_enabled` |

2. **Modes.** The `nexthop_group` field is rendered only in separated mode (`zebra.conf.j2`) and frrcfgd mode (frrcfgd `frr.conf.j2`). In `split` and `split-unified`, docker_init.sh appends `no fpm use-next-hop-groups` and `fpm address 127.0.0.1` when the file has no `no fpm use-next-hop-groups` line ([docker_init.sh L57-L65](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L57-L65)). In `unified` without frrcfgd, `gen_frr.conf.j2` includes the docker `frr.conf.j2`, which has no `fpm` line ([gen_frr.conf.j2 L1-L5](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/gen_frr.conf.j2#L1-L5), [frr.conf.j2 L1-L21](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/frr.conf.j2#L1-L21)). The template compares the string with `enabled`; any other value, including `Enabled` and `true`, renders `no fpm use-next-hop-groups`.
3. **The keep timer differs by mode.** `zebra.conf.j2` sets `zebra nexthop-group keep 1`; the frrcfgd `frr.conf.j2` does not, so zebra keeps an unused group for the default 180 s (G-1). The expected results below give both values.
4. **Run-time toggle exists in the code.** `fpm use-next-hop-groups` in vtysh flips `use_nhg` and reconnects the FPM socket; zebra then sends all NHEs and routes again. The HLD and the YANG description say the value is read at boot. This plan changes the mode only with a bgp container start (swss restart, `config reload`, reboot).
5. **Key format.** fpmsyncd writes the zebra ID as a plain decimal string (`to_string(id)`), for example `NEXTHOP_GROUP_TABLE:101`. The HLD examples show `ID127` and say that singletons are written too ([hld_fpmsyncd.md L210-L254](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L210-L254)); the code writes neither (G-5). The tests follow the code.
6. **No recursive group field from fpmsyncd.** zebra replaces a recursive member by its resolution and flattens nested groups ([zebra_nhg.c L3329-L3393](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_nhg.c#L3329-L3393)), and fpmsyncd writes only `nexthop`, `ifname`, `weight`. So a recursive route has a group of resolved next hops; the NhgOrch path for a `nexthop_group` field in `NEXTHOP_GROUP_TABLE` is not reached from FRR.
7. **Group sharing differs from inline mode.** Inline RouteOrch shares one SAI group per member set. In NHG mode the key is the zebra NHE, and NhgOrch creates one SAI group per key. zebra can keep two NHEs with the same members (for example a BGP group and a static group), so NHG mode can use as many or more SAI groups than inline mode; the HLD says the two kinds of group are programmed separately even with the same members ([next_hop_group_hld.md L134](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/ip/next_hop_group_hld.md#L134)). The tests do not expect fewer groups (TC-3.2).
8. **Interface down.** NhgOrch removes the member of a down port from every SAI group at once; APPL_DB changes only when zebra sends a new group or a route update. FRR also reacts at once (staticd and `bgp fast-external-failover`), so 10 s after the port-down a route can still be on its old SAI group with one member fewer or already on a new key. The test accepts both for the port-down step, asserts that no route entry reaches the down next hop, and checks the APPL_DB state after BGP converges (TC-4.2).
9. **A route can arrive before its group in orchagent.** fpmsyncd writes the group before the route, but RouteOrch (priority 5) can run before NhgOrch (priority 0) in the same select pass. RouteOrch then logs ERR `Next hop group <K> does not exist` and retries ([routeorch.cpp L1147](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L1147)). Derived from code, not seen on a device; see Q3 for the LogAnalyzer handling.
10. **Weight.** zebra sends `weight - 1` and fpmsyncd adds 1, so equal-cost BGP members have `weight` `1` in APPL_DB and `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_WEIGHT` `1` in ASIC_DB (derived from code).

## Testbed and Applicability

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t1-lag` (vs) | Sections 1 to 5. 8 T2 neighbors (2-port PortChannels) give 8-way ECMP groups; 16 T0 neighbors give single-path prefixes. Golden config enables `SYSTEM_DEFAULTS\|swss_zmq` on t1 ([generate_golden_config_db.py L1168-L1205](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/library/generate_golden_config_db.py#L1168-L1205)), so this testbed runs ZMQ mode on master |
| KVM `vms-kvm-t0` (vs) | Sections 1 to 5 in non-ZMQ mode. 4 T1 neighbors give 4-way and partial groups |
| Physical t1 / t0 | All sections; section 6 needs hardware |
| KVM `t1-lag-vpp` | Sections 1 to 5 expected to run; section 6 data plane not verified (Q7) |

The vs SAI writes ASIC_DB, so the ASIC_DB checks run on KVM. On vs the Linux kernel forwards the packets with the routes that zebra installs, so a KVM data plane result does not depend on NhgOrch, and [tests/fib/test_fib.py L421-L427](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/fib/test_fib.py#L421-L427) also skips load balancing on vs. Section 6 is therefore HW only.

| Cases | KVM t1-lag | KVM t0 | HW t1/t0 | Multi-ASIC | Priority |
| ----- | ---------- | ------ | -------- | ---------- | -------- |
| TC-1.1 to TC-1.5 | Yes | Yes | Yes | Skipped | P1 |
| TC-1.6 | Yes | Yes | Yes | Skipped | P2 |
| TC-2.1 to TC-2.5 | Yes | Yes | Yes | Skipped | P1 |
| TC-3.1 to TC-3.3 | Yes | Yes | Yes | Skipped | P1 |
| TC-4.1, TC-4.2 | Yes | Yes | Yes | Skipped | P1 |
| TC-4.3 | Yes | Yes | Yes | Skipped | P2 |
| TC-5.1 to TC-5.3 | Yes | Yes | Yes | Skipped | P1 |
| TC-5.4 | Yes | Yes | Yes | Skipped | P2 |
| TC-6.1, TC-6.2 | No (kernel data plane) | No | Yes | Skipped | P1 |

Neighbor type does not matter: all steps run on the DUT. Dual-ToR, VOQ chassis and T2 are not planned. Multi-ASIC DUTs are skipped: the commands use no namespace (`docker exec bgp`, `vtysh`, `sonic-db-cli`), so the module calls `pytest.skip` when `duthost.is_multi_asic` is true ([sonic.py L129](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/devices/sonic.py#L129)). PR testing also runs `t1` modules in `t1_multi_asic_job` on the multi-ASIC KVM testbed `t1-8-lag` ([constant.py L68](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L68), [L106](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L106)), so the module also gets a `skip` entry with the condition `asic_type in ['vs'] and 't1-8-lag' in topo_name` in [tests_mark_conditions_vs_t1_multiasic.yaml](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/conditional_mark/tests_mark_conditions_vs_t1_multiasic.yaml#L1-L5), as the other modules there have.

## Setup and Restore

### Test constants

| Item | Value |
| ---- | ----- |
| Static ECMP prefixes | `198.51.100.0/24`, `2001:db8:5100::/64` |
| Recursive static prefixes | `203.0.113.0/24`, `2001:db8:5200::/64` |
| Work directory on the DUT | `/home/admin/nhg_test/` (created by the fixture, removed at the end) |
| Convergence wait | Poll every 5 s, up to 600 s after a restart or reload, until all BGP sessions of the baseline are `Established` and two reads 10 s apart give the same `ROUTE_TABLE:*` and `NEXTHOP_GROUP_TABLE:*` key counts (plan choice for KVM t1-lag with about 13,000 routes) |
| Group removal wait | 30 s in R-Z (keep timer 1 s plus processing; plan choice); in R-F the keep time T of the `zebra nexthop-group keep` line that S2 records, or 180 s when there is none ([zebra_router.h L232](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_router.h#L232)), plus 30 s |

Preflight fails the module (no change made) when a test prefix is already in FRR or in CONFIG_DB `STATIC_ROUTE`, when not all baseline BGP sessions are `Established`, when the rendering mode is not R-Z or R-F (below), or when a warm or fast restart flag is `true` (below).

### Rendering mode (selects the expectations)

The expectations are chosen by the branch of the image and the two fields, and the fixture confirms the choice on the DUT: R-Z has `/etc/frr/zebra.conf` and no `/etc/frr/frr.conf` in the bgp container, R-F the reverse.

| Branch | `docker_routing_config_mode` | `frr_mgmt_framework_config` | Rendering | File | Keep timer | Source |
| ------ | ---------------------------- | --------------------------- | --------- | ---- | ---------- | ------ |
| master, `202611`, `202605` | `separated` (or not set) | absent or `false` | R-Z | `zebra.conf` from `zebra.conf.j2` | 1 s | [docker_init.sh L72-L99](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L72-L99) |
| master, `202611`, `202605` | `separated` (or not set) | `true` | R-F | `frr.conf` from the frrcfgd `frr.conf.j2` | 180 s | same lines; [202605 L59-L86](https://github.com/sonic-net/sonic-buildimage/blob/ba93c34e15f23163390a338d0b6c088584cacc49/dockers/docker-fpm-frr/docker_init.sh#L59-L86) |
| `202511` | `separated` (or not set) | any | R-Z (`frr.conf` removed) | `zebra.conf` | 1 s | [202511 docker_init.sh L59-L78](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/dockers/docker-fpm-frr/docker_init.sh#L59-L78) |
| all | `unified` | `true` | R-F | `frr.conf` | 180 s | [docker_init.sh L109-L121](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L109-L121), [202511 L87-L98](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/dockers/docker-fpm-frr/docker_init.sh#L87-L98) |
| all | `split`, `split-unified`, or `unified` without frrcfgd | - | not supported, preflight fails | - | - | note 2 |

In this plan, "separated mode" means R-Z and "frrcfgd mode" means R-F.

### Baseline (recorded before any change)

- Running CONFIG_DB: `sonic-cfggen -d --print-data > /home/admin/nhg_test/running_before.json`, plus `sha256sum /etc/sonic/config_db.json`.
- `DEVICE_METADATA|localhost` fields `nexthop_group`, `frr_mgmt_framework_config`, `docker_routing_config_mode`: value **and presence**.
- STATE_DB `WARM_RESTART_ENABLE_TABLE|system`, `WARM_RESTART_ENABLE_TABLE|swss`, `WARM_RESTART_ENABLE_TABLE|bgp` and `FAST_RESTART_ENABLE_TABLE|system`: field `enable`, value **and presence** of the key and the field.
- ZMQ mode: `SYSTEM_DEFAULTS|swss_zmq` `status` and `DEVICE_METADATA|localhost` `orch_northbond_route_zmq_enabled`.
- The `CRM|Config` `polling_interval` (read only; the plan does not change it).
- For every BGP neighbor and interface that a case may shut: the CONFIG_DB row (`BGP_NEIGHBOR|<ip>`, `PORT|<name>` or `PORTCHANNEL|<name>`), field `admin_status` value and presence.
- BGP sessions and state (`show ip bgp summary json`, `show ipv6 bgp summary json`) and the `ROUTE_TABLE:*` prefix set.
- A semantic baseline of the starting mode: for each `ROUTE_TABLE` prefix, its protocol and member set (`nexthop`/`ifname` pairs, read through `NEXTHOP_GROUP_TABLE` when the row names a group), and the set of `NEXTHOP_GROUP_TABLE` keys that no fpmsyncd route names (other producers; empty on a default DUT). Keys and OIDs are not part of a baseline: a cold swss restart flushes APPL_DB and zebra gives new IDs after a restart.

If the DUT starts in NHG mode (the recorded value is `enabled`), the module runs the NHG sections first and TC-1.1 last, and the restore brings back `enabled`. The inline-mode baseline used by TC-1.3 and TC-3.2 is then the state recorded in TC-1.1, not the start state.

### Warm and fast restart flags

swss takes the cold path only when `WARM_RESTART_ENABLE_TABLE|system` and `|swss` `enable` are not `true` and `FAST_RESTART_ENABLE_TABLE|system` `enable` is not `true` ([swss.sh L53-L72](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L53-L72)). Otherwise it does not flush APPL_DB and ASIC_DB ([L429-L439](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L429-L439)) and does not stop or start bgp ([L331-L366](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L331-L366), [L383-L395](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L383-L395)), so the mode would not change and old keys would stay. The bgp container start also reads `WARM_RESTART_ENABLE_TABLE|bgp` ([docker_init.sh L15-L17](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/docker_init.sh#L15-L17)). The plan does not change these flags: preflight fails when any of them is `true`. A swss stop without fast boot writes `FAST_RESTART_ENABLE_TABLE|system` `enable` `false` ([L578-L581](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L578-L581)), also when the field was absent; the fixture restores the recorded presence after every swss restart.

### Mode change procedure (used by TC-1.1 to TC-1.4 and the teardown)

1. Check that the four flags above are not `true`.
2. `sonic-db-cli CONFIG_DB hset "DEVICE_METADATA|localhost" nexthop_group <value>` (or `hdel` for "absent").
3. Record the `StartedAt` of the swss, syncd and bgp containers, and of the `teamd` and `radv` containers when swss starts them. Run `sudo systemctl reset-failed` with no unit, so that the start counters of all units are reset: swss starts its peer syncd and its dependent services, bgp, `radv` when its feature is enabled and `teamd` when ports are present and its feature is enabled ([swss.sh L341-L364](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L341-L364), [L654-L656](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L654-L656), [L676-L678](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L676-L678)), and `restart_service_with_startlimit_guard()` resets only the service it restarts ([dut_utils.py L194-L207](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L194-L207), [L219-L222](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L219-L222)), while bgp, `teamd` and `radv` have `StartLimitBurst=3` in 1200 s ([bgp.service.j2 L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/bgp.service.j2#L13-L14), [teamd.service.j2 L14-L15](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/teamd.service.j2#L14-L15), [radv.service.j2 L7-L8](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/radv.service.j2#L7-L8)). TC-1.1 to TC-1.3 alone restart swss 5 times, so without the reset systemd refuses the 4th `teamd` start in 1200 s, the PortChannels stay down and BGP does not converge.
4. `restart_service_with_startlimit_guard(duthost, "swss")` ([dut_utils.py L170](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L170)).
5. Restore the recorded presence of `FAST_RESTART_ENABLE_TABLE|system` `enable` (`hdel` the field, or `del` the key, when it was absent).
6. Check the cold path: the `StartedAt` of swss, syncd and bgp, and of `teamd` and `radv` when step 3 recorded them, are all newer than step 3 (the warm or fast path does not restart bgp); `systemctl is-active` is `active` for each of these services.
7. Wait for convergence.

This changes only the running CONFIG_DB; `/etc/sonic/config_db.json` is not written.

### Shutting a neighbor or a link

- BGP neighbor (TC-2.4, TC-4.1, TC-6.2): `vtysh -c "configure terminal" -c "router bgp <asn>" -c "neighbor <ip> shutdown"`, restored with `no neighbor <ip> shutdown`. CONFIG_DB is not touched. `config bgp shutdown/startup neighbor` is not used: `startup` writes `admin_status` `up` into `BGP_NEIGHBOR|<ip>` ([config/main.py L853-L859](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L853-L859)), which changes a row that had no `admin_status`.
- Interface (TC-4.2): only an interface whose CONFIG_DB row has `admin_status` present with value `up` is chosen (the case fails with a message when none exists). `config interface shutdown <name>` and `config interface startup <name>` then restore the same value and presence (`startup` writes `admin_status` `up`, [config/main.py L6030-L6046](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L6030-L6046)).

### Restore (module teardown, in `finally`)

| Artifact | Written by | Restore | Verify |
| -------- | ---------- | ------- | ------ |
| `DEVICE_METADATA\|localhost` `nexthop_group` | TC-1.x, all sections | `hset` the recorded value, or `hdel` if it was absent, then the mode change procedure | `hget` equals the record (absent stays absent); S1 `useNHG` matches; the semantic baseline of the starting mode matches (prefix set, protocol and member set per prefix, keys of other producers) |
| `FAST_RESTART_ENABLE_TABLE\|system` `enable` | every swss restart (swss.sh) | recorded value, or `hdel`/`del` when absent (step 5 above) | value and presence equal the record |
| `STATIC_ROUTE\|198.51.100.0/24` and the other test prefixes | TC-2.2, TC-2.3, TC-2.4, TC-4.3 | delete only the keys the test created (also after a partial setup) | absent in CONFIG_DB, FRR and `ROUTE_TABLE` |
| FRR `neighbor <ip> shutdown` | TC-2.4, TC-4.1, TC-6.2 | `no neighbor <ip> shutdown` for each tracked neighbor | session `Established`; `BGP_NEIGHBOR\|<ip>` `admin_status` value and presence equal the record |
| Interface `admin_status` | TC-4.2 | `config interface startup <name>` for each tracked interface | CONFIG_DB `admin_status` = `up` (as recorded); `oper_status` `up`; BGP `Established` |
| `/etc/sonic/config_db.json` | TC-5.4 only | copy back the backup taken before the case | `sha256sum` equals the baseline |
| Files in `/home/admin/nhg_test/` | fixture | `rm -rf` at the end | directory absent |
| Service start counters | restarts | `sudo systemctl reset-failed` (all units) before each swss restart (mode change procedure step 3, TC-5.2), the guard helper for swss and bgp; `config reload` resets failed units ([config/main.py L2600](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2600)) | `systemctl is-active swss syncd bgp` = `active`, and `teamd` and `radv` when swss starts them |

The module never runs `config save`. Restarts per module: TC-1.1 to TC-1.4 and the teardown use the mode change procedure (one swss restart for each parameter value, which also starts syncd, bgp, and `teamd` and `radv` when enabled), TC-5.1 one bgp restart, TC-5.2 one swss restart, TC-5.3 two `config reload`, TC-5.4 one reboot and one `config reload`.

### Standard checks

| Check | How | Fails when |
| ----- | --- | ---------- |
| **S1 FPM mode** | `vtysh -c "show fpm status json"` | `connected` is not `true`, `disabled` is not `false`, or `useNHG` differs from the mode under test |
| **S2 Rendered config** | R-Z: `docker exec bgp grep -nE "^(no )?fpm use-next-hop-groups$\|^fpm address\|^zebra nexthop-group keep" /etc/frr/zebra.conf`; R-F: the same on `/etc/frr/frr.conf`; and `vtysh -c "show running-config"` | NHG mode: the file has no `fpm use-next-hop-groups` line or the running config has `no fpm use-next-hop-groups`; inline mode: the reverse. R-Z: no `zebra nexthop-group keep 1` in the file and the running config. R-F: the keep line is recorded, not asserted (G-1) |
| **S3 Route to group** | For each selected FRR route (`show ip route json`, `show ipv6 route json`) with two or more nexthops that have `fib` `true`: `ROUTE_TABLE:<prefix>` `nexthop_group` == `installedNexthopGroupId`; non-ZMQ: no `nexthop`/`ifname` field; ZMQ: `nexthop` and `ifname` are `""`. `NEXTHOP_GROUP_TABLE:<K>`: the `nexthop` list and `ifname` list are the FRR `fib` nexthops (as sets of `ip`/`interfaceName` pairs), `weight` is `1` for each member | any route names another ID or no group, or a member set differs |
| **S4 ASIC** | For each key K with two or more members: the `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` of every route that names K is the same OID, that OID is an `ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP` key with `SAI_NEXT_HOP_GROUP_ATTR_TYPE` `SAI_NEXT_HOP_GROUP_TYPE_ECMP`, and it has one `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER` per K member whose `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID` is the `SAI_OBJECT_TYPE_NEXT_HOP` with that `SAI_NEXT_HOP_ATTR_IP`; two keys never share an OID | any mismatch |
| **S5 No leftover, no dangling** | (a) Every `nexthop_group` value in `ROUTE_TABLE` is a `NEXTHOP_GROUP_TABLE` key. (b) Each key that no `ROUTE_TABLE` row names (keys of other producers in the baseline excluded) is classified with `vtysh -c "show nexthop-group rib <K> json"` (fields `refCount`, `timeToDeletion`, `installed`; present on 10.4.1, 10.5.4 and 10.7.1): **retained** when zebra has K with `timeToDeletion` set (inside the keep timer, [zebra_nhg.c L1808-L1835](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_nhg.c#L1808-L1835)); **live, unnamed** when zebra has K `installed` without a timer; **leftover** when zebra has no NHE K. Retained keys are read again after the group removal wait and must then be gone from APPL_DB or named by a route | (a) a dangling reference; (b) a leftover key (G-2, or after TC-5.1 Q4), or a retained key still unnamed after the removal wait. Live, unnamed keys are reported with their FRR state, not failed |
| **S6 Logs** | LogAnalyzer for the case. Errors: fpmsyncd `NextHop group id <n> not found. Dropping the route`, `NextHop group is incomplete`, `Nexthop group without an ID received from the zebra`; orchagent `has both nexthop_group and ips/aliases`, `Failed to create next hop group`, `rollback to`; syncd ERR. RouteOrch `Next hop group <K> does not exist` is counted and passes only if K is in `NEXTHOP_GROUP_TABLE` within 10 s (note 9, Q3) | any listed line |
| **S7 Baseline intact** | BGP sessions as in the baseline, the same `ROUTE_TABLE` prefixes (test prefixes excluded) | missing prefix or session |

## Test Cases

Each case starts from NHG mode (TC-1.2 done) unless it says otherwise, and ends with S6 and S7. S5 is not part of any case: TC-2.5 runs it as its own test after each state change, so that a failure from G-2 or Q4 does not hide the other checks of a case. ZMQ mode is not changed by the plan; each check uses the field set of the recorded mode.

### 1. Enable, Disable and Configuration Input

#### TC-1.1 Default is inline mode

Parametrized: absent, `disabled`. Each parameter is applied with the mode change procedure, whatever the start mode, so both values are rendered and checked on every DUT.

1. Mode change procedure with the parameter.
2. Run S1, S2. Read `NEXTHOP_GROUP_TABLE:*` and five ECMP routes of S3's selection (routes with two or more `fib` nexthops).
3. Record the inline-mode semantic baseline, the ASIC_DB `SAI_OBJECT_TYPE_NEXT_HOP_GROUP` count (N_inline) and `crm show resources all` `nexthop_group` used.

Expected:

- S1 `useNHG` `false`; S2 inline: the rendered file has `no fpm use-next-hop-groups` and `fpm address 127.0.0.1` (R-Z also `zebra nexthop-group keep 1`); the running config has `no fpm use-next-hop-groups`.
- No `NEXTHOP_GROUP_TABLE` key is written by fpmsyncd: dplane_fpm_sonic drops the next-hop operations ([dplane_fpm_sonic.c L3828-L3836](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3828-L3836)); any key present belongs to another producer and is recorded in the inline baseline (none on a default DUT).
- For the absent parameter, `hget DEVICE_METADATA|localhost nexthop_group` is empty.
- Each ECMP `ROUTE_TABLE` row has `nexthop` with two or more comma-separated addresses, `ifname` with as many names, and no `nexthop_group` (ZMQ: `nexthop_group` `""`).

Fails on an image where the template or the dplane module enables NHG by default.

#### TC-1.2 Enable

1. From TC-1.1, mode change procedure with `enabled`.
2. S1, S2, S3, S4, S7.

Expected:

- R-Z: `zebra.conf` has `fpm use-next-hop-groups`, then `fpm address 127.0.0.1` and `zebra nexthop-group keep 1` ([zebra.conf.j2 L18-L30](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/zebra/zebra.conf.j2#L18-L30)); the running config has no `no fpm use-next-hop-groups` and has `zebra nexthop-group keep 1`. R-F: `frr.conf` has `fpm use-next-hop-groups` and `fpm address 127.0.0.1`; the keep line is recorded (G-1).
- `show fpm status json`: `{"connected": true, "useNHG": true, "useRouteReplace": true, "disabled": false, "address": "127.0.0.1", "port": 2620}`.
- `NEXTHOP_GROUP_TABLE` has at least one key per address family (t1-lag: the 8-member T2 group; t0: the 4-member T1 group); S3 and S4 pass; the `ROUTE_TABLE` prefix set equals the baseline; per prefix, the member set equals the inline baseline of TC-1.1 (same routes, now through groups). Record the NHG-mode semantic baseline.

Example on t1-lag (non-ZMQ; prefix, addresses and IDs are placeholders):

```text
$ sonic-db-cli APPL_DB hgetall "ROUTE_TABLE:<T2 prefix>"
{'protocol': 'bgp', 'nexthop_group': '412'}
$ sonic-db-cli APPL_DB hgetall "NEXTHOP_GROUP_TABLE:412"
{'nexthop': '<T2 nbr 1>,<T2 nbr 2>,...,<T2 nbr 8>', 'ifname': '<PortChannel 1>,...,<PortChannel 8>', 'weight': '1,1,1,1,1,1,1,1'}
$ vtysh -c "show nexthop-group rib 412 json"
{"412": {"refCount": ..., "nexthopCount": 8, "valid": true, "installed": true, "depends": [...], "nexthops": [...]}}
```

#### TC-1.3 Disable leaves no group

Parametrized: `disabled`, absent (`hdel`).

1. From TC-1.2 (record the NHG-mode ASIC_DB group count N_nhg), mode change procedure with the parameter.
2. S1, S2, and the checks of TC-1.1.

Expected: TC-1.1 expectations; the `NEXTHOP_GROUP_TABLE` keys equal the keys of other producers in the inline baseline of TC-1.1 (none on a default DUT); no `ROUTE_TABLE` row has a non-empty `nexthop_group`; per prefix, the member set equals the inline baseline; the ASIC_DB group count equals N_inline of TC-1.1; for "absent", `hget DEVICE_METADATA|localhost nexthop_group` is empty (the field is not written back as `disabled`).

Fails when a group or a SAI group of NHG mode survives the disable.

#### TC-1.4 Invalid value at run time

Parametrized value: `Enabled`, `true`, `on`.

1. Render check (no DUT change): `sonic-cfggen -d --print-data` on the host, set `DEVICE_METADATA.localhost.nexthop_group` to each of absent, `disabled`, `enabled` and the parameter in a copy, and render it with the command of `docker_init.sh`: `cat <copy> | docker exec -i bgp sonic-cfggen -j /dev/stdin -y /etc/sonic/constants.yml -t /usr/share/sonic/templates/zebra/zebra.conf.j2`.
2. From TC-1.1, the mode change procedure with `<value>`: its step 2 writes the field with `sonic-db-cli CONFIG_DB hset` (no YANG check on this path).
3. S1, S2. `NEXTHOP_GROUP_TABLE:*`.
4. Set the field back to its baseline; `config apply-patch` with `[{"op": "add", "path": "/DEVICE_METADATA/localhost/nexthop_group", "value": "<value>"}]`.

Expected:

- Step 1: only `enabled` renders `fpm use-next-hop-groups`; absent, `disabled` and the parameter render `no fpm use-next-hop-groups` (the template compares the string with `enabled`).
- Step 3: inline mode as in TC-1.1.
- Step 4: GCU fails (non-zero exit, YANG enum error); the field keeps its baseline value and presence.

#### TC-1.5 Invalid value in a saved file

1. Copy `running_before.json` to `/home/admin/nhg_test/invalid.json` with `"nexthop_group": "true"` in `DEVICE_METADATA.localhost`.
2. Set the LogAnalyzer of the case: `expect_regex` = `.*ERR sonic_yang: Data Loading Failed:.*` with `expected_matches_target` 1 ([loganalyzer.py L171-L173](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/loganalyzer/loganalyzer.py#L171-L173), [L251-L256](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/plugins/loganalyzer/loganalyzer.py#L251-L256)). `config_file_yang_validation()` calls `loadData()` without `quiet` ([config/main.py L1943](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1943), [202511 L1629](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L1629)), so `sonic_yang` logs this line once at ERR on a correct DUT ([sonic_yang_ext.py L999-L1001](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L999-L1001)). The regex does not match the libyang text after the colon, which depends on the libyang version. Any other matched line still fails the case (S6).
3. Record the swss and bgp container `StartedAt` and the CONFIG_DB dump hash. `sudo config reload -y /home/admin/nhg_test/invalid.json`.

Expected: exit code non-zero; output has `fails YANG validation!` ([config/main.py L1946](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1946)); CONFIG_DB hash and both `StartedAt` values unchanged; LogAnalyzer finds the `sonic_yang` line once and no other error. Same on all four branches, because a given file is always checked ([202511 L2087-L2093](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L2087-L2093)). The default file (`config reload -y` without a name) is checked only on master and `202611`; this plan does not write an invalid default file.

Fails when the reload applies the file.

#### TC-1.6 frrcfgd mode renders the `fpm` block

Mode: frrcfgd, rendered only. A t1 or t0 testbed built from minigraph has no frrcfgd BGP tables (`BGP_GLOBALS`), so switching the DUT to frrcfgd mode would drop its BGP sessions; this case therefore makes no DUT change. The open [sonic-mgmt PR 26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) adds a `frr_config_mode` fixture that translates the BGP configuration and switches a t1 or t0 DUT to frrcfgd mode with `config reload`; with it, step 3 can run on such a DUT.

1. In a copy of the running configuration, set `frr_mgmt_framework_config` `true` and `nexthop_group` to absent, `disabled`, `enabled`.
2. Render each copy with the command of `docker_init.sh` for frrcfgd mode: `cat <copy> | docker exec -i bgp sonic-cfggen -j /dev/stdin -y /etc/sonic/constants.yml -T /usr/local/sonic/frrcfgd -t /usr/share/sonic/templates/gen_frr.conf.j2`.
3. On a DUT that already runs frrcfgd mode with NHG mode (for example the 7-node SRv6 profiles), run S1, S2 on `/etc/frr/frr.conf`, and record `vtysh -c "show running-config"` lines `zebra nexthop-group keep`.

Expected:

- Step 2: `enabled` gives `fpm use-next-hop-groups` and `fpm address 127.0.0.1`; absent and `disabled` give `no fpm use-next-hop-groups` and `fpm address 127.0.0.1` ([frrcfgd frr.conf.j2 L13-L23](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/frr/frr.conf.j2#L13-L23)); no output has a `zebra nexthop-group keep` line. On `202511`, separated + frrcfgd still renders `zebra.conf.j2` ([202511 docker_init.sh L59-L78](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/dockers/docker-fpm-frr/docker_init.sh#L59-L78)), which TC-1.4 step 1 covers; step 2 is the `unified` path there.
- Step 3: S1 `useNHG` `true`; the keep line is recorded, not asserted (the code gives none, so zebra keeps 180 s; G-1, Q1). With [sonic-buildimage PR 28543](https://github.com/sonic-net/sonic-buildimage/pull/28543) and `nexthop_group_keep_time` set, the line is `zebra nexthop-group keep <N>`; TC-4.3 takes its R-F wait from the recorded line.

### 2. fpmsyncd and APPL_DB

#### TC-2.1 ECMP routes name one shared group (IPv4 and IPv6)

Parametrized: IPv4, IPv6.

1. From TC-1.2, select all BGP routes with two or more `fib` nexthops.
2. Run S3. Group the routes by `installedNexthopGroupId`.

Expected:

- S3 passes for every selected route; keys are decimal strings (`^[0-9]+$`), not `ID<n>`.
- The number of distinct `nexthop_group` values among the selected routes equals the number of distinct installed IDs, and each key is named by the same routes as its installed ID.
- On t1-lag the T2 routes of one family share one key whose member list has the 8 T2 PortChannels; the count of routes per key equals the FRR count for that ID (recorded).

Fails when fpmsyncd writes inline fields for a group, writes another ID, or creates one key per route.

#### TC-2.2 Single next hop routes stay inline

1. Select BGP routes with exactly one `fib` nexthop (t1-lag: T0 prefixes; t0: none expected, so add the static route `STATIC_ROUTE|198.51.100.0/24` `nexthop` = one neighbor address and use it). If no route is found, the case fails (it does not skip).
2. For each, read `ROUTE_TABLE:<prefix>` and the route's installed ID.

Expected: `ROUTE_TABLE` has `nexthop` (one address) and `ifname` (one name) and no `nexthop_group` (ZMQ: `""`); no `NEXTHOP_GROUP_TABLE:<installed ID>` key ([routesync.cpp L2871-L2884](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L2871-L2884), [L3047-L3083](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3047-L3083)). The ASIC route entry `NEXT_HOP_ID` is a `SAI_OBJECT_TYPE_NEXT_HOP`.

#### TC-2.3 Static ECMP route

1. Pick two neighbor addresses of different ECMP members (t1-lag: two T2 PortChannel neighbors). Add `STATIC_ROUTE|198.51.100.0/24` with `nexthop` = `<a>,<b>` and `STATIC_ROUTE|2001:db8:5100::/64` with the IPv6 neighbors.
2. Wait 30 s. Read FRR, `ROUTE_TABLE`, the key K and ASIC_DB.

Expected: FRR `198.51.100.0/24` is `static` with two `fib` nexthops; `ROUTE_TABLE` has `protocol` `static` and `nexthop_group` = installed ID K; `NEXTHOP_GROUP_TABLE:K` lists `<a>` and `<b>`; S4 passes for K with 2 members. Record whether K equals a BGP key (zebra NHEs carry the route type, so a separate key is expected; observation only).

#### TC-2.4 Recursive static route follows next-hop tracking

1. Pick a BGP ECMP prefix P (IPv4 prefix length up to /30; IPv6 up to /126) that is not connected, and its first host address H. Add `STATIC_ROUTE|203.0.113.0/24` `nexthop` = H (and the IPv6 pair).
2. Read FRR `show ip route 203.0.113.0/24 json`, `ROUTE_TABLE`, K and ASIC_DB.
3. Shut the IPv4 and IPv6 sessions of one member of P in FRR (see [Shutting a neighbor or a link](#shutting-a-neighbor-or-a-link)); track them. Wait for FRR to show P with one member fewer.
4. Read again. `no neighbor <ip> shutdown` for both; wait for convergence; read again.

Expected:

- Step 2: FRR shows the route `recursive` via H, resolved over the members of P; `ROUTE_TABLE:203.0.113.0/24` names K; `NEXTHOP_GROUP_TABLE:K` lists the resolved members of P (directly connected addresses), never H and never a `nexthop_group` field (note 6).
- Step 4 (shut): the route names a key whose members are P's members minus the shut neighbor; the old key is then handled by S5 (TC-2.5): it may be retained inside the keep timer or still named by other routes.
- Step 4 (startup): members equal step 2 again (the key may differ).

Fails when the static route keeps the old members after the BGP change (no NHT update reaches APPL_DB).

#### TC-2.5 No orphan or dangling group

Parametrized by the state it follows: after TC-1.2, TC-2.3, TC-2.4 (each step), TC-4.1, TC-4.2, TC-4.3, TC-5.1, TC-5.2, TC-5.3 and TC-5.4.

1. Run S5.

Expected: no dangling reference and no leftover key (S5). Keys retained by zebra inside the keep timer, and keys still named by other routes, are not leftovers; live, unnamed keys are reported. On `202605`, `202611` and master a group that zebra sends and deletes before any route names it stays in APPL_DB with no NHE in zebra (G-2). No mark is proposed; a leftover here is evidence for G-2 (after TC-5.1, also for Q4).

### 3. NhgOrch and ASIC_DB

#### TC-3.1 One SAI group per key, shared by its routes

1. From TC-1.2, run S4 for every key.

Expected: S4 passes. Each member has `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_WEIGHT` `1` (note 10). Two keys with the same member set (for example the static group of TC-2.3 and a BGP group) have two OIDs.

#### TC-3.2 Group count and CRM against inline mode

1. In inline mode (TC-1.1) and in NHG mode (TC-1.2), wait the recorded `CRM|Config` `polling_interval` plus 20 s (the plan does not change the interval), then read `crm show resources all` `nexthop_group` used, the ASIC_DB `SAI_OBJECT_TYPE_NEXT_HOP_GROUP` count, and the number of keys with two or more members.

Expected: in each mode, CRM `nexthop_group` used equals the ASIC_DB group count; in NHG mode the ASIC_DB group count equals the number of keys with two or more members plus the groups that RouteOrch owns for routes that do not come from fpmsyncd (expected 0 on KVM t1-lag and t0; recorded). The ratio N_nhg / N_inline is recorded; the test does not expect it to be below 1 (note 7).

#### TC-3.3 Many routes share one group

Parametrized by topology: t1-lag uses the 8-member T2 group, t0 the 4-member T1 group (the topologies have 8 T2 and 4 T1 neighbors, [topo_t0.yml L36-L52](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/vars/topo_t0.yml#L36-L52)). In general: the IPv4 key K_max with the most members (N) among the BGP keys, and among those the one named by the most routes.

1. From TC-2.1, count the `ROUTE_TABLE` rows that name K_max (R).
2. Count the ASIC route entries whose `NEXT_HOP_ID` is the OID of K_max.

Expected: both counts equal the number of FRR routes with `installedNexthopGroupId` = K_max; the OID has N members (8 on t1-lag, 4 on t0). Record R and the time from swss start to the last route in ASIC_DB in both modes (measurement only).

### 4. Topology Changes

#### TC-4.1 BGP neighbor down and up

1. From TC-1.2, record for one ECMP neighbor N (t1-lag: one T2; t0: one T1) the keys that have N as a member and the routes that name them.
2. Shut the IPv4 and IPv6 sessions of N in FRR (see [Shutting a neighbor or a link](#shutting-a-neighbor-or-a-link)); track them. Wait until FRR shows the routes without N.
3. Read `ROUTE_TABLE`, `NEXTHOP_GROUP_TABLE`, ASIC_DB; wait the group removal wait; read again.
4. `no neighbor <ip> shutdown` for both; wait for convergence; read again.

Expected:

- Step 3: every affected route names a key whose members are the old members minus N; S3 and S4 pass; the ASIC group of each such route has the old member count minus 1. Record whether the route kept its key (in-place group update) or moved to a new key; both are accepted, because zebra decides it ([hld_fpmsyncd.md L66](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L66)). After the removal wait, an old key that no route names and that zebra no longer has is gone from APPL_DB and its SAI group from ASIC_DB; an old key still named by other routes stays (S5 classifies the rest).
- Step 4: member sets equal step 1; the ASIC_DB group count equals the step 1 count.
- S6: no fpmsyncd `Dropping the route` line.

#### TC-4.2 Link down and up

1. From TC-1.2 and TC-2.3 (static ECMP route over `<a>`, `<b>`), shut the PortChannel (or port) of `<a>`: `config interface shutdown <if>`. Track `<if>` for restore.
2. 10 s after the shutdown, read the ASIC route entries of the test prefix and of the BGP routes whose keys had `<a>`, and the members of their `NEXT_HOP_ID` groups.
3. Wait for BGP to converge; read APPL_DB and ASIC_DB.
4. `config interface startup <if>`; wait for convergence; read again.

Expected:

- Step 2: no ASIC route entry of these routes reaches `<a>` (neither its `NEXT_HOP_ID` nor a member of that group is the next hop of `<a>`). Either result is accepted, and the case records which one occurred: the old SAI groups with one member fewer and the route OIDs kept (NhgOrch removes the down next hop, [nhgorch.cpp L567-L614](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L567-L614)), while `NEXTHOP_GROUP_TABLE:K_s` may still list `<a>`; or the routes on a new key or a single next hop without `<a>`, with K_s and its SAI group possibly gone after the keep timer (note 8). FRR reacts at once too: staticd sends the route again without a gateway that is no longer valid ([static_zebra.c L483-L488](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/staticd/static_zebra.c#L483-L488)), and `bgp fast-external-failover`, on unless configured off, stops the session to `<a>` when its interface goes down ([bgp_zebra.c L286-L300](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/bgpd/bgp_zebra.c#L286-L300)).
- Step 3: BGP routes as in TC-4.1 step 3. For K_s, record whether zebra rewrote the key with one member, moved the route inline, or left it; on master and `202611` no ERR is expected in any of these; on `202605` and `202511` a rewrite of K_s with one member is the case of G-4 (record only).
- Step 4: as TC-4.1 step 4; the test prefix names a key with `<a>` and `<b>` (K_s or a new one) whose SAI group has two members.

#### TC-4.3 Group lifetime after the last route

1. From TC-2.3, record K (the IPv4 static group) and check that the test prefix is its last reference: `198.51.100.0/24` is the only `ROUTE_TABLE` row that names K and the only FRR route with `installedNexthopGroupId` K. If another route also uses K, the case expects K to stay named after step 2 and asserts nothing about its removal.
2. Delete `STATIC_ROUTE|198.51.100.0/24` and the IPv6 key.
3. Poll `vtysh -c "show nexthop-group rib <K> json"`, `NEXTHOP_GROUP_TABLE:<K>` and its SAI OID every 1 s.

Expected (K had no other reference): the route is gone from `ROUTE_TABLE` within 10 s; zebra shows K with `timeToDeletion` set while the keep timer runs ([zebra_nhg.c L1808-L1835](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_nhg.c#L1808-L1835)); R-Z: K is gone from FRR, APPL_DB and ASIC_DB within 30 s (keep 1 s); R-F (only on a DUT that already runs it, TC-1.6 step 3): with T the keep time of the recorded `zebra nexthop-group keep` line, or 180 s when there is none, K is gone within T + 30 s and, when T is more than 10 s, stays for at least T - 10 s (G-1). Fails when K stays after the wait (a leaked group).

### 5. Persistence and Restart

#### TC-5.1 bgp container restart

1. From TC-1.2, record the member sets per route (not the keys) and the ASIC group count.
2. `restart_service_with_startlimit_guard(duthost, "bgp")`; wait for convergence.

Expected: S1, S2 (NHG mode, from the CONFIG_DB field), S3, S4; member sets per route equal step 1; the ASIC group count equals step 1. Keys may change, because zebra starts with new IDs. Keys written by the old zebra that no route names after convergence are reported by TC-2.5 (fpmsyncd does not clear `NEXTHOP_GROUP_TABLE` at start and APPL_DB is not flushed on a bgp-only restart; Q4).

#### TC-5.2 swss restart

1. From TC-1.2, run steps 3 to 7 of the mode change procedure without changing the field: `sudo systemctl reset-failed`, `restart_service_with_startlimit_guard(duthost, "swss")`, the cold path check of step 6; wait.

Expected: as TC-5.1; APPL_DB was flushed, so no key of the old zebra can remain.

#### TC-5.3 `config reload` keeps the mode

1. Write `/home/admin/nhg_test/enabled.json`: `running_before.json` with `nexthop_group` `enabled`. `sudo config reload -y /home/admin/nhg_test/enabled.json`; wait.
2. S1 to S4.
3. `sudo config reload -y /home/admin/nhg_test/running_before.json`; wait.

Expected: step 2 NHG mode, all checks pass. Step 3: the recorded mode (inline on a default DUT) and the semantic baseline of that mode (prefix set, member set per prefix, keys of other producers); `sha256sum /etc/sonic/config_db.json` equals the baseline.

#### TC-5.4 Cold reboot with the field saved

1. Back up `/etc/sonic/config_db.json` to `/home/admin/nhg_test/config_db.json.bak` and record its hash. Copy `enabled.json` (TC-5.3) to `/etc/sonic/config_db.json`.
2. `reboot(duthost, localhost, reboot_type="cold")`; wait for critical processes and convergence.
3. S1 to S4.
4. In `finally`: copy the backup back to `/etc/sonic/config_db.json`, check the hash, then `config reload -y /home/admin/nhg_test/running_before.json`.

Expected: step 3 NHG mode, all checks pass. Step 4: hash equals the baseline; the recorded mode is back.

### 6. Data Plane (HW)

The FIB helper of `tests/common/fixtures/fib_utils.py` reads `ifname` and `nexthop` of each `ROUTE_TABLE` row ([fib_utils.py L238-L239](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/fixtures/fib_utils.py#L238-L239)); it fails on NHG rows (G-6). The cases use the same output format with a helper that resolves `nexthop_group` through `NEXTHOP_GROUP_TABLE`.

#### TC-6.1 Forwarding and load sharing

Parametrized: inline mode, NHG mode; IPv4, IPv6.

1. Select one prefix per key with two or more members (all such keys, at most 20 per family; plan choice). Build a FIB file with only these prefixes, using the NHG-aware helper.
2. Run `fib_test.FibTest` with `test_balancing` `True` and `balancing_test_number` = the number of selected prefixes. The default is 1, so without it FibTest checks the balance of only one route ([fib_test.py L150-L156](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/roles/test/files/ptftests/fib_test.py#L150-L156), [L271-L314](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/roles/test/files/ptftests/fib_test.py#L271-L314)).

Expected: every packet leaves on a port of an expected port group; for each selected prefix, each member gets its share within the default balancing range 0.25, with 625 packets per expected port ([fib_test.py L76-L77](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/roles/test/files/ptftests/fib_test.py#L76-L77), [L303](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/ansible/roles/test/files/ptftests/fib_test.py#L303)). NHG and inline mode give the same pass result.

#### TC-6.2 Member removal under traffic

Parametrized by topology: the group K_max of TC-3.3 with N members (t1: 8 T2 neighbors; t0: 4 T1 neighbors).

1. In NHG mode, send PTF traffic to a prefix of K_max. Shut one member neighbor in FRR (see [Shutting a neighbor or a link](#shutting-a-neighbor-or-a-link)). After S3 and S4 show N-1 members, run the balancing test of TC-6.1 for that prefix again. `no neighbor <ip> shutdown`.

Expected: after the change, no packet leaves on the ports of the shut neighbor; the N-1 others share within 0.25. The loss during the change is recorded (not a pass criterion).

## HLD Traceability

| HLD item | Test cases |
| -------- | ---------- |
| Requirements: fpmsyncd handles `RTM_NEWNEXTHOP`/`RTM_DELNEXTHOP`, sets `nexthop_group`, disabled by default ([hld_fpmsyncd.md L73-L86](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L73-L86)) | TC-1.1, TC-1.2, TC-2.1, TC-4.3 |
| APPL_DB example and flow ([L202-L254](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L202-L254)) | TC-2.1, TC-2.2 (key format and singletons follow the code, G-5) |
| NhgOrch handling, port down, temporary groups ([L269-L294](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L269-L294)) | TC-3.1, TC-3.3, TC-4.2 (temporary groups: Q8) |
| Configuration and template ([L302-L360](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L302-L360)) | TC-1.1 to TC-1.6, TC-5.3, TC-5.4 |
| CONFIG_DB schema ([L485-L521](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L485-L521)) | TC-1.3, TC-1.4, TC-1.5 |
| APPL_DB schema ([L522-L561](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L522-L561)) | TC-2.1 to TC-2.4 |
| Warmboot and fastboot ([L563-L577](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L563-L577)) | Out of scope; G-3, Q5 |
| HLD config tests ([L597-L622](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L597-L622)) | TC-1.1, TC-1.2, TC-1.3, TC-5.4 (the Klish CLI steps are not in sonic-utilities; G-5) |
| HLD system tests, multiple and single next hops ([L624-L716](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L624-L716)) | TC-2.1, TC-2.2, TC-2.3, TC-4.1 |
| Run-time enable/disable not supported ([L763-L766](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L763-L766)) | Mode change only with a container start (TC-1.x); Q6 |
| Route waits for a missing group; both fields ignored ([next_hop_group_hld.md L126-L136](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/ip/next_hop_group_hld.md#L126-L136)) | S6 (note 9), TC-4.1 |

## Open Questions

1. **Keep timer in frrcfgd mode (G-1).** Should the frrcfgd `frr.conf.j2` render `zebra nexthop-group keep 1` like `zebra.conf.j2`? TC-1.6 and TC-4.3 record 180 s today. G-1 is tracked in [sonic-buildimage issue 28482](https://github.com/sonic-net/sonic-buildimage/issues/28482); the open [sonic-buildimage PR 28543](https://github.com/sonic-net/sonic-buildimage/pull/28543) adds the opt-in field `nexthop_group_keep_time`, so a DUT without the field still keeps 180 s.
2. **Groups that no route names (G-2).** On `202605` and later, fpmsyncd writes a group when it receives it but deletes the key only if a route named it. Should fpmsyncd delete such keys, or write a group only when a route names it, as `202511` does? Filed as [sonic-swss issue 5350](https://github.com/sonic-net/sonic-swss/issues/5350).
3. **ERR for a transient missing group (note 9).** In NHG mode RouteOrch can log `Next hop group <K> does not exist` at ERR before NhgOrch has the group. Should LogAnalyzer ignore it in NHG mode, or should RouteOrch log it at INFO as it does in `addRoute` ([routeorch.cpp L2404](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2404))? The plan counts it and passes only if the key appears within 10 s.
4. **bgp-only restart.** On a bgp container restart, APPL_DB is not flushed and zebra starts new IDs. Does anything remove the keys of the old zebra (TC-5.1 S5)? Not verified on a device.
5. **Warm reboot guard (G-3).** The HLD says NHG mode has no warm boot support, but `warm-reboot`/`fast-reboot` do not check `nexthop_group`. Should they refuse, and should this plan add a negative case for it?
6. **Run-time toggle.** dplane_fpm_sonic accepts `fpm use-next-hop-groups` at run time and resyncs (note 4). Is a case wanted for it, or should the command be blocked in SONiC?
7. **VPP data plane.** Can section 6 run on KVM `t1-lag-vpp`, where VPP forwards with the SAI groups?
8. **Group table full.** Is a hardware case for temporary groups (NhgOrch, table full) wanted, and on which platform?
9. **`202605` and `202511` without [sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969) (G-4).** Does zebra ever rewrite a group in place between one and several members through FPM? If yes, a backport request or an issue is needed before TC-4.2 can assert on those branches.
10. **PR test jobs.** Should the module run in `pr_test_scripts.yaml` for KVM t1-lag and t0 (it changes the mode with about 9 swss restarts, 1 bgp restart, 3 `config reload` and 1 reboot per run)? In either case it skips multi-ASIC DUTs and has a `skip` entry in `tests_mark_conditions_vs_t1_multiasic.yaml`, because `t1_checker` also runs `t1` modules in `t1_multi_asic_job` on `t1-8-lag` ([constant.py L68](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L68), [L106](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/impacted_area_testing/constant.py#L106)).

## Bugs and Gaps Found

Only differences with code evidence are listed. G-1 is tracked in [sonic-buildimage issue 28482](https://github.com/sonic-net/sonic-buildimage/issues/28482), G-2 is filed as [sonic-swss issue 5350](https://github.com/sonic-net/sonic-swss/issues/5350) and G-6 as [sonic-mgmt issue 30172](https://github.com/sonic-net/sonic-mgmt/issues/30172); for the others the owners are asked in the open questions.

| ID | Gap | Evidence | Seen by |
| -- | --- | -------- | ------- |
| G-1 | frrcfgd mode has no `zebra nexthop-group keep 1`, so an unused group lives 180 s in zebra, APPL_DB and ASIC_DB instead of 1 s. This affects master, `202611` and `202605` in separated + frrcfgd mode and all branches in `unified` + frrcfgd (the 7-node SRv6 profiles run this way). Tracked in [sonic-buildimage issue 28482](https://github.com/sonic-net/sonic-buildimage/issues/28482); the open [sonic-buildimage PR 28543](https://github.com/sonic-net/sonic-buildimage/pull/28543) adds `DEVICE_METADATA\|localhost` `nexthop_group_keep_time` for frrcfgd (`zebra nexthop-group keep <N>`, nothing rendered when the field is absent) | [zebra.conf.j2 L30](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/dockers/docker-fpm-frr/frr/zebra/zebra.conf.j2#L30) vs [frrcfgd frr.conf.j2 L13-L23](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr-mgmt-framework/templates/frr/frr.conf.j2#L13-L23) (no keep line in the 44-line file); default [zebra_router.h L232](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_router.h#L232) | TC-1.6, TC-4.3 |
| G-2 | On `202605` and later, fpmsyncd writes `NEXTHOP_GROUP_TABLE:<id>` on every `RTM_NEWNEXTHOP` with a group, but `deleteNextHopGroup()` deletes the key only when `installed` (a route named it). A group that is deleted before a route names it stays in APPL_DB, and NhgOrch keeps a SAI group for it. `202511` writes only named groups. Introduced by [sonic-swss PR 3605](https://github.com/sonic-net/sonic-swss/pull/3605); the author of [sonic-buildimage PR 29981](https://github.com/sonic-net/sonic-buildimage/pull/29981) describes the same behaviour and works around it for EVPN only. Filed as [sonic-swss issue 5350](https://github.com/sonic-net/sonic-swss/issues/5350) | [routesync.cpp L3031-L3043](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3031-L3043), [L4024-L4042](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L4024-L4042); [202605 L2366-L2378](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/fpmsyncd/routesync.cpp#L2366-L2378); [202611 L2983-L2995](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fpmsyncd/routesync.cpp#L2983-L2995); `202511` [L2031-L2044](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/fpmsyncd/routesync.cpp#L2031-L2044); [dplane_fpm_sonic.c L3855-L3866](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3855-L3866) | TC-2.5 (S5 in all cases) |
| G-3 | NHG mode is documented as not warm-boot capable, and fpmsyncd does not reconcile `NEXTHOP_GROUP_TABLE` on a warm restart, but nothing blocks a warm reboot or a bgp warm restart with NHG mode: `scripts/fast-reboot` (also run as `warm-reboot`) at sonic-utilities 52f86e86 has no `nexthop_group` check | [routesync.cpp L186-L195](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L186-L195), [hld_fpmsyncd.md L570-L572](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L570-L572) | Not tested (out of scope); Q5 |
| G-4 | `202605` and `202511` do not have [sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969): when a key changes between one and several next hops in place, NhgOrch rebuilds the group without moving the routes (that PR reports `removeNeighbor` rv -17 and a leaked group), and they do not have [sonic-swss PR 5244](https://github.com/sonic-net/sonic-swss/pull/5244) (a route on a named one-interface group). Whether FRR produces such an in-place rewrite is not verified | [202605 nhgorch.cpp L1002-L1021](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/nhgorch.cpp#L1002-L1021) vs [master L1297-L1332](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L1297-L1332) | TC-4.2 (record), Q9 |
| G-5 | HLD differs from the code: keys are `ID<n>` in the HLD and plain decimal in the code; the HLD says singletons are written to `NEXTHOP_GROUP_TABLE`, the code keeps them in memory; the HLD names `FEATURE\|nexthop_group` and a Klish `feature next-hop-group` command, while the code uses `DEVICE_METADATA\|localhost` `nexthop_group` and sonic-utilities has no command | [hld_fpmsyncd.md L214](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L214), [L249](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L249), [L317](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L317), [L370-L376](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/pic/hld_fpmsyncd.md#L370-L376); [routesync.cpp L3989-L3992](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3989-L3992), [L3083](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L3083) | TC-2.1, TC-2.2 |
| G-6 | sonic-mgmt `get_fib_info()` reads `v['value']['ifname']` and `['nexthop']` of every `ROUTE_TABLE` row; an NHG row has neither field without ZMQ (`KeyError`) and `""` with ZMQ (no expected port), so `tests/fib` and other users of `fib_info_files` cannot run in NHG mode. Filed as [sonic-mgmt issue 30172](https://github.com/sonic-net/sonic-mgmt/issues/30172) | [fib_utils.py L238-L239](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/fixtures/fib_utils.py#L238-L239) | TC-6.1 (helper change) |
