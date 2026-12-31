# L3VNI over the Default VRF Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/18/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review: TC-4.6 no longer writes the NVO back (the queued delete is not cancelled); TC-7.5 finds the map pair again after the swss warm restart (new view, new OIDs); orchagent add or update line in cases other than TC-3.1; `202611` images have the feature, GCU removes `/VRF` there when `default` is the last row; note 12 corrected; Q4, Q8, Q10, Q11 resolved; two-phase automation (no rig / leaf rig); full links |
| 0.3 | 12/21/2026 | Khozema Miyaji | Address review: TC-4.6 steps 2 to 4 run only when the fixture created both the VTEP and the NVO; TC-7.5 compares the S2 count, not the virtual router keys (named VRFs get new OIDs in the new view); TC-7.6 gives the warm-reboot loss limit with its value and source |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed](#testbed)
- [Setup Configuration](#setup-configuration)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Pre-validation](#pre-validation)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| L3VNI | A VXLAN Network Identifier used for routed (Layer 3) EVPN traffic of one VRF |
| L2VNI | A VNI mapped to a VLAN for bridged EVPN traffic |
| GRT | Global routing table: the Linux main table and the SONiC default VRF |
| Default VRF | The routing instance named `default`. It has no Linux `type vrf` netdevice and uses the switch-owned SAI default virtual router |
| Named VRF | A VRF created with `config vrf add Vrf<name>`. It has a Linux `type vrf` netdevice and its own SAI virtual router |
| Default VR OID | The SAI object ID of the default virtual router (`gVirtualRouterId` in orchagent, read from `SAI_SWITCH_ATTR_DEFAULT_VIRTUAL_ROUTER_ID`). It is opaque; the test reads it from ASIC_DB (see [Standard checks](#standard-checks)) |
| VTEP | VXLAN tunnel end point: `VXLAN_TUNNEL\|<name>` with `src_ip` |
| NVO | EVPN network virtualization overlay: `VXLAN_EVPN_NVO\|<name>` with `source_vtep` |
| RT-2 / RT-5 | EVPN MAC/IP advertisement route / EVPN IP prefix route |
| RMAC | Router MAC carried in an EVPN route for symmetric IRB |
| Split mode | `docker_routing_config_mode` `separated` (or `split`): SONiC does not write the FRR configuration; the operator configures FRR with vtysh |
| frrcfgd mode | `docker_routing_config_mode` `unified` with `frr_mgmt_framework_config` `true`: `frrcfgd` renders FRR configuration from CONFIG_DB |
| FRR leaf rig | The FRR containers on the test server that peer BGP EVPN with the DUT, added by sonic-mgmt PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (`files/vxlan_evpn_l2_leaves.sh`) |
| Feature image | A SONiC image that contains all three merged changes: sonic-swss [#4965](https://github.com/sonic-net/sonic-swss/pull/4965), sonic-utilities [#4900](https://github.com/sonic-net/sonic-utilities/pull/4900) and sonic-buildimage [#30332](https://github.com/sonic-net/sonic-buildimage/pull/30332). Master and `202611` images have them; `202511` images do not (note 1) |

## Introduction

### Objective

SONiC has mapped an L3VNI to a named VRF for a long time (`VRF|<name>` field `vni`). The feature under test lets the operator map one L3VNI to the default VRF (the GRT), so that EVPN RT-5 and RT-2 routes can be exchanged for the global routing table without creating a tenant VRF. The default VRF is only a logical name in SONiC: no Linux VRF device and no extra SAI virtual router is created, and the existing default virtual router is used in the tunnel maps and routes.

This test plan validates, on a sonic-mgmt testbed, that:

1. `config vrf add_vrf_vni_map default <vni>` and `config vrf del_vrf_vni_map default` work and validate their input (range, VLAN-VNI prerequisite, duplicate ownership, in-place change) as the HLD and the merged CLI say;
2. the YANG model accepts the reserved name `default`, so the entry passes GCU and survives `config save` and `config reload`;
3. vrfmgrd, VRFOrch and VxlanVrfMapOrch program APP_DB, STATE_DB and ASIC_DB with the default VR OID and remove the state completely on delete, without creating a Linux VRF device or a second SAI virtual router, and without disturbing the existing GRT;
4. ordering, ownership-transfer and coalesced-update cases converge to the latest valid configuration (pending without partial state, then convergence);
5. the default-VRF L3VNI and a named-VRF L3VNI work at the same time, and the named-VRF behaviour does not change;
6. FRR is configured as the HLD says in split mode and in frrcfgd mode;
7. the mapping persists across `config reload`, container restart, swss warm restart, warm reboot and cold reboot;
8. with BGP EVPN peers, RT-5 and RT-2 routes of the GRT are imported and exported with the L3VNI, traffic is encapsulated and decapsulated with the right VNI, and the route policy that keeps the overlay and underlay apart works.

The HLD section 13 lists unit, DVS and SpyTest scenarios. This plan is the sonic-mgmt (pytest) system-level plan. It reuses the HLD scenario list where it applies and maps each case back to the HLD in [Requirements Traceability](#requirements-traceability).

## Feature Overview

### Configuration schema

No new table is added. The existing `VRF` table and its `vni` field are reused with the reserved key `default` ([HLD 7.7](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L299-L325)).

| DB | Key | Fields | Written by |
| -- | --- | ------ | ---------- |
| CONFIG_DB | `VRF\|default` | `vni` = `1`..`16777215` | `config vrf add_vrf_vni_map default <vni>`, GCU, `config load` |
| APP_DB | `VRF_TABLE:default` | `vni` | vrfmgrd |
| APP_DB | `VXLAN_VRF_TABLE:<vtep>:evpn_map_<vni>_default` | `vni`, `vrf` = `default` | vrfmgrd, after the NVO is known |
| STATE_DB | `VRF_TABLE\|default`, `VRF_OBJECT_TABLE\|default` | `state` = `ok` | vrfmgrd, VRFOrch |
| ASIC_DB | `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY` (2 entries) | `SAI_TUNNEL_MAP_TYPE_VIRTUAL_ROUTER_ID_TO_VNI` with `SAI_TUNNEL_MAP_ENTRY_ATTR_VIRTUAL_ROUTER_ID_KEY` = default VR OID and `SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_VALUE` = `<vni>`; `SAI_TUNNEL_MAP_TYPE_VNI_TO_VIRTUAL_ROUTER_ID` with `SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY` = `<vni>` and `SAI_TUNNEL_MAP_ENTRY_ATTR_VIRTUAL_ROUTER_ID_VALUE` = default VR OID | VxlanVrfMapOrch |
| ASIC_DB | `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID` entry of the L3VNI's VLAN map | Absent while the VNI is an L3VNI: VxlanVrfMapOrch removes it and VxlanTunnelMapOrch does not create it. It is created again (new OID) when the L3 mapping is deleted | VxlanVrfMapOrch, VxlanTunnelMapOrch |

Delete semantics differ from a named VRF:

| Action | Named VRF `VrfX` | Default VRF |
| ------ | ---------------- | ----------- |
| `config vrf del_vrf_vni_map <vrf>` | `VRF\|VrfX` stays, `vni` = `0` | `VRF\|default` row is deleted |
| `show vxlan vrfvnimap` after delete | row hidden (`vni` `0` is skipped) | row gone |
| Linux device | `VrfX` stays | none before or after |
| SAI virtual router | stays | default VR stays (never created or removed) |

### Data path

```text
config vrf add_vrf_vni_map default 29000
  -> CONFIG_DB VRF|default {vni: 29000}
  -> vrfmgrd: validate VNI, skip Linux VRF netdev, publish
       APP_DB VRF_TABLE:default {vni: 29000}
       APP_DB VXLAN_VRF_TABLE:<vtep>:evpn_map_29000_default {vni: 29000, vrf: default}   (only when the NVO exists)
  -> VRFOrch: "default" -> gVirtualRouterId, STATE_DB VRF_OBJECT_TABLE|default state=ok
  -> VxlanVrfMapOrch: VR->VNI and VNI->VR tunnel map entries with the default VR OID;
       the VNI->VLAN entry of VNI 29000 is removed while the VNI is an L3VNI
  -> FRR: frrcfgd mode sends "vrf default" + "vni 29000" with vtysh; split mode: the operator
       configures "vni 29000" at the top level. FRR shows it as the top-level line "vni 29000"
  -> zebra: L3VNI 29000 is Up once the kernel VXLAN device of VNI 29000 (vxlanmgrd, on Bridge
       VLAN 2900) and the SVI Vlan2900 exist; RMAC = Vlan2900 MAC = DUT router MAC
  -> bgpd (default instance, l2vpn evpn, explicit route targets): RT-5 / RT-2 of the GRT with
       L3VNI 29000 -> fpmsyncd -> ROUTE_TABLE:<prefix> (no VRF prefix) -> RouteOrch
       (route vr = default VR OID, tunnel next hop with VNI 29000 and the remote RMAC)
```

FRR has no `vrf default` block for this: zebra keeps the default-VRF L3VNI as the global `vni <vni>` command (see the proposed FRR topotest [FRRouting/frr#22343](https://github.com/FRRouting/frr/pull/22343), open, `r1/frr.conf`). The EVPN route targets of the default VRF are set in the default `router bgp` instance under `address-family l2vpn evpn`.

### Source references

All links are pinned to the merge commit of each change.

| Component | Change | Pinned source |
| --------- | ------ | ------------- |
| HLD | Design, requirements, restrictions, HLD test list | [SONiC 6e74265 l3vni_default_vrf_hld.md](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md): requirements [L84-L97](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L84-L97), delete flow [L283-L297](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L283-L297), CLI [L340-L369](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L340-L369), test list [L390-L470](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L390-L470) |
| CLI | `config vrf` group: `-n/--namespace` option | [sonic-utilities 875672c config/main.py L8601-L8612](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/main.py#L8601-L8612) |
| CLI | `add_vrf_vni_map`: `default` needs no `VRF` row; in-place change rejected; same VNI returns without writing; VLAN-VNI map and ownership checks compare VNI strings | [config/main.py L8690-L8738](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/main.py#L8690-L8738) |
| CLI | `del_vrf_vni_map`: "has no VNI mapping" check; `default` row deleted, named VRF keeps `vni` `0` | [config/main.py L8740-L8762](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/main.py#L8740-L8762) |
| CLI | VTEP, NVO and VLAN-VNI map delete checks | [config/vxlan.py L56-L96, L136-L156, L215-L253, L325-L361](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/vxlan.py#L56-L361) |
| Show | `show vxlan vrfvnimap` reads CONFIG_DB `VRF`, header `VRF`, `VNI`, skips `vni` `0` | [show/vxlan.py L202-L231](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/show/vxlan.py#L202-L231) |
| frrcfgd | `VRF` handler: `vrf <name>` + `vni <vni>`; on delete or `vni` `0`: `no vni <old>` | [sonic-buildimage a892dd5 frrcfgd.py L2611-L2637](https://github.com/sonic-net/sonic-buildimage/blob/a892dd5d4396df2b31bac1ef83190ffbbb1fc77e/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2611-L2637) |
| YANG | `VRF` key pattern `Vrf[a-zA-Z0-9_-]+\|default`; `vni` is `uint32` range `0..16777215`, default `0` | [sonic-buildimage a892dd5 sonic-vrf.yang L30-L56](https://github.com/sonic-net/sonic-buildimage/blob/a892dd5d4396df2b31bac1ef83190ffbbb1fc77e/src/sonic-yang-models/yang-models/sonic-vrf.yang#L30-L56) |
| vrfmgrd | VNI parse and range (`MAX_VNI` = 2^24-1) | [sonic-swss e1aa62a cfgmgr/vrfmgr.cpp L24-L47](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L24-L47) |
| vrfmgrd | Reject invalid VNI, skip Linux netdev for `default`, publish explicit `vni` `0` | [vrfmgr.cpp L355-L420](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L355-L420) |
| vrfmgrd | Discard a superseded DEL of `VRF\|default` | [vrfmgr.cpp L450-L466](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L450-L466) |
| vrfmgrd | NVO update ignored; NVO delete pending while APP_DB NVO remains (the VRF mappings stay) | [vrfmgr.cpp L545-L595](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L545-L595) |
| vrfmgrd | Ownership conflict: pending, one warning | [vrfmgr.cpp L601-L655](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L601-L655) |
| vrfmgrd | Coalesced replacement; `VXLAN_VRF_TABLE` key `<vtep>:evpn_map_<vni>_<vrf>` | [vrfmgr.cpp L690-L762](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L690-L762) |
| VRFOrch | `default` -> `gVirtualRouterId`, no SAI VR create; logical delete | [orchagent/vrforch.cpp L100-L139](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L100-L139), [L248-L259](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L248-L259) |
| VRFOrch | Logical default entry sets `VRF_OBJECT_TABLE\|default` `ok` before the VNI map; VNI map retried while no EVPN VTEP | [vrforch.cpp L117-L139](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L117-L139), [L351-L357](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L351-L357) |
| VxlanVrfMapOrch | Defer a VNI owned by another VRF, or a second map of one VRF | [orchagent/vxlanorch.cpp L2465-L2490](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2465-L2490) |
| VxlanVrfMapOrch | Creates the tunnel in hardware if needed (no VLAN map required); removes the L2 VNI->VLAN entry; counts the map as a tunnel user | [vxlanorch.cpp L2496-L2599](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2496-L2599) |
| VxlanVrfMapOrch | Delete: restores the L2 VNI->VLAN entry of the current VLAN map | [vxlanorch.cpp L2679-L2714](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2679-L2714) |
| VxlanTunnelMapOrch | No VNI->VLAN entry for a VNI that is already an L3VNI | [vxlanorch.cpp L2321-L2335](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2321-L2335) |
| fpmsyncd | EVPN route key: no VRF prefix when the VRF index is 0; host routes without `/32` or `/128` | [fpmsyncd/routesync.cpp L1042-L1080](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/fpmsyncd/routesync.cpp#L1042-L1080) |
| Srv6Orch | `dt_vrf` `default` does not take a VRF reference | [orchagent/srv6orch.cpp L1909](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/srv6orch.cpp#L1909) |
| DVS tests | Component-level tests of the feature (vs) | [tests/test_vrf.py L387-L1200](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/tests/test_vrf.py#L387-L1200) |

## Existing Coverage and Gap Analysis

Checked on sonic-mgmt master `41f26cdbb` on 12/18/2026: `git grep -il -E "l3vni|VNI_TO_VIRTUAL_ROUTER|vrf_vni_map|VXLAN_EVPN_NVO|add_vrf_vni_map" -- tests docs` returns nothing. There is no `docs/testplan/vxlan/` directory yet; the open EVPN plan PR [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) adds it.

| Source | What it covers | Default-VRF L3VNI? |
| ------ | -------------- | ------------------ |
| sonic-mgmt `tests/vxlan/*` (master) | VNET VXLAN, VXLAN decap, ECMP, BFD, CRM, source port range | No. No EVPN, no `VRF\|<x>` `vni` |
| sonic-mgmt `tests/vrf/*` (master) | Named VRF create/bind/forwarding | No. Open PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) changes `TestVrfCreateAndBind` for a `VRF\|default` row in CONFIG_DB |
| Open PR [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) `docs/testplan/vxlan/VxLAN-Single-Homing-Testplan.md` | SpyTest single-homing EVPN plan: L2VNI, L3VNI on named VRFs `Vrf101`..`Vrf104`, `show vxlan vrfvnimap` (TC-03), SAG, BUM, flaps | No. Named VRFs only |
| Open PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) `tests/vxlan/test_vxlan_irb.py` | IRB with FRR EVPN leaves; variant `vrf_l3vni` is symmetric IRB in the named VRF `Vrf-irb` with L3VNI 13110; variant `default` has the SVIs in the default VRF but no L3VNI ([VARIANTS L246](https://github.com/sonic-net/sonic-mgmt/blob/16295672e9dc95eec345290bd549094e80a86fb8/tests/vxlan/test_vxlan_irb.py#L246), [vrf_with_l3vni L448-L468](https://github.com/sonic-net/sonic-mgmt/blob/16295672e9dc95eec345290bd549094e80a86fb8/tests/vxlan/test_vxlan_irb.py#L448-L468)) | No. Named VRF only |
| Open PR [#29645](https://github.com/sonic-net/sonic-mgmt/pull/29645) | SpyTest suite for [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) | No |
| Open PR [#29292](https://github.com/sonic-net/sonic-mgmt/pull/29292) | snappi EVPN type-5 for VNETs | No (VNET, not the GRT) |
| Open PRs [#29590](https://github.com/sonic-net/sonic-mgmt/pull/29590), [#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641), [#29094](https://github.com/sonic-net/sonic-mgmt/pull/29094), [#26752](https://github.com/sonic-net/sonic-mgmt/pull/26752), [#8360](https://github.com/sonic-net/sonic-mgmt/pull/8360) | EVPN multihoming, scale | No |
| sonic-swss DVS `tests/test_vrf.py` ([#4965](https://github.com/sonic-net/sonic-swss/pull/4965)) | vrfmgrd/orchagent lifecycle on vs: add, replay, coalesced change, invalid VNI, max VNI, ownership, ordering, warm restart of swss | Yes, component level in a DVS container. No CLI, no YANG/reload, no FRR, no BGP EVPN routes, no traffic, no reboot |
| sonic-utilities `tests/vxlan_test.py` ([#4900](https://github.com/sonic-net/sonic-utilities/pull/4900)) | CLI lifecycle, validation, show | Yes, unit level with a mock DB |

This plan complements [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) and [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581): it does not repeat their L2VNI, named-VRF or IRB cases. The traffic cases in section 8 reuse the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) FRR leaf rig with a new rig variant (`default_l3vni`) once [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) merges; until then they are written so that they can run on any rig that provides one BGP EVPN peer with a default-VRF L3VNI.

## Scope

### In scope

- CLI `config vrf add_vrf_vni_map default <vni>`, `config vrf del_vrf_vni_map default`, `show vxlan vrfvnimap`.
- YANG validation of `VRF|default` through GCU and `config reload`.
- vrfmgrd, VRFOrch and VxlanVrfMapOrch programming (CONFIG_DB, APP_DB, STATE_DB, ASIC_DB, kernel).
- Negative input: invalid VNI, reserved-name variants, duplicate VNI, VNI already mapped to a named VRF, in-place change, delete without mapping, delete of a VLAN-VNI map in use, NVO or tunnel delete in use.
- Ordering and race handling that a test can force with direct CONFIG_DB writes.
- Coexistence with a named-VRF L3VNI and regression of the named-VRF behaviour.
- FRR in split mode and frrcfgd mode.
- Persistence: `config save`/`config reload`, swss and bgp container restart, swss warm restart, warm reboot, cold reboot.
- RT-5 and RT-2 of the GRT over the L3VNI with BGP EVPN peers; encapsulation and decapsulation; RT-5 export policy; overlay/underlay isolation; BGP next-hop tracking policy.
- Interaction with existing modules: `tests/vrf`, SRv6 `dt_vrf default`, and the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) IRB rig.

### Out of scope

- EVPN protocol behaviour of FRR itself (zebra and bgpd are unchanged by the feature; FRR has a proposed topotest, [FRRouting/frr#22343](https://github.com/FRRouting/frr/pull/22343), still open).
- L2VNI, BUM, MAC mobility and IRB in named VRFs (PR [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214), PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581)).
- EVPN multihoming.
- Route leaking between VRFs beyond one regression case (HLD 12 says the feature adds none).
- Scale of VNIs (HLD 11: one VRF record, existing scale limits apply). Route scale is covered only by one convergence case (TC-8.11).
- IPv6 underlay (IPv6 VTEP source address): the EVPN VTEP of the merged code and of the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) rig is IPv4. The overlay is tested with IPv4 and IPv6.
- Fast reboot: VXLAN with fast reboot is not covered by the HLD; see [Open Questions](#open-questions-for-reviewers).
- Multi-ASIC: only the CLI guard is checked (TC-1.13).
## Current Implementation Notes

Notes from reading the HLD and the merged code, and from read-only probes of a 202511 device (see [Pre-validation](#pre-validation)). Items marked **Gap** are differences that a test will see; they are listed for reviewers and are not yet filed as issues.

1. **Not in 202511; in 202611 and master.** The 202511 image probed on 12/18/2026 (`SONiC.202511I20261217234237`) has none of the three changes: `config vrf add_vrf_vni_map` still requires an existing `VRF` row, `sonic-vrf.yang` still has `pattern "Vrf[a-zA-Z0-9_-]+"`, and the vrfmgrd/orchagent binaries do not contain the new log strings. The `202611` branch has them: on 12/19/2026 sonic-buildimage `202611` ([a150910](https://github.com/sonic-net/sonic-buildimage/commit/a15091085461cd6549fddbf5d80ce11df908920e)) builds sonic-utilities [e01741e3](https://github.com/sonic-net/sonic-utilities/commit/e01741e3786770d35d4d98562f51cbf10896978c) and sonic-swss [3471e9c0](https://github.com/sonic-net/sonic-swss/commit/3471e9c0c2fe21ca6bc691f264f354744129e0d0) (the reviewed `0a87d3ec` also), which contain `875672c` and `e1aa62a`; its [sonic-vrf.yang](https://github.com/sonic-net/sonic-buildimage/blob/a15091085461cd6549fddbf5d80ce11df908920e/src/sonic-yang-models/yang-models/sonic-vrf.yang#L35) has the `|default` pattern and its [rules/frr.mk](https://github.com/sonic-net/sonic-buildimage/blob/a15091085461cd6549fddbf5d80ce11df908920e/rules/frr.mk#L3) has FRR 10.7.1, as master ([b448f2bc rules/frr.mk](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/rules/frr.mk#L3)). So the module runs on `202611` and master images, and the feature gate (see [Automation Notes](#automation-notes)) skips it on older images. One difference: sonic-utilities `e01741e3` does not have the GCU rewrite of key-level removes that empty a table ([sonic-utilities PR 4856](https://github.com/sonic-net/sonic-utilities/pull/4856)), so on `202611` a GCU remove of `/VRF/default` when `default` is the last `VRF` row fails with `EmptyTableError ... Table: VRF` ([generic_updater.py L123-L131](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/generic_config_updater/generic_updater.py#L123-L131)). The GCU remove steps of TC-2.1 and TC-2.2 therefore remove `/VRF` when `default` is the last row (this works on master too).
2. **Gap: show format.** The HLD example of `show vxlan vrfvnimap` has a `VTEP` column ([HLD L355-L365](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L355-L365)). The implementation prints only `VRF` and `VNI` (sonic-utilities [#4900](https://github.com/sonic-net/sonic-utilities/pull/4900) description; the same two columns on the 202511 device). The tests expect the implemented two-column output.
3. **Gap: pending state is not shown.** HLD 7.8 says show commands "expose whether configuration is pending or operational" ([HLD L331](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L331)). `show vxlan vrfvnimap` reads only the CONFIG_DB `VRF` table, so a mapping that is pending (no NVO, ownership conflict) is shown like an active one. STATE_DB does not help either: VRFOrch sets `VRF_OBJECT_TABLE|default` `state` `ok` before the VNI map is done and keeps it `ok` while the map waits for the EVPN VTEP. The tests read APP_DB `VXLAN_VRF_TABLE` and the ASIC_DB tunnel map entries for the operational state.
4. **Whole-row delete.** `del_vrf_vni_map default` deletes the full `VRF|default` row (`mod_entry('VRF', 'default', None)`). PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) reports images that ship a `VRF|default` placeholder row in CONFIG_DB. If any other producer owns fields of that row, the delete removes them too. See [Open Questions](#open-questions-for-reviewers).
5. **Named-VRF delete is stricter now.** `del_vrf_vni_map <VrfX>` without a VNI now fails with `VRF <VrfX> has no VNI mapping`; before [#4900](https://github.com/sonic-net/sonic-utilities/pull/4900) it wrote `vni` `0` silently. Scripts that call it without checking first now fail (PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) checks `VRF|<vrf>` `vni` first, so it is not affected).
6. **Gap: CLI compares VNI strings.** The CLI checks `vni.isdigit()` and the range on the integer, but compares the string with the `VXLAN_TUNNEL_MAP` and `VRF` rows ([config/main.py L8719, L8731](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/main.py#L8714-L8736)). A VNI with leading zeros (`029000`) therefore fails with `VLAN VNI not mapped` although VNI 29000 is mapped, while vrfmgrd canonicalizes `029000` to `29000` when it is written to CONFIG_DB directly (DVS `test_VRFMgr_DefaultVrfCanonicalizesNumericVni`). The same string compare means the CLI duplicate-owner check does not see `029001` and `29001` as the same VNI. TC-1.5 and TC-4.7 record the behaviour.
7. **Interaction with the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) rig.** The IRB rig of PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) checks that `APPL_DB VXLAN_VRF_TABLE:*` is empty at start and waits for all `VXLAN_VRF_TABLE:*` keys to go at teardown ([RIG_STATE L275-L278](https://github.com/sonic-net/sonic-mgmt/blob/16295672e9dc95eec345290bd549094e80a86fb8/tests/vxlan/test_vxlan_irb.py#L275-L278), [undo_l3vni L459-L464](https://github.com/sonic-net/sonic-mgmt/blob/16295672e9dc95eec345290bd549094e80a86fb8/tests/vxlan/test_vxlan_irb.py#L459-L464)). A default-VRF mapping left on the DUT makes that module fail its clean-start check. This plan's teardown must remove the mapping (TC-9.3); if the rig gets a `default_l3vni` variant, those waits should use the exact key.
8. **HLD planned SpyTest.** HLD 13.8 lists SpyTest scenarios. No SpyTest or sonic-mgmt test for the feature exists. This plan covers the HLD 13.8 list with sonic-mgmt pytest cases.
9. **One VTEP.** SONiC supports one `VXLAN_TUNNEL` for EVPN and one `VXLAN_EVPN_NVO`. vrfmgrd ignores an update of an existing NVO to another tunnel ([vrfmgr.cpp L552](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L552)). The fixture reuses an existing VTEP/NVO when one is configured and does not delete it at teardown.
10. **HLD 13.2 item 6 does not match the code; the code is intended.** The HLD says that on an NVO delete that `vxlanmgrd` keeps pending, vrfmgrd "independently withdraws both VRF mappings" ([HLD L406](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L406)). The merged code does the opposite: vrfmgrd keeps the NVO delete pending while APP_DB `VXLAN_EVPN_NVO_TABLE` still has the NVO, so the named and default mappings stay ([vrfmgr.cpp L566-L595](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L566-L595), DVS `test_VRFMgr_NvoDeleteWaitsForAcceptedStateForAllVrfs`). Its comment says that `vxlanmgrd` owns the NVO acceptance ([L576-L586](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L576-L586)), so this is intended (Q11). TC-4.6 expects the code behaviour; the HLD text should be fixed.
11. **The L2 entry of the L3VNI is replaced.** While VNI 29000 is an L3VNI, ASIC_DB has no `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID` entry for it (one decap entry per VNI). It comes back with a new OID when the L3 mapping is deleted. Tests that compare VLAN-VNI map OIDs before and after must allow this.
12. **A `vni` `0` row for `default` needs two CLI steps to remove.** YANG accepts `VRF|default` with `vni` `0` (range `0..16777215`), for example through GCU. SWSS then keeps a logical default VRF with no map, `show vxlan vrfvnimap` hides it, and `del_vrf_vni_map default` alone fails with `VRF default has no VNI mapping`. `add_vrf_vni_map` takes `vni` `0` as no mapping ([config/main.py L8707-L8712](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/main.py#L8707-L8712)), so `add_vrf_vni_map default 29000` (with the VLAN-VNI map) and then `del_vrf_vni_map default` delete the row; GCU and `sonic-db-cli` can also remove it (TC-2.2).
13. **fpmsyncd is unchanged.** RT-5/RT-2 routes of the default VRF reach APP_DB through the existing EVPN path of fpmsyncd, which keys a route without a VRF prefix when the VRF index of the FPM message is 0. No DVS test covers this path for the default VRF; section 8 is the first end-to-end check.

## Testbed

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t0` (vs) | Sections 1 to 7 and 9 (phase 1: CLI, YANG, DB programming, ordering, FRR modes, reload and container restart). The VS SAI writes ASIC_DB, so the tunnel map entries and the default VR OID are checked. Warm reboot is skipped on vs (PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) reports that the vs SAI cannot warm-restore tunnel bridge ports). Section 8 is expected to run on vs with the kernel as data plane, as the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) IRB module does, but this is not verified |
| Physical t0 with an L3 VXLAN (EVPN symmetric IRB) capable ASIC | All sections, including the hardware forwarding path of section 8 and warm reboot |
| Physical t2-single-node-min / lt2-min | Sections 1 to 7; section 8 with ports borrowed as in [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) |
| Test server | Section 8 (phase 2) needs the FRR leaf rig of PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (an FRR image on the PTF host and a test-server kernel with VRF support for the leaf's L3VNI) |

Cases that need L3 VXLAN hardware are marked **HW** in the [Topology Applicability Matrix](#topology-applicability-matrix). On a platform whose SAI does not support a VNI-to-default-VR tunnel map, section 3 fails at the ASIC_DB or syncd step; such platforms must be listed in `tests_mark_conditions.yaml` (see [Open Questions](#open-questions-for-reviewers)).

## Setup Configuration

### Test constants

The values do not overlap with the PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) rig (VNIs 12010, 12220, 13110; VLANs 2010, 2011, 2110, 2220).

| Item | Value |
| ---- | ----- |
| VTEP | `vtep_l3d`, `src_ip` = DUT Loopback0 IPv4 (reuse an existing `VXLAN_TUNNEL` if present) |
| NVO | `nvo_l3d` with `source_vtep` = the VTEP |
| Default-VRF L3VNI | VLAN 2900 <-> VNI 29000 |
| Second VNI (change cases) | VLAN 2902 <-> VNI 29002 |
| Named VRF | `Vrf_l3d`, VLAN 2901 <-> VNI 29001 |
| Boundary VNIs | VLAN 2903 <-> VNI 1, VLAN 2904 <-> VNI 16777215 |
| Remote prefixes (section 8) | `192.0.2.0/24`, `2001:db8:290::/64` from leaf l1; host `198.51.100.10/32` and `2001:db8:291::10/128` (RT-2) from leaf l2 |
| Local export prefix (section 8) | `203.0.113.0/24` and `2001:db8:292::/64` on a DUT SVI or static route |

### Base configuration

```text
sudo config vxlan add vtep_l3d <Loopback0 IPv4>
sudo config vxlan evpn_nvo add nvo_l3d vtep_l3d
sudo config vlan add 2900
sudo config vxlan map add vtep_l3d 2900 29000
sudo config vrf add_vrf_vni_map default 29000
```

Teardown runs in reverse: `del_vrf_vni_map default` (only if `VRF|default` has a `vni`), wait for the APP_DB and ASIC_DB state to go, then `config vxlan map del`, `config vlan del`, and the NVO and VTEP only if the fixture created them.

### Standard checks

The test cases refer to these checks.

| Check | How |
| ----- | --- |
| **S1 default VR OID** | Read the `vr` of `ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:{"dest":"0.0.0.0/0",...}`. With no named VRF it is also the only `ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER:*` key |
| **S2 VR count** | Number of `ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER:*` keys equals the baseline (1 + number of named VRFs) |
| **S3 map pair(vni)** | Exactly one `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY` with `SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP_TYPE` = `SAI_TUNNEL_MAP_TYPE_VIRTUAL_ROUTER_ID_TO_VNI`, `..._VIRTUAL_ROUTER_ID_KEY` = S1 and `..._VNI_ID_VALUE` = vni; exactly one with `SAI_TUNNEL_MAP_TYPE_VNI_TO_VIRTUAL_ROUTER_ID`, `..._VNI_ID_KEY` = vni and `..._VIRTUAL_ROUTER_ID_VALUE` = S1; their `SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP` is in the encap/decap mappers of the VTEP's `SAI_OBJECT_TYPE_TUNNEL` |
| **S4 no Linux VRF** | `ip link show dev default` exits non-zero; `ip -br link show type vrf` has no `default` |
| **S5 GRT intact** | Compared with the baseline: number of `ROUTE_TABLE:*` keys without a VRF prefix, `show ip route summary` totals, all BGP sessions `Established`, the `vr` of `0.0.0.0/0` and `::/0` route entries, and the `fe80::/10` CPU route in the default VR |
| **S6 clean** | None of: `CONFIG_DB VRF\|default` (or, on an image with a placeholder row, the row is back to its recorded fields), `APPL_DB VRF_TABLE:default`, `APPL_DB VXLAN_VRF_TABLE:*_default`, `STATE_DB VRF_TABLE\|default`, `STATE_DB VRF_OBJECT_TABLE\|default`, VR-to-VNI or VNI-to-VR tunnel map entries of the test VNIs. Every VLAN-VNI map still in CONFIG_DB has its `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID` entry again |
| **S7 logs** | LogAnalyzer around each case: no `ERR` from vrfmgrd, orchagent, syncd or fpmsyncd (in particular no `Fail to get the VRF name`, `Invalid VRF name`, `Error adding tunnel map entry`) except the expected messages named in the case |

## Related DUT CLI Commands

| Command | Use |
| ------- | --- |
| `config vrf add_vrf_vni_map <vrf-name> <vni>` | Map an L3VNI; `<vrf-name>` may be `default`. Multi-ASIC: `config vrf -n <asic> add_vrf_vni_map ...` |
| `config vrf del_vrf_vni_map <vrf-name>` | Remove the mapping |
| `show vxlan vrfvnimap` | VRF-to-VNI mappings from CONFIG_DB (not the operational state) |
| `show vxlan vlanvnimap`, `show vxlan interface`, `show vxlan remotevtep` | VXLAN state |
| `config vxlan add/del`, `config vxlan evpn_nvo add/del`, `config vxlan map add/del`, `config vxlan map_range add/del` | VTEP, NVO and VLAN-VNI map |
| `config apply-patch <file>` | GCU, for YANG validation |
| `vtysh -c "configure terminal" -c "vni <vni>"`, `-c "no vni <vni>"` | FRR L3VNI of the default VRF (global command, split mode) |
| `vtysh -c "show evpn vni <vni> json"`, `vtysh -c "show vrf vni"` | FRR L3VNI state (`type` `L3`, `vrf` `default`, `state` `Up`, `routerMac`) |
| `vtysh -c "show bgp l2vpn evpn route type prefix"`, `vtysh -c "show bgp l2vpn evpn route type macip"` | EVPN routes |
| `vtysh -c "show ip route <prefix>"`, `vtysh -c "show ip nht"` | GRT route and next-hop tracking |
| `sonic-db-cli <DB> keys/hgetall` | DB state |
## Test Cases

Each case starts from the [base configuration](#base-configuration) without the last command (no `VRF|default`), unless it says otherwise, and ends with S6 and S7. Click errors exit with code 2 and print `Error: <message>`. "Unchanged" means CONFIG_DB, APP_DB, STATE_DB and ASIC_DB keys of the feature are the same as before the step.

### 1. CLI and CONFIG_DB

#### TC-1.1 Add the default-VRF L3VNI

1. Record S1, S2 and the S5 baseline.
2. `sudo config vrf add_vrf_vni_map default 29000`.
3. `sonic-db-cli CONFIG_DB hgetall "VRF|default"`; `show vxlan vrfvnimap`.

Expected:

- Step 2 exits 0 with no output. No `VRF|default` row was needed before.
- CONFIG_DB `VRF|default` = `{'vni': '29000'}`.
- `show vxlan vrfvnimap`:

  ```text
  +---------+-------+
  | VRF     |   VNI |
  +=========+=======+
  | default | 29000 |
  +---------+-------+
  Total count : 1
  ```

- The programming checks of TC-3.1 pass.

#### TC-1.2 Delete, then add another VNI

1. From TC-1.1, `sudo config vrf del_vrf_vni_map default`.
2. Wait for S6 (except the VLAN maps). `sudo config vxlan map add vtep_l3d 2902 29002` (with `config vlan add 2902` first), then `sudo config vrf add_vrf_vni_map default 29002`.

Expected:

- Step 1 exits 0; `VRF|default` is gone from CONFIG_DB (not left with `vni` `0`); `show vxlan vrfvnimap` shows `Total count : 0`.
- Step 2 exits 0; `VRF|default` = `{'vni': '29002'}`; TC-3.1 checks pass with VNI 29002 and no map entry of VNI 29000 remains.

#### TC-1.3 Same VNI again is a no-op

1. From TC-1.1, record the OIDs of the S3 map pair. Run `sudo config vrf add_vrf_vni_map default 29000` twice.

Expected: exit 0 both times, no output; CONFIG_DB, APP_DB keys and the two tunnel map entry OIDs unchanged; no new vrfmgrd or orchagent NOTICE for `default`.

#### TC-1.4 In-place VNI change is rejected

1. From TC-1.1, with VNI 29002 mapped to VLAN 2902, run `sudo config vrf add_vrf_vni_map default 29002`.

Expected: exit 2, `Error: VRF default is already mapped to VNI 29000. Delete the existing mapping before assigning VNI 29002`; unchanged.

#### TC-1.5 Invalid VNI values

Run `sudo config vrf add_vrf_vni_map default <vni>` for each row.

| `<vni>` | Expected error (exit 2) |
| ------- | ----------------------- |
| `0` | `Invalid VNI 0. Valid range [1 to 16777215].` |
| `16777216` | `Invalid VNI 16777216. Valid range [1 to 16777215].` |
| `4294967296` | `Invalid VNI 4294967296. Valid range [1 to 16777215].` |
| `abc` | `Invalid VNI abc. Only valid VNI is accepted` |
| `-1` | `Error: No such option: -1` (Click reads `-1` as an option). With `add_vrf_vni_map -- default -1`: `Invalid VNI -1. Only valid VNI is accepted` |
| `1.5` | `Invalid VNI 1.5. Only valid VNI is accepted` |
| `029000` (VLAN 2900 is mapped to `29000`) | `VLAN VNI not mapped. Please create VLAN VNI map entry first` (string compare, see note 6) |

Expected for every row: no `VRF|default` row is created.

#### TC-1.6 Boundary VNIs

1. Map VLAN 2903 to VNI 1 and VLAN 2904 to VNI 16777215.
2. `add_vrf_vni_map default 1`, check, `del_vrf_vni_map default`, wait for S6; then the same with `16777215`.

Expected: both accepted; APP_DB `VRF_TABLE:default` `vni` = `1` / `16777215`; S3 passes for both values (the sonic-swss [#4965](https://github.com/sonic-net/sonic-swss/pull/4965) fix makes `vxlanorch` accept `16777215`, which the DVS test `test_VRFMgr_DefaultVrfAcceptsMaximumVni` reproduced as missing before the fix).

#### TC-1.7 VLAN-VNI map is required

1. Without any `VXLAN_TUNNEL_MAP` for VNI 29005, run `sudo config vrf add_vrf_vni_map default 29005`.

Expected: exit 2, `Error: VLAN VNI not mapped. Please create VLAN VNI map entry first`; no `VRF|default` row.

#### TC-1.8 VNI already owned by another VRF (both orders)

1. `config vrf add Vrf_l3d`, map VLAN 2901 to 29001, `add_vrf_vni_map Vrf_l3d 29001`.
2. `add_vrf_vni_map default 29001`.
3. `del_vrf_vni_map Vrf_l3d`; `add_vrf_vni_map default 29001`; `add_vrf_vni_map Vrf_l3d 29001`.

Expected:

- Step 2: exit 2, `Error: VNI already mapped to vrf Vrf_l3d`; no `VRF|default` row.
- Step 3: the first add exits 0; the second fails with `Error: VNI already mapped to vrf default`; `VRF|Vrf_l3d` keeps `vni` `0`.

#### TC-1.9 Delete without a mapping

1. With no `VRF|default`, run `sudo config vrf del_vrf_vni_map default`.
2. With `Vrf_l3d` created but not mapped, run `sudo config vrf del_vrf_vni_map Vrf_l3d`.

Expected: step 1 exit 2, `Error: VRF default has no VNI mapping`; step 2 exit 2, `Error: VRF Vrf_l3d has no VNI mapping` (behaviour change, note 5); unchanged.

#### TC-1.10 Variants of the reserved name

Run `add_vrf_vni_map <name> 29000` for `Default`, `DEFAULT`, `default1`, `default ` (trailing space), `Vrfdefault` (not created).

Expected: exit 2, `Error: vrf <name> doesn't exist` for each; no `VRF` row is created. The name `default` is matched exactly and case-sensitively, as the YANG pattern (`VRF_TEST_DEFAULT_WRONG_CASE`, `VRF_TEST_DEFAULT_WITH_SUFFIX` in [#30332](https://github.com/sonic-net/sonic-buildimage/pull/30332)).

#### TC-1.11 VLAN-VNI map in use cannot be deleted

1. From TC-1.1, `sudo config vxlan map del vtep_l3d 2900 29000`.
2. `sudo config vxlan map_range del vtep_l3d 2900 2900 29000`.

Expected: step 1 exit 2 with `Error: VNI mapped to vrf default, Please remove VRF VNI mapping`; step 2 exit 0 and prints `Skipping Vlan Vlan2900 VNI 29000 mapped delete.`; `VXLAN_TUNNEL_MAP|vtep_l3d|map_29000_Vlan2900` stays; S3 still passes.

#### TC-1.12 Named-VRF delete keeps the VRF (regression)

1. `Vrf_l3d` mapped to 29001 as in TC-1.8, `del_vrf_vni_map Vrf_l3d`.

Expected: `VRF|Vrf_l3d` = `{'vni': '0'}`; `show vxlan vrfvnimap` no longer lists `Vrf_l3d` (rows with `vni` `0` are skipped); the Linux device `Vrf_l3d` and its SAI virtual router stay (S2 = baseline + 1); its tunnel map entries of VNI 29001 are removed.

#### TC-1.13 Multi-ASIC needs a namespace

Multi-ASIC DUT only. Run `sudo config vrf add_vrf_vni_map default 29000` without `-n`.

Expected: exit 2, `Error: -n/--namespace is required on multi-ASIC platforms.`; `sudo config vrf -n asic0 add_vrf_vni_map default 29000` (`-n` is an option of the `config vrf` group) writes `VRF|default` only in the CONFIG_DB of `asic0`.

### 2. YANG and GCU

#### TC-2.1 GCU add and remove

1. `config apply-patch` with `[{"op": "add", "path": "/VRF/default", "value": {"vni": "29000"}}]`.
2. `config apply-patch` with `[{"op": "remove", "path": "/VRF/default"}]`; when `default` is the last `VRF` row, use `[{"op": "remove", "path": "/VRF"}]` (on `202611` the key-level remove fails with `EmptyTableError ... Table: VRF`, note 1).

Expected: both succeed (`Patch applied successfully.`); state as in TC-3.1 after step 1 and S6 after step 2.

#### TC-2.2 GCU rejects invalid input, accepts `vni` `0`

1. Apply, one at a time: `/VRF/Default` with `vni` `29000`; `/VRF/default1` with `vni` `29000`; `/VRF/default` with `vni` `16777216`.
2. Apply `/VRF/default` with `{"vni": "0"}`. Then run `sudo config vrf del_vrf_vni_map default`. Then remove the row with GCU as in TC-2.1 step 2 (`/VRF` when `default` is the last row).
3. Apply `/VRF/default` with `{"vni": "0"}` again. Then run `sudo config vrf add_vrf_vni_map default 29000` and `sudo config vrf del_vrf_vni_map default`.

Expected:

- Step 1: each patch fails YANG validation (`Invalid VRF name` for the names, a range error for `16777216`); CONFIG_DB is unchanged.
- Step 2: the patch is accepted (`vni` is `uint32` `0..16777215`). APP_DB `VRF_TABLE:default` = `{'vni': '0'}`, STATE_DB `VRF_OBJECT_TABLE|default` `ok`, no `VXLAN_VRF_TABLE:*_default`, no tunnel map entry, S2 and S4 pass, `show vxlan vrfvnimap` count 0. `del_vrf_vni_map default` fails with `Error: VRF default has no VNI mapping` and leaves the row (note 12). The GCU remove reaches S6.
- Step 3: `add_vrf_vni_map` exits 0 and sets `vni` `29000` (`vni` `0` is no mapping, note 12); TC-3.1 checks pass; `del_vrf_vni_map` exits 0 and deletes the row; S6.

### 3. SWSS Programming

#### TC-3.1 State after add

From TC-1.1 check:

- APP_DB `VRF_TABLE:default` = `{'vni': '29000'}`.
- APP_DB `VXLAN_VRF_TABLE:vtep_l3d:evpn_map_29000_default` = `{'vni': '29000', 'vrf': 'default'}`.
- STATE_DB `VRF_TABLE|default` `state` = `ok`; `VRF_OBJECT_TABLE|default` `state` = `ok`.
- S1 unchanged, S2 = baseline, S3(29000) passes, S4 passes.
- ASIC_DB has no `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID` entry with `SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY` = `29000` (the L3 decap entry replaces it, note 11).
- syslog: vrfmgrd `Skipping VRF netdev creation for default VRF`; orchagent `Default VRF was added as a logical VRF` and `Vxlan vrf map entry 'evpn_map_29000_default' for tunnel 'vtep_l3d' was created`. The orchagent add line is required only here (from TC-1.1, where the NVO exists before the mapping). Every other case that refers to the TC-3.1 checks (for example TC-4.1, the swss warm restart, and `config reload`, container restart and reboot in TC-7.1 to TC-7.7, where all APP_DB rows come together) accepts either that line or `VRF 'default' was updated`: `orchagent` runs `vrf_orch` before `evpn_nvo_orch` ([orchdaemon.cpp L637-L639](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L637-L639)), so when `VRF_TABLE:default` comes before the NVO the first add stores the entry and stops at `updateVrfVNIMap unable to find EVPN VTEP` ([vrforch.cpp L131-L139](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L131-L139), [L351-L357](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L351-L357)), and the retry takes the update branch ([L188-L225](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vrforch.cpp#L188-L225)).
- `show vxlan vlanvnimap` still shows `Vlan2900 29000` (CONFIG_DB is unchanged).

#### TC-3.2 State after delete

From TC-3.1, `del_vrf_vni_map default`.

Expected: S6; S1 unchanged; S2 = baseline; S4 passes; orchagent `Default VRF logical entry was removed`; vrfmgrd `Skipping VRF netdev deletion for default VRF` (followed by the existing NOTICE `Removed vrf netdev default`, which is only log text); a `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID` entry for VNI 29000 and VLAN 2900 exists again with a new OID; `VXLAN_TUNNEL_MAP|vtep_l3d|map_29000_Vlan2900` stays in CONFIG_DB; S5 equal to the baseline.

#### TC-3.3 The GRT is not disturbed

1. Record S5. Run TC-1.1 and TC-1.2 five times in a loop (add 29000, delete, add 29002, delete).
2. During the loop, send PTF traffic from a downlink to a BGP-learned prefix on the uplinks.

Expected: after every step S5 equals the baseline; no BGP session flaps (`show ip bgp summary` uptime keeps increasing); no traffic loss in step 2; ASIC_DB `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY` count returns to the baseline after each delete (no leak).

#### TC-3.4 Update of `VRF|default` without `vni`

1. From TC-3.1, `sonic-db-cli CONFIG_DB hset "VRF|default" v4 true` (a VRFOrch attribute that is not the VNI and is not in `sonic-vrf.yang`, so only a direct write can set it; vrfmgrd recovers the unchanged `vni` from the row, [vrfmgr.cpp L312-L350](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L312-L350)).

Expected: APP_DB `VRF_TABLE:default` keeps `vni` `29000`; the map entries keep their OIDs; orchagent logs `Ignoring non-VNI attributes on logical default VRF entry`; no SAI set on the default virtual router (`SAI_OBJECT_TYPE_VIRTUAL_ROUTER` attributes unchanged).

#### TC-3.5 `VRF|default` row without `vni`

1. With no mapping, `sonic-db-cli CONFIG_DB hset "VRF|default" NULL NULL` (a placeholder row like the one PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) reports; the producer and content of that row are not known, see the open question).
2. Delete the row.

Expected (to be confirmed; the code path suggests it): step 1 creates APP_DB `VRF_TABLE:default` and STATE_DB `VRF_OBJECT_TABLE|default` `ok`, no `VXLAN_VRF_TABLE` key, no tunnel map entry, S2 and S4 pass, `show vxlan vrfvnimap` count 0; step 2 removes the logical entries. Record the result; see the open question on placeholder rows.

#### TC-3.6 The VTEP survives removal of the last L2VNI while the L3VNI is active

The sonic-swss [#4965](https://github.com/sonic-net/sonic-swss/pull/4965) change counts a VRF map as a user of the shared tunnel ([vxlanorch.cpp L2589-L2599](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2589-L2599)). Before it, removing the last VLAN map could delete and re-create the tunnel under the live L3 entries.

1. Base configuration plus VLAN 2905 mapped to L2VNI 29005 (`config vlan add 2905`, `config vxlan map add vtep_l3d 2905 29005`). Run TC-1.1. Record the OIDs of the VTEP `SAI_OBJECT_TYPE_TUNNEL`, its encap and decap `SAI_OBJECT_TYPE_TUNNEL_MAP` objects and the S3 pair.
2. `config vxlan map del vtep_l3d 2905 29005`; `config vlan del 2905`.
3. Direct write: `sonic-db-cli CONFIG_DB del "VXLAN_TUNNEL_MAP|vtep_l3d|map_29000_Vlan2900"` (the CLI refuses it, TC-1.11), wait 10 s, then write the row back with `vlan` `Vlan2900` and `vni` `29000`.

Expected: after steps 2 and 3 all recorded OIDs are unchanged and S3(29000) passes; no `remove` of `SAI_OBJECT_TYPE_TUNNEL` in `sairedis.rec`; orchagent has no `Error adding tunnel map entry`. After step 3 there is still no `VNI_TO_VLAN_ID` entry for VNI 29000 (it is an L3VNI). After `del_vrf_vni_map default` the VNI 29000 `VNI_TO_VLAN_ID` entry is created and S6 is reached.

### 4. Ordering, Races and Direct CONFIG_DB Writes

These cases write CONFIG_DB directly with `sonic-db-cli` to create orders the CLI does not allow. They check that the result is pending without partial state and then converges.

#### TC-4.1 NVO after the mapping

1. Without the NVO: VTEP, VLAN map, then `add_vrf_vni_map default 29000`.
2. Wait 10 s, then `config vxlan evpn_nvo add nvo_l3d vtep_l3d`.

Expected: after step 1, APP_DB `VRF_TABLE:default` = `{'vni': '29000'}` and STATE_DB `VRF_OBJECT_TABLE|default` `ok`, but no `VXLAN_VRF_TABLE:*_default` key and no map entries (vrfmgrd logs `NVO Tunnel not present` at INFO only). orchagent retries the VNI map and logs NOTICE `updateVrfVNIMap unable to find EVPN VTEP` on each retry: record how many lines the 10 s produce (a flood is a finding, not a failure). After step 2, TC-3.1 passes.

#### TC-4.2 VLAN-VNI map after the mapping

1. With VTEP and NVO but no VLAN 2900 map: `sonic-db-cli CONFIG_DB hset "VRF|default" vni 29000` (the CLI would refuse it, TC-1.7).
2. Then `config vlan add 2900` and `config vxlan map add vtep_l3d 2900 29000`.

Expected: after step 1, APP_DB `VRF_TABLE:default` and `VXLAN_VRF_TABLE:vtep_l3d:evpn_map_29000_default` exist and S3(29000) already passes: VxlanVrfMapOrch needs only the VRF and the tunnel, and creates the tunnel in hardware if no VLAN map did ([vxlanorch.cpp L2496-L2545](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2496-L2545)). After step 2, no `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID` entry for VNI 29000 is created (the VNI is already L3), S3 OIDs are unchanged, and `show evpn vni 29000` becomes `Up` once FRR is configured (TC-6.1).

#### TC-4.3 Coalesced replacement

1. From TC-3.1 with VLAN map 29002, `sonic-db-cli CONFIG_DB hset "VRF|default" vni 29002`.

Expected: vrfmgrd NOTICE `Replacing VRF default VNI mapping: remove 29000 before adding 29002`; `VXLAN_VRF_TABLE:vtep_l3d:evpn_map_29000_default` deleted, `..._29002_default` created; S3(29002) passes; no map entry of 29000 left; S2 = baseline.

#### TC-4.4 Ownership conflict waits, warns once, converges

1. `Vrf_l3d` owns 29001 (CLI).
2. `sonic-db-cli CONFIG_DB hset "VRF|default" vni 29001`. Wait 30 s.
3. `config vrf del_vrf_vni_map Vrf_l3d`.
4. Repeat step 1 with VNI 29001 and the default VRF swapped: `default` owns 29001 (CLI), direct `hset "VRF|Vrf_l3d" vni 29001`, then delete the default mapping.

Expected:

- Step 2: exactly one syslog WARNING `VNI 29001 for VRF default is currently owned by VRF Vrf_l3d; waiting for ownership release` in 30 s (vrfmgrd retries about once per second); vrfmgrd publishes nothing for `default`: no APP_DB `VRF_TABLE:default`, no STATE_DB `VRF_TABLE|default`, no `..._29001_default` key; the 29001 map entries still point to the `Vrf_l3d` VR OID.
- Step 3: the default VRF takes 29001; S3(29001) passes with the default VR OID.
- Step 4: the same in the other direction, warning text with the names swapped.

#### TC-4.5 Fast delete and re-add

1. From TC-3.1, run `config vrf del_vrf_vni_map default; config vrf add_vrf_vni_map default 29002` in one shell line. Repeat 10 times, alternating 29000 and 29002.

Expected: the final state matches the last command: one `VXLAN_VRF_TABLE` key, one S3 pair, with the last VNI. vrfmgrd may log `Discarding superseded deletion for default VRF`. No stale key of the other VNI.

#### TC-4.6 NVO or VTEP delete while the mapping is active

1. From TC-3.1, `sudo config vxlan evpn_nvo del nvo_l3d`; then `sudo config vxlan del vtep_l3d`.
2. Only when the fixture created both the VTEP and the NVO (skip this and the next steps if an existing VTEP or NVO is reused, note 9: a reused VTEP can have VLAN-VNI maps that the test did not create, and step 4 adds back only VLAN 2900). Direct write: `sonic-db-cli CONFIG_DB del "VXLAN_EVPN_NVO|nvo_l3d"` while the VLAN maps still exist. Wait 30 s.
3. Do not write the NVO row back. `sudo config vrf del_vrf_vni_map default`; then `sudo config vxlan map del vtep_l3d 2900 29000` and every other VLAN-VNI map of the VTEP.
4. `sudo config vxlan evpn_nvo add nvo_l3d vtep_l3d`, `sudo config vxlan map add vtep_l3d 2900 29000`, `sudo config vrf add_vrf_vni_map default 29000`.

Expected:

- Step 1: both rejected, exit 2, unchanged: `Error: Please delete all VLAN VNI mappings.` and `Error: Please delete the EVPN NVO configuration.` ([config/vxlan.py L76, L152](https://github.com/sonic-net/sonic-utilities/blob/875672c83fca068499510b38a5204f110b650b6d/config/vxlan.py#L70-L156)).
- Step 2: vxlanmgrd keeps APP_DB `VXLAN_EVPN_NVO_TABLE:nvo_l3d` while VLAN maps exist, so vrfmgrd keeps the NVO delete pending: `VXLAN_VRF_TABLE:vtep_l3d:evpn_map_29000_default` and the S3 OIDs stay for the whole 30 s (note 10; HLD 13.2 item 6 says otherwise).
- Step 3: the pending delete completes once the last VLAN-VNI map is gone: APP_DB `VXLAN_EVPN_NVO_TABLE:nvo_l3d` and every `VXLAN_VRF_TABLE:vtep_l3d:*` key go, no VR-to-VNI or VNI-to-VR map entry is left, and the `VXLAN_TUNNEL|vtep_l3d` row stays in CONFIG_DB.
- Step 4: TC-3.1 passes (either orchagent line). No `ERR` from vxlanmgrd in the whole case: no `Only Single NVO object allowed` and no `NVOdeletion NVO : nvo_l3d not found exception`.

Writing the NVO row back in step 2 does not cancel the queued delete, so the case must not do it. vxlanmgrd keeps the DEL queued while VLAN maps exist ([cfgmgr/vxlanmgr.cpp L768-L771](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vxlanmgr.cpp#L768-L771)); a new SET of the same key does not replace a queued DEL, and the consumer keeps both ([orchagent/orch.cpp L350-L380](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L350-L380)). The SET then finds the NVO in the cache and logs `ERR` `Only Single NVO object allowed` ([vxlanmgr.cpp L716-L719](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vxlanmgr.cpp#L716-L719)), and vrfmgrd keeps its DEL too ([cfgmgr/vrfmgr.cpp L576-L586](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/cfgmgr/vrfmgr.cpp#L576-L586)). When the last VLAN-VNI map goes, the old DEL runs: APP_DB `VXLAN_EVPN_NVO_TABLE:nvo_l3d` is deleted while CONFIG_DB keeps the row, vrfmgrd withdraws the VRF maps, and a later `config vxlan evpn_nvo del` logs `ERR` `NVOdeletion NVO : nvo_l3d not found exception` ([vxlanmgr.cpp L759-L764](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vxlanmgr.cpp#L759-L764)). With a reused NVO the DUT would keep an NVO in CONFIG_DB without APP_DB state until swss restarts, and every later L3VNI mapping would stay pending.

The VLAN-VNI map delete under a live mapping is TC-1.11 (CLI) and TC-3.6 step 3 (direct write).

#### TC-4.7 Invalid VNI written directly

Write `hset "VRF|default" vni <value>` for `16777216`, `abc`, `-1`, `1e3`, and `029000`.

Expected: for the first four, vrfmgrd logs `Invalid VNI '<value>' for VRF default` and `Rejected VRF VNI configuration for default`; no APP_DB `VRF_TABLE:default`, no map entries; vrfmgrd keeps running (`docker exec swss supervisorctl status vrfmgrd` RUNNING). For `029000`, APP_DB `VRF_TABLE:default` `vni` = `29000` (canonical).

### 5. Coexistence with a Named-VRF L3VNI

#### TC-5.1 Default and named VRF on one NVO

1. Map `default` to 29000 and `Vrf_l3d` to 29001.
2. Remove `Vrf_l3d`'s mapping, then re-add it; remove `default`'s mapping, then re-add it.

Expected: S3(29000) with the default VR OID and an equivalent pair for 29001 with the `Vrf_l3d` VR OID, on the same tunnel mappers; S2 = baseline + 1; `show vxlan vrfvnimap` lists both with `Total count : 2`; removing one leaves the other's entries (OIDs unchanged) and the VTEP `SAI_OBJECT_TYPE_TUNNEL` in place.

#### TC-5.2 Move a VNI from a named VRF to the default VRF

1. `Vrf_l3d` owns 29001. `del_vrf_vni_map Vrf_l3d`, wait for its map entries to go, `add_vrf_vni_map default 29001`.

Expected: S3(29001) with the default VR OID; no 29001 entry with the `Vrf_l3d` OID; `VRF|Vrf_l3d` `vni` `0`.

#### TC-5.3 Named-VRF L3VNI regression

1. With the default mapping present, run the named-VRF lifecycle: `config vrf add Vrf_l3d`, map 29001, bind Vlan2901, delete the map, `config vrf del Vrf_l3d`.

Expected: the named-VRF behaviour is the same as without the default mapping (Linux device, own VR, IPv6 EUI-64 link-local CPU route in the VRF, cleanup); the default mapping is unchanged during the sequence.
### 6. FRR Configuration Modes

The DUT mode is read from `DEVICE_METADATA|localhost` `docker_routing_config_mode` and `frr_mgmt_framework_config`. Cases of the other mode are skipped, or the mode is switched with `config save` and `config reload` and restored at the end.

FRR keeps the default-VRF L3VNI as the global zebra command `vni <vni>` and shows it as a top-level line of `show running-config`, not inside a `vrf default` block (FRR topotest PR [#22343](https://github.com/FRRouting/frr/pull/22343), `r1/frr.conf`). The checks below therefore use `show evpn vni 29000 json` (`type` `L3`, `vrf` `default`, `state` `Up`, `routerMac` = DUT router MAC) and the regex `^vni 29000$` on the running configuration. zebra holds one L3VNI per VRF: a VNI change in FRR needs `no vni <old>` first. In this section the DUT `router bgp` has `address-family l2vpn evpn` with `advertise-all-vni`, so that zebra reports VNIs.

#### TC-6.1 Split mode: SONiC does not change FRR

1. Split mode. Record `vtysh -c "show running-config"`. Run TC-1.1.
2. Configure FRR: `vtysh -c "configure terminal" -c "vni 29000"`.
3. `del_vrf_vni_map default`; then `vtysh -c "configure terminal" -c "no vni 29000"`.

Expected: after step 1 the FRR running configuration is unchanged (no `vni 29000` line) and `show evpn vni 29000 json` shows no VNI or `type` `L2` (the VLAN map alone). After step 2, `show evpn vni 29000 json` has `type` `L3`, `vrf` `default`, `state` `Up` and `routerMac` = the DUT router MAC (the MAC of `Vlan2900`); `show vrf vni` lists `default`, VNI `29000`, the kernel VXLAN device of VLAN 2900 (`vtep_l3d-2900`) and `Vlan2900`. After the SONiC delete in step 3 FRR still has `vni 29000` (split mode does not touch FRR); after `no vni 29000` it is gone.

#### TC-6.2 Split mode: VNI mismatch is visible and recovers

1. Split mode, SONiC `default` = 29000, VLAN 2902 mapped to 29002, FRR `vni 29002` (global).
2. Restore FRR: `no vni 29002`, then `vni 29000`.

Expected: no process restarts (`docker ps` uptimes of swss, bgp, syncd unchanged; no new file in `/var/core`); `show vxlan vrfvnimap` shows 29000 while `show evpn vni 29002 json` shows `type` `L3`, `vrf` `default`, so the mismatch is found by comparing the two (HLD 7.7). SWSS state is unchanged (TC-3.1 with 29000). After step 2 both show 29000 and VNI 29002 is not `L3` any more.

#### TC-6.3 frrcfgd mode: add and delete are rendered

1. frrcfgd mode. `add_vrf_vni_map default 29000`.
2. `del_vrf_vni_map default`.

Expected: frrcfgd runs `vtysh -c "configure terminal" -c "vrf default" -c "vni 29000"` ([frrcfgd.py L2611-L2637](https://github.com/sonic-net/sonic-buildimage/blob/a892dd5d4396df2b31bac1ef83190ffbbb1fc77e/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2611-L2637)). After step 1, `show running-config` has exactly one `^vni 29000$` line and `show evpn vni 29000 json` is `L3`, `default`, `Up`. After step 2 (frrcfgd sends `no vni 29000` under `vrf default`), the line is gone and VNI 29000 is not `L3`. The default `router bgp` instance and all its sessions stay `Established`; no `ERR` from frrcfgd, zebra or bgpd. FRR 10.7.1 (master and `202611`) accepts this form (Q10, from the code, not run): `vrf NAME` has no check for `default` ([lib/vrf.c L654-L684](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/vrf.c#L654-L684)), `vni` is a command of `CONFIG_NODE` and `VRF_NODE` and both set `l3vni-id` of `vrf[name='default']` ([zebra/zebra_cli.c L2689-L2737, L3404-L3405](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/zebra_cli.c#L2689-L2737)), and the running configuration shows it as the top-level `vni 29000` ([zebra_cli.c L2215-L2222](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/zebra_cli.c#L2215-L2222), [lib/vrf.c L961-L969](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/vrf.c#L961-L969)). If FRR rejects the `vrf default` + `vni` form, the case fails.

#### TC-6.4 frrcfgd mode: replay and restart are idempotent

1. From TC-6.3 step 1, write the same row again with `sonic-db-cli CONFIG_DB hset "VRF|default" vni 29000` (the CLI would not write: the same VNI returns early).
2. `docker exec bgp supervisorctl restart frrcfgd`.
3. `sonic-db-cli CONFIG_DB hset "VRF|default" v4 true`.

Expected: after each step exactly one `^vni 29000$` line, `show evpn vni 29000 json` still `Up` and its `routerMac` unchanged; no `no vni` sent (frrcfgd syslog at INFO shows the commands). A vtysh warning that the VNI is already configured is acceptable and is recorded; a changed or missing VNI fails the case (HLD 13.6 item 3).
### 7. Persistence and Restart

When the section 8 rig is present (phase 2), each case also runs the traffic check of TC-8.1 after recovery.

#### TC-7.1 `config save` and `config reload`

1. From TC-1.1, `config save -y`. Check `/etc/sonic/config_db.json` has `"VRF": {"default": {"vni": "29000"}}`.
2. `config reload -y`; wait for the system to be ready.

Expected: reload completes without a YANG or `sonic-cfggen` error in syslog; TC-3.1 passes (S1 read again); exactly one S3 pair for 29000 (no duplicates); in frrcfgd mode the FRR `vni 29000` is back.

#### TC-7.2 `config reload` without `config save`

1. Saved configuration without `VRF|default`. Run TC-1.1, then `config reload -y`.

Expected: S6; `show vxlan vrfvnimap` count 0.

#### TC-7.3 swss container restart

1. From TC-3.1, `sudo systemctl restart swss` (cold; syncd restarts too).

Expected: after the services are up (syncd and the dependent bgp service restart too), TC-3.1 passes; S1 is read again (the default VR OID may change after syncd restarts); S2 = baseline; `show evpn vni 29000 json` is `L3`, `Up` again (split mode: from the saved FRR configuration).

#### TC-7.4 bgp container restart

1. From TC-6.1 step 2 (split mode, FRR configuration saved with `vtysh -c "write memory"`) or TC-6.3 step 1 (frrcfgd mode). `sudo systemctl restart bgp`.

Expected: SWSS state and the map entry OIDs unchanged; after bgpd is up, `show evpn vni 29000 json` is `L3`, `default`, `Up` again in both modes, with one `^vni 29000$` line.

#### TC-7.5 swss warm restart

1. From TC-3.1, record S1, S2 (the count of `SAI_OBJECT_TYPE_VIRTUAL_ROUTER` keys) and the S3 entry OIDs. `sudo config warm_restart enable swss`; `sudo systemctl restart swss`.
2. Wait for STATE_DB `WARM_RESTART_TABLE|orchagent` `state` = `reconciled`; `sudo config warm_restart disable swss`.

Expected: S1 unchanged (the default VR OID comes from the switch) and S2 (the count) equal to step 1. The keys are not compared: the new view creates the VR of each named VRF again ([orchagent/vrforch.cpp L143-L147](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/vrforch.cpp#L143-L147)) and each create gets a new OID ([sonic-sairedis lib/RedisRemoteSaiInterface.cpp L220](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/lib/RedisRemoteSaiInterface.cpp#L220)); only the default VR keeps its OID; S3(29000) found again by its attributes with S1, exactly one pair, on the VTEP's mappers. The S3 OIDs may change and are recorded, not compared: `orchagent` sends `INIT_VIEW` at start ([saihelper.cpp L505-L514](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L505-L514)), creates all objects again from APP_DB and sends `APPLY_VIEW` ([orchdaemon.cpp L1302-L1372](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1302-L1372)), and syncd keeps the hardware objects but saves the new view with the new OIDs ([sonic-sairedis syncd/Syncd.cpp L6027-L6068](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L6027-L6068)); the DVS test of sonic-swss [#4965](https://github.com/sonic-net/sonic-swss/pull/4965) does the same ([tests/test_vrf.py L1139-L1143](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/tests/test_vrf.py#L1139-L1143)). `/var/log/swss/sairedis.rec` has the creates of the new view (also `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY`) before the `APPLY_VIEW` record; after it, no `create`/`remove` of `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY` or `SAI_OBJECT_TYPE_VIRTUAL_ROUTER`. Record the syncd NOTICE `ASIC operations to execute: <n>` ([syncd/ComparisonLogic.cpp L136](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/ComparisonLogic.cpp#L136)) to see the hardware changes. APP_DB keys of TC-3.1 present. Skip on vs if the VS SAI cannot warm-restore the tunnel objects (record the reason).

#### TC-7.6 Warm reboot

HW only. Needs sonic-utilities [#4902](https://github.com/sonic-net/sonic-utilities/pull/4902) (merged 10/07/2026): before it, `warm-reboot` aborts with exit 30 ("leftover CPA tunnel") whenever ASIC_DB has a VXLAN tunnel.

1. From TC-7.1 step 1 (saved), with traffic of TC-8.1 running if the rig is present, `sudo warm-reboot`.

Expected: TC-3.1 passes after the reboot with exactly one S3 pair; no duplicate tunnel map entries; data plane loss of at most the sonic-mgmt warm-reboot limit: 0 s by default on hardware, or the `--reboot_limit` value given to the run ([`advanced_reboot.py` L149-L155](https://github.com/sonic-net/sonic-mgmt/blob/cfe3ee67644efd40ee20a22302c340ecd93f9ed1/tests/common/fixtures/advanced_reboot.py#L149-L155)).

#### TC-7.7 Cold reboot

1. From TC-7.1 step 1 (and FRR saved in split mode), `sudo reboot`.

Expected: TC-3.1 and (split or frrcfgd) `show evpn vni 29000 json` `L3`, `default`, `Up` after the reboot; TC-8.1 traffic recovers when the rig is present.

### 8. Control Plane and Traffic with BGP EVPN Peers

These cases need the FRR leaf rig of PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) with a `default_l3vni` variant: leaves l1 (VTEP A) and l2 (VTEP B) on the test server, eBGP IPv4 unicast and L2VPN EVPN with the DUT, and on each leaf L3VNI 29000 in its default VRF: a kernel VXLAN device of VNI 29000 on a bridge whose SVI is in the main table, and the global FRR command `vni 29000`. Until [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) merges, any rig with these properties can be used. The DUT has the base configuration, TC-1.1, FRR `vni 29000` (split mode) and the configuration below.

The route targets must be explicit. With eBGP the automatic route target `<ASN>:<VNI>` differs on each side, so nothing would be imported. FRR sets the default VRF's L3 route targets in the default instance (as in the FRR topotest PR [#22343](https://github.com/FRRouting/frr/pull/22343)). Leaves use the same `route-target import/export 65535:29000`.

```text
ip prefix-list PL_L3D_EXPORT seq 5 permit 203.0.113.0/24
ipv6 prefix-list PL6_L3D_EXPORT seq 5 permit 2001:db8:292::/64
route-map RM_L3D_EXPORT permit 10
 match ip address prefix-list PL_L3D_EXPORT
route-map RM_L3D_EXPORT6 permit 10
 match ipv6 address prefix-list PL6_L3D_EXPORT
route-map RM_L3D_EVPN_IN permit 10
 set tag 2900
route-map RM_L3D_NHT deny 10
 match tag 2900
route-map RM_L3D_NHT permit 20
router bgp <DUT ASN>
 address-family l2vpn evpn
  neighbor <l1/l2> activate
  neighbor <l1/l2> route-map RM_L3D_EVPN_IN in
  advertise-all-vni
  advertise ipv4 unicast route-map RM_L3D_EXPORT
  advertise ipv6 unicast route-map RM_L3D_EXPORT6
  route-target import 65535:29000
  route-target export 65535:29000
ip nht bgp route-map RM_L3D_NHT       (TC-8.9 only)
ipv6 nht bgp route-map RM_L3D_NHT     (TC-8.9 only)
```

The T1-facing outbound policy is changed only in TC-8.4. Each traffic arm sends 40 frames and counts every copy on every PTF port, as the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) modules do. Every negative reading has a positive control in the same case. Packets that PTF injects "as l1" use: outer Ethernet destination = DUT router MAC, outer IPv4 source = VTEP A, destination = DUT Loopback0, UDP destination port 4789, VXLAN flags `0x08` with the VNI of the case; inner Ethernet destination = DUT router MAC, source = l1 RMAC.
#### TC-8.1 Imported RT-5 is programmed in the default VR and encapsulated (IPv4 and IPv6)

1. l1 advertises `192.0.2.0/24` and `2001:db8:290::/64` as RT-5 with L3VNI 29000.
2. PTF sends IPv4 and IPv6 packets from a downlink host to `192.0.2.10` and `2001:db8:290::10` with the DUT router MAC as destination.

Expected:

- `vtysh -c "show bgp l2vpn evpn route type prefix"` on the DUT lists the two RT-5 routes from l1 with VNI 29000 and l1's RMAC; `show ip route 192.0.2.0/24` (default VRF) is a BGP route via VTEP A, `onlink`, on `Vlan2900`.
- APP_DB `ROUTE_TABLE:192.0.2.0/24` (no VRF prefix) has `nexthop` = VTEP A, `ifname` = `Vlan2900`, `vni_label` = `29000`, `router_mac` = l1 RMAC; the same for the IPv6 prefix.
- ASIC_DB route entry `{"dest":"192.0.2.0/24",...,"vr":<S1>}`; its next hop has `SAI_NEXT_HOP_ATTR_TYPE` = `SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP`, `SAI_NEXT_HOP_ATTR_IP` = VTEP A, `SAI_NEXT_HOP_ATTR_TUNNEL_VNI` = `29000`, `SAI_NEXT_HOP_ATTR_TUNNEL_MAC` = l1 RMAC.
- All 40 packets leave once on the leaf port as VXLAN: UDP destination port 4789, outer source = DUT Loopback0, outer destination = VTEP A, VNI 29000, inner destination MAC = l1 RMAC, inner source MAC = DUT router MAC, inner TTL/hop limit decremented by 1. No copy on any other port. HW: the DUT kernel VXLAN device TX counter does not grow by 40 (hardware path).

#### TC-8.2 Decapsulation into the GRT

Precondition: TC-8.1 routes from l1 are installed. On platforms that build one tunnel per remote VTEP, the tunnel to VTEP A exists only because a route uses it (remote VNI adds for an L3VNI are ignored, [vxlanorch.cpp L2776-L2778](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/vxlanorch.cpp#L2776-L2778)).

1. PTF, as l1, on the port toward which the DUT routes VTEP A, sends 40 VXLAN packets with VNI 29000 (headers in the section introduction). Inner IPv4: source `192.0.2.10`, destination a Vlan1000 PTF host (for example `192.168.0.2`), TTL 64; inner IPv6 the same with `2001:db8:290::10` to the host's IPv6 address, hop limit 64.
2. The same with VNI 29999 (not mapped on the DUT).

Expected: step 1, 40 inner packets (not encapsulated) on the host's port only, TTL/hop limit 63, source MAC = DUT router MAC, destination MAC = the host's MAC; step 2, no packet on any port (positive control: step 1).

#### TC-8.3 RT-5 export follows the allow-list

1. Add `203.0.113.0/24` and `2001:db8:292::/64` to the GRT (static route to a Vlan1000 host) and put them in the BGP table of the default instance with `network 203.0.113.0/24` (`address-family ipv4 unicast`) and `network 2001:db8:292::/64` (`ipv6 unicast`). `advertise ipv4|ipv6 unicast` exports only what is in that BGP table.

Expected: on l1, `show bgp l2vpn evpn route type prefix` has the two prefixes from the DUT with VNI 29000 and Rmac = DUT router MAC; it does not have the DUT Loopback0 `/32` and `/128`, the PortChannel `/31` and `/126` subnets, the Vlan1000 subnet or the management subnet; traffic from l1 (PTF as l1, VNI 29000) to `203.0.113.10` reaches the host.

#### TC-8.4 EVPN-imported routes are not sent to underlay peers

1. From TC-8.1, without any change to the T1-facing policy, read `show ip bgp neighbors <T1 peer> advertised-routes` and `show bgp ipv6 neighbors <T1 peer> advertised-routes` for one uplink peer (negative control, record only).
2. Add a first entry that denies tag 2900 to the outbound route-maps used by the T1 peers (on a t0, `TO_BGP_PEER_V4` and `TO_BGP_PEER_V6`; read the names from `show running-config`): `route-map TO_BGP_PEER_V4 deny 5` / `match tag 2900`, and the same for V6. Read the advertised routes of every uplink peer and the routes on the T1 VMs.
3. Remove the added entries.

Expected: step 1 shows whether the stock policy leaks the EVPN routes (the HLD says it does unless policy is added; FRR [#22343](https://github.com/FRRouting/frr/pull/22343) needs `prefix-list UNDERLAY_ONLY out` for the same reason). After step 2, `192.0.2.0/24` and `2001:db8:290::/64` are not advertised to any underlay peer and are not on the T1 VMs, and the number of native routes advertised to each peer equals the baseline. After step 3 the advertised routes are as in step 1.

#### TC-8.5 RT-2 MAC/IP host routes in the GRT (symmetric IRB in the default VRF)

1. l2 has host H (`198.51.100.10`, `2001:db8:291::10`) in an L2VNI that only l2 has, whose SVI is in l2's default VRF; l2 advertises H as RT-2 MAC/IP with L2VNI and L3VNI 29000.
2. Send traffic from a downlink to H.
3. Remove H on l2 (RT-2 withdraw); then add it back.

Expected: DUT `show ip route 198.51.100.10/32` and `show ipv6 route 2001:db8:291::10/128` via VTEP B onlink `Vlan2900`; APP_DB `ROUTE_TABLE:198.51.100.10` and `ROUTE_TABLE:2001:db8:291::10` (fpmsyncd writes host routes without `/32` and `/128`) with `vni_label` `29000` and `router_mac` = l2 RMAC; ASIC_DB route with `vr` = S1 and a tunnel-encap next hop to VTEP B with VNI 29000; step 2 traffic encapsulated to VTEP B with VNI 29000; step 3 removes the routes from APP_DB and ASIC_DB without stale next hops, and they come back after re-add.

#### TC-8.6 ECMP over two VTEPs

1. l1 and l2 both advertise `192.0.2.0/24` with L3VNI 29000.
2. Send 64 flows (varying L4 ports) to `192.0.2.0/24`.

Expected (the DUT keeps its `maximum-paths` and `bestpath as-path multipath-relax` for the different leaf ASNs): APP_DB `ROUTE_TABLE:192.0.2.0/24` `nexthop` has both VTEPs (any order), `vni_label` = `29000,29000`, `router_mac` = the matching RMACs; ASIC_DB route points to a `SAI_OBJECT_TYPE_NEXT_HOP_GROUP` with two tunnel-encap members; each VTEP gets more than 20 % of the flows; withdrawing the route from l2 moves all flows to VTEP A.

#### TC-8.7 VNI change under traffic

1. TC-8.1 traffic running. `del_vrf_vni_map default`; in FRR on the DUT (split mode) and on both leaves `no vni 29000` then `vni 29002` (route targets unchanged); `add_vrf_vni_map default 29002`.

Expected: after convergence, traffic is encapsulated with VNI 29002; no packet with VNI 29000 after convergence; no S3 pair of 29000 left; the routes have `vni_label` `29002`. Record the convergence time.

#### TC-8.8 Default VRF and a named VRF stay apart

1. Add `Vrf_l3d` with L3VNI 29001 on the DUT (`config vrf add`, VLAN 2901 map, `config interface vrf bind Vlan2901 Vrf_l3d`, `add_vrf_vni_map Vrf_l3d 29001`; FRR `vrf Vrf_l3d` / `vni 29001` and `router bgp <DUT ASN> vrf Vrf_l3d` with `route-target import/export 65535:29001`, as the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) `vrf_l3vni` variant does) and on the leaves; give Vlan2901 a PTF host. l1 advertises `192.0.2.0/24` in both: in its default VRF (L3VNI 29000) and in its tenant VRF (L3VNI 29001), with different next hops behind l1.
2. Send to `192.0.2.10` from a GRT host and from a `Vrf_l3d` host.
3. PTF, as l1, sends VNI 29001 with an inner destination that is only in the GRT (a Vlan1000 host).

Expected: APP_DB has `ROUTE_TABLE:192.0.2.0/24` with `vni_label` `29000` and `ROUTE_TABLE:Vrf_l3d:192.0.2.0/24` with `vni_label` `29001`; ASIC_DB has two route entries with `vr` = S1 and `vr` = the `Vrf_l3d` OID; step 2 traffic from the GRT host carries VNI 29000 and from the `Vrf_l3d` host VNI 29001; step 3 is dropped (no leak into the GRT; positive control TC-8.2 step 1).

#### TC-8.9 VTEP next hop is not resolved through an EVPN route

1. Configure `ip nht bgp route-map RM_L3D_NHT` (and `ipv6 nht bgp route-map RM_L3D_NHT` for IPv6 VTEPs).
2. l1 advertises as RT-5 a prefix that covers VTEP B but no DUT subnet (for example the `/16` of VTEP B). Check that it is in the GRT with tag 2900.
3. l2 stops advertising its VTEP B `/32` over IPv4 unicast.
4. l2 advertises it again.

Expected: step 2, `show ip route <covering prefix>` has `tag 2900`; step 3, `show ip nht` shows VTEP B unresolved (not resolved via the covering prefix), routes through VTEP B (TC-8.5) are withdrawn from APP_DB and ASIC_DB, and no packet is encapsulated toward VTEP A with an inner packet for VTEP B (no loop); step 4, the routes and traffic of TC-8.5 recover. Without step 1 (record only), VTEP B may resolve through the covering prefix, which shows why the HLD requires the policy.

#### TC-8.10 Local hosts are advertised as RT-2 with the L3VNI

1. On the DUT, map VLAN 2905 to L2VNI 29005, give `Vlan2905` an IPv4 and IPv6 address (default VRF), and make a PTF port an untagged member with host H0 (`198.51.100.130`, `2001:db8:293::130`). H0 sends ARP and ND so the DUT learns it.
2. Remove H0's neighbour entries and its MAC on the DUT.

Expected: on l1, `show bgp l2vpn evpn route type macip` has H0's MAC/IP routes (IPv4 and IPv6) from the DUT with labels 29005 and 29000, the router MAC extended community = DUT router MAC, and the route targets of L2VNI 29005 (automatic, `<DUT ASN>:29005`) and of the default-VRF L3VNI (`65535:29000`); after step 2 the routes are withdrawn on l1.

#### TC-8.11 Route scale and withdraw convergence

1. l1 advertises 1000 IPv4 RT-5 prefixes (`/24` from `100.64.0.0/14`) and 1000 IPv6 RT-5 prefixes (`/64` from `2001:db8:4000::/48`) with L3VNI 29000. Record CRM `ipv4_route`, `ipv6_route` and `ipv4_nexthop` usage before.
2. When all are installed, send traffic to 10 sampled prefixes.
3. l1 withdraws all of them.

Expected: all 2000 routes in APP_DB (no VRF prefix, `vni_label` `29000`) and in ASIC_DB with `vr` = S1 within 120 s; they share one tunnel next hop to VTEP A (the `SAI_OBJECT_TYPE_NEXT_HOP` count grows by at most one per address family); CRM route usage grows by 1000 per family with no CRM threshold or `table full` log; step 2 traffic is encapsulated as in TC-8.1. After step 3 all routes are gone from APP_DB and ASIC_DB within 60 s, the tunnel next hop goes once no route uses VTEP A (TC-8.1 routes withdrawn first), and CRM usage is back to the step 1 values. Record both convergence times.
### 9. Interaction and Regression

#### TC-9.1 `tests/vrf` with a `VRF|default` row

1. With TC-1.1 applied and saved (`config save -y`, because the `tests/vrf` fixtures reload the configuration), run `tests/vrf/test_vrf.py::TestVrfCreateAndBind`. Remove the mapping and save again afterwards.

Expected: `test_vrf_in_appl_db` passes (vrfmgrd now publishes `VRF_TABLE:default`); `test_vrf_in_asic_db` counts `len(cfg_facts['VRF']) + 1` virtual routers and fails because `default` adds no VR, unless PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) is merged. This case documents that [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) is needed for images with the feature.

#### TC-9.2 SRv6 with `dt_vrf` `default`

SRv6-capable platforms only.

1. With TC-1.1 applied, add an SRv6 `End.DT46` SID with `dt_vrf` `default` (as `tests/srv6` does).
2. `del_vrf_vni_map default`; then add it again.

Expected: the SID is programmed with the default VR OID; step 2 completes (`VRF_OBJECT_TABLE|default` removed and re-added) and the SID entry is not removed or changed (Srv6Orch takes no reference on `default`, [srv6orch.cpp L1909](https://github.com/sonic-net/sonic-swss/blob/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7/orchagent/srv6orch.cpp#L1909)).

#### TC-9.3 Clean teardown and no leak

1. At the end of the module compare with the module start: ASIC_DB counts of `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY`, `SAI_OBJECT_TYPE_TUNNEL`, `SAI_OBJECT_TYPE_NEXT_HOP`, `SAI_OBJECT_TYPE_VIRTUAL_ROUTER`; `show crm resources all`; FRR running configuration.
2. Run `tests/vxlan/test_vxlan_irb.py` (PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581)) right after.

Expected: all equal to the start; S6; the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) clean-start check passes.

#### TC-9.4 Explicit route leak into the GRT follows the export policy

1. Configure a static route in the default VRF that points into `Vrf_l3d` (`ip route 198.18.0.0/24 <nh> nexthop-vrf Vrf_l3d`) and `network 198.18.0.0/24` in the default instance.
2. Add `198.18.0.0/24` to `PL_L3D_EXPORT`; then remove it.

Expected: the route is in the GRT; it is exported as RT-5 with VNI 29000 only while it is in the allow-list; other `Vrf_l3d` routes are not exported in VNI 29000 (HLD 12: no automatic leaking).
## Requirements Traceability

| HLD requirement ([HLD 5](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L84-L97)) | Test cases |
| --------------- | ---------- |
| 1. One VNI 1..16777215 on `VRF\|default`; YANG accepts `default` | TC-1.1, TC-1.5, TC-1.6, TC-1.10, TC-2.1, TC-2.2, TC-4.7 |
| 2. Reuse the VXLAN, NVO, VLAN/VNI, EVPN and route pipelines | TC-3.1, TC-3.6, TC-4.1, TC-4.2, TC-4.6, TC-8.1 |
| 3. Originate selected GRT prefixes and install imported RT-5 | TC-8.1, TC-8.3 |
| 4. RT-2 MAC/IP for a VLAN SVI in the default VRF | TC-8.5, TC-8.10 |
| 5. Default-VRF remote routes use the default VR OID | TC-8.1, TC-8.5, TC-8.6, TC-8.11 |
| 6. No Linux VRF device, no new SAI virtual router | TC-3.1, TC-3.2, TC-3.3 (S2, S4) |
| 7. Add, delete, restart, reload, reboot are idempotent | TC-1.2, TC-1.3, TC-4.5, TC-7.1 to TC-7.7 |
| 8. Named-VRF behaviour is preserved | TC-1.12, TC-5.3, TC-9.1 |
| 9. In-place VNI change rejected; coalesced change reconciled | TC-1.4, TC-4.3 |
| 10. Default and named VRFs together; one owner per VNI; pending transfer | TC-1.8, TC-4.4, TC-5.1, TC-5.2, TC-8.8 |
| 11. Split mode and frrcfgd mode | TC-6.1 to TC-6.4, TC-7.4 |
| 12. RT-5 export policy, underlay isolation, NHT policy | TC-8.3, TC-8.4, TC-8.9, TC-9.4 |

| HLD test list ([HLD 13](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md#L390-L470)) | Test cases in this plan |
| --------------------------- | ----------------------- |
| 13.1 Management and YANG | TC-1.10, TC-1.12, TC-2.1, TC-2.2, TC-7.1 |
| 13.2 vrfmgrd | TC-3.1, TC-3.2, TC-1.3, TC-4.1 to TC-4.7 (item 6: TC-4.6, see note 10) |
| 13.3 VRFOrch | TC-3.1, TC-3.2, TC-4.3, TC-4.4, TC-5.3, TC-7.5 |
| 13.4 VxlanVrfMapOrch | TC-3.1, TC-3.2, TC-3.6, TC-1.11, TC-4.1, TC-4.2, TC-4.4, TC-5.1 |
| 13.5 sonic-utilities | TC-1.1 to TC-1.12 |
| 13.6 frrcfgd and modes | TC-6.1 to TC-6.4 |
| 13.7 Races and negatives | TC-4.1 to TC-4.7 |
| 13.8.1 Configure/remove, all DBs, FRR, kernel | TC-1.1, TC-3.1, TC-3.2, TC-6.1, TC-6.3 |
| 13.8.2 / 13.8.14 Local RT-5 export with allow-list | TC-8.3 |
| 13.8.3 Remote RT-5, bidirectional traffic | TC-8.1, TC-8.2 |
| 13.8.4 Remove and re-add with another VNI | TC-1.2, TC-8.7 |
| 13.8.5 Negative dependencies | TC-1.8, TC-1.11, TC-4.6 |
| 13.8.6 Cold reboot, warm restart | TC-7.3, TC-7.5, TC-7.6, TC-7.7 |
| 13.8.7 Named-VRF and L2 EVPN sanity | TC-5.3, TC-9.3 (runs the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) modules after) |
| 13.8.8 Local RT-2 advertisement | TC-8.10 |
| 13.8.9 Remote RT-2 host routes | TC-8.5 |
| 13.8.10 RT-2 withdraw and MAC mobility | TC-8.5 step 3 (withdraw only; MAC mobility is covered by [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) for L2) |
| 13.8.11 RT-2 and RT-5 together, VNI selection | TC-8.5 with TC-8.1 on one rig, TC-8.8 |
| 13.8.12 Split-mode VNI mismatch | TC-6.2 |
| 13.8.13 Route leaking | TC-9.4 |
| 13.8.15 Imported routes not sent to underlay | TC-8.4 |
| 13.8.16 NHT policy | TC-8.9 |
| 13.8.17 Save and reload | TC-7.1 |

## Topology Applicability Matrix

**DB** = configuration and DB checks only. **HW** = needs an L3 VXLAN capable ASIC for the stated hardware check. **Rig** = needs the FRR leaf rig. P1 to P3 = suggested priority. **Phase** (see [Automation Notes](#automation-notes)): 1 = no rig, runs on KVM t0 now; 2 = needs the leaf rig of [sonic-mgmt PR 28581](https://github.com/sonic-net/sonic-mgmt/pull/28581).

| Cases | KVM t0 (vs) | HW t0 | HW t2 / lt2 single ASIC | Multi-ASIC | Needs | Priority | Phase |
| ----- | ----------- | ----- | ----------------------- | ---------- | ----- | -------- | ----- |
| TC-1.1 to TC-1.12 | Yes | Yes | Yes | With `-n` | DB | P1 | 1 |
| TC-1.13 | No | No | No | Yes | DB | P3 | 1 |
| TC-2.1, TC-2.2 | Yes | Yes | Yes | With `-n` | DB | P1 | 1 |
| TC-3.1 to TC-3.6 | Yes (VS SAI) | Yes | Yes | Not planned | DB; TC-3.3 traffic is native | P1 | 1 |
| TC-4.1 to TC-4.7 | Yes | Yes | Yes | Not planned | DB | P2 | 1 |
| TC-5.1 to TC-5.3 | Yes | Yes | Yes | Not planned | DB | P1 | 1 |
| TC-6.1 to TC-6.4 | Yes | Yes | Yes | Not planned | DB, FRR | P1 (TC-6.2 P2) | 1 |
| TC-7.1 to TC-7.4 | Yes | Yes | Yes | Not planned | DB | P1 | 1 (traffic check: 2) |
| TC-7.5 | Best effort (see TC) | Yes | Yes | Not planned | DB | P2 | 1 |
| TC-7.6 | No | Yes (t0) | No | Not planned | HW, sonic-utilities [#4902](https://github.com/sonic-net/sonic-utilities/pull/4902) | P2 | 1 (HW t0; traffic check: 2) |
| TC-7.7 | Yes | Yes | Yes | Not planned | DB | P2 | 1 (traffic check: 2) |
| TC-8.1 to TC-8.8, TC-8.10 | Expected with kernel data plane (not verified) | Yes | Yes (borrowed ports) | Not planned | Rig, HW for the hardware-path check | P1 (TC-8.6, TC-8.7 P2) | 2 |
| TC-8.9, TC-8.11 | Expected (not verified) | Yes | Yes | Not planned | Rig | P2 | 2 |
| TC-9.1 | Yes | Yes | Yes | Not planned | DB | P2 | 1 |
| TC-9.2 | If SRv6 is supported on vs | SRv6 platforms | SRv6 platforms | Not planned | SRv6 | P3 | 1 |
| TC-9.3 | Yes | Yes | Yes | Not planned | DB | P1 | 1 (step 2: 2) |
| TC-9.4 | Expected (not verified) | Yes | Yes | Not planned | Rig | P3 | 2 |

Dual-ToR testbeds are skipped (one DUT is configured), as in PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581).

## Pre-validation

Read-only probes on 12/18/2026 (the BGP policy probe on 12/19/2026) on a shared physical t0 (`ToRRouter`, Juniper QFX5241, Broadcom), image `SONiC.202511I20261217234237__devpublish` (build commit `8cbed885b`), FRR 10.4.1, `docker_routing_config_mode` `separated`. No configuration was changed. The image does not contain the feature, so **no feature test case is pre-validated**. Only the baseline and the helper methods were checked.

| Item | Probe | Result |
| ---- | ----- | ------ |
| Feature present on 202511 | `grep -n` in `config/main.py` (`add_vrf_vni_map`, `del_vrf_vni_map`); `pattern` in `/usr/local/yang-models/sonic-vrf.yang`; `grep -c` of `Skipping VRF netdev creation for default VRF` in `/usr/bin/vrfmgrd` and `Default VRF was added as a logical VRF` in `/usr/bin/orchagent` (swss container) | Not present: old CLI (requires an existing `VRF` row; delete writes `vni` `0`), pattern `Vrf[a-zA-Z0-9_-]+`, both counts `0`. The grep is usable as the feature gate |
| CLI syntax | `config vrf --help`, `config vrf add_vrf_vni_map --help`, `config vrf del_vrf_vni_map --help`, `show vxlan --help` | `add_vrf_vni_map [OPTIONS] <vrf-name> <vni>`, `del_vrf_vni_map [OPTIONS] <vrf-name>`, `show vxlan vrfvnimap` present |
| Show format | `show vxlan vrfvnimap` (no mapping) | Two columns `VRF`, `VNI`, `Total count : 0` (no `VTEP` column; note 2) |
| S1 method | `sonic-db-cli ASIC_DB keys "ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER:*"`; `keys "ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*0.0.0.0/0*"` | One VR `oid:0x3000000000043`; the `0.0.0.0/0` route has `"vr":"oid:0x3000000000043"`. Method works |
| Clean start | `sonic-db-cli CONFIG_DB keys "VRF*"`, `keys "VXLAN*"`; `APPL_DB keys "VRF_TABLE*"`, `"VXLAN_VRF_TABLE*"`; `STATE_DB keys "VRF_*"`; `ip -br link show type vrf` | All empty: no `VRF\|default` placeholder row on this image, no VXLAN configuration |
| FRR | `vtysh -c "show version"`, `show bgp l2vpn evpn summary`, `show running-config` | FRR 10.4.1; no L2VPN EVPN neighbours; no `vrf`/`vni` configuration |
| t0 BGP policy used by TC-8.4 and TC-8.6 | `show running-config` filtered for `route-map`, `multipath`, `PEER_V` | `neighbor PEER_V4 route-map TO_BGP_PEER_V4 out`, `neighbor PEER_V6 route-map TO_BGP_PEER_V6 out`, both maps only `permit 100` (so `deny 5` is free); `bgp bestpath as-path multipath-relax` present |
| Code facts used by the expected results | Read of the merged sources at the pinned commits (links in [Source references](#source-references)) | CLI messages, log strings and levels, APP_DB keys, the L2 entry replacement and the NVO-delete behaviour are taken from the code and the DVS tests, not from a run |
| All TC-x.y of this plan | - | Not run (feature not in the image). DVS tests of sonic-swss [#4965](https://github.com/sonic-net/sonic-swss/pull/4965) and unit tests of sonic-utilities [#4900](https://github.com/sonic-net/sonic-utilities/pull/4900) cover parts of sections 1 to 5 at component level, per those PRs; they were not run for this plan |

## Automation Notes

- **Phases.** The automation is delivered in two phases, as suggested in review.
  - Phase 1: `tests/vxlan/test_l3vni_default_vrf.py` with sections 1 to 7 and 9, except the traffic checks of section 7, TC-9.3 step 2 and TC-9.4. These need no rig and run on KVM `vms-kvm-t0` now (and on HW t0 and t2/lt2 single ASIC; TC-7.6 on HW t0 only).
  - Phase 2: section 8, the traffic checks of section 7, TC-9.3 step 2 and TC-9.4. They need the FRR leaf rig of [sonic-mgmt PR 28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (still open) and are added as a `default_l3vni` variant of that rig (`tests/vxlan/test_vxlan_irb.py` helpers and `files/vxlan_evpn_l2_leaves.sh`) once it merges, so that the leaf, PTF counting and teardown code is reused, not copied.
- **Feature gate.** The module runs on master and `202611` images (note 1). Skip the module with a clear reason unless `docker exec swss grep -c "Skipping VRF netdev creation for default VRF" /usr/bin/vrfmgrd` is greater than 0 and `sonic-vrf.yang` has `|default` in the `VRF` key pattern (pre-validated as a working check, see above); `202511` and older images are skipped.
- **Clean start and restore.** Fail fast if `VRF|default` has a non-zero `vni` or a `VXLAN_VRF_TABLE:*_default` key exists at start. A `VRF|default` row without `vni` (the placeholder that PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) reports) is recorded and restored after each CLI delete, because `del_vrf_vni_map default` removes the whole row. Reuse an existing VTEP/NVO and do not delete it. Remove the mapping first, wait for S6, then the VLAN maps, VLANs, NVO and VTEP the fixture created. A failed case must not leave the mapping (it breaks the [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) clean-start check).
- **Waits.** Poll with `wait_until` (APP_DB 30 s, ASIC_DB 60 s); never `sleep` for a pending check except the fixed 30 s observation window of TC-4.4 (pending state is checked by absence).
- **LogAnalyzer.** Expected regexes for the negative cases: `Invalid VNI .* for VRF default`, `Rejected VRF VNI configuration for default` (both ERR, TC-4.7) and `currently owned by VRF .* waiting for ownership release` (WARNING, TC-4.4). CLI errors (`VNI mapped to vrf default, ...`) are not logged and are checked on the command output. Many useful vrfmgrd and orchagent messages are INFO (`NVO Tunnel not present`, `Deferring VNI ...`) and are not in syslog at the default log level; the cases do not depend on them.
- **FRR checks.** Use `show evpn vni <vni> json` and a regex on the top-level `vni <vni>` line, not a `vrf default` block. Configure the route targets of section 8 explicitly on the DUT and the leaves.
- **Config reload.** Group the cases that need `config reload` or a reboot (TC-6.x mode switch, TC-7.x) at the end of the module to limit reloads.
- **Marks.** `pytest.mark.topology("t0", "t2")`; `tests_mark_conditions.yaml` entries for: dual-ToR, multi-ASIC (except TC-1.13), platforms whose SAI rejects a `VNI_TO_VIRTUAL_ROUTER_ID` entry with the default VR (list to be agreed; such a platform shows `Error adding tunnel map entry` in TC-3.1), and TC-7.6 on vs and DNX. Use `duthosts`/`enum_rand_one_per_hwsku_frontend_hostname`, `config_reload(duthost, safe_reload=True)` and `loganalyzer` fixtures as the other `tests/vxlan` modules do.
- **Shared DUT safety.** The cases are disruptive only in section 7. TC-3.3 checks that the GRT is not disturbed while the mapping is added and removed.

## Open Questions for Reviewers

1. **`VRF|default` placeholder row.** PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) says newer images ship a `VRF|default` row in CONFIG_DB (not present on the probed 202511 image). Which component writes it, and with which fields? `del_vrf_vni_map default` deletes the whole row; should it only remove `vni` when other fields are present?
2. **Show output.** Should `show vxlan vrfvnimap` get the `VTEP` column of the HLD example, and a pending/operational indication (HLD 7.8)? Today a pending mapping cannot be told apart from an active one with the CLI.
3. **Leading zeros.** Should the CLI reject or canonicalize a VNI with leading zeros, as vrfmgrd does? Today the result depends on how the VLAN-VNI map was entered.
4. **Resolved: `vni` `0` for `default`.** YANG accepts `VRF|default` with `vni` `0` (TC-2.2). The CLI can remove such a row: `add_vrf_vni_map` takes `vni` `0` as no mapping, so `add_vrf_vni_map default <vni>` and then `del_vrf_vni_map default` delete it (note 12, TC-2.2 step 3; answered in review).
5. **Platform support.** Which SAI implementations support `SAI_TUNNEL_MAP_TYPE_VNI_TO_VIRTUAL_ROUTER_ID` with the switch default VR? The list is needed for `tests_mark_conditions.yaml`.
6. **Fast reboot.** HLD 10 says fast boot follows the normal VXLAN ordering. Is fast reboot with an EVPN VTEP supported, and should a case be added?
7. **Rig.** Is a `default_l3vni` variant in the PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) IRB rig acceptable to its author, or should section 8 be a separate module that imports the rig helpers?
8. **Resolved: branches.** `202611` has the three changes, `202511` does not (note 1). The module runs on `202611` and master images; on `202611` the GCU remove of the last `VRF` row uses `/VRF` (answered in review).
9. **Leaf image.** Does the default FRR leaf image of [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (`quay.io/frrouting/frr:10.5.4`) bring up a global `vni <vni>` L3VNI in the leaf's default VRF? FRR has no merged topotest for it yet (PR [#22343](https://github.com/FRRouting/frr/pull/22343) is open).
10. **Resolved: frrcfgd command form.** FRR 10.7.1, which master and `202611` build, accepts `vrf default` then `vni <vni>` and shows it as the top-level `vni <vni>` (TC-6.3, from the FRR code; not run; answered in review).
11. **Resolved: HLD 13.2 item 6.** The code is intended: `vxlanmgrd` owns the NVO acceptance, and the DVS test `test_VRFMgr_NvoDeleteWaitsForAcceptedStateForAllVrfs` checks it. The HLD text should be fixed (note 10; answered in review).

## References

- HLD: [L3VNI over Default VRF](https://github.com/sonic-net/SONiC/blob/6e7426544ec09fea23322cf04f5d1f942cab1b20/doc/vxlan/l3vni_default_vrf_hld.md), SONiC PR [#2563](https://github.com/sonic-net/SONiC/pull/2563)
- sonic-swss PR [#4965](https://github.com/sonic-net/sonic-swss/pull/4965), merge commit [e1aa62a](https://github.com/sonic-net/sonic-swss/commit/e1aa62a5d7eb9cbb812df6b5f36c292f1bbec6d7)
- sonic-utilities PR [#4900](https://github.com/sonic-net/sonic-utilities/pull/4900), merge commit [875672c](https://github.com/sonic-net/sonic-utilities/commit/875672c83fca068499510b38a5204f110b650b6d)
- sonic-buildimage PR [#30332](https://github.com/sonic-net/sonic-buildimage/pull/30332), merge commit [a892dd5](https://github.com/sonic-net/sonic-buildimage/commit/a892dd5d4396df2b31bac1ef83190ffbbb1fc77e)
- FRR topotest for L3VNI in the default VRF (open): [FRRouting/frr#22343](https://github.com/FRRouting/frr/pull/22343)
- sonic-mgmt PR [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) (EVPN single-homing test plan), PR [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (L2 VxLAN, EVPN and IRB modules), PR [#27014](https://github.com/sonic-net/sonic-mgmt/pull/27014) (`VRF|default` row in `tests/vrf`)
- sonic-utilities PR [#4902](https://github.com/sonic-net/sonic-utilities/pull/4902) (fast-reboot/warm-reboot: check for a leftover CPA tunnel only when setting up CPA, so `warm-reboot` works with VXLAN tunnels)
