# VXLAN Show CLI and Tunnel Counters Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/18/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review comments: P2P/P2MP mode read before the remote push and a missing row or tunnel fails on `vs`; TC-8.2 step 1 and the last row of TC-8.7 only recorded; TC-2.3 step 4 without an NVO; N13 `xfail` only on images with the CONFIG_DB check; relation to [sonic-mgmt #28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) corrected; Q5 and Q9 answered; multi-ASIC cases added (section 10) |
| 0.3 | 12/21/2026 | Khozema Miyaji | Address review: TC-10.2 creates a tunnel with counters in one namespace only, so a `tunnelstat` that reads the wrong COUNTERS_DB fails; N12 and the matrix name the releases of the TH4/TH5 skip ([sonic-mgmt #26821](https://github.com/sonic-net/sonic-mgmt/pull/26821)) |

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
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| VTEP | VXLAN Tunnel End Point. In CONFIG_DB it is a `VXLAN_TUNNEL\|<name>` row with `src_ip` (and optional `dst_ip`) |
| NVO | Network Virtualization Overlay. `VXLAN_EVPN_NVO\|<name>` with `source_vtep`, used by EVPN |
| VLAN-VNI map | `VXLAN_TUNNEL_MAP\|<vtep>\|map_<vni>_Vlan<id>` with `vlan` and `vni` |
| VRF-VNI map | The `vni` field of a `VRF\|<vrf>` row (L3 VNI) |
| Remote VNI | APPL_DB `VXLAN_REMOTE_VNI_TABLE:Vlan<id>:<remote_vtep_ip>` with the field `vni`. fdbsyncd writes it for EVPN IMET routes ([fdbsync.cpp L1423-1451](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/fdbsyncd/fdbsync.cpp#L1423-L1451)). orchagent (`EvpnRemoteVnip2pOrch` or `EvpnRemoteVnip2mpOrch`) consumes it |
| Remote MAC | APPL_DB `VXLAN_FDB_TABLE:Vlan<id>:<mac>` with `remote_vtep` (or `nexthop_group` for EVPN multihoming, or `ifname`), `vni`, and `type`. fdbsyncd writes it, or fpmsyncd when `mac_sync_mode` is `fpm` ([fdbsync.cpp L129-199](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/fdbsyncd/fdbsync.cpp#L129-L199)). FdbOrch consumes it |
| Remote VTEP | STATE_DB `VXLAN_TUNNEL_TABLE\|EVPN_<remote_ip>` with `src_ip`, `dst_ip`, `tnl_src` (`EVPN`), and `operstatus`. vxlanorch writes it when it creates a per-remote-VTEP (DIP, P2P) tunnel for a remote VNI ([vxlanorch.cpp L564-580, L2136-2178](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L2136-L2178)) |
| Tunnel counters | Per tunnel `SAI_TUNNEL_STAT_IN/OUT_OCTETS/PACKETS` in COUNTERS_DB, polled by the flex counter group `TUNNEL_STAT_COUNTER` |
| `tunnelstat` | sonic-utilities script that prints tunnel counters. `show vxlan counters` runs `tunnelstat -T vxlan` |
| Name map | COUNTERS_DB hashes `COUNTERS_TUNNEL_NAME_MAP` (tunnel name -> OID) and `COUNTERS_TUNNEL_TYPE_MAP` (OID -> `SAI_TUNNEL_TYPE_VXLAN`) |
| Producer push | An APPL_DB row that the test writes with `swssconfig` in the swss container. `swssconfig` writes through `ProducerStateTable`, so orchagent consumes the row as it consumes a row from fdbsyncd. sonic-swss `tests/test_evpn_tunnel.py` and `tests/test_evpn_fdb.py` use the same method on `vs` |
| Display-only row | An APPL_DB row that the test writes with `sonic-db-cli ... hset`. No daemon is notified, so it only drives a show command. Used only for row shapes that one DUT cannot create through orchagent (see [Remote state](#remote-state-producer-push-and-display-only-rows)) |
| HW | Test step that needs VXLAN support in the ASIC (traffic or non-zero counters). Marked **[HW]** |
| PV | Pre-validated: the step was run read-only on a DUT while this plan was written. Marked **[PV]** |

## Introduction

### Objective

The `show vxlan` command group is the operator view of static VXLAN and EVPN VXLAN state. It reads CONFIG_DB, APPL_DB, STATE_DB, and COUNTERS_DB. The sonic-mgmt tests only run `show vxlan tunnel` and `show vxlan name`, and only to read the VTEP source IP. No test runs the other subcommands, `tunnelstat`, or `counterpoll tunnel`, and no test checks that the CLI output matches the databases.

This test plan validates that:

1. every `show vxlan` subcommand works on a DUT without VXLAN configuration, and prints an empty table and `Total count : 0`;
2. `config vxlan add|del`, `config vxlan evpn_nvo add|del`, `config vxlan map add|del`, and `config vxlan map_range add|del` write the documented CONFIG_DB rows, reject invalid input with the documented message, and are shown by `show vxlan interface|tunnel|name|vlanvnimap`;
3. `config vrf add_vrf_vni_map|del_vrf_vni_map` is shown by `show vxlan vrfvnimap`;
4. `show vxlan remotevtep|remotevni|remotemac` show the remote VTEP rows that vxlanorch writes and the APPL_DB remote VNI and remote MAC rows exactly, filter by remote VTEP IP exactly, handle IPv4 and IPv6 remote VTEPs, and implement the `count` argument;
5. the tunnel counter path works end to end: `counterpoll tunnel` writes `FLEX_COUNTER_TABLE|TUNNEL`, vxlanorch fills the name and type maps for every tunnel created in the ASIC (static and EVPN), `tunnelstat -T vxlan`, `show vxlan counters`, and `sonic-clear tunnelcounters` print and snapshot the COUNTERS_DB values, and the counters count VXLAN traffic **[HW]**;
6. the CLI output stays consistent with the databases across `config save` and `config reload`, and the DUT goes back to the baseline after cleanup.

The plan is written for a single DUT on the `t0` topology and for the KVM `vs` testbed. It does not need an EVPN peer. Remote VNIs and remote MACs are pushed into APPL_DB through `ProducerStateTable` (`swssconfig`), so vxlanorch and FdbOrch program them and vxlanorch writes the remote VTEP rows itself. Two row shapes that one DUT cannot create (an IPv6 remote VTEP and an EVPN multihoming MAC) use display-only rows. Only the counter traffic cases need VXLAN hardware. Only section 10 needs a multi-ASIC DUT.

### Relation to other VXLAN plans and tests

This plan is about the CLI and the counter path. It complements the following work and does not duplicate it:

| Work | Scope | Overlap with this plan |
| ---- | ----- | ---------------------- |
| sonic-mgmt [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) (open, test plan) and [#29645](https://github.com/sonic-net/sonic-mgmt/pull/29645) (its SpyTest suite) | EVPN VXLAN single-homing, multi-DUT with BGP EVPN peers and traffic generator | It uses some `show vxlan` commands as checks of EVPN state. It does not test the CLI itself (arguments, filters, counts, IPv6 keys, DB consistency) or the counter path |
| sonic-mgmt [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (open, tests) | L2 VXLAN, L2 EVPN with an FRR leaf, warm reboot, churn, IRB | It checks most state in the DBs and the kernel directly. Its helper `oper_up_vteps()` (`tests/vxlan/vxlan_l2_helpers.py`) runs `show vxlan remotevtep` to wait for `oper_up`, and it writes remote VNIs and remote MACs with `swssconfig`, as this plan does. It does not test the CLI itself (arguments, filters, counts, IPv6 keys, DB consistency), and it does not run `tunnelstat` or the counter path. A run of [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) can reuse the checks of this plan as CLI assertions |
| sonic-mgmt [#19020](https://github.com/sonic-net/sonic-mgmt/pull/19020) (open, test plan) | VXLAN tunnel names longer than 15 characters | None. Name length is out of scope here |
| `tests/vxlan/*` on master | VNET and static VXLAN data path on `t1` | See [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis) |

## Feature Overview

### Commands

| Command | Data source | Source (sonic-utilities master `02bbb60`) |
| ------- | ----------- | ----------------------------------------- |
| `show vxlan name <vxlan_name>` | CONFIG_DB `VXLAN_TUNNEL`, `VXLAN_TUNNEL_MAP` | [show/vxlan.py L19-60](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L19-L60) |
| `show vxlan tunnel` | CONFIG_DB `VXLAN_TUNNEL`, `VXLAN_TUNNEL_MAP` | [L62-103](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L62-L103) |
| `show vxlan interface` | CONFIG_DB `VXLAN_TUNNEL`, `VXLAN_EVPN_NVO`, `LOOPBACK_INTERFACE` | [L105-158](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L105-L158) |
| `show vxlan vlanvnimap [count]` | CONFIG_DB `VXLAN_TUNNEL_MAP` | [L160-201](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L160-L201) |
| `show vxlan vrfvnimap` | CONFIG_DB `VRF` (field `vni`) | [L203-233](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L203-L233) |
| `show vxlan remotevtep [count]` | STATE_DB `VXLAN_TUNNEL_TABLE` | [L235-282](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L235-L282) |
| `show vxlan remotevni <ip\|all> [count]` | APPL_DB `VXLAN_REMOTE_VNI_TABLE` | [L284-337](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L284-L337) |
| `show vxlan remotemac <ip\|all> [count]` | APPL_DB `VXLAN_FDB_TABLE` | [L339-388](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L339-L388) |
| `show vxlan counters [<tunnel>] [-p <period>] [--verbose]` | runs `tunnelstat -T vxlan [-p] [-i]`; COUNTERS_DB | [L390-426](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L390-L426) |
| `config vxlan add\|del`, `evpn_nvo add\|del`, `map add\|del`, `map_range add\|del` | writes CONFIG_DB | [config/vxlan.py L19-361](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L19-L361) |
| `tunnelstat [-c] [-d] [-D] [-j] [-t TAG] [-i TUNNEL] [-p PERIOD] [-T TYPE]` | COUNTERS_DB | [scripts/tunnelstat L1-314](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat) |
| `sonic-clear tunnelcounters` | runs `tunnelstat -c` (snapshot of all tunnels) | [clear/main.py L237-241](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/clear/main.py#L237-L241) |
| `counterpoll tunnel enable\|disable\|interval <100-30000>` | writes CONFIG_DB `FLEX_COUNTER_TABLE\|TUNNEL` | [counterpoll/main.py L409-446](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L409-L446), `counterpoll show` row `TUNNEL_STAT` [L875, L911-912](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L911-L912) |

The command reference lists the group in [doc/Command-Reference.md L15328-15393](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/doc/Command-Reference.md#L15328-L15393). The EVPN VXLAN HLD gives the expected output of every show command in [section 5.1.2](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md#L1075-L1218) and the counter design in [sections 4.2.4 and 4.3.11.1](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md#L980-L993). There is no separate tunnel counter HLD.

### Counter data path

```text
counterpoll tunnel enable
        |
        v
CONFIG_DB FLEX_COUNTER_TABLE|TUNNEL  FLEX_COUNTER_STATUS=enable (no row by default)
        |
        v  flexcounterorch: key TUNNEL -> group TUNNEL_STAT_COUNTER
           on "enable": VxlanTunnelOrch::generateTunnelCounterMap() starts a 1 s timer
        |
VXLAN tunnel created in the ASIC (VxlanTunnel::createTunnelHw)
        |  addTunnelToFlexCounter(oid, name) -> pending list
        v
timer: for each pending tunnel (in traditional flex counter mode only when its OID is in ASIC_DB VIDTORID)
        COUNTERS_DB COUNTERS_TUNNEL_NAME_MAP  <name> = <oid>   (<name>: vtep_cli, or EVPN_<remote_ip>)
        COUNTERS_DB COUNTERS_TUNNEL_TYPE_MAP  <oid>  = SAI_TUNNEL_TYPE_VXLAN
        counter id list (4 SAI_TUNNEL_STAT_* ids) to syncd; in traditional flex counter
        mode it is also FLEX_COUNTER_DB FLEX_COUNTER_TABLE:TUNNEL_STAT_COUNTER:<oid>
        |
        v  syncd polls (default 10 s for the group)
COUNTERS_DB COUNTERS:<oid>  SAI_TUNNEL_STAT_IN/OUT_OCTETS/PACKETS
COUNTERS_DB RATES:<oid>     RX/TX_BPS/PPS from tunnel_rates.lua, only after enable_counters.py
                            has set RATES:TUNNEL TUNNEL_ALPHA (60 s to 180 s after swss starts)
        |
        v
tunnelstat -T vxlan [-i <name>] [-p N]   <-   show vxlan counters [<name>] [-p N]
tunnelstat -c                            <-   sonic-clear tunnelcounters
(snapshot: one directory per user ID and tag under /tmp/cache/tunnelstat/)
```

Behaviors from the source that the test cases depend on (sonic-swss master `1b47784`, sonic-utilities master `02bbb60`):

| Behavior | Source |
| -------- | ------ |
| `config vxlan add` accepts only one VTEP (`VTEP already configured.`). The YANG model allows two `VXLAN_TUNNEL` rows and does not make `src_ip` mandatory. | [config/vxlan.py L38-45](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L38-L45); [sonic-vxlan.yang L37-56](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/yang-models/sonic-vxlan.yang#L37-L56) (`max-elements 2`) |
| `config vxlan del` fails while an NVO, a VLAN-VNI map, or a VNET references the VTEP. `evpn_nvo del` fails while a VLAN-VNI map exists. | [config/vxlan.py L65-91, L145-152](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L65-L91) |
| `map add` checks: VLAN digits and 1-4094, VNI digits and 1-16777215, VTEP exists, VLAN exists, VLAN not mapped, VNI not mapped. The key is `<vtep>\|map_<vni>_Vlan<id>`. `map del` fails while the VNI is a VRF VNI. | [config/vxlan.py L175-206, L235-251](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L175-L206) |
| `map_range add` maps `vlan_start..vlan_end` inclusive. A missing VLAN prints `VlanX not configured` and is skipped. An already mapped VLAN or VNI prints a message and is skipped. | [config/vxlan.py L274-315](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L274-L315) |
| The tunnel is created in the ASIC only when a VLAN-VNI map, a VRF-VNI map, a VNET, or an EVPN remote VNI uses it. A `VXLAN_TUNNEL` row alone creates no SAI object. | [vxlanorch.cpp L1797-1850, L2235-2300, L2431-2530](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L1797-L1850) |
| A tunnel is added to the flex counter after `create_tunnel` succeeds and removed before `remove_tunnel`. | [vxlanorch.cpp L926-933, L985-1010](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L985-L1010) |
| The name and type maps are written by a 1 s timer, which starts at the first `enable` of `FLEX_COUNTER_TABLE\|TUNNEL` and runs until orchagent stops (`disable` does not stop it). While it runs, it writes each new tunnel to the maps within 1 s, also while counters are disabled. `disable` does not clear the maps. A tunnel removed before the timer ran is only dropped from the pending list. | [vxlanorch.cpp L1393-1461, L1463-1512](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L1430-L1512); [flexcounterorch.cpp L59, L90, L301-303](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/flexcounterorch.cpp#L301-L303) |
| The counter ids are `SAI_TUNNEL_STAT_IN_OCTETS`, `IN_PACKETS`, `OUT_OCTETS`, `OUT_PACKETS`. | [vxlanorch.cpp L70-76](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L70-L76) |
| The default `init_cfg.json` has no `FLEX_COUNTER_TABLE\|TUNNEL` row, so tunnel counters are off until `counterpoll tunnel enable`, and `counterpoll show` has no `TUNNEL_STAT` row. | [init_cfg.json.j2 L24-72](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/files/build_templates/init_cfg.json.j2#L24-L72); counterpoll/main.py L911 |
| STATE_DB `VXLAN_TUNNEL_TABLE` (the source of `remotevtep`) is written only for tunnels created by EVPN (`tnl_src` `EVPN`), with `operstatus` `down` first. A static tunnel with `dst_ip` is not written. | [vxlanorch.cpp L564-580, L2136-2170](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L564-L580) |
| `tunnelstat` exits with 1 and `Unknown tunnel type <t>` for a type other than `vxlan`, and with 2 and `Interface <t> missing from COUNTERS_TUNNEL_NAME_MAP! Make sure it exists` for an unknown `-i`. | [scripts/tunnelstat L119-125](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat#L119-L125) |
| On master, `show vxlan counters <tunnel>` first checks CONFIG_DB and prints `VXLAN tunnel <t> not configured` (exit 0) for an unknown tunnel. Older images (202511) pass the name to `tunnelstat -i`. | [show/vxlan.py L397-412](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L397-L412) |
| The remote VTEP IP argument of `remotevni` and `remotemac` is checked with `netaddr.IPAddress`. | [show/vxlan.py L291-293](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L291-L293); [utilities_common/cli.py L215-224](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L215-L224) |
| A remote VNI creates one tunnel per remote VTEP, named `EVPN_<remote_ip>`, when the SAI supports the P2P peer mode (DIP tunnels). This tunnel is created with `createTunnelHw`, so it is added to the tunnel flex counter like a static tunnel. On a P2MP platform no per-remote tunnel and no STATE_DB row are created. | [vxlanorch.cpp L1234-1272, L1365-1389, L2085-2096](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L1234-L1272); [orchdaemon.cpp L643-651](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/orchdaemon.cpp#L643-L651) |
| orchagent consumes `VXLAN_REMOTE_VNI_TABLE` and `VXLAN_FDB_TABLE` through `ConsumerStateTable`. A row written with `ProducerStateTable` (`swssconfig`) is programmed. A plain `hset` adds no key to the key set and publishes nothing, so orchagent does not see it. | [orchdaemon.cpp L250-253, L643-651](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/orchdaemon.cpp#L250-L253) |
| fdbsyncd (in the swss container on master) also reads these APPL_DB tables directly. After a warm restart it reconciles `VXLAN_REMOTE_VNI_TABLE`, and `VXLAN_FDB_TABLE` in kernel mode. When `mac_sync_mode` changes from `fpm` to `kernel`, it adopts every `VXLAN_FDB_TABLE` key. In `fpm` mode fpmsyncd, not fdbsyncd, writes `VXLAN_FDB_TABLE`. | [fdbsync.cpp L129-145, L147-300](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/fdbsyncd/fdbsync.cpp#L129-L300) |
| vxlanmgrd reads STATE_DB `VXLAN_TUNNEL_TABLE`. After a warm reboot, while it has no VLAN-VNI map, any key in that table stops VLAN-VNI map creation (`State VXLAN tunnel table not yet empty.`). | [vxlanmgr.cpp L575-595](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/cfgmgr/vxlanmgr.cpp#L575-L595) |
| `sonic-clear tunnelcounters` runs `tunnelstat -c`. The snapshot is stored per user ID and tag (under `/tmp/cache/tunnelstat/`, or `$SONIC_CLI_CACHE_DIR`), so a snapshot taken with `sudo` is not seen by a command run without `sudo`. | [clear/main.py L237-241](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/clear/main.py#L237-L241); [utilities_common/cli.py L929-950](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L929-L950) |
| The rate columns need `RATES:TUNNEL` `TUNNEL_ALPHA` in COUNTERS_DB. `enable_counters.py` sets it (alpha `0.18`) 180 s after swss starts when the switch booted less than 5 minutes before, otherwise after 60 s. Before that, `tunnel_rates.lua` logs `Alpha is not defined` and the columns show `N/A`. | [enable_counters.py L23-24](https://github.com/sonic-net/sonic-buildimage/blob/ece472e4d25947c7c0e084f7909d65ec0a6e60a7/dockers/docker-orchagent/enable_counters.py#L23-L24); [tunnel_rates.lua L20-25](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/tunnel_rates.lua#L20-L25) |
| `config vrf add_vrf_vni_map default <vni>` maps an L3 VNI to the default VRF, without a Linux VRF device or a new SAI virtual router (master since November 2026). | [sonic-utilities #4900](https://github.com/sonic-net/sonic-utilities/pull/4900); [sonic-swss #4965](https://github.com/sonic-net/sonic-swss/pull/4965) |

## Existing Coverage and Gap Analysis

Search of sonic-mgmt master `41f26cd` for `show vxlan`, `tunnelstat`, `COUNTERS_TUNNEL`, `counterpoll tunnel`, and `TUNNEL_STAT`:

| Artifact | What it covers | Coverage of this feature |
| -------- | -------------- | ------------------------ |
| `tests/vxlan/test_vxlan_ecmp.py` L511, `test_vxlan_ecmp_switchover.py` L250, `test_vxlan_bfd_tsa.py` L366 | `show vxlan tunnel` in the list of commands to dump on failure | Debug output only |
| `tests/acl/test_src_mac_rewrite.py` L132-138, L829, L897-903 | `show vxlan tunnel` parsed with `show_and_parse` to read the VTEP source IP | One column of one command |
| `ansible/roles/test/files/ptftests/py3/vxlan-decap.py` L401 | `show vxlan tunnel` | Debug output only |
| `ansible/roles/test/files/ptftests/py3/wr_arp.py` L714 | `show vxlan name <tunnel>` | Debug output only |
| `tests/common/devices/sonic.py` L69 | Maps the flex counter type `TUNNEL_STAT` to `tunnel` for `counterpoll` helpers | Helper only. No test enables tunnel counters |
| sonic-utilities `tests/vxlan_test.py`, `tests/tunnelstat_test.py` | Unit tests with mock DB tables, one IPv4 remote VTEP per filter, one tunnel | Unit level. No IPv6 VTEP, no prefix overlap of remote VTEP IPs, no tunnel without `src_ip`, no real DB |
| sonic-swss `tests/test_vxlan_tunnel.py`, `tests/test_evpn_tunnel.py`, `tests/test_evpn_fdb.py`, `tests/test_flex_counters.py` (vs) | vxlanorch SAI objects; EVPN DIP tunnels and their STATE_DB rows from remote VNIs written with `ProducerStateTable`; remote MACs; the `TUNNEL_STAT_COUNTER` id list and the tunnel type map ([test_flex_counters.py L61-66](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_flex_counters.py#L61-L66)) | No CLI, no `tunnelstat`, no counter values |

Gaps that this plan fills:

1. `show vxlan interface`, `vlanvnimap`, `vrfvnimap`, `remotevtep`, `remotevni`, `remotemac`, and `counters` are not run by any sonic-mgmt test.
2. No test compares the CLI output with CONFIG_DB, APPL_DB, STATE_DB, or COUNTERS_DB.
3. No test covers `config vxlan` input validation on a DUT.
4. No test enables `counterpoll tunnel` or checks `COUNTERS_TUNNEL_NAME_MAP`, `COUNTERS_TUNNEL_TYPE_MAP`, or the `TUNNEL_STAT_COUNTER` group.
5. No test checks that tunnel counters count VXLAN traffic.
6. No test runs the remote commands against state that orchagent really programmed (EVPN DIP tunnels from remote VNIs).

## Scope

### In scope

- All `show vxlan` subcommands with and without configuration, with every argument form (`all`, IPv4, IPv6, invalid IP, `count`, an unknown word).
- `config vxlan add|del`, `evpn_nvo add|del`, `map add|del`, `map_range add|del`, and `config vrf add_vrf_vni_map|del_vrf_vni_map` as the way to build the state that the show commands read, including their error messages.
- `counterpoll tunnel enable|disable|interval`, the `TUNNEL_STAT` row of `counterpoll show`, the name and type maps, the `TUNNEL_STAT_COUNTER` flex counter group, `tunnelstat` options, `sonic-clear tunnelcounters`, and `show vxlan counters`, for static tunnels and for EVPN per-remote-VTEP tunnels.
- Consistency of the CLI output with CONFIG_DB, APPL_DB, STATE_DB, and COUNTERS_DB.
- `config save` with `config reload`, and cleanup back to the baseline.

### Out of scope

- EVPN control plane (BGP EVPN routes, fdbsyncd, FRR). Remote VNIs and remote MACs are pushed into APPL_DB in the format that fdbsyncd writes, so orchagent is exercised, but fdbsyncd and FRR are not. [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) and [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) cover EVPN.
- VXLAN data path correctness (encapsulation, decapsulation, ECMP, BFD). `tests/vxlan/*` covers it. Traffic is used here only to move the counters.
- VNET CLI (`show vnet ...`) and VXLAN tunnel name length ([#19020](https://github.com/sonic-net/sonic-mgmt/pull/19020)).
- Multi-ASIC behavior other than the `-n` cases of [section 10](#10-multi-asic). Sections 1 to 9 run on single-ASIC DUTs.
- Scale. The plan uses at most a few rows per table.

## Current Implementation Notes

These notes come from reading the source at the pinned commits and from read-only runs on a DUT. The test cases expect the correct behavior. A test case that is expected to fail on the current code says so and names the note. N1 to N4 and N13 are present on sonic-utilities master at `02bbb60` (12/18/2026). This plan does not depend on any fix. Two open pull requests touch the counter CLI: [#4973](https://github.com/sonic-net/sonic-utilities/pull/4973) (generic `show tunnel counters`) and [#4545](https://github.com/sonic-net/sonic-utilities/pull/4545) (`tunnelstat` cache directory name); section 8 must follow them if they merge. Automation should mark those steps as expected failures (`xfail`, `strict=True`) with the note as the reason, so that a fix makes the test fail loudly and the mark is removed.

**DUT used for the read-only runs:** Juniper QFX5241 (Broadcom TH5), `t0`, SONiC `202511` build `8cbed885b` (December 18, 2026), without VXLAN configuration. Only show commands were run. No configuration was changed.

| ID | Note | Evidence | Test cases |
| -- | ---- | -------- | ---------- |
| N1 | **`show vxlan remotevni <ip>` matches by substring, not by the exact remote VTEP.** The key pattern is `'VXLAN_REMOTE_VNI_TABLE:*' + ip + '*'`, so `10.0.0.1` also matches `10.0.0.10`, `10.0.0.100`, and `110.0.0.1`. The table and `count` both include the extra rows. `remotemac` compares the `remote_vtep` field exactly and does not have this problem. | Code reading: [show/vxlan.py L307-311](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L307-L311). Not run on a DUT (needs remote VNI rows). Reported in [sonic-utilities #5213](https://github.com/sonic-net/sonic-utilities/issues/5213); fix proposed in [sonic-utilities #5214](https://github.com/sonic-net/sonic-utilities/pull/5214). | TC-6.2, TC-6.3 |
| N2 | **`show vxlan remotevni` prints IPv6 remote VTEPs wrongly.** The key is split with `key.split(':')`, so for `VXLAN_REMOTE_VNI_TABLE:Vlan3002:2001:db8::2` the RemoteVTEP column is `2` and the VLAN column is empty. `remotemac` uses `split(':', 2)` on its key and reads the IP from a field, so it is not affected. | Code reading: [show/vxlan.py L318-325](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L318-L325). `show vxlan remotevni 2001:db8::2` with an empty table runs fine **[PV]** Reported in [sonic-utilities #5213](https://github.com/sonic-net/sonic-utilities/issues/5213); fix proposed in [sonic-utilities #5214](https://github.com/sonic-net/sonic-utilities/pull/5214). | TC-6.4 |
| N3 | **`show vxlan interface` has two defects.** (a) The source interface is found only when a `LOOPBACK_INTERFACE` key ends with `<src_ip>/32`, so an IPv6 VTEP always shows `Source interface  : Not Configured`. (b) `vtep_sip` is set once before the loop and is not reset per tunnel. When a tunnel without `src_ip` sorts after a tunnel with `src_ip`, the command reads `vxlan_table[key]['src_ip']` of the second tunnel and stops with `KeyError: 'src_ip'`. The YANG model allows this configuration (two tunnels, `src_ip` optional). (c) With two tunnels, the `Source interface` line is printed only once, for the last `src_ip`. | Code reading: [show/vxlan.py L123-131, L147-158](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L123-L158). With no tunnel the command prints only the header **[PV]** Reported in [sonic-utilities #5213](https://github.com/sonic-net/sonic-utilities/issues/5213); (a) and (b) are fixed by the proposed [sonic-utilities #5214](https://github.com/sonic-net/sonic-utilities/pull/5214), (c) is not. | TC-2.5, TC-2.6 |
| N4 | **`tunnelstat -i <tunnel>` prints a raw template when the saved snapshot does not contain the tunnel.** In `cnstat_single_tunnel`, when a snapshot exists but has no entry for the tunnel, `body` is never formatted, so the output has `%10s packets` and `%10s bytes` instead of numbers. This happens after `tunnelstat -c` (or `sonic-clear tunnelcounters`) was run before the tunnel existed. `show vxlan counters <tunnel>` uses the same function. The table view (`cnstat_diff_print`) handles the same case and prints absolute values. | Code reading, and a local run of the master function with a snapshot that has only `time`: the output is the tunnel header and four `%10s` lines. The 202511 image has the same code (`if old_cntr:` at line 212 of `/usr/local/bin/tunnelstat`) **[PV]**. Not run end to end on a DUT. [scripts/tunnelstat L198-222, L284-290](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat#L198-L222). Reported in [sonic-utilities #5216](https://github.com/sonic-net/sonic-utilities/issues/5216). | TC-8.6 |
| N5 | Without tunnels in the name map, `tunnelstat -T vxlan` and `show vxlan counters` print the header only and exit with 0. The `No COUNTERS_TUNNEL_NAME_MAP in the DB!` branch is not reached, because `get_all` returns an empty dict and not `None`. | **[PV]**; [scripts/tunnelstat L108-117](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat#L108-L117) | TC-1.2 |
| N6 | Tunnel counters are off by default. `FLEX_COUNTER_TABLE\|TUNNEL` does not exist, and `counterpoll show` has no `TUNNEL_STAT` row. | **[PV]** (`counterpoll show` lists 10 groups, no `TUNNEL_STAT`; `HGETALL FLEX_COUNTER_TABLE\|TUNNEL` is empty) | TC-1.2, TC-8.1 |
| N7 | The remote VTEP IP argument is checked with `netaddr.IPAddress`, which accepts legacy IPv4 forms (`netaddr.IPAddress('1.2.3')` is `1.2.0.3` **[PV]**), but the command then uses the raw string. `show vxlan remotevni 1.2.3` and `show vxlan remotemac 1.2.3` are accepted (empty table, exit 0). With N1, `remotevni 1.2.3` matches every key that contains `1.2.3`, for example `11.2.3.4`. `remotemac` compares strings, so `2001:DB8::2` does not match a row with `2001:db8::2`. | **[PV]** on 202511 for `1.2.3`; [utilities_common/cli.py L215-224](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L215-L224) | TC-6.5, TC-7.3 |
| N8 | Argument handling is not the same in all subcommands. `remotevtep` accepts only the word `count` and prints `Unacceptable argument <arg>` for others, with exit code 0 **[PV]**. `vlanvnimap`, `remotevni`, and `remotemac` treat any second argument as `count`. The `invalid format` messages of `remotevni` and `remotemac` also exit with 0. | **[PV]** for `remotevtep foo`; [show/vxlan.py L160-201, L241-243, L291-293](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L241-L243) | TC-3.1, TC-5.2, TC-6.5 |
| N9 | `show vxlan counters <unknown>` depends on the image. On 202511 it prints `Interface nosuch missing from COUNTERS_TUNNEL_NAME_MAP! Make sure it exists` and exits with 2 **[PV]**. On master it prints `VXLAN tunnel nosuch not configured` and exits with 0, because [sonic-utilities #4299](https://github.com/sonic-net/sonic-utilities/pull/4299) added a CONFIG_DB check. The `202605` and `202611` branches have the same check. The installed 202511 `show/vxlan.py` has no such check **[PV]**. | **[PV]**; [show/vxlan.py L397-412](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L397-L412) | TC-8.7 |
| N10 | `show vxlan remotemac` skips `VXLAN_FDB_TABLE` rows without `remote_vtep` (EVPN multihoming rows with `nexthop_group`), also for `all` and `count`. This is a design question, not a defect claim. | Code reading: [show/vxlan.py L370-374](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L370-L374) | TC-7.2 |
| N11 | The HLD and the code differ in details: the HLD poll interval is 1 s, the code uses 10 s ([vxlanorch.h L40](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.h#L40)); the HLD names are `remote_mac` and `remote_vni`, the CLI names are `remotemac` and `remotevni`; the HLD counter header starts with `Tunnel`, `tunnelstat` prints `IFACE` **[PV]**; the HLD shows `50 -> 5` in `show vxlan tunnel`, the code prints the `vlan` field, for example `50 -> Vlan5`; the HLD says the VTEP source IP is IPv4, the CLI accepts IPv6. The test cases follow the code. | HLD [L1045-1218](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md#L1045-L1218), [L987](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md#L987) | All |
| N12 | Some ASICs do not support L2 VXLAN (VLAN-VNI maps). sonic-mgmt skips `vxlan/test_vxlan_decap.py` with the reason "L2 VxLAN is not supported on Broadcom TH4/TH5", but only for `release in ['202503', '202505', '202511', '202605']`. [sonic-mgmt #26821](https://github.com/sonic-net/sonic-mgmt/pull/26821) gives the reason: Broadcom SAI 16.x supports L2 VXLAN on TH5 after `202605`. So TH4/TH5 with a master or `202611` image is not skipped, and section 3 and the map-based setup of section 8 run there (a missing tunnel fails, see the L2 VXLAN gate in [Automation Notes](#automation-notes)). On a DUT without L2 VXLAN, a VLAN-VNI map makes the SAI tunnel creation fail. The DUT used for the read-only runs is a TH5 with a `202511` image. | [tests_mark_conditions.yaml L6358-6365](https://github.com/sonic-net/sonic-mgmt/blob/d2c6508048323d9198e8472a0b3d3a414dde2a80/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L6358-L6365) (sonic-mgmt master `d2c6508`) | TC-3.x, TC-8.x |
| N13 | **`show vxlan counters <EVPN tunnel>` is refused on master, `202605`, and `202611`.** The CONFIG_DB check of N9 looks only in `VXLAN_TUNNEL`. The per-remote-VTEP tunnels `EVPN_<ip>` are created by vxlanorch, are in `COUNTERS_TUNNEL_NAME_MAP`, and are not in CONFIG_DB. So `show vxlan counters EVPN_10.0.0.1` prints `VXLAN tunnel EVPN_10.0.0.1 not configured`, although `tunnelstat -T vxlan -i EVPN_10.0.0.1` works. The EVPN HLD shows this command for an EVPN tunnel (section 5.1.2 item 10). The 202511 image passes the name to `tunnelstat` and is not affected. | Code reading: [show/vxlan.py L399-412](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L399-L412); [HLD L1208-1217](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md#L1208-L1217). Reported in [sonic-utilities #5215](https://github.com/sonic-net/sonic-utilities/issues/5215). | TC-8.10 |
| N14 | The `tunnelstat` snapshot is per user ID and tag. `sudo sonic-clear tunnelcounters` saves the snapshot of root, and `show vxlan counters` run without `sudo` does not see it. The clear and the show command must run as the same user. | [utilities_common/cli.py L929-950](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L929-L950); same code on 202511 **[PV]** | TC-8.4, TC-8.6 |
| N15 | The rate columns depend on `RATES:TUNNEL`, which `enable_counters.py` writes 60 s to 180 s after swss starts. Until then `RX_PPS` and `TX_PPS` show `N/A`. The smoothing (alpha `0.18`) makes the PPS value follow the traffic slowly, so tests check only that it is a number greater than 0 while traffic runs. | [enable_counters.py](https://github.com/sonic-net/sonic-buildimage/blob/ece472e4d25947c7c0e084f7909d65ec0a6e60a7/dockers/docker-orchagent/enable_counters.py); [tunnel_rates.lua L20-25](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/tunnel_rates.lua#L20-L25) | TC-8.4, TC-9.1 |

## Testbed

- Topology: `t0` (physical) or `t0` on the KVM `vs` testbed (`vms-kvm-t0`). Single DUT.
- PTF container: needed only for the **[HW]** traffic steps of TC-8.4, TC-8.5, and TC-8.8.
- Image: master or a release branch with the `show vxlan counters` command. N9 is version dependent.
- Multi-ASIC: only [section 10](#10-multi-asic), on a multi-ASIC DUT such as `vms-kvm-four-asic-t1-lag`.
- Platform: steps that create a VLAN-VNI map need an ASIC with L2 VXLAN support (N12) or the `vs` platform. All other steps run on any platform.

## Setup Configuration

The test reads the DUT state at the start and saves it, so that the cleanup can check that the DUT is back to it:

```bash
show vxlan tunnel; show vxlan interface; show vxlan vlanvnimap; show vxlan vrfvnimap
show vxlan remotevtep; show vxlan remotevni all; show vxlan remotemac all; show vxlan counters
counterpoll show
sonic-db-cli CONFIG_DB keys 'VXLAN*'
sonic-db-cli CONFIG_DB hgetall 'FLEX_COUNTER_TABLE|TUNNEL'
```

If the DUT already has VXLAN configuration (for example VNET tests left it), the module is skipped with a clear reason. The test does not delete configuration that it did not create.

### Names and values

| Item | Value |
| ---- | ----- |
| VTEP | `vtep_cli`, `src_ip` = the IPv4 address of `Loopback0` read from CONFIG_DB (`LOOPBACK_INTERFACE\|Loopback0\|<ip>/32`) |
| Second VTEP (N3 cases only) | `vtep_cli2`, written with `sonic-db-cli` because `config vxlan add` accepts only one VTEP |
| NVO | `nvo_cli`, `source_vtep` = `vtep_cli` (orchagent needs it to process a remote VNI) |
| VLANs | `Vlan3001`, `Vlan3002`, `Vlan3003` (created by the test, no members) |
| VNIs | `13001`, `13002`, `13003` |
| VRF | `Vrf_cli` with VRF VNI `13003` |
| IPv6 loopback (N3 cases only) | `Loopback3001` with `2001:db8:cafe::1/128` |
| Remote VTEPs | `10.0.0.1`, `10.0.0.10`, `10.0.0.100`, `110.0.0.1` (chosen so that one is a substring of the others, N1), and `2001:db8::2` (display-only) |
| Remote MACs | `00:00:00:00:30:01` to `00:00:00:00:30:04` |

### Remote state: producer push and display-only rows

`remotevtep`, `remotevni`, and `remotemac` read state that EVPN creates. The test creates it in two ways.

**Producer push (`vs` and platforms with L2 VXLAN).** Precondition: `vtep_cli`, `nvo_cli`, `Vlan3001` -> `13001`, and `Vlan3002` -> `13002`. The test copies the file below into the swss container and runs `docker exec swss swssconfig /vxlan_cli_remote.json`. `swssconfig` writes through `ProducerStateTable`, as fdbsyncd does:

```json
[
  {"VXLAN_REMOTE_VNI_TABLE:Vlan3001:10.0.0.1": {"vni": "13001"}, "OP": "SET"},
  {"VXLAN_REMOTE_VNI_TABLE:Vlan3001:10.0.0.10": {"vni": "13001"}, "OP": "SET"},
  {"VXLAN_REMOTE_VNI_TABLE:Vlan3002:10.0.0.100": {"vni": "13002"}, "OP": "SET"},
  {"VXLAN_REMOTE_VNI_TABLE:Vlan3002:110.0.0.1": {"vni": "13002"}, "OP": "SET"},
  {"VXLAN_FDB_TABLE:Vlan3001:00:00:00:00:30:01": {"remote_vtep": "10.0.0.1", "vni": "13001", "type": "dynamic"}, "OP": "SET"},
  {"VXLAN_FDB_TABLE:Vlan3001:00:00:00:00:30:02": {"remote_vtep": "10.0.0.10", "vni": "13001", "type": "static"}, "OP": "SET"}
]
```

vxlanorch then creates one DIP tunnel per remote IP (`EVPN_10.0.0.1` and so on), writes its STATE_DB `VXLAN_TUNNEL_TABLE` row, and adds it to the tunnel flex counter. FdbOrch programs the two MACs. To remove the state, the test pushes the same keys with `"OP": "DEL"` in reverse order (MACs first) and waits until the STATE_DB rows and the ASIC_DB tunnels are gone.

**Peer mode (P2P or P2MP).** On a P2MP platform no `EVPN_<ip>` tunnel and no STATE_DB row are created. A missing row is not a safe sign of P2MP mode, because a vxlanorch regression also gives no row. So the test reads the mode before the push, and a missing row in P2P mode fails the case:

- orchagent takes the mode from the SAI capability of `SAI_TUNNEL_ATTR_PEER_MODE`. It uses P2P (DIP tunnels) when the list has `SAI_TUNNEL_PEER_MODE_P2P`, or when the query fails ([vxlanorch.cpp L1371-1389](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L1371-L1389); the file is the same at sonic-swss master `7bccf36`).
- The `vs` SAI reports P2MP and P2P ([vslib/SwitchStateBase.cpp L4155-4169](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4155-L4169), sonic-sairedis master `72a1b69`), so `vs` is always P2P.
- On hardware the test reads the mode from ASIC_DB after the first VLAN-VNI map (`Vlan3001` -> `13001`) is in the ASIC. Only in P2MP mode does orchagent add a bridge port of type `SAI_BRIDGE_PORT_TYPE_TUNNEL` for the source VTEP at this point ([vxlanorch.cpp L2301-2310](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L2301-L2310)). In P2P mode the first tunnel bridge port appears only after a remote VNI.
- P2MP mode: the `remotevni` and `remotemac` checks still apply, and the remote VTEP and per-remote counter checks are skipped with the reason "P2MP mode: no per-remote-VTEP tunnel". P2P mode (always on `vs`): a missing `VXLAN_TUNNEL_TABLE|EVPN_10.0.0.1` after 10 s fails the case.

**Display-only rows.** These shapes cannot be created through orchagent on one DUT with an IPv4 VTEP: an IPv6 remote VTEP (see Q10) and an EVPN multihoming MAC (needs an L2 nexthop group). On a platform without L2 VXLAN (N12), the four IPv4 remote VNI rows and the two IPv4 MAC rows above are also written as display-only rows, with the same keys and fields.

```bash
sudo sonic-db-cli APPL_DB hset 'VXLAN_REMOTE_VNI_TABLE:Vlan3002:2001:db8::2' vni 13002
sudo sonic-db-cli APPL_DB hset 'VXLAN_FDB_TABLE:Vlan3002:00:00:00:00:30:03' remote_vtep 2001:db8::2 vni 13002 type dynamic
sudo sonic-db-cli APPL_DB hset 'VXLAN_FDB_TABLE:Vlan3002:00:00:00:00:30:04' nexthop_group nhg_cli vni 13002 type dynamic
```

Why a display-only row is inert, and its limits (checked in the source at the pinned commits):

- orchagent consumes both tables with `ConsumerStateTable` ([orchdaemon.cpp L250-253, L643-651](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/orchdaemon.cpp#L643-L651)). A plain `hset` does not add the key to the key set and publishes nothing, so orchagent never sees the row.
- fdbsyncd reads existing rows of both tables in two cases: after a warm restart (`AppRestartAssist` reconciliation) and when `mac_sync_mode` changes from `fpm` to `kernel` (`adoptRemoteMacs`) ([fdbsync.cpp L129-145, L213-300](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/fdbsyncd/fdbsync.cpp#L213-L300)). A row left in place could then be deleted through `ProducerStateTable`, and orchagent would get a delete for an object that it never created. So no display-only row may exist across a swss or bgp restart, a reboot of any kind, `config reload`, or a change of `mac_sync_mode`. The fixture deletes the rows in `finally`, and every helper that restarts something first asserts that none is left.
- The test never writes STATE_DB. vxlanmgrd reads STATE_DB `VXLAN_TUNNEL_TABLE`, and after a warm reboot any key there can stop VLAN-VNI map creation ([vxlanmgr.cpp L575-595](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/cfgmgr/vxlanmgr.cpp#L575-L595)). Remote VTEP rows therefore come only from vxlanorch, through the producer push.
- Display-only rows check the CLI against the DB contract only. The producer push checks the orchagent side. fdbsyncd and FRR are covered only by the optional EVPN peer variant ([Q8](#open-questions-for-reviewers)).

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| VTEP | `config vxlan add <vtep> <src_ip>`, `config vxlan del <vtep>` |
| EVPN NVO | `config vxlan evpn_nvo add <nvo> <vtep>`, `config vxlan evpn_nvo del <nvo>` |
| VLAN-VNI map | `config vxlan map add\|del <vtep> <vlan_id> <vni>`, `config vxlan map_range add\|del <vtep> <vlan_start> <vlan_end> <vni_start>` |
| VRF-VNI map | `config vrf add_vrf_vni_map <vrf> <vni>`, `config vrf del_vrf_vni_map <vrf>` |
| Show | `show vxlan interface\|tunnel\|name <vtep>\|vlanvnimap [count]\|vrfvnimap\|remotevtep [count]\|remotevni <ip\|all> [count]\|remotemac <ip\|all> [count]\|counters [<tunnel>] [-p <s>]` |
| Counter polling | `counterpoll tunnel enable\|disable`, `counterpoll tunnel interval <100-30000>`, `counterpoll show` |
| Counters | `tunnelstat -T vxlan [-i <tunnel>] [-j] [-p <s>]`, `tunnelstat -c [-t <tag>]`, `tunnelstat -d [-t <tag>]`, `tunnelstat -D`, `sonic-clear tunnelcounters` |
| Remote state | `docker exec swss swssconfig /vxlan_cli_remote.json` (producer push), `sudo sonic-db-cli APPL_DB hset ...` (display-only rows) |
| DB checks | `sonic-db-cli CONFIG_DB keys 'VXLAN*'`, `sonic-db-cli COUNTERS_DB hgetall COUNTERS_TUNNEL_NAME_MAP`, `sonic-db-cli COUNTERS_DB hgetall COUNTERS_TUNNEL_TYPE_MAP`, `sonic-db-cli COUNTERS_DB hgetall COUNTERS:<oid>`, `sonic-db-cli FLEX_COUNTER_DB keys 'FLEX_COUNTER_TABLE:TUNNEL_STAT_COUNTER:*'` (traditional flex counter mode only), `sonic-db-cli ASIC_DB keys 'ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL:*'` |

## Test Cases

Common rules for every test case:

- Every command is checked for its exit code and for the absence of `Traceback` in stdout and stderr.
- "Consistent with the DB" means that the rows of the table, after the header, are exactly the rows that the test builds from the DB with the same rule as the source (sort order `natsorted`, the same fields), and that `Total count : N` equals the number of rows.
- Error messages of `config` commands are produced with `ctx.fail`, so they start with `Error:` and the exit code is 2. The test checks the message text without leading and trailing spaces.
- **[PV]** marks a step that was run on the DUT described in [Current Implementation Notes](#current-implementation-notes) with the result shown. **[HW]** marks a step that needs VXLAN hardware.
- A step marked "Expected to fail on the current code (Nx)" describes the correct behavior. Automation marks it `xfail(strict=True)` with the note as the reason.

### 1. Baseline without VXLAN configuration

#### TC-1.1: Every show vxlan subcommand works without configuration

**Objective:** The commands work on a DUT that has no VXLAN configuration and print empty output, not an error.

**Steps:**

1. `show vxlan --help`.
2. Run `show vxlan interface`, `vlanvnimap`, `vlanvnimap count`, `vrfvnimap`, `tunnel`, `name nosuch`, `remotevtep`, `remotevtep count`, `remotevni all`, `remotevni all count`, `remotevni 10.0.0.1`, `remotevni 2001:db8::2`, `remotemac all`, `remotemac all count`.

**Expected results:**

- Step 1 lists exactly `counters`, `interface`, `name`, `remotemac`, `remotevni`, `remotevtep`, `tunnel`, `vlanvnimap`, `vrfvnimap`. **[PV]**
- Step 2: every command exits with 0. `interface` prints only `VTEP Information:`. `tunnel` and `name nosuch` print only the header line and the dashes line. The grid commands print the header and `Total count : 0`. The `count` forms print only `Total count : 0`. **[PV]**

#### TC-1.2: Tunnel counter commands without tunnels

**Steps:**

1. `counterpoll show`.
2. `sonic-db-cli CONFIG_DB hgetall 'FLEX_COUNTER_TABLE|TUNNEL'`, `sonic-db-cli COUNTERS_DB hlen COUNTERS_TUNNEL_NAME_MAP`, `sonic-db-cli COUNTERS_DB exists COUNTERS_TUNNEL_TYPE_MAP`.
3. `show vxlan counters` and `tunnelstat -T vxlan`.

**Expected results:**

- Step 1 has no `TUNNEL_STAT` row on a DUT with the default configuration (N6). **[PV]**
- Step 2 prints `{}`, `0`, and `0`. **[PV]**
- Step 3 prints the header `IFACE RX_PKTS RX_BYTES RX_PPS TX_PKTS TX_BYTES TX_PPS` with no rows and exits with 0 (N5). **[PV]**

### 2. VTEP, NVO, and show vxlan interface / tunnel / name

#### TC-2.1: Add a VTEP and show it

**Steps:**

1. `config vxlan add vtep_cli <lo0_ip>`.
2. `sonic-db-cli CONFIG_DB hgetall 'VXLAN_TUNNEL|vtep_cli'`.
3. `show vxlan tunnel`, `show vxlan name vtep_cli`, `show vxlan interface`.

**Expected results:**

- Step 2 is `{'src_ip': '<lo0_ip>'}`.
- `show vxlan tunnel` and `show vxlan name vtep_cli` have one row: `vtep_cli`, `<lo0_ip>`, an empty destination IP, and empty map columns.
- `show vxlan interface` prints, each line after a tab:

  ```text
  VTEP Information:

      VTEP Name : vtep_cli, SIP  : <lo0_ip>
      Source interface  : Loopback0
  ```

- No new error in syslog. No `SAI_OBJECT_TYPE_TUNNEL` is added to ASIC_DB (a VTEP alone creates no SAI object).

#### TC-2.2: Add an EVPN NVO and show it

**Steps:**

1. `config vxlan evpn_nvo add nvo_cli vtep_cli`.
2. `show vxlan interface`.
3. `config vxlan evpn_nvo del nvo_cli` and `show vxlan interface`.

**Expected results:**

- CONFIG_DB has `VXLAN_EVPN_NVO|nvo_cli` with `source_vtep` `vtep_cli`.
- Step 2 has the line `NVO Name  : nvo_cli,  VTEP : vtep_cli` between the VTEP line and the `Source interface` line.
- After step 3 the NVO line and the row are gone.

#### TC-2.3: VTEP and NVO input validation

**Steps and expected results** (each step leaves CONFIG_DB unchanged):

| Step | Command | Expected message |
| ---- | ------- | ---------------- |
| 1 | `config vxlan add vtep_x 10.0.0.300` | `10.0.0.300 invalid src ip address` (or a YANG error when ad hoc validation is off) |
| 2 | `config vxlan add vtep_x <lo0_ip>` while `vtep_cli` exists | `VTEP already configured.` |
| 3 | `config vxlan del nosuch` | `Vxlan tunnel nosuch does not exist` |
| 4 | `config vxlan evpn_nvo add nvo_x nosuch` with no NVO configured (before TC-2.2, or after `nvo_cli` is deleted) | `VTEP nosuch not configured`. `evpn_nvo add` checks for an existing NVO first ([config/vxlan.py L115-125](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L115-L125)), so with `nvo_cli` present the message is `EVPN NVO already configured` |
| 5 | `config vxlan evpn_nvo add nvo_x vtep_cli` while `nvo_cli` exists | `EVPN NVO already configured` |
| 6 | `config vxlan del vtep_cli` while `nvo_cli` exists | `Please delete the EVPN NVO configuration.` |
| 7 | `config vxlan del vtep_cli` while a VLAN-VNI map exists (run in TC-3.1) | `Please delete all VLAN VNI mappings.` |
| 8 | `config vxlan evpn_nvo del nvo_cli` while a VLAN-VNI map exists (run in TC-3.1) | `Please delete all VLAN VNI mappings.` |

#### TC-2.4: show vxlan name

**Steps:**

1. `show vxlan name nosuch`.
2. `show vxlan name vtep_cli` without maps, and again after TC-3.1 adds two maps.

**Expected results:**

- Step 1 prints the header only and exits with 0. **[PV]**
- Step 2 prints the same rows as `show vxlan tunnel` for `vtep_cli`. With maps, there is one row per map in `natsorted` key order. The first row has the name and IPs, the next rows have empty name and IP cells, and the mapping column is `<vni> -> Vlan<id>` (N11).

#### TC-2.5: show vxlan interface with an IPv6 VTEP

**Setup:** No VTEP. `config loopback add Loopback3001`, `config interface ip add Loopback3001 2001:db8:cafe::1/128`.

**Steps:**

1. `config vxlan add vtep_cli6 2001:db8:cafe::1`.
2. `show vxlan interface`.
3. Delete the VTEP and the loopback.

**Expected results:**

- Step 1 succeeds (the CLI accepts IPv6, N11).
- Step 2 prints `VTEP Name : vtep_cli6, SIP  : 2001:db8:cafe::1` and `Source interface  : Loopback3001`.
- **Expected to fail on the current code (N3a):** the command prints `Source interface  : Not Configured`, because it compares only with `<ip>/32`.

#### TC-2.6: show vxlan interface with two tunnels, one without src_ip

**Setup:** `vtep_cli` from TC-2.1. The second tunnel is written directly, because `config vxlan add` accepts only one VTEP: `sonic-db-cli CONFIG_DB hset 'VXLAN_TUNNEL|vtep_cli2' dst_ip 10.0.0.1`. The YANG model allows this row (`max-elements 2`, `src_ip` optional). vxlanmgrd copies the row to APPL_DB `VXLAN_TUNNEL_TABLE` ([vxlanmgr.cpp L440-468](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/cfgmgr/vxlanmgr.cpp#L440-L468)) and vxlanorch reads `src_ip` from it ([vxlanorch.cpp L1797-1851](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L1797-L1851)), so orchagent is expected to log an error for this row. The test takes the exact text from the first run and ignores it for this test case only.

**Steps:**

1. `show vxlan interface`.
2. `show vxlan tunnel`.
3. `sonic-db-cli CONFIG_DB del 'VXLAN_TUNNEL|vtep_cli2'`.

**Expected results:**

- Step 1 exits with 0 and prints one line per tunnel: `VTEP Name : vtep_cli, SIP  : <lo0_ip>` and `VTEP Name : vtep_cli2`. There is no traceback.
- **Expected to fail on the current code (N3b):** the command stops with `KeyError: 'src_ip'`.
- Step 2 lists both tunnels, `vtep_cli2` with an empty source IP and `10.0.0.1` as destination IP.

#### TC-2.7: VTEP source IP that is not on a loopback

**Steps:**

1. Delete `vtep_cli`. `config vxlan add vtep_cli 192.0.2.1` (an address that is not on any interface).
2. `show vxlan interface`.
3. Delete it and add `vtep_cli <lo0_ip>` again.

**Expected results:**

- Step 2 prints `VTEP Name : vtep_cli, SIP  : 192.0.2.1` and `Source interface  : Not Configured`.

### 3. VLAN-VNI map and show vxlan vlanvnimap / tunnel

These steps create the tunnel in the ASIC. On a platform without L2 VXLAN support (N12) the module skips them.

#### TC-3.1: Add and delete VLAN-VNI maps

**Setup:** `vtep_cli`. `config vlan add 3001`, `config vlan add 3002`, `config vlan add 3003`.

**Steps:**

1. `config vxlan map add vtep_cli 3001 13001`, `config vxlan map add vtep_cli 3002 13002`.
2. `sonic-db-cli CONFIG_DB keys 'VXLAN_TUNNEL_MAP|*'`.
3. `show vxlan vlanvnimap`, `show vxlan vlanvnimap count`, `show vxlan vlanvnimap foo`, `show vxlan tunnel`, `show vxlan name vtep_cli`.
4. Run TC-2.3 steps 7 and 8.
5. `config vxlan map del vtep_cli 3002 13002`, then the show commands again.

**Expected results:**

- Step 2 lists `VXLAN_TUNNEL_MAP|vtep_cli|map_13001_Vlan3001` and `VXLAN_TUNNEL_MAP|vtep_cli|map_13002_Vlan3002`, each with `vlan` and `vni`.
- `vlanvnimap` prints a grid with `Vlan3001 13001` and `Vlan3002 13002` and `Total count : 2`. `vlanvnimap count` prints only `Total count : 2`. `vlanvnimap foo` also prints only `Total count : 2`, because any second argument is taken as `count` (N8). This is recorded, not failed ([Q3](#open-questions-for-reviewers)).
- `tunnel` and `name vtep_cli` show the two maps as `13001 -> Vlan3001` and `13002 -> Vlan3002`, with the map names `map_13001_Vlan3001` and `map_13002_Vlan3002`.
- ASIC_DB has one `SAI_OBJECT_TYPE_TUNNEL` with `SAI_TUNNEL_ATTR_TYPE` `SAI_TUNNEL_TYPE_VXLAN` (on `vs` and on platforms with L2 VXLAN).
- After step 5 only the `Vlan3001` row is left and the counts are 1.

#### TC-3.2: map_range add and del

**Setup:** `vtep_cli`, `Vlan3001` to `Vlan3003`, no maps. `Vlan3004` does not exist.

**Steps:**

1. `config vxlan map_range add vtep_cli 3001 3004 13001`.
2. `show vxlan vlanvnimap`.
3. Run step 1 again.
4. `config vxlan map_range add vtep_cli 3003 3001 13001`.
5. `config vxlan map_range add vtep_cli 3001 3002 16777215`.
6. `config vxlan map_range del vtep_cli 3001 3004 13001` and `show vxlan vlanvnimap`.

**Expected results:**

- Step 1 prints `Vlan3004 not configured` and adds `map_13001_Vlan3001`, `map_13002_Vlan3002`, `map_13003_Vlan3003` (the range is inclusive).
- Step 2 shows the three rows and `Total count : 3`.
- Step 3 prints `Vlan3001 already mapped` (and the same for 3002 and 3003) and changes nothing.
- Step 4 fails with `vlan_end should be greater or equal to vlan_start`.
- Step 5 fails with `Invalid VNI End 16777215. Valid range [1 to 16777215].`
- Step 6 removes the three maps. `vlanvnimap` prints `Total count : 0`.

#### TC-3.3: VLAN-VNI map input validation

Each step leaves CONFIG_DB unchanged.

| Step | Command | Expected message |
| ---- | ------- | ---------------- |
| 1 | `config vxlan map add vtep_cli abc 13001` | `Invalid vlan 13001. Only valid vlan is accepted` (the message quotes the VNI, not the VLAN, [config/vxlan.py L176-177](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L176-L177)). The test checks the prefix `Invalid vlan` only |
| 2 | `config vxlan map add vtep_cli 4095 13001` | `Invalid Vlan Id , Valid Range : 1 to 4094` |
| 3 | `config vxlan map add vtep_cli 3001 0` | `Invalid VNI 0. Valid range [1 to 16777215].` |
| 4 | `config vxlan map add vtep_cli 3001 16777216` | `Invalid VNI 16777216. Valid range [1 to 16777215].` |
| 5 | `config vxlan map add vtep_cli 3001 1x` | `Invalid VNI 1x. Only valid VNI is accepted` |
| 6 | `config vxlan map add nosuch 3001 13001` | `VTEP nosuch not configured` |
| 7 | `config vxlan map add vtep_cli 3999 13999` (no `Vlan3999`) | `Vlan3999 not configured` |
| 8 | `config vxlan map add vtep_cli 3001 13050` while `Vlan3001` is mapped | `Vlan Id already mapped` |
| 9 | `config vxlan map add vtep_cli 3002 13001` while VNI 13001 is mapped | `VNI Id already mapped` |
| 10 | `config vxlan map del vtep_cli 3001 13001` while `Vrf_cli` has VNI 13001 (run in TC-4.2) | `VNI mapped to vrf Vrf_cli, Please remove VRF VNI mapping` |

### 4. VRF-VNI map and show vxlan vrfvnimap

#### TC-4.1: Add and delete a VRF-VNI map

**Setup:** `vtep_cli`, `Vlan3003` mapped to `13003`. `config vrf add Vrf_cli`, `config vrf add Vrf_cli2`.

**Steps:**

1. `show vxlan vrfvnimap`.
2. `config vrf add_vrf_vni_map Vrf_cli 13003` and `show vxlan vrfvnimap`.
3. `config vrf del_vrf_vni_map Vrf_cli` and `show vxlan vrfvnimap`.

**Expected results:**

- Step 1 has no row and `Total count : 0`. `Vrf_cli` and `Vrf_cli2` have no `vni`, so they are not listed.
- Step 2 has one row `Vrf_cli 13003` and `Total count : 1`. CONFIG_DB `VRF|Vrf_cli` has `vni` `13003`.
- Step 3 has no row. `VRF|Vrf_cli` still exists, with `vni` removed or `0`. A VRF with `vni` `0` is not listed.

#### TC-4.2: A VLAN-VNI map that a VRF uses cannot be deleted

**Steps:** With `Vrf_cli` mapped to `13003`, run `config vxlan map del vtep_cli 3003 13003`. Then delete the VRF-VNI map and run it again.

**Expected results:** The first command fails with `VNI mapped to vrf Vrf_cli, Please remove VRF VNI mapping` and the map stays in `show vxlan vlanvnimap`. The second command succeeds.

#### TC-4.3: VRF-VNI map for the default VRF

**Applies to:** images with [sonic-utilities #4900](https://github.com/sonic-net/sonic-utilities/pull/4900) and [sonic-swss #4965](https://github.com/sonic-net/sonic-swss/pull/4965) (master since November 2026). On older images step 1 fails with `vrf default doesn't exist`; the test then skips with that reason.

**Setup:** `vtep_cli`, `nvo_cli`, `Vlan3003` mapped to `13003`, and no VRF that uses `13003`.

**Steps:**

1. `config vrf add_vrf_vni_map default 13003`.
2. `sonic-db-cli CONFIG_DB hgetall 'VRF|default'` and `show vxlan vrfvnimap`.
3. `config vrf add Vrf_cli` (if needed) and `config vrf add_vrf_vni_map Vrf_cli 13003`.
4. `config vrf del_vrf_vni_map default` and `show vxlan vrfvnimap`.

**Expected results:**

- Step 1 succeeds. No Linux VRF device named `default` is created (`ip link show type vrf`), and no new `SAI_OBJECT_TYPE_VIRTUAL_ROUTER` appears in ASIC_DB.
- Step 2: `VRF|default` has `vni` `13003`. `vrfvnimap` has the row `default 13003` and `Total count : 1`.
- Step 3 fails, because VNI `13003` is already owned by `default`. The test checks a non-zero exit code and an unchanged CONFIG_DB. The message text is taken from the first run.
- Step 4: the row is gone and `Total count : 0`. `config vxlan map del vtep_cli 3003 13003` then succeeds.

### 5. show vxlan remotevtep

#### TC-5.1: Remote VTEPs created by vxlanorch

**Setup:** Producer push of the four IPv4 remote VNI rows ([Remote state](#remote-state-producer-push-and-display-only-rows)). `counterpoll tunnel enable`. Platforms with L2 VXLAN and `vs` only.

**Steps:**

1. Wait up to 10 s for STATE_DB `VXLAN_TUNNEL_TABLE|EVPN_10.0.0.1`. Read `sonic-db-cli STATE_DB keys 'VXLAN_TUNNEL_TABLE|*'` and `hgetall` of each key.
2. `show vxlan remotevtep`, `show vxlan remotevtep count`.
3. Push the four rows again with `"OP": "DEL"`. Wait until the STATE_DB keys are gone. Run step 2 again.

**Expected results:**

- Step 1: four keys `EVPN_10.0.0.1`, `EVPN_10.0.0.10`, `EVPN_10.0.0.100`, and `EVPN_110.0.0.1`, each with `src_ip` `<lo0_ip>`, `dst_ip` the remote IP, `tnl_src` `EVPN`, and `operstatus` `up` or `down`. ASIC_DB has four more `SAI_OBJECT_TYPE_TUNNEL` objects.
- Step 2: the table has the four rows in `natsorted` key order, each `<lo0_ip> <remote_ip> EVPN oper_<operstatus>` with the STATE_DB values, and `Total count : 4`. `count` prints only `Total count : 4`. The test does not require `up` or `down`: the status follows the tunnel port oper status that the SAI reports ([vxlanorch.cpp L2116-2134](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L2116-L2134)).
- Step 3: the four STATE_DB keys, the four ASIC_DB tunnels, and the four `EVPN_*` entries of `COUNTERS_TUNNEL_NAME_MAP` are removed. Both commands print `Total count : 0`.
- P2MP platform (mode read before the push, see [Peer mode](#remote-state-producer-push-and-display-only-rows)): the test case is skipped with the reason "P2MP mode: no per-remote-VTEP tunnel". In P2P mode (always on `vs`), a missing key in step 1 fails the case.

#### TC-5.2: Argument check of remotevtep

**Steps:** `show vxlan remotevtep foo`.

**Expected results:** `Unacceptable argument foo` and no table. The exit code is 0 on the current code (N8). **[PV]**

### 6. show vxlan remotevni

**Setup for the section:** The four IPv4 remote VNI rows of [Remote state](#remote-state-producer-push-and-display-only-rows): producer push, or display-only rows on a platform without L2 VXLAN. The IPv6 display-only row is added only in TC-6.4, so that N2 does not hide the other checks.

#### TC-6.1: All remote VNIs

**Steps:** `show vxlan remotevni all`, `show vxlan remotevni all count`.

**Expected results:** Four rows in `natsorted` key order: `Vlan3001 10.0.0.1 13001`, `Vlan3001 10.0.0.10 13001`, `Vlan3002 10.0.0.100 13002`, `Vlan3002 110.0.0.1 13002`, and `Total count : 4`. `count` prints only `Total count : 4`.

#### TC-6.2: Filter by one remote VTEP

**Steps and expected results:**

| Command | Expected rows | Current code (N1) |
| ------- | ------------- | ----------------- |
| `show vxlan remotevni 10.0.0.1` | `Vlan3001 10.0.0.1 13001`, `Total count : 1` | 4 rows (`10.0.0.1`, `10.0.0.10`, `10.0.0.100`, `110.0.0.1`). Expected to fail |
| `show vxlan remotevni 10.0.0.10` | `Vlan3001 10.0.0.10 13001`, `Total count : 1` | 2 rows (`10.0.0.10`, `10.0.0.100`). Expected to fail |
| `show vxlan remotevni 110.0.0.1` | `Vlan3002 110.0.0.1 13002`, `Total count : 1` | Passes |
| `show vxlan remotevni 10.0.0.2` | no row, `Total count : 0` | Passes |

#### TC-6.3: Filter with count

**Steps and expected results:** `show vxlan remotevni 10.0.0.1 count` prints `Total count : 1`. **Expected to fail on the current code (N1):** it prints `Total count : 4`.

#### TC-6.4: IPv6 remote VTEP

**Steps:** Add the display-only row `VXLAN_REMOTE_VNI_TABLE:Vlan3002:2001:db8::2`. Run `show vxlan remotevni all` and `show vxlan remotevni 2001:db8::2`.

**Expected results:**

- `all` has the row `Vlan3002 2001:db8::2 13002` and `Total count : 5`.
- `2001:db8::2` has the same single row and `Total count : 1`.
- **Expected to fail on the current code (N2):** the row is printed with an empty VLAN and the RemoteVTEP `2`.

#### TC-6.5: Invalid remote VTEP argument

**Steps and expected results:**

| Command | Expected |
| ------- | -------- |
| `show vxlan remotevni abc` | `Remote VTEP IP abc invalid format`, no table |
| `show vxlan remotevni 10.0.0.256` | `Remote VTEP IP 10.0.0.256 invalid format`, no table |
| `show vxlan remotevni` | click usage error `Missing argument`, exit code 2 |
| `show vxlan remotevni 1.2.3` | Accepted on the current code: empty table, exit 0 **[PV]** (N7). With the remote VNI rows present, the result follows N1. The test records the behavior. See [Q2](#open-questions-for-reviewers) |
| `show vxlan remotevni all foo` | Behaves like `count` (N8). Recorded, not failed |

### 7. show vxlan remotemac

**Setup for the section:** The remote VNI rows of section 6, the two IPv4 remote MAC rows of [Remote state](#remote-state-producer-push-and-display-only-rows) (producer push after the remote VNIs, or display-only rows), and the two display-only rows `00:00:00:00:30:03` (IPv6 remote VTEP) and `00:00:00:00:30:04` (`nexthop_group`).

#### TC-7.1: All remote MACs and filter by remote VTEP

**Steps and expected results:**

| Command | Expected |
| ------- | -------- |
| `show vxlan remotemac all` | Three rows in `natsorted` key order: `Vlan3001 00:00:00:00:30:01 10.0.0.1 13001 dynamic`, `Vlan3001 00:00:00:00:30:02 10.0.0.10 13001 static`, `Vlan3002 00:00:00:00:30:03 2001:db8::2 13002 dynamic`; `Total count : 3` |
| `show vxlan remotemac all count` | Only `Total count : 3` |
| `show vxlan remotemac 10.0.0.1` | Only the `00:00:00:00:30:01` row (exact match, `10.0.0.10` is not included); `Total count : 1` |
| `show vxlan remotemac 10.0.0.1 count` | Only `Total count : 1` |
| `show vxlan remotemac 2001:db8::2` | Only the `00:00:00:00:30:03` row; `Total count : 1` |
| `show vxlan remotemac 10.0.0.2` | No row, `Total count : 0` |

#### TC-7.2: Remote MAC without remote_vtep

**Steps:** Compare `show vxlan remotemac all` with `sonic-db-cli APPL_DB keys 'VXLAN_FDB_TABLE:*'`.

**Expected results:** The row `00:00:00:00:30:04` (field `nexthop_group`, no `remote_vtep`) is not shown and not counted on the current code (N10). The test records this and checks that the command does not fail. See [Q4](#open-questions-for-reviewers).

#### TC-7.3: Invalid and non-canonical remote VTEP argument

**Steps and expected results:**

| Command | Expected |
| ------- | -------- |
| `show vxlan remotemac abc` | `Remote VTEP IP abc invalid format`, no table |
| `show vxlan remotemac 1.2.3` | Accepted on the current code: empty table, exit 0 **[PV]** (N7). Recorded |
| `show vxlan remotemac 2001:DB8::2` | No row on the current code, because the comparison is on strings (N7). Recorded. See [Q2](#open-questions-for-reviewers) |

### 8. Tunnel counters

**Setup for the section:** `vtep_cli` with the map `Vlan3001` -> `13001` (TC-3.1), so that the tunnel exists in the ASIC. On a platform without L2 VXLAN (N12), the tunnel is created through a VNET instead (see TC-8.4), and the same checks apply to it.

#### TC-8.1: counterpoll tunnel

**Steps:**

1. `counterpoll tunnel enable`, then `counterpoll show` and `sonic-db-cli CONFIG_DB hgetall 'FLEX_COUNTER_TABLE|TUNNEL'`.
2. `counterpoll tunnel interval 2000`, then `counterpoll show`.
3. `counterpoll tunnel interval 99` and `counterpoll tunnel interval 30001`.
4. `counterpoll tunnel disable`, then `counterpoll show`.

**Expected results:**

- Step 1: the row has `FLEX_COUNTER_STATUS` `enable`. `counterpoll show` has the row `TUNNEL_STAT  default (10000)  enable`.
- Step 2: `POLL_INTERVAL` is `2000` and `counterpoll show` shows `2000`. If the image uses FLEX_COUNTER_DB for groups, `FLEX_COUNTER_GROUP_TABLE:TUNNEL_STAT_COUNTER` has `POLL_INTERVAL` `2000`.
- Step 3: both fail with a click range error (`IntRange(100, 30000)`), exit code 2, and the interval stays `2000`.
- Step 4: the status is `disable`.

#### TC-8.2: Name and type maps follow the tunnel

**Steps:**

**Step 1 is recorded only.** The timer that writes the maps starts at the first `enable` and runs until orchagent stops; it then writes each new tunnel to the maps within 1 s, also while counters are disabled ([vxlanorch.cpp L1430-1461, L1503-1513](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp#L1430-L1513); [flexcounterorch.cpp L301-303](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/flexcounterorch.cpp#L301-L303)). The test cannot see an earlier `enable`: the counter fixture deletes `FLEX_COUNTER_TABLE|TUNNEL` after each use, and TC-5.1 and TC-9.1 enable tunnel counters, so when `test_vxlan_cli.py` runs first the name map already has `vtep_cli` at step 1. Steps 2 to 4 and the reversed order check the maps.

1. With the tunnel created (map present), read `COUNTERS_TUNNEL_NAME_MAP` and log it.
2. `counterpoll tunnel enable`. Wait up to 15 s.
3. Read `COUNTERS_TUNNEL_NAME_MAP`, `COUNTERS_TUNNEL_TYPE_MAP`, and the `SAI_OBJECT_TYPE_TUNNEL` keys of ASIC_DB.
4. Wait for one poll interval plus 5 s. Read `COUNTERS:<oid>`.

**Expected results:**

- Step 1: recorded, not checked. On a DUT where tunnel counters were never enabled since orchagent started, the name map does not have `vtep_cli` (the tunnel is only in the pending list of vxlanorch). Otherwise it already has it.
- Step 3: `COUNTERS_TUNNEL_NAME_MAP` has `vtep_cli` -> `<oid>`. `<oid>` is the OID of the VXLAN tunnel in ASIC_DB. `COUNTERS_TUNNEL_TYPE_MAP` has `<oid>` -> `SAI_TUNNEL_TYPE_VXLAN`.
- Step 4: `COUNTERS:<oid>` has the four fields `SAI_TUNNEL_STAT_IN_OCTETS`, `SAI_TUNNEL_STAT_IN_PACKETS`, `SAI_TUNNEL_STAT_OUT_OCTETS`, `SAI_TUNNEL_STAT_OUT_PACKETS`, with integer values. On `vs` the four fields are present with value `0`, and traffic does not change them: syncd checks the tunnel counters with `get_stats`, not with the capability query ([syncd/FlexCounter.cpp L2237-2241, L2299-2322, L4650-4654](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/FlexCounter.cpp#L4650-L4654)), and the `vs` SAI returns success and 0 for each counter of an object that is not a port ([vslib/SwitchState.cpp L315-363](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchState.cpp#L315-L363)) (Q5).
- The same result is expected when the order is reversed (enable first, then create the tunnel).

#### TC-8.3: CLI output is consistent with COUNTERS_DB

**Steps:**

1. `tunnelstat -T vxlan -j`.
2. `show vxlan counters`, `tunnelstat -T vxlan`, `tunnelstat -T vxlan -i vtep_cli`, `show vxlan counters vtep_cli`.
3. Read `COUNTERS:<oid>` right after each command.

**Expected results:**

- Step 1 is valid JSON with one entry `vtep_cli`. Its `RX_PKTS`, `RX_BYTES`, `TX_PKTS`, `TX_BYTES` equal the COUNTERS_DB values of `IN_PACKETS`, `IN_OCTETS`, `OUT_PACKETS`, `OUT_OCTETS` ([scripts/tunnelstat L37-85](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat#L37-L85)). A field that is missing in COUNTERS_DB is printed as `N/A`. Absolute values are printed as stored. Differences (after a snapshot or with `-p`) can have thousands separators; the test removes them before it compares. On a DUT without traffic, the values do not change between the command and the DB read.
- `show vxlan counters` prints the same table as `tunnelstat -T vxlan`, with the row `vtep_cli`.
- The single-tunnel forms print the block `vtep_cli` / `RX: <n> packets <n> bytes` / `TX: <n> packets <n> bytes` with the same values.
- `tunnelstat -T vxlan -i vtep_cli -j` prints the same block, not JSON: `-j` applies only to the table view ([scripts/tunnelstat L284-303](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat#L284-L303)). Recorded, not failed.

#### TC-8.4: Counters count VXLAN traffic [HW]

**Setup:** PTF. A tunnel that the platform can program:

- L2 VXLAN platforms: `vtep_cli` with `Vlan3001` -> `13001`, and a `Vlan3001` member port towards PTF.
- Other platforms: the VNET setup of `tests/common/vxlan_ecmp_utils.py` (as used on `t0` by `tests/acl/test_src_mac_rewrite.py`): a VNET with a VNI on the VXLAN tunnel and a `VNET_ROUTE_TUNNEL` to an endpoint behind a PTF port.

**Steps:**

1. Wait until COUNTERS_DB `RATES:TUNNEL` has `TUNNEL_ALPHA` (N15). `sonic-clear tunnelcounters` to save a snapshot, as the same user that runs the show commands (N14). Read `COUNTERS:<oid>`.
2. Decapsulation: send N = 1000 VXLAN packets from PTF to `<vtep_ip>`, UDP port 4789, with the VNI of the tunnel.
3. Encapsulation (VNET setup): send N = 1000 packets that match the VNET route from a downlink port.
4. Wait one poll interval plus 5 s. `show vxlan counters`, `tunnelstat -T vxlan -j`, and read `COUNTERS:<oid>`.

**Expected results:**

- RX_PKTS grows by at least N after step 2 and TX_PKTS by at least N after step 3 (at most N plus a small tolerance for control traffic, set per platform). RX_BYTES and TX_BYTES grow by more than 0. The byte count (inner or outer packet) is defined by the SAI implementation; the test does not check it exactly.
- `show vxlan counters` shows the difference against the snapshot of step 1, which equals the COUNTERS_DB difference.
- RX_PPS and TX_PPS are numbers greater than 0 with `/s` while traffic runs, from the `RATES:<oid>` table that `tunnel_rates.lua` fills. The test does not compare them with the sent rate (N15).

#### TC-8.5: Period option

**Steps:** `show vxlan counters -p 3` and `tunnelstat -T vxlan -p 3 -i vtep_cli`. On HW, send traffic during the period.

**Expected results:** Each command waits about 3 s and prints the difference over the period. Without traffic every packet and byte column is 0. With traffic [HW], the difference equals the COUNTERS_DB difference over the same period. `tunnelstat -T vxlan -p abc` fails with an argparse error (`invalid int value`), exit code 2.

#### TC-8.6: Clear, tags, and the single tunnel view

**Steps:**

1. `tunnelstat -D`. With no tunnel in the name map, `sonic-clear tunnelcounters` (prints `Cleared counters`).
2. Create the tunnel and enable counters (TC-8.2). Run `show vxlan counters vtep_cli` and `tunnelstat -i vtep_cli`.
3. `tunnelstat -c -t tag1`, then `tunnelstat -t tag1`, then `tunnelstat -d -t tag1`, then `tunnelstat -t tag1`.
4. `tunnelstat -D`, then `show vxlan counters`.
5. `sudo sonic-clear tunnelcounters`, then `show vxlan counters` without `sudo`, then `sudo show vxlan counters`. Then `sudo tunnelstat -D`.

**Expected results:**

- Step 2 prints `Last cached time was <time>` and the block of `vtep_cli` with numbers. **Expected to fail on the current code (N4):** the block has the raw text `%10s packets` and `%10s bytes`, because the snapshot of step 1 has no entry for `vtep_cli`.
- Step 3: `tunnelstat -t tag1` shows the difference against the tagged snapshot. `tunnelstat -d -t tag1` deletes it and already prints `File belonging to tag tag1 does not exist` and the hint `Did you run 'tunnelstat -c -t tag1' ...`. The next `tunnelstat -t tag1` prints the same.
- Step 4 prints the absolute counters again, without `Last cached time`.
- Step 5: the command without `sudo` prints absolute values without `Last cached time`, because the snapshot of root is not its snapshot (N14). The command with `sudo` prints `Last cached time` and the difference.

#### TC-8.7: Invalid counter arguments

**Steps and expected results:**

| Command | Expected |
| ------- | -------- |
| `tunnelstat -T foo` | `Unknown tunnel type foo`, exit code 1 **[PV]** |
| `tunnelstat -T vxlan -i nosuch` | `Interface nosuch missing from COUNTERS_TUNNEL_NAME_MAP! Make sure it exists`, exit code 2 |
| `show vxlan counters nosuch` | master: `VXLAN tunnel nosuch not configured`, exit code 0. 202511: the `tunnelstat` message above, exit code 2 **[PV]** (N9). The test accepts the form that matches the image |
| `show vxlan counters vtep_cli` while `vtep_cli` is not in the name map | `Interface vtep_cli missing from COUNTERS_TUNNEL_NAME_MAP! Make sure it exists` (the tunnel is configured but not in the map). Recorded only: like TC-8.2 step 1, the test cannot see whether an earlier `enable` already put `vtep_cli` in the map, so it logs either output. See [Q6](#open-questions-for-reviewers) |

#### TC-8.8: Disable stops the counters [HW]

**Steps:** With traffic running as in TC-8.4, `counterpoll tunnel disable`. Wait two poll intervals. Read `COUNTERS:<oid>` twice, 15 s apart. Then `counterpoll tunnel enable`.

**Expected results:** While disabled, the values do not change. The name and type maps keep the tunnel. After enable, the values grow again.

#### TC-8.9: Tunnel removal cleans the maps

**Steps:** With counters enabled, delete the maps and the VTEP (`config vxlan map del ...`, `config vxlan del vtep_cli`). Read the name map, the type map, and ASIC_DB.

**Expected results:** When the tunnel object is removed from ASIC_DB, `vtep_cli` is removed from `COUNTERS_TUNNEL_NAME_MAP` and its OID from `COUNTERS_TUNNEL_TYPE_MAP`. `show vxlan counters` prints the header only. No error in syslog.

#### TC-8.10: Counters of EVPN per-remote-VTEP tunnels

**Setup:** `counterpoll tunnel enable`. Producer push of the remote VNI rows of `10.0.0.1` and `10.0.0.10` ([Remote state](#remote-state-producer-push-and-display-only-rows)). P2P mode only (always on `vs`; on hardware the mode is read before the push, and in P2P mode a missing `EVPN_*` tunnel fails the case).

**Steps:**

1. Within 15 s, read `COUNTERS_TUNNEL_NAME_MAP`, `COUNTERS_TUNNEL_TYPE_MAP`, and the `SAI_OBJECT_TYPE_TUNNEL` keys of ASIC_DB.
2. `tunnelstat -T vxlan`, `tunnelstat -T vxlan -j`, `show vxlan counters`.
3. `tunnelstat -T vxlan -i EVPN_10.0.0.1` and `show vxlan counters EVPN_10.0.0.1`.
4. Remove the remote VNI of `10.0.0.10` (producer push with `"OP": "DEL"`). Read both maps and run `show vxlan counters`.

**Expected results:**

- Step 1: the name map has `vtep_cli`, `EVPN_10.0.0.1`, and `EVPN_10.0.0.10`, each with a different OID that is a tunnel in ASIC_DB. The type map has the three OIDs with `SAI_TUNNEL_TYPE_VXLAN`.
- Step 2: three rows in `natsorted` order (`EVPN_10.0.0.1`, `EVPN_10.0.0.10`, `vtep_cli`), each with the COUNTERS_DB values of its OID. The JSON has the same three keys.
- Step 3: both commands print the `EVPN_10.0.0.1` block with the COUNTERS_DB values (EVPN HLD section 5.1.2 item 10). **Expected to fail on images with the CONFIG_DB check of N9 (master, `202605`, `202611`) (N13):** `show vxlan counters EVPN_10.0.0.1` prints `VXLAN tunnel EVPN_10.0.0.1 not configured` and exits with 0. On `202511` the step passes.
- Step 4: `EVPN_10.0.0.10` and its OID are removed from both maps, and the table has two rows.

### 9. Persistence and cleanup

#### TC-9.1: config save and config reload

**Setup:** The configuration of TC-2.1, TC-2.2, TC-3.1 (one map), TC-4.1 (VRF VNI), and `counterpoll tunnel enable`. No remote VNI, remote MAC, or display-only row is left.

**Steps:**

1. Save the output of `show vxlan interface`, `tunnel`, `vlanvnimap`, `vrfvnimap`, and `counterpoll show`.
2. `config save -y`, then `config reload -y`, and wait for the system to be ready.
3. Run the same commands. Read the name and type maps after up to 30 s.

**Expected results:**

- The outputs of step 3 are the same as step 1.
- The name map has `vtep_cli` again. The OID can differ from the one before the reload; the type map uses the new OID, and the old OID is gone.
- `remotevni all`, `remotemac all`, and `remotevtep` are empty.
- After `RATES:TUNNEL` is written again (N15, up to 180 s), the rate columns of `show vxlan counters` are numbers again, not `N/A`.
- The test restores the original `config_db.json` at the end.

#### TC-9.2: Cleanup returns to the baseline

**Steps:** Delete in reverse order: remote MACs and remote VNIs (producer push with `"OP": "DEL"`) and display-only rows, VRF-VNI maps, VRFs, VLAN-VNI maps, NVO, VTEP, VLANs, loopbacks. Remove `FLEX_COUNTER_TABLE|TUNNEL` if the baseline did not have it. Run the baseline commands of [Setup Configuration](#setup-configuration).

**Expected results:**

- Every output equals the baseline. CONFIG_DB has no `VXLAN*` key that the test created. APPL_DB has no `VXLAN_REMOTE_VNI_TABLE:*` or `VXLAN_FDB_TABLE:*` key that the test created. STATE_DB has no `VXLAN_TUNNEL_TABLE|EVPN_*` key, and `COUNTERS_TUNNEL_NAME_MAP` has no `EVPN_*` entry.
- ASIC_DB has no VXLAN `SAI_OBJECT_TYPE_TUNNEL` that the test created. `ip -d link show type vxlan` lists no device that the test created.
- loganalyzer finds no new error, apart from the ones that a test case ignores on purpose.

### 10. Multi-ASIC

**Applies to:** multi-ASIC DUTs (for example the KVM `vms-kvm-four-asic-t1-lag` testbed) with an image that has [sonic-utilities #4299](https://github.com/sonic-net/sonic-utilities/pull/4299) (master, `202605`, `202611`). That PR added `-n` to every `show vxlan` command. The `202511` `show/vxlan.py` has no namespace option, so the section is skipped there. Behavior from the code (sonic-utilities master `02bbb60`, not run on a multi-ASIC DUT):

- `config vxlan` requires `-n` on multi-ASIC ([config/vxlan.py L14-17](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py#L14-L17); `required` is forced to false on single-ASIC, [utilities_common/multi_asic.py L148-178](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/multi_asic.py#L148-L178)).
- `show vxlan -n <ns> <cmd>` reads only that namespace. Without `-n`, each command runs for every namespace and prints `Namespace: <ns>` before each block ([show/vxlan.py L13-30](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L13-L30); [utilities_common/multi_asic.py L244-253](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/multi_asic.py#L244-L253)).
- `tunnelstat` has no namespace option, so `show vxlan counters` runs it with `sudo ip netns exec <ns>`. With a tunnel name and no `-n`, it runs only in the namespaces whose CONFIG_DB has the tunnel, and prints `VXLAN tunnel <t> not configured` when none has it. With `-n` there is no CONFIG_DB check ([show/vxlan.py L399-426](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L399-L426)).
- `counterpoll tunnel -n <ns>` writes `FLEX_COUNTER_TABLE|TUNNEL` in the CONFIG_DB of that namespace ([counterpoll/main.py L409-418](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L409-L418)).

`<ns>` is the first namespace of `multi_asic.get_namespace_list()` on the DUT, and `<ns2>` the second.

#### TC-10.1: VTEP per namespace

**Steps:**

1. `config vxlan add vtep_cli 192.0.2.1` (no `-n`).
2. `config vxlan -n <ns> add vtep_cli 192.0.2.1`.
3. `sonic-db-cli -n <ns> CONFIG_DB hgetall 'VXLAN_TUNNEL|vtep_cli'`, and the same for `<ns2>`.
4. `show vxlan -n <ns> tunnel`, `show vxlan -n <ns2> tunnel`, `show vxlan tunnel`, `show vxlan -n <ns> interface`.
5. `config vxlan -n <ns> del vtep_cli`.

**Expected results:**

- Step 1 fails with the click error `Missing option` for `-n`, exit code 2. CONFIG_DB of every namespace is unchanged.
- Step 3: `<ns>` has `{'src_ip': '192.0.2.1'}`, `<ns2>` has `{}`.
- Step 4: `-n <ns>` has the `vtep_cli` row, `-n <ns2>` has the header only. Without `-n`, the output has one `Namespace: <name>` block per namespace, and only the `<ns>` block has `vtep_cli`. `interface` prints `VTEP Name : vtep_cli, SIP  : 192.0.2.1`.
- Step 5 removes the row. Every `show vxlan tunnel` form prints the header only.

#### TC-10.2: Tunnel counters per namespace

**Steps:**

1. `counterpoll tunnel -n <ns> enable`. Read `FLEX_COUNTER_TABLE|TUNNEL` in `<ns>` and `<ns2>`.
2. In `<ns>` only: `config vxlan -n <ns> add vtep_cli 192.0.2.1`, `config vlan -n <ns> add 3001`, `config vxlan -n <ns> map add vtep_cli 3001 13001` (the map of TC-3.1). Wait up to 15 s for `vtep_cli` in `COUNTERS_TUNNEL_NAME_MAP` of `<ns>` (`sonic-db-cli -n <ns> COUNTERS_DB hget COUNTERS_TUNNEL_NAME_MAP vtep_cli`). Read the same key in `<ns2>`.
3. `show vxlan counters`, `show vxlan -n <ns> counters`, `show vxlan -n <ns2> counters`.
4. `show vxlan counters vtep_cli` and `show vxlan -n <ns> counters vtep_cli`.
5. `show vxlan counters nosuch` and `show vxlan -n <ns> counters nosuch`.
6. `config vxlan -n <ns> map del vtep_cli 3001 13001`, `config vlan -n <ns> del 3001`, `config vxlan -n <ns> del vtep_cli`. Restore `FLEX_COUNTER_TABLE|TUNNEL` of `<ns>` as in the counter fixture.

Steps 2 to 4 need `vs` or a platform with L2 VXLAN (N12); on other platforms they are skipped and the reason is logged.

**Expected results:**

- Step 1: `<ns>` has `FLEX_COUNTER_STATUS` `enable`, `<ns2>` has no row.
- Step 2: `<ns>` has `vtep_cli` -> `<oid>` (TC-8.2, the timer runs after step 1), `<ns2>` has no `vtep_cli`.
- Step 3: without `-n`, one `Namespace: <name>` line and one `tunnelstat` header per namespace, and only the `<ns>` block has the row `vtep_cli`; `-n <ns>` prints one header, no `Namespace:` line, and the row `vtep_cli`; `-n <ns2>` prints the header only. Exit code 0. The headers and the `nosuch` messages are the same in every namespace when the name map is empty (N5), so only the `vtep_cli` row shows that `tunnelstat` read the COUNTERS_DB of the right namespace. `tunnelstat` has no namespace option and connects to the default database ([scripts/tunnelstat L66](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat#L66)); when `/run/redis-auth/local.json` exists, it uses the default Unix socket ([utilities_common/redis_transport.py L64-73](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/redis_transport.py#L64-L73)), and `ip netns exec` does not change a socket path. A missing `vtep_cli` row with `-n <ns>`, or a `vtep_cli` row with `-n <ns2>`, fails the case. The test logs whether `/run/redis-auth/local.json` exists (from the code, not run on a multi-ASIC DUT).
- Step 4: both print the `vtep_cli` block of TC-8.3. Without `-n`, only `<ns>` has `vtep_cli` in CONFIG_DB, so the output has one `Namespace: <ns>` line and one block ([show/vxlan.py L399-426](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py#L399-L426)). Exit code 0.
- Step 5: without `-n`, `VXLAN tunnel nosuch not configured`, exit code 0. With `-n <ns>`, the `tunnelstat` message `Interface nosuch missing from COUNTERS_TUNNEL_NAME_MAP! Make sure it exists`, exit code 2.
- Step 6: `COUNTERS_TUNNEL_NAME_MAP` of `<ns>` has no `vtep_cli` (TC-8.9), and the CONFIG_DB of every namespace is as at the start.

## Requirements Traceability

R1 to R11 come from the EVPN VXLAN HLD (sections 4.2.4, 4.3.11.1, 5.1.1, 5.1.2) and the VXLAN HLD (section 2.5). R12 and R13 come from the implementation and from the need to keep a shared DUT clean. R14 comes from [sonic-utilities #4299](https://github.com/sonic-net/sonic-utilities/pull/4299).

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | `show vxlan interface` shows the VTEP name and SIP, the NVO, and the loopback that has the VTEP SIP (EVPN HLD 5.1.2 item 1). | TC-2.1, TC-2.2, TC-2.5, TC-2.6, TC-2.7 |
| R2 | `show vxlan vlanvnimap` shows every VLAN-VNI map and the total (item 2). | TC-3.1, TC-3.2 |
| R3 | `show vxlan vrfvnimap` shows every VRF-VNI map and the total (item 3). | TC-4.1, TC-4.2, TC-4.3 |
| R4 | `show vxlan tunnel` and `show vxlan name <name>` show the tunnels and their maps (item 4; VXLAN HLD 2.5.3). | TC-2.1, TC-2.4, TC-2.6, TC-3.1 |
| R5 | `show vxlan remotevtep` lists the tunnels discovered by EVPN with SIP, DIP, creation source, and oper status (item 5). | TC-5.1, TC-5.2 (remote VTEP rows written by vxlanorch) |
| R6 | `show vxlan remotemac <ip\|all>` lists the MACs learned from one or all remote VTEPs (item 6). | TC-7.1, TC-7.2, TC-7.3 |
| R7 | `show vxlan remotevni <ip\|all>` lists the VLANs learned from one or all remote VTEPs (item 7). | TC-6.1 to TC-6.5 |
| R8 | `show vxlan counters` shows per tunnel RX and TX packets, bytes, and rates, for all tunnels or one tunnel (items 8 to 10). | TC-8.3 to TC-8.7, TC-8.10 |
| R9 | Per tunnel RX and TX packet and octet counters are stored in COUNTERS_DB (4.2.4, 4.3.11.1). | TC-8.2, TC-8.3, TC-8.4, TC-8.10 |
| R10 | A flex counter group polls the tunnels. Tunnels are added after creation and removed before deletion (4.3.11.1). | TC-8.1, TC-8.2, TC-8.8, TC-8.9, TC-8.10 |
| R11 | `config vxlan add\|del`, `evpn_nvo add\|del`, `map add\|del`, `map_range add\|del`, and `config vrf add_vrf_vni_map\|del_vrf_vni_map` (5.1.1). | TC-2.1 to TC-2.3, TC-3.1 to TC-3.3, TC-4.1 to TC-4.3 |
| R12 | The commands work without configuration and print an empty result. | TC-1.1, TC-1.2 |
| R13 | The configuration persists across `config save` and `config reload`, and the test leaves the DUT as it found it. | TC-9.1, TC-9.2 |
| R14 | On multi-ASIC, the commands work per namespace with `-n` ([sonic-utilities #4299](https://github.com/sonic-net/sonic-utilities/pull/4299)). | TC-10.1, TC-10.2 |

## Topology Applicability Matrix

| Test cases | `t0` with L2 VXLAN | `t0` without L2 VXLAN (for example TH4/TH5 with `202503`, `202505`, `202511` or `202605`, N12) | KVM `vs` `t0` | `t1` | Multi-ASIC |
| ---------- | ------------------ | ------------------------------------------------ | ------------- | ---- | ---------- |
| TC-1.x baseline | Yes | Yes **[PV]** | Yes | Yes | No (section 10 covers `-n`) |
| TC-2.x VTEP, NVO, interface | Yes | Yes (no SAI object is created) | Yes | Yes | No |
| TC-3.x VLAN-VNI map | Yes | Skip | Yes | Yes | No |
| TC-4.x VRF-VNI map | Yes | Skip (needs a VLAN-VNI map) | Yes | Yes | No |
| TC-5.1 remote VTEPs (producer push) | Yes (P2P mode; skip in P2MP mode) | Skip (needs a VLAN-VNI map) | Yes | Yes | No |
| TC-5.2, TC-6.x, TC-7.x remote commands | Yes (producer push) | Yes (display-only rows) | Yes (producer push) | Yes | No |
| TC-8.1 counterpoll | Yes | Yes | Yes | Yes | No |
| TC-8.2, TC-8.3, TC-8.6, TC-8.7, TC-8.9 maps and CLI | Yes | Yes, with the VNET tunnel | Yes, values 0 | Yes | No |
| TC-8.10 EVPN tunnel counters | Yes (P2P mode; skip in P2MP mode) | Skip | Yes, values 0 | Yes | No |
| TC-8.4, TC-8.5 (traffic part), TC-8.8 **[HW]** | Yes | Yes, with the VNET tunnel | No | Yes | No |
| TC-9.x persistence and cleanup | Yes | Yes | Yes | Yes | No |
| TC-10.x multi-ASIC `-n` | No | No | No | No | Yes (images with [sonic-utilities #4299](https://github.com/sonic-net/sonic-utilities/pull/4299)) |

## Automation Notes

- **Location:** `tests/vxlan/test_vxlan_cli.py` for sections 1 to 7 and 9, and `tests/vxlan/test_vxlan_tunnel_counters.py` for section 8. Both use `pytest.mark.topology('t0')` and `pytest.mark.device_type('vs')` where the matrix allows it. Section 8 can later add `t1`. Section 10 is `tests/vxlan/test_vxlan_cli_multi_asic.py` with `pytest.mark.topology('t1')`; it skips on a single-ASIC DUT and when `show vxlan --help` has no `-n` option.
- **Baseline fixture:** A module fixture saves the outputs and keys of [Setup Configuration](#setup-configuration), skips the module when the DUT already has VXLAN configuration, and compares the final state with the baseline in its teardown (TC-9.2).
- **Configuration fixture:** Builds the configuration with the CLI (so the CLI is tested), and deletes it in reverse order in a `finally` block. It never deletes configuration that it did not create.
- **Remote state:** A function fixture pushes the remote VNI and remote MAC rows with `swssconfig` in the swss container (SET, then DEL in reverse order in `finally`) and waits for the STATE_DB and ASIC_DB effects in both directions. A second fixture writes the display-only rows with `sudo sonic-db-cli` and deletes them in `finally`. No fixture writes STATE_DB. Every helper that runs `config reload`, restarts a container, reboots, or changes `mac_sync_mode` first asserts that no display-only row is left.
- **Snapshots:** `sonic-clear tunnelcounters`, `tunnelstat -c`, and the show commands that read the snapshot run with the same `sudo` setting (N14).
- **Counter fixture:** Saves `FLEX_COUNTER_TABLE|TUNNEL` and puts it back as it was. When the baseline had no row, it sets `disable` and then deletes the row.
- **Parsers:** `duthost.show_and_parse` handles `show vxlan tunnel`, `show vxlan name`, and `tunnelstat` (simple format). The grid tables (`+---+`) of `vlanvnimap`, `vrfvnimap`, `remotevtep`, `remotevni`, and `remotemac` need a small grid parser in the test helper. `show vxlan interface` is parsed with regular expressions per line. Every parsed table is compared with rows built from the DB, and `Total count` is checked against the number of rows.
- **Known defects:** The steps of N1, N2, N3, N4, and N13 are separate parametrized cases marked `pytest.mark.xfail(strict=True, reason="<note>: <file>#L<lines>")`. N13 is marked only when the N9 helper finds the CONFIG_DB check in the installed `show/vxlan.py` (master, `202605`, `202611`); on `202511` TC-8.10 step 3 passes, so the case has no mark there, and a strict mark would fail. Do not add them to `tests_mark_conditions.yaml` as skips; a skip would hide a fix. The behaviors of N7, N8, and N10 are recorded with `logger.info` until reviewers answer Q2 to Q4.
- **L2 VXLAN gate:** Section 3 and the map-based setup of section 8 use a conditional mark in `tests_mark_conditions.yaml` with the same platform and release conditions as `vxlan/test_vxlan_decap.py` (N12). On `vs` and on every platform that the mark allows, the test waits up to 10 s for the VXLAN `SAI_OBJECT_TYPE_TUNNEL` in ASIC_DB after the map is added, and a missing tunnel fails the case. There is no runtime skip, because a missing tunnel can also be a vxlanorch or SAI regression.
- **Peer mode:** One helper returns P2P or P2MP: P2P on `vs`; on hardware, P2MP when ASIC_DB has a `SAI_BRIDGE_PORT_TYPE_TUNNEL` bridge port after the first VLAN-VNI map ([Peer mode](#remote-state-producer-push-and-display-only-rows)). Only P2MP skips the remote VTEP and per-remote counter checks.
- **Traffic [HW]:** TC-8.4 reuses `tests/common/vxlan_ecmp_utils.py` (`Ecmp_Utils`) for the VNET setup and `ptfadapter` for the packets. The packet tolerance is a module constant with a platform override.
- **Image differences:** One helper reads the installed `show/vxlan.py` (not the image version string) to find the CONFIG_DB check. It gives the expected message for `show vxlan counters <unknown>` (N9) and decides the N13 mark.
- **Loganalyzer:** TC-2.6 ignores the vxlanorch message for the tunnel row without `src_ip` (the exact text is taken from the first run). No other test case needs an ignore.
- **Run time (estimate, not measured):** About 6 minutes for `test_vxlan_cli.py` without TC-9.1, plus one `config reload` for TC-9.1. `test_vxlan_tunnel_counters.py` takes about 3 minutes on `vs` and about 6 minutes with traffic.

## Open Questions for Reviewers

1. **Q1 Placement:** The plan is in `docs/testplan/vxlan/`, the folder that [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) uses. Is that the preferred place, or should it be in `docs/testplan/` like the older plans?
2. **Q2 IP argument:** Should `remotevni` and `remotemac` reject legacy IPv4 forms such as `1.2.3`, and compare IPv6 addresses as addresses (so `2001:DB8::2` equals `2001:db8::2`)? (N7)
3. **Q3 Arguments and exit codes:** Should `vlanvnimap`, `remotevni`, and `remotemac` reject a second argument other than `count`, as `remotevtep` does? Should `Unacceptable argument` and `invalid format` exit with a non-zero code? (N8)
4. **Q4 EVPN multihoming MACs:** Should `remotemac` show the `VXLAN_FDB_TABLE` rows that have `nexthop_group` and no `remote_vtep`, and count them in `all`? (N10)
5. **Q5 `vs` counters (resolved):** Yes, with value 0. syncd checks tunnel counters with `get_stats`, and the `vs` SAI returns 0 for objects that are not ports, so on KVM `COUNTERS:<oid>` has the four fields with value `0` and traffic does not change them. TC-8.2 step 4, TC-8.3, and TC-8.10 run on KVM (see TC-8.2).
6. **Q6 Counters disabled:** When a configured tunnel is not in the name map because tunnel counters are disabled, should `show vxlan counters <tunnel>` say that counters are disabled (`counterpoll tunnel enable`) instead of `missing from COUNTERS_TUNNEL_NAME_MAP`?
7. **Q7 Default:** Should `init_cfg.json` enable `TUNNEL` like the other flex counter groups (N6)? The test does not depend on the answer.
8. **Q8 EVPN variant:** Is an optional variant of sections 5 to 7 wanted that uses the FRR leaf rig of [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (when it merges), so that FRR and fdbsyncd write the rows? The producer push already exercises vxlanorch and FdbOrch.
9. **Q9 Multi-ASIC (resolved):** Yes. Added as [section 10](#10-multi-asic) (`show vxlan -n`, `config vxlan -n`, `show vxlan counters` through `ip netns exec`, and `counterpoll tunnel -n`).
10. **Q10 IPv6 VTEP:** Is an IPv6 VTEP supported end to end (vxlanorch, fdbsyncd) on master? TC-2.5 and TC-6.4 test only how the CLI shows it.
11. **Q11 Counters of EVPN tunnels:** Should the CONFIG_DB check of `show vxlan counters <tunnel>` also accept a tunnel that is in `COUNTERS_TUNNEL_NAME_MAP`, such as `EVPN_10.0.0.1` (N13)? TC-8.10 expects it, as the EVPN HLD does.

## References

- [EVPN VXLAN HLD](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md), sections 4.2.4 (COUNTER_DB), 4.3.11.1 (counters), 5.1 (Click CLI)
- [VXLAN HLD](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/vxlan/Vxlan_hld.md), section 2.5 (CLI)
- sonic-utilities at `02bbb60`: [show/vxlan.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vxlan.py), [config/vxlan.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vxlan.py), [scripts/tunnelstat](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/tunnelstat), [counterpoll/main.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py), [utilities_common/cli.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py), [clear/main.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/clear/main.py), [doc/Command-Reference.md (VxLAN)](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/doc/Command-Reference.md#L15328-L15393), [tests/vxlan_test.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/tests/vxlan_test.py), [tests/tunnelstat_test.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/tests/tunnelstat_test.py)
- sonic-swss at `1b47784`: [orchagent/vxlanorch.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.cpp), [orchagent/vxlanorch.h](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/vxlanorch.h), [orchagent/flexcounterorch.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/flexcounterorch.cpp), [cfgmgr/vxlanmgr.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/cfgmgr/vxlanmgr.cpp), [orchagent/orchdaemon.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/orchdaemon.cpp), [orchagent/tunnel_rates.lua](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/tunnel_rates.lua), [fdbsyncd/fdbsync.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/fdbsyncd/fdbsync.cpp), [tests/test_evpn_tunnel.py](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_evpn_tunnel.py), [tests/test_evpn_fdb.py](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_evpn_fdb.py), [tests/test_flex_counters.py](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_flex_counters.py)
- sonic-buildimage at `5ac5cce`: [sonic-vxlan.yang](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/yang-models/sonic-vxlan.yang), [init_cfg.json.j2](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/files/build_templates/init_cfg.json.j2); at `ece472e`: [enable_counters.py](https://github.com/sonic-net/sonic-buildimage/blob/ece472e4d25947c7c0e084f7909d65ec0a6e60a7/dockers/docker-orchagent/enable_counters.py)
- sonic-mgmt [#27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) (EVPN VXLAN single-homing test plan), [#29645](https://github.com/sonic-net/sonic-mgmt/pull/29645) (its SpyTest suite), [#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (L2 VXLAN and L2 EVPN tests), [#19020](https://github.com/sonic-net/sonic-mgmt/pull/19020) (VXLAN tunnel name length test plan); sonic-utilities [#4973](https://github.com/sonic-net/sonic-utilities/pull/4973) and [#4545](https://github.com/sonic-net/sonic-utilities/pull/4545) (open, counter CLI)
- sonic-mgmt `tests/common/vxlan_ecmp_utils.py`, `tests/acl/test_src_mac_rewrite.py`, `tests/common/plugins/conditional_mark/tests_mark_conditions.yaml`
