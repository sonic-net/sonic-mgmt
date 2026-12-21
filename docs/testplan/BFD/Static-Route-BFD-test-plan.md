# Static Route BFD Test Plan

## Test Plan Revision History

| Rev | Date       | Author | Change Description           |
| --- | ---------- | ------ | ---------------------------- |
| 0.1 | 12/05/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | The `APPL_DB` table written by `staticroutebfd` is `STATIC_ROUTE`, not `STATIC_ROUTE_TABLE` |
| 0.3 | 12/21/2026 | Khozema Miyaji | Add N8 (on the hardware path, a removed BFD session leaves its next hops marked down, [sonic-net/sonic-buildimage#31853](https://github.com/sonic-net/sonic-buildimage/issues/31853)), and the current-master behavior with N8 to TC-2.2 and TC-2.3 |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Feature Behavior Under Test](#feature-behavior-under-test)
- [Known Gaps on Master](#known-gaps-on-master)
- [Preconditions](#preconditions)
- [Testbed](#testbed)
- [Setup Configuration](#setup-configuration)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Estimated Run Time](#estimated-run-time)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| BFD | Bidirectional Forwarding Detection (RFC 5880) |
| Static route BFD | A `STATIC_ROUTE` entry with `bfd` set to `true`. Each next hop is monitored by a BFD session, and only next hops with an Up session are installed |
| staticroutebfd | The process in the `bgp` container that owns static routes with `bfd` set to `true` (sonic-buildimage `src/sonic-bgpcfgd/staticroutebfd/main.py`) |
| StaticRouteMgr | The bgpcfgd manager that renders static routes into FRR (`bgpcfgd/managers_static_rt.py`). One instance reads `CONFIG_DB STATIC_ROUTE`, and one reads `APPL_DB STATIC_ROUTE` (`bgpcfgd/main.py`) |
| HW path | BFD sessions created in the ASIC by orchagent `BfdOrch`, used when SAI reports BFD offload support |
| Software path | BFD sessions run by FRR `bfdd`, used when SAI reports no BFD offload. `BfdOrch` writes them to `STATE_DB BFD_SOFTWARE_SESSION_TABLE` |
| Hold state | The state of a route whose `bfd` field changed from `false` to `true`. The route keeps its full next-hop list until the first BFD session comes up (`bfd_nh_hold`) |
| DetectTime | Remote detect multiplier multiplied by the larger of the local required minimum receive interval and the remote desired minimum transmit interval (RFC 5880 section 6.8.4) |
| PTF peer | OpenBFDD `bfdd-beacon` in the PTF container, controlled with `bfdd-control`, as in `tests/bfd/test_bfd.py` |
| Default mode | FRR configuration rendered by `bgpcfgd` from CONFIG_DB (`frr_mgmt_framework_config` not set) |

## Introduction

### Objective

This test plan validates static route BFD on T0 and T1 devices, as described in the [Static Route BFD HLD](https://github.com/sonic-net/SONiC/blob/master/doc/static-route/SONiC_static_route_bfd_hld.md). The feature uses BFD to monitor each next hop of a static route, and installs only the next hops whose BFD session is Up.

The test plan verifies the four functional requirements of the HLD:

1. A BFD session is created for each next hop of a static route with `bfd` set to `true`.
2. The BFD session is deleted when no static route uses the next hop.
3. The route is installed, updated, and removed according to the BFD session state.
4. A restart of `staticroutebfd` rebuilds its state from Redis without changing the installed routes or the BFD sessions.

The plan also covers the runtime change of the `bfd` field (HLD section "Dynamic static route bfd config change support"), IPv4 and IPv6 next hops, a non-default VRF, ECMP, and the interface types that the feature uses to find the BFD local address.

## Existing Coverage and Gap Analysis

The existing static route BFD coverage in `sonic-mgmt` is:

| Artifact | Topology | What it covers |
| -------- | -------- | -------------- |
| `tests/bfd/test_bfd_static_route.py` | `t2`, `lrh`, `urh` | Static routes with BFD between line cards of a chassis: LC and RP reboot, config reload, static route deletion, BFD flap, PortChannel member flap, ASIC shutdown |
| `tests/bfd/test_bfd_traffic.py` | `t2` | Traffic over BFD-monitored static routes |
| `tests/bfd/test_bfd.py` | `t1` | HW BFD sessions written directly to `APPL_DB BFD_SESSION_TABLE`, with a PTF peer. It does not use static routes |

The conditional marks run `test_bfd_static_route.py` only on multi-ASIC Cisco line cards (`(is_multi_asic is False) or (hwsku not in [...])`), and `test_bfd_traffic.py` only on `asic_type == cisco-8000`. No test plan for static route BFD exists in `docs/testplan`.

This plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No static route BFD test on T0 or T1, or on a single-ASIC device. |
| G2 | No check of the session fields that `staticroutebfd` writes (key, `local_addr`, timers) or of the `APPL_DB STATIC_ROUTE` entry it writes. |
| G3 | No test of the runtime change of the `bfd` field, including the hold state. |
| G4 | No test of a BFD session shared by several static routes, of next-hop list updates, or of a non-default VRF. |
| G5 | No test of IPv6 next hops. |
| G6 | No test of the interface types that `staticroutebfd` uses to find the local address: routed port, PortChannel, VLAN interface, sub-interface. |
| G7 | No test of the software BFD path (platforms without BFD offload). |
| G8 | No `staticroutebfd` restart test on a single-ASIC device. |

## Scope

### In scope

- Static route BFD in default mode, single-hop sessions, IPv4 and IPv6.
- `STATIC_ROUTE` keys `<prefix>` and `<vrf>|<prefix>`, in the default VRF and in one non-default VRF.
- The HW path with a PTF peer, on physical T0 and T1 testbeds and on KVM VPP testbeds.
- The software path, to record the current behavior (see [Known Gaps on Master](#known-gaps-on-master)).
- Restart of `staticroutebfd`, the `bgp` service, and the `swss` service, and config reload.

### Out of scope

- frrcfgd mode. The supervisord template defines `staticroutebfd` only when `frr_mgmt_framework_config` is not `true` (sonic-buildimage `dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2`).
- Multi-hop static route BFD. `staticroutebfd` always writes `multihop` as `false` (`staticroutebfd/vars.py`).
- T2 chassis events. `tests/bfd/test_bfd_static_route.py` covers them.
- BFD for BGP, OSPF, and other FRR clients. See the BFD for BGP test plan ([sonic-net/sonic-mgmt#29659](https://github.com/sonic-net/sonic-mgmt/pull/29659)) and `docs/testplan/BFD-OSPF-test-plan.md`.
- BFD DetectTime below 900 ms. See [Timers by peer type](#timers-by-peer-type).
- Warm and fast reboot. See [Open Questions](#open-questions-for-reviewers).

## Feature Behavior Under Test

This section describes the behavior on master that the test cases check, and names its source.

**Ownership of a static route.** StaticRouteMgr (CONFIG_DB) skips a route with `bfd` set to `true` (`managers_static_rt.py`, `set_handler`). `staticroutebfd` handles it and writes the route to `APPL_DB STATIC_ROUTE`. StaticRouteMgr (APPL_DB) then renders that entry into FRR.

**BFD session per next hop.** For each next hop, `staticroutebfd` writes `APPL_DB BFD_SESSION_TABLE:<nexthop-vrf>:default:<nexthop>` with these fields (`BFD_DEFAULT_CFG` in `main.py`, and `vars.py`):

| Field | Value |
| ----- | ----- |
| `multihop` | `false` |
| `rx_interval` | `50` |
| `tx_interval` | `50` |
| `multiplier` | `3` |
| `local_addr` | The address of `ifname` of the same family as the next hop |

The DUT timers are constants in `vars.py`. They cannot be configured. The session has no `type` field, and on the HW path `BfdOrch` then uses `async_active` (`BfdOrch::create_bfd_session`). The interface part of the key is always `default`, so the session is not bound to `ifname`, and the ASIC looks up the route to the peer (`alias == "default"` in `create_bfd_session`). [sonic-net/sonic-buildimage#22565](https://github.com/sonic-net/sonic-buildimage/pull/22565) (open) binds the session to the next-hop interface.

**Session state.** `BfdOrch` writes `STATE_DB BFD_SESSION_TABLE|<vrf>|default|<peer>` with `state` `Down` when it creates the session in the ASIC, together with `type`, `local_addr`, `tx_interval`, `rx_interval`, `multiplier`, `multihop`, and `local_discriminator`. The timers are the configured values. It updates `state` on each SAI state notification, with the values `Admin_Down`, `Down`, `Init`, and `Up` (`session_state_lookup`).

**State handling in `staticroutebfd`.** `bfd_state_set_handler` adds the next hop when `state` is `Up`, and removes it when `state` is `Down`. It does not act on `Init` or `Admin_Down`. When the peer signals AdminDown, the DUT reports `Admin_Down` (`test_bfd.py` L484-L490 expects this), so the next hop stays installed (N7, TC-1.9).

**Local address.** `staticroutebfd` learns interface addresses from `CONFIG_DB INTERFACE` and `PORTCHANNEL_INTERFACE` (`prepare_selector`), and from `LOOPBACK_INTERFACE` during `reconciliation` only. It keeps one address per family per interface (`interface_set_handler`), so a second address of the same family replaces the first. If the interface has no address of that family, the session is put in a pending table and is created when an address is added (`update_bfd_pending`).

**Route entry.** `staticroutebfd` writes `APPL_DB STATIC_ROUTE:<vrf>:<prefix>` (`reconstruct_static_route_config`). The `APPL_DB` table is `STATIC_ROUTE` (`STATIC_ROUTE_TABLE_NAME` in `staticroutebfd/main.py`, and the table of StaticRouteMgr (APPL_DB) in `bgpcfgd/main.py`), not `STATIC_ROUTE_TABLE`:

- `nexthop`, `ifname`, `nexthop-vrf`, `distance`, and `blackhole` contain only the entries of the next hops whose session is Up, in the configured order.
- The `bfd` field is not written.
- `expiry` is `false`, so that StaticRouteTimer does not remove the entry.

When no next hop is Up, it deletes the entry, and StaticRouteMgr (APPL_DB) removes the route from FRR.

**Runtime change of `bfd`.**

- From `false` to `true`: StaticRouteMgr (CONFIG_DB) clears its cache entry but does not remove the route from FRR. `staticroutebfd` writes the route with its full next-hop list and puts it in the hold state. Down events are ignored in the hold state. The route leaves the hold state when the first session comes up, and then keeps only the Up next hops (`static_route_set_handler`, `bfd_state_set_handler`).
- From `true` to `false`: `staticroutebfd` deletes its `APPL_DB` entry and its sessions. StaticRouteMgr (APPL_DB) does not remove the route from FRR, because the CONFIG_DB entry still has next hops (`skip_appl_del`). StaticRouteMgr (CONFIG_DB) installs the route with all next hops.

**Restart.** At startup, `staticroutebfd` rebuilds its tables from `CONFIG_DB`, `APPL_DB BFD_SESSION_TABLE`, and `STATE_DB BFD_SESSION_TABLE` (`reconciliation`). It does not rewrite a session that is already in `APPL_DB`. It then rewrites any of its sessions that is missing from `STATE_DB` (`_resync_bfd_sessions`).

**Path selection.** `BgpGlobalStateOrch` queries `SAI_SWITCH_ATTR_SUPPORTED_IPV4_BFD_SESSION_OFFLOAD_TYPE` and `SAI_SWITCH_ATTR_SUPPORTED_IPV6_BFD_SESSION_OFFLOAD_TYPE` once, when orchagent starts (`BgpGlobalStateOrch::offload_supported`). If either query fails, is not implemented, or returns `NONE`, `BfdOrch` writes every session to `STATE_DB BFD_SOFTWARE_SESSION_TABLE` and does not create it in the ASIC. orchagent logs a message only for some of these cases (for example `BFD offload type not implemented`), so the tests detect the path from the table that receives the session (see [Preconditions](#preconditions)).

## Known Gaps on Master

These notes describe behavior on master that the test cases expose. The related test cases expect the master behavior, are marked `xfail` with the issue link, and expect the HLD behavior when the issue is fixed.

| # | Note | Test cases |
| - | ---- | ---------- |
| N1 | `staticroutebfd` subscribes only to `CONFIG_DB INTERFACE` and `PORTCHANNEL_INTERFACE` (`prepare_selector`). The YANG model accepts `Vlan<id>` and sub-interface names in `ifname` (`static-route-ifname-list`), but `staticroutebfd` finds no local address for them. The session stays pending, and the route is never installed. On T0, the server-facing next hops are on `Vlan1000`. Issue: [sonic-net/sonic-buildimage#31416](https://github.com/sonic-net/sonic-buildimage/issues/31416). | TC-4.2, TC-4.3 |
| N2 | In `sonic-static-route.yang`, only `STATIC_ROUTE_TEMPLATE_LIST` (key `<prefix>`) has the `bfd` leaf and the `must "not(bfd = 'true') or (ifname and ifname != '')"`. `STATIC_ROUTE_LIST` (key `<vrf>\|<prefix>`) has no `bfd` leaf, although the 2026-11-25 revision says that both key shapes take the same leaves. So a static route with BFD in a non-default VRF can be written only without YANG validation (`sonic-db-cli`), while `staticroutebfd` handles it. A `<vrf>\|<prefix>` entry written that way with `bfd` set to `true` and no `ifname` is skipped by StaticRouteMgr (because of `bfd`) and by `staticroutebfd` with the warning `Static route bfd set Failed, nexthop, interface and vrf lists do not match or some of them is empty.` The route is not installed. Issue: [sonic-net/sonic-buildimage#31417](https://github.com/sonic-net/sonic-buildimage/issues/31417). | TC-1.7, TC-4.4 |
| N3 | A route with `bfd` and `blackhole` set to `true` is skipped by StaticRouteMgr (because of `bfd`) and by `staticroutebfd` (`Blackholing static route encountered, skipping it`), so it is not installed. In `STATIC_ROUTE_TEMPLATE_LIST`, YANG requires a non-empty `ifname` when `bfd` is `true`, and has no rule against `bfd` with `blackhole`. Issue: [sonic-net/sonic-buildimage#31417](https://github.com/sonic-net/sonic-buildimage/issues/31417). | TC-4.5 |
| N4 | On the software path, nothing writes `STATE_DB BFD_SESSION_TABLE`. `BfdOrch` writes `BFD_SOFTWARE_SESSION_TABLE` and returns. bgpcfgd `BfdMgr` reads `BFD_SOFTWARE_SESSION_TABLE` and configures FRR. `bfdmon` writes only `DPU_BFD_PROBE_STATE` and `DASH_BFD_PROBE_STATE`. So `staticroutebfd` never sees an Up session, and the route is never installed. Issue: [sonic-net/sonic-buildimage#31418](https://github.com/sonic-net/sonic-buildimage/issues/31418). | TC-6.1 |
| N5 | On the software path, `BfdMgr.get_def_res_fields()` sets `passive-mode`, and clears it only when `type` is `async_active`. `staticroutebfd` does not set `type`, so FRR runs the session in passive mode. Two SONiC devices that use static route BFD toward each other never start the session. Issue: [sonic-net/sonic-buildimage#31418](https://github.com/sonic-net/sonic-buildimage/issues/31418). | TC-6.1 |
| N6 | On the software path, `caclmgrd` adds the BFD accept rule only after a `SET` in `STATE_DB BFD_SESSION_TABLE` ([sonic-net/sonic-host-services#538](https://github.com/sonic-net/sonic-host-services/issues/538), fix in review: [sonic-net/sonic-host-services#542](https://github.com/sonic-net/sonic-host-services/pull/542)). Without a HW session, BFD packets to the DUT test address hit the ip2me drop rules, and the FRR session stays Down even with an active peer. | TC-6.1 |
| N7 | `bfd_state_set_handler` removes a next hop only when `state` is `Down`. When the peer signals AdminDown, `BfdOrch` reports `Admin_Down`, and the next hop stays installed. RFC 5882 section 3.2 says that a client with no independent means of liveness detection, such as a static route, SHOULD assume the semantics of Down when the local or remote session state changes to AdminDown. Issue: [sonic-net/sonic-buildimage#31419](https://github.com/sonic-net/sonic-buildimage/issues/31419). | TC-1.9 |
| N8 | On the hardware path, `BfdOrch::create_bfd_session` reports a new session Down, and `NeighOrch::updateNextHop` sets `NHFLAGS_IFDOWN` on every next hop with the peer address. `BfdOrch::remove_bfd_session` does not clear it. After a session is removed, its next hop stays out of every ECMP group (also the BGP ones), and a route whose next hops are all marked is not programmed in ASIC_DB until the interface goes oper down and up. Issue: [sonic-net/sonic-buildimage#31853](https://github.com/sonic-net/sonic-buildimage/issues/31853). | TC-2.2, TC-2.3 |

## Preconditions

The module checks these conditions and skips when one is not met:

1. Default mode: `DEVICE_METADATA|localhost.frr_mgmt_framework_config` is not `true`, and `docker_routing_config_mode` is `separated` (the minigraph default).
2. `docker exec bgp supervisorctl status staticroutebfd` shows `RUNNING`.
3. BFD path. After the module setup has added the test addresses, the setup writes a probe session `APPL_DB BFD_SESSION_TABLE:default:default:<A>` with `local_addr` set to the intf1 test address, checks which table receives it within 10 seconds, and deletes it:
   - `STATE_DB BFD_SESSION_TABLE|default|default|<A>`: HW path. Sections 1 to 5 run, and TC-6.1 is skipped.
   - `STATE_DB BFD_SOFTWARE_SESSION_TABLE|default|default|<A>`: software path. Only TC-6.1 runs.
4. For the HW path test cases: `SYSTEM_DEFAULTS|software_bfd|status` is not `enabled`. With `software_bfd` enabled, bgpcfgd starts `BfdMgr` (`bgpcfgd/main.py` L134-L136), and [sonic-net/sonic-swss#4511](https://github.com/sonic-net/sonic-swss/pull/4511) (open) makes `software_bfd` force the software path.
5. The topology has at least two neighbors with one link each (see [Testbed](#testbed)).

## Testbed

### Peer and packet delivery

The tests use a PTF peer, as `tests/bfd/test_bfd.py` does. For each next hop, the test selects a neighbor VM with one link, replaces the addresses of the DUT interface toward it with a test subnet, and adds the peer address on the PTF interface of the same link.

On sonic-mgmt testbeds, `bind_ovs_ports()` in `ansible/roles/vm_set/library/vm_topology.py` sends traffic from the DUT as follows:

| Traffic from the DUT | Sent to | Source |
| -------------------- | ------- | ------ |
| BFD control, UDP 3784, IPv4 and IPv6 | VM and PTF | L1363-L1376 |
| Other IPv4 (including the test data traffic) | PTF only | L1338 |
| Other IPv6 (including the test data traffic) | VM and PTF | L1340 |
| ARP and other layer 2 | VM and PTF | L1342 |

Traffic from the PTF goes to the DUT (L1379). The VM receives the BFD packets, ARP, NS, and IPv6 data packets for the test subnet. It does not own the test addresses, and the data packets carry the PTF MAC address, so it drops them.

```
                     +-----------------------------+
                     |            DUT              |
                     |  STATIC_ROUTE 192.0.2.0/24  |
                     |   nexthop A via intf1 (BFD) |
                     |   nexthop B via intf2 (BFD) |
                     +------+---------------+------+
                      intf1 |               | intf2
               101.0.0.0/31 |               | 101.0.0.2/31
                            |               |
               +------------+---------------+------------+
               |  PTF  ethX: 101.0.0.1   ethY: 101.0.0.3 |
               |  bfdd-beacon peers A and B              |
               |  traffic sender and receiver            |
               +-----------------------------------------+
```

### Next-hop interfaces by topology

Each selected neighbor has exactly one link to the DUT, so the PTF interface of that link receives every packet that the DUT sends to the neighbor. If the DUT port is a PortChannel member, the test uses the PortChannel, as `get_neighbors()` in `tests/bfd/test_bfd.py` does. That helper selects only neighbors whose name contains `T0` (`get_t0_intfs()`), which finds no neighbor on `t0`. The new test passes the neighbor role: `T1` on `t0`, and `T0` on `t1` and `t1-lag`. It also checks that each selected neighbor has one link.

| Topology | Neighbors used | Links per neighbor (`ansible/vars/topo_<topo>.yml`) |
| -------- | -------------- | ---------------------------------------------------- |
| `t0`, `t0-vpp` | T1 VMs | 1 (4 VMs) |
| `t1`, `t1-vpp` | T0 VMs | 1 (16 VMs) |
| `t1-lag` | T0 VMs | 1 (16 VMs). The T2 VMs have 2 links and are not used |

TC-4.2 also uses a `Vlan1000` member port on `t0`. These ports connect only to the PTF.

### Addresses

The test uses the address patterns of `tests/bfd/test_bfd.py`:

| Next hop | DUT address | PTF peer address |
| -------- | ----------- | ---------------- |
| A, IPv4 | `101.0.0.0/31` on intf1 | `101.0.0.1` |
| B, IPv4 | `101.0.0.2/31` on intf2 | `101.0.0.3` |
| A, IPv6 | `2000:2000::0/127` on intf1 | `2000:2000::1` |
| B, IPv6 | `2000:2000::2/127` on intf2 | `2000:2000::3` |

The static route prefixes are `192.0.2.0/24` and `198.51.100.0/24` (IPv4), and `2001:db8:2::/64` and `2001:db8:3::/64` (IPv6). They are documentation prefixes and are not announced by the topology.

Each next-hop interface must have exactly one IPv4 and one IPv6 address during the test. The HLD does not support more than one address of the same family, and `staticroutebfd` keeps only the last address that it reads. So the setup removes the BGP addresses of the selected interfaces, and does not add a second address.

### Timers by peer type

The DUT side of every session uses 50 ms x 3, and this cannot be changed. The PTF peer runs in a container on the test server, so it can miss 50 ms deadlines for reasons outside the DUT. With its defaults (`Session::InitialParams` in OpenBFDD: multiplier 3, required minimum receive interval 1 s), the DUT would send at 1 s, and the DUT DetectTime would be 3 seconds.

The test sets each PTF session to 300 ms x 3 after it connects:

```
bfdd-control session local <peer> remote <dut_addr> set mintx 300 ms
bfdd-control session local <peer> remote <dut_addr> set minrx 300 ms
bfdd-control session local <peer> remote <dut_addr> set multi 3
```

`bfdd-control` takes the value and the unit as separate arguments (`parseTimeValue()` in OpenBFDD `CommandProcessor.cpp`). Then both sides send every 300 ms, and the DetectTime is 900 ms on both sides.

The test checks the timers in two places:

- `STATE_DB BFD_SESSION_TABLE` shows the values configured on the DUT (`tx_interval` `50`, `rx_interval` `50`, `multiplier` `3`). `BfdOrch` writes the configured values, not the negotiated ones.
- `bfdd-control status local <peer> remote <dut_addr> level 4` shows the timers that the PTF uses and receives (OpenBFDD `handle_Status`). After the session is Up, the test checks that the PTF sends and requires 300 ms with multiplier 3, and that the DUT advertises 50 ms. The test computes the DUT DetectTime from these values (3 x max(50 ms, 300 ms) = 900 ms), records it, and fails the setup if it is not 900 ms.

Allowed unexpected flaps: 0 per test case. orchagent logs `BFD session state for <key> changed from <old> to <new>` at NOTICE level for every state notification (`BfdOrch::doTask(NotificationConsumer&)`). The test puts a marker in syslog at the start and at the end of each test case, and counts these messages between the markers. A change to `Down` that the test case did not cause fails the test case. This catches flaps of any length, which polling `STATE_DB` would not.

A peer that can keep 50 ms x 3 (for example a second SONiC DUT or a hardware traffic generator) is needed to test the 150 ms DetectTime. See [Open Questions](#open-questions-for-reviewers).

### Platforms and BFD path

| Platform | BFD path | Test cases |
| -------- | -------- | ---------- |
| Platforms on which `tests/bfd/test_bfd.py` runs (Nvidia SN4280, SN4600C, SN4700, SN5600, Cisco 8101, 8102, per its conditional marks) | HW | All except TC-6.1 |
| KVM VPP (`t0-vpp`, `t1-vpp`) | HW, emulated by VPP (sonic-sairedis `vslib/vpp/SwitchVppBfd.cpp`) | All except TC-6.1. See [Open Questions](#open-questions-for-reviewers) |
| KVM `vs` | HW, not emulated. `saivs` reports `SAI_BFD_SESSION_OFFLOAD_TYPE_FULL` unless `SAI_VS_BFD_OFFLOAD_SUPPORTED` is `false` (`vslib/SwitchStateBase.cpp`), but only the VPP switch emulates BFD. `tests/bfd/test_bfd.py` is skipped for `asic_type == vs` | Only the parts that do not need an Up session. See the KVM `vs` column of the [Topology Applicability Matrix](#topology-applicability-matrix) |
| Platforms without BFD offload (for example a Broadcom TH5 device on 202511, which logs `BFD offload type not implemented`) | Software | TC-6.1 only |

The path is detected as described in [Preconditions](#preconditions), not from the platform name.

## Setup Configuration

### Fixtures and order

Three fixtures are used. `static_route_bfd_restore` is requested first, so pytest tears it down last.

1. `static_route_bfd_restore` (module):
   - Copies `/etc/sonic/config_db.json` to `/etc/sonic/config_db.json.static_route_bfd.bak`.
   - On teardown, in a `finally` block: copies the backup back to `/etc/sonic/config_db.json` (TC-5.4 runs `config save`), removes the backup, and runs `config_reload(duthost, safe_reload=True, wait_for_bgp=True)`.
2. `static_route_bfd_setup` (module):
   - Selects intf1 and intf2 as described in [Testbed](#testbed).
   - Records and removes every IPv4 and IPv6 address of intf1 and intf2 (`config interface ip remove`). The BGP sessions to these two neighbors go down for the duration of the module.
   - Adds the test addresses (`config interface ip add`).
   - On the PTF: adds the peer addresses to the PTF interfaces of the two links.
   - Pings each peer address from the DUT, and for IPv6 waits until the neighbor is `REACHABLE`, as `test_bfd.py` does (L429, `wait_until(30, 5, ...)`).
   - On teardown: removes the peer addresses from the PTF. The DUT addresses are restored by `static_route_bfd_restore`.
3. `static_route_bfd_case` (function), used by every test case. In a `finally` block, also when the test case fails or is `xfail`, it:
   - stops `bfdd-beacon` with `bfdd-control stop`, as each test in `test_bfd.py` does. OpenBFDD keeps a session after the DUT side is deleted, so a running beacon would bring a new DUT session up at once;
   - deletes the `STATIC_ROUTE` entries that the test case added, and waits until their sessions are gone from `APPL_DB` and `STATE_DB` (limit 10 seconds);
   - undoes the temporary changes that the test case recorded: interface addresses removed or added (TC-4.1, TC-4.2, TC-4.3), sub-interfaces (TC-4.3), VRF bindings (TC-1.7), interface shutdowns (TC-3.2), extra PTF addresses (TC-4.2, TC-4.3), and the TC-6.1 settings;
   - checks that intf1 and intf2 have exactly the module test addresses again.

Each test case starts `bfdd-beacon`, and starts only the PTF sessions that it needs, at the step that says so.

TC-5.4 runs last in the module.

### PTF peer control

| Action | Command |
| ------ | ------- |
| Start a session | `bfdd-control connect local <peer> remote <dut_addr>`, then the three `set` commands of [Timers by peer type](#timers-by-peer-type) |
| Stop sending (silent failure), and start again | `bfdd-control session local <peer> remote <dut_addr> suspend`, then `resume` (OpenBFDD `Session::SetSuspend`). The DUT session goes to `Down` after DetectTime. The test cases use this to withdraw a next hop |
| Remote AdminDown, and back to Up | `bfdd-control session local <peer> remote <dut_addr> state admin`, then `state up` (as `update_bfd_session_state()` in `test_bfd.py`). The DUT session goes to `Admin_Down`, which `staticroutebfd` does not act on. Used only in TC-1.9 |
| Read the state and timers | `bfdd-control status local <peer> remote <dut_addr> level 4` |

### Static route configuration

`config route add` has no `bfd` option. The tests write `STATIC_ROUTE` directly with `sonic-db-cli`, or with GCU (`config apply-patch`) where the test case checks YANG validation. Routes in the default VRF use the `<prefix>` key shape, because only that shape has the `bfd` leaf in YANG (N2). `staticroutebfd` treats a key without a VRF as the default VRF (`static_route_split_key`), so the `APPL_DB` keys are `default:<prefix>`:

```
sonic-db-cli CONFIG_DB hmset 'STATIC_ROUTE|192.0.2.0/24' \
    nexthop '101.0.0.1,101.0.0.3' ifname '<intf1>,<intf2>' bfd 'true'

sonic-db-cli CONFIG_DB hmset 'STATIC_ROUTE|2001:db8:2::/64' \
    nexthop '2000:2000::1,2000:2000::3' ifname '<intf1>,<intf2>' bfd 'true'
```

### Data plane check

The PTF sends UDP packets to addresses in the static prefix, with source port varied over 1000 values, at 100 packets per second. It counts the packets received on the PTF interfaces of intf1 and intf2.

The testbed announces a default route to the DUT through the other neighbors (`ansible/library/announce_routes.py`), and OVS sends all IPv4 traffic from the DUT to the PTF. So traffic to a prefix that is not installed follows the default route and arrives on another PTF interface. The checks use only the PTF interfaces of the static next hops:

- "Installed with next hops X": every packet is received on the PTF interfaces of X. With two equal-cost next hops, each one receives at least 10% of the packets (a choice of this plan).
- "Not installed": no packet is received on the PTF interfaces of intf1 or intf2. The packets follow the default route.
- "No packet lost": during a continuous send, the number of packets received on the PTF interfaces of the expected next hops equals the number sent.

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| BFD sessions written by `staticroutebfd` | `sonic-db-cli APPL_DB keys 'BFD_SESSION_TABLE:*'`, `sonic-db-cli APPL_DB hgetall 'BFD_SESSION_TABLE:default:default:<peer>'` |
| HW session state | `show bfd summary`, `show bfd peer <peer>`, `sonic-db-cli STATE_DB hgetall 'BFD_SESSION_TABLE\|default\|default\|<peer>'` |
| Software sessions | `sonic-db-cli STATE_DB keys 'BFD_SOFTWARE_SESSION_TABLE\|*'`, `docker exec bgp vtysh -c 'show bfd peers'` |
| Route written by `staticroutebfd` | `sonic-db-cli APPL_DB hgetall 'STATIC_ROUTE:default:192.0.2.0/24'` |
| Route in FRR | `show ip route 192.0.2.0/24`, `show ipv6 route 2001:db8:2::/64`, `docker exec bgp vtysh -c 'show running-config'` |
| Route in the ASIC | `sonic-db-cli ASIC_DB keys 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*192.0.2.0/24*'` and the next hop or next-hop group members |
| Process state and logs | `docker exec bgp supervisorctl status staticroutebfd`, `grep staticroutebfd /var/log/syslog` |

## Test Cases

### Common checks

Unless a test case says otherwise:

- Each test case runs for IPv4 and IPv6.
- Each wait for a session to come up uses a limit of 120 seconds, the limit that `test_bfd.py` uses for the PTF peer (L479, L537).
- Each wait for a route change after a session state change uses a limit of 10 seconds (a choice of this plan). This covers `staticroutebfd`, bgpcfgd, FRR, and orchagent.
- Each check of a route includes:
  - **APPL_DB:** `STATIC_ROUTE:<vrf>:<prefix>` has the expected `nexthop`, `ifname`, and `nexthop-vrf` lists in the configured order, and `expiry` `false`. The `bfd` field is absent, except after a runtime change from `false` to `true` (TC-2.1, TC-2.2): `handle_bfd_change()` writes `bfd` `false`, and the later updates use `Table::set()` (HSET), which keeps that field until the entry is deleted. In the hold state, before the first session is Up, the entry is written from the CONFIG_DB fields before `nexthop-vrf` is filled in, so it has no `nexthop-vrf` field when CONFIG_DB has none. Or the entry is absent.
  - **FRR:** `show ip route` (or `show ipv6 route`) shows the route as static with the expected next hops, or does not show it.
  - **ASIC_DB:** the route entry points to the expected next hop or next-hop group, or is absent.
  - **Data plane:** as described in [Data plane check](#data-plane-check).

"Expected next hops" are the next hops whose session is `Up` in `STATE_DB`.

### 1. Basic Operation

#### TC-1.1 Session creation and route installation

- **Objective:** Check the session fields and the route for one next hop.
- **Steps:**
  1. Start the PTF session for next hop A.
  2. Add a static route for `192.0.2.0/24` with next hop A through intf1 and `bfd` set to `true`.
- **Expected:**
  - `APPL_DB BFD_SESSION_TABLE:default:default:<A>` has `multihop` `false`, `rx_interval` `50`, `tx_interval` `50`, `multiplier` `3`, `local_addr` set to the intf1 test address of the same family, and no `type` field.
  - `STATE_DB BFD_SESSION_TABLE|default|default|<A>` has `state` `Up`, `type` `async_active`, and the same timers. `show bfd summary` lists the session as Up.
  - The route is installed with next hop A.

#### TC-1.2 Route is not installed before the session is Up

- **Objective:** Check that a new route with BFD waits for the session.
- **Steps:**
  1. Do not start the PTF session. Add the static route of TC-1.1.
  2. Wait 10 seconds.
  3. Start the PTF session.
- **Expected:**
  - After step 2: the session is in `APPL_DB`, and `STATE_DB` has `state` `Down`. The route is not in `APPL_DB STATIC_ROUTE`, FRR, or ASIC_DB, and no packet is received on the PTF interface of intf1.
  - After step 3: the session comes up, and the route is installed with next hop A.

#### TC-1.3 ECMP and partial failure

- **Objective:** Check that only Up next hops are installed.
- **Steps:**
  1. Start the PTF sessions for A and B. Add a route with next hops A (intf1) and B (intf2), no `distance`, and `bfd` set to `true`.
  2. Suspend the PTF session for B.
  3. Resume the PTF session for B.
  4. Suspend both PTF sessions.
  5. Resume both PTF sessions.
- **Expected:**
  - Step 1: the route has next hops A and B as an ECMP group.
  - Step 2: the session for B is `Down` within 1.9 seconds (see TC-3.1). The route has only next hop A. `APPL_DB` has `nexthop` `<A>` and `ifname` `<intf1>`. All packets leave on intf1.
  - Step 3: the route has next hops A and B again.
  - Step 4: the `APPL_DB` entry is deleted. The route is removed from FRR and ASIC_DB, and no packet is received on the PTF interfaces of intf1 or intf2.
  - Step 5: the route is installed with next hops A and B.

#### TC-1.4 Session shared by several routes

- **Objective:** Check that one session serves every route that uses the same next hop.
- **Steps:**
  1. Start the PTF session for A. Add routes `192.0.2.0/24` and `198.51.100.0/24`, each with next hop A through intf1 and `bfd` set to `true`.
  2. Suspend the PTF session for A, then resume it.
  3. Delete `192.0.2.0/24` while sending traffic to `198.51.100.0/24`.
  4. Delete `198.51.100.0/24`.
- **Expected:**
  - Step 1: `APPL_DB` has one session for A, and both routes are installed.
  - Step 2: both routes are removed, then both are installed again.
  - Step 3: the session for A stays Up, with the same `local_discriminator`. `198.51.100.0/24` stays installed, and no packet is lost.
  - Step 4: the session for A is removed from `APPL_DB` and `STATE_DB`.

#### TC-1.5 Next-hop list update

- **Objective:** Check that a change of the next-hop list adds and removes sessions.
- **Steps:**
  1. Start the PTF sessions for A and B. Add a route with next hop A and `bfd` set to `true`.
  2. Update the route to next hops A and B.
  3. Update the route to next hop B only.
- **Expected:**
  - Step 2: a session for B is created. When it is Up, the route has next hops A and B. The session for A keeps its `local_discriminator`.
  - Step 3: the session for A is removed from `APPL_DB` and `STATE_DB`, and the route has only next hop B.

#### TC-1.6 Route deletion

- **Objective:** Check that deleting the route removes the route and its sessions.
- **Steps:**
  1. Install a route with next hops A and B as in TC-1.3 step 1.
  2. Delete the `STATIC_ROUTE` entry.
- **Expected:** The route is removed from `APPL_DB`, FRR, and ASIC_DB. Both sessions are removed from `APPL_DB` and `STATE_DB`. No packet is received on the PTF interfaces of intf1 or intf2.

#### TC-1.7 Non-default VRF

- **Objective:** Check a static route with BFD in a VRF.
- **Steps:**
  1. Create `Vrf1` and bind intf1 to it (`config interface vrf bind`). The bind removes the addresses of intf1 (sonic-utilities `config/main.py`, `bind`), so add the test addresses again.
  2. Start the PTF session for A. Write `STATIC_ROUTE|Vrf1|192.0.2.0/24` with next hop A, `ifname` intf1, and `bfd` set to `true` through `sonic-db-cli`. GCU cannot be used, because the `<vrf>|<prefix>` key shape has no `bfd` leaf in YANG (N2).
  3. Suspend the PTF session, then resume it.
  4. Delete the route, unbind intf1, delete `Vrf1`, and add the test addresses again.
- **Expected:**
  - The session key is `BFD_SESSION_TABLE:Vrf1:default:<A>`, and the state key is `BFD_SESSION_TABLE|Vrf1|default|<A>`.
  - The route is installed in `Vrf1` (`show ip route vrf Vrf1`), and is not in the default VRF.
  - Step 3: the route is removed from `Vrf1`, then installed again.
- **Note:** `BfdOrch` sets `SAI_BFD_SESSION_ATTR_VIRTUAL_ROUTER` from the VRF in the key. The data plane check sends the traffic on a PTF interface whose DUT port is in `Vrf1`, or is skipped when there is none.

#### TC-1.8 Per-next-hop fields with a backup next hop

- **Objective:** Check that `distance` stays aligned with `nexthop` when next hops are removed.
- **Steps:**
  1. Start the PTF sessions for A and B. Add a route with next hops A (intf1) and B (intf2), `distance` `10,20`, and `bfd` set to `true`.
  2. Suspend the PTF session for A.
  3. Resume the PTF session for A.
- **Expected:**
  - Step 1: `APPL_DB` has `nexthop` `<A>,<B>` and `distance` `10,20`. FRR has both routes, and the active route is the one through A (distance 10). All packets leave on intf1.
  - Step 2: `APPL_DB` has `nexthop` `<B>`, `ifname` `<intf2>`, and `distance` `20`. The route through B is active, and all packets leave on intf2.
  - Step 3: as step 1.

#### TC-1.9 Remote AdminDown

- **Objective:** Check how `staticroutebfd` handles a peer that signals AdminDown.
- **Steps:**
  1. Install a route with next hops A and B as in TC-1.3 step 1, and start the continuous send.
  2. Set the PTF session for B to AdminDown (`state admin`).
  3. Set the PTF session for B back to Up (`state up`).
- **Expected (RFC 5882 section 3.2):**
  - Step 2: `STATE_DB` shows the session for B as `Admin_Down`, and next hop B is removed as for `Down`. All packets leave on intf1.
  - Step 3: the session is `Up` again, and the route has next hops A and B.
- **Current master:** In step 2, the route keeps next hops A and B in `APPL_DB`, FRR, and ASIC_DB, and the packets hashed to B still reach the PTF interface of intf2 (N7). Marked `xfail` until N7 is fixed.

### 2. Runtime Change of the bfd Field

#### TC-2.1 From false to true with the peers Up

- **Objective:** Check that traffic is not interrupted when BFD is enabled on an installed route.
- **Steps:**
  1. Add a route with next hops A and B and `bfd` set to `false`. Check that there is no `APPL_DB STATIC_ROUTE` entry for it.
  2. Start the PTF sessions for A and B, and start the continuous send.
  3. Set `bfd` to `true`.
- **Expected:**
  - Sessions for A and B are created and come up.
  - When the first session comes up, the route leaves the hold state and can have only that next hop for a short time, until the second session comes up (`bfd_state_set_handler`).
  - After both sessions are Up, `APPL_DB STATIC_ROUTE:default:<prefix>` has next hops A and B and `expiry` `false`, and FRR and ASIC_DB have next hops A and B.
  - The route is present in FRR and ASIC_DB with at least one of A and B at every check, and no packet is lost.

#### TC-2.2 From false to true with the peers Down (hold state)

- **Objective:** Check the hold state.
- **Steps:**
  1. Add a route with next hops A and B and `bfd` set to `false`. Do not start the PTF sessions. Start the continuous send.
  2. Set `bfd` to `true`, and wait 10 seconds.
  3. Start the PTF session for A only.
- **Expected:**
  - Step 2: the sessions are created, and `STATE_DB` has `state` `Down`. The route keeps next hops A and B in `APPL_DB`, FRR, and ASIC_DB (hold state), and no packet is lost.
  - Step 3: when the session for A comes up, the route leaves the hold state and has only next hop A.
- **Current master (hardware path):** if a session for A or B was removed earlier, the route of step 1 is in FRR and `APPL_DB ROUTE_TABLE` but not in ASIC_DB (N8). The test marks this `xfail`, and flaps the next-hop interfaces at the end of the module to clear the mark.

#### TC-2.3 From true to false

- **Objective:** Check that disabling BFD keeps the route.
- **Steps:**
  1. Install a route with next hops A and B as in TC-1.3 step 1. Suspend the PTF session for B, and wait until the route has only next hop A. Start the continuous send.
  2. Set `bfd` to `false`.
- **Expected:**
  - The sessions for A and B are removed from `APPL_DB` and `STATE_DB`.
  - The `APPL_DB STATIC_ROUTE` entry is deleted.
  - StaticRouteMgr (CONFIG_DB) installs the route with next hops A and B. The route is never removed from FRR or ASIC_DB during the change, and no packet is lost.
- **Current master (hardware path):** the sessions are removed, but their next hops stay marked down, so the route is in FRR and `APPL_DB ROUTE_TABLE` but not in ASIC_DB (N8). The test marks this `xfail`.

### 3. Failure Detection

#### TC-3.1 Peer stops sending BFD packets

- **Objective:** Measure the time from a silent peer failure to the next-hop removal.
- **Steps:**
  1. Install a route with next hops A and B, and start the continuous send.
  2. Suspend the PTF session for B (`suspend`).
  3. Resume it (`resume`).
- **Expected:**
  - Step 2: `STATE_DB` shows the session for B as `Down` within 1.9 seconds (DetectTime of 900 ms, plus 1 second, a choice of this plan). Next hop B is removed, and traffic moves to A. The traffic loss (packets not received, divided by the send rate) is less than 2 seconds (see [Open Questions](#open-questions-for-reviewers)).
  - Step 3: the session comes up, and the route has next hops A and B again.

#### TC-3.2 Next-hop interface down

- **Objective:** Check that a link failure removes the next hop.
- **Steps:**
  1. Install a route with next hops A and B, and start the continuous send.
  2. Shut down intf2 on the DUT (`config interface shutdown`).
  3. Start up intf2.
- **Expected:**
  - Step 2: the session for B is `Down` within 1.9 seconds, and the route has only next hop A. The traffic loss is less than 2 seconds.
  - Step 3: the session comes up, and the route has next hops A and B again.
- **Note:** The session key uses `default` as the interface, so the ASIC sends the BFD packets by the route to the peer. The peer address is reachable only through intf2 in this setup. [sonic-net/sonic-buildimage#22565](https://github.com/sonic-net/sonic-buildimage/pull/22565) binds the session to intf2.

### 4. Interface Types and Configuration Edge Cases

#### TC-4.1 Interface address added after the route

- **Objective:** Check the pending session path.
- **Steps:**
  1. Remove the test addresses from intf1.
  2. Start the PTF session for A. Add a route with next hop A through intf1 and `bfd` set to `true`.
  3. Add the test addresses to intf1 again.
- **Expected:**
  - Step 2: `APPL_DB` has no session for A. Syslog has `bfd_pending: cannot find ip for interface: <intf1>, postpone bfd session creation`. The route is not installed.
  - Step 3: the session is created with `local_addr` set to the new address, comes up, and the route is installed.

#### TC-4.2 Next hop on a VLAN interface (t0)

- **Objective:** Check static route BFD toward a host on `Vlan1000`.
- **Steps:**
  1. On the PTF interface of a `Vlan1000` member port, add a free address of the `Vlan1000` subnet. Start a PTF session toward the `Vlan1000` address of the DUT.
  2. Add a route with that next hop, `ifname` `Vlan1000`, and `bfd` set to `true`.
- **Expected (HLD):** A session is created with `local_addr` set to the `Vlan1000` address, and the route is installed when the session is Up.
- **Current master:** No session is created, and the route is not installed (N1). Marked `xfail` until N1 is fixed.

#### TC-4.3 Next hop on a sub-interface

- **Objective:** Check how `staticroutebfd` handles a sub-interface next hop.
- **Steps:**
  1. Create the sub-interface `<intf1>.10` and add `101.0.0.4/31` and `2000:2000::4/127` to it. These subnets do not overlap the test addresses of intf1, which orchagent would reject (`IntfsOrch`). Check that the addresses are in `STATE_DB INTERFACE_TABLE`.
  2. Add a route with next hop `101.0.0.5` (or `2000:2000::5`), `ifname` `<intf1>.10`, and `bfd` set to `true`.
- **Expected (HLD):** A session is created with `local_addr` set to the sub-interface address.
- **Current master:** No session is created (N1). Marked `xfail` until N1 is fixed. This test case checks only the control plane, so it needs no tagged PTF interface. `static_route_bfd_case` removes the sub-interface.

#### TC-4.4 bfd without ifname

- **Objective:** Check how a route with `bfd` set to `true` and no `ifname` is handled.
- **Steps:**
  1. Apply `STATIC_ROUTE|192.0.2.0/24` with a next hop, `bfd` `true`, and no `ifname`, through GCU.
  2. Apply `STATIC_ROUTE|default|192.0.2.0/24` with the same fields through GCU.
  3. Write `STATIC_ROUTE|default|192.0.2.0/24` with the same fields through `sonic-db-cli`.
- **Expected:**
  - Step 1: GCU rejects the patch, and the error includes `bfd requires ifname: staticroutebfd identifies each session by its interface.`
  - Step 2: GCU rejects the patch, because `STATIC_ROUTE_LIST` has no `bfd` leaf (N2).
  - Step 3: no session is created, syslog has the warning of N2, and the route is not installed. `staticroutebfd` keeps running.
- **Note:** If the YANG model adds the `bfd` leaf and the same `must` to `STATIC_ROUTE_LIST`, step 2 is rejected by the `must` instead.

#### TC-4.5 Blackhole route with bfd

- **Objective:** Check that a blackhole route with `bfd` set to `true` does not affect other routes.
- **Steps:**
  1. Write `STATIC_ROUTE|192.0.2.0/24` with `nexthop` `0.0.0.0`, `ifname` `null`, `blackhole` `true`, and `bfd` `true` through `sonic-db-cli`. This is a check of the daemons, not of YANG validation.
  2. Add `198.51.100.0/24` with next hop A through intf1 and `bfd` `true`.
- **Expected:**
  - `staticroutebfd` logs `Blackholing static route encountered, skipping it`, and keeps running ([sonic-net/sonic-buildimage#22344](https://github.com/sonic-net/sonic-buildimage/issues/22344) was a crash on this input).
  - `192.0.2.0/24` is not installed (N3).
  - `198.51.100.0/24` is installed with next hop A. On KVM `vs`, this step is skipped.

#### TC-4.6 Next hop on a PortChannel

- **Objective:** Check the `PORTCHANNEL_INTERFACE` path.
- **Applicability:** `t0`, `t0-vpp`, where the links to the T1 VMs are PortChannels.
- **Steps:** As TC-1.3, with intf1 and intf2 being PortChannels.
- **Expected:** As TC-1.3, and `local_addr` is the PortChannel test address.

### 5. Resiliency

#### TC-5.1 staticroutebfd restart

- **Objective:** Check HLD requirement 4.
- **Steps:**
  1. Install a route with next hops A and B. Suspend the PTF session for B, and wait until the route has only next hop A. Start the continuous send.
  2. Record the `local_discriminator` of each session in `STATE_DB`.
  3. Restart `staticroutebfd` (`docker exec bgp supervisorctl restart staticroutebfd`), and wait until it is `RUNNING`.
  4. Resume the PTF session for B.
- **Expected:**
  - Step 3: the sessions keep their `local_discriminator`. The route keeps only next hop A in `APPL_DB`, FRR, and ASIC_DB, and no packet is lost.
  - Step 4: the restarted process handles the Up event, and the route has next hops A and B.
  - Syslog has no `staticroutebfd` exception (see [sonic-net/sonic-buildimage#22725](https://github.com/sonic-net/sonic-buildimage/issues/22725)).

#### TC-5.2 bgp service restart (long-running)

- **Objective:** Check recovery after `systemctl restart bgp`.
- **Steps:** Install a route with next hops A and B, then run `systemctl restart bgp`.
- **Expected:** Within 120 seconds after the `bgp` service is active (a choice of this plan), `staticroutebfd` is `RUNNING`, both sessions are Up, and the route has next hops A and B. The test records the time.

#### TC-5.3 swss service restart (long-running)

- **Objective:** Check that the sessions and the route come back after `systemctl restart swss`.
- **Steps:** Install a route with next hops A and B, then run `systemctl restart swss`. This also restarts `bgp`. Wait for `wait_critical_processes(duthost)`.
- **Expected:** Within 120 seconds after the critical processes are up, both sessions are in `STATE_DB` and Up, and the route has next hops A and B. This also covers the start-order case of `_resync_bfd_sessions`.

#### TC-5.4 Config reload (long-running)

- **Objective:** Check that a saved static route with BFD is restored.
- **Steps:**
  1. Install a route with next hops A and B. Run `config save -y`. The saved configuration includes the test addresses.
  2. Run `config_reload(duthost, safe_reload=True)`.
- **Expected:** Within 120 seconds after the reload, both sessions are Up and the route has next hops A and B.
- **Note:** This test case runs last. `static_route_bfd_restore` restores the backup of `config_db.json`.

### 6. Software BFD Path

#### TC-6.1 Static route BFD on a platform without BFD offload

- **Objective:** Record the behavior on the software path.
- **Applicability:** The software path, as detected in [Preconditions](#preconditions).
- **Setup:**
  - Set `SYSTEM_DEFAULTS|software_bfd|status` to `enabled`, and run `systemctl restart bgp`, so that bgpcfgd starts `bfdd`, `BfdMgr`, and `bfdmon`.
  - Add a BFD trap, as `trap_copp_ospf` in `tests/ospf/conftest.py` does for OSPF. The default `copp_cfg.j2` has no BFD trap, so BFD packets to the DUT otherwise reach the CPU through the `ip2me` trap. The fixture runs `config load` with `"COPP_TRAP": {"bfd": {"trap_ids": "bfd,bfdv6", "trap_group": "queue4_group1", "always_enabled": "true"}}`. coppmgr installs a trap only when `always_enabled` is `true` or a `FEATURE` with the same name is enabled, and there is no `bfd` FEATURE. orchagent maps `bfd` and `bfdv6` to `SAI_HOSTIF_TRAP_TYPE_BFD` and `SAI_HOSTIF_TRAP_TYPE_BFDV6` (`orchagent/copporch.cpp`).
  - Run `systemctl restart caclmgrd` after the test addresses are added, so that the ip2me rules are generated for the current interface addresses (`generate_block_ip2me_traffic_iptables_commands()` in `caclmgrd`). Record `iptables -S INPUT` and `ip6tables -S INPUT`.
  - The restore fixture undoes all three.
- **Steps:**
  1. Start the PTF session for A. OpenBFDD sessions are active.
  2. Add a route with next hop A through intf1 and `bfd` set to `true`, and wait 30 seconds.
- **Expected (HLD):** As TC-1.1.
- **Current master:**
  - The session is in `STATE_DB BFD_SOFTWARE_SESSION_TABLE` with no `type` field, and `show bfd peers` in FRR shows it in passive mode (N5).
  - The recorded rules have no rule that accepts UDP 3784 (N6). When a rule drops IP traffic to the intf1 test address, the FRR session stays Down, and the counter of that rule increases. With the fix for N6, the session comes up in FRR.
  - In both cases, `STATE_DB BFD_SESSION_TABLE` has no entry, `show bfd summary` is empty, and the route is not installed (N4).
  - Marked `xfail` until N4, N5, and N6 are fixed.

## Requirements Traceability

| Requirement | Source | Test cases |
| ----------- | ------ | ---------- |
| R1 Create a BFD session for each next hop | HLD functional requirement 1 | TC-1.1, TC-1.4, TC-1.5, TC-1.7, TC-4.1, TC-4.6 |
| R2 Delete a session that no route uses | HLD functional requirement 2 | TC-1.4, TC-1.5, TC-1.6, TC-2.3 |
| R3 Install, update, and remove the route by session state | HLD functional requirement 3 | TC-1.2, TC-1.3, TC-1.4, TC-1.8, TC-1.9, TC-3.1, TC-3.2 |
| R4 Recover without impact after a `staticroutebfd` restart | HLD functional requirement 4 | TC-5.1 |
| R9 Recover after a `bgp` or `swss` restart and after config reload | Choice of this plan | TC-5.2, TC-5.3, TC-5.4 |
| R5 Runtime change of the `bfd` field | HLD section "Dynamic static route bfd config change support" | TC-2.1, TC-2.2, TC-2.3 |
| R6 Local address of the same family as the next hop | HLD section "BFD session local IP address" | TC-1.1, TC-4.1, TC-4.2, TC-4.3, TC-4.6 |
| R7 Configuration validation and invalid input | `sonic-static-route.yang` | TC-1.7, TC-4.4, TC-4.5 |
| R8 Software BFD path | `BfdOrch` software path | TC-6.1 |

## Topology Applicability Matrix

| Test case | t0 | t1 | t1-lag | t0-vpp, t1-vpp | KVM `vs` |
| --------- | -- | -- | ------ | -------------- | -------- |
| TC-1.1 to TC-1.9 | Yes | Yes | Yes | Yes | No |
| TC-2.1 to TC-2.3 | Yes | Yes | Yes | Yes | No |
| TC-3.1, TC-3.2 | Yes | Yes | Yes | Yes | No |
| TC-4.1 | Yes | Yes | Yes | Yes | Steps 1 and 2 only |
| TC-4.2 | Yes | No | No | t0-vpp | `t0` only (`xfail`, control plane only) |
| TC-4.3 | Yes | Yes | Yes | Yes | Yes (`xfail`, control plane only) |
| TC-4.4 | Yes | Yes | Yes | Yes | Yes |
| TC-4.5 | Yes | Yes | Yes | Yes | Steps for the blackhole route only (the companion route needs an Up session) |
| TC-4.6 | Yes | No | No | t0-vpp | No |
| TC-5.1 to TC-5.4 | Yes | Yes | Yes | Yes | No |
| TC-6.1 | Software-path platforms only | Software-path platforms only | Software-path platforms only | No | No |

Each test case runs for IPv4 and IPv6, except TC-4.4 and TC-4.5 (IPv4 only). On IPv6-only topologies (`is_ipv6_only_topology(tbinfo)`), the IPv4 runs are skipped.

## Estimated Run Time

| Section | Estimate | Long-running |
| ------- | -------- | ------------ |
| Module setup and teardown (address changes, PTF peers, `config_reload` with `wait_for_bgp`) | 6 minutes | |
| 1. Basic Operation (9 test cases, IPv4 and IPv6) | 18 minutes | |
| 2. Runtime Change of the bfd Field | 6 minutes | |
| 3. Failure Detection | 4 minutes | |
| 4. Interface Types and Configuration Edge Cases | 6 minutes | |
| 5. Resiliency | 20 minutes | TC-5.2, TC-5.3, TC-5.4 |
| 6. Software BFD Path | 4 minutes | |
| **Total** | **About 64 minutes** | |

The long-running test cases can be deselected for PR testing with a marker.

## Automation Notes

- New file `tests/bfd/test_bfd_static_route_t0_t1.py` with `pytest.mark.topology("t0", "t1")`. The T2 tests in `tests/bfd/test_bfd_static_route.py` are not changed.
- Reuse the PTF helpers of `tests/bfd/test_bfd.py`: `add_ipaddr()`, `del_ipaddr()`, `update_bfd_session_state()`, and `check_ptf_bfd_status()`. Generalize `get_neighbors()` to take the neighbor role (`T1` on `t0`, `T0` on `t1` and `t1-lag`) instead of `get_t0_intfs()`. Move the helpers to `tests/bfd/bfd_helpers.py` instead of copying them.
- Fixture order: `static_route_bfd_restore` first, then `static_route_bfd_setup`, then the function fixture `static_route_bfd_case`, as described in [Fixtures and order](#fixtures-and-order).
- Parametrize `ip_version` with `ipv4` and `ipv6`.
- Use `wait_until` for each state change, with the limits in [Common checks](#common-checks). Fixed waits are used only for the 10-second negative checks in TC-1.2 and TC-2.2.
- The flap counter of [Timers by peer type](#timers-by-peer-type) uses syslog markers at the start and end of each test case.
- Conditional marks:
  - on `asic_type == vs`, run only the parts listed in the KVM `vs` column of the [Topology Applicability Matrix](#topology-applicability-matrix). The steps that need an Up session (TC-4.1 step 3, the companion route of TC-4.5) are separate test functions or are skipped with `pytest.skip` inside the test case, so that the control-plane steps still run;
  - `xfail` for TC-1.9 (N7), TC-4.2 and TC-4.3 (N1), and TC-6.1 (N4, N5, N6), with the issue links.
- Loganalyzer ignores: the BGP neighbor down messages for the two neighbors whose addresses are removed, the `bfd_pending` warning in TC-4.1, the N2 warning in TC-4.4, and the blackhole message in TC-4.5.

## Open Questions for Reviewers

1. **Traffic loss target for TC-3.1 and TC-3.2.** With the 300 ms x 3 PTF peer, DetectTime is 900 ms. The route change then goes through `staticroutebfd`, bgpcfgd, FRR, and orchagent. The plan uses 2 seconds. Is there a target from production use?
2. **150 ms DetectTime.** The DUT uses 50 ms x 3, which a PTF container cannot keep reliably. Should the plan add a test case that needs a peer that can keep 50 ms x 3, such as a second SONiC DUT?
3. **KVM VPP.** Is the VPP BFD emulation suitable for PR testing of this feature? [sonic-net/sonic-mgmt#29343](https://github.com/sonic-net/sonic-mgmt/pull/29343) enables the existing BFD tests on `t0-vpp`.
4. **Warm reboot.** Should static route BFD keep the route installed through a warm reboot on T0, as BGP routes do? The HLD does not cover warm reboot.
5. **N1 and N2.** Are VLAN interfaces and sub-interfaces meant to be supported? If not, should the YANG model reject `bfd` with these `ifname` values? Should `STATIC_ROUTE_LIST` get the `bfd` leaf and the `ifname` rule, so that a static route with BFD in a VRF can be validated?
6. **Remote AdminDown (TC-1.9, N7).** RFC 5882 section 3.2 says that a client with no independent liveness detection SHOULD treat AdminDown as Down, so the plan expects `staticroutebfd` to remove the next hop. Do reviewers agree, or is there a deployment reason to keep it?

## References

- [Static Route BFD HLD](https://github.com/sonic-net/SONiC/blob/master/doc/static-route/SONiC_static_route_bfd_hld.md)
- sonic-buildimage: `src/sonic-bgpcfgd/staticroutebfd/main.py`, `src/sonic-bgpcfgd/staticroutebfd/vars.py`, `src/sonic-bgpcfgd/bgpcfgd/managers_static_rt.py`, `src/sonic-bgpcfgd/bgpcfgd/managers_bfd.py`, `src/sonic-yang-models/yang-models/sonic-static-route.yang`, `dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2`
- sonic-swss: `orchagent/bfdorch.cpp`, `orchagent/copporch.cpp`
- sonic-buildimage: `files/image_config/copp/copp_cfg.j2`
- sonic-sairedis: `vslib/SwitchStateBase.cpp`, `vslib/vpp/SwitchVppBfd.cpp`
- sonic-mgmt: `tests/bfd/test_bfd.py`, `tests/bfd/test_bfd_static_route.py`, `ansible/roles/vm_set/library/vm_topology.py`
- [OpenBFDD](https://github.com/dyninc/OpenBFDD) (PTF `bfdd-beacon` and `bfdd-control`): `Session.cpp`, `CommandProcessor.cpp`
- [sonic-net/sonic-buildimage#22565](https://github.com/sonic-net/sonic-buildimage/pull/22565): bind a single-hop session to the next-hop interface (open)
- [sonic-net/sonic-buildimage#22725](https://github.com/sonic-net/sonic-buildimage/issues/22725): `staticroutebfd` exception on a Redis read error (open)
- [sonic-net/sonic-buildimage#22344](https://github.com/sonic-net/sonic-buildimage/issues/22344): `staticroutebfd` crash on a blackhole route (closed)
- [sonic-net/sonic-host-services#538](https://github.com/sonic-net/sonic-host-services/issues/538) and [sonic-net/sonic-host-services#542](https://github.com/sonic-net/sonic-host-services/pull/542): `caclmgrd` BFD rule for FRR sessions
- [sonic-net/sonic-swss#4511](https://github.com/sonic-net/sonic-swss/pull/4511): `software_bfd` forces the software path (open)
- Issues found while writing this plan: [sonic-net/sonic-buildimage#31416](https://github.com/sonic-net/sonic-buildimage/issues/31416) (N1), [sonic-net/sonic-buildimage#31417](https://github.com/sonic-net/sonic-buildimage/issues/31417) (N2, N3), [sonic-net/sonic-buildimage#31418](https://github.com/sonic-net/sonic-buildimage/issues/31418) (N4, N5), [sonic-net/sonic-buildimage#31419](https://github.com/sonic-net/sonic-buildimage/issues/31419) (N7)
- RFC 5880, RFC 5881, RFC 5882 (section 3.2)
