# Static Neighbor (CONFIG_DB NEIGH Table) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/02/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/03/2026 | Khozema Miyaji | Review updates: T0 routed port setup, PortChannel subnet, VLAN neighbor MAC and `arp_update`, N4 (invalid IP in the key), address removal on `t1`, N2 expected results, warm-reboot checks |
| 0.3 | 12/05/2026 | Khozema Miyaji | TC-6.4: explicit warm-reboot loss limit, compare neighbor `ip` and MAC instead of `ASIC_DB` keys. Automation Notes: fixture order for teardown |
| 0.4 | 12/19/2026 | Khozema Miyaji | N4: behavior on master (since [sonic-swss#4469](https://github.com/sonic-net/sonic-swss/pull/4469)) and 202511; TC-1.8 checks a later key |
| 0.5 | 12/24/2026 | Khozema Miyaji | Revision history: link the sonic-swss PR in the 0.4 row |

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
| Static neighbor | An IPv4 ARP or IPv6 ND entry configured in the CONFIG_DB `NEIGH` table instead of being learned |
| Dynamic neighbor | An ARP or ND entry learned by the kernel from the network |
| `nbrmgrd` | Neighbor manager in the `swss` container. It installs CONFIG_DB `NEIGH` entries into the kernel |
| `neighsyncd` | Syncs kernel neighbor entries to `APPL_DB:NEIGH_TABLE` |
| `NeighOrch` | orchagent module that programs neighbor entries and next hops through SAI |
| PERMANENT | Linux neighbor state (`NUD_PERMANENT`) used for static entries. It is not aged and is not overridden by received ARP or ND |
| RIF | Router interface |
| GCU | Generic Config Updater (`config apply-patch`), which validates changes against the SONiC YANG models |
| CRM | Critical Resource Monitoring |

## Introduction

### Objective

Operators configure static neighbors when they cannot depend on ARP or ND, for example:

- appliances, load balancers, and firewalls that do not answer ARP or ND, or that answer from a different MAC
- pinning the MAC of a critical next hop, so that ARP or ND spoofing cannot redirect traffic
- next hops of static routes on links where address resolution is disabled or filtered
- lab and test tools that send traffic to an address with no live host

SONiC supports static neighbors through the CONFIG_DB `NEIGH` table, which the `sonic-neigh` YANG model defines. This test plan validates that a configured static neighbor:

1. is programmed in the kernel, `APPL_DB`, and the ASIC, and is used for forwarding;
2. takes precedence over a dynamic entry and is not changed by received ARP or ND;
3. can be modified, and when deleted, is removed;
4. survives the events that an operator expects a configured entry to survive, including link flaps, process restarts, config reload, and cold, fast, and warm reboot;
5. is validated by YANG and accounted for by CRM.

## Feature Overview

### Configuration schema

The `sonic-neigh` YANG model defines the table:

```
NEIGH|<port>|<neighbor-ip>
    "neigh"  : <MAC address>          ; optional, see "Entry without MAC" below
    "family" : "IPv4" | "IPv6"        ; pattern IPv4|IPV4|IPv6|IPV6
```

- `<port>` is a union of leafrefs to `PORT`, `PORTCHANNEL`, and `VLAN`. Since July 2025 ([sonic-buildimage#23477](https://github.com/sonic-net/sonic-buildimage/pull/23477), also on 202505, 202511 and 202605), the union is the `PORTCHANNEL` and `PORT` leafrefs and a `Vlan[0-9]+` pattern. The 2026-11-19 revision ([sonic-buildimage#30923](https://github.com/sonic-net/sonic-buildimage/pull/30923)) replaces only the pattern with the `VLAN` leafref. Before it, a name such as `Vlan999` is accepted even if the VLAN does not exist.
- `<neighbor-ip>` is an `inet:ip-address`.
- `neigh` uses the `yang:mac-address` pattern `[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}`.

Example:

```json
{
    "NEIGH": {
        "Ethernet4|10.10.1.5": {
            "neigh": "02:11:22:33:44:05",
            "family": "IPv4"
        },
        "Ethernet4|fc00:10::5": {
            "neigh": "02:11:22:33:66:05",
            "family": "IPv6"
        }
    }
}
```

The configuration path has no `config` CLI command; the `show` side uses the existing `show arp` and `show ndp` commands. Entries are configured with `config load`, `config apply-patch`, `config_db.json`, or direct CONFIG_DB writes.

### Data path

```
CONFIG_DB NEIGH|<port>|<ip>
   |  nbrmgrd (swss): waits for STATE_DB INTERFACE_TABLE|<port>,
   |                  then RTM_NEWNEIGH with NLM_F_CREATE|NLM_F_REPLACE, NUD_PERMANENT
   v
Linux kernel neighbor table (PERMANENT)
   |  neighsyncd
   v
APPL_DB NEIGH_TABLE:<port>:<ip>  {neigh, family}
   |  orchagent NeighOrch
   v
ASIC_DB SAI_OBJECT_TYPE_NEIGHBOR_ENTRY + SAI_OBJECT_TYPE_NEXT_HOP, CRM ipv4/ipv6_neighbor
```

Behaviors from the `nbrmgrd` source (`cfgmgr/nbrmgr.cpp`, `cfgmgr/nbrmgrd.cpp`) that the test cases depend on:

| Behavior | Source |
| -------- | ------ |
| A `SET` with a MAC sends `RTM_NEWNEIGH` with `NLM_F_REPLACE` and `NUD_PERMANENT`, so the same request adds a new entry, replaces a dynamic entry, or changes the MAC of an existing static entry. | `NbrMgr::setNeighbor` |
| A `SET` without `neigh` sends `NUD_DELAY` with `NTF_USE`, which asks the kernel to resolve the address. The result is a dynamic entry, not a static one. | `NbrMgr::setNeighbor` |
| If `STATE_DB INTERFACE_TABLE\|<port>` does not exist, the entry stays queued and is retried every second (select timeout 1000 ms). | `doSetNeighTask`, `nbrmgrd.cpp` |
| An invalid MAC is logged as `Invalid Mac addr` and the entry is dropped. | `doSetNeighTask` |
| A `DEL` is logged as `Not yet implemented`. See [Current Implementation Notes](#current-implementation-notes). | `doSetNeighTask` |
| On warm restart, processing starts after `STATE_DB NEIGH_RESTORE_TABLE\|Flags restored` is `true`, or after 120 seconds. | `nbrmgrd.cpp` |
| A MAC change is applied with `set_neighbor_entry_attribute`, so the neighbor and next-hop objects are kept, and orchagent logs `Updated neighbor`. | `NeighOrch::addNeighbor` |
| On a VoQ chassis, a local neighbor is synced to `CHASSIS_APP_DB SYSTEM_NEIGH` and programmed on the other ASICs. | `NeighOrch::voqSyncAddNeigh` |

## Existing Coverage and Gap Analysis

| Artifact | What it covers | Static neighbor coverage |
| -------- | -------------- | ------------------------ |
| `tests/arp/test_arpall.py`, `test_arp_extended.py`, `test_tagged_arp.py`, `test_stress_arp.py` | Dynamic ARP and ND learning, GARP, and scale | None |
| `tests/arp/test_neighbor_mac.py`, `test_neighbor_mac_noptf.py` | Dynamic neighbor MAC change | None |
| `tests/arp/test_neighbor_mac_aging.py`, `test_arp_update.py`, `test_wr_arp.py` | Aging, `arp_update`, and warm reboot with dynamic neighbors | None |
| `tests/arp/test_unknown_mac.py` | Traffic to a neighbor whose MAC is not in the FDB | Uses `ip neigh replace ... nud permanent`, which bypasses CONFIG_DB and `nbrmgrd` |
| `tests/vxlan/test_vxlan_ecmp.py` and `tests/vxlan/templates/vnet_nbr.j2` | VNET routes | Writes `NEIGH` entries only as test setup |
| `tests/ecmp/test_fgnhg.py` | Fine-grained ECMP next-hop groups | Writes `NEIGH` entries on `Vlan1000` with the PTF port MACs as test setup (`setup_neighbors`). It does not check the entries themselves |
| `docs/testplan/Distributed-VoQ-Arch-test-plan.md` | VoQ chassis neighbors | `SYSTEM_NEIGH` only, not the `NEIGH` table |
| sonic-swss `tests/test_neighbor.py` (virtual switch) | Adding a `NEIGH` entry and checking `APPL_DB` and `ASIC_DB` | Removal is tested together with IP removal and admin shutdown, so `NEIGH` deletion by itself is not tested. No data plane, no reboot, no link events |
| sonic-swss `tests/mock_tests/nbrmgrd` | `NEIGH_RESOLVE_TABLE` reconciliation and failed IPv6 neighbors | None for the `NEIGH` table |

`sonic-mgmt` has no test for the CONFIG_DB `NEIGH` table, so this plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No test on hardware that a `NEIGH` entry is programmed in the kernel, `APPL_DB`, and the ASIC and is used for forwarding. |
| G2 | No coverage of static and dynamic entries for the same address: static replacing dynamic, and received ARP or ND not changing static. |
| G3 | No test of modification or deletion of a configured entry. |
| G4 | No test of static neighbors across admin shutdown, carrier loss, PortChannel events, or IP removal. |
| G5 | No test of static neighbors across `swss` restart, config reload, and cold, fast, or warm reboot. |
| G6 | No test of YANG validation for `NEIGH` through GCU. |
| G7 | No test of static neighbors as the resolved next hop of a static route toward a silent host. |
| G8 | No CRM accounting, scale, multi-ASIC, or VoQ test for static neighbors. |

## Scope

### In scope

- The CONFIG_DB `NEIGH` table, IPv4 and IPv6.
- Routed ports, PortChannels, and VLAN interfaces, and the same interface types bound to a non-default VRF.
- Configuration with `config load`, `config apply-patch`, `config_db.json` with `config reload`, and direct CONFIG_DB writes for negative tests.
- Kernel, `APPL_DB`, `ASIC_DB`, CRM, and data plane checks.
- Link events, process restarts, config reload, and cold, fast, and warm reboot.
- Multi-ASIC and VoQ chassis.

### Out of scope

- Dynamic ARP and ND learning, which `tests/arp` covers.
- `SYSTEM_NEIGH` on VoQ chassis, except as the result of a local static neighbor in TC-8.2. The VoQ test plan covers `SYSTEM_NEIGH`.
- Dual-ToR mux neighbor handling and `NEIGH_RESOLVE_TABLE`, which the dual-ToR tests cover.
- EVPN neighbors, which come from FRR, not CONFIG_DB.
- Static FDB entries, proxy ARP, and directed broadcast. These are separate features.
- A `config` CLI for static neighbors, which does not exist. See [Open Questions](#open-questions-for-reviewers).

## Current Implementation Notes

The plan describes the behavior that a configured entry should have. For four behaviors, the current implementation is different. N1 to N3 were seen on a Broadcom-based DUT running 202511 and match the `master` source. N4 was found in the source during review; its behavior differs between `202511` and `master`. The affected test cases describe both the target behavior and the current behavior, so that the automation can mark them as expected failures with a reason and remove the mark when the implementation changes.

| # | Event | Current behavior | Affected test cases | Tracking |
| - | ----- | ---------------- | ------------------- | -------- |
| N1 | Deleting a `NEIGH` key | `nbrmgrd` logs `Not yet implemented, key '<port>\|<ip>'`. The kernel, `APPL_DB`, and ASIC entries remain until they are deleted with `ip neigh del`. | TC-3.1, TC-7.1, test cleanup | `DEL_COMMAND` branch of `NbrMgr::doSetNeighTask` |
| N2 | Admin shutdown of the interface, or a change of the netdev MAC | The kernel flushes PERMANENT entries. `neighsyncd` then deletes the `APPL_DB` entry, and `NeighOrch` removes the neighbor and the next hop from the ASIC. `nbrmgrd` does not detect this and does not reinstall the entries when the interface comes up. | TC-4.1, TC-4.3 | [sonic-swss#4953](https://github.com/sonic-net/sonic-swss/pull/4953) (open) reinstalls them when the link comes up |
| N3 | Removing and adding back the interface IP | The entries are removed when the last IP is removed. They are not reinstalled when the IP is added back, although CONFIG_DB still has them. | TC-3.2 | Same mechanism as N2 |
| N4 | A `NEIGH` key with an invalid IP address, for example `NEIGH\|<intf1>\|10.10.1.300` | `NbrMgr::doSetNeighTask` builds `IpAddress ip(keys[1])` outside any `try` block. The constructor throws `std::invalid_argument` before the entry is erased from the queue. On `master`, `Consumer::drain()` catches the exception ([sonic-swss#4469](https://github.com/sonic-net/sonic-swss/pull/4469)), so `nbrmgrd` keeps running, but the key stays queued: `nbrmgrd` logs the exception again every second, and does not process the `NEIGH` keys that sort after it, for example `<intf1>\|10.10.1.6`, or a DEL of the invalid key, until it restarts. On `202511`, only `main()` catches it: `nbrmgrd` logs `Runtime error: Error converting 10.10.1.300 to IP address` and exits. `nbrmgrd` is a critical process of `swss`, and `auto_restart` is enabled for `swss` by default, so the `swss` container restarts. The key stays in CONFIG_DB, so the new `nbrmgrd` exits again. GCU rejects the key (TC-1.4), but `config load` and direct CONFIG_DB writes do not check YANG. | TC-1.8 | [sonic-swss#5238](https://github.com/sonic-net/sonic-swss/issues/5238), fix [sonic-swss#5247](https://github.com/sonic-net/sonic-swss/pull/5247) (open) |

In N1 to N3 the entry can be restored by writing the `NEIGH` entry again or by restarting `nbrmgrd`. TC-6.1 shows that a restart reinstalls every entry from CONFIG_DB. In N4 the key must be deleted from CONFIG_DB, and then `nbrmgrd` restarted (`master`) or the configuration reloaded (`202511`).

## Testbed

The test cases use the standard `sonic-mgmt` PTF testbed.

| Topology | Interfaces used |
| -------- | --------------- |
| `t0`, `t0-64`, `t0-116` and similar | VLAN interface (`Vlan1000`) with PTF hosts, two routed ports made by the test from `Vlan1000` members (see below), and a PortChannel to a T1 neighbor |
| `t1`, `t1-lag`, `t1-64-lag` and similar | Routed ports and PortChannels to the neighbor VMs, with PTF injecting on the same links |
| `t0-backend`, `t1-backend` | VLAN sub-interfaces (see Open Question Q2) |
| `t2` (VoQ chassis) | Ports on two linecards, for TC-8.2 |
| Multi-ASIC `t1` | Ports in two ASIC namespaces, for TC-8.1 |
| `t0` on KVM (`vs`) | Control plane tests only (TC-1.x, TC-2.1, TC-2.2, TC-3.x, TC-6.1, TC-6.2) |

In these topologies the PTF sniffs all traffic that the DUT sends on the test ports. On routed ports and PortChannels, static neighbors use locally administered MAC addresses (`02:xx:xx:xx:xx:xx`) so that the PTF can match them, and so that a static neighbor is never confused with a VM or PTF interface MAC unless a test needs that.

On T1, the neighbor VM is on the same DUT link as the PTF port. A static neighbor that uses an address in the /31 point-to-point subnet would replace the ARP entry of the BGP peer. So the static neighbors use free addresses in subnets that the test adds:

- **Routed ports `<intf1>` and `<intf2>`:** the `intfs_for_test` fixture picks two ports. On `t1-lag` it removes them from their PortChannels. On `t1` and `t1-lag` it adds `10.10.1.2/28` and `10.10.1.20/28`. On `t0`, `intfs_for_test` picks two `Vlan1000` members that are not in a PortChannel and adds no address, and `nbrmgrd` installs an entry only when `STATE_DB INTERFACE_TABLE|<port>` exists. So on `t0` the test module removes both ports from `Vlan1000` (`config vlan member del 1000 <port>`) and adds the same addresses. The test adds the IPv6 addresses on all topologies.
- **PortChannel `<pc1>`:** a PortChannel that does not contain `<intf1>` or `<intf2>`. The test adds `10.10.2.1/28` and `fc00:10:10:2::1/64` as additional addresses. The /31 and /126 BGP addresses are not changed. `t1` (no LAG) has no PortChannel, so the PortChannel cases are skipped there.
- **VLAN interface (`t0` only):** the static neighbor uses a free address in the `Vlan1000` subnet and the MAC of the PTF port of a `Vlan1000` member. Before the checks, the test sends one frame with this source MAC from that PTF port, so that the FDB learns it, as `tests/ecmp/test_fgnhg.py` does. A `02:xx` MAC that is not in the FDB does not carry routed traffic: the packets are dropped, or flooded on Mellanox and VPP (`tests/arp/test_unknown_mac.py`).

The module restores the configuration with `config_reload` (`config_db` source) at teardown, as `common_setup_teardown` in `tests/arp/conftest.py` does.

**`arp_update`:** `arp_update` in the `swss` container sends ARP and NS to every neighbor on a VLAN interface, PERMANENT entries included (sonic-buildimage `files/scripts/arp_update`). For the checks that the DUT sends no ARP or NS for a static address on a VLAN interface, the test stops `arp_update` (`docker exec swss supervisorctl stop arp_update`) and starts it again afterwards, as `tests/arp/test_unknown_mac.py` does. Routed ports and PortChannels do not need this.

## Setup Configuration

### Test addresses

| Item | IPv4 | IPv6 |
| ---- | ---- | ---- |
| DUT address on `<intf1>` (added by `intfs_for_test` on `t1`, by the test on `t0`) | `10.10.1.2/28` | `fc00:10:10:1::2/64` (added by the test) |
| Static neighbor 1 | `10.10.1.5`, MAC `02:11:22:33:44:05` | `fc00:10:10:1::5`, MAC `02:11:22:33:66:05` |
| Static neighbor 2 | `10.10.1.6`, MAC `02:11:22:33:44:06` | `fc00:10:10:1::6`, MAC `02:11:22:33:66:06` |
| Additional DUT address on `<pc1>` (added by the test) | `10.10.2.1/28` | `fc00:10:10:2::1/64` |
| Static neighbor on `<pc1>` | `10.10.2.5`, MAC `02:11:22:33:45:05` | `fc00:10:10:2::5`, MAC `02:11:22:33:67:05` |
| Static route via neighbor 1 (TC-5.2) | `192.168.250.0/24` | `fc00:250::/64` |
| On T0, the VLAN static neighbor | The first unused address in the `Vlan1000` subnet, with the MAC of a PTF port in `Vlan1000` | The first unused address in the `Vlan1000` IPv6 subnet, with the same MAC |

### Sample configuration

`static_neigh.json`, applied with `config load static_neigh.json -y`:

```json
{
    "NEIGH": {
        "<intf1>|10.10.1.5": {
            "neigh": "02:11:22:33:44:05",
            "family": "IPv4"
        },
        "<intf1>|fc00:10:10:1::5": {
            "neigh": "02:11:22:33:66:05",
            "family": "IPv6"
        }
    }
}
```

The same entry added with GCU, `static_neigh_patch.json`, applied with `config apply-patch static_neigh_patch.json`:

```json
[
    {
        "op": "add",
        "path": "/NEIGH/<intf1>|10.10.1.6",
        "value": {"neigh": "02:11:22:33:44:06", "family": "IPv4"}
    }
]
```

If the running config has no `NEIGH` table, the first patch must add the table itself: `"path": "/NEIGH", "value": {"<intf1>|10.10.1.6": {...}}`.

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Add or modify | `config load <file> -y`, `config apply-patch <file>`, or `sonic-db-cli CONFIG_DB HSET 'NEIGH\|<port>\|<ip>' neigh <mac> family <IPv4\|IPv6>` |
| Delete | `config apply-patch` with `"op": "remove"`, or `sonic-db-cli CONFIG_DB DEL 'NEIGH\|<port>\|<ip>'` |
| Validate only | `config apply-patch -d <file>` (dry run) |
| Kernel | `ip neigh show dev <port>`, `ip -6 neigh show dev <port>`. A static entry shows `PERMANENT`. |
| SONiC view | `show arp <ip>`, `show ndp <ip>` |
| APPL_DB | `sonic-db-cli APPL_DB HGETALL 'NEIGH_TABLE:<port>:<ip>'` |
| ASIC_DB | `sonic-db-cli ASIC_DB KEYS '*NEIGHBOR_ENTRY*<ip>*'`, then `HGETALL` for `SAI_NEIGHBOR_ENTRY_ATTR_DST_MAC_ADDRESS` |
| CRM | `crm show resources ipv4 neighbor`, `crm show resources ipv6 neighbor`, `crm config polling interval <sec>` |
| Logs | `nbrmgrd`: `Neigh entry added for '<port>\|<ip>'`, `Invalid Mac addr`. orchagent: `Created neighbor`, `Updated neighbor`, `Removed next hop` |
| Clear dynamic entries | `sonic-clear arp`, `sonic-clear ndp` |

## Test Cases

Each test case ends by deleting the `NEIGH` entries it added and the matching kernel entries (see N1), and checks that the kernel, `APPL_DB`, and `ASIC_DB` have no entries for the test addresses.

The standard checks used below are:

- **Kernel check:** `ip neigh show <ip> dev <port>` shows the configured MAC and `PERMANENT`.
- **DB check:** `APPL_DB NEIGH_TABLE:<port>:<ip>` has `neigh` equal to the configured MAC and the correct `family`. `ASIC_DB` has one `SAI_OBJECT_TYPE_NEIGHBOR_ENTRY` for the IP on the RIF of `<port>` with `SAI_NEIGHBOR_ENTRY_ATTR_DST_MAC_ADDRESS` equal to the configured MAC.
- **Removed check:** The kernel, `APPL_DB`, and `ASIC_DB` have no entry for the IP.

### 1. Configuration and Validation

#### TC-1.1 Add IPv4 and IPv6 static neighbors

- **Steps:**
  1. Record the CRM `ipv4_neighbor` and `ipv6_neighbor` used counts.
  2. Apply the sample configuration.
  3. Wait up to 10 seconds.
- **Expected:**
  - The kernel check and the DB check pass for both entries.
  - `show arp 10.10.1.5` and `show ndp fc00:10:10:1::5` show the configured MACs on `<intf1>`.
  - Syslog has `Neigh entry added for '<intf1>|10.10.1.5'` from `nbrmgrd` and `Created neighbor` from orchagent, and no errors from `nbrmgrd`, `neighsyncd`, or orchagent.
  - CRM increases by one for each family (see TC-7.1 for the polling interval).

#### TC-1.2 Interface types

- **Parametrize:** `intf_type` takes these values:
  - `routed_port`
  - `portchannel`, with the static neighbor `10.10.2.5` on `<pc1>`
  - `vlan_interface` (`t0` only), with a static neighbor in the VLAN subnet whose MAC is the MAC of a PTF port in `Vlan1000` (see [Testbed](#testbed))
  - `vrf_routed_port`, a routed port bound to a non-default VRF
- **Steps:** Run TC-1.1 on an interface of each type. For `vlan_interface`, first send one frame from the PTF port with its MAC as the source, so that the FDB learns the MAC.
- **Expected:**
  - The checks in TC-1.1 pass.
  - For `vrf_routed_port`, the kernel entry is on the port in the VRF, and the RIF of the ASIC entry belongs to the VRF's virtual router.
  - For `vlan_interface`, the ASIC entry is on the VLAN RIF, and the FDB has the neighbor MAC on the member port.

#### TC-1.3 Configuration methods

- **Parametrize:** `method` takes these values:
  - `config_load`
  - `gcu`, with `config apply-patch`
  - `config_reload`, which adds the entries to `/etc/sonic/config_db.json` and runs `config reload -y`
- **Steps:** Add the entries in TC-1.1 with each method.
- **Expected:** The checks in TC-1.1 pass for every method. For `gcu`, the command prints `Patch applied successfully`.

#### TC-1.4 YANG validation through GCU

- **Parametrize:** `invalid_entry` takes these values:
  - `unknown_port`: port `Ethernet9999`
  - `bad_mac`: `neigh` is `zz:11:22:33:44:05`
  - `bad_family`: `family` is `ipv4`
  - `bad_ip`: neighbor address `10.10.1.300`
- **Steps:**
  1. Apply a patch that adds the invalid entry with `config apply-patch`.
  2. Apply a valid patch.
- **Expected:**
  - After step 1:
    - The command fails with a `sonic_yang` `Data Loading Failed` error that names the invalid value. For example, `Invalid value "Ethernet9999" in "port" element` or `does not satisfy the constraint "IPv4|IPV4|IPv6|IPV6"`.
    - CONFIG_DB does not change.
  - After step 2, the patch succeeds.

#### TC-1.5 Invalid data written directly to CONFIG_DB

This test checks that `nbrmgrd` handles data that did not go through YANG validation.

- **Steps:**
  1. `sonic-db-cli CONFIG_DB HSET 'NEIGH|<intf1>|10.10.1.7' neigh zz:11:22:33:44:07 family IPv4`
  2. Add a valid entry for `10.10.1.5`.
  3. Delete the entry from step 1.
- **Expected:**
  - After step 1:
    - `nbrmgrd` logs `Invalid Mac addr 'zz:11:22:33:44:07' for '<intf1>|10.10.1.7'` at ERR level.
    - There is no kernel, `APPL_DB`, or ASIC entry for `10.10.1.7`.
    - `nbrmgrd` keeps running.
  - After step 2, the valid entry is programmed.
- **Note:** While the invalid entry is in CONFIG_DB, every `config apply-patch` fails because GCU validates the whole running configuration. The test deletes the entry in step 3, before any other test runs.

#### TC-1.6 Entry configured before the interface is ready

`STATE_DB INTERFACE_TABLE|<intf1>` exists while CONFIG_DB `INTERFACE|<intf1>` exists (`cfgmgr/intfmgr.cpp`). `config interface ip remove` deletes `INTERFACE|<intf1>` only after the last IPv4 and IPv6 address is removed, and only if the port is not bound to a VRF and IPv6 link-local mode is not enabled (sonic-utilities `config/main.py`). So this test removes every address of `<intf1>`. On `t1` these include the /31 and /126 BGP addresses, so the BGP session on `<intf1>` is down during the test. The `vrf_routed_port` type is not used.

- **Steps:**
  1. Record all IPv4 and IPv6 addresses of `<intf1>`, and remove them all. Check that `STATE_DB INTERFACE_TABLE|<intf1>` no longer exists.
  2. Add the static neighbor for `10.10.1.5` on `<intf1>`.
  3. Wait 10 seconds and check the kernel.
  4. Add the IP address `10.10.1.2/28` to `<intf1>`.
  5. Add back the other addresses recorded in step 1.
- **Expected:**
  - After step 3, there is no kernel entry. This is because `STATE_DB INTERFACE_TABLE|<intf1>` does not exist.
  - After step 4:
    - The kernel check and the DB check pass within 5 seconds.
    - `nbrmgrd` logs `Neigh entry added`.

#### TC-1.7 Entry without a MAC address

A `NEIGH` entry without the `neigh` field asks the kernel to resolve the address. It does not create a static entry.

- **Steps:**
  1. Add `NEIGH|<intf1>|10.10.1.8` with only `family IPv4`.
  2. Start a PTF ARP responder for `10.10.1.8` with MAC `02:11:22:33:44:08`, or capture ARP on the PTF port when no responder is used.
- **Expected:**
  - The DUT sends an ARP request for `10.10.1.8` on `<intf1>`.
  - With the responder:
    - The kernel entry is `REACHABLE` or `STALE` (not `PERMANENT`) with MAC `02:11:22:33:44:08`.
    - The DB check passes with the learned MAC.
  - Without the responder, the kernel entry becomes `INCOMPLETE` and then `FAILED`, and there is no `APPL_DB` or ASIC entry.

#### TC-1.8 Invalid IP address in a key written directly to CONFIG_DB

This test runs last in the module, because with the current behavior (N4) it restarts `swss` (`202511`) or `nbrmgrd` (`master`).

- **Steps:**
  1. Add a valid static neighbor `10.10.1.5` on `<intf1>`.
  2. `sonic-db-cli CONFIG_DB HSET 'NEIGH|<intf1>|10.10.1.300' neigh 02:11:22:33:44:30 family IPv4`
  3. Wait 30 seconds.
  4. Add a static neighbor `10.10.1.6` on `<intf1>` with `sonic-db-cli`. Its key sorts after the key from step 2.
  5. Delete the key from step 2. If `nbrmgrd` exited or `swss` restarted, run `config reload -y` with the saved configuration. Else, if `10.10.1.6` was not installed, restart `nbrmgrd`.
- **Expected (target behavior):**
  - After step 3:
    - `nbrmgrd` logs an error that names the key, and drops the entry.
    - `nbrmgrd` keeps running, and the `swss` container does not restart.
    - The entry for `10.10.1.5` is not changed.
  - After step 4, `10.10.1.6` is installed.
- **Current behavior (N4):**
  - `master`: `nbrmgrd` keeps running, but logs `Exception caught: type=invalid_argument, table=NEIGH, error=Error converting 10.10.1.300 to IP address` every second. `10.10.1.6` is not installed, and the DEL in step 5 is not processed, until `nbrmgrd` restarts.
  - `202511`: `nbrmgrd` logs `Runtime error: Error converting 10.10.1.300 to IP address` and exits, and the `swss` container restarts. It exits again after each restart while the key is in CONFIG_DB.
  - The automation marks this test case as an expected failure (`xfail`) with this reason, and step 5 restores the DUT.

### 2. Modification and Coexistence with Dynamic Entries

#### TC-2.1 Change the MAC of a static neighbor

- **Steps:**
  1. Add the static neighbor `10.10.1.5` and record the OIDs of its `NEIGHBOR_ENTRY` and `NEXT_HOP` in `ASIC_DB`.
  2. Change `neigh` to `02:11:22:33:44:55` with `config apply-patch` (`"op": "replace"` on `/NEIGH/<intf1>|10.10.1.5/neigh`).
  3. Repeat for IPv6.
- **Expected:**
  - After step 2:
    - The kernel, `APPL_DB`, and `SAI_NEIGHBOR_ENTRY_ATTR_DST_MAC_ADDRESS` show the new MAC within 5 seconds.
    - orchagent logs `Updated neighbor 02:11:22:33:44:55 on <intf1>`.
    - The `NEXT_HOP` OID does not change, and `sairedis.rec` has a set (`s|`) for the neighbor entry and no remove (`r|`).
    - CRM does not change.

#### TC-2.2 Static entry replaces a dynamic entry

- **Steps:**
  1. Make the DUT learn a dynamic entry for `10.10.1.5` with MAC `02:aa:bb:cc:dd:05`: from the PTF port of `<intf1>`, send an ARP request with sender `10.10.1.5` and MAC `02:aa:bb:cc:dd:05` for the DUT address `10.10.1.2`. For IPv6, send an NS from `fc00:10:10:1::5` with a Source Link-Layer Address option for the DUT address. Requests addressed to the DUT create an entry with the default `arp_accept` setting. Unsolicited GARP and NA do not.
  2. Check that the dynamic entry is in the kernel, `APPL_DB`, and ASIC.
  3. Add the static neighbor `10.10.1.5` with MAC `02:11:22:33:44:05`.
- **Expected:**
  - After step 2, the kernel entry is `REACHABLE` or `STALE` with `02:aa:bb:cc:dd:05`.
  - After step 3:
    - The kernel entry is `PERMANENT` with `02:11:22:33:44:05`.
    - `APPL_DB` and the ASIC have the static MAC.
    - The ASIC has exactly one neighbor entry for the address.
#### TC-2.3 Received ARP or ND does not change a static entry

- **Steps:**
  1. Add the static neighbor `10.10.1.5` with MAC `02:11:22:33:44:05`.
  2. From the PTF, send the following, each with sender address `10.10.1.5` and MAC `02:aa:bb:cc:dd:05`:
     - a GARP
     - an ARP reply
     - an ARP request
  3. For IPv6, send an unsolicited NA with the override flag set, and an NS with a Source Link-Layer Address option.
  4. Send traffic to `10.10.1.5` (see TC-5.1).
- **Expected:**
  - After steps 2 and 3, the kernel entry stays `PERMANENT` with the static MAC, and `APPL_DB` and the ASIC do not change.
  - After step 4, all packets go to `02:11:22:33:44:05`.

#### TC-2.4 Static entry is not aged or cleared

- **Steps:**
  1. Add the static neighbors in TC-1.1.
  2. Wait longer than the larger of `net.ipv4.neigh.<intf1>.base_reachable_time_ms` and the `arp_update` interval (300 seconds).
  3. Run `sonic-clear arp` and `sonic-clear ndp`.
- **Expected:**
  - After step 2:
    - The entries are still `PERMANENT` with the configured MACs.
    - The DUT has sent no ARP or NS for the static addresses (check with PTF capture).
  - After step 3:
    - The static entries remain. `sonic-clear` flushes only dynamic entries.
    - The DB check passes.

### 3. Deletion

#### TC-3.1 Delete a static neighbor

- **Parametrize:** `method` takes `gcu_remove` and `cli_del` (`sonic-db-cli CONFIG_DB DEL`).
- **Steps:**
  1. Add the static neighbors in TC-1.1 and record CRM.
  2. Delete the IPv4 and IPv6 `NEIGH` keys.
- **Expected (target behavior):**
  - The removed check passes within 5 seconds.
  - CRM decreases by one for each family.
  - Traffic to `10.10.1.5` triggers ARP resolution instead of being sent to the old MAC.
- **Current behavior (N1):**
  - `nbrmgrd` logs `Not yet implemented, key '<intf1>|10.10.1.5'`.
  - The kernel, `APPL_DB`, and ASIC entries remain.
  - The automation marks this test case as an expected failure (`xfail`) with this reason, and removes the entries with `ip neigh del` during cleanup.

#### TC-3.2 Remove and add back the interface IP

As in TC-1.6, the test removes every IPv4 and IPv6 address of `<intf1>`, including the BGP addresses on `t1`, so that `INTERFACE|<intf1>` and the RIF are removed. The static routes of TC-5.2 must not exist, because `config interface ip remove` refuses to remove the last address while a static route uses the interface.

- **Steps:**
  1. Add the static neighbor `10.10.1.5` on `<intf1>`.
  2. Record all IPv4 and IPv6 addresses of `<intf1>`, and remove them all.
  3. Add all the addresses back.
- **Expected:**
  - After step 2:
    - The removed check passes.
    - `STATE_DB INTERFACE_TABLE|<intf1>` no longer exists, and the RIF of `<intf1>` is removed from the ASIC.
    - orchagent logs no errors and no pending RIF removal.
  - After step 3, the static neighbor is reinstalled from CONFIG_DB within 5 seconds (target behavior).
- **Current behavior (N3):** Step 3 does not reinstall the entry. It is reinstalled when the `NEIGH` key is written again.

### 4. Link and Interface Events

#### TC-4.1 Admin shutdown and startup

- **Parametrize:** `intf_type` takes `routed_port`, `portchannel`, and `vlan_interface`. For `routed_port` and `portchannel`, the event is `config interface shutdown <intf>` and `config interface startup <intf>`. For `vlan_interface`, a member port shutdown does not take `Vlan1000` down while other members are up, so the event is `admin_status` `down` and then `up` in `VLAN|Vlan1000`, applied with `config apply-patch` (`"op": "add"` on `/VLAN/Vlan1000/admin_status`). `vlanmgrd` applies it with `ip link set Vlan1000 down` or `up` (`cfgmgr/vlanmgr.cpp`).
- **Steps:**
  1. Add the static neighbors in TC-1.1 on the interface.
  2. Shut down the interface.
  3. Start the interface and wait for oper up.
- **Expected:**
  - After step 2:
    - The kernel flushes the entries. `neighsyncd` deletes the `APPL_DB` entries, and `NeighOrch` removes the neighbor and next-hop objects from `ASIC_DB`.
    - Traffic to the neighbor is dropped.
  - After step 3 (target behavior):
    - The kernel check and the DB check pass within 10 seconds.
    - Traffic to the neighbor uses the static MAC.
- **Current behavior (N2):**
  - Step 3 does not reinstall the entries.
  - [sonic-swss#4953](https://github.com/sonic-net/sonic-swss/pull/4953) reinstalls them when the link comes up.
  - The automation marks the step 3 check as `xfail` with this reason.

#### TC-4.2 Carrier loss without admin shutdown

On carrier loss the kernel calls `neigh_carrier_down()`, which flushes dynamic entries and keeps PERMANENT entries. Admin shutdown calls `neigh_ifdown()`, which flushes all entries (TC-4.1).

- **Steps:**
  1. Add the static neighbors on `<intf1>`.
  2. Shut down the fanout port and wait for the DUT port to go oper down.
  3. Bring the fanout port back up.
- **Expected:**
  - After step 2:
    - The kernel entry is still `PERMANENT`.
    - The `APPL_DB` and ASIC neighbor entries remain.
    - Routes using the next hop are withdrawn or moved to other paths, as for any next hop on a down port.
  - After step 3, traffic to the neighbor uses the static MAC without any change to the configuration.

#### TC-4.3 PortChannel member and PortChannel events

- **Steps:**
  1. Add the static neighbors `10.10.2.5` and `fc00:10:10:2::5` on `<pc1>`, which has at least two members. Skip on topologies without such a PortChannel.
  2. Shut down one member, then bring it back up.
  3. Shut down all members, then bring them back up.
  4. Run `config interface shutdown` on the PortChannel, then `startup`.
- **Expected:**
  - After step 2, the entries do not change, and traffic continues on the remaining member.
  - After step 3, the entries remain, as in TC-4.2, and are used again when a member comes up.
  - After step 4, the result is the same as TC-4.1, including the current behavior N2.

### 5. Data Plane

#### TC-5.1 Forwarding to a static neighbor

- **Steps:**
  1. Add the static neighbors in TC-1.1 on `<intf1>`.
  2. From the PTF port of `<intf2>`, send 100 IPv4 packets to `10.10.1.5` and 100 IPv6 packets to `fc00:10:10:1::5`, with the DUT router MAC as destination.
- **Expected:**
  - All packets are received on the PTF port of `<intf1>`, with:
    - destination MAC equal to the static MAC
    - source MAC equal to the DUT router MAC
    - TTL or hop limit decreased by one
  - The DUT sends no ARP request or NS for the static addresses.

#### TC-5.2 Static route through a silent next hop

This is the main operational use case: the next hop of a route does not answer ARP or ND.

- **Steps:**
  1. Make sure the PTF does not answer ARP or ND for `10.10.1.5` and `fc00:10:10:1::5`.
  2. Add the static routes `192.168.250.0/24` through `10.10.1.5` and `fc00:250::/64` through `fc00:10:10:1::5`. Use `config route add` or the `STATIC_ROUTE` table.
  3. Send traffic to `192.168.250.1` and `fc00:250::1`.
  4. Add the static neighbors for `10.10.1.5` and `fc00:10:10:1::5`.
  5. Send the same traffic.
- **Expected:**
  - After step 3, the next hop is not resolved:
    - The DUT sends ARP or NS for the next hop.
    - The route is not programmed toward `<intf1>` in the ASIC, or its traffic is not forwarded to the PTF port of `<intf1>`.
  - After step 5:
    - The route is programmed in `ASIC_DB` with the next hop of the static neighbor.
    - All packets are received on the PTF port of `<intf1>` with the static destination MAC.
    - The DUT sends no more ARP or NS for the next hop.

#### TC-5.3 Traffic during a MAC change

- **Steps:**
  1. Start continuous traffic to `10.10.1.5` at 1000 pps.
  2. Change the static MAC as in TC-2.1.
  3. Stop the traffic after 10 seconds.
- **Expected:**
  - Every packet received has the old MAC or the new MAC; no packet has any other destination MAC.
  - After the change, all packets have the new MAC.
  - The loss during the change is no more than 1 second of traffic.

### 6. Persistence

#### TC-6.1 `nbrmgrd` and `swss` restart

- **Parametrize:** The restart is one of:
  - `docker exec swss supervisorctl restart nbrmgrd`
  - `systemctl restart swss`
- **Steps:**
  1. Add the static neighbors in TC-1.1.
  2. For the `nbrmgrd` restart, first flush the entries from the kernel with `ip neigh flush dev <intf1> nud permanent`, to check that the restart reinstalls them.
  3. Restart.
- **Expected:**
  - The kernel check and the DB check pass within 10 seconds after `nbrmgrd` or `swss` is running again.
  - The ASIC has exactly one entry for each address.
  - No errors in syslog.

#### TC-6.2 Config reload

- **Steps:**
  1. Add the static neighbors in TC-1.1, and run `config save -y`.
  2. Run `config reload -y`, and wait for the system to be ready.
- **Expected:** The kernel check, the DB check, and TC-5.1 pass.

#### TC-6.3 Cold and fast reboot

- **Parametrize:** `reboot_type` takes `cold` and `fast`.
- **Steps:**
  1. Add the static neighbors in TC-1.1, and run `config save -y`.
  2. Reboot.
- **Expected:** After the reboot, the kernel check, the DB check, and TC-5.1 pass.

#### TC-6.4 Warm reboot

- **Steps:**
  1. Add the static neighbors in TC-1.1, add the static routes in TC-5.2, and run `config save -y`.
  2. Record the `ip` field of the `ASIC_DB` `SAI_OBJECT_TYPE_NEIGHBOR_ENTRY` keys and the `SAI_NEIGHBOR_ENTRY_ATTR_DST_MAC_ADDRESS` of the static addresses. The `rif` field of the key is not compared: orchagent creates each RIF again with a new VID during warm reboot, and syncd maps the new VID to the old RID (sonic-sairedis `syncd/ComparisonLogic.cpp`, `syncd/Syncd.cpp`).
  3. Start continuous traffic to `10.10.1.5` and `192.168.250.1`.
  4. Run `warm-reboot`.
- **Expected:**
  - During the reboot, the longest loss of traffic to the static neighbor and to the static route is at most 1 second. This is a choice of this plan, the same as TC-5.3. For comparison, without `--reboot_limit`, `tests/common/fixtures/advanced_reboot.py` uses 0 seconds for `warm-reboot` on physical testbeds (30 seconds only for the other reboot types, and 215 seconds on KVM).
  - `nbrmgrd` processes the `NEIGH` table only after `STATE_DB NEIGH_RESTORE_TABLE|Flags restored` is `true`, or after the 120-second timeout.
  - In `sairedis.rec`, the lines after `a|APPLY_VIEW` have no remove (`r|`) or create (`c|`) of the static neighbor entries. The lines before it are not checked: orchagent writes every object again between `INIT_VIEW` and `APPLY_VIEW`, so they have a `c|SAI_OBJECT_TYPE_NEIGHBOR_ENTRY` line for every neighbor (`tests/common/platform/reboot_timing_constants.py` uses this line for reboot timing).
  - After the reboot, the `ip` fields and MACs are the same as in step 2, the kernel check and the DB check pass, and the entries are still `PERMANENT`.

### 7. Resources and Scale

#### TC-7.1 CRM accounting

- **Steps:**
  1. Set the CRM polling interval to 1 second.
  2. Record `ipv4_neighbor` and `ipv6_neighbor` used and available counts.
  3. Add N IPv4 and N IPv6 static neighbors, with N = 16.
  4. Delete them, following the cleanup steps for N1.
  5. Restore the CRM polling interval.
- **Expected:**
  - After step 3, the used counts increase by N for each family.
  - After step 4, the used counts return to the values in step 2.
- **Note:**
  - The available count can decrease by more than N on some platforms, because neighbor and host route resources are shared. The test checks only the used count.
  - The default polling interval is 300 seconds, so CRM does not change immediately without step 1.

#### TC-7.2 Scale

- **Parametrize:** `scale` takes 512 and 2048 entries per family, or less if CRM shows less available.
- **Steps:**
  1. Apply all entries in one `config load`.
  2. Run TC-5.1 traffic to a sample of 32 entries.
  3. Run `systemctl restart swss`.
  4. Remove the entries.
- **Expected:**
  - After step 1:
    - All entries pass the DB check within 60 seconds.
    - CRM used counts increase by the number of entries.
    - There are no errors in syslog.
  - After step 2, the traffic passes.
  - After step 3, all entries are reinstalled.

### 8. Multi-ASIC and Chassis

#### TC-8.1 Multi-ASIC namespaces

- **Steps:**
  1. Add a static neighbor for a port in `asic0` with `sonic-db-cli -n asic0 CONFIG_DB HSET ...`, or with `config load` of a per-namespace file.
  2. Add a static neighbor for a port in `asic1` in the same way.
- **Expected:**
  - Each entry is in the kernel of its own namespace (`ip -n asic0 neigh`) and in the `APPL_DB` and `ASIC_DB` of its own ASIC only.
  - The other namespace has no entry.
  - TC-5.1 traffic passes for both entries.

#### TC-8.2 VoQ chassis

- **Steps:**
  1. Add a static neighbor on a port of linecard 1.
  2. Send traffic to it from a port on linecard 2.
  3. Delete the static neighbor, following the N1 cleanup, on linecard 1.
- **Expected:**
  - After step 1:
    - `CHASSIS_APP_DB SYSTEM_NEIGH` on the supervisor has an entry for the neighbor.
    - Linecard 2 programs the neighbor as a remote neighbor with the static MAC and the encap index from linecard 1, and has a kernel entry on the inband port.
  - After step 2, the traffic is received on the PTF port of linecard 1 with the static MAC.
  - After step 3, the `SYSTEM_NEIGH` entry and the remote neighbor on linecard 2 are removed.

## Requirements Traceability

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | A `NEIGH` entry with a MAC is programmed as a PERMANENT kernel entry, in `APPL_DB`, and in the ASIC. | TC-1.1, TC-1.3 |
| R2 | IPv4 and IPv6 are both supported. | TC-1.1 and all other test cases |
| R3 | Static neighbors work on routed ports, PortChannels, VLAN interfaces, and VRF interfaces. | TC-1.2 |
| R4 | Invalid entries are rejected by YANG through GCU, and handled without disruption when written directly. | TC-1.4, TC-1.5, TC-1.8 |
| R5 | An entry for an interface that is not ready is installed when the interface is ready. | TC-1.6 |
| R6 | An entry without a MAC triggers address resolution. | TC-1.7 |
| R7 | A MAC change is applied in place without removing the neighbor or next hop. | TC-2.1, TC-5.3 |
| R8 | A static entry replaces a dynamic entry and is not changed by received ARP or ND. | TC-2.2, TC-2.3 |
| R9 | A static entry is not aged, refreshed, or cleared by `sonic-clear`. | TC-2.4 |
| R10 | Deleting the `NEIGH` key removes the entry from all layers. | TC-3.1 |
| R11 | A static entry is restored after events that remove it from the kernel, while it is still configured. | TC-3.2, TC-4.1, TC-4.3 |
| R12 | A static entry is kept across carrier loss and PortChannel member events. | TC-4.2, TC-4.3 |
| R13 | Traffic to a static neighbor, and to routes through it, uses the configured MAC without address resolution. | TC-5.1, TC-5.2 |
| R14 | Static entries persist across process restart, config reload, and cold, fast, and warm reboot. | TC-6.1, TC-6.2, TC-6.3, TC-6.4 |
| R15 | Static entries are counted by CRM and scale to the platform limit. | TC-7.1, TC-7.2 |
| R16 | Static entries are handled per ASIC namespace and propagated in a VoQ chassis. | TC-8.1, TC-8.2 |

## Topology Applicability Matrix

| Test case | t0 | t1 / t1-lag | t0-backend / t1-backend | t2 (VoQ) | Multi-ASIC | KVM |
| --------- | -- | ----------- | ----------------------- | -------- | ---------- | --- |
| TC-1.1 to TC-1.8 | Y | Y | Y (see Q2) | Y | Y | Y |
| TC-2.1, TC-2.2 | Y | Y | Y | Y | Y | Y |
| TC-2.3, TC-2.4 | Y | Y | Y | Y | Y | N |
| TC-3.1, TC-3.2 | Y | Y | Y | Y | Y | Y |
| TC-4.1, TC-4.2 | Y | Y | Y | Y | Y | N |
| TC-4.3 | N | Y | N | Y | Y | N |
| TC-5.1 to TC-5.3 | Y | Y | Y | Y | Y | N |
| TC-6.1, TC-6.2 | Y | Y | Y | Y | Y | Y |
| TC-6.3 | Y | Y | Y | Y | Y | N |
| TC-6.4 | Y | Y | N | N | N | N |
| TC-7.1, TC-7.2 | Y | Y | Y | Y | Y | N |
| TC-8.1 | N | N | N | N | Y | N |
| TC-8.2 | N | N | N | Y | N | N |

The `portchannel` cases (TC-1.2, TC-4.1, TC-4.3) need `<pc1>`, so they are skipped on `t1` without LAGs. The `vlan_interface` cases run only on `t0`.

## Automation Notes

- **Location:** A new module, `tests/arp/test_static_neighbor.py`, using the existing `tests/arp/conftest.py` fixtures:
  - `intfs_for_test` for two PTF-facing ports. On `t1` and `t1-lag` it adds `10.10.1.2/28` and `10.10.1.20/28` (and on `t1-lag` removes the ports from their PortChannels). On `t0` it adds no address, so a module fixture removes the two ports from `Vlan1000` and adds the addresses.
  - `config_facts`
  - `set_polling_interval` for CRM
- **Module setup and teardown:** Two module fixtures, because pytest tears down a fixture before the fixtures it depends on:
  - `static_neigh_restore`: backs up `/etc/sonic/config_db.json` before `yield`, and in a `finally` block restores the backup and runs `config_reload` (`config_db` source). The test requests it before `intfs_for_test`, as `test_arpall.py` does with `common_setup_teardown` (`tests/arp/conftest.py`). So it is torn down after `intfs_for_test`, and it also restores the DUT when a later setup step fails. The backup is needed because TC-6.2 to TC-6.4 run `config save -y`.
  - `static_neigh_setup`: depends on `intfs_for_test`, makes the `t0` routed ports, and adds the IPv6 addresses and the `<pc1>` addresses. Its teardown removes only what it added, so that the `intfs_for_test` teardown (`config portchannel member add` on `t1-lag`) runs on the configuration it expects.
- **Order:** TC-1.8 runs last, because with N4 it restarts `swss` (`202511`) or `nbrmgrd` (`master`).
- **`arp_update`:** A fixture stops `arp_update` for the "no ARP or NS" checks on a VLAN interface and starts it again afterwards, as `dut_disable_arp_update` in `tests/arp/test_unknown_mac.py` does.
- **Reboot tests:** TC-6.3 and TC-6.4 can be added to the existing reboot and warm-reboot test infrastructure, as a static-neighbor check before and after the reboot, instead of rebooting in the new module.
- **Configuration helper:** One helper adds entries with `config apply-patch` and checks the result. The helper used by the negative tests writes with `sonic-db-cli` and always deletes its entries in a `finally` block, because one invalid `NEIGH` entry makes every later `config apply-patch` fail. This was seen during pre-validation.
- **Cleanup:** Because of N1, cleanup deletes the CONFIG_DB key and then runs `ip neigh del <ip> dev <port>` for each test address. The cleanup then checks the removed check in all layers. Kernel deletion is safe because `neighsyncd` removes the `APPL_DB` entry and orchagent removes the ASIC entry.
- **Version handling:** The `xfail` marks for N1 to N4 use `conditional_mark` with the image version or a feature check, so that they can be removed for images that include the fix.
- **No PTF responder** unless a test needs it (TC-1.7). The PTF must not answer ARP or ND for static addresses in TC-5.2, so the test checks that the `arp_responder` service is stopped on the PTF.
- **Loganalyzer:** Expected ERR messages are added to the ignore list for their test only: `Invalid Mac addr` in TC-1.5, and in TC-1.8 the `nbrmgrd` `Runtime error` or `Exception caught` messages and the messages of the `swss` or `nbrmgrd` restart (the module disables loganalyzer for TC-1.8).
- **Pre-validation:** The following were checked on a Broadcom-based DUT running 202511, using a link-down port:
  - TC-1.1, TC-1.2 (routed port, PortChannel, VLAN), TC-1.4, TC-1.5, TC-1.6, TC-2.1, and TC-2.2 (with a simulated dynamic entry)
  - TC-2.4 (`sonic-clear arp` step), TC-3.1 (current behavior), TC-3.2 (step 2, and step 3 current behavior)
  - TC-4.1 (current behavior), TC-6.1 (`nbrmgrd` restart), and TC-7.1
  - Sub-interfaces: GCU rejects them (Q2), but an entry written directly to CONFIG_DB is programmed in the ASIC.

  The data plane, carrier loss, reboot, scale, multi-ASIC, and VoQ test cases need a PTF testbed and were not pre-validated.

## Open Questions for Reviewers

1. **Q1 Deletion and reinstall (N1, N2, N3):** Should the plan assert the target behavior with `xfail` marks, as written, or test only the current behavior until `nbrmgrd` is changed? Is there an existing issue for N1, or should one be opened with this plan?
2. **Q2 Sub-interfaces:** The `sonic-neigh` YANG `port` leafref allows only `PORT`, `PORTCHANNEL`, and `VLAN`. So GCU rejects a static neighbor on a VLAN sub-interface (`Invalid value "Ethernet40.10" in "port" element`), but `nbrmgrd` and orchagent program it when it is written directly. Should the YANG model add `VLAN_SUB_INTERFACE` so that the backend topologies can use static neighbors, or should sub-interfaces be out of scope?
3. **Q3 CLI:** There is no `config` command for static neighbors. Is a `config neighbor add/del` command in sonic-utilities wanted? If so, the plan can add CLI test cases.
4. **Q4 Scale target:** Is there a target number of static neighbors for T0 and T1, or should TC-7.2 use a fraction of the CRM available count?
5. **Q5 Warm reboot:** Should static neighbors be included in the warm-reboot neighbor restore, or is reinstallation by `nbrmgrd` after `NEIGH_RESTORE_TABLE` is set enough? TC-6.4 assumes that the ASIC entries do not change.

## References

- [sonic-neigh YANG model](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-neigh.yang)
- [nbrmgr.cpp](https://github.com/sonic-net/sonic-swss/blob/master/cfgmgr/nbrmgr.cpp) and [nbrmgrd.cpp](https://github.com/sonic-net/sonic-swss/blob/master/cfgmgr/nbrmgrd.cpp)
- [neighsync.cpp](https://github.com/sonic-net/sonic-swss/blob/master/neighsyncd/neighsync.cpp)
- [neighorch.cpp](https://github.com/sonic-net/sonic-swss/blob/master/orchagent/neighorch.cpp)
- [sonic-swss tests/test_neighbor.py](https://github.com/sonic-net/sonic-swss/blob/master/tests/test_neighbor.py)
- [sonic-swss PR #4953: Re-install CONFIG_DB static neighbors flushed by the kernel on link down or MAC change](https://github.com/sonic-net/sonic-swss/pull/4953)
- [sonic-swss issue #5238: A NEIGH key with an invalid IP address is not dropped by nbrmgrd](https://github.com/sonic-net/sonic-swss/issues/5238)
- [sonic-swss PR #5247: Drop a NEIGH key with an invalid IP address](https://github.com/sonic-net/sonic-swss/pull/5247)
- [sonic-mgmt tests/arp](https://github.com/sonic-net/sonic-mgmt/tree/master/tests/arp)
- [Distributed VoQ Architecture test plan](https://github.com/sonic-net/sonic-mgmt/blob/master/docs/testplan/Distributed-VoQ-Arch-test-plan.md)
- [Generic Config Updater HLD](https://github.com/sonic-net/SONiC/blob/master/doc/config-generic-update-rollback/Json_Patch_Ordering_using_YANG_Models_Design.md)
- RFC 826 (ARP), RFC 4861 (IPv6 Neighbor Discovery)
