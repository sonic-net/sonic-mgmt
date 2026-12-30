# EVPN Layer-3 Multihoming Neighbor Synchronization Test Plan

## Test Plan Revision History

| Rev | Date | Author | Change Description |
| --- | ---- | ------ | ------------------ |
| 0.1 | 12/23/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/23/2026 | Khozema Miyaji | Corrected scope, management persistence, and shared-DUT restore |
| 0.3 | 12/27/2026 | Khozema Miyaji | Review fixes: ASIC entry pass/fail in FPM MAC sync mode, peer neighbor state, Leaf3 check, deterministic withdrawal, host-route check, receiver-side SVI/VRF case, FDB repair pass condition, L3VNI end state, zebra-only restart, split-mode save and backup, frrcfgd skip in TC-4.5, reload validation and restore, related plans |
| 0.4 | 12/30/2026 | Khozema Miyaji | Review fixes: Leaf3 knob required, testbed drawing per HLD 8.1, TC-2.2 traffic entry and egress, synced neighbor in APPL_DB/ASIC_DB (N7), forwarding after restart and reload, frrcfgd cases after [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges without an image probe, TC-4.6 trimmed to the HLD switch checks, FRR topotest overlap per case, ES port-down out of scope |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Testbed](#testbed)
- [Setup Configuration](#setup-configuration)
- [Current Implementation Notes](#current-implementation-notes)
- [Test Cases](#test-cases)
- [Coverage Matrix](#coverage-matrix)
- [FRR Topotest Overlap](#frr-topotest-overlap)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| Term | Meaning |
| ---- | ------- |
| ARP | IPv4 address resolution protocol neighbor entry |
| ND | IPv6 neighbor discovery entry |
| EVPN | Ethernet VPN |
| RT-2 | EVPN MAC/IP advertisement route |
| L3MH | Layer-3 multihoming: a routed-only fabric with no L2VNI |
| L3VNI | The VNI used as the routing domain of a VRF |
| ES | Ethernet Segment |
| ESI | Ethernet Segment Identifier |
| ETAG | Ethernet tag in an EVPN MAC/IP route; this feature uses the VLAN ID |
| sync-MAC | Zebra-created static FDB pin, pointing an advertised host MAC at the local ES bond |
| extern_learn | Linux neighbor flag for a peer-synchronized neighbor |
| GCU | Generic Config Updater |
| VTY | FRR command-line interface |
| SVI | Switched virtual interface |

## Introduction

### Objective

This plan validates EVPN L3MH neighbor synchronization: a host ARP or ND entry learned on one member of an Ethernet Segment is synchronized to the other local members as a pure-L3 EVPN RT-2. The peer leaf programs a kernel neighbor and a local FDB pin even when the host VLAN has no L2VNI.

The plan covers:

1. FRR command handling and the per-box enable gate;
2. CONFIG_DB and YANG management in frrcfgd mode;
3. IPv4 and IPv6 RT-2 origination and reception;
4. local-ES-only installation, withdrawal, and non-member behavior;
5. sync-MAC sharing and kernel state reconciliation;
6. toggle, restart, SVI/L3VNI, and L2VNI coexistence behavior;
7. shared-DUT restore of every changed table or FRR command.

## Feature Overview

### Configuration schema

The feature uses the existing `advertise-all-vni` command and needs no new SONiC table:

```text
router bgp <asn>
 address-family l2vpn evpn
  advertise-all-vni l3vni-neigh
```

For frrcfgd mode, the target model stores one existing-table field:

```text
BGP_GLOBALS_AF|<vrf-name>|l2vpn_evpn
    "advertise-all-vni"             : "true"|"false"
    "advertise-all-vni-l3vni-neigh" : "true"|"false"  ; target, absent on pinned master
```

Example:

```json
{
  "BGP_GLOBALS_AF": {
    "default|l2vpn_evpn": {
      "advertise-all-vni": "true",
      "advertise-all-vni-l3vni-neigh": "true"
    }
  }
}
```

The target YANG rule is: `advertise-all-vni-l3vni-neigh=true` is valid only on `l2vpn_evpn` when `advertise-all-vni=true`. The target frrcfgd handler sends one combined command so a bare `advertise-all-vni` does not later undo `l3vni-neigh`.

### Data path

```text
Locally learned ARP/ND + local ES MAC-to-port FDB mapping
   |  bgpd/zebra local EVPN-MH logic
   v
Pure-L3 EVPN RT-2
   label[0] = 0 (Explicit NULL)
   label[1] = L3VNI
   Ethernet Tag = VLAN ID
   ESI = host Ethernet Segment
   IP-VRF route target = configured VRF RT
   |
   v
Remote bgpd imports and sends ZEBRA_REMOTE_MACIP_L3_ADD
   |
   v
Zebra resolves ETAG to a usable no-L2VNI SVI
   |  netlink RTM_NEWNEIGH
   v
Linux kernel neighbor on SVI (extern_learn)
   |  netlink/static FDB pin
   v
Local ES bond FDB entry
```

The core code is in the FRR patch applied by sonic-buildimage master. The patch gates RX and TX by `advertise_l3vni_neigh`, sends the combined ZAPI option, and clears or replays state on disable and reconnect.

### Behaviors from the source

| Behavior | Source |
| -------- | ------ |
| `advertise-all-vni l3vni-neigh` sets EVPN on and the neighbor-sync option together. Re-entering plain `advertise-all-vni` clears the option but keeps EVPN on. `no advertise-all-vni l3vni-neigh` disables only the option; `no advertise-all-vni` disables EVPN and the option. | [FRR patch command handling](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L1231-L1307), [running-config output](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L1309-L1315) |
| bgpd puts an extra option byte in ZAPI `ZEBRA_ADVERTISE_ALL_VNI`; Zebra reads it as `l3vni_neigh`, flushes state when the option is cleared, and replays local/reimport state when enabled. | [ZAPI send](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L1473-L1482), [ZAPI receive](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L6103-L6168) |
| A pure-L3 MAC/IP route has exactly the Explicit NULL and L3VNI labels. bgpd rejects a route lacking an IP, sends neighbor-sync ADD only for a local ESI and matching L3VNI/VRF, and sends DEL even after the RX gate is off so stale state is cleaned. | [RX gate and VRF matching](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L529-L588), [route classification](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L608-L647) |
| Zebra requires a usable SVI whose ETAG matches and a bridge domain in no-L2VNI neighbor-sync mode. It does not install when there is no usable SVI or an L2VNI owns the VLAN. | [Zebra receive/install gate](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L4856-L4882) |
| IPv6 link-local MAC/IP routes are excluded from the RX gate. | [RX gate](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L529-L535) |
| A local kernel neighbor takes precedence over a peer copy. Peer withdrawal falls back to a retained peer copy, while local deletion restores the peer copy. One sync-MAC is shared by neighbors of the same `(L3VNI, MAC, VLAN)` and removed only after the final neighbor is withdrawn. | [HLD ownership model](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L417-L429) |

## Existing Coverage and Gap Analysis

The open [sonic-mgmt EVPN multihoming plan](https://github.com/sonic-net/sonic-mgmt/pull/29641) covers the existing Ethernet-Segment, MAC, and Type 5 route multihoming design. Its 431-line diff does not cover pure-L3 RT-2 neighbor sync, `l3vni-neigh`, synchronized kernel neighbors, or the sync-MAC pin.

Related plans: the open [sonic-mgmt PR 26752](https://github.com/sonic-net/sonic-mgmt/pull/26752) tests BGP EVPN multihoming on two dT0s with T2 neighbors and a PTF LACP server. It overlaps with this plan on the synced ARP/ND entry and the static pin on the peer dT0, including APPL_DB `VXLAN_FDB_TABLE` and ASIC_DB (DS-01), neighbor removal (DS-10), host mobility between ESIs (DS-12), and reboot and config reload (DS-08, DS-09). It measures traffic loss and failover, with the L3VNI in the default VRF, an anycast gateway, and proxy ARP/ND. It does not cover the `l3vni-neigh` token and its RX/TX gate, the RT-2 labels and Ethernet tag, a non-member leaf, IPv6 link-local exclusion, the SVI, VRF, L2VNI, and L3VNI dependencies, kernel or FDB repair, a zebra-only restart, or the frrcfgd, YANG, and GCU management; this plan covers those and does not measure traffic loss.

SONiC buildimage master has merged FRR core patch [#30220](https://github.com/sonic-net/sonic-buildimage/pull/30220). The management commits for YANG and frrcfgd exist only as pending commits and are tracked below as [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221).

| Artifact | Current coverage | Gap |
| -------- | ---------------- | --- |
| sonic-mgmt EVPN MH plan [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) | Existing EVPN multihoming HLD, Type 2 remote MAC and Type 5 behavior | No pure-L3 neighbor RT-2 or L3MH no-L2VNI cases |
| FRR L3MH topotest patch in buildimage master | 40-plus FRR control-plane and reconciliation tests; the per-case overlap is in [FRR Topotest Overlap](#frr-topotest-overlap) | No sonic-mgmt DUT, PTF, APPL_DB, ASIC, topology, restore, or GCU integration |
| Existing sonic-mgmt ARP/ND tests | Dynamic neighbor learning and forwarding | No peer-synchronized FRR neighbor or sync-MAC pin |
| Existing sonic-mgmt VXLAN/EVPN tests | VNI, MAC, routes, and forwarding | No no-L2VNI pure-L3 route cases |

Gaps closed by this plan:

| # | Gap |
| - | --- |
| G1 | Verify the feature on a real SONiC DUT through the split and frrcfgd configuration modes. |
| G2 | Verify IPv4 and IPv6 RT-2 origination and peer kernel/FDB installation. |
| G3 | Verify non-member and knob-off receive behavior. |
| G4 | Verify withdrawal and shared sync-MAC lifetime. |
| G5 | Verify local precedence, peer fallback, SVI/VRF/L3VNI, and L2VNI dependencies. |
| G6 | Verify restart and config-reload replay; explicitly exclude warm/fast boot preservation. |
| G7 | Verify the frrcfgd field on the switch through GCU and a bgp restart once [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges; its YANG and frrcfgd rules are unit tests there. |
| G8 | Verify the synced neighbor and the sync-MAC pin in APPL_DB and ASIC_DB, and forwarding through the bond, after setup, restart, and reload. |

## Scope

### In scope

- Split-mode VTY configuration and frrcfgd `BGP_GLOBALS_AF` configuration.
- The kernel neighbor table, RT-2 route fields, running config, Zebra/FRR state, and static sync-MAC state.
- The APPL_DB and ASIC_DB entries of the sync-MAC pin in FPM MAC sync mode (N5).
- The APPL_DB and ASIC_DB entries of the synced neighbor (N7).
- PTF or host traffic to prove that leaf forwarding reaches the dual-homed host.
- Multi-DUT hardware and VS where local ES and FRR EVPN-MH behavior are available.
- BGP/container restarts, config reload, cold reboot, link events, SVI and L2VNI changes.
- IPv4 ARP and IPv6 ND; IPv6 link-local exclusion.
- Shared-DUT teardown and exact restoration of old values.

### Out of scope

- Warm and fast boot preservation; the HLD explicitly defines it as no guarantee.
- Existing general EVPN MAC mobility, Type 5 routes, MCLAG, and VXLAN multicast behavior.
- ASIC pass/fail where no SWSS consumer carries the sync-MAC pin to the ASIC (`mac_sync_mode` `kernel`); there the ASIC state is a diagnostic only (N5).
- YANG accept/reject rules and the frrcfgd command for each field change; [HLD section 14](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L682-L691) puts them in the sonic-buildimage unit tests of [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221).
- ES bond or port down on one leaf and the handoff of the synced entries on the other leaf (down-peering timer): not in buildimage master; the handling is proposed in [SONiC#2678](https://github.com/sonic-net/SONiC/pull/2678) and [sonic-buildimage#31131](https://github.com/sonic-net/sonic-buildimage/pull/31131), with the frrcfgd timer in [sonic-buildimage#31142](https://github.com/sonic-net/sonic-buildimage/pull/31142).
- A new sonic-mgmt test implementation in this plan.

## Testbed

Use a multi-DUT testbed with at least three leaves and two spines, as in the HLD minimal fabric:

```text
Spine1 -----+----------------+----------------+
            |                |                |
Spine2 -----|---+------------|---+------------|---+
            |   |            |   |            |   |
          +-------+        +-------+        +-------+
          | Leaf1 |        | Leaf2 |        | Leaf3 |
          +-------+        +-------+        +-------+
              |                |                |
              +------ ES ------+                |
                      |                         |
              host1 (PTF bond)          host2 (PTF port)
```

Each spine has its own link to Leaf1, Leaf2, and Leaf3, as in the [HLD reference topology](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L231-L262); a `+` marks the link of that spine, and a `|` that crosses the Spine2 line is a Spine1 link. Leaf1 and Leaf2 share one local Ethernet Segment: host1 is a PTF bond with one member link to each of them. Leaf3 is a non-member control leaf with the single-homed host2 on a PTF port. A PTF port on a Leaf2 uplink injects fabric-side traffic (TC-2.2), and the host ports let traffic force an ARP/ND and verify final forwarding.

Application:

- Run TC-1.x and TC-2.1 on hardware or VS if it can create local ES/LAG state.
- Run TC-2.2 onward only on hardware or a sufficiently complete SONiC/KVM topology that runs bgp and zebra and exposes the kernel neighbor and bridge FDB.
- Run cases changing only FRR running state on a single DUT; only peer synchronization and forwarding cases require multiple DUTs.
- Multi-ASIC DUTs run the kernel and route checks in the frontend ASIC namespace selected by the SVI; do not compare ASIC objects across ASICs.

## Setup Configuration

Save these values before setup:

| Value | Save and restore |
| ----- | ---------------- |
| Running CONFIG_DB snapshot | Save the complete running database separately; restore unsaved changes with `config reload -y -f <snapshot>` |
| Saved `/etc/sonic/config_db.json` | Back up the file and restore its original bytes/hash; do not let `config save` overwrite it |
| Saved FRR files `/etc/sonic/frr/*.conf` (split mode) | Back up before TC-4.5 runs `vtysh -c "write memory"`, which overwrites them; restore the original bytes/hash |
| `BGP_GLOBALS_AF\|<vrf>\|l2vpn_evpn` row | Entire row and whether the field existed |
| `advertise-all-vni` running command | Restore with plain command or `no advertise-all-vni` |
| `l3vni-neigh` running command | Restore with `no advertise-all-vni l3vni-neigh` or `no advertise-all-vni` |
| Host VLAN, SVI, VRF, L3VNI, VNI, RD, RT, and Ethernet Segment configuration | Save entire table keys and recreate original values |
| `/proc/sys` or kernel neighbor age settings used by the test | Restore original values |
| Locally injected ARP/ND, static FDB pin, PTF host state, and PTF ARP/ND drop rules (TC-2.3) | Remove test-only entries and use PTF cleanup |

Run setup only after recording the original state:

1. Confirm that each leaf has EVPN enabled at least to plain `advertise-all-vni`.
2. Configure an L3VNI for the host VRF and an SVI for the host VLAN. Do not configure an L2VNI on that VLAN.
3. Configure the same ESI on the dual-homed Leaf1/Leaf2 host bond and a valid MAC-to-port mapping.
4. Configure IP-VRF route targets consistently on all leaves.
5. Bring up BGP EVPN sessions to both spines and wait for ESTABLISHED.
6. Enable `advertise-all-vni l3vni-neigh` on Leaf1, Leaf2, and Leaf3, and give Leaf3 an SVI for host1's VLAN ID in the host VRF, without the ESI and without an L2VNI. Leaf3 needs both for TC-2.1 and TC-2.6: with the knob off its RX gate installs nothing ([HLD requirement 7](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L473-L475)), and without a matching SVI Zebra installs nothing ([Zebra receive/install gate](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L4856-L4882)), so those cases would pass even with a broken local-ESI check.
7. Verify with `show bgp l2vpn evpn summary`, `show running-config bgpd`, and `show evpn json`.

Teardown order:

1. Stop PTF traffic, remove PTF ARP/ND drop rules, and clear test-only routes, neighbors, and FDB entries.
2. Restore FRR commands before restoring BGP_GLOBALS_AF.
3. Restore the entire saved BGP_GLOBALS_AF row by adding back all original fields or deleting only test-created fields.
4. Restore SVI, VLAN, L3VNI, VNI, RD/RT, and ESI values exactly.
5. Restore `/etc/sonic/frr/*.conf` and `/etc/sonic/config_db.json` from the backups, then restore running CONFIG_DB from its separate snapshot.
6. Wait for the original peer session and kernel state to converge.
7. Remove temporary debug settings and any temporary timers.
8. Run `show running-config bgpd`, `ip -j neigh show`, `bridge -j fdb show`, `show bgp l2vpn evpn route`, and compare the saved-config hashes to verify restoration.

## Current Implementation Notes

N1. The pinned buildimage master contains the FRR core implementation and topotests ([sonic-buildimage#30220](https://github.com/sonic-net/sonic-buildimage/pull/30220)), but the exact `advertise-all-vni-l3vni-neigh` YANG leaf and frrcfgd mapping are not present in the pinned `cbd80551` tree. The pending [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) adds them. TC-4.6 and the frrcfgd-mode case of TC-4.5 are automated only after it merges, and then run on master images without a probe for the leaf: sonic-mgmt master runs against buildimage master, so a missing leaf there is a failure, not a skip. TC-1.1 through TC-4.4 and the split-mode case of TC-4.5 test the pinned FRR core and remain required now.

N2. In split mode the operator configures `frr.conf` directly. In frrcfgd mode `BGP_GLOBALS_AF` is the source of truth and a VTY-only setting is lost when `frr.conf` is regenerated.

N3. The HLD says warm/fast reboot is not preserved. A reboot test must verify only that the post-reboot configuration and replay return the entry; it must not require neighbor or FDB content to survive the reboot itself.

N4. The core patch excludes IPv6 link-local neighbors. TC-2.5 must not expect a route or synced state for link-local IPv6.

N5. The HLD does not select an SWSS `mac_sync_mode`, FDB subtype, FPM, or SAI object, but it asks the SONiC integration tests to specify the SWSS prerequisites and "validate the resulting ASIC entry" ([HLD L589-L597](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L589-L597), [HLD L656-L665](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L656-L665)). The SWSS prerequisite is FPM MAC sync mode: STATE_DB `FDB_SYNC|global` reports `mac_sync_mode` `fpm` when CONFIG_DB `FDB_SYNC|global` sets it or `DEVICE_METADATA|localhost` has `subtype` `L3EvpnMH` ([MacSync mode](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/fpmsyncd/macsync.cpp#L279-L289)). In that mode the SONiC FPM module carries the pin to fpmsyncd ([FPM pins](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L813-L820)), which writes APPL_DB `VXLAN_FDB_TABLE:Vlan<vid>:<host-mac>` with `ifname` set to the local ES bond ([MacSync ES port](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/fpmsyncd/macsync.cpp#L1356-L1392)), and FdbOrch programs an ASIC_DB `SAI_OBJECT_TYPE_FDB_ENTRY` for the host MAC and VLAN on the bond's bridge port ([FdbOrch](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/orchagent/fdborch.cpp#L2210-L2214)). In FPM MAC sync mode every check of the sync-MAC pin in this plan also checks that APPL_DB row and ASIC_DB entry for the same presence or absence, as pass/fail. In `kernel` mode fdbsyncd returns without publishing when a MAC is added on a non-VXLAN port ([fdbsyncd](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/fdbsyncd/fdbsync.cpp#L1730-L1744)), so no consumer carries the pin; there the ASIC state is a diagnostic only and the cases pass on kernel state and forwarding.

N6. A VLAN with an L2VNI retains peer pure-L3 state inactive and does not install the kernel neighbor or sync-MAC. It is not enough to show a route in the BGP table.

N7. The synced neighbor reaches the ASIC through the SONiC neighbor path in every MAC sync mode. neighsyncd keeps a `NOARP` kernel neighbor that has `NTF_EXT_LEARNED`, with or without an EVPN NVO ([neighsyncd NOARP handling](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/neighsyncd/neighsync.cpp#L292-L339)), and writes APPL_DB `NEIGH_TABLE:<SVI>:<host-ip>` with `neigh` set to the host MAC ([NEIGH_TABLE write](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/neighsyncd/neighsync.cpp#L365-L398)). NeighOrch then creates an ASIC_DB `SAI_OBJECT_TYPE_NEIGHBOR_ENTRY` for the host IP on the SVI router interface with that MAC ([NeighOrch](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/orchagent/neighorch.cpp#L1541-L1571)). The FRR topotests cannot see this path. Where a case checks that a leaf has the synced IPv4 or global IPv6 neighbor, or has no neighbor for the host address, it also checks that APPL_DB row and ASIC_DB entry for the same state, as pass/fail. TC-2.5 is excluded: neighsyncd skips IPv6 link-local neighbors unless the interface uses link-local mode ([link-local filter](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/neighsyncd/neighsync.cpp#L224-L232)).

## Test Cases

### TC-1.1: Split-mode CLI enables both features

**Where:** Hardware or VS, single-DUT, split `docker_routing_config_mode`; frontend namespace as applicable.

**Steps:**

1. Save `advertise-all-vni` and `l3vni-neigh` state.
2. Enter `configure terminal`, `router bgp <asn>`, `address-family l2vpn evpn`, and run `advertise-all-vni l3vni-neigh`.
3. Run `show running-config bgpd`, `show evpn json`, and `show bgp l2vpn evpn vni <L3VNI> json`.

**Expected result:** `show running-config bgpd` contains exactly `advertise-all-vni l3vni-neigh`; `show evpn json` and the per-L3VNI view report `advertiseL3vniNeigh: Yes`; the VTY command does not add a second `advertise-all-vni` line.

### TC-1.2: Plain and token-only disable commands

**Where:** Hardware or VS, single-DUT, split `docker_routing_config_mode`.

**Steps:**

1. Enable `advertise-all-vni l3vni-neigh`.
2. Run `advertise-all-vni` and verify that EVPN remains on and the token is gone.
3. Re-enable the token, then run `no advertise-all-vni l3vni-neigh`.
4. Run `show running-config bgpd`, `show evpn json`, and `show bgp l2vpn evpn vni <L3VNI> json`.

**Expected result:** Plain `advertise-all-vni` keeps EVPN enabled and reports `advertiseL3vniNeigh: No`. `no advertise-all-vni l3vni-neigh` keeps the plain `advertise-all-vni` line and reports `No`.

### TC-1.3: Full EVPN disable

**Where:** Hardware or VS, single-DUT, split `docker_routing_config_mode`.

**Steps:**

1. Enable `advertise-all-vni l3vni-neigh`.
2. Run `no advertise-all-vni`.
3. Run `show running-config bgpd` and `show evpn json`.

**Expected result:** Both EVPN advertise-all-VNI and neighbor sync are off; neither option line is present. Restore the saved command in teardown.

### TC-2.1: IPv4 local RT-2 origination

**Where:** Hardware preferred; multi-DUT, Leaf1, Leaf2, and Leaf3 plus a spine.

**Steps:**

1. Learn a host1 IPv4 neighbor on Leaf1 on a no-L2VNI SVI.
2. Confirm the host MAC, VLAN/ETAG, L3VNI, IP-VRF RT, and the Leaf1 bond ESI resolve.
3. Run `show bgp l2vpn evpn route detail` or `show bgp l2vpn evpn route <host-ip> json`.
4. Confirm the route on Leaf2 and the spine.
5. On Leaf3, with `advertise-all-vni l3vni-neigh` on (setup step 6), run `show bgp l2vpn evpn route <host-ip> json`, `ip -j neigh show`, and `bridge -j fdb show`.

**Expected result:** Leaf1 advertises a MAC/IP EVPN route for host1 with first label `0`, second label equal to the VRF L3VNI, Ethernet tag equal to the VLAN ID, IP-VRF route target, and local ESI. Leaf3, which has the RX gate open but does not have the ESI, has the route in its EVPN route table but no kernel neighbor and no FDB entry for host1 ([HLD requirement 3](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L466)); TC-2.6 checks the rest of the non-member state.

### TC-2.2: IPv4 peer kernel neighbor and sync-MAC

**Where:** Hardware; multi-DUT, Leaf1/Leaf2.

**Steps:**

1. Set up TC-2.1 and wait for route convergence.
2. On Leaf2 run `ip -j neigh show dev <SVI>` and `bridge -j fdb show dev <bond>`, and confirm that Leaf2 has not learned host1 itself (the neighbor is the `extern_learn` copy).
3. On Leaf2 read APPL_DB `NEIGH_TABLE:<SVI>:<host-ip>` and the ASIC_DB `SAI_OBJECT_TYPE_NEIGHBOR_ENTRY` for the host IP (N7). In FPM MAC sync mode (N5), also read APPL_DB `VXLAN_FDB_TABLE:Vlan<vid>:<host-mac>` and the ASIC_DB `SAI_OBJECT_TYPE_FDB_ENTRY` for the host MAC and VLAN.
4. From the PTF port on a Leaf2 uplink (spine-facing) port, send one or two packets to the host1 IPv4 address that Leaf2 must route in the host VRF. When the host VRF is a tenant VRF, encapsulate them in VXLAN with the L3VNI, Leaf3's VTEP address as the outer source, Leaf2's VTEP address as the outer destination, and Leaf2's router MAC as the inner destination MAC; when the L3VNI is in the default VRF, send plain IPv4 to Leaf2's router MAC.
5. Capture on the PTF ports of host1's bond members to Leaf1 and Leaf2.

**Expected result:** Leaf2 has exactly one kernel neighbor for host1 MAC/IP on the no-L2VNI SVI, with the `extern_learn` flag and state `NOARP`, and one static FDB pin for the host MAC on the local ES bond. Zebra installs the peer neighbor with `DPLANE_NTF_EXT_LEARNED` through `dplane_rem_neigh_add()` ([patch L4676-L4695](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L4676-L4695)), which programs remote neighbors as `NUD_NOARP`, so the entry is never REACHABLE, STALE, or DELAY. The APPL_DB `NEIGH_TABLE` row has `neigh` equal to the host MAC and the ASIC_DB neighbor entry has that MAC (N7). In FPM MAC sync mode the APPL_DB `VXLAN_FDB_TABLE` row has `ifname` equal to the bond and the ASIC_DB FDB entry has the bond's bridge port. The injected packets leave Leaf2 on its bond member to host1, with Leaf2's router MAC as source and host1's MAC as destination, and none arrive on the Leaf1 member.

### TC-2.3: IPv4 peer withdrawal

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create the peer neighbor and sync-MAC from TC-2.2, stop PTF traffic to and from host1, and record whether the Leaf2 neighbor for host1 is the synced (`extern_learn`) copy or a local entry that Leaf2 learned itself.
2. On the PTF side, drop host1's ARP and ND packets on its member link to Leaf1 only. Keep that link and its LACP up, so the ES stays up on Leaf1.
3. Delete the host1 neighbor on Leaf1 with `ip neigh del <ip> dev <svi>`.
4. Poll Leaf2 neighbor and FDB state and Leaf1/Leaf2 RT-2 state, then remove the PTF drop.

**Expected result:** Leaf1 withdraws the pure-L3 RT-2 for host1. If Leaf2 had only the synced copy, Leaf2 removes the extern-learned neighbor and removes the sync-MAC when no other neighbor uses the same `(L3VNI, MAC, VLAN)`. If Leaf2 had learned host1 itself, Leaf2 keeps its local neighbor (TC-3.3). Only the explicit delete is a pass/fail trigger; natural aging is not used, because its timing is not deterministic.

### TC-2.4: IPv6 ND and shared sync-MAC

**Where:** Hardware; multi-DUT.

**Steps:**

1. Learn an IPv6 neighbor for host1 plus the IPv4 neighbor on Leaf1.
2. Confirm both RT-2 routes and peer state on Leaf2.
3. Withdraw IPv4 and verify the sync-MAC remains while the IPv6 neighbor remains.
4. Withdraw IPv6 and verify the sync-MAC is removed.

**Expected result:** Both host addresses become extern-learned peer neighbors on Leaf2. Leaf2 keeps one host-MAC sync-MAC for the pair and removes it only after the final one of the two peers is withdrawn.

### TC-2.5: IPv6 link-local exclusion

**Where:** Hardware; single-DUT or multi-DUT.

**Steps:**

1. Learn a link-local IPv6 neighbor on Leaf1.
2. Check local and peer route and neighbor state.

**Expected result:** No pure-L3 neighbor-sync RT-2 or peer kernel neighbor/sync-MAC is created for the IPv6 link-local address.

### TC-2.6: Non-member leaf ignores the route

**Where:** Hardware; multi-DUT with Leaf3, which has `advertise-all-vni l3vni-neigh` on and an SVI for host1's VLAN ID in the host VRF (setup step 6).

**Steps:**

1. Create TC-2.1 state and confirm that `show evpn json` on Leaf3 reports `advertiseL3vniNeigh: Yes`.
2. Check Leaf3 kernel neighbor, bridge FDB, and host-route state, and APPL_DB `NEIGH_TABLE` for host1 (N7).

**Expected result:** Leaf3 creates no host neighbor, `NEIGH_TABLE` row, sync-MAC, remote-MAC, VXLAN remote-FDB, or flood state for the pure-L3 route. Leaf3 may hold the route in the EVPN route table. Because the Leaf3 RX gate is open and the ETAG resolves to a Leaf3 SVI in the route VRF, the result shows that the local-ESI check, not the knob or a missing SVI, keeps the state off a non-member ([HLD requirement 3](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L466)).

### TC-2.7: Knob off closes RX and TX

**Where:** Hardware; multi-DUT.

**Steps:**

1. With Leaf1 and Leaf2 enabled, record converged state.
2. Disable the knob on Leaf1 and then on Leaf2 in separate runs.
3. Flush or relearn host1 ARP/ND, and check route table and peer state.
4. In the Leaf2 RX-off run, also run `show ip route vrf <vrf> <host1-ipv4>/32` and `show ipv6 route vrf <vrf> <host1-ipv6>/128` on Leaf2.

**Expected result:** Leaf1 without TX withdraws its pure-L3 local routes. Leaf2 with RX off flushes its peer neighbor and sync-MAC, does not import any new peer route into kernel host state, and has no /32 or /128 host route for host1 in `<vrf>` ([HLD requirement 7](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L473-L475)). Plain EVPN and existing MAC/VNI behavior stay on.

### TC-3.1: Missing SVI and wrong-VRF ETAG

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create TC-2.2 state, with Leaf1 advertising the host1 pure-L3 RT-2.
2. On Leaf2 only, remove the host SVI while Leaf1 keeps advertising the route; in a separate run, move the Leaf2 SVI into another VRF instead.
3. Check Zebra state and Leaf2 kernel/FDB state.
4. Restore the SVI in the route VRF on Leaf2 and verify reconciliation.

**Expected result:** While the ETAG does not resolve to a usable SVI in the route L3VNI VRF on Leaf2, Zebra removes the installed neighbor and sync-MAC, retains the peer state inactive, and installs neither neighbor nor sync-MAC. After the SVI is back in the route VRF, Zebra re-evaluates and installs the eligible state without a new advertisement from Leaf1 ([HLD lifecycle](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L433-L443)). The case breaks the dependency on the receiving leaf, so it needs no injected RT-2.

### TC-3.2: L2VNI ownership handoff

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create peer pure-L3 neighbor state on the VLAN.
2. Attach an L2VNI to the VLAN.
3. Verify state, then detach the L2VNI.

**Expected result:** With the L2VNI attached, normal L2 EVPN owns the VLAN and Zebra keeps eligible pure-L3 peer state inactive with no synced kernel neighbor or sync-MAC. After detaching the L2VNI, eligible retained state is reconciled and the pure-L3 neighbor/pin may be restored without forced host relearn.

### TC-3.3: Local peer fallback and mobility

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create a peer-synchronized host entry on Leaf2 while Leaf2 has no local neighbor.
2. Learn the same IP/MAC locally on Leaf2.
3. Remove the peer route and verify Leaf2 local state remains.
4. Delete the local entry and verify the retained peer copy is restored.
5. Repeat with a changed MAC or ETAG.

**Expected result:** Local ownership takes precedence. Peer withdrawal does not remove the local entry. Local deletion restores the retained peer copy and sync-MAC. MAC or ETAG moves update or remove the old key and install the current key.

### TC-3.4: Toggle replays local and remote state

**Where:** Hardware; multi-DUT.

**Steps:**

1. Disable the knob on Leaf1 only.
2. Verify Leaf1 withdraws local pure-L3 routes and Leaf2 removes state.
3. Re-enable Leaf1 without causing a new ARP/ND.
4. Disable the knob on Leaf2 only and re-enable it.

**Expected result:** Leaf1 replay originates from its retained local neighbor database. Leaf2 replay reimports the stored route and reinstalls neighbor/pin. RX and TX toggles are independent: RX off does not withdraw Leaf1's route.

### TC-4.1: Kernel neighbor repair

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create peer neighbor and sync-MAC.
2. Delete only the kernel neighbor on Leaf2 with `ip neigh del <ip> dev <svi>`.
3. Poll state.

**Expected result:** Zebra repairs the externally learned neighbor from its retained remote owner as long as the SVI is still usable and no L2VNI has been mapped to the VLAN. The route remains, and no duplicate sync-MAC appears.

### TC-4.2: Sync-MAC repair

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create peer neighbor and sync-MAC.
2. Delete only the bridge FDB pin on Leaf2 with `bridge fdb del <host-mac> dev <bond> master vlan <vid>`.
3. Poll state within the plan-defined 30-second poll limit and record whether the pin is back.
4. If the pin is not back, on Leaf2 change the knob to plain `advertise-all-vni`, then back to `advertise-all-vni l3vni-neigh`, and poll state again.

**Expected result:** Pass requires that, after step 4 at the latest, Zebra has reconciled the static pin on the local ES bond from the retained remote owner, the synced neighbor is still present, no duplicate pin exists, and in FPM MAC sync mode the APPL_DB and ASIC_DB entries are back (N5). A repair at step 3 is recorded but not required, because the kernel may not report the FDB delete to Zebra; the FRR topotest uses the same toggle for this reason ([topotest L6062-L6108](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L6062-L6108)).

### TC-4.3: L3VNI down and recovery

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create local and peer state, with Leaf1 advertising host1 and Leaf2 holding the synced neighbor and pin.
2. On Leaf1, administratively or operationally remove/down the L3VNI.
3. Poll route and peer state.
4. Restore the L3VNI on Leaf1 and poll again.

**Expected result:** While the L3VNI is down, the Leaf1 pure-L3 RT-2 for host1 is gone from Leaf2 and the spines, and Leaf2 has no synced neighbor and no sync-MAC for host1. After restore, the route, the synced neighbor, and the pin return with no stale or duplicate entries ([HLD L3VNI row](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L444)). The case checks only this end state; the order of withdrawal and identity invalidation inside Leaf1 is not observable.

### TC-4.4: BGP or zebra restart replay

**Where:** Hardware; multi-DUT.

**Steps:**

1. Create local and peer state.
2. Restart `bgp` on Leaf2 with `sudo systemctl restart bgp` and wait for it to return.
3. Restart only zebra on Leaf2 with `docker exec bgp supervisorctl restart zebra`; bgpd and fpmsyncd keep running. Do not kill the process directly.
4. After each restart, poll route, neighbor, and FDB state, and run `vtysh -c "show evpn json"` on Leaf2.
5. After convergence, repeat the TC-2.2 APPL_DB, ASIC_DB, and traffic checks on Leaf2.

**Expected result:** The combined EVPN/L3MH enable state is replayed. After the zebra-only restart, bgpd sends `advertise-all-vni` with the `l3vni-neigh` option again when it reconnects to Zebra ([ZAPI send](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L1473-L1482)), so `show evpn json` reports `advertiseL3vniNeigh` `Yes`. Peer state is restored after BGP/Zebra reconnect. State not changed by the restart is not churned. Both leaves return to the original route and neighbor/pin state, and the TC-2.2 checks pass again.

### TC-4.5: Config reload and cold reboot

**Where:** Hardware; multi-DUT; run split mode and frrcfgd mode separately; the frrcfgd-mode case is automated after [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges (N1).

**Steps:**

1. Enable the knob and create peer state. In split mode, save it with `vtysh -c "write memory"`, which overwrites `/etc/sonic/frr/*.conf` (backed up in setup).
2. Run `config reload -y` on one leaf.
3. In split mode verify `frr.conf` and running bgpd both contain `advertise-all-vni l3vni-neigh`; in frrcfgd mode verify CONFIG_DB and the startup template produce the combined command.
4. Verify eligible local/remote replay, then repeat the TC-2.2 APPL_DB, ASIC_DB, and traffic checks on Leaf2.
5. Restore state, cold reboot the leaf with the SONiC reboot command, and repeat steps 3 and 4.

**Expected result:** In both modes, `config reload` and cold reboot restore the configured command and eligible local/remote state after convergence, and the TC-2.2 checks pass again. Split mode uses `frr.conf` as the source of truth; frrcfgd mode uses the saved/running `BGP_GLOBALS_AF` row and startup template. No result depends on warm or fast reboot retaining kernel neighbor or FDB state. Until [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges, `config reload` aborts YANG validation of a `config_db.json` that contains `advertise-all-vni-l3vni-neigh` ([config reload validation](https://github.com/sonic-net/sonic-utilities/blob/52f86e86/config/main.py#L2414-L2465)), so the frrcfgd-mode case waits for that merge and the split-mode case is required now.

### TC-4.6: frrcfgd CONFIG_DB field on the switch

**Where:** Hardware or VS, single-DUT, frrcfgd mode; automated after [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges (N1).

**Steps:**

1. Save the entire `BGP_GLOBALS_AF|default|l2vpn_evpn` row.
2. Write `"advertise-all-vni":"true","advertise-all-vni-l3vni-neigh":"true"` to CONFIG_DB with GCU.
3. Run `show running-config bgpd` and `vtysh -c "show evpn json"`.
4. Restart the bgp container with `sudo systemctl restart bgp`, wait for it to return, and repeat step 3.

**Expected result:** GCU applies the patch. `show running-config bgpd` contains `advertise-all-vni l3vni-neigh` once and no second `advertise-all-vni` line, and `show evpn json` reports `advertiseL3vniNeigh: Yes`, before and after the bgp restart. This is the switch check that [HLD section 14](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L682-L691) asks for. The YANG accept/reject rules are the [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) [YANG model tests](https://github.com/sonic-net/sonic-buildimage/blob/ec93950f/src/sonic-yang-models/tests/yang_model_tests/tests/bgp.json#L22-L39), and the one FRR command per field change is the frrcfgd test [`test_bgp_evpn_advertise_all_vni_l3vni_neigh`](https://github.com/sonic-net/sonic-buildimage/blob/ec93950f/src/sonic-frr-mgmt-framework/tests/test_config.py#L439-L470); this case does not repeat them. TC-4.5 covers config reload and cold reboot in frrcfgd mode.

## Coverage Matrix

| Requirement | Test cases |
| ----------- | ---------- |
| CLI enables/disables transmit and receive gate | TC-1.1, TC-1.2, TC-1.3 |
| IPv4 RT-2 origination and peer install | TC-2.1, TC-2.2 |
| IPv4 withdrawal | TC-2.3 |
| IPv6 and shared sync-MAC | TC-2.4 |
| IPv6 link-local exclusion | TC-2.5 |
| Non-member ESI creates no state | TC-2.6 |
| Knob-off TX/RX behavior | TC-2.7 |
| Missing SVI and wrong VRF | TC-3.1 |
| L2VNI coexistence handoff | TC-3.2 |
| Local precedence, peer fallback, mobility | TC-3.3 |
| Knob toggle replay | TC-3.4 |
| Kernel and FDB repair | TC-4.1, TC-4.2 |
| L3VNI lifecycle | TC-4.3 |
| Process restart and persistence | TC-4.4, TC-4.5 |
| Synced neighbor and sync-MAC pin in APPL_DB and ASIC_DB (N5, N7) | TC-2.2, then every case that checks the neighbor or pin |
| Forwarding through the local ES bond | TC-2.2, TC-4.4, TC-4.5 |
| frrcfgd field on the switch (YANG and frrcfgd unit tests in [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221)) | TC-4.6 |

## FRR Topotest Overlap

[HLD section 14](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L656-L665) puts the control-plane and kernel checks in the FRR topotests and the SWSS prerequisites, FDB consumer, restart replay, and ASIC entries in SONiC tests. The table names, for each case, the topotest in [patch 0138](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch) that checks the same FRR and kernel behavior, and what the SONiC run checks in addition. TC-1.1 to TC-1.3 are the control-plane sanity pass on the SONiC image.

| Case | Topotest in patch 0138 | Added on the SONiC DUT |
| ---- | ---------------------- | ---------------------- |
| TC-1.1 to TC-1.3 | [`test_advertise_l3vni_neigh_cli`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L1898); full disable only through frr-reload in [`test_frr_reload_l3vni_neigh_token_in_place`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L6143) | The command and Zebra flag in the bgp container of the image under test; no SONiC-only check |
| TC-2.1 | [`test_pure_l3_rt2_origination`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2068) | Origination from a neighbor learned on a SONiC SVI over a PortChannel ES bond |
| TC-2.2 | [`test_pure_l3_sync_neighbor_install`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2269) | APPL_DB and ASIC_DB neighbor (N7) and pin (N5); fabric traffic forwarded out of the Leaf2 bond member |
| TC-2.3 | [`test_pure_l3_arp_delete_withdraws_sync`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L3517) | Removal of the APPL_DB and ASIC_DB entries |
| TC-2.4 | [`test_pure_l3_nd_sync_smoke`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L5521), [`test_pure_l3_dual_stack_sync_mac_shared`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L5964) | IPv6 neighbor in APPL_DB and ASIC_DB; one ASIC FDB entry until the last withdrawal |
| TC-2.5 | [`test_pure_l3_ipv6_link_local_not_synced`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L6012) | No APPL_DB or ASIC_DB pin created for the address in FPM MAC sync mode (N5) |
| TC-2.6 | [`test_pure_l3_non_peer_leaf_type5_route_no_sync_neigh`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L5418), where leaf3 has the knob off and no host-VLAN SVI | Leaf3 with the RX gate open and a matching SVI, so only the local-ESI check applies; no `NEIGH_TABLE` row |
| TC-2.7, TC-3.4 | [`test_pure_l3_knob_toggle_cleans_and_replays_local_and_remote`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2174) | APPL_DB and ASIC_DB entries removed and restored with the knob |
| TC-3.1 | [`test_pure_l3_etag_svi_in_other_vrf_not_installed`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2466), [`test_pure_l3_svi_vrf_move_flushes_sync`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2596), [`test_pure_l3_sync_waits_for_svi`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2842) | SVI and VRF changes through SONiC configuration; APPL_DB and ASIC_DB entries follow |
| TC-3.2 | [`test_pure_l3_bd_gains_l2vni_transfers_ownership`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L4286), [`test_l2vni_bd_loses_l2vni_returns_to_pure_l3`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L4357), [`test_pure_l3_rolling_l2vni_holds_peer_sync`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L4691) | L2VNI map added and removed through SONiC configuration; APPL_DB and ASIC_DB entries follow |
| TC-3.3 | [`test_pure_l3_local_learn_over_synced_keeps_neigh`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L2938), [`test_pure_l3_local_and_peer_withdrawal_order`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L3005), [`test_pure_l3_sync_etag_mobility_reoriginates`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L4110) | APPL_DB and ASIC_DB entries through the local and peer handoff |
| TC-4.1 | [`test_pure_l3_synced_neigh_survives_kernel_flush`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L3617) | neighsyncd removes and restores the APPL_DB and ASIC_DB neighbor |
| TC-4.2 | [`test_pure_l3_fdb_sync_mac_delete_reconciles`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L6062) | APPL_DB `VXLAN_FDB_TABLE` row and ASIC FDB entry restored (N5) |
| TC-4.3 | [`test_pure_l3_l3vni_down_withdraws_local_rt2`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L3281) | L3VNI change through SONiC configuration; APPL_DB and ASIC_DB entries follow |
| TC-4.4 | Graceful Zebra shutdown only, in [`test_evpn_owner_shutdown_flushes_l3_sync`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L6247) | bgp container and supervised zebra restart; replay into APPL_DB and ASIC_DB; forwarding |
| TC-4.5 | frr-reload only, in [`test_frr_reload_l3vni_neigh_token_in_place`](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L6143) | `config reload`, cold reboot, and the frrcfgd startup template; forwarding |
| TC-4.6 | None; YANG and frrcfgd unit tests in [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) | GCU write and bgp restart on the switch |

## Topology Applicability Matrix

| Case | KVM/VS | Hardware | Single-DUT | Multi-DUT | Multi-ASIC |
| ---- | ------ | -------- | ---------- | --------- | ---------- |
| TC-1.1 to TC-1.3 | Yes | Yes | Yes | No | Run in namespace of the selected SVI |
| TC-2.1 to TC-2.7 | Limited by FRR/ES support | Yes | No | Yes | Kernel view in frontend namespace |
| TC-3.1 to TC-3.4 | Limited | Yes | No | Yes | Kernel view in frontend namespace |
| TC-4.1 to TC-4.3 | Limited | Yes | No | Yes | Kernel view in frontend namespace |
| TC-4.4 | Yes if bgp/zebra services exist | Yes | No for replay across peers | Yes | Restart service on one ASIC namespace/host as applicable |
| TC-4.5 | Yes; frrcfgd mode after the N1 merge | Yes; frrcfgd mode after the N1 merge | No for cross-peer replay | Yes | Cold reboot per frontend chassis policy |
| TC-4.6 | Yes after the N1 merge | Yes after the N1 merge | Yes | No | GCU and DB row are host-level |

## Automation Notes

- Use `wait_until` with a plan-defined 30-second poll limit as the default; route peers with two spines may use a plan-defined 60-second poll limit because BGP reconvergence has no numeric timer contract in the HLD or pinned FRR code. These are automation limits, not SONiC product timeouts.
- Capture `show running-config bgpd`, `show evpn json`, `show bgp l2vpn evpn route json`, `ip -j neigh show`, `bridge -j fdb show`, and `journalctl -u bgp` on failure.
- Use PTF only for the traffic step, not to infer route or neighbor correctness.
- For GCU patches, save the original row and use `config apply-patch -f <patch>`; validate and restore by deleting test-created fields instead of rewriting the whole row unless the row was absent.
- Add TC-4.6 and the frrcfgd-mode case of TC-4.5 after [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges, without a skip or xfail that probes the image for the YANG leaf (N1). Do not mark FRR core cases or the split-mode case of TC-4.5 xfail for that gap.
- Do not use `sleep`; use service state and route/neighbor convergence waits.
- Warm and fast reboot are not pass/fail cases.
- Keep PTF traffic low during state checks: one or two packets per address are sufficient to trigger forwarding and to avoid masking route errors.

## Open Questions for Reviewers

1. **Testbed topology:** Which named sonic-mgmt topology should provide three SONiC leaves and two spines while retaining PTF dual-homing? The HLD [minimal fabric](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L233-L290) does not name a sonic-mgmt topology. The open dT0 topology `bgp-evpn-mh-lacp-dtor` in [sonic-mgmt#29590](https://github.com/sonic-net/sonic-mgmt/pull/29590) has two SONiC DUTs, a PTF LACP bond over both, and T2 neighbors on PTF-shared uplinks; it fits every case except the Leaf3 checks in TC-2.1 step 5 and TC-2.6, which need a third leaf that runs the patched FRR.

2. **ASIC consumer per platform:** The HLD does not select an SWSS consumer, but asks SONiC integration tests to validate the resulting ASIC entry ([HLD L589-L597](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L589-L597), [HLD L656-L665](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md#L656-L665)); N5 makes that check pass/fail in FPM MAC sync mode. Which target platforms run FPM MAC sync mode, and does any target platform run `kernel` mode, where the ASIC check stays a diagnostic?

3. **CONFIG_DB branch timing:** Resolved in review: TC-4.6 and the frrcfgd-mode case of TC-4.5 are automated after [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) merges and then run on master without an image probe (N1).

4. **VLAN L2VNI setup:** Which sonic-mgmt helper creates and removes the L2VNI while preserving the no-L2VNI baseline for TC-3.2?

5. **Neighbor and FDB state names:** Resolved in review: Zebra installs the peer neighbor with `NTF_EXT_LEARNED` and `NUD_NOARP`, so TC-2.2 matches `extern_learn` and `NOARP` for the neighbor and `static` for the pin.

6. **Warm reboot:** The HLD excludes warm reboot preservation. Are policy or NPU initialization checks still required after warm reboot, or should all reboot cases remain cold only?

## References

| # | Source | Evidence |
| - | ------ | -------- |
| S1 | [SONiC EVPN L3MH HLD](https://github.com/sonic-net/SONiC/blob/692b056b/doc/vxlan/EVPN/EVPN-L3MH-Neighbor-Sync.md) | Feature requirements, topology, command, CONFIG_DB, lifecycle, and warm-boot scope |
| S2 | [sonic-buildimage FRR core patch](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L1231-L1315) | FRR CLI, state, ZAPI, running-config behavior |
| S3 | [RX and route handling patch](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L529-L588) | RX gate, local ESI, route L3VNI, and VRF matching |
| S4 | [Zebra receive/install patch](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L4856-L4882) | SVI/ETAG, L2VNI, local ES, and sync-MAC resolution |
| S5 | [ZAPI enable/cleanup patch](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0137-bgpd-zebra-lib-tools-EVPN-L3-multihoming-without-an-.patch#L6103-L6168) | State flush and replay on option changes |
| S6 | [FRR topotest patch](https://github.com/sonic-net/sonic-buildimage/blob/cbd80551/src/sonic-frr/patch/0138-tests-add-EVPN-L3MH-no-L2VNI-topotest.patch#L1898-L2000) | Existing CLI and lifecycle test behavior |
| S7 | [sonic-buildimage#30220](https://github.com/sonic-net/sonic-buildimage/pull/30220) | Merge of the FRR core and topotest patches |
| S8 | [sonic-buildimage#30221](https://github.com/sonic-net/sonic-buildimage/pull/30221) | Pending YANG and frrcfgd management support |
| S9 | [open sonic-mgmt EVPN MH plan](https://github.com/sonic-net/sonic-mgmt/pull/29641) | Existing EVPN MH plan scope and no pure-L3 neighbor-sync coverage |
| S10 | [open sonic-mgmt dual-ToR EVPN MH plan](https://github.com/sonic-net/sonic-mgmt/pull/26752) | Overlapping dT0 neighbor-sync checks; differences in the Related plans note |
| S11 | [sonic-swss neighsyncd](https://github.com/sonic-net/sonic-swss/blob/7bccf36f/neighsyncd/neighsync.cpp#L292-L398) | Synced `NOARP` neighbor written to APPL_DB `NEIGH_TABLE` (N7) |
