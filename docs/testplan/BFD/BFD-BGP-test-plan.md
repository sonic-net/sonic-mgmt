# BFD for BGP Test Plan

## Test Plan Revision History

| Rev | Date       | Author | Change Description           |
| --- | ---------- | ------ | ---------------------------- |
| 0.1 | 12/02/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/03/2026 | Khozema Miyaji | Address review comments: OVS flows, caclmgrd BFD rule, timers by neighbor type, FRR configuration modes, COPP `always_enabled`, expected values, and run time |
| 0.3 | 12/05/2026 | Khozema Miyaji | TC-6.4: correct the default warm-reboot data plane limit (0 seconds on physical testbeds) |
| 0.4 | 12/06/2026 | Khozema Miyaji | Self-review against master: `bfd_cacl_allow` used by every test case, TC-3.3 COPP policer rates, TC-7.4 echo interval and IPv6 echo peers, TC-1.2 timers by neighbor type, TC-7.1 `bfdd` memory sampling |
| 0.5 | 12/19/2026 | Khozema Miyaji | TC-2.3 and the BGP reset note: with FRR 10.5 and later, a Cease that the DUT sends shows only as `lastResetDueTo` `BFD down initiated` |
| 0.6 | 12/21/2026 | Khozema Miyaji | Address review comments: FRR version note wording; TC-2.7 and TC-6.1 name the known issues ([sonic-buildimage#31686](https://github.com/sonic-net/sonic-buildimage/issues/31686) and [sonic-buildimage#31848](https://github.com/sonic-net/sonic-buildimage/issues/31848)) that the automation marks as expected failures; TC-3.1 and TC-3.2 link [sonic-host-services#571](https://github.com/sonic-net/sonic-host-services/issues/571) for the default mode; link [sonic-mgmt#18370](https://github.com/sonic-net/sonic-mgmt/pull/18370) |
| 0.7 | 12/24/2026 | Khozema Miyaji | Address review comments: TC-6.1 states that the extra BGP reset after a `bfdd` restart shows as `BFD down initiated` only on FRR 10.5 and later, and links the FRR version dependencies |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Testbed](#testbed)
- [FRR Configuration Modes and Version Dependencies](#frr-configuration-modes-and-version-dependencies)
- [Setup Configuration](#setup-configuration)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Failure Injection Methods](#failure-injection-methods)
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
| bfdd | FRR BFD daemon running in the `bgp` container (software BFD) |
| HW BFD | Hardware-offloaded BFD programmed by orchagent `BfdOrch` through `APPL_DB:BFD_SESSION_TABLE` |
| Single-hop | BFD session over a directly connected link, UDP 3784, TTL 255 (RFC 5881) |
| Multi-hop | BFD session between non-adjacent addresses, such as loopbacks, UDP 4784 (RFC 5883) |
| Echo | BFD echo function, UDP 3785 |
| CACL | Control plane ACL rendered into iptables by `caclmgrd` |
| COPP | Control Plane Policing |
| DetectTime | Remote detect multiplier multiplied by the larger of the local required minimum receive interval and the remote desired minimum transmit interval (RFC 5880 section 6.8.4) |
| GR | BGP Graceful Restart |
| Default mode | FRR configuration rendered by `bgpcfgd` from CONFIG_DB (`frr_mgmt_framework_config` not set) |
| frrcfgd mode | FRR configuration rendered by `frrcfgd` (`DEVICE_METADATA\|localhost.frr_mgmt_framework_config` is `true`) |

## Introduction

### Objective

This test plan validates software BFD in FRR `bfdd` as a fast failure detector for BGP sessions on SONiC devices deployed as T0, T1, and T2. This is the deployment model described in the community [BFD HLD](https://github.com/sonic-net/SONiC/blob/master/doc/bfd/BFD_Enhancement_HLD.md).

The test plan verifies that:

1. BFD sessions come up for each BGP peering type used in data center deployments:
   - routed ports
   - PortChannels
   - sub-interfaces
   - VLAN interfaces
   - IPv6 link-local or unnumbered peers
   - loopback-to-loopback multi-hop peers
2. A BFD failure takes the BGP session down within DetectTime, much faster than the BGP hold timer, and traffic converges to the remaining ECMP paths.
3. BFD stays up during events that should not cause failure, such as a LAG member flap, an ECMP next-hop change, or a timer change.
4. A warm reboot with GR is hitless when the neighbors are configured to honor the BFD Control Plane Independent (C) bit.
5. The control plane delivers BFD packets to `bfdd` for every local address type through CACL and COPP.
6. BFD meets the HLD scale target of 64 sessions:
   - 100 ms x 3 for single-hop sessions (HLD sections 1.3 and 7)
   - 200 ms x 3 for multi-hop sessions. HLD sections 1.3 and 7 give 100 ms x 3 only. The 200 ms x 3 value for multi-hop sessions comes from the HLD section 9 unit tests 113 and 114.

## Existing Coverage and Gap Analysis

The existing BFD coverage in `sonic-mgmt` is:

| Artifact | Mechanism under test | Topology | What it covers |
| -------- | -------------------- | -------- | -------------- |
| `docs/testplan/BFD-echomode-test-plan.md` | FRR bfdd echo mode | t0, t1 | Echo mode |
| `docs/testplan/BFD-OSPF-test-plan.md`, `tests/ospf/test_ospf_bfd.py` | FRR bfdd with OSPF | t0, t1, t2 | BFD with OSPF as the client |
| `tests/bfd/test_bfd.py` | HW BFD with PTF `bfdd-beacon` | t1 | Basic, scale, and multi-hop HW-offload sessions |
| `tests/bfd/test_bfd_static_route.py`, `tests/bfd/test_bfd_traffic.py` | Static route BFD | t2 | Static routes with BFD, LC/RP reboot, and PortChannel events |
| `tests/vxlan/test_vxlan_bfd_tsa.py` | VNET tunnel BFD | t1 | VNET endpoint monitoring |
| `tests/ha/test_ha_bfd_pin.py` | SmartSwitch DPU BFD | smartswitch | DASH HA probe pinning |
| BGP Unnumbered test plans ([sonic-net/sonic-mgmt#26874](https://github.com/sonic-net/sonic-mgmt/pull/26874) and [sonic-net/sonic-mgmt#27443](https://github.com/sonic-net/sonic-mgmt/pull/27443), in review) | FRR bfdd on unnumbered BGP neighbors | t0, t1, t2 | BFD failure detection and BFD flap on unnumbered neighbors only |

This plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No test plan or test for BGP with FRR bfdd (`neighbor X bfd`) on T0, T1, or T2, which is the primary use case in the HLD. |
| G2 | No coverage of BFD on VLAN interface, sub-interface, loopback multi-hop, IPv6 link-local/unnumbered, or non-default VRF BGP peers. |
| G3 | No end-to-end check that CACL and COPP deliver BFD packets to `bfdd` for each local address type, including Loopback0, VLAN interface, routed port, and PortChannel addresses. On master, `caclmgrd` allows BFD only after an HW BFD session is created (see TC-3.1). |
| G4 | No measurement of BFD-triggered BGP teardown time or traffic convergence. |
| G5 | No protocol conformance checks for single-hop TTL 255, multi-hop minimum TTL, AdminDown handling, or invalid packets. |
| G6 | No BGP-BFD coverage for LAG member flaps, ECMP changes, daemon or container restart, config reload, or warm reboot. |
| G7 | No 64-session BGP-BFD scale or stability test. |
| G8 | No test for coexistence of HW BFD and FRR bfdd on the same DUT. |
| G9 | No coverage of BFD configured through CONFIG_DB in frrcfgd mode (`BGP_NEIGHBOR` `bfd` field, `BFD_PEER_SINGLE_HOP`, `BFD_PEER_MULTI_HOP`). |

## Scope

### In scope

- FRR `bfdd` sessions created by BGP (`neighbor <peer|peer-group|interface> bfd`) and by static `bfd` / `peer` configuration.
- IPv4 and IPv6.
- Single-hop and multi-hop sessions.
- Asynchronous mode. Echo mode is included only at scale; see the [echo mode test plan](../BFD-echomode-test-plan.md) for functional echo mode coverage.
- Routed ports, PortChannels, sub-interfaces, VLAN interfaces, Loopback0 for multi-hop, IPv6 link-local or unnumbered (interface) peers, and peers in a non-default VRF.
- Configuration through `vtysh` in default mode, and through CONFIG_DB in frrcfgd mode.
- CACL, COPP, and `bgp` container process handling for BFD.
- Link failure, LAG member failure, `bfdd` and `bgp` container restart, config reload, warm, fast, and cold reboot, and T2 linecard and supervisor events.

### Out of scope

- HW BFD through `BfdOrch`, except for the coexistence test in TC-9.1. `tests/bfd/test_bfd.py` covers HW BFD.
- BFD for OSPF, static routes, VXLAN/VNET, and SmartSwitch HA, which existing plans and tests already cover.
- BFD authentication (`authentication key-chain`), which is not part of the HLD.
- S-BFD and micro-BFD per LAG member (RFC 7130), which the HLD does not include.
- Configuration through gNMI/OpenConfig. The HLD defines only the FRR CLI as the management interface. TC-1.2 covers the CONFIG_DB path that a gNMI or REST front end would use.
- BGP Unnumbered functionality itself, which is covered by the BGP Unnumbered test plans ([sonic-net/sonic-mgmt#26874](https://github.com/sonic-net/sonic-mgmt/pull/26874) and [sonic-net/sonic-mgmt#27443](https://github.com/sonic-net/sonic-mgmt/pull/27443)). This plan uses unnumbered neighbors only as a BFD peer type.

## Testbed

The tests run on these `sonic-mgmt` topologies:

| Tier | Topologies | BGP peers used for BFD |
| ---- | ---------- | ---------------------- |
| T0 | `t0`, `t0-64`, `t0-116`, `t0-backend` | T1 neighbors over PortChannels. Sub-interface peers on `t0-backend`. A VLAN interface peer is emulated from PTF on a VLAN member port. |
| T1 | `t1`, `t1-lag`, `t1-64-lag`, `t1-56-lag`, `t1-backend` | T0 and T2 neighbors over routed ports or PortChannels. Sub-interface peers on `t1-backend`. |
| T2 | `t2` (`lrh`/`urh`) | T1 and T3 neighbors on linecards |

The neighbor devices must meet these requirements:

- SONiC neighbors (`--neighbor_type` is `sonic`, `csonic`, or `vsonic`) are the reference neighbors. They run the same FRR as the DUT and support every option used in this plan.
- EOS neighbors (`--neighbor_type` is `eos` or `ceos`) may be used for the single-hop and multi-hop cases where the neighbor platform supports BFD for BGP. Cases that configure FRR-only options on the neighbor are skipped: TC-2.5, TC-2.9, TC-4.4, and TC-6.4. The IPv6 variant of TC-7.4 is also skipped, because only FRR reflects FRR IPv6 echo packets.
- PTF emulates additional BFD peers for the VLAN interface case, scale, and negative cases. ExaBGP on PTF provides BGP for the VLAN interface peer.

The data path and configuration of `sonic-mgmt` testbeds affect how the test cases are run:

- Each DUT port connects to a fanout switch port. The test server bridges the fanout VLAN of each DUT port to a VM and to an injected PTF port with Open vSwitch. The flows are installed by `bind_ovs_ports()` in `ansible/roles/vm_set/library/vm_topology.py`:
  - Traffic from the VM is forwarded to the DUT. Packets that PTF injects reach only the DUT, not the VM.
  - From the DUT, PTF receives a copy of every packet, so PTF can capture the BFD control packets of the DUT.
  - From the DUT, the VM receives only some traffic:

    | Traffic from the DUT | Sent to the VM | Sent to PTF |
    | -------------------- | -------------- | ----------- |
    | BFD single-hop, UDP 3784 (IPv4 and IPv6) | Yes | Yes |
    | BFD multi-hop, UDP 4784, IPv4 | No | Yes |
    | BFD multi-hop, UDP 4784, IPv6 | No. A dedicated flow sends it only to PTF, for HW BFD multi-hop tests ([sonic-net/sonic-mgmt#18370](https://github.com/sonic-net/sonic-mgmt/pull/18370)). | Yes |
    | BFD echo, UDP 3785, IPv4 | No | Yes |
    | BFD echo, UDP 3785, IPv6 | Yes | Yes |
    | Other IPv4 traffic, except BGP, SSH, IP-in-IP, fragments, ICMP, SNMP, DNS, and OSPF. SmartSwitch HA topologies send all IPv4 to the VM. | No | Yes |

- **OVS flow prerequisite.** VM neighbors cannot run multi-hop BFD or IPv4 echo mode with the DUT unless extra flows are added. The `bfd_ovs_flows` fixture adds these flows on the test server, for the test ports only, and removes them on teardown:
  - UDP 4784 (IPv4 and IPv6) from the DUT port to the VM and PTF, matching only the VM loopback addresses as destination. The flow has a higher priority than the PTF-only IPv6 4784 flow, so HW BFD multi-hop tests to PTF addresses are not affected.
  - IPv4 UDP 3785 from the DUT port to the VM and PTF.

  These test cases require the prerequisite: TC-1.2 (multi-hop static peer), TC-3.1 (Loopback0), TC-4.1 to TC-4.3, TC-7.2, TC-7.4, and the multi-hop variant of TC-8.1. When the flows cannot be added, these cases use PTF-emulated peers where the test case allows it, or are skipped. TC-3.4, TC-4.4, and TC-8.2 use PTF peers and do not need the prerequisite.
- Because of the fanout switch, shutting down a VM interface does not change the link state of the DUT port. To take the DUT link down, shut down the DUT interface or the fanout port that faces the DUT.
- The minigraph BGP sessions to the VMs use `HoldTime` 10 and `KeepAliveTime` 3, so the DUT renders `neighbor <peer> timers 3 10`.
- The SONiC BGP template configures `no bgp default ipv4-unicast`, so each address family is activated only on its own sessions.
- SONiC neighbors run in default mode, so the fixture starts `bfdd` on SONiC neighbors in the same way as on the DUT.

### BFD timers by neighbor type

On both physical and KVM testbeds, the VM and container neighbors run on the shared test server. A delay in scheduling the neighbor can make a BFD session go down for reasons outside the DUT. The timers are therefore selected by neighbor type, not by DUT type:

| Neighbor type | Default timers | Fast timers (100 ms x 3, and 200 ms x 3 for multi-hop scale) | Allowed unexpected flaps per run |
| ------------- | -------------- | ------------------------------------------------------------ | -------------------------------- |
| VM or container on the test server (`eos`, `ceos`, `sonic`, `csonic`, `vsonic`) | 1000 ms x 3 | Not used. The cases that need them are skipped. | 0 |
| PTF-emulated peer (Python `bfd_responder.py`) | 1000 ms x 3 | Not used | 0 |
| Hardware neighbor, or a hardware traffic generator such as on snappi testbeds | 300 ms x 3 | Used by the fast case of TC-2.7, TC-7.1, and TC-7.2 | 0 |

- An unexpected flap is a `session-down` increase on a session that the test step does not target. Any unexpected flap fails the test. The test then collects the CPU load of the test server and the neighbor, for triage.
- With 1000 ms x 3, DetectTime is 3 seconds, which is still well below the 10-second BGP hold time. The detection checks therefore still show that BFD, not the BGP hold timer, brings BGP down.
- Echo mode (TC-7.4) uses an echo interval equal to the default timer for the neighbor type. The FRR default echo interval is 50 ms, so the test sets the echo interval explicitly on both ends. See TC-7.4.

## FRR Configuration Modes and Version Dependencies

### FRR configuration modes

The expected results for restart and reboot depend on how FRR is configured on the DUT:

| Item | Default mode | frrcfgd mode |
| ---- | ------------ | ------------ |
| `bfdd` in the `bgp` container supervisord configuration | Not defined | Defined, started by dependent startup after `zebra` |
| `bfdd` listed in `critical_processes` | No | Yes |
| Source of BFD configuration | `vtysh` at runtime | CONFIG_DB: `BGP_NEIGHBOR\|<vrf>\|<peer>` field `bfd`, `BFD_PEER_SINGLE_HOP`, `BFD_PEER_MULTI_HOP` |
| BFD configuration and `bfdd` after `bgp` restart, config reload, or reboot | Not restored. `bgpd.conf` is regenerated from templates and `bfdd` is not started. | Restored from CONFIG_DB |

Standard `sonic-mgmt` testbeds use default mode. frrcfgd mode needs BGP configuration in the frrcfgd schema, such as `BGP_GLOBALS` and `BGP_NEIGHBOR|<vrf>|<peer>`, because `frrcfgd` ignores `BGP_NEIGHBOR|<peer>` entries generated from minigraph. Test cases that require frrcfgd mode say so and are skipped otherwise.

The mode is selected by `DEVICE_METADATA|localhost` fields and `SYSTEM_DEFAULTS`. The test runs only in these two combinations, and is skipped in any other combination:

| Mode used by this plan | `docker_routing_config_mode` | `frr_mgmt_framework_config` | `SYSTEM_DEFAULTS\|software_bfd` |
| ---------------------- | ---------------------------- | --------------------------- | ------------------------------- |
| Default mode | `separated` or not set (the minigraph default) | Not set or `false` | Not enabled |
| frrcfgd mode | `separated` or `unified` | `true` | Not enabled |

Other combinations are skipped for these reasons:

- `split` and `split-unified`: `docker_init.sh` does not render the FRR configuration from CONFIG_DB. FRR keeps the saved configuration files, so the restart and reboot results in this plan do not apply.
- `unified` without frrcfgd: `docker_init.sh` renders an integrated `frr.conf` from the frrcfgd templates, which does not match either mode above.
- `software_bfd` enabled: `bgpcfgd` starts `bfdd` itself (`managers_bfd.py`), and BfdOrch sessions run in FRR `bfdd`. Sessions created by this plan would share `bfdd` with BfdOrch sessions.

On master, `separated` mode with `frr_mgmt_framework_config` set to `true` renders an integrated `frr.conf`, the same as `unified` mode. On 202511, it renders per-daemon files. The expected results in this plan are the same for both.

Before the fixture starts `bfdd` in default mode, it checks that `bfdd` is not already running. If `bfdd` is running, the test is skipped with the reason, because another component started it.

### FRR version dependencies

The SONiC branches use these FRR versions: master uses FRR 10.7.1, 202605 uses FRR 10.5.4, and 202511 uses FRR 10.4.1. The behavior and output below depend on the FRR version:

| Behavior or output | FRR 10.7.0 and later | Earlier FRR |
| ------------------ | -------------------- | ----------- |
| BGP when the BFD peer sends AdminDown (RFC 5882 section 3.2) | `bfdd` notifies BGP with Admin Down and BGP stays Established | `bfdd` notifies BGP with Down and BGP is reset |
| `show bfd peers json` fields `transmit-interval-actual` and `detection-timeout` | Present | Not present. Compute the values from the local and remote timers. |
| `show bfd peers counters json` field `controlPacketBadInput` | Present | Not present |
| BGP when BFD goes Down and the BGP neighbor has no explicit `timers` configuration | BGP is reset immediately | BGP waits for the BFD strict hold time (30 seconds) before it is reset. Observed on FRR 10.4.1; the same code is in FRR 10.5.4. |

The following behavior was observed on FRR 10.4.1. Except for the BGP reset cause, it does not depend on the FRR version:

- After a BFD-triggered reset, the DUT sends a BGP Cease notification with the BFD Down subcode (RFC 9384). What `show bgp neighbors <peer> json` reports depends on the FRR version:
  - FRR 10.4 (`202511`): `lastNotificationReason` is `Cease/BFD Down`, `lastErrorCodeSubcode` is `060A`, and `lastResetDueTo` is `BGP Notification send`, because the notification is sent after the reset reason is set.
  - FRR 10.5 and later (`202605`, `master`): since [FRRouting/frr PR 19557](https://github.com/FRRouting/frr/pull/19557), bgpd records the cause of a Cease that it sends, so `lastResetDueTo` is `BFD down initiated` ([bgp_fsm.c L699](https://github.com/FRRouting/frr/blob/26bfa6134eda615685d772ddb780a1b70738e9fa/bgpd/bgp_fsm.c#L699)). The JSON has `lastNotificationReason` and `lastErrorCodeSubcode` only when the reset cause is a notification that was sent or received ([bgp_vty.c L14500-L14520](https://github.com/FRRouting/frr/blob/26bfa6134eda615685d772ddb780a1b70738e9fa/bgpd/bgp_vty.c#L14500-L14520)), so they are absent.
  - When the neighbor detects the failure first and sends its Cease, the DUT reports `lastNotificationReason` `Cease/BFD Down` and `lastErrorCodeSubcode` `060A` on all versions.
- Unless `neighbor <peer> bfd strict` is configured, BGP re-establishes about 2 seconds after a BFD-triggered reset, even while BFD is still down. With `bfd strict`, BGP stays down until BFD is Up.
- The SONiC BGP template (`bgpd/templates/general/instance.conf.j2`) renders `neighbor <peer> timers` only when `BGP_NEIGHBOR` has non-default `keepalive` or `holdtime` values.

## Setup Configuration

1. Start `bfdd` in the `bgp` container.
   - In default mode, a module fixture starts it with `docker exec bgp /usr/lib/frr/bfdd -d -A 127.0.0.1` and stops it on teardown. The fixture re-runs this step after any test step that restarts the `bgp` container or reboots the DUT.
   - In frrcfgd mode, `bfdd` is started by supervisord. The fixture only checks that it is running.
   - The fixture checks that `vtysh -c "show bfd peers"` succeeds.
   - In default mode, the fixture also runs `vtysh -c "configure terminal" -c "log syslog informational"`, so that `bfdd` sends its log messages to syslog. A manually started `bfdd` has no logging configuration of its own.
   - In default mode, the `bfd` configuration (profiles and static peers) exists only in the running `bfdd`. The fixture re-applies it whenever it restarts `bfdd`.
2. Do not create HW BFD sessions, except in TC-9.1. This makes sure that only FRR `bfdd` is under test.
3. Restart `caclmgrd` at module setup, so that the CACL state does not depend on the test modules that ran before. A HW BFD session created by an earlier module makes `caclmgrd` add the BFD rule (see TC-3.1). Then the `bfd_cacl_allow` fixture adds the BFD ACCEPT rule:
   ```
   iptables -I INPUT 2 -p udp -m multiport --dports 3784,4784 -j ACCEPT
   ip6tables -I INPUT 2 -p udp -m multiport --dports 3784,4784 -j ACCEPT
   ```
   - Every test case uses this fixture. Before each test case, the fixture checks that the rule is present, and adds it if it is not. The result of a test case therefore does not depend on the test order, and a test case can run alone.
   - TC-3.1 removes the rule in its first step to check the behavior without it, and adds it back in its last step. TC-3.2 checks how `caclmgrd` removes the rule. In these two test cases, the fixture re-adds the rule only in the steps that say so.
   - For echo mode cases, the rule also includes port 3785.
   - The fixture re-adds the rule after any event that makes `caclmgrd` re-render the iptables rules, such as a `caclmgrd` restart, a `CTRLPLANE` ACL change, a config reload, or a reboot.
   - The fixture removes the rule at module teardown.
   - On multi-ASIC devices, the fixture applies the rule in each ASIC namespace.
4. Add the OVS flows described in [Testbed](#testbed) with the `bfd_ovs_flows` fixture, for the test cases that need them.
5. Enable BFD on the selected BGP neighbors on the DUT:
   ```
   vtysh -c "configure terminal" -c "router bgp <ASN>" -c "neighbor <peer> bfd"
   ```
   - Make sure that `neighbor <peer> timers <keepalive> <holdtime>` is configured for each neighbor under test, on the DUT and on the neighbor. See [FRR version dependencies](#frr-version-dependencies).
   - For test cases that check the state while BFD is down, also configure `neighbor <peer> bfd strict`, so that BGP stays down until BFD is Up.
   - Do not activate IPv4 unicast on IPv6 BGP sessions, or IPv6 unicast on IPv4 sessions, unless the test needs it. Otherwise, a prefix can stay reachable through the other session to the same neighbor after a failure.
   Timers are applied with a profile. The values are the default timers for the neighbor type (see [BFD timers by neighbor type](#bfd-timers-by-neighbor-type)), for example for VM and container neighbors:
   ```
   bfd
    profile FAST
     transmit-interval 1000
     receive-interval 1000
     detect-multiplier 3
   router bgp <ASN>
    neighbor <peer> bfd profile FAST
   ```
6. Configure the neighbor side to match.
   - On SONiC neighbors, use the same configuration as the DUT.
   - On EOS neighbors, use `neighbor <dut_ip> bfd` and `bfd interval <tx> min-rx <rx> multiplier 3` with the same values.
7. For multi-hop tests:
   - Configure eBGP between Loopback0 addresses with `update-source Loopback0` and `ebgp-multihop 2`.
   - Add static or BGP routes to the remote loopback.
8. Collect these outputs before and after each test for debugging:
   - `iptables-save`
   - `ip6tables-save`
   - `show bfd peers json`
   - `show bfd peers counters json`
   - `show bgp summary json`
9. On teardown:
   - Remove all BFD configuration from the DUT and neighbors.
   - Remove the BFD CACL rule and the OVS flows added by the fixtures.
   - Verify that all original BGP sessions are Established.
   - If the configuration cannot be restored, run `config_reload` as a fallback.

## Related DUT CLI Commands

| Command | Purpose |
| ------- | ------- |
| `vtysh -c "show bfd [vrf <name>] peers [json]"` | Session state, discriminators, timers, diagnostics |
| `vtysh -c "show bfd [vrf <name>] peers brief"` | Summary of all sessions |
| `vtysh -c "show bfd [vrf <name>] peers counters [json]"` | Control and echo packet counters, session up and down events |
| `vtysh -c "show bfd peer <ip> [multihop] [local-address <ip>] [interface <if>] [json]"` | Detailed per-session information |
| `vtysh -c "clear bfd peer <ip> [multihop] [local-address <ip>] [interface <if>] counters"` | Clear per-session counters |
| `vtysh -c "show bgp neighbors <peer> json"` | `bgpState`, `peerBfdInfo` (`type`, `status`, timers), `lastResetDueTo`, `lastNotificationReason`, and `lastErrorCodeSubcode` |
| `vtysh -c "debug bfd peer"`, `vtysh -c "debug bfd network"` | BFD debug logging |
| `sudo iptables -S INPUT`, `sudo ip6tables -S INPUT` | Rendered CACL |
| `show copp configuration` | COPP traps, trap groups, and HW status |
| `show queue counters` | CPU queue counters |
| `sonic-db-cli CONFIG_DB HGETALL "BGP_NEIGHBOR\|<vrf>\|<peer>"` | `bfd` and `bfd_check_ctrl_plane_failure` fields in frrcfgd mode |
| `sonic-db-cli CONFIG_DB KEYS "BFD_PEER_*"` | Static BFD peers in frrcfgd mode |
| `sonic-db-cli APPL_DB HGETALL "ROUTE_TABLE:<prefix>"` | Next hops programmed for a prefix |
| `sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER*"` | Next-hop group members programmed in the ASIC |
| `docker exec bgp supervisorctl status` | FRR daemon status |

## Failure Injection Methods

| ID | Method | Effect |
| -- | ------ | ------ |
| F1 | Add a temporary DUT rule: `iptables -I INPUT 1 -s <peer> -p udp -m multiport --dports 3784,4784 -j DROP`. Add the equivalent `ip6tables` rule for IPv6. | The DUT stops receiving BFD packets from the peer. The link and the BGP TCP session stay up, so BFD is the only detector. |
| F2 | On the neighbor, shut down the BFD session: `bfd` / `peer <dut_ip> ...` / `shutdown`. | The neighbor sends AdminDown |
| F3 | Shut down the DUT interface with `config interface shutdown`, or shut down the fanout port that faces the DUT. Shutting down the VM interface does not change the DUT link state. | Link down |
| F4 | Run `config portchannel member del`, or shut down a member interface. | LAG member loss |
| F5 | Remove one ECMP next hop toward the multi-hop peer. | Multi-hop path change |
| F6 | Kill `bfdd` in the `bgp` container. | Daemon failure |
| F7 | Run `systemctl restart bgp`, `config reload -y`, `warm-reboot`, `fast-reboot`, or `reboot`, or reboot a T2 linecard or supervisor. | Platform events |

The test removes F1 in a `finally` block. On multi-ASIC devices, F1 is applied in the ASIC namespace that owns the peer.

## Test Cases

Unless a test case says otherwise:

- Run each test case for both `ipv4` and `ipv6`.
- Use the default timers for the neighbor type (see [BFD timers by neighbor type](#bfd-timers-by-neighbor-type)).
- Use the BFD ACCEPT rule of the `bfd_cacl_allow` fixture (see [Setup Configuration](#setup-configuration), step 3).
- Read session fields from `show bfd peers json` and BGP fields from `show bgp neighbors <peer> json`.
- Compare `session-up` and `session-down` as deltas taken before and after a step. `session-down` also counts transitions from Init to Down during session bring-up.

### 1. bfdd Enablement and Configuration

#### TC-1.1 bfdd process failure

- **Steps:**
  1. Bring up BGP-BFD sessions as described in TC-2.1.
  2. Kill `bfdd` (F6).
  3. In default mode, start `bfdd` again with the setup fixture.
- **Expected:**
  - After step 2, the neighbors detect BFD Down and reset BGP once. BGP then re-establishes, because BGP establishment does not depend on BFD state.
  - In frrcfgd mode, `bfdd` is a critical process. When `auto_restart` is enabled for the `bgp` feature, the existing critical process handling restarts the `bgp` container. All BGP sessions and BFD sessions return to Up.
  - In default mode, `bfdd` is not supervised and stays down until step 3. After step 3, `bfdd` replays the registered sessions from BGP, and all BFD sessions return to Up without reconfiguration of BGP. The `bfd` profiles and static peers are not restored and must be re-applied by the fixture.
  - While `bfdd` is not running, BGP re-establishes even for neighbors that have `bfd strict` configured.
  - No unexpected core file is produced.

#### TC-1.2 BFD configuration through CONFIG_DB

- **Precondition:** frrcfgd mode. Otherwise, skip this test case. With VM or container neighbors, the static multi-hop peer needs the OVS flow prerequisite in [Testbed](#testbed).
- **Sample configuration:** The following `config load` file adds BFD to two existing BGP neighbors and creates one static single-hop peer and one static multi-hop peer. The other `BGP_NEIGHBOR` fields, such as `asn` and `local_addr`, and the `BGP_GLOBALS` and `BGP_NEIGHBOR_AF` entries are not changed. Key fields that are not used are set to `null`. Timer values are in milliseconds. `<T>` is the default timer for the neighbor type (see [BFD timers by neighbor type](#bfd-timers-by-neighbor-type)): 1000 with VM or container neighbors, and 300 with hardware neighbors.
  ```json
  {
      "BGP_NEIGHBOR": {
          "default|10.0.0.57": {
              "bfd": "true"
          },
          "default|10.0.0.59": {
              "bfd": "true",
              "bfd_check_ctrl_plane_failure": "true"
          }
      },
      "BFD_PEER_SINGLE_HOP": {
          "10.0.0.61|PortChannel103|default|10.0.0.60": {
              "enabled": "true",
              "desired-minimum-tx-interval": "<T>",
              "required-minimum-receive": "<T>",
              "detection-multiplier": "5"
          }
      },
      "BFD_PEER_MULTI_HOP": {
          "10.1.0.33|null|default|10.1.0.32": {
              "enabled": "true",
              "desired-minimum-tx-interval": "<T>",
              "required-minimum-receive": "<T>",
              "detection-multiplier": "4"
          }
      }
  }
  ```
  This sample is equivalent to the following FRR configuration. `show running-config` omits default values such as `vrf default` and `no shutdown`, so the test compares the commands, not the exact text.
  ```
  router bgp <ASN>
   neighbor 10.0.0.57 bfd
   neighbor 10.0.0.59 bfd
   neighbor 10.0.0.59 bfd check-control-plane-failure
  !
  bfd
   peer 10.0.0.61 local-address 10.0.0.60 interface PortChannel103
    detect-multiplier 5
    transmit-interval <T>
    receive-interval <T>
   exit
   !
   peer 10.1.0.33 multihop local-address 10.1.0.32
    detect-multiplier 4
    transmit-interval <T>
    receive-interval <T>
   exit
  ```
  When `<T>` is 300, it is the FRR default (`desired-transmission-interval` and `required-receive-interval` default to 300000 microseconds, lines 193-207 of [FRRouting/frr `yang/frr-bfdd.yang` at frr-10.7.1](https://github.com/FRRouting/frr/blob/frr-10.7.1/yang/frr-bfdd.yang)). `show running-config` then omits `transmit-interval` and `receive-interval`, and the test checks these timers only in `show bfd peers json`.
  The key formats are:
  - `BGP_NEIGHBOR|<vrf>|<peer>`
  - `BFD_PEER_SINGLE_HOP|<peer>|<interface>|<vrf>|<local-address>`
  - `BFD_PEER_MULTI_HOP|<peer>|<interface>|<vrf>|<local-address>`
- **Steps:**
  1. Apply the sample configuration with `config load <file> -y`. Replace the addresses and interfaces with ones from the testbed, and configure the matching static peers on the neighbors.
  2. Check the rendered FRR configuration with `vtysh -c "show running-config"`.
  3. Check the session state.
  4. Set `enabled` to `false` in both `BFD_PEER_*` entries.
  5. Delete the `BFD_PEER_*` entries and the `bfd` and `bfd_check_ctrl_plane_failure` fields.
- **Expected:**
  - After step 2, the FRR configuration contains the commands shown in the sample.
  - After step 3:
    - All four sessions are Up and use the configured timers.
    - The static peers report `type` as `configured`, and the sessions created by BGP report `type` as `dynamic`.
  - After step 4, FRR renders `shutdown` and the static sessions report `status` as `shutdown`.
  - After step 5, the configuration is removed from FRR and the static sessions are deleted. `frrcfgd` logs no errors in syslog.

### 2. BGP with BFD Single-hop

#### TC-2.1 Session establishment on each peer type

- **Parametrize:** `peer_type` takes these values:
  - `routed_port`
  - `portchannel`
  - `subinterface` (`t0-backend`, `t1-backend`)
  - `vlan_interface` (T0, PTF peer)
  - `ipv6_link_local`
  - `unnumbered_interface`, configured with `neighbor <interface> interface remote-as <asn>` and `neighbor <interface> bfd`
- **Steps:**
  1. Enable BFD on the DUT and on the neighbor.
  2. Wait up to 30 seconds.
- **Expected:**
  - `show bfd peers json` reports:
    - `multihop` is `false`
    - `status` is `up`
    - `remote-id` is non-zero
    - `diagnostic` is `ok`
    - `type` is `dynamic`
    - `interface` matches the DUT interface
  - `peerBfdInfo` reports `type` as `single hop` and `status` as `Up`.
  - `control-packet-input` and `control-packet-output` increase.

#### TC-2.2 BFD session follows BGP configuration

- **Steps:**
  1. Remove `neighbor X bfd` on the DUT.
  2. Add `neighbor X bfd` back on the DUT.
  3. Remove the BGP neighbor from the DUT, then restore it with BFD enabled.
- **Expected:**
  - After step 1:
    - The DUT has no BFD session for the peer.
    - When the DUT deletes the session, it sends a final Down packet. The neighbor session therefore reports `status` as `down` and `diagnostic` as `neighbor signaled session down`, and the neighbor resets BGP once. BGP then re-establishes.
  - After step 2, the BFD session is recreated and comes Up on both sides.
  - After step 3, no BFD session remains for the removed neighbor. After the neighbor is restored, BGP is Established and BFD is Up.

#### TC-2.3 Fast failure detection with the link up

- **Precondition:** `neighbor <peer> timers` and `neighbor <peer> bfd strict` are configured for the peer under test.
- **Steps:**
  1. Select a prefix learned through ECMP from the peer under test and at least one other peer. Record:
     - the next hops in `APPL_DB:ROUTE_TABLE:<prefix>`
     - the ASIC_DB next hop of the route (a next-hop group and its member count)
  2. Start PTF traffic to the prefix and verify that packets egress on the interfaces of all ECMP members.
  3. Apply F1 for the peer under test.
- **Expected:**
  - The DUT session reports `status` as `down` and `diagnostic` as `control detection time expired`. This happens within DetectTime plus a 500 ms tolerance.
  - BGP to the peer goes down within DetectTime plus 2 seconds. This is well below the BGP hold timer.
  - For the peer, `lastNotificationReason` is `Cease/BFD Down` or `lastResetDueTo` is `BFD down initiated` (FRR 10.5 and later, when the DUT sends the Cease; see [FRR version dependencies](#frr-version-dependencies)).
  - BGP stays down while F1 is applied.
  - The next hop of the peer is removed from `APPL_DB:ROUTE_TABLE:<prefix>`.
  - In ASIC_DB, the next-hop group member count decreases by one. When only one path remains, the route points to a single next hop (`SAI_OBJECT_TYPE_NEXT_HOP`) instead of a next-hop group.
  - PTF traffic egresses only on the remaining ECMP interfaces. Traffic loss for the flows hashed to the failed path lasts no more than DetectTime plus 2 seconds. This value is a choice of this plan, and matches the allowance for BGP going down.
- **Recovery:**
  1. Remove F1.
  2. Verify that BFD comes Up and BGP returns to Established.
  3. Verify that `APPL_DB` and the ASIC_DB next-hop group return to the values recorded in step 1.
  4. Verify that PTF traffic egresses on all ECMP interfaces again.

#### TC-2.4 Link down detection

- **Steps:** Apply F3, using the fanout port that faces the DUT.
- **Expected:**
  - BFD goes Down and BGP goes down.
  - The routes are withdrawn.
  - After the link comes up, BFD and BGP recover.

#### TC-2.5 Remote AdminDown

- **Precondition:** The DUT runs FRR 10.7.0 or later, and the neighbors are SONiC or FRR. Otherwise, skip this test case.
- **Steps:**
  1. Apply F2 on the neighbor.
  2. Run `no shutdown` on the neighbor.
- **Expected:**
  - After step 1:
    - The neighbor session reports `status` as `shutdown`.
    - The DUT session reports `status` as `down`, `diagnostic` as `neighbor signaled session down`, and `remote-diagnostic` as `administratively down`.
    - On the DUT, `peerBfdInfo` reports `status` as `Admin Down`, and BGP remains Established. This follows RFC 5882 section 3.2.
  - After step 2, BFD comes Up on both sides, and BGP has remained Established throughout the test.

#### TC-2.6 Local BFD shutdown

- **Precondition:** The DUT and the neighbors are SONiC or FRR, and all of them run FRR 10.7.0 or later. Otherwise, skip this test case.
- **Steps:**
  1. On the DUT, run `bfd` / `peer <ip> ...` / `shutdown`. Use the same session key that `show bfd peers json` reports.
  2. Run `no shutdown`.
- **Expected:**
  - After step 1:
    - The DUT session reports `status` as `shutdown`.
    - On the DUT, `peerBfdInfo` reports `status` as `Admin Down`.
    - The neighbor session reports `remote-diagnostic` as `administratively down`.
    - BGP remains Established on both ends.
  - After step 2, BFD comes Up on both sides.

#### TC-2.7 Timer negotiation and runtime change

- **Parametrize:** `(transmit-interval, receive-interval, detect-multiplier)` on the DUT takes these values:
  - `(1000, 1000, 3)`
  - `(2000, 2000, 5)`
  - `(300, 300, 3)` and `(100, 100, 3)`, only with hardware neighbors (see [BFD timers by neighbor type](#bfd-timers-by-neighbor-type))
  - The neighbor uses different values in each case.
- **Steps:**
  1. With the session Up, change the timers on the DUT through the profile.
  2. Wait for the session to complete the poll sequence.
- **Expected:**
  - `transmit-interval`, `receive-interval`, and `detect-multiplier` match the configured values.
  - The `remote-*` fields match the values configured on the neighbor. Read the remote values only while the session is Up, because the remote timers are reported as 1000 ms before the session is Up.
  - DetectTime is `remote-detect-multiplier` multiplied by the larger of `receive-interval` and `remote-transmit-interval`. On FRR 10.7.0 and later, it equals the `detection-timeout` field.
  - The packet rate measured from `control-packet-output` over 30 seconds matches the larger of `transmit-interval` and `remote-receive-interval`. Allow for the 0 to 25 percent jitter in RFC 5880 section 6.8.7.
    - On `202511` (FRR 10.4.1) and `202605` (FRR 10.5.4), `bfdd` keeps sending at the old interval when the interval increases while the session is Up, so this check fails. FRR 10.6 and later have the fix ([FRRouting/frr PR 20210](https://github.com/FRRouting/frr/pull/20210)). The automation marks this check as an expected failure on these branches with [sonic-net/sonic-buildimage#31686](https://github.com/sonic-net/sonic-buildimage/issues/31686).
  - `session-down` does not change.

#### TC-2.8 BFD profile on a peer group

- **Steps:**
  1. Create BFD profile `P`.
  2. Apply `neighbor PEER_V4 bfd profile P` and `neighbor PEER_V6 bfd profile P`.
  3. Change `transmit-interval` in profile `P`.
- **Expected:**
  - All member sessions use the profile timers and options, such as `log-session-changes`. Do not check the `profile` field: FRR 10.4.1 does not report it for sessions created by BGP.
  - After step 3, all member sessions use the new value and `session-down` does not change.

#### TC-2.9 Passive mode

- **Precondition:** SONiC or FRR neighbors.
- **Steps:**
  1. Before BFD is enabled on the neighbor, enable `neighbor X bfd profile P` on the DUT, where profile `P` has `passive-mode`.
  2. Wait 10 seconds.
  3. Enable BFD on the neighbor.
- **Expected:**
  - After step 2:
    - the DUT session reports `passive-mode` as `true` and `status` as `down`
    - `control-packet-output` on the DUT is `0`
  - After step 3, the neighbor starts the session, and the session comes Up and remains stable.

#### TC-2.10 BFD for a BGP neighbor in a non-default VRF

- **Steps:**
  1. Create `Vrf1` and bind a DUT interface to it.
  2. Configure a BGP neighbor with `neighbor X bfd` under `router bgp <ASN> vrf Vrf1`.
  3. Apply F1 to the peer in `Vrf1`.
- **Expected:**
  - After step 2, `show bfd vrf Vrf1 peers json` reports the session with `vrf` set to `Vrf1` and `status` set to `up`.
  - After step 3, only the `Vrf1` session and its BGP neighbor go down, and the routes are withdrawn only from the `Vrf1` routing table.
  - Sessions in the default VRF are not affected.

### 3. Control Plane Delivery

#### TC-3.1 CACL delivers BFD for each local address type

- **Background:** On master, `caclmgrd` adds the BFD ACCEPT rule (UDP 3784 and 4784, IPv4 and IPv6) only after it receives a `SET` in `STATE_DB:BFD_SESSION_TABLE`. Only BfdOrch writes that table, for HW BFD sessions. FRR `bfdd` does not. The rule never covers UDP 3785. Without the rule, BFD packets to addresses that match an ip2me DROP rule are dropped. These addresses are:
  - the network address of each interface and loopback prefix, which is the DUT address of an IPv4 /31 link on `sonic-mgmt` topologies (for example 10.0.0.0 in `ansible/vars/topo_t1.yml`), and the Loopback0 address
  - the first host address of each VLAN prefix, which is the VLAN gateway

  This is a product gap: `caclmgrd` should allow BFD whenever `bfdd` runs. It is tracked in [sonic-net/sonic-host-services#571](https://github.com/sonic-net/sonic-host-services/issues/571) for the default mode, in which the fixture starts `bfdd`, and in [sonic-net/sonic-host-services#538](https://github.com/sonic-net/sonic-host-services/issues/538) for frrcfgd mode and `software_bfd` (open fix: [sonic-net/sonic-host-services#542](https://github.com/sonic-net/sonic-host-services/pull/542)).
- **Parametrize:** Local address type takes these values:
  - Loopback0 (multi-hop; requires the OVS flow prerequisite)
  - VLAN interface address (T0)
  - routed port address
  - PortChannel address
- **Steps:**
  1. Remove the BFD ACCEPT rule that the `bfd_cacl_allow` fixture added. Restart `caclmgrd`, and make sure that no HW BFD session exists.
  2. Bring up a BGP session with BFD for each local address type, without the rule.
  3. Capture `iptables -S INPUT` and `ip6tables -S INPUT`, and check the session state and `control-packet-input`.
  4. Add the rule again with the `bfd_cacl_allow` fixture, and repeat step 3.
- **Expected:**
  - After step 3 (master behavior):
    - There is no BFD ACCEPT rule.
    - Sessions whose DUT address matches an ip2me DROP rule stay Down, and their `control-packet-input` does not increase.
    - The target behavior is that all sessions are Up without the rule. The automation marks this check as an expected failure with [sonic-net/sonic-host-services#571](https://github.com/sonic-net/sonic-host-services/issues/571) on `202511` and `202605`, and on other branches while the issue is open.
  - After step 4:
    - The ACCEPT rule is present before the ip2me DROP rules, for IPv4 and IPv6.
    - All sessions are Up, and `control-packet-input` increases for every session.

#### TC-3.2 CACL rule persistence

- **Steps:**
  1. With the sessions Up and the `bfd_cacl_allow` rule in place, run `systemctl restart caclmgrd`.
  2. Re-add the rule with the fixture, and wait for the sessions to come Up.
  3. Add and remove an unrelated `CTRLPLANE` ACL table.
- **Expected:**
  - After step 1 (master behavior): `caclmgrd` re-renders the iptables rules without the BFD rule, and the sessions from TC-3.1 that depend on the rule go Down. The target behavior is that the rule is kept and the sessions stay Up. The automation marks this check as an expected failure with [sonic-net/sonic-host-services#571](https://github.com/sonic-net/sonic-host-services/issues/571) on `202511` and `202605`, and on other branches while the issue is open.
  - After step 2, the sessions are Up within 30 seconds.
  - After step 3, the result is the same as after step 1. The fixture re-adds the rule, and the sessions recover within 30 seconds.

#### TC-3.3 COPP handling of BFD packets

- **Background:**
  - The default COPP configuration has no BFD trap. BFD packets addressed to the DUT reach the CPU through the `ip2me` trap, in trap group `queue1_group1` with CIR 6000 pps and CBS 6000 packets. Source: lines 63-72 and 135-139 of [sonic-net/sonic-buildimage `files/image_config/copp/copp_cfg.j2`](https://github.com/sonic-net/sonic-buildimage/blob/master/files/image_config/copp/copp_cfg.j2).
  - Each trap group has one policer. `CoppOrch::getAttribsFromTrapGroup()` (lines 1207-1348) reads `cir` and `cbs` from the trap group, and `CoppOrch::createPolicer()` (lines 621-682) binds the policer to the trap group. Source: [sonic-net/sonic-swss `orchagent/copporch.cpp`](https://github.com/sonic-net/sonic-swss/blob/master/orchagent/copporch.cpp).
  - All traps in a group share the policer. A BFD flood above CIR is therefore policed together with the BFD packets of the real sessions, and the real sessions can go Down.
- **Configuration:** Step 2 applies this `config load` file. CIR 600 pps and CBS 600 packets are the values of `queue4_group2` in `copp_cfg.j2`, and of `PPS_LIMIT` in `ansible/roles/test/files/ptftests/py3/copp_tests.py` (lines 49-51).
  ```json
  {
      "COPP_GROUP": {
          "queue4_group_bfd": {
              "trap_action": "trap",
              "trap_priority": "4",
              "queue": "4",
              "meter_type": "packets",
              "mode": "sr_tcm",
              "cir": "600",
              "cbs": "600",
              "red_action": "drop"
          }
      },
      "COPP_TRAP": {
          "bfd": {
              "trap_ids": "bfd,bfdv6",
              "trap_group": "queue4_group_bfd",
              "always_enabled": "true"
          }
      }
  }
  ```
- **Measurements:**
  - R is the rate of the real BFD sessions: the sum of the `control-packet-input` deltas of all sessions over 30 seconds, divided by 30.
  - D is the BFD rate delivered to the CPU: the delta of the packet counter of the `bfd_cacl_allow` ACCEPT rule (`iptables -L INPUT -v -x -n`, or `ip6tables` for IPv6), divided by the measurement time.
  - The flood is BFD control packets from PTF: UDP destination port 3784, TTL 255, sent to the DUT address of the interface under test. The source is a PTF address that has no BFD session on the DUT, so `bfdd` discards the packets.
  - D during a flood is measured from 5 seconds after the flood starts to 5 seconds before it stops. This excludes the CBS burst, and is the same window as `copp_test()` in `copp_tests.py`.
- **Precondition:** R is no more than 60 pps, which is 10 percent of CIR. Otherwise, the test uses fewer sessions.
- **Steps:**
  1. With the default COPP configuration, bring up sessions as described in TC-2.1 and TC-4.1. Measure R.
  2. Apply the configuration above with `config load`, using the same method as the OSPF BFD fixture (`tests/ospf/conftest.py`). `always_enabled` is required, because `coppmgrd` installs a trap only when `always_enabled` is `true` or when a `FEATURE` entry with the same name is enabled, and there is no `bfd` feature.
  3. Below-CIR baseline: send the flood at 300 pps, which is half of CIR, for 60 seconds.
  4. Overload: on testbeds with hardware neighbors or a traffic generator, send the flood at 2000 pps for 30 seconds, then stop it. 2000 pps is the default `send_rate_limit` in `copp_tests.py` (lines 76-77).
- **Expected:**
  - After step 1, all sessions are Up.
  - After step 2:
    - `show copp configuration` reports the `bfd` and `bfdv6` traps with `HW Status` set to `installed`. If the platform does not install the traps, skip the rest of this test case.
    - BFD packets are counted on CPU queue 4.
    - The sessions remain Up.
  - After step 3:
    - No BFD packet is policed. Over the 60 seconds, the ACCEPT rule counter increases by the number of flood packets sent plus the sum of the `control-packet-input` deltas, within 1 percent. This tolerance is a choice of this plan.
    - `session-down` does not change on any session.
  - After step 4:
    - During the flood, D is between 540 and 780 pps, which is 0.9 to 1.3 times CIR. This is the range of `PPS_LIMIT_MIN` and `PPS_LIMIT_MAX` in `copp_tests.py`. It shows that the flood and the real BFD packets are policed together.
    - Sessions can go Down during the flood, because the real BFD packets share the policer. The test records the `session-down` deltas, and does not count them as unexpected flaps.
    - `bfdd` keeps running, and no core file is produced.
    - Within 30 seconds after the flood stops, all sessions are Up and all BGP sessions are Established. After that, `session-down` does not change for 60 seconds.

#### TC-3.4 Single-hop TTL check

- **Steps:**
  1. Configure a static single-hop peer on the DUT: `peer <ptf_ip> interface <ifname>`.
  2. Have the PTF peer send control packets with TTL 254.
  3. Repeat with TTL 255.
- **Expected:**
  - With TTL 254, the DUT session does not come Up. On FRR 10.7.0 and later, `controlPacketBadInput` increases. This follows RFC 5881 section 5.
  - With TTL 255, the session comes Up.

### 4. BGP with BFD Multi-hop

#### TC-4.1 Multi-hop session between loopbacks

- **Precondition:** The OVS flow prerequisite in [Testbed](#testbed), when the neighbor is a VM or container. This also applies to TC-4.2 and TC-4.3.
- **Steps:**
  1. Configure eBGP between the Loopback0 addresses with `ebgp-multihop 2`.
  2. Configure `neighbor <loopback> bfd`.
- **Expected:**
  - The DUT session reports:
    - `multihop` is `true`
    - `local` is the DUT Loopback0 address
    - `minimum-ttl` is `254`. For sessions created by BGP, `bfdd` sets the minimum TTL to 256 minus the `ebgp-multihop` value.
    - `status` is `up`
  - `peerBfdInfo` reports `type` as `multi hop` and `status` as `Up`.
  - BFD control packets use UDP destination port 4784.

#### TC-4.2 Multi-hop failure detection

- **Steps:** Repeat TC-2.3 with F1 applied to UDP port 4784.
- **Expected:** The results match TC-2.3.

#### TC-4.3 ECMP path change

- **Steps:**
  1. Provide at least two ECMP paths to the remote loopback.
  2. Use F5 to remove the active next hop.
  3. Remove all next hops.
- **Expected:**
  - After step 2:
    - With timers of at least 600 ms, as recommended in HLD section 3.1.4, the session remains Up and `session-down` does not change.
    - `APPL_DB:ROUTE_TABLE` for the remote loopback lists only the remaining next hops.
  - After step 3, the session goes Down within DetectTime.

#### TC-4.4 Minimum TTL for multi-hop

- **Steps:**
  1. Configure a static multi-hop peer on the DUT: `peer <ptf_ip> multihop local-address <dut_loopback>` with `minimum-ttl 254`.
  2. Have the PTF peer send control packets with TTL 253.
  3. Repeat with TTL 254.
- **Expected:**
  - With TTL 253, the session does not come Up. On FRR 10.7.0 and later, `controlPacketBadInput` increases.
  - With TTL 254, the session comes Up.

### 5. LAG

#### TC-5.1 LAG member flap

- **Applicable topologies:** Topologies with multi-member PortChannels.
- **Steps:**
  1. Use F4 to remove one PortChannel member at a time.
  2. Restore each member.
  - Run the test with the default timers for the neighbor type, and, with hardware neighbors, with 600 ms x 3 timers. HLD section 3.1.3 recommends a timeout of at least 600 ms.
- **Expected:**
  - BFD and BGP remain Up.
  - `session-down` does not change.
  - Traffic loss is no more than 1 second for the flows hashed to the removed member. This value is a choice of this plan.

#### TC-5.2 Last LAG member down

- **Steps:**
  1. Shut down all PortChannel members.
  2. Restore the PortChannel members.
- **Expected:**
  - After step 1, BFD goes Down, BGP goes down, and the routes are withdrawn.
  - After step 2, all sessions recover.

### 6. Resiliency and Platform Events

In default mode, `bfdd` and the BFD configuration are not restored after a `bgp` container restart or a reboot. The fixture restores them after each of these events, and the test then checks recovery. In frrcfgd mode, the test checks that they are restored automatically.

#### TC-6.1 bfdd restart

- **Steps:**
  1. Kill `bfdd`.
  2. Start `bfdd` again. In frrcfgd mode, use `supervisorctl start bfdd`.
- **Expected:**
  - All sessions return to Up within 30 seconds.
  - Each BGP neighbor is reset at most once.
    - On all branches, bgpd keeps the cached BFD state Up while `bfdd` is down. When `bfdd` is back, the first Down of each new session resets BGP once more for every neighbor that re-established BGP while `bfdd` was down (`BFD down initiated` on FRR 10.5 and later; see [FRR version dependencies](#frr-version-dependencies)). The automation marks this check as an expected failure with [sonic-net/sonic-buildimage#31848](https://github.com/sonic-net/sonic-buildimage/issues/31848), and removes the mark when the issue is fixed.
  - No stale sessions remain.

#### TC-6.2 bgp container restart

- **Steps:** Run `systemctl restart bgp`.
- **Expected:**
  - In frrcfgd mode, `bfdd` is running and the BFD configuration is restored without any action from the test.
  - In both modes, all BGP and BFD sessions are Up after recovery.

#### TC-6.3 Configuration persistence

- **Precondition:** frrcfgd mode. Otherwise, skip this test case.
- **Steps:**
  1. Configure BGP-BFD through CONFIG_DB as described in TC-1.2.
  2. Run `config save -y` and `config reload -y`.
  3. Add another BFD entry without saving and run `config reload -y`.
- **Expected:**
  - After step 2, the saved BFD configuration is restored and all sessions are Up.
  - After step 3, the unsaved entry is not restored.

#### TC-6.4 Warm reboot with BGP Graceful Restart (T0)

- **Background:**
  - The SONiC BGP template enables GR on T0 devices (`ToRRouter`).
  - `bfdd` runs in the control plane, so it stops sending packets during a warm reboot.
  - FRR sends the C bit only when `neighbor X bfd check-control-plane-failure` is configured on that side.
  - A neighbor configured with `neighbor <dut> bfd check-control-plane-failure` ignores BFD Down from the DUT when:
    - GR is negotiated with the DUT
    - the C bit received from the DUT is `0`
  - In that case the neighbor keeps the DUT routes through GR instead of resetting BGP.
- **Precondition:** SONiC or FRR neighbors.
- **Steps:**
  1. Configure the neighbors with `neighbor <dut> bfd check-control-plane-failure`. Do not configure it on the DUT.
  2. On each neighbor, verify that GR is negotiated with the DUT in `show bgp neighbors <dut> graceful-restart json`.
  3. Capture BFD control packets sent by the DUT and verify that the C bit is `0`.
  4. Start continuous traffic and run `warm-reboot`.
  5. During the warm reboot window, check `show bfd peers json` and `show bgp ipv4 unicast` on the neighbors.
  6. After reboot, restore `bfdd` and the BFD configuration in default mode.
- **Expected:**
  - In step 5:
    - the neighbor BFD session for the DUT is `down`
    - the DUT routes are kept on the neighbors as stale routes
  - Data plane disruption is within the limit used by the existing warm-reboot test for the same topology: the `--reboot_limit` option of `tests/common/fixtures/advanced_reboot.py`, passed to the advanced-reboot PTF test as `reboot_limit_in_seconds`. Without the option, the fixture uses 0 seconds for `warm-reboot` on physical testbeds (no data plane downtime) and 215 seconds on KVM. The 30-second default applies only to the other reboot types.
  - After reboot, BFD and BGP return to Up, and the stale routes are refreshed.

#### TC-6.5 Fast reboot and cold reboot

- **Expected:**
  - After the fixture restores `bfdd` and the BFD configuration (default mode), or automatically (frrcfgd mode), all BGP-BFD sessions are Up within the topology boot time.
  - No core files are produced.

#### TC-6.6 T2 chassis events

- **Steps:**
  1. Reboot one linecard.
  2. Reboot the supervisor.
  3. Run `config reload` on a linecard.
  4. On a multi-ASIC linecard, shut down one ASIC namespace.
- **Expected:**
  - The remote peers detect BFD Down only for sessions on the affected linecard or ASIC.
  - Sessions on other linecards remain Up.
  - All sessions recover after the fixture restores BFD where needed.

### 7. Scale and Stability

#### TC-7.1 64 single-hop sessions at 100 ms x 3

- **Precondition:** Hardware neighbors or a hardware traffic generator that can keep 100 ms timers (see [BFD timers by neighbor type](#bfd-timers-by-neighbor-type)). Otherwise, skip this test case.
- **Steps:**
  1. Bring up 64 IPv4 and 64 IPv6 single-hop BGP-BFD sessions.
  2. Soak for 30 minutes. During the soak, sample `vtysh -c "show memory bfdd"` every 60 seconds. Take the first sample when all sessions are Up.
- **Expected:**
  - All sessions are Up within 60 seconds.
  - No session flaps during the soak: `session-down` does not change.
  - `bgpd` memory passes the `frr_bgp` monitor of the `memory_utilization` plugin. The monitor runs `vtysh -c "show memory bgp"` only before and after the test case (`pytest_runtest_setup()` and `pytest_runtest_teardown()` in `tests/common/plugins/memory_utilization/__init__.py`). The `used` value must not increase by more than the larger of 50 percent and 64 MB, and must stay below 256 MB (`frr_bgp` in `memory_utilization_dependence.json`, lines 176-193).
  - `bfdd` memory: the plugin does not monitor `bfdd`, so the test checks the samples from step 2. The test parses the `used` value in MB with `parse_frr_memory_output()` (`memory_utilization.py`, lines 760-834).
    - Every sample is below 256 MB, the same high threshold as `frr_bgp`.
    - The last sample is no more than the larger of 10 percent and 1 MB above the first sample. This limit is a choice of this plan: the session count does not change during the soak, so `bfdd` memory should stay flat.
  - The average CPU of the `bgp` container during the soak is reported. The limit is an open question (Q5).

#### TC-7.2 64 multi-hop sessions at 200 ms x 3

- **Precondition:** Same as TC-7.1. With VM or container neighbors, the OVS flow prerequisite is also needed.
- **Expected:** Same as TC-7.1.

#### TC-7.3 Partial failure at scale

- **Steps:**
  1. With 64 sessions Up, using the default timers for the neighbor type, apply F1 to half of the peers.
  2. Remove F1.
  3. Shut down a LAG member that carries several sessions.
- **Expected:**
  - Only the targeted sessions go Down, each within DetectTime plus tolerance.
  - No other sessions flap.
  - All sessions recover.

#### TC-7.4 Echo mode at scale

- **Background:** The FRR sources are at tag frr-10.7.1.
  - FRR sends an IPv4 echo packet to its own local address, with the MAC address of the peer and TTL 255. The peer routes the packet back, and `bfdd` accepts only a returned packet with TTL 254. Any peer that routes the packet back can loop IPv4 echo. Source: `ptm_bfd_echo_fp_snd()` (lines 215-297) and `bfd_recv_ipv4_fp()` (lines 557-634) in [FRRouting/frr `bfdd/bfd_packet.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bfdd/bfd_packet.c).
  - FRR sends an IPv6 echo packet to the peer address, so the peer must reflect it. `bp_bfd_echo_in()` (lines 1463-1571 of the same file) reflects an IPv6 echo packet with hop limit 254, and only for a known session. The `echo-mode` command warns that IPv6 echo works only when the peer is also FRR (`bfd_peer_echo`, lines 880-905 of [FRRouting/frr `bfdd/bfdd_cli.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bfdd/bfdd_cli.c)).
  - `bfdd` sends echo packets only while the peer advertises a non-zero Required Min Echo RX Interval. The echo transmit interval is the larger of the local echo transmit interval and the remote echo receive interval. The echo detection time is `remote-detect-multiplier` multiplied by the echo transmit interval. Source: `bs_echo_timer_handler()` (lines 1613-1655) and `ptm_bfd_echo_start()` (lines 726-734) in [FRRouting/frr `bfdd/bfd.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bfdd/bfd.c).
  - The default echo transmit and receive intervals are 50 ms (`BFD_DEF_DES_MIN_ECHO_TX` and `BFD_DEF_REQ_MIN_ECHO_RX`, lines 502-503 of [FRRouting/frr `bfdd/bfd.h`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bfdd/bfd.h)). With multiplier 3, the echo detection time is then 150 ms. This is below the timer policy for VM and container neighbors, so the test sets the echo interval explicitly.
- **Precondition:**
  - The `bfd_cacl_allow` rule includes UDP 3785.
  - With VM or container neighbors, the OVS flow prerequisite is needed for IPv4 echo.
  - IPv6 echo needs SONiC neighbors, or PTF-emulated peers with the echo reflector described in [Automation Notes](#automation-notes). With EOS neighbors (`eos` or `ceos`), skip the IPv6 variant.
- **Configuration:** Apply this profile on the DUT and on SONiC neighbors. `<T>` and `<E>` are the default timer for the neighbor type (see [BFD timers by neighbor type](#bfd-timers-by-neighbor-type)): 1000 with VM, container, and PTF-emulated peers, and 300 with hardware neighbors. `echo-interval` sets both the echo transmit interval and the echo receive interval (`bfd_peer_echo_interval`, lines 914-936 of `bfdd/bfdd_cli.c`).
  ```
  bfd
   profile ECHO
    transmit-interval <T>
    receive-interval <T>
    detect-multiplier 3
    echo-mode
    echo-interval <E>
  ```
  With EOS neighbors, only the DUT profile sets `<E>`. The DUT echo transmit interval is still at least `<E>`, because it is the larger of the local and remote values.
- **Steps:**
  1. Bring up 64 single-hop sessions with the `ECHO` profile. When the testbed has fewer neighbors, add PTF-emulated peers.
  2. While the sessions are Up, read `show bfd peers json`.
  3. Measure `echo-packet-output` and `echo-packet-input` in `show bfd peers counters json` over 30 seconds.
  4. Soak for 30 minutes.
- **Expected:**
  - After step 2, for each session:
    - `echo-transmit-interval` and `echo-receive-interval` are `<E>`.
    - `remote-echo-receive-interval` is `<E>` for SONiC neighbors and PTF-emulated peers.
    - If `remote-echo-receive-interval` is `0` for an EOS neighbor, the DUT does not send echo to it. The test skips the echo checks for that neighbor.
  - After step 3, for each session:
    - `echo-packet-output` increases by 30 to 40 with `<E>` 1000, and by 100 to 133 with `<E>` 300. Each interval is jittered to 75 to 100 percent of the nominal value (`ptm_bfd_start_xmt_timer()`, lines 545-575 of `bfdd/bfd.c`; RFC 5880 section 6.8.7). When an EOS neighbor advertises a larger `remote-echo-receive-interval`, the nominal value is that interval.
    - `echo-packet-input` increases by the same number, plus or minus 1 packet in flight.
  - During the soak:
    - `session-down` does not change on any session.
    - No session reports `diagnostic` as `echo function failed` (`diag2str()`, line 1928 of `bfdd/bfd.c`).

### 8. Static BFD Peers and Negative Cases

#### TC-8.1 Static BFD peers

- **Parametrize:**
  - `peer <ip> interface <ifname>`
  - `peer <ip> local-address <ip>`
  - `peer <ip> multihop local-address <ip>`, which requires the OVS flow prerequisite with VM or container neighbors
- **Steps:**
  1. Configure each static peer on the DUT and on the neighbor.
  2. Check the `show` output.
  3. Remove the configuration.
- **Expected:**
  - Each session comes Up and reports `type` as `configured`.
  - `show bfd peers json` reports `interface`, `local`, and `multihop` as configured.
  - After step 3, the session is deleted.

#### TC-8.2 Invalid control packets

- **Steps:** From PTF, send control packets toward an existing session. Use the DUT session `id` as Your Discriminator so that each packet matches the session. Each packet has one invalid field:
  - version 0
  - detect multiplier 0
  - Length field less than 24
  - multipoint (M) bit set
  - My Discriminator 0
  - TTL lower than 255 for a single-hop session
- **Expected:**
  - The session remains Up and `session-down` does not change.
  - `bfdd` remains running.
  - On FRR 10.7.0 and later, `controlPacketBadInput` increases for each invalid packet. This follows RFC 5880 section 6.8.6.

### 9. Coexistence with HW BFD

#### TC-9.1 FRR bfdd and HW BFD on the same DUT

- **Applicable platforms:** Platforms that support HW BFD, using the same skip conditions as `tests/bfd/test_bfd.py`. Skipped when `SYSTEM_DEFAULTS|software_bfd` is enabled, because BfdOrch sessions then run in FRR `bfdd`.
- **Steps:**
  1. Bring up FRR BGP-BFD sessions as described in TC-2.1.
  2. Create HW BFD sessions toward PTF to different peers, using the same method as `tests/bfd/test_bfd.py`.
  3. Remove the HW BFD sessions.
- **Expected:**
  - The FRR and HW sessions are Up at the same time.
  - FRR sessions do not flap when HW sessions are added or removed.

### 10. Observability

#### TC-10.1 Syslog, counters, and techsupport

- **Steps:**
  1. Enable `log-session-changes` in the BFD profile used by the sessions.
  2. Bring a session Up.
  3. Apply F1 and remove it.
  4. Apply F2 and remove it.
  5. Run `show techsupport`.
- **Expected:**
  - Syslog contains `Session-Change:` messages for each transition into and out of Up:
    - Down caused by F1 has `reason:control-expired`.
    - Down caused by F2 has `reason:neighbor-down`.
  - `session-up` and `session-down` in `show bfd peers counters json` increase by the number of transitions caused by the test.
  - The techsupport archive contains the `frr.bfd.peers`, `frr.bfd.peers.counters`, `frr.bfd.peers.json`, and `frr.bfd.peers.counters.json` files.

## Requirements Traceability

This table maps the requirements in the [SONiC BFD HLD](https://github.com/sonic-net/SONiC/blob/master/doc/bfd/BFD_Enhancement_HLD.md) to the test cases in this plan.

| HLD section | Requirement | Test cases |
| ----------- | ----------- | ---------- |
| 1.1, item 1 | Monitor forwarding path failure for BGP neighbors | TC-2.3, TC-2.4, TC-4.2, TC-5.2 |
| 1.1, item 2 | Single-hop sessions | TC-2.1 to TC-2.10, TC-3.4 |
| 1.1, item 3 | Multi-hop sessions | TC-4.1 to TC-4.4, TC-7.2 |
| 1.1, item 4 | Asynchronous mode | TC-2.1, TC-2.7 |
| 1.1, item 5 | Echo mode | TC-7.4, [BFD echo mode test plan](../BFD-echomode-test-plan.md) |
| 1.1, items 6 and 7 | IPv4 and IPv6 | All test cases run for both address families |
| 1.1, item 8; 3.1.3 | LAG interfaces | TC-2.1 (`portchannel`), TC-5.1, TC-5.2 |
| 1.1, item 9; 3.1.4 | ECMP paths for multi-hop sessions | TC-4.3 |
| 1.1, item 10; 1.4; 6 | FRR container restart and warm reboot | TC-1.1, TC-6.1, TC-6.2, TC-6.4 |
| 1.1, item 11; 1.3; 7 (Scalability) | 64 sessions | TC-7.1 to TC-7.4 |
| 1.1, item 12 | 300 ms minimum detection time | TC-2.7 and TC-7.1, with hardware neighbors. TC-2.3 checks the detection time with the default timers for the neighbor type. |
| 1.2; 3.2 | Configuration and show commands in FRR | TC-1.2, TC-2.6 to TC-2.8, TC-8.1, TC-10.1 |
| 7 (BFD packet trapping to CPU) | BFD trapping to CPU and COPP | TC-3.1 to TC-3.3 |
| 8 | Enable and disable `bfdd` | TC-1.1 |
| 9, unit tests 97 and 98 | Configuration save and reload | TC-6.3 |
| 9, unit tests 128 to 132 | Logging | TC-10.1 |
| 9, unit tests 133 to 137 | Interoperability with third-party devices | TC-2.1 and TC-2.7 with EOS neighbors |

## Topology Applicability Matrix

| Test case group | t0 | t1, t1-lag | t2 | Notes |
| --------------- | -- | ---------- | -- | ----- |
| 1 Enablement and configuration | Y | Y | Y | TC-1.2 requires frrcfgd mode |
| 2 Single-hop | Y | Y | Y | `vlan_interface` on t0 only; `subinterface` on `t0-backend` and `t1-backend` only |
| 3 Control plane | Y | Y | Y | Per ASIC namespace on multi-ASIC devices |
| 4 Multi-hop | Y | Y | Y | OVS flow prerequisite with VM or container neighbors |
| 5 LAG | Y | t1-lag | Y | Skipped on topologies without PortChannels |
| 6 Resiliency | Y | Y | Y | TC-6.3 requires frrcfgd mode; TC-6.4 runs on t0 only; TC-6.6 runs on t2 only |
| 7 Scale | Y | Y | Y | TC-7.1 and TC-7.2 need hardware neighbors or a traffic generator; the IPv6 variant of TC-7.4 needs SONiC neighbors or PTF-emulated peers |
| 8 Static and negative | Y | Y | Optional | Requires PTF |
| 9 Coexistence | Optional | Y | Optional | Requires HW BFD support; skipped when `software_bfd` is enabled |
| 10 Observability | Y | Y | Y | |

The proposed KVM subset for PR testing is:

- TC-1.1
- TC-2.1
- TC-2.3
- TC-3.1
- TC-4.1, with the OVS flow prerequisite
- TC-6.2

## Estimated Run Time

The estimates are for one DUT on a `t1-lag` testbed, for both address families, including setup and teardown. Groups marked long-running should be scheduled separately from PR and nightly runs.

| Test case group | Estimated run time | Long-running |
| --------------- | ------------------ | ------------ |
| 1 Enablement and configuration | 10 minutes | No |
| 2 Single-hop | 40 minutes | No |
| 3 Control plane | 20 minutes | No |
| 4 Multi-hop | 20 minutes | No |
| 5 LAG | 15 minutes | No |
| 6 Resiliency | 90 minutes (reboots and T2 chassis events) | Yes |
| 7 Scale | 120 minutes (three 30-minute soaks) | Yes |
| 8 Static and negative | 15 minutes | No |
| 9 Coexistence | 15 minutes | No |
| 10 Observability | 10 minutes | No |

## Automation Notes

- Proposed module: `tests/bfd/test_bfd_bgp.py`.
- Add these shared fixtures in `tests/bfd/conftest.py`:
  - `enable_bfdd`, which detects the FRR configuration mode, skips the test in unsupported modes, checks that `bfdd` is not already running in default mode, and starts `bfdd` when needed
  - `bgp_bfd_peers`
  - `bfd_packet_drop`, which implements F1 as a context manager
  - `bfd_cacl_allow`, a function-scoped fixture used by every test case. It adds the BFD ACCEPT rule when the rule is not present, and re-adds it after `caclmgrd` re-renders the iptables rules. TC-3.1 removes the rule for its own baseline.
  - `bfd_ovs_flows`, which adds the OVS flows for UDP 4784 and IPv4 UDP 3785 on the test server, and removes them on teardown
  - `restore_bgp_bfd_config`
- Extend the PTF `bfd_responder.py` for TC-3.3, TC-3.4, TC-4.4, TC-7.4, TC-8.2, and PTF-emulated scale peers. The current responder handles only multi-hop packets (UDP 4784) and always sends TTL 255. It needs:
  - single-hop support (UDP 3784)
  - a configurable TTL
  - the ability to send invalid packets
  - a BFD control packet flood at a fixed rate, for TC-3.3
  - an echo reflector, for TC-7.4. The responder advertises Required Min Echo RX Interval `<E>` in its control packets. It sends each IPv4 echo packet from the DUT back with the MAC addresses swapped and TTL 254. It sends each IPv6 echo packet back with the addresses swapped and hop limit 254, as `bp_bfd_echo_in()` does in FRR.
- When configuring a `bfd` / `peer` node for a session created by BGP, use the exact key from `show bfd peers json`: `peer`, `local`, `interface`, `vrf`, and `multihop`.
- Use `get_vtysh_cmd_for_namespace()` on multi-ASIC devices.
- Configure neighbors through `nbrhosts`.
- Parse JSON output instead of text. Fall back to computed values when an FRR 10.7 field is not present; see [FRR version dependencies](#frr-version-dependencies).
- Assert data plane changes through `APPL_DB:ROUTE_TABLE` and the ASIC_DB next-hop group members, and confirm them with PTF egress checks.
- `APPL_DB:ROUTE_TABLE` keys for host routes have no prefix length, for example `ROUTE_TABLE:10.2.0.2` for `10.2.0.2/32`.
- Measure detection time with DUT syslog timestamps and PTF captures, with a wider tolerance on KVM testbeds.
- Use `wait_until` instead of fixed sleeps.
- Do not write test keys to `STATE_DB:BFD_SESSION_TABLE`. A `SET` in that table makes `caclmgrd` allow BFD for the rest of its lifetime, which would hide the gap that TC-3.1 checks and affect other modules.
- `caclmgrd` renders its iptables rules when it starts and when ACL, `FEATURE`, `STATE_DB:BFD_SESSION_TABLE`, and some other tables change. It does not re-render when interface or loopback addresses are added. For TC-3.1 and TC-3.2, restart `caclmgrd` after the test addresses are configured, so that the rules match the configuration under test.
- Add the `bfdd` and `bgpd` messages that are expected from intentional failures to the loganalyzer ignore list when they match the loganalyzer error patterns.
- Register these skips in `tests/common/plugins/conditional_mark/tests_mark_conditions.yaml`:
  - FRR version dependencies
  - frrcfgd mode
  - neighbor type
  - platform and topology

## Open Questions for Reviewers

1. In default mode, `bfdd` is not defined in the `bgp` container supervisord configuration. Should BFD for BGP be supported only in frrcfgd mode? Or should `bfdd` be added to the default supervisord configuration so that sessions survive a `bgp` container restart and reboot?
2. Without `neighbor <peer> bfd strict`, BGP re-establishes while BFD is still down. Should the BFD for BGP tests always configure `bfd strict`, or should they test both modes?
3. On FRR versions earlier than 10.7.0, a neighbor without explicit `timers` waits 30 seconds before BGP is reset on BFD Down. Should the tests require explicit timers on those branches?
4. Should the default COPP configuration include a dedicated `bfd` trap, or should the trap be added only by tests that need it?
5. TC-7.1 checks `bgpd` memory with the `frr_bgp` monitor of the `memory_utilization` plugin, and `bfdd` memory with samples taken during the soak. What CPU limit should the scale soak use for the `bgp` container?
6. For TC-6.4, should the plan also define the expected behavior when the neighbors do not configure `check-control-plane-failure`? In that case, BFD Down during warm reboot resets BGP on the neighbors, and route retention depends on the GR and BGP notification handling of the neighbor.

## References

- [SONiC BFD HLD](https://github.com/sonic-net/SONiC/blob/master/doc/bfd/BFD_Enhancement_HLD.md)
- RFC 5880, Bidirectional Forwarding Detection
- RFC 5881, BFD for IPv4 and IPv6 (Single Hop)
- RFC 5882, Generic Application of BFD
- RFC 5883, BFD for Multihop Paths
- RFC 9384, A BGP Cease NOTIFICATION Subcode for Bidirectional Forwarding Detection (BFD)
- [FRR BFD documentation](https://docs.frrouting.org/en/latest/bfd.html)
- [BFD echo mode test plan](../BFD-echomode-test-plan.md)
- [BFD and OSPF test plan](../BFD-OSPF-test-plan.md)
