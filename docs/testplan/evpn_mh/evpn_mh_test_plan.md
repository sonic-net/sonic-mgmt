# EVPN Multihoming Test Plan

## Related documents

| Document | Link |
| --- | --- |
| SONiC EVPN VXLAN Multihoming design | [Feature design][evpn-hld] |
| Standard `dualtor-aa` testbed | [Topology definition][dualtor-aa] |
| EVPN multihoming test automation | [sonic-mgmt PR #29067][automation] |
| Related VXLAN and EVPN tests | [sonic-mgmt PR #28581][vxlan-tests] |
| EVPN MAC synchronization over FPM | [SONiC implementation][mac-over-fpm] |

## Overview

This plan covers 13 tests for all-active EVPN VXLAN multihoming. In this setup,
a host connects to two switches and can use both links. The tests check
forwarding within a VLAN, IPv4 routing between VLANs, which switch forwards
flooded traffic, how traffic uses multiple paths, and what happens after a link
goes down, a configuration reloads, or a switch reboots. The Packet Test
Framework (PTF) sends and checks packets built with Scapy.

### Scope

The automation sets up EVPN on the standard `dualtor-aa` testbed and restores
the testbed after each run. The traffic checks cover Layer 2 frames and IPv4
packets. The reload and reboot tests also check that IPv6 routes return.
Standalone IPv6 traffic tests are outside this plan's scope.

The [related VXLAN suite][vxlan-tests] also checks EVPN Type 2 and Type 3
routes, VLAN and MAC removal, and routing between VLANs. On `dualtor-aa`,
this plan also checks Ethernet Segment and designated forwarder (DF) behavior,
forwarding to a multihomed host through both ToRs, and recovery after a link
or ToR fails.

### Scale and performance

This plan checks packet forwarding and recovery on one testbed. Line-rate
forwarding, latency, congestion, and scale are outside its scope. Packet
limits and observation times are pass criteria for these tests.

### Related DUT CLI commands

These are the main commands the automation uses on the SONiC devices under
test (DUTs). The FRRouting (FRR) `show` commands run through `vtysh`.

| Command | What it does |
| --- | --- |
| **Configuration commands** | |
| `config portchannel add`, `config portchannel del`, `config portchannel member add`, `config portchannel member del` | Create, remove, or rebuild a PortChannel and its member link. |
| `config interface sys-mac add`, `config interface sys-mac remove`, `config interface evpn-esi add`, `config interface evpn-esi del` | Set or remove the system MAC and Ethernet Segment ID on a PortChannel. |
| `config vlan add`, `config vlan del`, `config vlan member add`, `config vlan member del`, `config vlan static-anycast-gateway enable` | Set up the VLANs, add or remove a port from a VLAN, and enable the shared gateway. |
| `config vxlan evpn_nvo add`, `config vxlan map add`, `config vxlan map del`, `config vrf add`, `config vrf add_vrf_vni_map`, `config interface vrf bind`, `config interface ip add` | Set up the VXLAN and routing configuration used by the tests. |
| `config interface shutdown`, `config interface startup` | Shut and restore a link or a PortChannel. |
| `evpn mh es-df-pref <value>`, `no evpn mh es-df-pref` | Set or clear the DF preference on a PortChannel in FRR. |
| `config fdb mac-sync-mode fpm` | Select FPM for MAC synchronization on each ToR in an FPM run. |
| `config checkpoint`, `config rollback`, `config save -y` | Save the starting configuration, restore it after the suite, and save the test configuration before a reload or reboot. |
| `config reload -y`, `reboot` | Reload the saved configuration or cold-reboot the selected ToR through the test framework. |
| **Show commands** | |
| `show interface status <interface>` | Check that the port or PortChannel is up or down. This command runs in the SONiC CLI. |
| `show evpn es json`, `show evpn vni json` | Check the Ethernet Segments, DF roles, and VXLAN network identifiers (VNIs). |
| `show bgp l2vpn evpn summary json` | Check the EVPN BGP sessions. |
| `show bgp l2vpn evpn route type macip json`, `show bgp l2vpn evpn route type multicast json`, `show bgp l2vpn evpn route type prefix json` | Check EVPN Type 2, Type 3, and Type 5 routes. |
| `show ip route <remote-vtep>/32 json`, `show bgp vrf <vrf> <ipv4-or-ipv6> unicast json` | Check the paths to the remote VTEP and the tenant routes after recovery. |

### Related DUT configuration files

| File | How the test uses it |
| --- | --- |
| `/etc/sonic/config_db.json` | Holds the saved SONiC configuration. The suite checks that the test settings survive a reload or reboot and that cleanup restores the original configuration. |

The fixtures build and save the test configuration on the ToRs during setup.

### Related SAI APIs

Direct Switch Abstraction Interface (SAI) API checks are N/A. The suite
checks EVPN forwarding through switch state and PTF packets. The
[feature design][evpn-hld] describes the related SAI objects.

## Test structure

### Setup configuration

The two SONiC top-of-rack switches (ToRs) are VXLAN tunnel endpoints (VTEPs).
H1 and H2 each combine one link to each ToR into a single logical link using
the Link Aggregation Control Protocol (LACP). Each host's links form a separate
Ethernet Segment (ES). For each segment, both ToRs use the same LACP system MAC
and Ethernet Segment Identifier (ESI). H1 and H2 have different values from each
other. SH1 connects only to the upper ToR. PTF acts as all five hosts.

Each Ethernet Segment has a designated forwarder (DF). For broadcast, unknown
unicast, and multicast (BUM) traffic from a remote VTEP, the DF forwards packets
to the host and the other ToR (the non-DF) suppresses its copy.

```text
         H3 (VLAN 10)            H4 (VLAN 20)
                      \          /
                tagged PTF backplane
                            |
                  ARISTA04T1 (remote VTEP)
                            |
            shared VM backplane (VLAN 4094 transit)
                   /        |        \
            ARISTA01T1  ARISTA02T1  ARISTA03T1
                   each connects to both ToRs

          PE1 (upper ToR)                     PE2 (lower ToR)
                |                                   |
                +-- pair 0 -- H1 LACP -- pair 27 ---+
                +-- pair 25 - H2 LACP -- pair 26 ---+
                |
              pair 1
                |
           SH1 (VLAN 10)
```

| Role | Testbed connections and settings |
| --- | --- |
| H1 / ES-H1 | Server pair 0 on PE1 and pair 27 on PE2, `PortChannel105`, VLAN 10 |
| H2 / ES-H2 | Server pair 25 on PE1 and pair 26 on PE2, `PortChannel100`, VLAN 10 |
| SH1 | Server pair 1 uses only PE1 during the test, VLAN 10 |
| H3 and H4 | One shared PTF link. H3 uses VLAN tag 10 and H4 uses VLAN tag 20. |
| VXLAN networks | VLAN 10 uses Layer 2 VXLAN network identifier (VNI) 5010. VLAN 20 uses Layer 2 VNI 5020. The tenant's separate routing table (VRF) uses Layer 3 VNI 5030. |

The pair numbers come from `dualtor-aa`. The automation looks up the matching
switch interfaces and PTF ports on the selected testbed.

Once routes through ARISTA01T1, ARISTA02T1, and ARISTA03T1 are ready, the tests
turn off the BGP sessions on the direct links between ARISTA04T1 and the ToRs.
Each ToR must then have three IP paths to ARISTA04T1, one through each of those
three neighbors. ARISTA04T1 uses these paths to establish a separate multihop
BGP EVPN session from its loopback address to each ToR's loopback address.
The ToRs also have an EVPN session with each other.

#### Prerequisites and operating modes

- **SONiC switches.** Both ToRs must report `asic_type=cisco-8000`, use
  `frrcfgd` to manage FRR configuration, and support EVPN, VXLAN, and LACP.
  The current automation skips the testbed if either ToR reports `asic_type=vs`.
- **EOS neighbors and testbed.** The EOS switches must support their routing
  and VXLAN roles. The testbed must provide the shared PTF link, the bridges
  for host and transit traffic, and the standard mux and NIC controls.
- **Kernel mode (default test run).** FRR's Zebra and SONiC's `fdbsyncd`
  exchange EVPN MAC updates through the Linux bridge forwarding database
  (FDB). When the FPM option is omitted, the suite checks that both ToRs are
  already operating in kernel mode.
- **MAC-over-FPM mode.** FRR's Zebra and SONiC's `fpmsyncd` exchange EVPN MAC
  updates over the Forwarding Plane Manager (FPM) connection. Run with
  `--evpn-mh-mac-over-fpm` on images that support this mode on both ToRs. The
  suite selects FPM, saves the configuration, restarts BGP on both ToRs, and
  verifies the FPM connection before running traffic. SONiC uses FPM on devices
  with the `L3EvpnMH` subtype.

Run the same 13 cases and use the same packet pass criteria in each mode.
Report the results and cleanup status for each mode separately.

### Configuration scripts

The [automation PR][automation] contains the files below. The test fixtures
set up the switches and PTF for each run.

| File or directory | What it does |
| --- | --- |
| `tests/evpn_mh/conftest.py` and `tests/evpn_mh/provision.py` | Check the testbed, set up EVPN on the SONiC switches, and restore the original configuration. |
| `tests/evpn_mh/mac_sync.py` | Check the active MAC synchronization mode and apply and verify FPM when selected. |
| `tests/evpn_mh/eos_overlay.py`, `tests/evpn_mh/dualtor_overlay.py`, and `tests/evpn_mh/lag.py` | Set up the EOS neighbors, testbed links, and PTF host bonds. |
| `tests/evpn_mh/files/evpn_mh_service.yml` and `tests/evpn_mh/files/traffic_profiles.yml` | Describe the VLANs, VNIs, host connections, and packets used by the tests. |
| `tests/evpn_mh/test_traffic.py` and `tests/evpn_mh/test_resiliency.py` | Contain the 13 testcases. |
| `tests/evpn_mh/traffic.py` and `ansible/roles/test/files/ptftests/py3/evpn_mh_traffic.py` | Start PTF traffic and check the packets it receives. |

### How the tests run

In the automation checkout's `tests/` directory, select
`evpn_mh/test_traffic.py` and `evpn_mh/test_resiliency.py` with
`run_tests.sh`. Select a `dualtor-aa` testbed and use the `dualtor` test
marker (`-t dualtor`). Use the standard run for kernel mode. For an FPM run,
pass `-e '--evpn-mh-mac-over-fpm'`. Save the logs for each mode in a separate
directory.

1. Check the testbed and image before setup. After setup, confirm the IP paths
   between VTEPs, the EVPN sessions, the VNIs, and the LACP and Ethernet Segment
   state. Find the current DF for each segment the test checks.
2. Check forwarding before the test event. For a test that shuts a link,
   reloads configuration, or reboots a switch, record the starting state,
   make the change, and check what happens. Measure packet delivery during
   the event when the testcase calls for it.
3. Check that forwarding and switch state recover. Report any cleanup failure
   separately from the testcase result. A testcase passes when its switch
   state and packet checks both pass.

### Traffic checks

For a standard flow of 100 packets, check each expected destination. It must
receive at least 98 distinct packets and no more than 100 matching copies in
total. A destination can be a single port or a group of alternate ports to the
same host. Ports where traffic is forbidden must receive zero matching
packets. For remote broadcast and multicast, check SH1 and each host's DF link
separately. Each testcase lists any different limits in its expected results.

## Test cases

The tests with `ping` in their names use UDP packets to check reachability.
EVPN Type 2 routes carry a host's MAC address and, when present, its IP address.
Type 3 routes tell switches where to send flooded traffic. Type 5 routes
advertise IP prefixes.

### Test case 1. Remote broadcast (`test_remote_broadcast_traffic`)

**Test objective**

Check that a broadcast from the remote VTEP reaches SH1 and one link on
each multihomed host.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check VLAN 10's VNI and EVPN routes. Find the DF for H1 and H2. | Both ToRs and the remote VTEP have the required VNI, EVPN sessions, and Type 3 routes. Each segment has one DF. |
| 2 | Send VLAN 10 Ethernet broadcast from H3. | SH1 and each segment's DF link pass the standard packet check. Both non-DF links receive zero matching packets. |

### Test case 2. Remote multicast (`test_remote_multicast_traffic`)

**Test objective**

Check that the switches flood Layer 2 multicast from the remote VTEP to the
correct local links.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check VLAN 10's VNI, EVPN sessions, Type 3 routes, and DF roles. | The VNI, sessions, and routes are present. H1 and H2 each have one DF. |
| 2 | Send VLAN 10 Ethernet multicast from H3. | SH1 and each segment's DF link pass the standard packet check. Both non-DF links receive zero matching packets. |

### Test case 3. IPv4 routing between subnets (`test_inter_subnet_ping`)

**Test objective**

Check that hosts in different VLANs can reach each other through VXLAN.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Send initial packets so the switches learn the host addresses. Check EVPN routes and next hops. | Both ToRs have the remote Type 5 prefix, H4's Type 2 route, and the expected neighbor and next-hop entries. The remote VTEP can reach H1 and H2 through both ToRs. |
| 2 | Send IPv4/UDP in both directions between H1 and H4, and between H2 and H4. | The correct host receives each of the four flows with the expected Ethernet and IP headers. |

### Test case 4. Forwarding within a VLAN (`test_intra_subnet_ping`)

**Test objective**

Check MAC learning and forwarding within VLAN 10, and check that flooded
packets stay out of VLAN 20.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Send initial packets and check how the switches reach H1, H2, and SH1. | The remote VTEP learns paths to H1 and H2 through both ToRs. PE1 learns SH1's MAC on its local port, and PE2 learns SH1 through EVPN. |
| 2 | Send IPv4/UDP both ways between H1 and H2 and between SH1 and H2. | Known unicast reaches the intended host in each direction. |
| 3 | Send unknown unicast from H1 and H2 and broadcast from H1 toward H3. | H3 receives all three flows according to the standard packet check. H4 receives zero matching flooded packets. |

### Test case 5. Local forwarding after a DF change (`test_local_bias`)

**Test objective**

Check that PE1 forwards flooded traffic from SH1 directly to its local H1
and H2 links even when H2's DF moves to the other ToR.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Record H2's current DF and send unknown unicast from SH1. | PE1's H1 and H2 links and H3 pass the standard packet check. Both PE2 host links receive zero matching packets. |
| 2 | Move H2's DF to the other ToR and send the same traffic again. | The other ToR becomes DF and the Ethernet Segment is up. The same links pass the packet check, and both PE2 host links still receive zero matching packets. |
| 3 | Restore the original DF preferences and repeat the packet check. | The original ToR becomes DF again, and packet delivery matches step 1. |

### Test case 6. Equal-cost paths to H2 (`test_remote_unicast_for_ecmp`)

**Test objective**

Check that H3 traffic to H2 uses both equal-cost paths (ECMP) and still
reaches H2 when one link goes down.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check the remote VTEP's two paths to H2. Send 500 packets from H3 with different UDP port pairs. | H2 receives at least 490 distinct packets and at most 500 total copies. Each link receives at least 50 distinct packets. |
| 2 | Shut PE1's link to H2 and send the same 500-packet burst. | Only the PE2 path remains. H2 receives at least 490 distinct packets and at most 500 total copies through PE2. PE1's link receives zero matching packets. |
| 3 | Restore PE1's link and repeat the burst. | Both paths return. The burst meets the same total and per-link packet counts as in step 1. |

### Test case 7. Remove and rebuild a PortChannel (`test_portchannel_deconf`)

**Test objective**

Check that removing and rebuilding PE1's PortChannel for H2 restores the
Ethernet Segment and forwarding.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Record the PortChannel settings and send VLAN 10 broadcast from H3. | The PortChannel and local segment are up. The broadcast passes the standard packet check. |
| 2 | Remove PE1's PortChannel for H2, its member link, VLAN membership, ESI, and system MAC. | The PortChannel and local segment are absent on PE1. PE2 becomes H2's DF. |
| 3 | Rebuild the PortChannel from the saved settings and repeat the broadcast. | The original settings, links, and segment are restored. H2 has one DF and the broadcast passes again. |

### Test case 8. Shut and restore each PortChannel (`test_portchannel_flap`)

**Test objective**

Check DF takeover and broadcast forwarding when either ToR's H2 PortChannel
is down.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check that both PortChannels for H2 are up and identify its DF. | Both links are available and H2 has one DF. |
| 2 | Shut one ToR's H2 PortChannel and send VLAN 10 broadcast from H3. | The other ToR becomes H2's DF and delivers the packets to H2. SH1 and H1 receive on their expected links. Both non-DF links receive zero matching packets. |
| 3 | Restore the first PortChannel and repeat the broadcast. After it recovers, repeat the shutdown, broadcast, and recovery checks on the other ToR. | Each PortChannel and its forwarding recover. The broadcast passes after each restoration. |

### Test case 9. Lose two paths to the remote VTEP (`test_interface_to_spine_flap`)

**Test objective**

Check that VXLAN traffic still gets through as PE1 loses paths to the remote
VTEP one at a time.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check PE1's paths to the remote VTEP and send VLAN 10 broadcast from H3. | The route has three next hops and broadcast forwarding passes. |
| 2 | Shut one PE1 uplink at a time until one path remains. Repeat the broadcast at each step. | The route goes from three next hops to two to one. At each step, SH1 and both DF links pass the packet check, and both non-DF links receive zero matching packets. |
| 3 | Restore both uplinks and send the broadcast again. | All three next hops return and the broadcast passes again. |

### Test case 10. Remove and restore VLAN membership (`test_vlan_member_flap`)

**Test objective**

Check that removing SH1 from VLAN 10 stops forwarding from SH1 to H2 even
though the physical link stays up.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check SH1's link and VLAN membership. | The link is up and belongs to VLAN 10. |
| 2 | Remove SH1 from VLAN 10 and send IPv4/UDP from SH1 to H2. | The link stays up and the VLAN membership is gone. H2 receives zero matching packets. |
| 3 | Add SH1 back to VLAN 10 and repeat the same-VLAN traffic checks from test case 4. | SH1's VLAN membership and forwarding return. H4 still receives zero matching flooded packets. |

### Test case 11. Routed traffic after an H2 link failure (`test_portchannel_shut_noshut`)

**Test objective**

Check that traffic routed from a temporary VLAN 20 source reaches H2 through
the other ToR when PE1's physical link to H2 goes down.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Record the starting DF. Make PE1 the DF, then send IPv4/UDP from a temporary source using a VLAN 20 tag on SH1's port to H2 in VLAN 10. | H2 receives through PE1. The PE2 link receives zero matching packets. |
| 2 | Shut PE1's physical link to H2 and send the same traffic. | PE2 becomes DF. H2 receives through PE2 over VXLAN, and the PE1 link receives zero matching packets. |
| 3 | Bring PE1's link back up and repeat the traffic. | The Ethernet Segment recovers and PE1 becomes DF again. H2 receives through PE1, and the PE2 link receives zero matching packets. |
| 4 | Remove the temporary settings and restore the original DF preferences. | The original ToR becomes DF and the temporary VLAN settings are removed. |

### Test case 12. Configuration reload (`test_config_reload`)

**Test objective**

Check that EVPN and packet forwarding recover from the configuration saved
on H2's DF during setup.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Find H2's DF. Send IPv4/UDP in both directions between H2 and H4, and unknown unicast from H2 to H3. | H2 has one DF, and the starting traffic passes the packet checks. |
| 2 | Reload the saved configuration on H2's DF. | The reloaded ToR's links, Ethernet Segments, VNIs, transit BGP sessions, and EVPN sessions recover. H2 has one DF. The IPv4 and IPv6 tenant routes return. |
| 3 | Repeat the traffic from step 1. | The routed and unknown-unicast flows pass the same packet checks as before the reload. |

### Test case 13. Cold reboot of H2's DF (`test_continuous_traffic_reboot_df`)

**Test objective**

Check that the other ToR takes over as H2's DF and measure packet delivery
during a cold reboot and recovery.

**Test description**

| # | Test description | Expected result |
| --- | --- | --- |
| 1 | Check the starting routed and flooded traffic. Start continuous unknown unicast from H3 to H2 and IPv4/UDP both ways between H2 and H4. | The starting traffic passes and the receiver sees all three continuous flows before the reboot. |
| 2 | Confirm H2's current DF and perform a cold reboot of that ToR while the flows continue. | The other ToR becomes DF during the event. The rebooted ToR restores its links, transit BGP and EVPN sessions, Ethernet Segments, VNIs, and remote IPv4 and IPv6 Type 5 routes. |
| 3 | Measure packet delivery during the event and recovery for at least 30 seconds. | Each flow receives at least 92% of the sent packets by distinct packet ID and at most 108% of the sent count in total copies. |
| 4 | Stop the capture, bring the returning H2 link back into the bond, and repeat the starting traffic checks. | The restored link is up and the routed and flooded traffic passes again. |

## Cleanup and test results

Restore the original configuration on the SONiC and EOS switches. Restore the
host and transit connections and PTF interfaces. Stop and clean up any traffic
processes the suite started. Check that the original BGP sessions and system
services are running again. Report cleanup failures with the testcase results.
Each testcase checks its own starting state, so the tests can run in any order.

### Validation to date

These results come from earlier test versions. The exact image build,
tested checkout revision, and active MAC synchronization mode still need
confirmation from the logs for each run.

| Testbed | Reported result | Source |
| --- | --- | --- |
| UCS with virtual SONiC ToRs | The earlier virtual candidate recorded passes for all 13 cases in this plan. | [Automation PR validation notes][automation] |
| Cisco Tornado/Q200 | The 13 testcase bodies passed across a full run and a separate DF reboot run. The runs reported teardown errors. | [Saved hardware test scripts][hardware-snapshot] and [DF reboot validation notes][reboot-validation] |

An FPM run of the 13 cases is pending on a `dualtor-aa` testbed with
FPM-capable images on both ToRs.

When reporting a run, list the testbed, ToR ASIC, SONiC image build, and test
code commit. Include the MAC synchronization mode, each testcase result,
packet counts, and the cleanup result in the [automation PR][automation].

[evpn-hld]: https://github.com/sonic-net/SONiC/blob/master/doc/vxlan/EVPN/EVPN_VxLAN_Multihoming.md
[dualtor-aa]: https://github.com/sonic-net/sonic-mgmt/blob/master/ansible/vars/topo_dualtor-aa.yml
[automation]: https://github.com/sonic-net/sonic-mgmt/pull/29067
[vxlan-tests]: https://github.com/sonic-net/sonic-mgmt/pull/28581
[mac-over-fpm]: https://github.com/sonic-net/sonic-buildimage/pull/29312
[hardware-snapshot]: https://github.com/sonic-net/sonic-mgmt/pull/29067/commits/cc6d4982ee527cb0a87c4c6cf9ab0825a98e6259
[reboot-validation]: https://github.com/sonic-net/sonic-mgmt/pull/29067/commits/129ef2d37344c09cac5841176a9a6a4ccf04ae50
