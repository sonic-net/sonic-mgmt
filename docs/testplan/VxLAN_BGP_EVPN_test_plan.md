# Functionality and Scaling of BGP EVPN VxLAN

- [Functional and Scale testing of BGP EVPN VxLAN](#functional-and-scale-testing-of-bgp-evpn-vxlan)
  - [Overview](#overview)
    - [Scope](#scope)
    - [Keysight Testbed](#keysight-testbed)
  - [Topology](#topology)
    - [SONiC switch as Leaf](#sonic-switch-as-leaf)
  - [Setup configuration](#setup-configuration)
  - [Bgp Evpn VxLan HLD](#bgp-evpn-vxlan-hld)
  - [Scalability Requirements](#scalability-requirements)
  - [Test cases](#test-cases)
    - [Test case # 1 - Validate the functionality of remote VTEPs (VXLAN destination tunnels) and the maximum VTEPs supported on switch - 512](#test-case--1---validate-the-functionality-of-remote-vteps-vxlan-destination-tunnels-and-the-maximum-vteps-supported-on-switch---512)
      - [Test objective](#test-objective)
      - [Test steps](#test-steps)
      - [Test results](#test-results)
    - [Test case # 2 – Validate the functionality of L2VNI and the maximum L2VNIs supported per switch with unique L2VNIs configured behind VTEPs - 4K.](#test-case--2--validate-the-functionality-of-L2VNI-and-the-maximum-L2VNIs-supported-per-switch-with-unique-L2VNIs-configured-behind-VTEPs---4k)
      - [Test objective](#test-objective-1)
      - [Test steps](#test-steps-1)
      - [Test results](#test-results-1)
    - [Test case # 3 – Validate the functionality of L2VNI and the maximum L2VNIs supported per switch with common L2VNIs configured behind VTEPs - 4K.](#test-case--3--validate-the-functionality-of-L2VNI-and-the-maximum-L2VNIs-supported-per-switch-with-common-L2VNIs-configured-behind-VTEPs---4k)
      - [Test objective](#test-objective-2)
      - [Test steps](#test-steps-2)
      - [Test results](#test-results-2)
    - [Test case # 4 – Validate the functionality of L2VNI and the maximum L2VNIs supported per tunnel - 4K.](#test-case--4--validate-the-functionality-of-L2VNI-and-the-maximum-l2vnis-supported-per-tunnel---4k)
      - [Test objective](#test-objective-3)
      - [Test steps](#test-steps-3)
      - [Test results](#test-results-3)
    - [Test case # 5 – Validate the functionality of L3VNI(VRF) and the maximum L3VNI(VRF) supported per switch - 512.](#test-case--5--validate-the-functionality-of-l3vni(vrf)-and-the-maximum-l3vni(vrf)-supported-per-switch---512)
      - [Test objective](#test-objective-4)
      - [Test steps](#test-steps-4)
      - [Test results](#test-results-4)
    - [Test case # 6 – Host mac mobility from one VTEP to other.](#test-case--6--host-mac-mobility-from-one-vtep-to-other)
      - [Test objective](#test-objective-5)
      - [Test steps](#test-steps-5)
      - [Test results](#test-results-5)
    - [Test case # 7 – Interface flap with traffic running.](#test-case--7--interface-flap-with-traffic-running)
      - [Test objective](#test-objective-6)
      - [Test steps](#test-steps-6)
      - [Test results](#test-results-6)
    - [Test case # 8 – MAC flush with traffic running.](#test-case--8--mac-flush-with-traffic-running)
      - [Test objective](#test-objective-7)
      - [Test steps](#test-steps-7)
      - [Test results](#test-results-7)
    - [Test case # 9 – Spine node reload.](#test-case--9--spine-node-reload)
      - [Test objective](#test-objective-8)
      - [Test steps](#test-steps-8)
      - [Test results](#test-results-8)

## Overview
The purpose of these tests is to perform the functionality and scalability tests on BGP EVPN VxLAN and verify the performance of the SONiC system, closely resembling production environment.

### Scope
These tests are targeted on fully functioning SONiC system. Will cover functional and scalability testing of VxLAN using BGP EVPN as control plane to learn remote hosts.

### Keysight Testbed
The tests will use the Single DUT Topology defined in the Keysight testbed document.

[Keysight Testbed](../testbed/README.testbed.Keysight.md)

![Single DUT Topology ](Img/Single_DUT_Topology.png)

## Topology
The tests use a leaf-spine topology. The SONiC DUT acts as a leaf; the spines and the remaining leafs are simulated by the traffic generator.

![Leaf-Spine Topology](Img/Leaf_Spine_Topology.png)

### SONiC switch as Leaf

![SONiC DUT as Leaf ](Img/BGP_EVPN_Topology.png)

## Setup configuration
IPv4 EBGP/IBGP neighborship will be established for underlay and BGP EVPN will be used as the control plane protocol for overlay network.

## Bgp Evpn VxLan HLD

[HLD](https://github.com/Azure/SONiC/blob/eeebbf6f8a32e5d989595b0816849e8ef0d15141/doc/vxlan/EVPN/EVPN_VXLAN_HLD.md)

## Scalability Requirements
* Total Remote VTEPs (VXLAN destination tunnels) - 512.
* Total L2 VNI per switch - 4K.
* Total VNI per tunnel - 4K.
* Total EVPN participating VRF per switch - 512.

## Test cases
### Test case # 1 - Validate the functionality of remote VTEPs (VXLAN destination tunnels) and the maximum VTEPs supported on switch - 512
#### Test objective
The main objective of this test is to verify that switch can learn remote VTEPs information and also validate the functionality and scalability limits of the switch.

<p float="left">
  <img src="Img/Max_VTEP.png"  width="600"  hspace="50"/>
</p>


#### Test steps
* Configure the same number of leafs across all spines. Number of leafs will be taken as user input while running the script with each leaf having single vtep.
* Configure EBGP/IBGP as underlay protocol.
* Configure EBGP as overlay protocol for remote mac learning.
* Start all protocols.
* Verify that switch is able to learn all remote VTEPs and measure the CPU utilization and memory usage.
* Measure how long it is taking to learn remote VTEP's while doing scale testing.
* Verify that the EVPN routes are learned and programmed:
  * `show bgp l2vpn evpn route type multicast` (type-3, one per remote VTEP) and `show bgp l2vpn evpn route type macip` (type-2).
  * `show vxlan remotevtep` lists all remote VTEPs.
  * `show vxlan remotevni` and `show vxlan remotemac all` show the learned VNIs and remote MACs.
  * STATE_DB `VXLAN_TUNNEL_TABLE` has an entry for each remote VTEP.
* Send traffic from local host to remote hosts configured behind these VTEPs.
* Also send traffic from remote host to remote host and verify the statistics.
* Match the tunnel counters with traffic statistics.
* Enable egress tracking on vlan and see packets mapped between VNI and Vlan's.
* Traffic should flow without any loss at line rate.
* Do warm, fast, soft and cold reboots, one at a time, while traffic is running. Expected behavior for each:
  * Warm reboot: no traffic loss (data plane keeps forwarding) and the EVPN state is restored.
  * Fast reboot: traffic is interrupted for a short, bounded time. Measure and record the downtime; all remote VTEPs, VNIs and MACs are relearned and traffic returns to line rate with no further loss.
  * Soft reboot (config reload): traffic is interrupted while the configuration reloads. Measure and record the downtime; the EVPN state is relearned and traffic returns to line rate with no further loss.
  * Cold reboot: traffic is lost for the duration of the reboot. After the switch is back, the EVPN state is relearned and traffic returns to line rate with no further loss.

#### Test results
* The switch learns all 512 remote VTEPs. `show vxlan remotevtep` lists 512 entries, one type-3 route is present per VTEP, and the VXLAN tunnels are up.
* Type-2 and type-3 routes are learned and the remote MACs are programmed (`show vxlan remotemac all`).
* CPU utilization, memory usage and the time taken to learn the entries are within acceptable limits and are recorded.
* Traffic (local to remote and remote to remote) flows at line rate with no loss, and the tunnel counters match the traffic statistics.
* The VNI to VLAN mapping seen with egress tracking matches the configuration.
* After each reboot type the EVPN state is relearned and traffic returns to line rate, with the behavior listed in the test steps (warm: no loss; fast and soft: bounded downtime recorded; cold: loss for the reboot duration, then full recovery).

### Test case # 2 – Validate the functionality of L2VNI and the maximum L2VNIs supported per switch with unique L2VNIs configured behind VTEPs - 4K.
#### Test objective
  Verify that switch supports total 4K L2 VNI's.

<p float="left">
  <img src="Img/Max_L2VNI_Per_Switch.png" width="600"  hspace="50"/>
</p>


#### Test steps
* Configure one L2VNI per leaf and check the functionality. Scale the config such that each spine has multiple leafs connected and each leaf has multiple unique L2VNIs configured to test the max scale of the switch.
* Configure EBGP/IBGP as underlay protocol.
* Configure EBGP as overlay protocol for remote mac learning.
* Start all protocols.
* Verify that switch is able to learn all configured L2VNI's and measure the CPU utilization and memory usage.
* Measure the time it takes to learn configured L2VNI's while doing scale testing.
* Verify that the EVPN routes are learned and programmed:
  * `show bgp l2vpn evpn route type multicast` (type-3) and `show bgp l2vpn evpn route type macip` (type-2).
  * `show vxlan remotevni` and `show vxlan remotemac all` show the learned VNIs and remote MACs; `show vxlan vlanvnimap` shows the VLAN to VNI mapping.
  * CONFIG_DB `VXLAN_TUNNEL_MAP` has the VLAN to VNI mappings and `VXLAN_EVPN_NVO` has the NVO entry.
* Send traffic from local host to remote hosts configured behind these VTEPs.
* Also send traffic from remote host to remote host and verify the statistics.
* Match the tunnel counters with traffic statistics.
* Enable egress tracking on vlan and see packets mapped between VNI and Vlan's.
* Traffic should flow without any loss at line rate.
* Do warm, fast, soft and cold reboots, one at a time, while traffic is running. Expected behavior for each:
  * Warm reboot: no traffic loss (data plane keeps forwarding) and the EVPN state is restored.
  * Fast reboot: traffic is interrupted for a short, bounded time. Measure and record the downtime; all remote VTEPs, VNIs and MACs are relearned and traffic returns to line rate with no further loss.
  * Soft reboot (config reload): traffic is interrupted while the configuration reloads. Measure and record the downtime; the EVPN state is relearned and traffic returns to line rate with no further loss.
  * Cold reboot: traffic is lost for the duration of the reboot. After the switch is back, the EVPN state is relearned and traffic returns to line rate with no further loss.

#### Test results
* The switch learns all 4K unique L2VNIs configured behind the VTEPs. `show vxlan remotevni` and `show vxlan vlanvnimap` show 4K entries, and `VXLAN_TUNNEL_MAP` has all the mappings.
* Type-2 and type-3 routes are present for every VNI and the remote MACs are programmed.
* CPU utilization, memory usage and the time taken to learn the entries are within acceptable limits and are recorded.
* Traffic (local to remote and remote to remote) flows at line rate with no loss, and the tunnel counters match the traffic statistics.
* The VNI to VLAN mapping seen with egress tracking matches the configuration.
* After each reboot type the EVPN state is relearned and traffic returns to line rate, with the behavior listed in the test steps (warm: no loss; fast and soft: bounded downtime recorded; cold: loss for the reboot duration, then full recovery).

### Test case # 3 – Validate the functionality of L2VNI and the maximum L2VNIs supported per switch with common L2VNIs configured behind VTEPs - 4K.
#### Test objective
  Verify that switch supports total 4K L2 VNI's.

<p float="left">
  <img src="Img/Max_L2VNI_Per_Switch.png" width="600"  hspace="50"/>
</p>


#### Test steps
* Use the same topology as Test case # 2. The difference is that the same L2VNIs are configured behind multiple VTEPs, so the VNI ranges shown in the diagram overlap across the leafs.
* Configure one L2VNI per leaf and check the functionality. Scale the config such that each spine has multiple leafs connected and each leaf has multiple L2VNIs configured and some are common between remote VTEPs configured to test the max scale of the switch.
* Configure EBGP/IBGP as underlay protocol.
* Configure EBGP as overlay protocol for remote mac learning.
* Start all protocols.
* Verify that switch is able to learn all configured L2VNI's and measure the CPU utilization and memory usage.
* Measure the time it takes to learn configured L2VNI's while doing scale testing.
* Verify that the EVPN routes are learned and programmed:
  * `show bgp l2vpn evpn route type multicast` (type-3) and `show bgp l2vpn evpn route type macip` (type-2).
  * `show vxlan remotevni` and `show vxlan remotemac all` show the learned VNIs and remote MACs; `show vxlan vlanvnimap` shows the VLAN to VNI mapping.
  * CONFIG_DB `VXLAN_TUNNEL_MAP` has the VLAN to VNI mappings and `VXLAN_EVPN_NVO` has the NVO entry.
* Send traffic from local host to remote hosts configured behind these VTEPs.
* Match the tunnel counters with traffic statistics.
* Enable egress tracking on vlan and see packets mapped between VNI and Vlan's.
* Traffic should flow without any loss at line rate.
* Do warm, fast, soft and cold reboots, one at a time, while traffic is running. Expected behavior for each:
  * Warm reboot: no traffic loss (data plane keeps forwarding) and the EVPN state is restored.
  * Fast reboot: traffic is interrupted for a short, bounded time. Measure and record the downtime; all remote VTEPs, VNIs and MACs are relearned and traffic returns to line rate with no further loss.
  * Soft reboot (config reload): traffic is interrupted while the configuration reloads. Measure and record the downtime; the EVPN state is relearned and traffic returns to line rate with no further loss.
  * Cold reboot: traffic is lost for the duration of the reboot. After the switch is back, the EVPN state is relearned and traffic returns to line rate with no further loss.

#### Test results
* The switch learns all 4K L2VNIs. Each common L2VNI is learned from every remote VTEP that carries it, and BUM traffic is replicated to all of them.
* Type-2 and type-3 routes are present for every VNI and VTEP pair and the remote MACs are programmed.
* CPU utilization, memory usage and the time taken to learn the entries are within acceptable limits and are recorded.
* Traffic (local to remote and remote to remote) flows at line rate with no loss, and the tunnel counters match the traffic statistics.
* The VNI to VLAN mapping seen with egress tracking matches the configuration.
* After each reboot type the EVPN state is relearned and traffic returns to line rate, with the behavior listed in the test steps (warm: no loss; fast and soft: bounded downtime recorded; cold: loss for the reboot duration, then full recovery).

### Test case # 4 – Validate the functionality of L2VNI and the maximum L2VNIs supported per tunnel - 4K.
#### Test objective
Verify that switch supports total 4K L2 VNI's per tunnel.

<p float="left">
  <img src="Img/Max_L2VNI_Per_Tunnel.png" width="600"  hspace="50"/>
</p>


#### Test steps
* Configure one L2VNI per leaf and check the functionality. Scale the config such that each spine has the same leaf connected and the tunnel to support max L2VNIs
* Configure EBGP/IBGP as underlay protocol.
* Configure EBGP as overlay protocol for remote mac learning.
* Start all protocols.
* Verify that switch is able to learn all L2VNI's configured on the tunnel and measure the CPU utilization and memory usage.
* Measure the time it takes to learn configured L2VNI's while doing scale testing.
* Verify that the EVPN routes are learned and programmed:
  * `show bgp l2vpn evpn route type multicast` (type-3) and `show bgp l2vpn evpn route type macip` (type-2).
  * `show vxlan remotevni` and `show vxlan remotemac all` show the learned VNIs and remote MACs; `show vxlan vlanvnimap` shows the VLAN to VNI mapping.
  * CONFIG_DB `VXLAN_TUNNEL_MAP` has the VLAN to VNI mappings and `VXLAN_EVPN_NVO` has the NVO entry.
* Send traffic from local host to remote hosts configured behind these VTEPs.
* Match the tunnel counters with traffic statistics.
* Enable egress tracking on vlan and see packets mapped between VNI and Vlan's.
* Traffic should flow without any loss at line rate.
* Do warm, fast, soft and cold reboots, one at a time, while traffic is running. Expected behavior for each:
  * Warm reboot: no traffic loss (data plane keeps forwarding) and the EVPN state is restored.
  * Fast reboot: traffic is interrupted for a short, bounded time. Measure and record the downtime; all remote VTEPs, VNIs and MACs are relearned and traffic returns to line rate with no further loss.
  * Soft reboot (config reload): traffic is interrupted while the configuration reloads. Measure and record the downtime; the EVPN state is relearned and traffic returns to line rate with no further loss.
  * Cold reboot: traffic is lost for the duration of the reboot. After the switch is back, the EVPN state is relearned and traffic returns to line rate with no further loss.

#### Test results
* The switch learns all 4K L2VNIs on a single tunnel. `show vxlan remotevni` shows all of them against the same remote VTEP.
* Type-2 and type-3 routes are present for every VNI and the remote MACs are programmed.
* CPU utilization, memory usage and the time taken to learn the entries are within acceptable limits and are recorded.
* Traffic (local to remote and remote to remote) flows at line rate with no loss, and the tunnel counters match the traffic statistics.
* The VNI to VLAN mapping seen with egress tracking matches the configuration.
* After each reboot type the EVPN state is relearned and traffic returns to line rate, with the behavior listed in the test steps (warm: no loss; fast and soft: bounded downtime recorded; cold: loss for the reboot duration, then full recovery).

### Test case # 5 – Validate the functionality of L3VNI/VRF and the maximum L3VNI/VRF supported per switch - 512.
#### Test objective
Verify that the switch supports up to 512 VRF instances.

<p float="left">
  <img src="Img/Max_VRF.png" width="600"  hspace="50"/>
</p>


#### Test steps
* Validate the functionality of L3VNI/VRF by configuring single L3VNI on each leaf. Scale the config such that each leaf supports 512 VRFs per switch.
* Configure EBGP/IBGP as underlay protocol.
* Configure EBGP as overlay protocol for remote host route (type-2) and IP prefix (type-5) learning.
* Start all protocols.
* Verify that switch is able to learn all configured L3VNI's/VRFs and measure the CPU utilization and memory usage.
* Measure the time it takes to learn configured L3VNI's while doing scale testing.
* Verify that the EVPN routes are learned and programmed:
  * `show bgp l2vpn evpn route type prefix` (type-5) and `show bgp l2vpn evpn route type macip` (type-2).
  * `show vxlan vrfvnimap` shows the VRF to L3VNI mapping and `show ip route vrf <vrf-name>` shows the remote prefixes installed in each VRF.
  * CONFIG_DB `VXLAN_TUNNEL_MAP` has the VRF to VNI mappings and `VXLAN_EVPN_NVO` has the NVO entry.
* Send traffic from local host to remote hosts configured behind these VTEPs.
* Match the tunnel counters with traffic statistics.
* Enable egress tracking on vlan and see packets mapped between VNI and Vlan's.
* Traffic should flow without any loss at line rate.
* Do warm, fast, soft and cold reboots, one at a time, while traffic is running. Expected behavior for each:
  * Warm reboot: no traffic loss (data plane keeps forwarding) and the EVPN state is restored.
  * Fast reboot: traffic is interrupted for a short, bounded time. Measure and record the downtime; all remote VTEPs, VNIs and MACs are relearned and traffic returns to line rate with no further loss.
  * Soft reboot (config reload): traffic is interrupted while the configuration reloads. Measure and record the downtime; the EVPN state is relearned and traffic returns to line rate with no further loss.
  * Cold reboot: traffic is lost for the duration of the reboot. After the switch is back, the EVPN state is relearned and traffic returns to line rate with no further loss.

#### Test results
* The switch supports 512 VRFs with an L3VNI each. `show vxlan vrfvnimap` lists all 512 and `VXLAN_TUNNEL_MAP` has the VRF to VNI mappings.
* Type-5 (IP prefix) and type-2 routes are learned, and the remote prefixes are installed in the right VRF (`show ip route vrf <vrf-name>`).
* CPU utilization, memory usage and the time taken to learn the entries are within acceptable limits and are recorded.
* Routed traffic to the remote hosts flows at line rate with no loss, and the tunnel counters match the traffic statistics.
* After each reboot type the EVPN state is relearned and traffic returns to line rate, with the behavior listed in the test steps (warm: no loss; fast and soft: bounded downtime recorded; cold: loss for the reboot duration, then full recovery).

### Test case # 6 – Host mac mobility from one VTEP to other.
#### Test objective
Verify that the switch supports host mobility and learns the information through the new VTEP.

<p float="left">
  <img src="Img/Host_Mobility.png" width="600"  hspace="50"/>
</p>


#### Test steps
* Configure one VTEP behind each spine.
* Configure EBGP/IBGP as underlay protocol.
* Configure EBGP as overlay protocol for remote mac learning.
* Start all protocols.
* Move the host from VTEP1 to VTEP2 and see that it learns the new information that it has been moved.
* Verify that switch is able to learn all remote VTEPs and measure the CPU utilization and memory usage.
* Verify that the EVPN routes are learned and programmed:
  * `show bgp l2vpn evpn route type macip` (type-2) shows the host MAC with the new VTEP as next hop and an incremented MAC mobility sequence number after the move.
  * `show vxlan remotemac all` shows the MAC behind the new remote VTEP; `show mac` shows it as local after a move back to the DUT.
* Send traffic from local host to remote hosts configured behind these VTEPs.
* Match the tunnel counters with traffic statistics.
* Similarly move the host from remote VTEP to local VTEP while traffic is running.
* Enable egress tracking on vlan and see packets mapped between VNI and Vlan's.
* Traffic should flow without any loss at line rate.

#### Test results
* After the host moves from VTEP1 to VTEP2, the MAC is learned behind VTEP2. The type-2 route shows the new next hop with an incremented MAC mobility sequence number, and the old entry is removed.
* Moving the host back from the remote VTEP to the local VTEP works the same way: `show mac` shows the MAC as local again and the remote entry is removed.
* There is no duplicate MAC and no MAC flapping after a move. Traffic follows the host to its new location; the loss during the move is limited to the convergence time, which is recorded.
* Traffic flows at line rate with no loss before and after each move, and the tunnel counters match the traffic statistics.

### Test case # 7 – Interface flap with traffic running.
#### Test objective
Verify that MAC learning and the VXLAN tunnels recover after an access port or an uplink port flaps while traffic is running.

#### Test steps
* Use the topology and the scale configuration of the previous test cases (EBGP/IBGP underlay, EBGP overlay) and start all protocols.
* Start bidirectional traffic between the local hosts and the remote hosts behind the remote VTEPs, and between remote hosts.
* Access port flap:
  * Shut down and start up the access port connected to the local hosts (`config interface shutdown <port>` / `config interface startup <port>`) while traffic is running.
  * Verify that the local MACs are flushed when the port goes down and relearned after it comes up (`show mac`), and that the local MACs are re-advertised as type-2 routes.
* Uplink port flap:
  * Shut down and start up an uplink port towards a spine while traffic is running. Repeat for all uplinks.
  * Verify that the BGP underlay and overlay sessions re-establish, the remote VTEPs, VNIs and remote MACs are relearned (`show vxlan remotevtep`, `show vxlan remotevni`, `show vxlan remotemac all`), and the tunnel comes up.
* Repeat the flaps several times and verify that there is no stale entry and no memory growth.
* After each flap, verify that the traffic recovers to line rate with no further loss. Measure and record the convergence time.

#### Test results
* After an access port flap, the local MACs are flushed when the port goes down and relearned after it comes up, and they are re-advertised as type-2 routes.
* After an uplink flap, the BGP underlay and overlay sessions re-establish and the remote VTEPs, VNIs and remote MACs are relearned. The tunnel comes up.
* Traffic returns to line rate with no further loss after each flap. The convergence time is recorded.
* There are no stale entries and no memory growth after repeated flaps.

### Test case # 8 – MAC flush with traffic running.
#### Test objective
Verify that the local and remote MACs converge without any issue after the MAC table is flushed.

#### Test steps
* Use the topology and the scale configuration of the previous test cases and start all protocols.
* Start bidirectional traffic between the local hosts and the remote hosts, and between remote hosts.
* Flush the MAC table on the DUT (`sonic-clear fdb all`) while traffic is running.
* Verify that the local MACs are relearned from the traffic (`show mac`) and re-advertised as type-2 routes, and that the remote MACs are relearned (`show vxlan remotemac all`).
* Verify that the MAC count returns to the pre-flush value and that traffic returns to line rate with no further loss. Measure and record the time taken to converge.
* Repeat the flush with a single VLAN/VNI (`sonic-clear fdb vlan <vlan>`) and several times back to back.

#### Test results
* After the flush, the local MACs are relearned from the traffic and re-advertised as type-2 routes, and the remote MACs are relearned.
* The MAC count returns to the value before the flush, for a full flush, a per-VLAN flush and repeated flushes.
* Traffic returns to line rate with no further loss. The convergence time is recorded.

### Test case # 9 – Spine node reload.
#### Test objective
Verify that the DUT recovers when a spine node goes down and comes back while traffic is running.

#### Test steps
* Use the topology and the scale configuration of the previous test cases with the DUT connected to more than one spine, and start all protocols.
* Start bidirectional traffic between the local hosts and the remote hosts, and between remote hosts.
* Simulate a reload of one spine by stopping its protocols and bringing its link down on the traffic generator, then bring it back after a fixed time.
* While the spine is down verify that the traffic uses the remaining spines and that the loss is limited to the convergence time. Measure and record it.
* After the spine is back verify that the BGP sessions re-establish, the remote VTEPs, VNIs and MACs are present again (`show bgp l2vpn evpn summary`, `show vxlan remotevtep`, `show vxlan remotemac all`), and that the traffic returns to line rate with no further loss.
* Repeat the test for every spine, and then for all spines at the same time.

#### Test results
* While a spine is down, traffic uses the remaining spines and the loss is limited to the convergence time, which is recorded.
* When the spine is back, the BGP sessions re-establish and the remote VTEPs, VNIs and MACs are present again.
* Traffic returns to line rate with no further loss. This holds for each spine and for all spines reloaded at the same time.

