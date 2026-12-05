# BGP Unnumbered Test Plan

- [Overview](#overview)
    - [Scope](#scope)
    - [Testbed](#testbed)
- [Setup configuration](#setup-configuration)
- [Test cases](#test-cases)


## Overview

The goal of this test is to verify that the BGP Unnumbered feature works as expected.

### Scope

The test is targeting a running SONIC system with fully functioning configuration. The purpose of the test is to test BGP Unnumbered feature, which includes individual neighbor implementation.

### Testbed
Applicable to T0, T1, and T2 topologies.

### Related DUT CLI commands

| Command | Comment |
| ------- | ------- |
|Configuration commands|
| router bgp <ASN> | Enter BGP config mode |
| neighbor <interface_name> interface remote-as <remote_as>| neighbor level |
|Show commands|
| show run bgp | Display the current running BGP configuration |
| show ip bgp summary | Dispaly current neighbor relationships, can be done with ipv6 too |

### Sample DUT configuration files
BGP Unnumbered configs:

  router bgp 65100
   bgp router-id 10.1.0.1
   no bgp ebgp-requires-policy

   neighbor Ethernet48 interface remote-as 65200
   neighbor Ethernet48 description SONiC_Ethernet48_UNNUMBERED
   neighbor Ethernet48 capability extended-nexthop

   address-family ipv4 unicast
    neighbor Ethernet48 activate
   exit-address-family

   address-family ipv6 unicast
    neighbor Ethernet48 activate
   exit-address-family
  

## Setup configuration

This test requires configuring BGP unnumbered on both DUT and peer devices. Interfaces must be enabled for IPv6 link-local addressing, as BGP unnumbered relies on IPv6 link-local addresses. Ensure neighbor relationships are established using interface-based configuration.

### Interface configuration

Enable IPv6 link-local-only on each interface that participates in BGP unnumbered peering (no explicit IPv4/IPv6 address is assigned to the interface):

```
sudo config interface ipv6 enable use-link-local-only <intf name>
```

Example:
```
sudo config interface ipv6 enable use-link-local-only Ethernet48
```

Verify the interface has an IPv6 link-local address and is up:
```
show ipv6 interfaces
```

Apply the same interface configuration on the peer device before establishing the BGP unnumbered session.

## Test cases
### Test case #1 - BGP Unnumbered 

#### Test objective

Verify that a BGP Unnumbered session forms successfully between DUT and peer

Steps:
1. Configure BGP Unnumbered on DUT and peer using interface-based neighbors
2. Read the interface-keyed neighbor entry from CONFIG_DB, for example:
   `sonic-db-cli CONFIG_DB HGETALL "BGP_NEIGHBOR|PortChannel102"`
3. Check the rendered FRR configuration with `vtysh -c 'show running-config'` and confirm the interface neighbor, peer-group, and generated route-map entries match the configured neighbor
4. Enable required address-family (IPv4/IPv6)
5. Check BGP session state

Expected Result:
1. Session state is Established
2. Neighbor uses IPv6 link-local address
3. CONFIG_DB contains the expected interface-keyed `BGP_NEIGHBOR` row and values
4. FRR has the expected rendered peer-group and route-map configuration for the neighbor


### Test case #2 - Route Advertisement and Learning

#### Test objective

Verify routes are exchanged over BGP Unnumbered session

Steps:
1. Configure BGP Unnumbered on DUT and peer using interface-based neighbors
2. Enable required address-family (IPv4/IPv6)
3. Check BGP session state
4. Advertise routes (e.g., loopback prefixes) from DUT
5. Advertise routes from peer

Expected Result:
1. Routes are learned from peer and installed in routing table

### Test case #3 - Traffic Forwarding 

#### Test objective

Verify data-plane traffic using learned routes

Steps:
1. Establish BGP session and exchange routes
2. Send traffic between DUT and peer loopbacks

Expected Result:
1. Traffic successfully reaches destination
2. No packet loss after convergence

### Test case #4 - Link Flap Recovery 

#### Test objective

Verify BGP session resiliency to interface flaps

Steps:
1. Establish BGP session
2. Shutdown DUT interface
3. Bring interface back up

Expected Result:
1. Session transitions: Established → Idle → Established
2. Routes withdrawn and reinstalled correctly

### Test case #5 - BGP container Restart

#### Test objective

Verify BGP session resiliency when the BGP container (bgp docker) is restarted

Steps:
1. Establish BGP session
2. Restart BGP container on DUT
   * `sudo systemctl restart bgp`
4. Monitor BGP session state
5. Verify route table before and after restart

Expected Result:
1. Session transitions: Established → Idle/Active → Established
2. Routes are withdrawn during restart
3. Routes are reinstalled after session re-establishment
4. No stale routes remain in FIB
5. Convergence time is within acceptable threshold

### Test case #6 - Authentication

#### Test objective

Verify BGP unnumbered session stability with authentication enabled.

Steps:
1. Configure BGP unnumbered on DUT and peer
2. Enable password on both sides
3. Verify BGP session establishes successfully
4. Change password on DUT only
5. Observe session behavior
6. Reconfigure correct password

Expected Result:
1. Session establishes successfully with correct authentication
2. On password mismatch:
   * Session transitions to Idle
3. After correcting password:
   * Session returns to Established
4. Routes are withdrawn and reinstalled appropriately

### Test case #7 - BGP Unnumbered in VRF

#### Test objective

Verify BGP unnumbered functionality inside a VRF instance

Steps:
1. Create VRF on DUT
2. Assign interface to VRF
3. Configure BGP unnumbered under VRF context
4. Establish BGP session with peer in same VRF
5. Advertise routes within VRF
6. Inspect ASIC_DB for the learned route: find its next-hop / next-hop group (`sonic-db-cli ASIC_DB KEYS '*SAI_OBJECT_TYPE_NEXT_HOP*'`), check the next-hop group member count, and confirm each next-hop resolves to the RIF of the VRF interface
7. Perform interface flap (optional resilience check)

Expected Result:
1. BGP session establishes within VRF context
2. Routes are learned and installed in correct VRF routing table
3. No leakage into default VRF
4. ASIC_DB next-hop entries have the expected member count and point to the RIF bound to the VRF interface
5. After flap:
   * Session recovers correctly
   * Routes are reinstalled in VRF

### Test case #8 - BGP Unnumbered on PortChannel

#### Test objective

Verify BGP unnumbered over PortChannel (LAG) interfaces.

Steps:
1. Configure PortChannel between DUT and peer
2. Add member interfaces
3. Enable BGP unnumbered on PortChannel interface
4. Establish BGP session
5. Remove one member link
6. Restore member link
7. (Optional) Shut entire PortChannel and bring back up

Expected Result:
1. Session establishes over PortChannel interface
2. On single member failure:
   * Session remains Established (if LAG still operational)
3. On full PortChannel down:
   * Session transitions to Idle
4. After recovery:
   * Session returns to Established
5. Routes remain consistent and correctly reinstalled

### Test case #9 - ECMP Validation

#### Test objective

Verify Equal-Cost Multi-Path (ECMP) behavior with BGP unnumbered peers

Topology:
DUT connected to multiple peers over different interfaces (or PortChannels), all advertising the same prefix

Steps:
1. Configure BGP unnumbered on DUT with 2+ peers
2. Ensure all peers advertise identical prefix (e.g., same next-hop reachability)
3. Enable ECMP (if not default)
4. Verify BGP sessions reach Established
5. Check routing table for multiple next-hops
6. Inspect ASIC_DB for the next-hop group associated with the prefix using `sonic-db-cli ASIC_DB KEYS '*SAI_OBJECT_TYPE_NEXT_HOP_GROUP*'`; inspect the matching group and its `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER` entries, resolving each next hop to its router interface (RIF)
7. Send PTF traffic matching the shared-prefix route and verify packets egress on both physical interfaces
8. Perform the following disruptions:
   * Shut one interface
   * Restore interface

Expected Result:
1. Multiple next-hops installed for same prefix (ECMP active)
2. ASIC_DB shows a next-hop group with the expected member count and RIFs for the ECMP paths
3. PTF traffic is observed on both physical egress interfaces while both paths are available
4. On single path failure:
   * Only affected next-hop is removed
   * Remaining paths continue forwarding
5. On recovery:
   * Path is reinstalled into ECMP group
6. No duplicate or stale next-hops remain in FIB
7. Convergence is fast and consistent

### Test case #10 - BGP Unnumbered with BFD – Session Failure Detection

#### Test objective

Verify that Bidirectional Forwarding Detection (BFD) provides fast failure detection for BGP unnumbered sessions

Steps:
1. Configure BGP unnumbered between DUT and peer
2. Enable BFD on the BGP neighbor
3. Verify:
   * BGP session is Established
   * BFD session is Up
4. Shutdown DUT interface
5. Measure time for BFD session to go down
6. Observe BGP session state

Expected Result:
1. BFD session detects failure within configured interval
2. BGP session transitions quickly: Established → Idle
3. Route withdrawal is faster than standard BGP timers
4. No stale routes remain in FIB
5. After interface recovery:
   * BFD session comes Up
   * BGP session re-establishes
   * Routes are reinstalled

### Test case #11 - BFD Session Flap

#### Test objective

Verify BGP stability when BFD session flaps independently of link state.

Steps:
1. Establish BGP unnumbered session with BFD enabled
2. Verify both BGP and BFD are Up
3. Introduce BFD flap without bringing link down:
   * Drop BFD packets via ACL / control-plane filter
4. Restore BFD traffic

Expected Result:
1. On BFD failure:
   * BFD session → Down
   * BGP session → Idle
2. Routes are withdrawn immediately
3. On recovery:
   * BFD → Up
   * BGP → Established
4. Routes are reinstalled

### Test case #12 - Link-Local Reachability Loss

#### Test objective

Verify BGP when IPv6 link-local reachability is lost

Steps:
1. Establish BGP session
2. Block IPv6 link-local traffic (ACL or control-plane filter)
3. Monitor session

Expected Result:
1. BGP session times out → transitions to Idle
2. Routes withdrawn
3. After restoring reachability:
   * Session re-establishes
   * Routes reinstalled

### Test case #13 - Cold Reboot

#### Test objective

Verify BGP Unnumbered behavior during cold reboot

Steps:
1. Establish BGP session and traffic flow
2. Perform a cold reboot on the DUT
3. Monitor BGP session state and traffic during reboot and recovery

Expected Result:
1. BGP session is re-established automatically after reboot
2. Minimal traffic disruption
3. Routes preserved or quickly relearned

### Test case #14 - Warm Reboot

#### Test objective

Verify BGP Unnumbered behavior and IPv6 link-local/RA continuity during warm reboot

Steps:
1. Establish BGP session and confirm stable traffic flow
2. Record the interface IPv6 link-local address and capture Router Advertisements on the peer
3. Keep the capture running while performing a warm reboot on the DUT and through recovery
4. Monitor BGP session state and traffic during reboot and recovery

Expected Result:
1. BGP session is preserved or quickly re-established
2. The interface IPv6 link-local address is unchanged across warm reboot, or Router Advertisement continuity is observed across the warmboot window
3. Minimal or no traffic disruption
4. Routes preserved or quickly relearned

### Test case #15 - Fast Reboot

#### Test objective

Verify BGP Unnumbered behavior during fast reboot

Steps:
1. Establish BGP session and confirm stable traffic flow
2. Perform a fast reboot on the DUT
3. Monitor BGP session state and traffic during reboot and recovery

Expected Result:
1. BGP session is preserved or rapidly re-established.
2. Minimal traffic disruption
3. Routes preserved or quickly relearned

### Test case #16 - Extended Next-Hop for IPv4 Routes (RFC 5549)

#### Test objective

Verify an IPv4 NLRI is exchanged with an IPv6 next-hop over a BGP unnumbered session using the extended next-hop capability.

Steps:
1. Establish a BGP unnumbered session and enable the extended next-hop capability on both peers
2. Activate IPv4 unicast on the session
3. Advertise an IPv4 prefix from the peer
4. Inspect the received route and its next-hop on the DUT
5. Send PTF traffic to the advertised IPv4 prefix

Expected Result:
1. The IPv4 prefix is received with an IPv6 next-hop
2. The DUT installs the IPv4 route with a reachable IPv6 next-hop
3. PTF traffic to the IPv4 prefix is forwarded successfully

### Test case #17 - IPv4-Only and IPv6-Only Address-Family Activation

#### Test objective

Verify address-family activation is independent on a BGP unnumbered session.

Steps:
1. Establish a BGP unnumbered session with only IPv4 unicast activated
2. Advertise IPv4 and IPv6 prefixes from the peer
3. Verify received routes in both address families
4. Change the configuration to activate only IPv6 unicast and repeat the route advertisement

Expected Result:
1. With only IPv4 unicast activated, the IPv4 route is received and the IPv6 route is not
2. With only IPv6 unicast activated, the IPv6 route is received and the IPv4 route is not
3. The BGP session remains Established during both configurations

### Test case #18 - BGP Unnumbered on a Sub-Interface

#### Test objective

Verify interface-keyed BGP unnumbered works on an Ethernet or PortChannel sub-interface.

Steps:
1. Configure a supported Ethernet or PortChannel sub-interface on the DUT and peer, for example `Ethernet0.100` or `Po101.100`. PortChannel sub-interfaces must use the short form (`Po<id>.<vlan>`) with the `vlan` field set, because the long form (e.g. `PortChannel101.100`) exceeds the 15-character sub-interface name limit.
2. Enable IPv6 link-local-only addressing on the sub-interface
3. Configure the interface-keyed BGP neighbor and activate the required address-family
4. Verify the CONFIG_DB neighbor row, rendered FRR configuration, and BGP session state
5. Exchange a test prefix

Expected Result:
1. The sub-interface neighbor is represented by the expected interface-keyed `BGP_NEIGHBOR` row
2. The rendered FRR configuration includes the sub-interface neighbor
3. The session establishes and exchanges routes as it does on a bare interface

### Test case #19 - BGP Unnumbered Configuration through gNMI

#### Test objective

Verify that a BGP unnumbered neighbor configured through gNMI (OpenConfig/enhanced YANG model) behaves the same as one configured through the CLI.

Pre-condition:
* The DUT image supports gNMI Set for the enhanced BGP YANG model. If not supported, mark this test case as skipped.

Steps:
1. Use gNMI Set to configure an interface-based BGP unnumbered neighbor and activate the IPv4/IPv6 address-family
2. Check the `BGP_NEIGHBOR` entry in CONFIG_DB and the BGP neighbor configuration in FRR (`show running-config bgp`)
3. Check that the BGP session is Established and the DUT learns the test prefix advertised by the peer
4. Use gNMI Delete to remove the neighbor configuration

Expected Result:
1. The CONFIG_DB entry and FRR configuration match those created by the equivalent CLI configuration
2. The BGP session is Established and the test prefix is installed in the DUT routing table
3. After the gNMI Delete, the neighbor is removed from CONFIG_DB and FRR, the session goes down, and the learned route is withdrawn

### Test case #20 - IPv4 Address Takes Precedence over Link-Local Discovery

#### Test objective

Verify an IPv4 address configured on the interface takes precedence over IPv6 link-local discovery for the BGP unnumbered neighbor.

Steps:
1. Configure an IPv4 /30 or /31 address on an interface and configure an interface-keyed BGP neighbor on the same interface
2. Establish the BGP session and inspect the negotiated neighbor address and route next-hop

Expected Result:
1. The BGP session establishes using IPv4, not the IPv6 link-local address
2. The route next-hop and session details show IPv4-based peering

### Test case #21 - Remove Link-Local-Only Configuration from an Established Neighbor

#### Test objective

Verify BGP and generated configuration are cleaned up when IPv6 link-local-only configuration is removed from an active unnumbered interface.

Steps:
1. Configure IPv6 link-local-only on an interface and establish an interface-keyed BGP unnumbered session
2. Remove the link-local-only setting:
   * `sudo config interface ipv6 disable use-link-local-only <intf name>`
3. Inspect the BGP session (`show ipv6 bgp summary`), the CONFIG_DB `BGP_NEIGHBOR|<intf name>` entry, the FRR configuration (`show running-config bgp`), and syslog
4. Re-enable link-local-only on the interface

Expected Result:
1. The BGP session leaves the Established state, and routes learned from the neighbor are withdrawn from the routing table and ASIC_DB
2. The CONFIG_DB `BGP_NEIGHBOR|<intf name>` entry is not modified
3. The neighbor configuration remains in FRR (`show running-config bgp`), the session is not Established, and no bgpcfgd or FRR errors are logged in syslog
4. After re-enabling link-local-only, the session returns to Established and routes are reinstalled

### Test case #22 - BGP Unnumbered in VNET

#### Test objective

Verify BGP unnumbered in a VNET, including per-VNET ASN (Multi ASN), the IPv6 link-local IP2Me route, and ECMP across two unnumbered neighbors

Steps:
1. Create the `VNET|Vnet1001` entry with `vxlan_tunnel`, `vni`, and `asn: 4210000101`
2. Assign DUT interfaces to `Vnet1001` and configure two interface-based BGP unnumbered neighbors in the VNET
3. Establish both BGP sessions and advertise the same prefix from both peers
4. Inspect `show running-configuration bgp` and the VNET routing table
5. Inspect ASIC_DB for the next-hop group of the shared prefix and its `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER` entries, resolving each next-hop to its RIF
6. Send PTF traffic to the shared prefix and verify packets egress on both interfaces

Expected Result:
1. Running BGP configuration renders `router bgp 4210000101 vrf Vnet1001`, and both sessions use the VNET ASN rather than the global BGP ASN
2. Both sessions establish and the shared prefix is installed in the VNET routing table, not the default VRF
3. The VNET VR has the IPv6 link-local `fe80::/10` IP2Me route
4. ASIC_DB has a next-hop group with 2 members, each pointing to the RIF of one VNET interface
5. Traffic to the shared prefix reaches both next-hops

