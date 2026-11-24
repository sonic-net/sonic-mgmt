- [Overview](#overview)
  * [Scope](#scope)
  * [Testbed](#testbed)
  * [Breakout Modes](#breakout-modes)

- [Setup Configuration](#setup-configuration)
  * [Setup of DUT Switch](#setup-of-dut-switch
  * [Breakout Configuration](#breakout-configuration)


- [Test Cases][#test-cases]


## Overview
The Overview section provides a high-level understanding of what the document is about. It sets the context for breakout testing, configuration, and validation on the DUT (Device Under Test).

## Scope
The test targets a running SONiC system with basic network connectivity and supported breakout-capable interfaces.

The purpose of this test is to verify the port breakout (channelization) functionality on the SONiC device. This includes validating that high-speed physical ports can be split into multiple lower-speed logical interfaces and operate correctly under different configurations.

## Testbed
T1 TOPO

## Setup Configuration
This section defines the required devices and their roles in the test environment for validating breakout functionality in a T1 topology.

#### Setup of DUT switch
During testrun, Ansible will copy Breakout commands to DUT.

Breakout CLI COMMAND

- 'sudo config interface breakout Ethernet0 2x400G[200G] -f'
- 'sudo config interface breakout Ethernet0 4x200G[100G] -f'
- 'sudo config interface breakout Ethernet0 8x100G[50G] -f'

Ping Validation for IPv4 and IPv6 on DUT.
### Ping Validation for IPv4 and IPv6 on DUT

- IPv4: `ping <IPv4-peer>`
- IPv6: `ping6 <IPv6-peer>`

### Note:
- 'Verify the optics support for channelization speeds (800G, 400G, 100G) and execute the breakout configuration accordingly'
- 'Breakout should be done for both Fanout and DUT'

## Test cases
### Test case # 1 - Verify 2x400G L3 Interfaces After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that a randomly selected interface breaks into two 400G children, and that both IPv4 and IPv6 forwarding work through each child sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and existing child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected child before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` and `<child2>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` and `<FanoutChild2>`
- DUT/peer IPv4 pair: `192.0.2.1/31` and `192.0.2.0/31`
- DUT/peer IPv6 pair: `2001:db8:1::1/127` and `2001:db8:1::/127`

#### Test procedure

1. **Apply the breakout**

   ```text
   sudo config interface breakout <InterfaceName> '2x400G[200G]' -f -y
   sudo config interface breakout <FanoutInterface> '2x400G[200G]' -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes speed index admin_status
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes speed index admin_status
   ```

   Verify on the fanout that it is also in `2x400G[200G]` mode and that both fanout children are operational.

3. **Configure and test `<child1>`**

   **T0 PortChannel:**

   ```text
   sudo config portchannel add PortChannel10
   sudo config portchannel member add PortChannel10 <child1>
   sudo config interface startup PortChannel10
   sudo config interface ip add PortChannel10 192.0.2.1/31
   sudo config interface ip add PortChannel10 2001:db8:1::1/127
   ```

   On the peer, create `Port-Channel10`, add the corresponding peer port, and configure `192.0.2.0/31` and `2001:db8:1::/127`.

   **T1 routed:**

   ```text
   sudo config interface ip add <child1> 192.0.2.1/31
   sudo config interface ip add <child1> 2001:db8:1::1/127
   ```

   On the peer, configure the corresponding routed port with `192.0.2.0/31` and `2001:db8:1::/127`, then configure or verify the BGP neighbor.

   Run:

   ```text
   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary
   ```

4. **Move the same IP pair to `<child2>`**

   **T0 PortChannel:**

   ```text
   sudo config portchannel member del PortChannel10 <child1>
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config interface ip remove PortChannel10 2001:db8:1::1/127

   sudo config portchannel member add PortChannel10 <child2>
   sudo config interface ip add PortChannel10 192.0.2.1/31
   sudo config interface ip add PortChannel10 2001:db8:1::1/127
   ```

   Move the peer link to `<child2>` while keeping the peer PortChannel IP unchanged.

   **T1 routed:**

   ```text
   sudo config interface ip remove <child1> 192.0.2.1/31
   sudo config interface ip remove <child1> 2001:db8:1::1/127

   sudo config interface ip add <child2> 192.0.2.1/31
   sudo config interface ip add <child2> 2001:db8:1::1/127
   ```

   Move the peer routed configuration to the peer port corresponding to `<child2>`.

   Do not keep the same IP pair active on both breakout children at the same time.

5. **Verify IPv4, IPv6, BGP, and routing**

   ```text
   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary

   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>) "
   ```

   For T0, also verify `show interfaces portchannel` and `PORTCHANNEL_MEMBER|PortChannel10|*`. For T1, also verify `INTERFACE|<child2>*`.

6. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes speed index
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes speed index
   ```

   Repeat the relevant checks on the fanout. On a multi-ASIC DUT, use the namespace-specific `show interfaces breakout -n <asic>` and `sonic-db-cli` commands.

#### Expected result

- The DUT and fanout are in `2x400G[200G]` mode.
- `<child1>` and `<child2>` exist, are 400G, have the expected lane split, aliases, indexes, and `admin_status=up`.
- Old child ports are removed and no stale ConfigDB entries remain.
- IPv4 and IPv6 pings succeed for `<child1>` and later `<child2>`; success should be at least 50%.
- The IPv4 and IPv6 BGP sessions reach `Established` on the applicable topology.
- Only `<child2>` retains the final IP, PortChannel, or routed binding.
- The peer route is present in the IPv4 and IPv6 routing tables through `<child2>`.
- Breakout mode and port metadata remain unchanged after L3 traffic testing.

### Test case # 2 - Verify 4x200G L3 Interfaces After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that a randomly selected interface breaks into four 200G children and that IPv4/IPv6 forwarding works on each child sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and old child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected children before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>`, `<child2>`, `<child3>`, and `<child4>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` through `<FanoutChild4>`
- DUT/peer IPv4 pair: `192.0.2.1/31` and `192.0.2.0/31`
- DUT/peer IPv6 pair: `2001:db8:1::1/127` and `2001:db8:1::/127`

#### Test procedure

1. **Apply the breakout**

   ```text
   sudo config interface breakout <InterfaceName> '4x200G[100G]' -f -y
   sudo config interface breakout <FanoutInterface> '4x200G[100G]' -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <child3>
   sudo config interface startup <child4>

   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   sudo config interface startup <FanoutChild3>
   sudo config interface startup <FanoutChild4>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child3>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child4>" alias lanes index speed admin_status
   ```

   Verify on the fanout that it is in `4x200G[100G]` mode and all four fanout children are operational.

3. **Test each child sequentially**

   Use the same DUT/peer IPv4 and IPv6 pairs for every child. Never keep the pair active on more than one child at the same time.

   **T0 PortChannel:**

   ```text
   sudo config portchannel add PortChannel10
   sudo config interface startup PortChannel10
   ```

   On the peer, create `Port-Channel10` and configure `192.0.2.0/31` and `2001:db8:1::/127`.

   For each child, move the peer link and run:

   ```text
   sudo config portchannel member add PortChannel10 <child>
   sudo config interface ip add PortChannel10 192.0.2.1/31
   sudo config interface ip add PortChannel10 2001:db8:1::1/127

   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary

   sudo config portchannel member del PortChannel10 <child>
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config interface ip remove PortChannel10 2001:db8:1::1/127
   ```

   Repeat this block for `<child1>`, `<child2>`, `<child3>`, and `<child4>` in that order. The peer link should follow the same child sequence. Leave `<child4>` attached as the final active child.

   **T1 routed:**

   On the peer, configure each corresponding child port as routed with `192.0.2.0/31` and `2001:db8:1::/127`, then verify BGP.

   For each child, run:

   ```text
   sudo config interface ip add <child> 192.0.2.1/31
   sudo config interface ip add <child> 2001:db8:1::1/127

   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary

   sudo config interface ip remove <child> 192.0.2.1/31
   sudo config interface ip remove <child> 2001:db8:1::1/127
   ```

   Repeat this block for `<child1>`, `<child2>`, `<child3>`, and `<child4>`. Move the peer routed link with the DUT child and retain `<child4>` as the final active child.

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify `PORTCHANNEL_MEMBER|PortChannel10|*`. For T1, verify that no stale IP entry remains on `<child1>`, `<child2>`, or `<child3>` and only `<child4>` has the final binding.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child3>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child4>" alias lanes index speed
   ```

   Repeat the relevant checks on the fanout. On a multi-ASIC DUT, use namespace-specific breakout and CONFIG_DB commands.

#### Expected result

- The DUT and fanout are in `4x200G[100G]` mode.
- `<child1>` through `<child4>` exist, are 200G, and have one equal lane group each with no lane overlap.
- All child alias, lane, index, and speed values match the platform breakout data.
- Each child passes IPv4 ping and IPv6 ping during its turn.
- The applicable IPv4 and IPv6 BGP sessions reach `Established` before the child is released.
- The same DUT/peer IP pair is never active on multiple children simultaneously.
- `<child4>` remains the final active child for T0 or T1.
- `<child1>`, `<child2>`, and `<child3>` have no stale IP or PortChannel/VLAN binding unless the topology intentionally requires it.
- The breakout mode and child metadata remain unchanged after L3 traffic testing.

### Test case # 3 - Verify 8x100G L3 Interfaces After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `8x100G[50G]`  
**Purpose:** Verify that a randomly selected interface breaks into eight 100G children and that IPv4/IPv6 forwarding works through each child sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and old child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected children before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` through `<child8>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` through `<FanoutChild8>`
- DUT/peer IPv4 pair: `192.0.2.1/31` and `192.0.2.0/31`
- DUT/peer IPv6 pair: `2001:db8:1::1/127` and `2001:db8:1::/127`

#### Test procedure

1. **Apply the breakout**

   ```text
   sudo config interface breakout <InterfaceName> '8x100G[50G]' -f -y
   sudo config interface breakout <FanoutInterface> '8x100G[50G]' -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <child3>
   sudo config interface startup <child4>
   sudo config interface startup <child5>
   sudo config interface startup <child6>
   sudo config interface startup <child7>
   sudo config interface startup <child8>

   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   sudo config interface startup <FanoutChild3>
   sudo config interface startup <FanoutChild4>
   sudo config interface startup <FanoutChild5>
   sudo config interface startup <FanoutChild6>
   sudo config interface startup <FanoutChild7>
   sudo config interface startup <FanoutChild8>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>|<child5>|<child6>|<child7>|<child8>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 KEYS "PORT|Ethernet*"
   ```

   Also verify all four port properties for each child:

   ```text
   for p in <child1> <child2> <child3> <child4> <child5> <child6> <child7> <child8>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias lanes index speed admin_status
   done
   ```

   Verify on the fanout that it is in `8x100G[50G]` mode and all eight fanout children are operational.

3. **Test each child sequentially**

   Use the same DUT/peer IPv4 and IPv6 pairs for every child. Never keep the pair active on more than one child at the same time.

   **T0 PortChannel:**

   ```text
   sudo config portchannel add PortChannel10
   sudo config interface startup PortChannel10
   ```

   On the peer, create `Port-Channel10` and configure `192.0.2.0/31` and `2001:db8:1::/127`.

   For each child, move the peer link and run:

   ```text
   sudo config portchannel member add PortChannel10 <child>
   sudo config interface ip add PortChannel10 192.0.2.1/31
   sudo config interface ip add PortChannel10 2001:db8:1::1/127

   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary

   sudo config portchannel member del PortChannel10 <child>
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config interface ip remove PortChannel10 2001:db8:1::1/127
   ```

   Repeat this block for `<child1>` through `<child8>`. Leave `<child8>` attached as the final active child.

   **T1 routed:**

   On the peer, configure each corresponding child port as routed with `192.0.2.0/31` and `2001:db8:1::/127`, then verify BGP.

   For each child, run:

   ```text
   sudo config interface ip add <child> 192.0.2.1/31
   sudo config interface ip add <child> 2001:db8:1::1/127

   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary

   sudo config interface ip remove <child> 192.0.2.1/31
   sudo config interface ip remove <child> 2001:db8:1::1/127
   ```

   Repeat this block for `<child1>` through `<child8>`. Move the peer routed link with the DUT child and retain `<child8>` as the final active child.

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>|<child5>|<child6>|<child7>|<child8>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify `PORTCHANNEL_MEMBER|PortChannel10|*`. For T1, verify that no stale IP entry remains on `<child1>` through `<child7>` and only `<child8>` has the final binding.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"

   for p in <child1> <child2> <child3> <child4> <child5> <child6> <child7> <child8>; do
     redis-cli -n 4 HMGET "PORT|$p" alias lanes index speed
   done
   ```

   Repeat the relevant checks on the fanout. On a multi-ASIC DUT, use namespace-specific breakout and CONFIG_DB commands.

#### Expected result

- The DUT and fanout are in `8x100G[50G]` mode.
- `<child1>` through `<child8>` exist, are 100G, and have one equal lane group each with no lane overlap.
- All child aliases, lanes, indexes, speeds, and admin states match the platform breakout data.
- Removed old child ports are not present and no stale ConfigDB entry remains.
- Each child passes IPv4 ping and IPv6 ping during its turn.
- The applicable IPv4 and IPv6 BGP sessions reach `Established` before the child is released.
- The same DUT/peer IP pair is never active on multiple children simultaneously.
- `<child8>` remains the final active child for T0 or T1.
- `<child1>` through `<child7>` have no stale IP or PortChannel/VLAN binding unless the topology intentionally requires it.
- The peer routes are present in the IPv4 and IPv6 routing tables through `<child8>`.
- The breakout mode and child metadata remain unchanged after L3 traffic testing.

### Test case # 4 - Verify 1x800G L3 Interface After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `1x800G[400G]`  
**Purpose:** Verify that a randomly selected interface is configured as one 800G logical child and that IPv4/IPv6 forwarding and BGP work on it.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and existing child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected interface before breakout.

#### Test setup

- DUT parent and breakout child: `<InterfaceName>`
- Fanout parent and breakout child: `<FanoutInterface>`
- DUT/peer IPv4 pair: `192.0.2.1/31` and `192.0.2.0/31`
- DUT/peer IPv6 pair: `2001:db8:1::1/127` and `2001:db8:1::/127`

#### Test procedure

1. **Apply the breakout**

   ```text
   sudo config interface breakout <InterfaceName> '1x800G[400G]' -f -y
   sudo config interface breakout <FanoutInterface> '1x800G[400G]' -f -y

   sudo config interface startup <InterfaceName>
   sudo config interface startup <FanoutInterface>
   ```

   Start the matching fanout child corresponding to `<InterfaceName>`.

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +<InterfaceName> "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed admin_status
   redis-cli -n 4 KEYS "PORT|Ethernet*"
   ```

   Verify on the fanout that it is in `1x800G[400G]` mode and the logical 800G child is operational.

3. **Configure and verify IPv4/IPv6 forwarding**

   **T0 PortChannel:**

   ```text
   sudo config portchannel add PortChannel10
   sudo config portchannel member add PortChannel10 <InterfaceName>
   sudo config interface startup PortChannel10
   sudo config interface ip add PortChannel10 192.0.2.1/31
   sudo config interface ip add PortChannel10 2001:db8:1::1/127
   ```

   On the peer, create `Port-Channel10`, add the corresponding peer port, and configure `192.0.2.0/31` and `2001:db8:1::/127`.

   **T1 routed:**

   ```text
   sudo config interface ip add <InterfaceName> 192.0.2.1/31
   sudo config interface ip add <InterfaceName> 2001:db8:1::1/127
   ```

   On the peer, configure the corresponding port as routed with `192.0.2.0/31` and `2001:db8:1::/127`, then configure or verify the BGP neighbor.

4. **Verify traffic and routing**

   ```text
   ping -c 10 192.0.2.0
   ping6 -c 10 2001:db8:1::
   show ip bgp summary
   show bgp ipv6 summary

   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +<InterfaceName> "
   ```

   For T0, also verify `show interfaces portchannel` and `PORTCHANNEL_MEMBER|PortChannel10|*`. For T1, verify `INTERFACE|<InterfaceName>*`.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed
   ```

   Repeat the relevant checks on the fanout. On a multi-ASIC DUT, use the namespace-specific breakout and CONFIG_DB commands.

#### Expected result

- The DUT and fanout are in `1x800G[400G]` mode.
- `<InterfaceName>` exists as the 800G logical interface and is operational.
- The alias, lane, index, and speed values match the platform breakout data.
- Old child ports are removed and no stale ConfigDB entry remains.
- IPv4 and IPv6 ping succeed through the configured L3 interface.
- The applicable IPv4 and IPv6 BGP sessions reach `Established`.
- The peer networks are present in the IPv4 and IPv6 routing tables.
- T0 keeps the IP address on `PortChannel10`, while T1 keeps the IP address directly on `<InterfaceName>`.
- Breakout mode and port metadata remain unchanged after L3 traffic testing.

### Test case # 5 - Mixed Channelization on Single Port
1. Start with default configuration on the port.
2. Apply first breakout configuration:
        sudo config interface breakout Ethernet0 2x400G[200G] -f
3. Configure IPv4 addresses on resulting interfaces and verify:
        Interfaces come UP
        L3 connectivity (ping + BGP if applicable)
4. Without reboot, reconfigure the same port to a different breakout mode:
        sudo config interface breakout Ethernet0 4x200G[100G] -f
5. Verify:
        New interfaces are created correctly
        Interfaces are operational (UP)
        L3 connectivity is restored after reconfiguration
6. Again reconfigure to another mode:
        sudo config interface breakout Ethernet0 8x100G[50G] -f
7. Verify the interafce is up and L3 connectivity.
8. Revert back to original mode:
        sudo config interface breakout Ethernet0 1x800G[400G] -f

### Test case # 6 - Breakout interface flap with L3 configuration (2x400G) for IPv4 and IPv6
1. Apply breakout configuration on DUT using sudo config interface breakout Ethernet0 2x400G[200G] -f
2. Configure IPv4 addresses on breakout interfaces and establish L3 connectivity with peers
3. Shutdown and bring up one breakout interface using config interface shutdown/startup
4. Verify that interface comes back UP and L3 connectivity (ping) and L3 traffic is restored successfully

### Test case # 7 - Breakout interface flap with L3 configuration (4x200G) for IPv4 and IPv6
1. Apply breakout configuration on DUT using sudo config interface breakout Ethernet0 4x200G[100G] -f
2. Configure IPv4 addresses on breakout interfaces (Ethernet1 and Ethernet4) and establish L3 connectivity with peers
3. Shutdown and bring up one breakout interface using config interface shutdown/startup
4. Verify that interface comes back UP and L3 connectivity (ping) and L3 traffic is restored successfully

### Test case # 8 - Breakout interface flap with L3 configuration (8x100G) on Random Interface for IPv4 and IPv6
1. Apply breakout configuration on DUT using sudo config interface breakout Ethernet0 8x100G[50G] -f
2. Configure IPv4 and IPv6 addresses on breakout interfaces and establish L3 connectivity with peers
3. Shutdown and bring up one breakout interface using config interface shutdown/startup
4. Verify that interface comes back UP and L3 connectivity (ping) and L3 traffic is restored successfully

### Test case # 9 - Breakout Interface Flap with L3 Configuration (1x800G) on Random Interface for IPv4 and IPv6
1. Apply breakout configuration on DUT using sudo config interface breakout Ethernet0 1x800G[400G] -f
2. Configure IPv4 and IPv6 address on the interface and establish L3 connectivity with peer
3. Shutdown and bring up the interface using config interface shutdown/startup
4. Verify that interface comes back UP and L3 connectivity (ping) and L3 traffic is restored successfully

### Test case # 10 - MTU change on breakout interface on Random Interface for IPv4 and IPv6
1. Apply breakout configuration on DUT using sudo config interface breakout Ethernet0 2x400G[200G] -f
2. Configure IPv4 and IPv6 addresses on breakout interfaces
3. Change MTU on one breakout interface using config interface mtu <InterfaceName> 9100
4. Verify MTU update using show interface status and validate traffic forwarding with large packet size.
      For IPv4:
         ping <IPv4-peer> -s 8972 -M do
      For IPv6:
         ping6 <IPv6-peer> -s 8972

### Test Case # 11 - LLDP neighbors and restart recovery on T0 PortChannel breakout children

**Purpose:** Verify LLDP neighbor discovery, advertised child alias/description, child flap recovery, LLDP restart recovery, orchagent/SWSS recovery, and stale-entry cleanup while the live T0 `PortChannel101` is recreated over a breakout child.

**Test setup:**
- Topology: T0 PortChannel only.
- Live DUT AS: `65100`.
- Live peer: `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
- Live PortChannel: `PortChannel101`.
- Live PortChannel member: `Ethernet48`.
- Physical DUT parent: `<T0_PORTCHANNEL_PARENT>` — the parent of `Ethernet48`.
- Fanout parent: `<T0_FANOUT_PARENT>`.
- Breakout test mode: `4x200G[100G]`.
- Original/restored mode: `1x800G[400G]`.
- Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
- Tested member child: `<T0_CHILD1>`.
- Keep `PortChannel101`, peer `10.0.0.57`, and the DUT AS unchanged throughout the test.

#### 1. Record the live baseline
1. Confirm the live PortChannel and breakout state:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode
   ```

2. Confirm that `Ethernet48` is the live PortChannel member and identify its physical parent:

   ```text
   redis-cli -n 4 HGETALL "PORTCHANNEL_MEMBER|PortChannel101|Ethernet48"
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status
   ```

   `<T0_PORTCHANNEL_PARENT>` must be the physical parent of `Ethernet48`. Do not break out `PortChannel101` itself.

3. Save LLDP and port metadata:

   ```text
   show lldp table | tee /tmp/lldp_before.txt
   docker exec lldp lldpctl -f json > /tmp/lldpctl_before.json
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | tee /tmp/lldp_keys_before.txt
   redis-cli -n 4 HMGET "PORT|Ethernet48" alias description mtu
   docker exec lldp lldpcli show chassis
   docker exec lldp supervisorctl status
   docker exec lldp lldpcli show running-configuration | head -30
   ls /var/core
   ```

4. On the fanout or peer, record the neighbor associated with the live parent and verify that LLDP is enabled:

   ```text
   show lldp table
   show lldp neighbors
   ```

   At least one fanout port must send LLDP for each child whose LLDP entry is expected.

#### 2. Prepare the live PortChannel breakout
1. Remove the live member before breaking out its parent:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show interfaces portchannel PortChannel101
   ```

   `Ethernet48` must have no stale PortChannel membership before breakout.

2. Break out `<T0_PORTCHANNEL_PARENT>` and start all recreated DUT children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Configure the matching fanout parent and start the fanout children:

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   On the fanout, start the four ports corresponding to `<T0_CHILD1>`–`<T0_CHILD4>`.

4. Attach one recreated child to the live PortChannel:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

5. Verify breakout and live traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must be `LACP(A)(Up)`, `<T0_CHILD1>` must be selected, and peer `10.0.0.57` must remain `Established`.

#### 3. Verify LLDP entries for all breakout children
Wait at least 90 seconds for LLDP neighbor advertisements.

1. Compare LLDP database keys with the baseline:

   ```text
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff /tmp/lldp_keys_before.txt -
   ```

2. Check every recreated child:

   ```text
   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4>; do
     echo "== $p"
     show lldp neighbors $p
     redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:$p" | paste - -
     docker exec lldp lldpcli show neighbors ports $p details
   done
   ```

   A child has an LLDP entry only if its fanout peer sends LLDP. The `LLDP_ENTRY_TABLE` key count must match the entries displayed by `show lldp table`.

#### 4. Verify DUT neighbors and advertised child metadata
1. Read DUT-side LLDP identity and each child’s advertised fields:

   ```text
   ip link show eth0 | grep ether
   docker exec -i lldp lldpcli show chassis | grep SysDescr

   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias description mtu speed
     redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:$p" | paste - -
   done
   ```

   Confirm:
   - `lldp_rem_chassis_id` matches the DUT management MAC or DUT chassis identity.
   - `lldp_rem_sys_name` matches the peer name in `DEVICE_NEIGHBOR` or `show lldp table`.
   - `lldp_rem_port_id` is the peer physical port for a physical neighbor.
   - `lldp_rem_port_desc`, system description, management address, and capabilities match `lldpctl`.

2. Verify the neighbor data received on the fanout or peer:

   ```text
   show lldp table
   show lldp neighbors
   ```

   On the peer, confirm that:
   - The DUT chassis ID is the DUT MAC.
   - The DUT system description is the SONiC `SysDescr`.
   - The port ID is the recreated child alias.
   - The port description is the recreated child `description`.
   - Each child advertises only its own alias and description.

#### 5. Verify child description propagation
1. Record the original description of `<T0_CHILD1>`:

   ```text
   redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description
   ```

2. Change and verify the description:

   ```text
   sudo config interface description <T0_CHILD1> breakout-child-1
   sleep 60
   redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description
   show interfaces description <T0_CHILD1>
   ```

   Check the fanout/peer LLDP view. It must show `breakout-child-1` only for `<T0_CHILD1>`; sibling children must keep their original descriptions.

3. Restore the original description using the value recorded before the test:

   ```text
   sudo config interface description <T0_CHILD1> <ORIGINAL_DESCRIPTION>
   ```

#### 6. Verify LLDP recovery after child flap
1. Shut down `<T0_CHILD1>`:

   ```text
   sudo config interface shutdown <T0_CHILD1>
   sleep 20
   redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:<T0_CHILD1>"
   show lldp table
   show interfaces portchannel PortChannel101
   ```

   The LLDP entry for `<T0_CHILD1>` must disappear, but sibling LLDP entries must remain.

2. Restore `<T0_CHILD1>`:

   ```text
   sudo config interface startup <T0_CHILD1>
   sleep 90
   redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:<T0_CHILD1>"
   redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:<T0_CHILD1>" | paste - -
   show lldp table
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ```

   The `<T0_CHILD1>` LLDP entry must return with the same fields as before the flap. `PortChannel101` must recover and ping must succeed.

#### 7. Restart LLDP
1. Restart and verify the LLDP service:

   ```text
   sudo systemctl restart lldp
   sleep 60
   sudo systemctl status lldp | grep "active (running)"
   docker exec lldp supervisorctl status
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   docker exec lldp lldpcli show running-configuration | head -30
   ```

2. Compare the LLDP key list with the baseline:

   ```text
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff /tmp/lldp_keys_before.txt -
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ```

   LLDP must learn all expected child entries again without changing breakout or PortChannel state.

#### 8. Restart orchagent/SWSS
1. Disable SWSS autorestart, stop orchagent, and restart it:

   ```text
   sudo config feature autorestart swss disabled
   PID=$(docker exec swss supervisorctl pid orchagent)
   echo "orchagent_pid=$PID"
   docker exec swss kill -9 $PID
   docker exec swss supervisorctl start orchagent
   ```

2. Wait up to 300 seconds, then verify LLDP recovery:

   ```text
   sleep 30
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ```

   Re-enable SWSS autorestart:

   ```text
   sudo config feature autorestart swss enabled
   ```

   For a VOQ chassis, use `sudo systemctl reset-failed; sudo systemctl restart swss` and wait up to 600 seconds until `show system-health summary` is OK.

#### 9. Verify LLDP cleanup after breakout mode change
1. Change the live parent to `2x400G[200G]` and remove only the temporary PortChannel member first:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '2x400G[200G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD4>
   sleep 90
   ```

2. Verify stale LLDP entries:

   ```text
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   show lldp table
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(Ethernet0|Ethernet4) "
   ```

   Entries for removed children must not remain. Only recreated `400G` children may have entries.

3. Restore `4x200G[100G]`:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sleep 90
   ```

   LLDP keys must return for children that have live fanout peers.

### Test Case # 12 - LLDP_ENTRY_TABLE keys and content after T1 routed breakout, flap, restart and reboot

**Purpose:** Verify that APPL_DB `LLDP_ENTRY_TABLE` content matches `show lldp table` and `lldpctl` for every breakout child while the live T1 routed interface and all `64` BGP sessions are preserved.

**Test setup:**
- Topology: T1 routed only.
- DUT AS: `65100`.
- Live reference peer: `10.0.0.1`, AS `65200`.
- T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
- T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
- Live routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.
- Physical DUT parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
- Matching fanout parent: `<T1_FANOUT_PARENT>`.
- Breakout test mode: `4x200G[100G]`.
- Restored mode: `1x800G[400G]`.
- Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
- All `64` T1 BGP sessions must remain or return to `Established`.

#### 1. Record the original T1 state
1. Save the routed, BGP, LLDP, and breakout baseline:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status
   show lldp table
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   ls /var/core
   ```

2. Record the live routed parent and original interface metadata:

   ```text
   redis-cli -n 4 HMGET "PORT|<T1_ROUTED_PARENT>" alias description mtu speed
   redis-cli -n 4 HMGET "PORT|<T1_ROUTED_INTERFACE>" alias description mtu speed
   show runningconfiguration all | grep -E "<T1_ROUTED_INTERFACE>|10.0.0.1"
   ```

3. Create the three-view LLDP helper:

   ```text
   cat > /tmp/lldp_t1_views.sh <<'EOF'
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sed 's/LLDP_ENTRY_TABLE://' | sort > /tmp/lldp_t1_db.txt
   show lldp table | tail -n +4 | head -n -2 | awk '{print $1}' | sort > /tmp/lldp_t1_show.txt
   docker exec lldp /usr/sbin/lldpctl -f json | python3 -c 'import sys,json; d=json.load(sys.stdin)["lldp"]["interface"]; l=d if isinstance(d,list) else [d]; print("\n".join(sorted(k for i in l for k in i)))' > /tmp/lldp_t1_ctl.txt
   diff /tmp/lldp_t1_db.txt /tmp/lldp_t1_show.txt && echo "OK db=show"
   diff /tmp/lldp_t1_db.txt /tmp/lldp_t1_ctl.txt && echo "OK db=lldpctl"
   EOF
   chmod +x /tmp/lldp_t1_views.sh
   /tmp/lldp_t1_views.sh
   cp /tmp/lldp_t1_db.txt /tmp/lldp_t1_db_before.txt
   ```

#### 2. Break out the live T1 routed parent
1. Break out the DUT and matching fanout parents:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   Start the matching fanout ports for `<T1_CHILD1>`–`<T1_CHILD4>`.

2. Reapply the exact routed IP values recorded in step 1:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Do not create synthetic T1 addresses or remove live BGP neighbors.

3. Verify breakout and live routing:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

#### 3. Compare LLDP database, show command and lldpctl
Wait at least 90 seconds for LLDP advertisements.

### Test Case # 13 - SNMP interface, FDB, LLDP, queue and PFC objects after breakout (T0 PortChannel and T1 routed)

**Purpose:** Verify SNMP interface, counter, FDB, LLDP, queue, and PFC objects after breakout. This case covers T0 with live `PortChannel101` and T1 with the live routed interface carrying peer `10.0.0.1`.

**Test setup:**
- DUT breakout test mode: `4x200G[100G]`.
- Final restoration mode: `1x800G[400G]`.
- SNMP community: `<COMMUNITY>`.
- DUT management IP: `<DUT_IP>`.
- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Live peers: `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, `10.0.0.63`.
  - Reference peer: `10.0.0.57`, AS `64600`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>` — parent of `Ethernet48`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
- T1 live values:
  - Live routed interface: `<T1_ROUTED_INTERFACE>` carrying peer `10.0.0.1`.
  - Physical parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
  - T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
  - All `64` T1 BGP sessions must remain `Established`.

#### 1. Record the original baseline
1. Set SNMP variables and verify the SNMP containers:

   ```text
   export COMM=<COMMUNITY> DUT_IP=<DUT_IP>
   sudo docker exec snmp supervisorctl status
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | tee /tmp/snmp_ifname_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.2 | tee /tmp/snmp_ifdescr_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.18 | tee /tmp/snmp_ifalias_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.4 | tee /tmp/snmp_ifmtu_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15 | tee /tmp/snmp_ifhighspeed_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.7 | tee /tmp/snmp_ifadmin_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.8 | tee /tmp/snmp_ifoper_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.1.4.1.2 | tee /tmp/snmp_baseport_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.3.7 | tee /tmp/snmp_lldploc_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.4.1 | tee /tmp/snmp_lldprem_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.813 | tee /tmp/snmp_pfc_before.txt
   ```

2. Record live T0 state:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `Ethernet48` must be a live `PortChannel101` member.

3. Record live T1 state:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 sessions must be `Established`.

4. Record original parent metadata:

   ```text
   sonic-db-cli CONFIG_DB HMGET "PORT|<T0_PORTCHANNEL_PARENT>" alias speed admin_status description mtu index
   sonic-db-cli CONFIG_DB HMGET "PORT|<T1_ROUTED_INTERFACE>" alias speed admin_status description mtu index
   show interfaces breakout
   ls /var/core
   ```

#### 2. Prepare the live T0 PortChannel breakout
1. Remove only live member `Ethernet48`:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

2. Break out `<T0_PORTCHANNEL_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   On the fanout, configure and start the matching `<T0_CHILD1>`–`<T0_CHILD4>` peer ports.

3. Reattach one recreated child to the live PortChannel:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

4. Verify live T0 state:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must remain `LACP(A)(Up)` and `<T0_CHILD1>` must be selected.

#### 3. Prepare the live T1 routed breakout
1. Break out the live routed parent and start the recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Reapply the exact routed IP values recorded in step 1:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

3. Verify live T1 state:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 sessions must remain `Established`.

#### 4. Verify SNMP interface MIBs
1. Wait 90 seconds for the SNMP agent to refresh the interface list.

2. Read every recreated child from CONFIG_DB, APPL_DB, and the kernel:

   ```text
   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     echo "== $p"
     sonic-db-cli CONFIG_DB HMGET "PORT|$p" alias speed admin_status description mtu index
     sonic-db-cli APPL_DB HGET "PORT_TABLE:$p" oper_status
     ip link show $p | grep -E "ether|mtu"
   done
   ```

3. Repeat the SNMP interface walk and compare with the baseline:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | tee /tmp/snmp_ifname_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.2 | tee /tmp/snmp_ifdescr_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.18 | tee /tmp/snmp_ifalias_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.4 | tee /tmp/snmp_ifmtu_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15 | tee /tmp/snmp_ifhighspeed_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.7 | tee /tmp/snmp_ifadmin_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.8 | tee /tmp/snmp_ifoper_after.txt
   ```

For every child, verify:
- `ifName` equals the `PORT|<child>` alias.
- `ifDescr` or platform description matches the child.
- `ifAlias` equals the child description.
- `ifType` is `6` for an Ethernet child.
- `ifMtu` equals `ip link show` MTU.
- `ifHighSpeed` equals speed in Mbps, for example `100000`.
- `ifSpeed` is the 32-bit SNMP value, capped at `4294967295` for 100G.
- `ifAdminStatus` is `1` for up and `2` for down.
- `ifOperStatus` is `1` for up and `2` for down.
- Every child has a unique `ifIndex`.
- No old parent alias is duplicated.

#### 5. Verify interface counters and errors
1. Stop the port counter polling and clear the local counter cache:

   ```text
   sudo counterpoll port disable
   rm -rf /tmp/cache/intfstat /tmp/cache/portstat
   ```

2. Inject an error/discard value for one T0 child and one T1 child:

   ```text
   T0_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T0_CHILD1>)
   T1_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T1_CHILD1>)

   for c in SAI_PORT_STAT_IF_IN_ERRORS SAI_PORT_STAT_IF_IN_DISCARDS SAI_PORT_STAT_IF_OUT_ERRORS SAI_PORT_STAT_IF_OUT_DISCARDS; do
     redis-cli -n 2 HSET COUNTERS:$T0_OID $c 5
     redis-cli -n 2 HSET COUNTERS:$T1_OID $c 5
   done

   T1_RIF=$(redis-cli -n 2 HGET COUNTERS_RIF_NAME_MAP <T1_ROUTED_INTERFACE>)
   redis-cli -n 2 HSET COUNTERS:$T1_RIF SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS 5
   redis-cli -n 2 HSET COUNTERS:$T1_RIF SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS 5
   ```

3. Verify DUT counters and SNMP MIB values:

   ```text
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T1_CHILD1>
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.14
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.20
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.13
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.19
   ```

4. Send 2000 packets and verify only the selected child counters increase:

   ```text
   ping -f -c 2000 10.0.0.57
   ping -f -c 2000 10.0.0.1
   sleep 30
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.6
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.10
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T1_CHILD1>
   ```

5. Restore polling and clear test values:

   ```text
   sudo counterpoll port enable
   redis-cli -n 2 HDEL COUNTERS:$T0_OID SAI_PORT_STAT_IF_IN_ERRORS SAI_PORT_STAT_IF_IN_DISCARDS SAI_PORT_STAT_IF_OUT_ERRORS SAI_PORT_STAT_IF_OUT_DISCARDS
   redis-cli -n 2 HDEL COUNTERS:$T1_OID SAI_PORT_STAT_IF_IN_ERRORS SAI_PORT_STAT_IF_IN_DISCARDS SAI_PORT_STAT_IF_OUT_ERRORS SAI_PORT_STAT_IF_OUT_DISCARDS
   ```

#### 6. Verify FDB objects
Run the FDB part only for T0 PortChannel.

1. Generate traffic from the T0 peer or PTF behind `PortChannel101`:

   ```text
   ping -c 5 10.0.0.57
   sleep 30
   show mac | grep -E "PortChannel101|<T0_CHILD1>"
   ```

2. Walk the bridge FDB MIBs:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.7.1.2.2.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.4.3.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.1.4.1.2
   ```

   The peer MAC bridge port must map to `PortChannel101` or its active breakout member `ifIndex`.

3. Clear FDB and verify removal:

   ```text
   sudo sonic-clear fdb all
   sleep 15
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.7.1.2.2.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.4.3.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.1.4.1.2
   ```

   T1 routed interfaces do not use FDB learning for routed peers.

#### 7. Verify LLDP MIB objects
```text
snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.3.7 | tee /tmp/snmp_lldploc_after.txt
snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.4.1 | tee /tmp/snmp_lldprem_after.txt
diff /tmp/snmp_lldploc_before.txt /tmp/snmp_lldploc_after.txt
show lldp table
```

For every fanout-connected child:
- `lldpLocPortId` equals the child alias.
- `lldpLocPortDesc` equals the child description.
- `lldpRemTable` remote port and system name match `show lldp table`.

#### 8. Verify queue MIB objects
1. Check ConfigDB and DUT queue counters:

   ```text
   redis-cli -n 4 KEYS "QUEUE|<T0_CHILD1>|*"
   redis-cli -n 4 KEYS "QUEUE|<T1_CHILD1>|*"
   show queue counters <T0_CHILD1>
   show queue counters <T1_CHILD1>
   ```

   Generate default queue entries if needed:

   ```text
   sudo config qos reload --ports <T0_CHILD1>,<T1_CHILD1>
   sudo config save -y
   ```

2. Verify the SNMP queue OIDs:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.580.1.5.5.1.4.<IFINDEX_OF_T0_CHILD1>
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.580.1.5.5.1.4.<IFINDEX_OF_T1_CHILD1>
   ```

   The number of egress queue indexes must equal the number of unicast queues in `show queue counters`. Repeat for every recreated child.

#### 9. Verify PFC MIB objects
```text
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.813 | tee /tmp/snmp_pfc_after.txt
diff /tmp/snmp_pfc_before.txt /tmp/snmp_pfc_after.txt
```

Verify `cpfcIfRequests`, `cpfcIfIndications`, `requestsPerPriority`, and `indicationsPerPriority` for every recreated child `ifIndex`.

#### 10. Flap one child
For T0, flap `<T0_CHILD1>` while it is a `PortChannel101` member. For T1, flap `<T1_CHILD1>` while it carries `<T1_ROUTED_INTERFACE>`.

```text
sudo config interface shutdown <TEST_CHILD>
sleep 30
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.7
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.8
sudo config interface startup <TEST_CHILD>
sleep 60
ping -c 5 <PEER_IP>
```

Only the flapped child must change admin and oper status. Its `ifIndex` must remain unchanged.

#### 11. Restart SNMP
```text
sudo systemctl restart snmp
sleep 60
sudo docker exec snmp supervisorctl status
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1
```

Compare interface names and indexes with the step 4 baseline. Counter and uptime differences are acceptable.

#### 12. Change breakout mode with SNMP objects present
1. Change to `2x400G[200G]`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '2x400G[200G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD4>
   sudo config interface breakout <T1_ROUTED_PARENT> '2x400G[200G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD4>
   sleep 90
   ```

2. Verify no removed-child SNMP entry remains:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15
   ```

   Removed child aliases must not appear. Recreated `400G` children must report `ifHighSpeed=400000`.

3. Restore `4x200G[100G]`:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   sleep 90
   ```

#### 13. Run repository SNMP tests
Run the original mode baseline, then rerun the breakout state:

```text
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_interfaces.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_fdb.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_lldp.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_queue.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_queue_counters.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_pfc_counters.py
```

The FDB test is required only for T0 PortChannel; T1 routed FDB is skipped.

#### 14. Cleanup and restore live topology
1. Restore T0 live `Ethernet48` and `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '1x800G[400G]' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '1x800G[400G]' -f -y
   ```

2. Restore T1 live routed interface and parent:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '1x800G[400G]' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '1x800G[400G]' -f -y
   ```

   Reapply the original T1 IPv4/IPv6/BGP configuration if needed.

3. Final SNMP verification:

   ```text
   sudo config save -y
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | tee /tmp/snmp_if_end.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15
   show interfaces breakout current-mode
   show interfaces portchannel PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   sudo counterpoll port enable
   rm -f /tmp/snmp_*.txt
   ```

**Expected:**
- Every breakout child has a valid SNMP interface entry with alias, type, MTU, speed, status, description, and unique `ifIndex`.
- T0 `PortChannel101` remains operational and T1 routed peers remain reachable.
- T1 preserves all `64` established BGP sessions.
- Port and RIF error/discard values follow `COUNTERS_DB`, and traffic counters increase only on the selected child paths.
- T0 FDB entries map to the active PortChannel/child `ifIndex`; T1 routed peers do not appear as FDB entries.
- LLDP local and remote MIBs match `show lldp table` and the peer fanout state.
- Queue OIDs and PFC counters exist for every recreated child.
- Child flap changes only the selected child status and restores its `ifIndex` and traffic.
- SNMP restart leaves interface names and indexes unchanged.
- Removed `100G`/`200G` children have no stale SNMP entries after mode change.
- Cleanup restores `Ethernet48`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to `1x800G[400G]`.

### Test Case # 14 - gNMI telemetry for live T0 PortChannel and T1 routed breakout interfaces

**Purpose:** Verify gNMI capability, Get, and Subscribe operations for breakout interface configuration, status, and counters. The test preserves the live T0 `PortChannel101` uplink and the live T1 routed interface carrying peer `10.0.0.1`.

**Test setup:**
- Breakout test mode: `4x200G[100G]`.
- Restoration mode: `1x800G[400G]`.
- gNMI server IP: `<DUT_MGMT_IP>`.
- gNMI/telemetry service: `<GNMI_CONTAINER>` (`gnmi` or `telemetry`, depending on the image).
- gNMI client certificates: use the certificate setup from `tests/gnmi/conftest.py`.
- T0 live values:
  - PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>` — parent of `Ethernet48`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Live peers: `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, `10.0.0.63`.
- T1 live values:
  - Routed interface: `<T1_ROUTED_INTERFACE>` — interface carrying peer `10.0.0.1`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Live peers: `10.0.0.1`–`10.0.0.127`.
  - All `64` T1 BGP sessions must remain `Established`.

#### 1. Record the live baseline
1. Verify gNMI feature and container state:

   ```text
   show feature status | grep -iE "gnmi|telemetry"
   show feature status
   docker ps | grep -iE "gnmi|telemetry"
   sudo docker exec <GNMI_CONTAINER> supervisorctl status
   ```

   Enable telemetry only if it is disabled on the test image:

   ```text
   sudo config feature state telemetry enabled
   sudo config save -y
   sleep 60
   docker ps | grep <GNMI_CONTAINER>
   ```

   Use `gnmi` instead of `telemetry` if that is the container name on the installed image.

2. Record live T0 state:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `Ethernet48` must be a live `PortChannel101` member.

3. Record live T1 state:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 sessions must be `Established` before breakout.

4. Save baseline SONiC data used by gNMI:

   ```text
   redis-cli -n 4 HMGET "PORT|Ethernet48" alias speed mtu admin_status description
   redis-cli -n 4 KEYS "BREAKOUT_CFG|*"
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet48
   ls /var/core
   ```

#### 2. Prepare live T0 breakout for gNMI
1. Remove live member `Ethernet48` before changing breakout:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

2. Break out the physical parent and start recreated DUT children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Configure and start matching fanout children:

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   On the fanout, start the ports corresponding to `<T0_CHILD1>`–`<T0_CHILD4>`.

4. Attach one recreated child to live `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

5. Verify T0 state:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

#### 3. Prepare live T1 breakout for gNMI
1. Break out the live routed parent and start recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Reapply the original routed IP configuration of `<T1_ROUTED_INTERFACE>`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Use the addresses recorded in step 1. Do not create synthetic T1 peer addresses.

3. Verify T1 state:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

#### 4. Verify gNMI capabilities and configuration
1. From the sonic-mgmt controller, run the repository gNMI capability test:

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c gnmi/test_gnmi.py
   ```

2. Verify breakout values through native SONiC DB gNMI paths:

   ```text
   /sonic-db:CONFIG_DB/localhost/BREAKOUT_CFG/<T0_PORTCHANNEL_PARENT>
   /sonic-db:CONFIG_DB/localhost/BREAKOUT_CFG/<T1_ROUTED_PARENT>
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/speed
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/admin_status
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/description
   /sonic-db:CONFIG_DB/localhost/PORT/<T1_CHILD1>/speed
   /sonic-db:CONFIG_DB/localhost/PORT/<T1_CHILD1>/admin_status
   /sonic-db:CONFIG_DB/localhost/PORT/<T1_CHILD1>/description
   ```

   Read these paths using `gnmi_get` or the sonic-mgmt gNMI helper. Compare the values against:

   ```text
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>" brkout_mode
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T1_ROUTED_PARENT>" brkout_mode
   redis-cli -n 4 HMGET "PORT|<T0_CHILD1>" speed admin_status description
   redis-cli -n 4 HMGET "PORT|<T1_CHILD1>" speed admin_status description
   ```

   For `4x200G[100G]`, recreated children must report `speed=200000`. The admin state must match `show interfaces status`.

#### 5. Verify gNMI APPL_DB and STATE_DB status
1. Subscribe to or Get the child status from APPL_DB:

   ```text
   /sonic-db:APPL_DB/localhost/PORT_TABLE/<T0_CHILD1>/oper_status
   /sonic-db:APPL_DB/localhost/PORT_TABLE/<T1_CHILD1>/oper_status
   ```

2. Compare against SONiC state:

   ```text
   redis-cli -n 0 HMGET "PORT_TABLE:<T0_CHILD1>" oper_status
   redis-cli -n 0 HMGET "PORT_TABLE:<T1_CHILD1>" oper_status
   show interfaces status <T0_CHILD1>
   show interfaces status <T1_CHILD1>
   ```

   The gNMI value must match the APPL_DB `oper_status` and the DUT operational state.

3. Verify all recreated children, not only `<T0_CHILD1>` and `<T1_CHILD1>`:

   ```text
   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias speed mtu admin_status description
     redis-cli -n 0 HMGET "PORT_TABLE:$p" oper_status
   done
   ```

   Every gNMI result must correspond to an existing child and must not return a removed parent or sibling entry.

#### 6. Verify gNMI counter subscription
1. Get the recreated-child port OIDs:

   ```text
   T0_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T0_CHILD1>)
   T1_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T1_CHILD1>)
   echo "T0_OID=$T0_OID"
   echo "T1_OID=$T1_OID"
   ```

2. Subscribe to these native DB paths:

   ```text
   /sonic-db:COUNTERS_DB/localhost/COUNTERS_PORT_NAME_MAP/<T0_CHILD1>
   /sonic-db:COUNTERS_DB/localhost/COUNTERS_PORT_NAME_MAP/<T1_CHILD1>
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T0_OID>/SAI_PORT_STAT_IF_IN_OCTETS
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T0_OID>/SAI_PORT_STAT_IF_OUT_OCTETS
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T1_OID>/SAI_PORT_STAT_IF_IN_OCTETS
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T1_OID>/SAI_PORT_STAT_IF_OUT_OCTETS
   ```

   Run repository CounterDB polling or streaming checks:

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c gnmi/test_gnmi_countersdb.py
   ```

3. Clear counters and send real traffic:

   ```text
   sonic-clear counters
   ping -c 1000 -s 972 -i 0.01 10.0.0.57
   ping -c 1000 -s 972 -i 0.01 10.0.0.1
   sleep 30
   ```

4. Verify counters in CLI and gNMI:

   ```text
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T1_CHILD1>
   redis-cli -n 2 HGETALL "COUNTERS:$T0_OID"
   redis-cli -n 2 HGETALL "COUNTERS:$T1_OID"
   ```

   RX/TX byte and packet counters must increase for the selected physical child paths. Counters on sibling children must remain near zero except for control traffic.

#### 7. Verify gNMI subscription modes
Use `gnmi_subscribe_polling`, `gnmi_subscribe_streaming_sample`, and `gnmi_subscribe_streaming_onchange` from `tests/gnmi/helper.py`.

1. Polling subscription:

   ```text
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/speed
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T0_OID>/SAI_PORT_STAT_IF_IN_OCTETS
   ```

2. Streaming sample subscription:

   ```text
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T1_OID>/SAI_PORT_STAT_IF_OUT_OCTETS
   ```

   A sample update must arrive at the requested sample interval and the counter value must match COUNTERS_DB.

3. Streaming on-change subscription:

   ```text
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/admin_status
   /sonic-db:APPL_DB/localhost/PORT_TABLE/<T0_CHILD1>/oper_status
   ```

   The subscription must report only meaningful state changes, not repeated unchanged values.

#### 8. Verify flap updates
1. Shut down `<T0_CHILD1>` while it is a `PortChannel101` member:

   ```text
   sudo config interface shutdown <T0_CHILD1>
   sleep 30
   show interfaces status <T0_CHILD1>
   show interfaces portchannel PortChannel101
   ```

2. Confirm gNMI reports `admin_status=down` and `oper_status=down`.

3. Restore `<T0_CHILD1>`:

   ```text
   sudo config interface startup <T0_CHILD1>
   sleep 60
   show interfaces status <T0_CHILD1>
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ```

   gNMI must return `admin_status=up`, `oper_status=up`, and unchanged counter OIDs.

4. Repeat with `<T1_CHILD1>` without removing its routed IP configuration:

   ```text
   sudo config interface shutdown <T1_CHILD1>
   sleep 30
   show ip bgp summary
   sudo config interface startup <T1_CHILD1>
   sleep 60
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

   All `64` T1 sessions must recover.

#### 9. Restart telemetry/gNMI
1. Restart the image-specific service:

   ```text
   sudo systemctl restart telemetry
   ```

   If the DUT uses the `gnmi` container, use:

   ```text
   docker exec <GNMI_CONTAINER> supervisorctl restart <GNMI_PROGRAM>
   ```

2. Wait 60 seconds and verify the container and subscriptions:

   ```text
   docker ps | grep -iE "gnmi|telemetry"
   sudo docker exec <GNMI_CONTAINER> supervisorctl status
   show interfaces status
   show ip bgp summary
   ```

   gNMI Get and Subscribe must work again without stale child names or changed counter OIDs.

### Test Case # 15 - Breakout traffic forwarding after cold reboot (T0 PortChannel and T1 routed)

**Purpose:** Verify that the saved `4x200G[100G]` breakout configuration, breakout children, IPv4/IPv6 forwarding, live T0 `PortChannel101`, and live T1 routed/BGP state are restored after a cold reboot.

**Test setup:**
- Breakout test mode: `4x200G[100G]`.
- Final restoration mode: `1x800G[400G]`.
- T0 live values:
  - PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Physical DUT parent: `<T0_PORTCHANNEL_PARENT>` — parent of `Ethernet48`.
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Peer addresses: `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, `10.0.0.63`.
  - IPv6 peer: `<T0_PEER_IPV6_57>`.
  - Reference T0 peer: `10.0.0.57`, AS `64600`.
- T1 live values:
  - Routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.
  - Physical DUT parent: `<T1_ROUTED_PARENT>`.
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Reference IPv4 peer: `10.0.0.1`.
  - IPv6 peer: `<T1_PEER_IPV6_1>`.
  - T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
  - T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
  - All `64` T1 BGP sessions must be `Established`.

#### 1. Record the live baseline
1. Record T0 live state:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ipv6 interface PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `Ethernet48` must be a member of `PortChannel101` before the test.

2. Record T1 live state:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 sessions must be `Established`.

3. Record original interface and route values:

   ```text
   redis-cli -n 4 HMGET "PORT|<T0_PORTCHANNEL_PARENT>" alias speed admin_status description mtu
   redis-cli -n 4 HMGET "PORT|<T1_ROUTED_INTERFACE>" alias speed admin_status description mtu
   show runningconfiguration all | grep -E "PortChannel101|Ethernet48|<T1_ROUTED_INTERFACE>|10.0.0.1"
   ls /var/core
   ```

#### 2. Prepare live T0 breakout state
1. Remove live member `Ethernet48`:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

2. Break out `<T0_PORTCHANNEL_PARENT>` and start all recreated DUT children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Break out the matching fanout parent and start matching fanout children:

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

4. Attach `<T0_CHILD1>` to live `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

5. Verify T0 breakout and L3 traffic before reboot:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ipv6 interface PortChannel101
   show ip bgp summary
   ping -c 10 10.0.0.57
   ping6 -c 10 <T0_PEER_IPV6_57>
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   sonic-clear counters
   ping -c 1000 -i 0.01 10.0.0.57
   show interfaces counters -i <T0_CHILD1>
   ```

   `PortChannel101` must remain `LACP(A)(Up)` and `<T0_CHILD1>` must be selected.

#### 3. Prepare live T1 breakout state
1. Break out `<T1_ROUTED_PARENT>` and start recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Reapply the original routed IPv4/IPv6 configuration:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Use the exact addresses and prefix lengths recorded in step 1. Do not create synthetic routed addresses.

3. Verify T1 breakout and L3 traffic before reboot:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 10 10.0.0.1
   ping6 -c 10 <T1_PEER_IPV6_1>
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   sonic-clear counters
   ping -c 1000 -i 0.01 10.0.0.1
   show interfaces counters -i <T1_CHILD1>
   ```

   All `64` T1 sessions must remain `Established`.

#### 4. Save the reboot baseline
1. Save the complete breakout and live L3 state:

   ```text
   sudo config save -y
   ```

2. Record baseline files and state on the DUT:

   ```text
   show interfaces breakout current-mode | tee /tmp/breakout_before_reboot.txt
   show interfaces portchannel PortChannel101 | tee /tmp/pc_before_reboot.txt
   show ip interface | tee /tmp/ip_before_reboot.txt
   show ipv6 interface | tee /tmp/ipv6_before_reboot.txt
   show ip bgp summary | tee /tmp/bgp_before_reboot.txt
   cp /etc/sonic/config_db.json /home/admin/config_db_before_reboot.json
   ```

3. Start continuous traffic monitors:

   ```text
   nohup ping -i 0.2 10.0.0.57 > /tmp/ping_t0_reboot.txt 2>&1 &
   nohup ping -i 0.2 10.0.0.1 > /tmp/ping_t1_reboot.txt 2>&1 &
   ```

   Reboot traffic loss is allowed for the reboot interval; each monitor must recover afterward.

#### 5. Execute the cold reboot
1. Open serial-console or KVM access before reboot.

2. Reboot the DUT:

   ```text
   sudo reboot
   ```

3. Wait for SSH, management, and containers to return. Do not continue while only the management interface is available.

   ```text
   docker ps
   show system-health summary
   ```

   The required containers and system-health state must be healthy before forwarding verification.

#### 6. Verify breakout state after reboot
1. Verify both physical parents:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>" brkout_mode
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T1_ROUTED_PARENT>" brkout_mode
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>|<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   ```

   Both parents must return to `4x200G[100G]` and all recreated children must exist.

2. Verify CONFIG_DB and persisted configuration:

   ```text
   cmp /home/admin/config_db_before_reboot.json /etc/sonic/config_db.json
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   redis-cli -n 4 KEYS "BGP_NEIGHBOR|*"
   ```

   Reboot may update runtime-only values, but breakout, PortChannel membership, routed IP, and live BGP entries must persist.

#### 7. Verify live T0 state after reboot
```text
show interfaces portchannel PortChannel101
redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
show ip interface PortChannel101
show ipv6 interface PortChannel101
show ip bgp summary
ping -c 10 10.0.0.57
ping6 -c 10 <T0_PEER_IPV6_57>
ping -c 5 10.0.0.59
ping -c 5 10.0.0.61
ping -c 5 10.0.0.63
show interfaces counters -i <T0_CHILD1>
```

`PortChannel101` must be `LACP(A)(Up)`, `<T0_CHILD1>` must be selected, and live T0 peers must remain established.

#### 8. Verify live T1 state after reboot
```text
show ip interface <T1_ROUTED_INTERFACE>
show ipv6 interface <T1_ROUTED_INTERFACE>
show ip route 10.0.0.1/32
show ip bgp summary
show ip bgp neighbors 10.0.0.1
ping -c 10 10.0.0.1
ping6 -c 10 <T1_PEER_IPV6_1>
ping -c 5 10.0.0.33
ping -c 5 10.0.0.127
show interfaces counters -i <T1_CHILD1>
```

All `64` T1 BGP sessions must return to `Established`.

#### 9. Verify traffic monitors and counters
```text
pkill -SIGINT ping
sleep 5
tail -20 /tmp/ping_t0_reboot.txt
tail -20 /tmp/ping_t1_reboot.txt
ping -c 1000 -i 0.01 10.0.0.57
ping -c 1000 -i 0.01 10.0.0.1
show interfaces counters -i <T0_CHILD1>
show interfaces counters -i <T1_CHILD1>
```

Packet loss must be limited to the reboot interval. After system recovery, every monitor must show successful ping replies and the selected children must show incrementing counters.

#### 10. Optional IPv4/IPv6 forwarding validation
If PTF traffic is available, run test traffic through both live paths:

```text
# T0: send traffic through PortChannel101 and verify <T0_CHILD1> or selected LAG member.
# T1: send traffic through <T1_ROUTED_INTERFACE> and verify <T1_CHILD1> or actual routed child.
```

Verify the traffic reaches the peer and counters increase only on the active T0/T1 data path.

#### 11. Cleanup and restore live topology
1. Restore T0 live `Ethernet48`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '1x800G[400G]' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '1x800G[400G]' -f -y
   ```

2. Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '1x800G[400G]' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '1x800G[400G]' -f -y
   ```

   Reapply the original T1 IPv4/IPv6/BGP configuration if it is not restored automatically.

3. Save and verify final live state:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel PortChannel101
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ping -c 10 10.0.0.57
   ping6 -c 10 <T0_PEER_IPV6_57>
   ping -c 10 10.0.0.1
   ping6 -c 10 <T1_PEER_IPV6_1>
   rm -f /tmp/breakout_before_reboot.txt /tmp/pc_before_reboot.txt /tmp/ip_before_reboot.txt /tmp/ipv6_before_reboot.txt /tmp/bgp_before_reboot.txt /tmp/ping_t0_reboot.txt /tmp/ping_t1_reboot.txt
   ```

**Expected:**
- The cold reboot returns the DUT to `4x200G[100G]` on both live physical parents.
- T0 recreates `<T0_CHILD1>`–`<T0_CHILD4>`, restores `PortChannel101`, and restores IPv4/IPv6 forwarding through the selected child.
- T1 recreates `<T1_CHILD1>`–`<T1_CHILD4>`, restores `<T1_ROUTED_INTERFACE>`, and returns all `64` BGP sessions to `Established`.
- Temporary reboot traffic loss is allowed; forwarding and continuous ping must recover after containers and system health are healthy.
- No removed `100G` child remains stale after reboot.
- Cleanup restores live `Ethernet48`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to `1x800G[400G]`.

### Test case # 16 - Breakout interface traffic forwarding after warm-reboot (IPv4 and IPv6)
1. Apply breakout configuration on DUT and configure IPv4 and IPv6 addresses on L3 interfaces
2. Verify initial L3 connectivity with peers using ping (IPv4) and ping6 (IPv6) and with L3 traffic.
3. Reboot DUT using warm-reboot
4. Verify breakout configuration, interface state, L3 traffic and L3 connectivity (IPv4 and IPv6) are restored after reboot using ping and ping6

### Test case # 17 - Breakout interface traffic forwarding after fast-reboot (IPv4 and IPv6)
1. Apply breakout configuration on DUT and configure IPv4 and IPv6 addresses on L3 interfaces
2. Verify initial L3 connectivity with peers using ping (IPv4) and ping6 (IPv6) and with L3 traffic.
3. Reboot DUT using fast-reboot
4. Verify breakout configuration, interface state, L3 traffic and L3 connectivity (IPv4 and IPv6) are restored after reboot using ping and ping6

### Test case # 18 - Breakout interface traffic forwarding after soft-reboot (IPv4 and IPv6)
1. Apply breakout configuration on DUT and configure IPv4 and IPv6 addresses on L3 interfaces
2. Verify initial L3 connectivity with peers using ping (IPv4) and ping6 (IPv6) and with L3 traffic.
3. Reboot DUT using soft-reboot
4. Verify breakout configuration, interface state, L3 traffic and L3 connectivity (IPv4 and IPv6) are restored after reboot using ping and ping6

### Test case # 19 - Interface counter validation on breakout ports
1. Apply breakout configuration and configure L3 interfaces
2. Send traffic between DUT and peers
3. Check interface counters using show interface counters
4. Verify packet counters increment correctly on respective breakout interfaces

### Test Case # 20 - BGP link flap on breakout child
1. Establish IPv4 or IPv6 BGP on an individual breakout child.
2. Shutdown the child.
3. Verify neighbor/session withdrawal and link down state.
4. Startup the child and verify session re-establishment.

### Test Case # 21 - IPv4/IPv6 BGP over Breakout Child (T0 and T1)

**Topology:** T0 and T1  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that IPv4 and IPv6 BGP sessions can be established over a breakout child, recover after an interface flap, and leave no stale DUT configuration.

#### Test setup

- DUT parent: `Ethernet0`
- DUT breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, `Ethernet6`
- Tested child:
  - T0 PortChannel: `Ethernet2`
  - T1 routed: `Ethernet0`
- DUT IP: `192.0.2.1/31`
- Peer IP: `192.0.2.0/31`
- DUT IPv6: `2001:db8:1::1/127`
- Peer IPv6: `2001:db8:1::/127`
- DUT AS: `<DUT_ASN>`
- Peer AS: `<PEER_ASN>`

**Important:** Do not modify the ARISTA VM configuration. The peer PortChannel, routed ports, IP addresses, IPv6 addresses, and BGP neighbor configuration must already exist and remain unchanged throughout this test.

#### Test procedure

1. **Apply and verify breakout**

   ```text
   sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y
   ```

   Start the fanout ports corresponding to `Ethernet0`, `Ethernet2`, `Ethernet4`, and `Ethernet6`.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|Ethernet0"
   ```

   The DUT and fanout must be in `4x200G[100G]` mode, and all four DUT children must exist.

2. **Configure the T0 PortChannel variant**

   ```text
   sudo config portchannel add PortChannel10
   sudo config portchannel member add PortChannel10 Ethernet2
   sudo config interface startup PortChannel10
   sudo config interface ip add PortChannel10 192.0.2.1/31
   sudo config interface ip add PortChannel10 2001:db8:1::1/127
   ```

   Confirm that the existing peer PortChannel is connected to the peer port corresponding to `Ethernet2`. Do not configure or change anything on the ARISTA VM. Do not add an IP address directly to `Ethernet2`.

3. **Configure the T1 routed variant**

   ```text
   sudo config interface ip add Ethernet0 192.0.2.1/31
   sudo config interface ip add Ethernet0 2001:db8:1::1/127
   ```

   Confirm that the existing peer port corresponding to `Ethernet0` is routed and uses `192.0.2.0/31` and `2001:db8:1::/127`. Do not configure or change anything on the ARISTA VM.

4. **Verify direct IPv4 and IPv6 connectivity**

   T0 PortChannel:

   ```text
   ping -I PortChannel10 -c 5 192.0.2.0
   ping6 -I PortChannel10 -c 5 2001:db8:1::
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel10|*"
   ```

   T1 routed:

   ```text
   ping -I Ethernet0 -c 5 192.0.2.0
   ping6 -I Ethernet0 -c 5 2001:db8:1::
   show ip interface Ethernet0
   show ipv6 interface Ethernet0
   redis-cli -n 4 KEYS "INTERFACE|Ethernet0*"
   ```

   Ping must succeed before configuring or testing BGP on the DUT.

5. **Configure the DUT BGP neighbor**

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "neighbor 192.0.2.0 remote-as <PEER_ASN>" -c "neighbor 2001:db8:1:: remote-as <PEER_ASN>" -c "address-family ipv6 unicast" -c "neighbor 2001:db8:1:: activate"
   ```

   Use ConfigDB `BGP_NEIGHBOR` entries instead if this is the standard configuration method for the testbed. Do not change the existing peer-side BGP configuration on ARISTA.

6. **Verify IPv4 and IPv6 BGP sessions**

   ```text
   show ip bgp summary
   show bgp ipv6 summary
   show ip route bgp
   show ipv6 route bgp
   ```

   Both configured DUT neighbors must reach `Established` and exchange routes.

7. **Verify existing peer routes**

   Confirm that the peer is already advertising its test IPv4 and IPv6 prefixes. Do not create or change loopbacks or route advertisements on the peer.

   On the DUT, verify:

   ```text
   show ip route bgp
   show ipv6 route bgp
   ping -c 5 10.60.1.1
   ping6 -c 5 2001:db8:60:1::1
   show interfaces counters -i <PORT>
   ```

   The DUT must learn the peer's test prefixes and the pings must succeed if those prefixes are already configured on the peer.

8. **Test interface flap recovery**

   Shut down the tested DUT child:

   ```text
   sudo config interface shutdown <PORT>
   ```

   Wait 10 seconds, then verify:

   ```text
   show ip bgp summary
   show bgp ipv6 summary
   show ip route bgp
   ```

   The BGP sessions must leave `Established` and routes must be withdrawn or become unusable.

   Start the tested child again:

   ```text
   sudo config interface startup <PORT>
   ```

   Wait 60 seconds, then verify:

   ```text
   show ip bgp summary
   show bgp ipv6 summary
   show ip route bgp
   show ipv6 route bgp
   ping -c 5 10.60.1.1
   ping6 -c 5 2001:db8:60:1::1
   ```

   Both BGP sessions must return to `Established`, routes must recover, and ping must succeed.

#### Cleanup

1. Remove only the DUT BGP neighbors:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>" -c "no neighbor 2001:db8:1:: remote-as <PEER_ASN>"
   ```

   Do not remove or modify any ARISTA VM configuration.

2. Remove the DUT test L3 binding:

   T0 PortChannel:

   ```text
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config interface ip remove PortChannel10 2001:db8:1::1/127
   sudo config portchannel member del PortChannel10 Ethernet2
   sudo config portchannel del PortChannel10
   ```

   T1 routed:

   ```text
   sudo config interface ip remove Ethernet0 192.0.2.1/31
   sudo config interface ip remove Ethernet0 2001:db8:1::1/127
   ```

3. Restore the DUT and fanout to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y
   sudo config save -y
   ```

4. Verify final state:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep Ethernet
   show ip bgp summary
   show bgp ipv6 summary
   ```

#### Expected result

- The DUT and fanout return to `4x200G[100G]` during the test and `1x800G[400G]` after cleanup.
- The ARISTA VM configuration remains unchanged throughout the test.
- The IPv4 and IPv6 peer addresses are reachable by ping.
- Both IPv4 and IPv6 BGP sessions reach `Established`.
- The DUT learns the peer's existing test prefixes.
- Ping succeeds for the learned IPv4 and IPv6 prefixes.
- Interface shutdown removes BGP reachability and routes.
- Interface startup restores BGP, routes, and ping connectivity.
- Interface counters increase on the tested DUT breakout child.
- Cleanup removes only the DUT test configuration.

### Test Case # 22 - VLAN access port on individual breakout child (T0)

**Topology:** T0  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify IPv4/IPv6 forwarding on an individual breakout child configured as an untagged VLAN access port.

#### Test setup

- DUT parent: `<PARENT>`; example `Ethernet0`.
- Breakout children: `<CHILD1>`–`<CHILD4>`; example `Ethernet0`, `Ethernet2`, `Ethernet4`, `Ethernet6`.
- Tested child: `<TEST_CHILD>`.
- Fanout parent: `<FANOUT_PARENT>`.
- Test VLAN: `Vlan100`.
- DUT SVI: `192.168.100.1/24` and `2001:db8:100::1/64`.
- Peer SVI: `192.168.100.2/24` and `2001:db8:100::2/64`.

**Live topology evidence:**
- T0 may contain live `PortChannel101`–`PortChannel104`. In the supplied state, `PortChannel101` uses `Ethernet48(S)`.
- `Vlan1000` is present with `Ethernet1`–`Ethernet24` as untagged members.
- The test VLAN must be separate from the existing live VLAN configuration.

Do not configure or change the ARISTA VM or live T0 PortChannels.

#### Test procedure

1. **Record the baseline**

   ```text
   show interfaces breakout current-mode
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

   Record the parent, child names, existing VLAN membership, and live PortChannels.

2. **Apply breakout on the DUT and fanout**

   ```text
   sudo config interface breakout <PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <CHILD1>
   sudo config interface startup <CHILD2>
   sudo config interface startup <CHILD3>
   sudo config interface startup <CHILD4>
   sudo config interface breakout <FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   Start the matching fanout ports and verify:

   ```text
   show interfaces breakout current-mode <PARENT>
   show interfaces status | grep -E "<(CHILD1|CHILD2|CHILD3|CHILD4)>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<PARENT>"
   ```

   The DUT and fanout must be in `4x200G[100G]` mode; all four recreated children must exist and be `up/up`.

3. **Prepare the selected child**

   ```text
   show ip interface <TEST_CHILD>
   show ipv6 interface <TEST_CHILD>
   redis-cli -n 4 KEYS "INTERFACE|<TEST_CHILD>*"
   ```

   Remove a direct test IP only if it is not a live topology binding.

4. **Configure the untagged VLAN access port**

   ```text
   sudo config vlan add 100
   sudo config vlan member add -u 100 <TEST_CHILD>
   sudo config interface ip add Vlan100 192.168.100.1/24
   sudo config interface ip add Vlan100 2001:db8:100::1/64
   ```

   Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan100|<TEST_CHILD>"
   show ip interface Vlan100
   show ipv6 interface Vlan100
   ```

   `<TEST_CHILD>` must be an `untagged` member of `Vlan100`. Existing `Vlan1000` and live PortChannels must remain unchanged.

5. **Verify forwarding, neighbors, and counters**

   ```text
   sonic-clear counters
   ping -c 10 192.168.100.2
   ping6 -c 10 2001:db8:100::2
   ping -c 10 -s 1400 192.168.100.2
   show mac
   show arp
   show ndp
   show interfaces counters -i <TEST_CHILD>
   ```

   The peer MAC must be learned dynamically on `<TEST_CHILD>` in `Vlan100`. ARP/NDP entries must exist for the peer SVI. `<TEST_CHILD>` counters must increase, while sibling-child counters remain near zero.

6. **Verify FDB re-learning**

   ```text
   sonic-clear fdb all
   ping -c 10 192.168.100.2
   show mac
   ```

   The peer MAC must be learned again dynamically on `<TEST_CHILD>` in `Vlan100`.

#### Cleanup

1. Remove the test VLAN configuration:

   ```text
   sudo config vlan member del 100 <TEST_CHILD>
   sudo config interface ip remove Vlan100 192.168.100.1/24
   sudo config interface ip remove Vlan100 2001:db8:100::1/64
   sudo config vlan del 100
   ```

2. Restore the DUT and fanout modes:

   ```text
   sudo config interface breakout <PARENT> '1x800G[400G]' -f -y
   sudo config interface startup <PARENT>
   sudo config interface breakout <FANOUT_PARENT> '1x800G[400G]' -f -y
   sudo config save -y
   ```

3. Verify cleanup:

   ```text
   show interfaces breakout current-mode <PARENT>
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

#### Expected result

- The DUT and fanout are in `4x200G[100G]` during the test and `1x800G[400G]` after cleanup.
- `<TEST_CHILD>` is an untagged member of `Vlan100`.
- IPv4/IPv6 ping succeeds with no packet loss, including 1400-byte packets.
- ARP/NDP entries are resolved and the peer MAC is learned and re-learned after FDB clear.
- Counter traffic increases only on `<TEST_CHILD>`.
- Existing `Vlan1000` and live PortChannel configuration remain unchanged.

### Test Case # 23 - VLAN tagged port on individual breakout child (T0)

**Topology:** T0  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify tagged VLAN forwarding for an individual breakout child using the T0 PTF VLAN test method.

#### Test setup

- DUT parent: `Ethernet0`.
- Breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, `Ethernet6`.
- Tested tagged VLAN: `Vlan100`.
- DUT SVI: `192.168.100.1/24` and `2001:db8:100::1/64`.
- Test PTF VLAN ports: at least two ports connected to tagged VLAN 100 members.
- Invalid VLAN ID: `4095`.
- Existing live VLAN and PortChannel configuration must remain unchanged.

Do not configure or change the ARISTA VM. Use the existing T0 PTF or fanout link and configure only the DUT test VLAN where required.

#### Test procedure

1. **Record the baseline**

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   redis-cli -n 4 KEYS "VLAN_MEMBER|*"
   ```

   Record the existing VLAN memberships and live PortChannels.

2. **Apply breakout on the DUT and fanout**

   ```text
   sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|Ethernet0"
   ```

   The DUT and fanout must be in `4x200G[100G]` mode.

3. **Configure Ethernet0 as a tagged VLAN member**

   ```text
   sudo config vlan add 100
   sudo config vlan member add 100 Ethernet0
   sudo config interface ip add Vlan100 192.168.100.1/24
   sudo config interface ip add Vlan100 2001:db8:100::1/64
   ```

   Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan100|Ethernet0"
   show ip interface Vlan100
   show ipv6 interface Vlan100
   ```

   `Ethernet0` must be shown as a `tagged` member of VLAN 100.

4. **Prepare PTF tagged traffic**

   Run the repository VLAN test reference after configuring the PTF ports for VLAN 100:

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c vlan/test_vlan.py
   ```

   Relevant test cases in `test_vlan.py`:

   - `test_vlan_tc2_send_tagged`: sends tagged packets from each VLAN port.
   - `test_vlan_tc3_send_invalid_vid`: sends VLAN ID `4095` and verifies no packet is forwarded.
   - `test_vlan_tc4_tagged_unicast`: verifies bidirectional unicast forwarding between two tagged ports.
   - `test_vlan_tc6_tagged_untagged_unicast`: verifies forwarding between tagged and untagged ports in the same VLAN.

   For a manual PTF check, create an ICMP packet with VLAN 100 and send it from the PTF source port connected to `Ethernet0`.

5. **Verify tagged forwarding**

   ```text
   sonic-clear counters
   ping -c 10 192.168.100.2
   ping6 -c 10 2001:db8:100::2
   show mac | grep -i <PEER_MAC>
   show interfaces counters -i Ethernet0
   ```

   Replace `<PEER_MAC>` with the MAC learned from the tagged peer traffic.

   Expected forwarding:

   - Tagged VLAN 100 frames are accepted on `Ethernet0`.
   - Frames egress as tagged on another port that permits VLAN 100.
   - Frames egress without a tag on a port whose PVID is VLAN 100.
   - Bidirectional traffic works between two tagged ports.
   - Invalid VLAN ID `4095` is not forwarded.

6. **Verify MAC/FDB learning**

   ```text
   sonic-clear fdb all
   ```

   Repeat tagged PTF traffic, then verify:

   ```text
   show mac
   ```

   The peer MAC must be learned on `Ethernet0` in `Vlan100` as a dynamic entry.

#### Cleanup

1. Remove the tagged VLAN member and SVI:

   ```text
   sudo config vlan member del 100 Ethernet0
   sudo config interface ip remove Vlan100 192.168.100.1/24
   sudo config interface ip remove Vlan100 2001:db8:100::1/64
   sudo config vlan del 100
   ```

2. Restore breakout and fanout modes:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet0
   sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y
   sudo config save -y
   ```

3. Verify cleanup:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   show vlan brief
   redis-cli -n 4 KEYS "VLAN_MEMBER|Vlan100|*"
   ```

#### Expected result

- `Ethernet0` is a tagged member of `Vlan100`.
- Tagged frames with VLAN 100 are forwarded correctly.
- Untagged egress is used for ports whose PVID is VLAN 100.
- Tagged egress is used for ports that permit VLAN 100 but use a different PVID.
- Invalid VLAN ID `4095` traffic is dropped.
- Bidirectional tagged traffic works between the tagged PTF ports.
- The peer MAC is learned dynamically on `Ethernet0` in `Vlan100`.
- Counters increase on `Ethernet0` only for test traffic.
- Cleanup removes `Vlan100` and restores the DUT and fanout to `1x800G[400G]`.

### Test Case # 24 - VLAN member removal before breakout T0
1. Breakout the parent port and start the children: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); verify with `show interfaces breakout current-mode Ethernet0`.
2. Add the breakout child to the dependency:
   - T0 (VLAN member): `sudo config vlan add 100`, `sudo config vlan member add -u 100 Ethernet0`, `sudo config interface ip add Vlan100 192.168.100.1/24`; verify with `show vlan brief` (`Vlan100` has `Ethernet0` untagged), `redis-cli -n 4 KEYS "VLAN_MEMBER|*"`, `ping -c 5 192.168.100.2`.
3. Attempt the breakout mode change without force: `sudo config interface breakout Ethernet0 '2x400G[200G]' -y`. Verify nothing changed: `show interfaces breakout current-mode Ethernet0` (still `4x200G[100G]`), `show vlan brief` (T0) or `show ip interface` (T1), `show interfaces status`, `ping -c 5 <peer IP>`.
4. Remove the dependency and retry:
   - T0: `sudo config vlan member del 100 Ethernet0`; check `redis-cli -n 4 KEYS "VLAN_MEMBER|*"` (no `Vlan100|Ethernet0`).
   - Retry: `sudo config interface breakout Ethernet0 '2x400G[200G]' -y`.
   - Verify: `show interfaces breakout current-mode Ethernet0`, `show interfaces status | grep -E "Ethernet(0|4) "`.
5. Re-add the recreated child and verify: `sudo config interface startup Ethernet0`, `sudo config interface startup Ethernet4`; T0: `sudo config vlan member add -u 100 Ethernet0`, `show vlan brief`, `ping -c 5 192.168.100.2`.
6. Cleanup: T0 `sudo config vlan member del 100 Ethernet0`, `sudo config interface ip remove Vlan100 192.168.100.1/24`, `sudo config vlan del 100`; T1 `sudo config interface ip remove Ethernet0 192.0.2.1/31`; `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`.

**Expected:** Step 3: the command without `-f` is refused with a dependency message that lists the `VLAN_MEMBER` entry (T0); the mode stays `4x200G[100G]`, the VLAN membership or IP is unchanged and traffic is not interrupted. Step 4: after the member (or IP) is removed the same command succeeds (`Breakout process got successfully completed`), the mode is `2x400G[200G]`, `Ethernet0` and `Ethernet4` are 400G, `Ethernet2` and `Ethernet6` are gone, `Vlan100` still exists with its IP (T0) and no stale `VLAN_MEMBER` or `INTERFACE` entry of a removed port remains. Step 5: the recreated `Ethernet0` becomes a VLAN member (T0). After cleanup the mode is `1x800G[400G]` and no `Vlan100` remains.

### Test Case # 25 - Ingress ACL on a PortChannel with a channelized member (T0)

This test checks whether an ingress ACL still works when a parent port is split and only one new child becomes a member of `PortChannel10`. The PortChannel keeps the IP address; the Ethernet child does not have a direct IP.

**Use these values:**
- T0 topology only.
- Parent port: `Ethernet0`.
- Breakout mode: `2x400G[200G]`.
- Channelized children: `Ethernet0` and `Ethernet4`.
- PortChannel: `PortChannel10`.
- PortChannel IP: `<PC_IP>/<PREFIX>`.
- BGP neighbor: `<BGP_NEIGHBOR_IP>`.
- Downstream VLAN gateway: `<VLAN_GATEWAY_IP>`.
- Downstream host: `<DST_IP>`.
- Downlink PTF port: a PTF port connected to the DUT VLAN.
- Uplink PTF port: the PTF port connected to the parent channelized port.

**Before the test:**
1. Check that `Ethernet0` has a valid cable-length entry:

   ```text
   sonic-db-cli CONFIG_DB HGET "CABLE_LENGTH|AZURE" Ethernet0
   ```

   The value must match `[0-9]+m`. Do not continue if the value is `None`.

2. Record the original PortChannel and breakout state:

   ```text
   show interfaces portchannel
   show ip interfaces
   show interfaces breakout current-mode Ethernet0
   ```

**Test steps:**
1. Remove `Ethernet0` and its IP from `PortChannel10`:

   ```text
   sudo config portchannel member del PortChannel10 Ethernet0
   sudo config interface ip remove PortChannel10 <PC_IP>/<PREFIX>
   ```

   Check that `PortChannel10` has no member and no IP.

2. Break out `Ethernet0` on the DUT:

   ```text
   sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y
   ```

   Configure the matching DUT fanout/sub-ports in `2x400G[200G]` mode. Start `Ethernet0` and `Ethernet4`:

   ```text
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

   Copy the original cable length to both children:

   ```text
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" Ethernet0 <length>
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" Ethernet4 <length>
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

   The mode must be `2x400G[200G]`, and both children must have valid cable lengths.

3. Add `Ethernet0` back to `PortChannel10` and restore the PortChannel IP:

   ```text
   sudo config portchannel member add PortChannel10 Ethernet0
   sudo config interface ip add PortChannel10 <PC_IP>/<PREFIX>
   ```

   Wait 30 seconds, then verify:

   ```text
   show interfaces portchannel
   ping -c 5 <BGP_NEIGHBOR_IP> -I PortChannel10
   ```

   `Ethernet0` must be the PortChannel member and the IP must be on `PortChannel10` only.

4. Create `/tmp/bind_acl_rules.json` with these rules:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP", "IP_PROTOCOL": "17", "L4_DST_PORT": "9999"},
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_2": {"PRIORITY": "9000", "PACKET_ACTION": "FORWARD", "IP_PROTOCOL": "1"}
   }}
   ```

   Create the PortChannel ACL:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_TEST L3 -s ingress -p PortChannel10
   sonic-cfggen -j /tmp/bind_acl_rules.json --write-to-db
   ```

   Verify the ACL:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The table must be bound only to `PortChannel10` and contain `RULE_1` and `RULE_2`.

5. Make the DUT learn `<DST_IP>`:
   - From the downlink PTF port, send an ARP request and an ARP reply for `<DST_IP>`.
   - Use source MAC `00:06:07:08:09:0a`.
   - Use `<VLAN_GATEWAY_IP>` as the ARP target IP.
   - Send the ARP reply to the DUT router MAC.

   Verify on the DUT:

   ```text
   ip -4 neigh show <DST_IP>
   ```

   The result must show MAC `00:06:07:08:09:0a` and must not show `FAILED` or `INCOMPLETE`.

6. Read the starting ACL counters:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

7. Send 10 UDP packets from the uplink PTF port:
   - Source IP: `192.0.2.100`.
   - Destination IP: `<DST_IP>`.
   - Destination MAC: DUT router MAC.
   - UDP destination port: `9999`.

   The packets must not appear on the downlink PTF port.

   Wait up to 30 seconds and verify:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The `RULE_1` counter must increase.

8. Send 10 ICMP echo packets from the uplink PTF port using the same source IP and destination IP. The packets must be received on the downlink PTF port. Ethernet addresses, TTL, and checksum differences may be ignored.

   Wait up to 30 seconds and verify:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The `RULE_2` counter must increase.

**Cleanup:**
Always perform cleanup after the traffic checks.

1. Remove the fanout VLAN child and the ACL configuration:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   If the ACL table remains, remove it manually:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_TEST"
   ```

   Clear the counters:

   ```text
   aclshow -c
   ```

2. Remove the PortChannel IP and member:

   ```text
   sudo config interface ip remove PortChannel10 <PC_IP>/<PREFIX>
   sudo config portchannel member del PortChannel10 Ethernet0
   ```

   Verify:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show interfaces portchannel
   ```

   The ACL table must not exist and `Ethernet0` must not be a member.

3. Restore the original mode on the DUT and fanout:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet0
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" Ethernet0 <length>
   ```

4. Restore the PortChannel:

   ```text
   sudo config interface ip add PortChannel10 <PC_IP>/<PREFIX>
   sudo config portchannel member add PortChannel10 Ethernet0
   sudo config save -y
   ```

   Verify the original mode and configuration:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show ip interfaces
   ```

**Expected result:**
- The `PortChannel10` IP is restored and `Ethernet0` is its member.
- UDP port `9999` traffic is dropped by `RULE_1` and does not reach the downlink.
- ICMP traffic is forwarded by `RULE_2` and reaches the downlink.
- The ACL table and rules are removed during cleanup.
- The DUT returns to `1x800G[400G]` with the original cable length and PortChannel configuration.


### Test Case # 26 - Ingress ACL on a channelized VLAN member (T0)

This test sends traffic from the VLAN side to the uplink side. It verifies an ingress ACL on each new VLAN breakout child after the parent port is split.

**Test setup:**
- Topology: T0 only.
- Example VLAN: `Vlan1000`.
- VLAN gateway: `192.168.0.1/21`.
- Example downlink parent: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Children: `Ethernet8` and `Ethernet12`.
- Downlink PTF ports: PTF ports connected to `Vlan1000`.
- Uplink PTF ports: PTF ports connected to T1/PT0 uplinks.
- Downstream host: an unused IPv4 host in `192.168.0.0/21`, for example `192.168.0.123`.
- Traffic direction: downlink PTF port → DUT VLAN → uplink PTF port.

**Before the test:**
1. Verify the VLAN and breakout state:

   ```text
   show vlan brief
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   ```

   `Ethernet8` must be an untagged or tagged member of `Vlan1000`.

2. Remove the parent from the DUT VLAN and the fanout VLAN before breakout:

   ```text
   sudo config vlan member del 1000 Ethernet8
   ```

   On the SONiC or Junos fanout, remove the matching fanout port from VLAN 1000.

**Test steps:**
1. Break out `Ethernet8` on the DUT:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   ```

   Configure the matching fanout port in `2x400G[200G]` mode, then start both DUT children:

   ```text
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]` and both children must exist.

2. Add `Ethernet8` to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Use `sudo config vlan member add 1000 Ethernet8` instead if VLAN 1000 is tagged.

   Add the matching fanout sub-port to VLAN 1000, then verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

3. Create `/tmp/bind_acl_rules.json`:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP", "IP_PROTOCOL": "17", "L4_DST_PORT": "9999"},
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_2": {"PRIORITY": "9000", "PACKET_ACTION": "FORWARD", "IP_PROTOCOL": "1"}
   }}
   ```

   Bind the ACL directly to the VLAN breakout child:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_TEST L3 -s ingress -p Ethernet8
   sonic-cfggen -j /tmp/bind_acl_rules.json --write-to-db
   ```

   Verify:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The table must contain `RULE_1` and `RULE_2` and be bound only to `Ethernet8`.

4. Make the DUT learn the downstream host. From a downlink PTF port, send ARP traffic for `192.168.0.123` using source MAC `00:06:07:08:09:0a`.

   Verify:

   ```text
   ip -4 neigh show 192.168.0.123
   show mac
   ```

   The host must be learned as reachable through VLAN 1000.

5. Read the starting ACL counters:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

6. Send 10 UDP packets from the downlink PTF port:
   - Source IP: `192.168.0.50` or another host IP in VLAN 1000.
   - Destination IP: `192.168.0.123`.
   - Destination MAC: DUT router MAC.
   - UDP destination port: `9999`.

   The packet must be dropped and must not appear on an uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_1` must increment.

7. Send 10 ICMP echo packets from the downlink PTF port using the same source and destination IP addresses.

   The packet must be received on an uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_2` must increment.

8. Repeat the VLAN member and ACL steps for `Ethernet12`.

**Cleanup:**
1. Remove both children from VLAN 1000:

   ```text
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Remove the matching fanout sub-ports from VLAN 1000.

2. Remove the ACL rules and table:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   If the table remains:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_TEST"
   aclshow -c
   ```

3. Restore the parent mode on the DUT and fanout:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

4. Restore `Ethernet8` to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

   Restore the fanout VLAN and port configuration as needed.

**Expected result:**
- `Ethernet8` and `Ethernet12` are created by the `2x400G[200G]` breakout.
- Each channelized VLAN child receives the ingress ACL for its own traffic check.
- UDP port `9999` traffic is dropped on the downlink-to-uplink path and `RULE_1` increments.
- ICMP traffic is forwarded to an uplink PTF port and `RULE_2` increments.
- The ACL and VLAN child settings are removed during cleanup.
- The DUT returns to `1x800G[400G]` and `Ethernet8` is restored to VLAN 1000.

### Test Case # 27 - Ingress ACL on a channelized routed interface (T1)

This test verifies an ingress ACL on each routed breakout child. Traffic starts on a downlink PTF port and is sent through the DUT to an uplink PTF port.

**Test setup:**
- Topology: T1 only.
- Example parent port: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Channelized children: `Ethernet8` and `Ethernet12`.
- DUT IPv4 address on `Ethernet8`: `192.0.2.1/31`.
- Peer IPv4 address: `192.0.2.0/31`.
- Downlink PTF port: PTF port connected to the routed breakout child.
- Uplink PTF port: PTF port connected to the remote T1/PT0 uplink.
- Test destination: `192.0.2.100` or a routed IPv4 host reachable through the uplink.
- Traffic direction: downlink PTF port → DUT routed breakout child → uplink PTF port.

**Before the test:**
1. Verify the routed interface and breakout state:

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   ```

   `Ethernet8` must be routed and must not have any VLAN or PortChannel dependency.

2. Remove the IP address from the parent if it is configured:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

**Test steps:**
1. Break out `Ethernet8` on the DUT:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   ```

   Configure the matching fanout port in `2x400G[200G]` mode, then start both children:

   ```text
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]` and both routed children must exist.

2. Configure `Ethernet8` as a routed interface:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   ```

   Verify connectivity:

   ```text
   show ip interface Ethernet8
   ping -c 5 -I Ethernet8 192.0.2.0
   ```

3. Create `/tmp/bind_acl_rules.json`:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP", "IP_PROTOCOL": "17", "L4_DST_PORT": "9999"},
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_2": {"PRIORITY": "9000", "PACKET_ACTION": "FORWARD", "IP_PROTOCOL": "1"}
   }}
   ```

   Bind the ACL directly to the routed breakout child:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_TEST L3 -s ingress -p Ethernet8
   sonic-cfggen -j /tmp/bind_acl_rules.json --write-to-db
   ```

   Verify:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The table must contain `RULE_1` and `RULE_2` and be bound only to `Ethernet8`.

4. Record the starting ACL counters:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

5. Send 10 UDP packets from the downlink PTF port:
   - Source IP: `192.0.2.100`.
   - Destination IP: the IPv4 host reachable through the uplink PTF port.
   - Destination MAC: DUT router MAC.
   - UDP destination port: `9999`.

   The packet must be dropped and must not appear on the uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_1` must increment.

6. Send 10 ICMP echo packets from the downlink PTF port using the same source and destination IP addresses.

   The packet must be received on the uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_2` must increment.

7. Repeat the routed IP, ACL, and traffic steps for `Ethernet12`.

**Cleanup:**
1. Remove the ACL rules and table:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   If the table remains:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_TEST"
   aclshow -c
   ```

2. Remove the routed IP addresses:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   sudo config interface ip remove Ethernet12 192.0.2.1/31
   ```

3. Restore the parent mode on the DUT and fanout:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   sudo config save -y
   ```

   Restore the matching fanout port to the original mode.

**Expected result:**
- `Ethernet8` and `Ethernet12` are created by the `2x400G[200G]` breakout.
- Each routed breakout child can receive the ingress ACL.
- UDP port `9999` traffic is dropped and `RULE_1` increments.
- ICMP traffic is forwarded to the uplink PTF port and `RULE_2` increments.
- The ACL and routed IP settings are removed during cleanup.
- The DUT returns to `1x800G[400G]` and the original routed/fanout configuration is restored.

### Test Case # 28 - Mirror session dependency on T0 PortChannel breakout interface

This test checks whether an SPAN mirror session remains valid when its source is a breakout child used in `PortChannel10`.

**Test setup:**
- Topology: T0 only.
- Breakout parent: `Ethernet0`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet0` and `Ethernet4`.
- PortChannel: `PortChannel10`.
- Mirror source: `Ethernet0`, the breakout child used in `PortChannel10`.
- Mirror destination: `Ethernet4`, with no IP address or PortChannel/VLAN binding.
- DUT PortChannel IP: `192.0.2.1/31`.
- Peer PortChannel IP: `192.0.2.0/31`.

**Before the test:**
1. Record the original state:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show ip interfaces
   show mirror_session
   ```

2. Remove an existing `span1` session if present:

   ```text
   sudo config mirror_session remove span1
   ```

**Test steps:**
1. Break out `Ethernet0` and start the two children:

   ```text
   sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

2. Configure `PortChannel10` with `Ethernet0`:

   ```text
   sudo config portchannel add PortChannel10
   sudo config portchannel member add PortChannel10 Ethernet0
   sudo config interface startup PortChannel10
   sudo config interface ip add PortChannel10 192.0.2.1/31
   ```

   Configure the peer PortChannel, then verify:

   ```text
   show interfaces portchannel
   ping -c 5 -I PortChannel10 192.0.2.0
   ```

   The IP address must be on `PortChannel10` only. `Ethernet0` must not have a direct IP address.

3. Configure the SPAN mirror session:

   ```text
   sudo config mirror_session span add span1 Ethernet4 Ethernet0 both
   ```

   This mirrors traffic received or sent by `Ethernet0` to monitor port `Ethernet4`.

4. Verify the mirror session:

   ```text
   show mirror_session
   redis-cli -n 4 HGETALL "MIRROR_SESSION|span1"
   redis-cli -n 6 HGETALL "MIRROR_SESSION_TABLE|span1"
   ```

   Confirm that:
   - Session name is `span1`.
   - Source port is `Ethernet0`.
   - Destination port is `Ethernet4`.
   - Direction is `both`.
   - The session is active.

5. Send traffic through the PortChannel:

   ```text
   ping -c 20 -I PortChannel10 192.0.2.0
   show interfaces counters -i Ethernet4
   ```

   On the peer side of `Ethernet4`, capture ICMP packets:

   ```text
   tcpdump -i <monitor-peer-interface> icmp
   ```

   The mirror traffic must be visible on the monitor peer and `Ethernet4` counters must increase.

6. Change the breakout mode while the mirror session is active:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet0"
   show mirror_session
   redis-cli -n 4 KEYS "MIRROR_SESSION*"
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   The DUT must either reject the breakout because `Ethernet0` is in use, or remove/reconfigure the mirror session. No mirror session may refer to a removed breakout child.

**Cleanup:**
1. Remove the mirror session:

   ```text
   sudo config mirror_session remove span1
   ```

   Verify that no `span1` session remains.

2. Remove the PortChannel configuration:

   ```text
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config portchannel member del PortChannel10 Ethernet0
   sudo config portchannel del PortChannel10
   ```

3. Restore the original breakout mode:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet0
   sudo config save -y
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show mirror_session
   ```

**Expected result:**
- `PortChannel10` is up with `Ethernet0` as a member.
- The mirror session is active with `Ethernet0` as source and `Ethernet4` as destination.
- Traffic through the PortChannel is copied to `Ethernet4`.
- Monitor-port counters increase and the peer can capture the mirrored ICMP packets.
- Changing the breakout mode leaves no stale mirror-session reference to a removed child port.
- Cleanup removes the mirror session and PortChannel configuration.
- The DUT returns to `1x800G[400G]`.

### Test Case # 29 - Mirror session dependency on T0 VLAN breakout interface

This test checks whether an SPAN mirror session remains valid when its source is a breakout child connected to VLAN 1000.

**Test setup:**
- Topology: T0 only.
- Breakout parent: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- VLAN: `Vlan1000`.
- VLAN gateway: `192.168.0.1/21`.
- Mirror source: `Ethernet8`, an untagged member of VLAN 1000.
- Mirror destination: `Ethernet12`, with no IP address or VLAN/PortChannel binding.

**Before the test:**
1. Record the original state:

   ```text
   show vlan brief
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   show ip interfaces
   show mirror_session
   ```

2. Confirm that `Ethernet8` belongs to VLAN 1000:

   ```text
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

3. Remove an existing `span1` session if present:

   ```text
   sudo config mirror_session remove span1
   ```

**Test steps:**
1. Remove `Ethernet8` from VLAN 1000 before breakout:

   ```text
   sudo config vlan member del 1000 Ethernet8
   ```

   Remove the matching fanout port from VLAN 1000 on the fanout.

2. Break out `Ethernet8` and start both children:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

3. Add `Ethernet8` back to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Add the matching fanout sub-port to VLAN 1000.

   Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 192.168.0.123 -I Vlan1000
   ```

   Replace `192.168.0.123` with a reachable test host in VLAN 1000.

4. Configure the SPAN mirror session:

   ```text
   sudo config mirror_session span add span1 Ethernet12 Ethernet8 both
   ```

   This mirrors traffic received or sent by `Ethernet8` to monitor port `Ethernet12`.

5. Verify the mirror session:

   ```text
   show mirror_session
   redis-cli -n 4 HGETALL "MIRROR_SESSION|span1"
   redis-cli -n 6 HGETALL "MIRROR_SESSION_TABLE|span1"
   ```

   Confirm that:
   - Session name is `span1`.
   - Source port is `Ethernet8`.
   - Destination port is `Ethernet12`.
   - Direction is `both`.
   - The session is active.

6. Send traffic through VLAN 1000:

   ```text
   ping -c 20 192.168.0.123 -I Vlan1000
   show interfaces counters -i Ethernet12
   ```

   On the peer side of `Ethernet12`, capture ICMP packets:

   ```text
   tcpdump -i <monitor-peer-interface> icmp
   ```

   The mirror traffic must be visible on the monitor peer and `Ethernet12` counters must increase.

7. Change the breakout mode while the mirror session is active:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet8"
   show mirror_session
   redis-cli -n 4 KEYS "MIRROR_SESSION*"
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   The DUT must either reject the breakout because `Ethernet8` is in use, or remove/reconfigure the mirror session. No mirror session may refer to a removed breakout child.

**Cleanup:**
1. Remove the mirror session:

   ```text
   sudo config mirror_session remove span1
   ```

   Verify that no `span1` session remains.

2. Remove both channelized VLAN members:

   ```text
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Remove the matching fanout sub-ports from VLAN 1000.

3. Restore the original breakout mode:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore `Ethernet8` to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show mirror_session
   ```

**Expected result:**
- `Ethernet8` is restored as an untagged member of VLAN 1000.
- The mirror session is active with `Ethernet8` as source and `Ethernet12` as destination.
- Traffic through VLAN 1000 is copied to `Ethernet12`.
- Monitor-port counters increase and the peer can capture the mirrored ICMP packets.
- Changing the breakout mode leaves no stale mirror-session reference to a removed child port.
- Cleanup removes the mirror session and VLAN breakout member configuration.
- The DUT returns to `1x800G[400G]` with `Ethernet8` restored to VLAN 1000.

### Test Case # 30 - Mirror session dependency on T1 routed breakout interface

This test checks whether a SPAN mirror session remains valid when its source is a channelized routed interface in a T1 topology.

**Test setup:**
- Topology: T1 only.
- Breakout parent: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- Source routed interface: `Ethernet8`.
- DUT IPv4 address: `192.0.2.1/31`.
- Peer IPv4 address: `192.0.2.0/31`.
- Mirror destination/monitor port: `Ethernet12`, with no IP address or VLAN/PortChannel binding.
- Traffic direction: downlink PTF port → DUT routed interface `Ethernet8` → uplink PTF port.

**Before the test:**
1. Record the original routed and breakout state:

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show mirror_session
   ```

2. Confirm that `Ethernet8` is routed and remove an existing IP address if needed:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Remove an existing `span1` session if present:

   ```text
   sudo config mirror_session remove span1
   ```

**Test steps:**
1. Break out `Ethernet8` and start both children:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

2. Configure `Ethernet8` as a routed interface:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   ```

   Verify routed connectivity:

   ```text
   show ip interface Ethernet8
   ping -c 5 -I Ethernet8 192.0.2.0
   ```

3. Configure the SPAN mirror session:

   ```text
   sudo config mirror_session span add span1 Ethernet12 Ethernet8 both
   ```

   This mirrors traffic received or sent by `Ethernet8` to monitor port `Ethernet12`.

4. Verify the mirror session:

   ```text
   show mirror_session
   redis-cli -n 4 HGETALL "MIRROR_SESSION|span1"
   redis-cli -n 6 HGETALL "MIRROR_SESSION_TABLE|span1"
   ```

   Confirm that:
   - Session name is `span1`.
   - Source port is `Ethernet8`.
   - Destination port is `Ethernet12`.
   - Direction is `both`.
   - The session is active.

5. Send routed IPv4 traffic through `Ethernet8`:

   ```text
   ping -c 20 -I Ethernet8 192.0.2.0
   ping -c 20 192.0.2.100
   show interfaces counters -i Ethernet12
   ```

   Replace `192.0.2.100` with a routed IPv4 host reachable through the T1 uplink.

   On the peer side of `Ethernet12`, capture ICMP packets:

   ```text
   tcpdump -i <monitor-peer-interface> icmp
   ```

   The mirror traffic must be visible on the monitor peer and `Ethernet12` counters must increase.

6. Change the breakout mode while the mirror session is active:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet8"
   show mirror_session
   redis-cli -n 4 KEYS "MIRROR_SESSION*"
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   The DUT must either reject the breakout because `Ethernet8` is in use, or remove/reconfigure the mirror session. No mirror session may refer to a removed breakout child.

**Cleanup:**
1. Remove the mirror session:

   ```text
   sudo config mirror_session remove span1
   ```

   Verify that no `span1` session remains.

2. Remove the routed IP address:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Restore the original breakout mode:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore the original routed configuration if it existed:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   sudo config save -y
   ```

   Use the original address recorded before the test when it is different from `192.0.2.1/31`.

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show mirror_session
   ```

**Expected result:**
- `Ethernet8` is active as a routed T1 breakout child.
- The mirror session is active with `Ethernet8` as source and `Ethernet12` as destination.
- Routed traffic through `Ethernet8` is copied to `Ethernet12`.
- Monitor-port counters increase and the peer can capture the mirrored ICMP packets.
- Changing the breakout mode leaves no stale mirror-session reference to a removed child port.
- Cleanup removes the mirror session and restores the original routed breakout configuration.
- The DUT returns to `1x800G[400G]`.

### Test Case # 31 - CACL on T0 PortChannel breakout interface

This test checks whether Control-plane ACL (CACL) rules allow SSH only from the permitted peer after a T0 PortChannel member is recreated by breakout.

**Test setup:**
- Topology: T0 only.
- Parent port: `Ethernet0`.
- Breakout mode: `4x200G[100G]`.
- Breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, and `Ethernet6`.
- Tested PortChannel member: `Ethernet2`.
- PortChannel: `PortChannel10`.
- DUT PortChannel IP: `192.0.2.1/31`.
- Permitted peer IP: `192.0.2.0/32`.
- Negative-test source IP: `10.10.10.2/32`.

**Before the test:**
1. Record the original breakout and PortChannel state:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show ip interface PortChannel10
   show acl table
   ```

2. Save the original CACL configuration:

   ```text
   sudo acl-loader show > /tmp/cacl_before.txt
   ```

**Test steps:**
1. Break out `Ethernet0` on the DUT and configure the matching fanout port:

   ```text
   sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   ```

   The mode must be `4x200G[100G]`, and all four children must exist.

2. Create `PortChannel10` and add `Ethernet2`:

   ```text
   sudo config portchannel add PortChannel10
   sudo config portchannel member add PortChannel10 Ethernet2
   sudo config interface startup PortChannel10
   sudo config interface ip add PortChannel10 192.0.2.1/31
   ```

   Configure the peer `Port-Channel10` with IP `192.0.2.0/31`, then verify:

   ```text
   show interfaces portchannel
   ping -c 5 -I PortChannel10 192.0.2.0
   ```

   The IP must be on `PortChannel10` only, not on `Ethernet2`.

3. Create `/tmp/test_cacl_portchannel.json`:

   ```json
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "ssh-only": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "actions": {"config": {"forwarding-action": "ACCEPT"}},
                   "config": {"sequence-id": 1},
                   "ip": {
                     "config": {
                       "protocol": "IP_TCP",
                       "source-ip-address": "192.0.2.0/32"
                     }
                   }
                 }
               }
             },
             "config": {"name": "ssh-only"}
           }
         }
       }
     }
   }
   ```

   Install the CACL:

   ```text
   sudo acl-loader update full /tmp/test_cacl_portchannel.json
   ```

4. Verify the CACL:

   ```text
   show acl table
   show acl rule ssh-only
   sudo iptables -nL -v | grep -iE "ssh|tcp dpt:22"
   ```

   Confirm that `ssh-only` is a control-plane ACL and accepts TCP source `192.0.2.0/32`.

5. From the permitted peer IP `192.0.2.0`, try SSH:

   ```text
   ssh admin@<DUT_IP>
   ```

   SSH must succeed.

6. Add a different source IP on the peer or test server:

   ```text
   sudo ip addr add 10.10.10.2/32 dev lo
   ```

   Try SSH from that source:

   ```text
   ssh -b 10.10.10.2 -o ConnectTimeout=10 admin@<DUT_IP>
   ```

   SSH must fail or time out.

   Check the counters:

   ```text
   sudo iptables -nL -v
   show interfaces counters -i Ethernet2
   ```

7. Verify that the breakout and PortChannel remain active:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   ping -c 5 -I PortChannel10 192.0.2.0
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel10|*"
   ```

**Cleanup:**
1. Remove the CACL test configuration and restore the original CACL:

   ```text
   sudo acl-loader delete
   rm -f /tmp/test_cacl_portchannel.json
   ```

   Verify:

   ```text
   show acl table
   sudo iptables -nL
   ```

2. Remove the PortChannel IP and member:

   ```text
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config portchannel member del PortChannel10 Ethernet2
   sudo config portchannel del PortChannel10
   ```

3. Restore the DUT and fanout to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet0
   sudo config save -y
   ```

4. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show acl table
   ```

**Expected result:**
- `Ethernet2` is created by breakout and joins `PortChannel10`.
- SSH from `192.0.2.0/32` succeeds.
- SSH from `10.10.10.2/32` is blocked and times out.
- The CACL does not interrupt PortChannel traffic or breakout state.
- Cleanup removes `PortChannel10`, restores the original CACL, and restores `Ethernet0` to `1x800G[400G]`.

### Test Case # 32 - CACL on T0 VLAN breakout interface

This test checks whether Control-plane ACL (CACL) rules allow SSH only from the permitted peer after a T0 VLAN breakout member is recreated.

**Test setup:**
- Topology: T0 only.
- Parent port: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- VLAN: `Vlan1000`.
- VLAN gateway: `192.168.0.1/21`.
- DUT management IP: `<DUT_MGMT_IP>`.
- Permitted VLAN peer IP: `192.168.0.2/32`.
- Negative-test source IP: `192.168.0.200/32`.

**Before the test:**
1. Record the original VLAN and breakout state:

   ```text
   show vlan brief
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   show acl table
   ```

2. Confirm that `Ethernet8` is an existing VLAN 1000 member:

   ```text
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

3. Save the original CACL configuration:

   ```text
   sudo acl-loader show > /tmp/cacl_vlan_before.txt
   ```

**Test steps:**
1. Remove `Ethernet8` from VLAN 1000 before breakout:

   ```text
   sudo config vlan member del 1000 Ethernet8
   ```

   Remove the matching fanout port from VLAN 1000 on the fanout.

2. Break out `Ethernet8` and configure both children:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure the matching fanout sub-ports in `2x400G[200G]` mode, then verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]`, and both children must exist.

3. Add `Ethernet8` back to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Configure the matching fanout port as an untagged VLAN 1000 member. Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

   The IP address must remain on `Vlan1000`, and `Ethernet8` must be its breakout member.

4. Create `/tmp/test_cacl_vlan.json`:

   ```json
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "ssh-only": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "actions": {"config": {"forwarding-action": "ACCEPT"}},
                   "config": {"sequence-id": 1},
                   "ip": {
                     "config": {
                       "protocol": "IP_TCP",
                       "source-ip-address": "192.168.0.2/32"
                     }
                   }
                 }
               }
             },
             "config": {"name": "ssh-only"}
           }
         }
       }
     }
   }
   ```

   Install the CACL:

   ```text
   sudo acl-loader update full /tmp/test_cacl_vlan.json
   ```

5. Verify the CACL:

   ```text
   show acl table
   show acl rule ssh-only
   sudo iptables -nL -v | grep -iE "ssh|tcp dpt:22"
   ```

   Confirm that `ssh-only` is a control-plane ACL and accepts TCP source `192.168.0.2/32`.

6. Positive test:

   From the permitted peer IP `192.168.0.2`, connect to the DUT:

   ```text
   ssh admin@<DUT_MGMT_IP>
   ```

   SSH must succeed.

7. Negative test:

   Add a second source IP on the VLAN peer or test server:

   ```text
   sudo ip addr add 192.168.0.200/32 dev lo
   ```

   Try SSH from that source:

   ```text
   ssh -b 192.168.0.200 -o ConnectTimeout=10 admin@<DUT_MGMT_IP>
   ```

   SSH must fail or time out.

   Check the counters:

   ```text
   sudo iptables -nL -v
   show interfaces counters -i Ethernet8
   ```

8. Verify that breakout and VLAN state remain active:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show interfaces status | grep -E "Ethernet(8|12)"
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

**Cleanup:**
1. Remove the CACL test configuration and restore the original CACL:

   ```text
   sudo acl-loader delete
   rm -f /tmp/test_cacl_vlan.json
   ```

   Verify:

   ```text
   show acl table
   sudo iptables -nL
   ```

2. Remove the VLAN breakout member:

   ```text
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Remove the matching fanout sub-ports from VLAN 1000.

3. Restore `Ethernet8` to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore `Ethernet8` to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show acl table
   ```

**Expected result:**
- `Ethernet8` is created by the `2x400G[200G]` breakout and is restored as an untagged member of VLAN 1000.
- SSH from `192.168.0.2/32` succeeds.
- SSH from `192.168.0.200/32` is blocked and times out.
- The CACL does not interrupt VLAN traffic or breakout state.
- Cleanup removes the VLAN child and CACL test configuration, restores the original CACL, and restores `Ethernet8` to `1x800G[400G]`.

### Test Case # 33 - CACL on T1 routed breakout interface

This test checks whether Control-plane ACL (CACL) rules allow SSH only from the permitted peer after a T1 routed breakout interface is recreated.

**Test setup:**
- Topology: T1 only.
- Parent port: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- Tested routed interface: `Ethernet8`.
- DUT IPv4 address: `192.0.2.1/31`.
- Permitted peer IP: `192.0.2.0/32`.
- Negative-test source IP: `10.10.10.2/32`.

**Before the test:**
1. Record the original routed interface and breakout state:

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show acl table
   ```

2. Remove an existing IP from `Ethernet8` if it is configured:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Save the original CACL configuration:

   ```text
   sudo acl-loader show > /tmp/cacl_t1_before.txt
   ```

**Test steps:**
1. Break out `Ethernet8` on the DUT and configure the matching fanout port:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]`, and both children must exist.

2. Configure `Ethernet8` as a routed interface:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   ```

   Configure the peer port with `192.0.2.0/31`, then verify:

   ```text
   show ip interface Ethernet8
   ping -c 5 -I Ethernet8 192.0.2.0
   ```

   The IP address must exist only on `Ethernet8`.

3. Create `/tmp/test_cacl_t1.json`:

   ```json
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "ssh-only": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "actions": {"config": {"forwarding-action": "ACCEPT"}},
                   "config": {"sequence-id": 1},
                   "ip": {
                     "config": {
                       "protocol": "IP_TCP",
                       "source-ip-address": "192.0.2.0/32"
                     }
                   }
                 }
               }
             },
             "config": {"name": "ssh-only"}
           }
         }
       }
     }
   }
   ```

   Install the CACL:

   ```text
   sudo acl-loader update full /tmp/test_cacl_t1.json
   ```

4. Verify the CACL:

   ```text
   show acl table
   show acl rule ssh-only
   sudo iptables -nL -v | grep -iE "ssh|tcp dpt:22"
   ```

   Confirm that `ssh-only` is a control-plane ACL and accepts TCP source `192.0.2.0/32`.

5. Positive test:

   From the permitted peer IP `192.0.2.0`, try SSH:

   ```text
   ssh admin@<DUT_MGMT_IP>
   ```

   SSH must succeed.

6. Negative test:

   Add a different source IP on the peer or test server:

   ```text
   sudo ip addr add 10.10.10.2/32 dev lo
   ```

   Ensure the DUT has a route to this source through `192.0.2.0` if required:

   ```text
   sudo config route add prefix 10.10.10.2/32 nexthop 192.0.2.0
   ```

   Try SSH from that source:

   ```text
   ssh -b 10.10.10.2 -o ConnectTimeout=10 admin@<DUT_MGMT_IP>
   ```

   SSH must fail or time out.

   Check the counters:

   ```text
   sudo iptables -nL -v
   show interfaces counters -i Ethernet8
   ```

7. Verify that breakout and routed state remain active:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ping -c 5 -I Ethernet8 192.0.2.0
   ```

**Cleanup:**
1. Remove the negative-test route and CACL test configuration:

   ```text
   sudo config route del prefix 10.10.10.2/32 nexthop 192.0.2.0
   sudo acl-loader delete
   rm -f /tmp/test_cacl_t1.json
   ```

   Verify:

   ```text
   show acl table
   sudo iptables -nL
   ```

2. Remove the routed IP:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Restore `Ethernet8` to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore the original routed configuration if it existed:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   sudo config save -y
   ```

   Use the original address recorded before the test if it is different.

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show acl table
   ```

**Expected result:**
- `Ethernet8` is created by the `2x400G[200G]` breakout and can carry the routed T1 peer IP.
- SSH from `192.0.2.0/32` succeeds.
- SSH from `10.10.10.2/32` is blocked and times out.
- The CACL does not interrupt routed traffic or breakout state.
- Cleanup removes the routed IP and CACL test configuration, restores the original CACL, and restores `Ethernet8` to `1x800G[400G]`.

### Test Case # 34 - BMP monitoring of BGP over a T0 PortChannel breakout member

This test checks whether BMP still reports BGP Peer Up, Peer Down, and Route Monitoring messages after a T0 PortChannel is recreated with a breakout child.

**Test setup:**
- Topology: T0 only.
- Parent port: `Ethernet0`.
- Breakout mode: `4x200G[100G]`.
- Breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, and `Ethernet6`.
- Tested PortChannel member: `Ethernet2`.
- PortChannel: `PortChannel10`.
- DUT PortChannel IP: `192.0.2.1/31`.
- Peer PortChannel IP: `192.0.2.0/31`.
- DUT BGP AS: `<DUT_ASN>`.
- Peer BGP AS: `<PEER_ASN>`.
- BMP collector IP: `<COLLECTOR_IP>`.
- BMP collector port: `5000`.
- Ten advertised prefixes: `10.60.1.0/24` through `10.60.10.0/24`.

**Before the test:**
1. Record the original breakout and PortChannel state:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show ip interface PortChannel10
   show ip bgp summary
   show bgp bmp
   ```

2. Remove the existing peer and BMP configuration if it is already present:

   ```text
   vtysh -c "configure terminal" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

3. Remove an existing PortChannel member and IP only if required by the breakout dependency:

   ```text
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config portchannel member del PortChannel10 Ethernet2
   ```

**Test steps:**
1. Break out `Ethernet0` on the DUT and start all four children:

   ```text
   sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   ```

   Configure and start the matching fanout port/sub-ports in `4x200G[100G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   ```

2. Recreate `PortChannel10` with breakout child `Ethernet2`:

   ```text
   sudo config portchannel add PortChannel10
   sudo config portchannel member add PortChannel10 Ethernet2
   sudo config interface startup PortChannel10
   sudo config interface ip add PortChannel10 192.0.2.1/31
   ```

   On the peer, configure `Port-Channel10` with IP `192.0.2.0/31` and add the fanout peer port corresponding to `Ethernet2`.

   Verify:

   ```text
   show interfaces portchannel
   ping -c 5 -I PortChannel10 192.0.2.0
   ```

   The IP must exist on `PortChannel10` only. `Ethernet2` must not have a direct IP address.

3. Configure BGP on the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

   On the peer (EOS), configure:

   ```text
   router bgp <PEER_ASN>
   neighbor 192.0.2.1 remote-as <DUT_ASN>
   ```

   Verify:

   ```text
   show ip bgp summary
   show ip route bgp
   ```

   The BGP neighbor must be `Established`.

4. Configure BMP on the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "bmp targets t1" -c "bmp connect <COLLECTOR_IP> port 5000" -c "bmp monitor ipv4 unicast pre-policy"
   ```

   Verify:

   ```text
   vtysh -c "show bgp bmp"
   show bgp bmp
   ```

   If the image does not support the `bmp` VTY commands, record BMP as image-dependent and continue with the ConfigDB/BMP state checks supported by the image.

5. Start capture on the BMP collector:

   ```text
   tcpdump -nn -i any -s0 port 5000
   ```

   The collector must show a BMP connection from the DUT to `<COLLECTOR_IP>:5000`.

6. Advertise ten routes from the peer:

   ```text
   interface Loopback60
   ip address 10.60.1.1/32
   ip route 10.60.1.0/24 Null0
   # Repeat for loopbacks/prefixes 10.60.2.0/24 through 10.60.10.0/24
   router bgp <PEER_ASN>
   redistribute static
   ```

   Verify on the DUT:

   ```text
   show ip bgp summary
   show ip bgp 10.60.1.0/24
   show ip route bgp | grep 10.60
   ping -c 5 10.60.1.1
   show interfaces counters -i Ethernet2
   ```

   The ten prefixes must be learned through `PortChannel10`, and the collector must receive:
   - BMP Peer Up for `192.0.2.0`.
   - Route Monitoring or Route Update messages for the ten prefixes.

7. Flap the PortChannel member `Ethernet2`:

   ```text
   sudo config interface shutdown Ethernet2
   ```

   Wait 10 seconds, then verify:

   ```text
   show interfaces portchannel
   show ip bgp summary
   show ip route bgp | grep 10.60
   ```

   The collector must receive a BMP Peer Down message for `192.0.2.0`, and the ten routes must be withdrawn or marked unreachable.

   Restore the member:

   ```text
   sudo config interface startup Ethernet2
   ```

   Wait 60 seconds, then verify:

   ```text
   show interfaces portchannel
   show ip bgp summary
   show ip route bgp | grep 10.60
   ping -c 5 10.60.1.1
   ```

   The collector must receive Peer Up again and Route Monitoring messages for the ten prefixes. BGP must return to `Established`.

8. Verify PortChannel, breakout, and BMP state:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show ip bgp summary
   show bgp bmp
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel10|*"
   ```

**Cleanup:**
1. Remove BMP and BGP configuration:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

   Remove the peer routes and BGP neighbor configuration on the peer.

2. Remove the PortChannel IP and member:

   ```text
   sudo config interface ip remove PortChannel10 192.0.2.1/31
   sudo config portchannel member del PortChannel10 Ethernet2
   sudo config portchannel del PortChannel10
   ```

3. Restore the DUT and fanout to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet0
   sudo config save -y
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   show ip bgp summary
   show bgp bmp
   ```

**Expected result:**
- `Ethernet2` is created by breakout and joins `PortChannel10`.
- BGP over `PortChannel10` reaches `Established`.
- BMP is connected to the collector and sends Peer Up for `192.0.2.0`.
- The collector receives Route Monitoring messages for the ten peer prefixes.
- Flapping `Ethernet2` creates Peer Down and route withdrawal; restarting it creates Peer Up and route updates again.
- The DUT returns to `1x800G[400G]` and `PortChannel10` is removed during cleanup.

### Test Case # 35 - BMP monitoring of BGP over a T0 VLAN breakout member

This test checks whether BMP still reports BGP Peer Up, Peer Down, and Route Monitoring messages after a T0 VLAN breakout member is recreated.

**Test setup:**
- Topology: T0 only.
- Parent port: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- Tested VLAN member: `Ethernet8`.
- VLAN: `Vlan1000`.
- VLAN gateway: `192.168.0.1/21`.
- DUT VLAN peer IP: `192.168.0.2/32`.
- DUT BGP AS: `<DUT_ASN>`.
- Peer BGP AS: `<PEER_ASN>`.
- BMP collector IP: `<COLLECTOR_IP>`.
- BMP collector port: `5000`.
- Ten advertised prefixes: `10.60.1.0/24` through `10.60.10.0/24`.

**Before the test:**
1. Record the original VLAN and breakout state:

   ```text
   show vlan brief
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   show ip interface Vlan1000
   show ip bgp summary
   show bgp bmp
   ```

2. Confirm that `Ethernet8` is an existing VLAN 1000 member:

   ```text
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

3. Remove an existing peer and BMP configuration if present:

   ```text
   vtysh -c "configure terminal" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.168.0.2 remote-as <PEER_ASN>"
   ```

**Test steps:**
1. Remove `Ethernet8` from VLAN 1000 before breakout:

   ```text
   sudo config vlan member del 1000 Ethernet8
   ```

   Remove the matching fanout port from VLAN 1000 on the fanout.

2. Break out `Ethernet8` and start both children:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

3. Add `Ethernet8` back to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Configure the matching fanout peer port as an untagged VLAN 1000 member. Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

   The IP address must remain on `Vlan1000`, and `Ethernet8` must be the active physical VLAN member.

4. Configure BGP on the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "neighbor 192.168.0.2 remote-as <PEER_ASN>"
   ```

   On the peer (EOS), configure:

   ```text
   router bgp <PEER_ASN>
   neighbor 192.168.0.1 remote-as <DUT_ASN>
   ```

   Verify:

   ```text
   show ip bgp summary
   show ip route bgp
   ```

   The BGP neighbor must be `Established`.

5. Configure BMP on the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "bmp targets t1" -c "bmp connect <COLLECTOR_IP> port 5000" -c "bmp monitor ipv4 unicast pre-policy"
   ```

   Verify:

   ```text
   vtysh -c "show bgp bmp"
   show bgp bmp
   ```

   If the image does not support the BMP VTY commands, record BMP as image-dependent and continue with the supported ConfigDB/BMP state checks.

6. Start capture on the BMP collector:

   ```text
   tcpdump -nn -i any -s0 port 5000
   ```

   The collector must show a BMP connection from the DUT to `<COLLECTOR_IP>:5000`.

7. Advertise ten routes from the peer:

   ```text
   interface Loopback60
   ip address 10.60.1.1/32
   ip route 10.60.1.0/24 Null0
   # Repeat for prefixes 10.60.2.0/24 through 10.60.10.0/24
   router bgp <PEER_ASN>
   redistribute static
   ```

   Verify on the DUT:

   ```text
   show ip bgp summary
   show ip bgp 10.60.1.0/24
   show ip route bgp | grep 10.60
   ping -c 5 10.60.1.1
   show interfaces counters -i Ethernet8
   ```

   The ten prefixes must be learned through `Vlan1000`, and the collector must receive:
   - BMP Peer Up for `192.168.0.2`.
   - Route Monitoring or Route Update messages for the ten prefixes.

8. Flap the VLAN breakout member `Ethernet8`:

   ```text
   sudo config interface shutdown Ethernet8
   ```

   Wait 10 seconds, then verify:

   ```text
   show vlan brief
   show ip bgp summary
   show ip route bgp | grep 10.60
   ```

   The collector must receive a BMP Peer Down message for `192.168.0.2`, and the ten routes must be withdrawn or marked unreachable.

   Restore the VLAN member:

   ```text
   sudo config interface startup Ethernet8
   ```

   Wait 60 seconds, then verify:

   ```text
   show ip bgp summary
   show ip route bgp | grep 10.60
   ping -c 5 10.60.1.1
   ```

   The collector must receive Peer Up again and Route Monitoring messages for the ten prefixes. BGP must return to `Established`.

9. Verify VLAN, breakout, and BMP state:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show ip bgp summary
   show bgp bmp
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

**Cleanup:**
1. Remove BMP and BGP configuration:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.168.0.2 remote-as <PEER_ASN>"
   ```

   Remove the peer routes and BGP neighbor configuration on the peer.

2. Remove both VLAN breakout members:

   ```text
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Remove the matching fanout sub-ports from VLAN 1000.

3. Restore `Ethernet8` to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore `Ethernet8` to VLAN 1000:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show ip bgp summary
   show bgp bmp
   ```

**Expected result:**
- `Ethernet8` is created by breakout and restored as an untagged member of VLAN 1000.
- BGP over `Vlan1000` reaches `Established`.
- BMP is connected to the collector and sends Peer Up for `192.168.0.2`.
- The collector receives Route Monitoring messages for the ten peer prefixes.
- Flapping `Ethernet8` creates Peer Down and route withdrawal; restarting it creates Peer Up and route updates again.
- The DUT returns to `1x800G[400G]` and `Ethernet8` is restored to VLAN 1000.

### Test Case # 36 - BMP monitoring of BGP over a T1 routed breakout interface

This test checks whether BMP still reports BGP Peer Up, Peer Down, and Route Monitoring messages after a T1 routed breakout interface is recreated.

**Test setup:**
- Topology: T1 only.
- Parent port: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- Tested routed interface: `Ethernet8`.
- DUT IPv4 address: `192.0.2.1/31`.
- Peer IPv4 address: `192.0.2.0/31`.
- DUT BGP AS: `<DUT_ASN>`.
- Peer BGP AS: `<PEER_ASN>`.
- BMP collector IP: `<COLLECTOR_IP>`.
- BMP collector port: `5000`.
- Ten advertised prefixes: `10.60.1.0/24` through `10.60.10.0/24`.

**Before the test:**
1. Record the original routed interface and breakout state:

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show ip bgp summary
   show bgp bmp
   ```

2. Remove an existing IP address from `Ethernet8` if required:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Remove an existing peer and BMP configuration if present:

   ```text
   vtysh -c "configure terminal" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

**Test steps:**
1. Break out `Ethernet8` on the DUT and start both children:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

2. Configure `Ethernet8` as a routed interface:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   ```

   Configure the peer port with `192.0.2.0/31`, then verify:

   ```text
   show ip interface Ethernet8
   ping -c 5 -I Ethernet8 192.0.2.0
   ```

3. Configure BGP on the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

   On the peer (EOS), configure:

   ```text
   router bgp <PEER_ASN>
   neighbor 192.0.2.1 remote-as <DUT_ASN>
   ```

   Verify:

   ```text
   show ip bgp summary
   show ip route bgp
   ```

   The BGP neighbor must be `Established`.

4. Configure BMP on the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "bmp targets t1" -c "bmp connect <COLLECTOR_IP> port 5000" -c "bmp monitor ipv4 unicast pre-policy"
   ```

   Verify:

   ```text
   vtysh -c "show bgp bmp"
   show bgp bmp
   ```

   If the image does not support the BMP VTY commands, record BMP as image-dependent and continue with the supported ConfigDB/BMP state checks.

5. Start capture on the BMP collector:

   ```text
   tcpdump -nn -i any -s0 port 5000
   ```

   The collector must show a BMP connection from the DUT to `<COLLECTOR_IP>:5000`.

6. Advertise ten routes from the peer:

   ```text
   interface Loopback60
   ip address 10.60.1.1/32
   ip route 10.60.1.0/24 Null0
   # Repeat for prefixes 10.60.2.0/24 through 10.60.10.0/24
   router bgp <PEER_ASN>
   redistribute static
   ```

   Verify on the DUT:

   ```text
   show ip bgp summary
   show ip bgp 10.60.1.0/24
   show ip route bgp | grep 10.60
   ping -c 5 10.60.1.1
   show interfaces counters -i Ethernet8
   ```

   The ten prefixes must be learned through `Ethernet8`, and the collector must receive:
   - BMP Peer Up for `192.0.2.0`.
   - Route Monitoring or Route Update messages for the ten prefixes.

7. Flap the routed breakout interface `Ethernet8`:

   ```text
   sudo config interface shutdown Ethernet8
   ```

   Wait 10 seconds, then verify:

   ```text
   show ip interface Ethernet8
   show ip bgp summary
   show ip route bgp | grep 10.60
   ```

   The collector must receive a BMP Peer Down message for `192.0.2.0`, and the ten routes must be withdrawn or marked unreachable.

   Restore the routed interface:

   ```text
   sudo config interface startup Ethernet8
   ```

   Wait 60 seconds, then verify:

   ```text
   show ip bgp summary
   show ip route bgp | grep 10.60
   ping -c 5 10.60.1.1
   ```

   The collector must receive Peer Up again and Route Monitoring messages for the ten prefixes. BGP must return to `Established`.

8. Verify routed, breakout, and BMP state:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show ip bgp summary
   show bgp bmp
   redis-cli -n 4 KEYS "INTERFACE|Ethernet8*"
   ```

**Cleanup:**
1. Remove BMP and BGP configuration:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

   Remove the peer routes and BGP neighbor configuration on the peer.

2. Remove the routed IP address:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Restore `Ethernet8` to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore the original routed configuration if it existed:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   sudo config save -y
   ```

   Use the original address recorded before the test if it is different.

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show ip bgp summary
   show bgp bmp
   ```

**Expected result:**
- `Ethernet8` is created by breakout and active as a routed T1 interface.
- BGP over `Ethernet8` reaches `Established`.
- BMP is connected to the collector and sends Peer Up for `192.0.2.0`.
- The collector receives Route Monitoring messages for the ten peer prefixes.
- Flapping `Ethernet8` creates Peer Down and route withdrawal; restarting it creates Peer Up and route updates again.
- The DUT returns to `1x800G[400G]` and the routed configuration is restored.

### Test Case # 37 - BFD link recovery over a T1 routed breakout interface

This test checks whether BFD detects a routed T1 breakout interface failure and whether BGP and static-route forwarding recover after the breakout child is brought back.

**Test setup:**
- Topology: T1 only.
- Parent port: `Ethernet8`.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- Tested routed interface: `Ethernet8`.
- DUT IPv4 address: `192.0.2.1/31`.
- Peer IPv4 address: `192.0.2.0/31`.
- DUT BGP AS: `65100`.
- Peer BGP AS: `<PEER_ASN>`.
- Test route on the peer: `10.200.0.0/24` through Loopback200 `10.200.0.1/24`.
- BFD timers: `300 ms` transmit/receive, multiplier `3`.

**Before the test:**
1. Record the original routed interface and breakout state:

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show ip bgp summary
   show bfd summary
   ```

2. Remove an existing test IP, BGP, or BFD configuration from `Ethernet8` if it is already configured:

   ```text
   vtysh -c "configure terminal" -c "router bgp 65100" -c "no neighbor 192.0.2.0 bfd"
   vtysh -c "configure terminal" -c "router bgp 65100" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

   Do not remove or change the existing `10.0.0.57/59/61/63` T1 uplink neighbors unless they are part of the testbed restoration plan.

**Test steps:**
1. Break out `Ethernet8` on the DUT and configure the matching fanout peer:

   ```text
   sudo config interface breakout Ethernet8 '2x400G[200G]' -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode.

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]`, and both routed children must exist.

2. Configure `Ethernet8` and the peer as routed interfaces:

   DUT:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   ```

   Peer EOS or Linux peer:

   ```text
   interface <peer-port>
   no switchport
   ip address 192.0.2.0/31
   ```

   Verify:

   ```text
   show ip interface Ethernet8
   ping -c 5 -I Ethernet8 192.0.2.0
   redis-cli -n 4 KEYS "INTERFACE|Ethernet8*"
   ```

   The `/31` address must exist only on `Ethernet8`, not on `Ethernet12` or a VLAN/PortChannel.

3. Configure the test BGP neighbor and peer route:

   DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp 65100" -c "neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

   Peer EOS:

   ```text
   interface Loopback200
   ip address 10.200.0.1/24
   router bgp <PEER_ASN>
   neighbor 192.0.2.1 remote-as 65100
   network 10.200.0.0/24
   ```

   Verify:

   ```text
   show ip bgp summary
   show ip route 10.200.0.0/24
   ping -c 5 10.200.0.1
   ```

   BGP must be `Established`, and `10.200.0.0/24` must use `Ethernet8`.

4. Enable BFD for the routed neighbor:

   DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp 65100" -c "neighbor 192.0.2.0 bfd"
   ```

   Peer EOS:

   ```text
   interface <peer-port>
   bfd interval 300 min-rx 300 multiplier 3
   router bgp <PEER_ASN>
   neighbor 192.0.2.1 bfd
   ```

   For an IP-resolved BFD session or a static-route test, the DUT equivalent is a session with local address `192.0.2.1` and neighbor address `192.0.2.0`. Repository BFD tests create it in APPL_DB as:

   ```text
   cat > /tmp/bfd_t1.json <<'EOF'
   [{"BFD_SESSION_TABLE:default:default:192.0.2.0": {"local_addr": "192.0.2.1"}, "OP": "SET"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/bfd_t1.json
   ```

   Verify:

   ```text
   show bfd summary
   vtysh -c "show bfd peers"
   sonic-db-cli STATE_DB HGET 'BFD_SESSION_TABLE|default|default|192.0.2.0' 'state'
   show ip bgp summary
   show ip route 10.200.0.0/24
   ping -c 5 10.200.0.1
   ```

   BFD must be `Up`, BGP must be `Established`, and the test route must be reachable through `Ethernet8`.

5. Shut down only the routed breakout child:

   ```text
   sudo config interface shutdown Ethernet8
   ```

   Within the BFD detection time, about `1 second`, verify:

   ```text
   show interfaces status | grep -E "Ethernet(8|12)"
   show bfd summary
   vtysh -c "show bfd peers"
   sonic-db-cli STATE_DB HGET 'BFD_SESSION_TABLE|default|default|192.0.2.0' 'state'
   show ip bgp summary
   show ip route 10.200.0.0/24
   ```

   Confirm that:
   - `Ethernet8` is down.
   - BFD changes to `Down`.
   - BGP leaves `Established`.
   - `10.200.0.0/24` is withdrawn or no longer has a usable next hop.

6. Start `Ethernet8` again:

   ```text
   sudo config interface startup Ethernet8
   ```

   Wait up to 60 seconds for BFD and BGP to recover. Verify:

   ```text
   show interfaces status | grep -E "Ethernet(8|12)"
   show bfd summary
   vtysh -c "show bfd peers"
   show ip bgp summary
   show ip route 10.200.0.0/24
   ping -c 5 10.200.0.1
   ```

   Confirm that:
   - `Ethernet8` is `Up`.
   - BFD returns to `Up`.
   - BGP returns to `Established`.
   - `10.200.0.0/24` is installed again.
   - Ping to `10.200.0.1` succeeds.

7. Verify breakout and routed state:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   redis-cli -n 4 KEYS "INTERFACE|Ethernet8*"
   ```

**Cleanup:**
1. Remove BFD and BGP configuration:

   ```text
   cat > /tmp/bfd_t1.json <<'EOF'
   [{"BFD_SESSION_TABLE:default:default:192.0.2.0": {}, "OP": "DEL"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/bfd_t1.json
   vtysh -c "configure terminal" -c "router bgp 65100" -c "no neighbor 192.0.2.0 bfd"
   vtysh -c "configure terminal" -c "router bgp 65100" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   rm -f /tmp/bfd_t1.json
   ```

   Remove the peer Loopback200, BFD, route, and BGP neighbor configuration on the peer.

2. Remove the routed IP:

   ```text
   sudo config interface ip remove Ethernet8 192.0.2.1/31
   ```

3. Restore `Ethernet8` to `1x800G[400G]`:

   ```text
   sudo config interface breakout Ethernet8 '1x800G[400G]' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the matching fanout port to `1x800G[400G]`.

4. Restore the original routed configuration if it existed:

   ```text
   sudo config interface ip add Ethernet8 192.0.2.1/31
   sudo config save -y
   ```

   Use the original address recorded before the test when it is different.

5. Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show ip interface Ethernet8
   show ip bgp summary
   show bfd summary
   ```

**Expected result:**
- BFD is `Up` while `Ethernet8` and the routed T1 peer are active.
- BGP is `Established` and `10.200.0.0/24` is reachable through `Ethernet8`.
- Shutdown of `Ethernet8` causes BFD to go `Down`, BGP to leave `Established`, and the route to be withdrawn.
- Startup of `Ethernet8` restores BFD, BGP, and the route.
- Cleanup removes BFD/BGP, the routed IP, and the breakout configuration.
- The DUT returns to `1x800G[400G]` with the original routed configuration restored.

### Test Case # 38 - Service restart with existing L3 topology

This test verifies that SONiC service restarts do not disturb the existing T0 PortChannel or T1 routed BGP configuration.

**Test setup:**
- Topology: T0 and T1; run the applicable variant only.

- T0 live values:
  - DUT AS: `65100`.
  - Live BGP peer: `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
  - Live test PortChannel: `PortChannel101`.
  - Live PortChannel member: `Ethernet48` as recorded on the DUT.
  - Physical breakout parent: `<T0_PORTCHANNEL_PARENT>`. This is the parent of `Ethernet48`; apply breakout only after removing `Ethernet48` from `PortChannel101`.
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.

- T1 live values:
  - DUT AS: `65100`.
  - T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
  - T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
  - Reference routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.
  - Physical breakout parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - All `64` BGP sessions must remain established throughout the test.

**Before the test:**
1. Record the baseline state:

   ```text
   show ip bgp summary
   show interfaces portchannel
   show ip interface
   show interfaces status
   show feature status
   show feature autorestart
   docker ps
   ```

2. Identify the T0 live PortChannel breakable parent:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   ```

   `Ethernet48` is the live member recorded in the DUT evidence. Find its physical parent and assign it to `<T0_PORTCHANNEL_PARENT>`. Do not break out `PortChannel101` itself.

3. Identify the T1 routed interface for peer `10.0.0.1`:

   ```text
   show ip bgp neighbors 10.0.0.1
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ```

   Assign the routed interface used for `10.0.0.1` to `<T1_ROUTED_INTERFACE>` and derive `<T1_ROUTED_PARENT>` from that interface. Confirm that all `64` T1 peers are `Established` before breakout.

4. Record the live-parent original modes:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

**Test steps:**
1. Apply breakout on the live T0 PortChannel parent and the live T1 routed parent.

   T0 — remove live member `Ethernet48` from `PortChannel101`, then break out its parent:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   ```

   Configure the matching fanout parent `<T0_FANOUT_PARENT>` and start the fanout children.

   T1 — break out the routed parent that carries the live `10.0.0.1` session:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   ```

   Re-apply routed/fanout mapping so `<T1_ROUTED_INTERFACE>` remains the live interface for peer `10.0.0.1`. Configure the matching fanout parent `<T1_FANOUT_PARENT>` and start the fanout children.

2. Verify breakout state and full live-session health:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status
   show interfaces portchannel PortChannel101
   show ip bgp summary
   show ip bgp summary | grep 10.0.0.57
   show ip bgp summary | grep 10.0.0.1
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   Confirm:
   - Both live parents are in `4x200G[100G]` mode.
   - T0 `PortChannel101` remains `LACP(A)(Up)` with the recreated child member.
   - All existing `64` BGP sessions remain established.

3. Start continuous ping traffic:

   ```text
   # T0
   nohup ping -i 0.2 10.0.0.57 > /tmp/ping_autorestart.txt 2>&1 &

   # T1
   nohup ping -i 0.2 10.0.0.1 > /tmp/ping_autorestart.txt 2>&1 &
   ```

4. Save the service baseline:

   ```text
   show feature status | tee /tmp/feature_before.txt
   show feature autorestart | tee /tmp/autorestart_before.txt
   docker ps --format '{{.Names}} {{.Status}}' | sort | tee /tmp/docker_before.txt
   ```

5. Restart LLDP:

   ```text
   docker exec lldp pkill -9 lldpd
   ```

   Wait up to 60 seconds and verify:

   ```text
   docker ps | grep lldp
   docker exec lldp supervisorctl status
   show lldp table
   ```

   T0:

   ```text
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ```

   T1:

   ```text
   ping -c 5 10.0.0.1
   ```

6. Restart BGP:

   ```text
   sudo systemctl restart bgp
   ```

   Wait up to 5 minutes and verify:

   ```text
   docker ps | grep bgp
   show ip bgp summary
   ```

   T0:

   ```text
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   T1:

   ```text
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   T0 must have the live uplink peers `Established`. T1 must return to `64` established neighbors.

7. Restart teamd for T0 only:

   ```text
   sudo systemctl restart teamd
   ```

   Wait up to 2 minutes and verify:

   ```text
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ```

8. Restart SWSS for T1 only:

   ```text
   sudo config feature autorestart swss disabled
   sudo systemctl restart swss
   ```

   Wait up to 10 minutes and verify:

   ```text
   docker ps
   show system-health summary
   show ip bgp summary
   ping -c 5 10.0.0.1
   ```

   Re-enable service autorestart:

   ```text
   sudo config feature autorestart swss enabled
   ```

9. Verify the final state:

   ```text
   show feature status
   show feature autorestart
   show ip bgp summary
   show interfaces portchannel
   docker ps
   pkill -SIGINT ping
   tail -5 /tmp/ping_autorestart.txt
   show logging | grep -iE "lldp|bgp|teamd|swss|syncd|orchagent" | tail -50
   ```

**Cleanup:**
1. Stop continuous ping:

   ```text
   pkill -SIGINT ping
   ```

2. Remove temporary output files:

   ```text
   rm -f /tmp/ping_autorestart.txt /tmp/feature_before.txt /tmp/autorestart_before.txt /tmp/docker_before.txt
   ```

3. Restore the T0 live PortChannel parent:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   ```

4. Restore the T1 live routed parent:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   ```

   Restore the matching fanout parents (`<T0_FANOUT_PARENT>` and `<T1_FANOUT_PARENT>`) to their original modes.

5. Final verification:

   ```text
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   sudo config save -y
   ```

**Expected result:**
- T0 `PortChannel101` remains `LACP(A)(Up)` and peer `10.0.0.57` remains `Established`.
- T0 live uplink peers remain `Established`.
- T1 returns to `64` established BGP sessions.
- LLDP, BGP, teamd, and SWSS recover to healthy running states.
- Continuous ping recovers after restart; temporary packet loss during restart is acceptable.
- No live PortChannel, routed interface, IP address, or BGP neighbor is changed outside the controlled parent breakouts and immediate restoration steps.
- Cleanup restores the live T0/T1 breakout parents and fanout parents to their original modes with all live sessions established.

### Test Case # 39 - Audit records for breakout configuration changes

This test verifies audit records while breakout is applied to the live T0 PortChannel uplink parent and the live T1 routed interface parent.

**Test setup:**
- T0 live PortChannel: `PortChannel101`, member `Ethernet48`, peer `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
- T0 physical breakout parent: `<T0_PORTCHANNEL_PARENT>`, derived from `Ethernet48`.
- T0 matching fanout parent: `<T0_FANOUT_PARENT>`.
- T1 reference routed interface: `<T1_ROUTED_INTERFACE>`, used by peer `10.0.0.1`, AS `65200`, name `ARISTA01T2`.
- T1 physical breakout parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
- T1 matching fanout parent: `<T1_FANOUT_PARENT>`.
- T1 live topology: all `64` BGP sessions must remain `Established`.

**Before the test:**
1. Record live T0 and T1 topology:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   show ip route 10.0.0.1/32
   show ip interface
   show interfaces breakout current-mode
   ```

2. Identify and verify T0 parent:

   ```text
   show interfaces portchannel PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `Ethernet48` must be a member of `PortChannel101`. `<T0_PORTCHANNEL_PARENT>` is the parent of `Ethernet48`, not the logical PortChannel itself.

3. Identify and verify T1 routed parent:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp summary | grep 10.0.0.1
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm all `64` T1 BGP sessions are present and established.

4. Record the audit start time:

   ```text
   START=$(date '+%m/%d/%Y %H:%M:%S')
   systemctl is-active auditd
   sudo auditctl -s
   sudo auditctl -l
   ```

**Test steps:**
1. Recreate the live T0 PortChannel after breakout:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   Restore the same PortChannel IP and peer AS/session. Verify:

   ```text
   show interfaces portchannel PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

2. Recreate the live T1 routed interface after breakout:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   Reapply the original IP and BGP neighbor configuration to `<T1_ROUTED_INTERFACE>` using the recreated routed child selected for peer `10.0.0.1`. Verify:

   ```text
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   show ip bgp summary | grep 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 sessions must be `Established`.

3. Search audit records for both breakout operations:

   ```text
   sudo ausearch -ts "$START" -i | grep -iE "breakout|startup|PortChannel101|10.0.0.1"
   sudo aureport -x -ts "$START" --summary
   show logging | grep 'audisp-syslog' | tail -100
   ```

4. Confirm process, Docker, and configuration records:

   ```text
   sudo ausearch -ts "$START" -m EXECVE -i | tail -100
   echo "audit-breakout-$START" >/tmp/audit_breakout_test
   sudo rm -f /tmp/audit_breakout_test
   sudo touch /etc/hosts
   sudo docker ps
   ```

**Cleanup:**
1. Restore `PortChannel101` to `Ethernet48`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore T1 routed interface and parent:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original routed IP/BGP configuration if the recreated interface changed.

3. Verify all live sessions:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   sudo auditctl -s
   systemctl is-active auditd
   ```

**Expected result:**
- Audit logs contain breakout and startup commands for the live T0 PortChannel parent and live T1 routed parent.
- T0 `PortChannel101` is restored with `Ethernet48` and peer `10.0.0.57` is `Established`.
- T1 `<T1_ROUTED_INTERFACE>` is restored and all `64` BGP neighbors are `Established`.
- No live T0 or T1 BGP session is removed during cleanup.

### Test Case # 40 - ARP/NDP on live T0 PortChannel and T1 routed breakout interfaces

**Test purpose:**
- T0: verify ARP/NDP while the live `PortChannel101` physical parent is channelized and recreated.
- T1: verify ARP/NDP while the physical parent of the routed interface for peer `10.0.0.1` is channelized and recreated.
- Keep all T0 PortChannel uplinks and all `64` T1 BGP sessions active.

**Test setup:**
- T0 live PortChannel: `PortChannel101`.
- T0 live member: `Ethernet48`.
- T0 live peer: `10.0.0.57`, AS `64600`.
- T0 physical parent: `<T0_PORTCHANNEL_PARENT>`; it is the parent of `Ethernet48`.
- T0 fanout parent: `<T0_FANOUT_PARENT>`.
- T1 routed interface: `<T1_ROUTED_INTERFACE>`; it carries peer `10.0.0.1`.
- T1 physical parent: `<T1_ROUTED_PARENT>`; it is derived from `<T1_ROUTED_INTERFACE>`.
- T1 fanout parent: `<T1_FANOUT_PARENT>`.
- T1 live peers: `10.0.0.1`–`10.0.0.127`, total `64` sessions.

**Before the test:**
1. Record T0 live topology:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ipv6 interface PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

2. Record T1 live topology:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 peers must be `Established` before and after breakout.

**Test steps:**

## T0 - live PortChannel101 breakout parent

1. Remove `Ethernet48` only, then break out `<T0_PORTCHANNEL_PARENT>`:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Verify the live T0 PortChannel and recreated child:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   show ip interface PortChannel101
   show ipv6 interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must be `LACP(A)(Up)` and `<T0_CHILD1>` must be its active member.

3. Clear T0 neighbor entries and confirm no stale peer data:

   ```text
   sonic-clear arp
   sonic-clear ndp
   show arp
   show ndp
   ```

4. Resolve T0 ARP/NDP through `PortChannel101`:

   ```text
   ping -c 5 10.0.0.57
   show arp
   show ndp
   ip neigh show dev PortChannel101
   redis-cli -n 0 KEYS "NEIGH_TABLE:*"
   ```

5. Flap `<T0_CHILD1>` and verify neighbor recovery:

   ```text
   sudo config interface shutdown <T0_CHILD1>
   sleep 10
   show interfaces portchannel PortChannel101
   show arp
   show ndp
   sudo config interface startup <T0_CHILD1>
   sleep 30
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   show arp
   show ndp
   ```

## T1 - live routed interface breakout parent

1. Break out `<T1_ROUTED_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Reapply the original IP and BGP configuration of `<T1_ROUTED_INTERFACE>` to the recreated routed child selected for peer `10.0.0.1`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Verify peer `10.0.0.1` and every T1 neighbor:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 BGP sessions must remain `Established`.

3. Clear and resolve T1 ARP/NDP:

   ```text
   sonic-clear arp
   sonic-clear ndp
   ping -c 5 10.0.0.1
   show arp
   show ndp
   ip neigh show dev <T1_ROUTED_INTERFACE>
   redis-cli -n 0 KEYS "NEIGH_TABLE:*"
   ```

4. Flap the recreated routed child and verify recovery:

   ```text
   sudo config interface shutdown <T1_ROUTED_INTERFACE>
   sleep 10
   show ip interface <T1_ROUTED_INTERFACE>
   show arp
   show ndp
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sleep 30
   ping -c 5 10.0.0.1
   show arp
   show ndp
   show ip bgp summary
   ```

**Cleanup:**
1. Restore `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore the T1 routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

3. Verify all live topology:

   ```text
   sudo config save -y
   show interfaces portchannel PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

**Expected result:**
- T0 `PortChannel101` uses the recreated breakout child temporarily and is restored to `Ethernet48`.
- T0 live uplink peers remain `Established`.
- T1 `<T1_ROUTED_INTERFACE>` is recreated under its breakout parent and ARP/NDP recovers.
- All `64` T1 BGP sessions remain `Established`.

### Test Case # 41 - Time and event ordering during live PortChannel and routed breakout

**Test purpose:**
- Check NTP time and event-log ordering during T0 and T1 breakout operations.
- T0 applies breakout to the physical parent of live `PortChannel101` member `Ethernet48`.
- T1 applies breakout to the physical parent of the routed interface carrying peer `10.0.0.1`.
- Keep all live T0 PortChannel uplinks and all `64` T1 BGP sessions active.

**Test setup:**
- T0 live values:
  - DUT AS `65100`.
  - Live peer `10.0.0.57`, AS `64600`.
  - Live PortChannel `PortChannel101`.
  - Live PortChannel member `Ethernet48`.
  - Physical DUT parent `<T0_PORTCHANNEL_PARENT>`.
  - Matching fanout parent `<T0_FANOUT_PARENT>`.
- T1 live values:
  - DUT AS `65100`.
  - Live reference peer `10.0.0.1`, AS `65200`.
  - Routed interface `<T1_ROUTED_INTERFACE>` carrying peer `10.0.0.1`.
  - Physical DUT parent `<T1_ROUTED_PARENT>`.
  - Matching fanout parent `<T1_FANOUT_PARENT>`.
  - Existing `64` T1 BGP sessions.

**Before the test:**
1. Check baseline time and NTP:

   ```text
   show clock
   show ntp
   date -u
   timedatectl
   chronyc tracking
   ```

   Record the NTP state, selected server, offset, and `System time` as the baseline.

2. Record live T0 topology:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   Confirm `Ethernet48` is in `PortChannel101` and `<T0_PORTCHANNEL_PARENT>` is its physical parent.

3. Record live T1 topology:

   ```text
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   show ip bgp summary
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm all `64` T1 sessions are `Established`.

4. Initialize the timestamp file:

   ```text
   rm -f /tmp/clock_ts.txt
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

**Test steps:**

## T0 live PortChannel101 ordering

1. Remove `Ethernet48` from `PortChannel101` and record the time:

   ```text
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config portchannel member del PortChannel101 Ethernet48
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

2. Break out the T0 PortChannel parent and start all recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt

   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4>; do
     sudo config interface startup $p
     date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   done
   ```

   Attach one recreated child to `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

3. Break out the T0 fanout parent and record it:

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

4. Verify T0 state and traffic with timestamps:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must remain `LACP(A)(Up)`, and the live T0 peers must remain `Established`.

## T1 live routed interface ordering

1. Break out `<T1_ROUTED_PARENT>` and record every command:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt

   for p in <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     sudo config interface startup $p
     date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   done
   ```

2. Reapply the original routed IP/BGP configuration for `<T1_ROUTED_INTERFACE>` on the recreated child selected for peer `10.0.0.1`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

3. Break out the T1 fanout parent:

   ```text
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

4. Verify T1 state and traffic:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ping -c 5 10.0.0.1
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

**Check log ordering:**
1. Compare timestamps with SONiC logs:

   ```text
   show logging | grep -iE "<T0_PORTCHANNEL_PARENT>|<T1_ROUTED_PARENT>|breakout|startup|Ethernet48|10.0.0.1" | tail -100
   cat /tmp/clock_ts.txt
   ```

   The sequence must be:

   - T0 member removed
   - T0 parent broken out
   - T0 recreated child started
   - T0 recreated member added to `PortChannel101`
   - T1 parent broken out
   - T1 recreated children started
   - T1 routed IP reapplied
   - T1 fanout broken out

2. Confirm NTP after the breakout:

   ```text
   show clock
   show ntp
   date -u
   timedatectl
   chronyc tracking
   ```

**Cleanup:**
1. Restore T0 live PortChannel state:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore T1 live routed state:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface startup <T1_ROUTED_INTERFACE>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

   Reapply the original T1 IP/BGP configuration if the recreated interface replaced `<T1_ROUTED_INTERFACE>`.

3. Final verification:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   show clock
   show ntp
   rm -f /tmp/clock_ts.txt
   ```

**Expected:**
- NTP remains synchronized before and after breakout.
- Recorded timestamps increase monotonically.
- SONiC log events appear in the same order as the recorded commands.
- T0 `PortChannel101` is restored with `Ethernet48` and peer `10.0.0.57` is `Established`.
- T1 `<T1_ROUTED_INTERFACE>` is restored and all `64` BGP neighbors are `Established`.

### Test Case # 42 - GCU patch, rollback and member/IP removal on live breakout interfaces (T0 and T1)

**Test purpose:**
- Verify Config GCU checkpoint, patch apply, and rollback behavior on the live T0 and T1 breakout paths.
- T0 modifies one recreated member of live `PortChannel101` and removes/restores that member through GCU.
- T1 removes/restores the live routed IP and BGP-facing route on the interface carrying peer `10.0.0.1`.
- Keep all T0 uplink peers and all `64` T1 BGP sessions established where applicable.

**Test setup:**
- T0 live values:
  - Live peer `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
  - Live PortChannel `PortChannel101`.
  - Live member `Ethernet48`.
  - Physical breakout parent `<T0_PORTCHANNEL_PARENT>`, derived from `Ethernet48`.
  - Matching fanout parent `<T0_FANOUT_PARENT>`.
  - Recreated PortChannel child `<T0_CHILD1>`.
- T1 live values:
  - Live reference peer `10.0.0.1`, AS `65200`, name `ARISTA01T2`.
  - Routed interface `<T1_ROUTED_INTERFACE>` carrying peer `10.0.0.1`.
  - Physical breakout parent `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
  - Matching fanout parent `<T1_FANOUT_PARENT>`.
  - Existing `64` T1 BGP sessions.

**Before the test:**
1. Record the live T0 and T1 topology:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57

   show ip bgp neighbors 10.0.0.1
   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   ping -c 5 10.0.0.1
   ```

   Confirm `<T0_PORTCHANNEL_PARENT>` is the physical parent of `Ethernet48` and `<T1_ROUTED_PARENT>` is the parent of `<T1_ROUTED_INTERFACE>`.

2. Record the original breakout modes and routed values:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   show runningconfiguration all | grep -E "PortChannel101|Ethernet48|10.0.0.1"
   ```

**Test steps:**

## T0 - live PortChannel101 GCU patch

1. Remove live member `Ethernet48` and create the live breakout state:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   Start and attach the matching fanout children before traffic verification.

2. Verify the recreated T0 PortChannel and live peers:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   show ip interface PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `<T0_CHILD1>` must be the active recreated member and `PortChannel101` must remain `LACP(A)(Up)`.

3. Create a checkpoint and a patch for the recreated child description:

   ```text
   sudo config checkpoint before_gcu
   sudo config list-checkpoints

   cat > /tmp/patch_add_desc.json <<'EOF'
   [{"op": "add", "path": "/PORT/<T0_CHILD1>/description", "value": "bk-gcu-test"}]
   EOF

   cat > /tmp/patch_remove_t0_member.json <<'EOF'
   [{"op": "remove", "path": "/PORTCHANNEL_MEMBER/PortChannel101|<T0_CHILD1>"}]
   EOF

   cat > /tmp/patch_bad_port.json <<'EOF'
   [{"op": "add", "path": "/PORT/Ethernet1/description", "value": "bk-gcu-test"}]
   EOF
   ```

4. Apply the description patch and verify it without changing traffic:

   ```text
   sudo config apply-patch /tmp/patch_add_desc.json
   show runningconfiguration all | grep bk-gcu-test
   redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description
   show interfaces description <T0_CHILD1>
   ping -c 5 10.0.0.57
   ```

   The link and live PortChannel sessions must remain up.

5. Roll back to `before_gcu` and verify the T0 description and member:

   ```text
   sudo config rollback before_gcu
   show runningconfiguration all | grep bk-gcu-test
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 5 10.0.0.57
   ```

   The checkpoint must remove `bk-gcu-test` and restore `<T0_CHILD1>` as the live PortChannel member.

6. Apply the T0 member-removal patch and verify the dependency result:

   ```text
   sudo config apply-patch /tmp/patch_remove_t0_member.json
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show mac
   show arp
   ping -c 5 10.0.0.57
   ```
   
   PortChannel traffic must fail or the PortChannel must become down after the recreated member is removed. The live `Ethernet48` is not reattached until cleanup.

7. Restore the checkpoint before testing an invalid T0 port:

   ```text
   sudo config rollback before_gcu
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config apply-patch /tmp/patch_bad_port.json
   echo $?
   redis-cli -n 4 EXISTS "PORT|Ethernet1"
   show interfaces status
   ping -c 5 10.0.0.57
   ```

   The patch for `Ethernet1` must be rejected and must not create a new port entry.

## T1 - live routed-interface GCU patch

1. Break out `<T1_ROUTED_PARENT>`, start the recreated children, and restore the routed IP/BGP path:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Reapply the fanout mapping and the original IPv4/IPv6 and BGP configuration if the live interface name or selected child changes after breakout.

2. Verify the routed state and all T1 sessions:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Peer `10.0.0.1` and all `64` T1 neighbors must remain `Established`.

3. Create a T1 checkpoint and patch files:

   ```text
   sudo config checkpoint before_gcu_t1
   sudo config list-checkpoints

   cat > /tmp/patch_add_t1_desc.json <<'EOF'
   [{"op": "add", "path": "/PORT/<T1_ROUTED_INTERFACE>/description", "value": "bk-gcu-t1-test"}]
   EOF

   cat > /tmp/patch_remove_t1_ip.json <<'EOF'
   [{"op": "remove", "path": "/INTERFACE/<T1_ROUTED_INTERFACE>|<T1_IPV4_ADDRESS>~1<PREFIX>"}]
   EOF

   cat > /tmp/patch_bad_t1_port.json <<'EOF'
   [{"op": "add", "path": "/PORT/Ethernet1/description", "value": "bk-gcu-t1-test"}]
   EOF
   ```

   Confirm the exact JSON pointer in `/INTERFACE|<T1_ROUTED_INTERFACE>*` before applying it. Replace `<PREFIX>` with the actual prefix length and encode the slash as `~1`.

4. Apply the routed-interface description patch:

   ```text
   sudo config apply-patch /tmp/patch_add_t1_desc.json
   show runningconfiguration all | grep bk-gcu-t1-test
   redis-cli -n 4 HGET "PORT|<T1_ROUTED_INTERFACE>" description
   show interfaces description <T1_ROUTED_INTERFACE>
   ping -c 5 10.0.0.1
   ```

5. Roll back to `before_gcu_t1`:

   ```text
   sudo config rollback before_gcu_t1
   show runningconfiguration all | grep bk-gcu-t1-test
   show ip interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

   The description and routed configuration must match the checkpoint and all `64` BGP sessions must recover.

6. Apply the IP-removal patch and verify route and session impact:

  ```text
   sudo config apply-patch /tmp/patch_remove_t1_ip.json
   show ip interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show arp
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

   The peer route and ping may fail only while the patched routed IP is removed. Do not remove the live BGP neighbor entry by GCU unless the test explicitly authorizes it.

7. Roll back, verify recovery, and test the invalid port:

   ```text
   sudo config rollback before_gcu_t1
   show ip interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   show ip bgp summary

   sudo config apply-patch /tmp/patch_bad_t1_port.json
   echo $?
   redis-cli -n 4 EXISTS "PORT|Ethernet1"
   show interfaces status
   ```

   The rollback must restore the routed IP and peer `10.0.0.1` session. The invalid port patch must be rejected and create no port entry.

**Cleanup:**
1. Restore T0 live `PortChannel101` state:

   ```text
   sudo config rollback before_gcu
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore T1 live routed state:

   ```text
   sudo config rollback before_gcu_t1
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IPv4/IPv6 and BGP neighbor configuration if the recreated interface replaced `<T1_ROUTED_INTERFACE>`.

3. Final verification:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   rm -f /tmp/patch_*.json
   ```

**Expected:**
- GCU description patches apply successfully on both live breakout paths.
- T0 checkpoint rollback restores `Ethernet48` or `<T0_CHILD1>` as required and `PortChannel101` returns to `LACP(A)(Up)`.
- Removing `<T0_CHILD1>` from `PortChannel101` removes the dependency and disrupts only the temporary T0 test path.
- T1 IP removal is limited to `<T1_ROUTED_INTERFACE>` and is fully reversed by checkpoint rollback.
- Invalid port patches are rejected and do not create `Ethernet1` or other stale port entries.
- T0 peers `10.0.0.57/59/61/63` remain `Established` and T1 returns to all `64` established BGP sessions.
- Cleanup restores both physical and fanout parents to their original modes and restores live `Ethernet48` and `<T1_ROUTED_INTERFACE>` configuration.

### Test Case # 43 - Packet and byte counters on live breakout interfaces (T0 and T1)

**Test purpose:**
- Verify packet, byte, error, and discard counters on the live T0 and T1 breakout paths.
- T0 uses physical parent `<T0_PORTCHANNEL_PARENT>` for live `PortChannel101` member `Ethernet48`.
- T1 uses physical parent `<T1_ROUTED_PARENT>` for the live routed interface carrying peer `10.0.0.1`.
- Preserve all live T0 uplinks and all `64` T1 BGP sessions.

**Test setup:**
- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Live peer: `10.0.0.57`, AS `64600`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated PortChannel child: `<T0_CHILD1>`.
  - Temporary L3 interface for counters: `PortChannel101`.
- T1 live values:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Temporary physical counter interface: `<T1_COUNTER_CHILD>`.
  - Existing `64` T1 BGP sessions.

**Before the test:**
1. Record live counter and topology state:

   ```text
   counterpoll show
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary | grep 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   Enable the required port and RIF polling if disabled:

   ```text
   sudo counterpoll port enable
   sudo counterpoll rif enable
   counterpoll show
   ```

2. Record original breakout modes:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

**Test steps:**

## T0 - live PortChannel101 counters

1. Remove `Ethernet48` from `PortChannel101`, break out `<T0_PORTCHANNEL_PARENT>`, and attach a recreated child:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Verify T0 state and identify the T0 counter ports:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   Confirm:
   - `PortChannel101` is `LACP(A)(Up)`.
   - `<T0_CHILD1>` is the selected PortChannel counter member.
   - T0 peers `10.0.0.57/59/61/63` remain `Established`.

3. Clear T0 counters and verify the baseline:

   ```text
   sonic-clear counters
   sonic-clear rifcounters
   sleep 15
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T0_CHILD1>,<T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>
   show interfaces counters rif | grep -E "PortChannel101"
   ```

   RX/TX packet and byte counters for `<T0_CHILD1>` and `PortChannel101` should be near zero after clearing.

4. Send 1000 IPv4 ping packets to live peer `10.0.0.57`:

   ```text
   ping -c 1000 -s 972 -i 0.01 10.0.0.57
   sleep 15
   ```

   Packet payload is `972` bytes. The ping summary must show `0% packet loss`.

5. Read T0 packet and byte counters:

   ```text
   show interfaces counters -i <T0_CHILD1>
   portstat -i <T0_CHILD1>
   portstat -i <T0_CHILD1>,<T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>
   show interfaces counters rif | grep -E "PortChannel101"
   OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T0_CHILD1>)
   redis-cli -n 2 HGETALL "COUNTERS:$OID"
   ```

   For `<T0_CHILD1>`, RX_OK/TX_OK should rise by approximately `1000` packets each and RX_BYTE/TX_BYTE by approximately `1,000,000` to `1,020,000` bytes. `PortChannel101` RIF counters should show the traffic only on the L3 interface.

6. Check sibling counters and clear T0 counters:

   ```text
   show interfaces counters -i <T0_CHILD2>
   show interfaces counters -i <T0_CHILD3>
   show interfaces counters -i <T0_CHILD4>
   sonic-clear counters
   sleep 15
   show interfaces counters -i <T0_CHILD1>
   ```

   The four recreated siblings must not show the main traffic unless they carry control traffic. RX_ERR/TX_ERR/RX_DRP/TX_DRP must remain zero. The cleared counter for `<T0_CHILD1>` must return near zero.

## T1 - live routed-interface counters

1. Break out `<T1_ROUTED_PARENT>`, start recreated children, and restore the live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Select `<T1_COUNTER_CHILD>` as the recreated child assigned to `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.

2. Verify T1 routed and BGP state:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Peer `10.0.0.1` and all `64` T1 neighbors must remain `Established`.

3. Clear T1 counters and verify the baseline:

   ```text
   sonic-clear counters
   sonic-clear rifcounters
   sleep 15
   show interfaces counters -i <T1_COUNTER_CHILD>
   show interfaces counters -i <T1_CHILD1>,<T1_CHILD2>,<T1_CHILD3>,<T1_CHILD4>
   show interfaces counters rif | grep -E "<T1_ROUTED_INTERFACE>"
   ```

   The selected child and routed-interface RIF counters should be near zero after clearing.

4. Send 1000 ping packets to live peer `10.0.0.1`:

   ```text
   ping -c 1000 -s 972 -i 0.01 10.0.0.1
   sleep 15
   ```

   The ping summary must show `0% packet loss`.

5. Read T1 packet and byte counters:

   ```text
   show interfaces counters -i <T1_COUNTER_CHILD>
   portstat -i <T1_COUNTER_CHILD>
   portstat -i <T1_CHILD1>,<T1_CHILD2>,<T1_CHILD3>,<T1_CHILD4>
   show interfaces counters rif | grep -E "<T1_ROUTED_INTERFACE>"
   OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T1_COUNTER_CHILD>)
   redis-cli -n 2 HGETALL "COUNTERS:$OID"
   ```

   The selected physical child and `<T1_ROUTED_INTERFACE>` RIF should show approximately `1000` RX_OK/TX_OK packets and approximately `1,000,000` to `1,020,000` RX_BYTE/TX_BYTE bytes. The sibling children should remain near zero except for control traffic.

6. Clear T1 counters and verify reset:

   ```text
   sonic-clear counters
   sonic-clear rifcounters
   sleep 15
   show interfaces counters -i <T1_COUNTER_CHILD>
   show interfaces counters rif | grep -E "<T1_ROUTED_INTERFACE>"
   ```

**Cleanup:**
1. Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore T1 live routed state:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IPv4/IPv6 and BGP configuration if the recreated interface replaced `<T1_ROUTED_INTERFACE>`.

3. Final verification:

   ```text
   sudo config save -y
   counterpoll show
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

**Expected:**
- T0 `<T0_CHILD1>` counter and `PortChannel101` RIF counters increase by approximately `1000` packets and `1 MB` of traffic.
- T1 `<T1_COUNTER_CHILD>` counter and `<T1_ROUTED_INTERFACE>` RIF counters increase by approximately `1000` packets and `1 MB` of traffic.
- Sibling breakout children remain at about zero for the test traffic.
- RX_ERR, TX_ERR, RX_DRP, and TX_DRP remain zero.
- Cleared counters return near zero.
- T0 peer `10.0.0.57` remains `Established`, and all live T0 uplinks remain established.
- All `64` T1 BGP neighbors remain `Established`.
- Cleanup restores `Ethernet48` and `<T1_ROUTED_INTERFACE>`, with the physical and fanout parents in their original modes.

### Test Case # 44 - ConfigDB migration with live T0 PortChannel and T1 routed breakout (T0 and T1)

**Test purpose:**
- Verify that a ConfigDB migration preserves the live breakout and L3 configuration.
- T0 migrates the physical parent of live `Ethernet48` while `PortChannel101` remains the live uplink.
- T1 migrates the physical parent of the routed interface carrying peer `10.0.0.1`.
- Verify that all live T0 uplinks and all `64` T1 BGP sessions remain established.

**Test setup:**
- T0 live values:
  - Live member: `Ethernet48`.
  - Live PortChannel: `PortChannel101`.
  - Live peer: `10.0.0.57`, AS `64600`.
  - Physical breakout parent: `<T0_PORTCHANNEL_PARENT>`.
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated member: `<T0_CHILD1>`.
- T1 live values:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical breakout parent: `<T1_ROUTED_PARENT>`.
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - Existing `64` T1 BGP sessions.

**Before the test:**
1. Record the live topology and migration baseline:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

2. Confirm the live breakout parents:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   `<T0_PORTCHANNEL_PARENT>` must be the physical parent of `Ethernet48`. `<T1_ROUTED_PARENT>` must be the physical parent of `<T1_ROUTED_INTERFACE>`.

**Test steps:**

## T0 - live PortChannel migration state

1. Remove `Ethernet48`, break out `<T0_PORTCHANNEL_PARENT>`, and attach a recreated member:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

   Start the matching fanout children after the DUT breakout.

2. Verify live T0 state before migration:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must be `LACP(A)(Up)`, and `<T0_CHILD1>` must be its recreated member.

## T1 - live routed-interface migration state

1. Break out `<T1_ROUTED_PARENT>`, start recreated children, and restore the routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Reapply the original BGP neighbor configuration if it is not retained after breakout.

2. Verify live T1 state before migration:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Peer `10.0.0.1` and all `64` T1 neighbors must remain `Established`.

## ConfigDB migration

1. Save the live configuration and record the migration database state:

   ```text
   sudo config save -y
   sonic-db-cli CONFIG_DB HGET "VERSIONS|DATABASE" VERSION
   redis-cli -n 4 KEYS "*" | sort > /tmp/before.txt
   sonic-cfggen -d --print-data > /tmp/before.json

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   redis-cli -n 4 KEYS "BGP_NEIGHBOR|*"
   ```

2. Check the database migrator version and run migration:

   ```text
   sudo db_migrator.py -o get_version
   sudo db_migrator.py -o migrate
   echo $?
   sudo db_migrator.py -o get_version
   show logging | grep -i db_migrator | tail -20
   ```

   The migration command must return `0`. Review any migration log error before continuing.

3. Dump the ConfigDB after migration and compare the live breakout keys:

   ```text
   redis-cli -n 4 KEYS "*" | sort > /tmp/after.txt
   sonic-cfggen -d --print-data > /tmp/after.json

   diff /tmp/before.txt /tmp/after.txt
   diff /tmp/before.json /tmp/after.json

   diff \
     <(grep -E "PORT|BREAKOUT_CFG|PORTCHANNEL_MEMBER|INTERFACE|BGP_NEIGHBOR" /tmp/before.txt) \
     <(grep -E "PORT|BREAKOUT_CFG|PORTCHANNEL_MEMBER|INTERFACE|BGP_NEIGHBOR" /tmp/after.txt)
   ```

   The migration may change `VERSIONS|DATABASE`, but it must not remove or change:
   - T0 `<T0_PORTCHANNEL_PARENT>` breakout configuration.
   - `PortChannel101` membership.
   - T1 `<T1_ROUTED_PARENT>` breakout configuration.
   - `<T1_ROUTED_INTERFACE>` IP entries.
   - The live T1 `BGP_NEIGHBOR` entries.

4. Verify state and traffic immediately after migration:

   ```text
   show interfaces breakout current-mode
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"

   show interfaces portchannel PortChannel101
   show ip interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63

   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   ```

## Reload persistence

1. Save the migrated configuration and reload SONiC:

   ```text
   sudo config save -y
   sudo config reload -y
   ```

2. Wait until system health and containers recover:

   ```text
   docker ps
   show system-health summary
   ```

   Do not continue until all required containers are `Up` and the system-health state is acceptable.

3. Repeat T0 and T1 migration checks after reload:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces portchannel PortChannel101
   show ip interface PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

**Cleanup:**
1. Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP and BGP configuration if it was recreated during breakout.

3. Save and perform final verification:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   rm -f /tmp/before.txt /tmp/before.json /tmp/after.txt /tmp/after.json
   ```

**Expected:**
- `db_migrator.py -o migrate` returns `0` and reports no migration errors.
- ConfigDB differences are limited to database-version keys unless the image intentionally changes migrated entries.
- `<T0_PORTCHANNEL_PARENT>` remains in `4x200G[100G]` and `BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>` is unchanged.
- `PortChannel101` remains operational with `<T0_CHILD1>` before cleanup and live uplink peers remain established.
- `<T1_ROUTED_PARENT>` remains in `4x200G[100G]` and `<T1_ROUTED_INTERFACE>` keeps its original IP/BGP configuration.
- All `64` T1 BGP neighbors remain `Established`.
- Both live breakout states survive `sudo config reload -y` and return after container recovery.
- Cleanup restores `Ethernet48`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes and configuration.

### Test Case # 45 - Disk and memory health during live breakout cycles (T0 and T1)

**Test purpose:**
- Check disk, memory, container, and system health over repeated breakout cycles.
- T0 repeatedly channels live `PortChannel101` parent/member `Ethernet48`.
- T1 repeatedly channels the live routed parent used by peer `10.0.0.1`.
- Keep all T0 live uplinks and all `64` T1 BGP sessions active throughout the test.

**Test setup:**
- T0:
  - Live PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Physical DUT parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Reference peer: `10.0.0.57`.
- T1:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical DUT parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Existing `64` T1 BGP sessions.

**Before the test:**
1. Record the live baseline state:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

2. Confirm both physical parents and record their original modes:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

3. Record disk, memory, containers, Monit, and system health:

   ```text
   df -h / /var/log | tee /tmp/disk_before.txt
   free -m | tee /tmp/mem_before.txt
   docker stats --no-stream | tee /tmp/docker_before.txt
   sudo du -sh /var/log /var/core 2>/dev/null
   ls /var/core 2>/dev/null | wc -l
   sudo monit summary
   show system-health summary
   docker ps -a --format '{{.Names}} {{.Status}}'
   ```

**Prepare the live breakout state:**
1. Prepare T0:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Prepare T1:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

3. Verify live traffic and health before the cycles:

   ```text
   show interfaces portchannel PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63

   show ip interface <T1_ROUTED_INTERFACE>
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

**Continuous traffic test:**
1. Start five-minute continuous ping for both live paths:

   ```text
   sudo ping -i 0.2 -w 300 10.0.0.57 | tail -3
   ```

   In a T1 maintenance window, repeat the traffic check from the T1 DUT:

   ```text
   sudo ping -i 0.2 -w 300 10.0.0.1 | tail -3
   ```

2. While traffic runs, collect resource samples:

   ```text
   free -m
   docker stats --no-stream
   df -h /
   show system-health summary
   ```

   Ping loss must be `0%`, apart from the first packet if one control-plane link is temporarily starting.

**Repeat 10 breakout cycles:**

Each cycle must restore the live parent state, switch to `1x800G[400G]`, and then recreate `4x200G[100G]`.

```text
for i in $(seq 1 10); do
  echo "=== Cycle $i $(date -u +%FT%T) ==="

  # T0: restore Ethernet48 under PortChannel101
  sudo config portchannel member del PortChannel101 <T0_CHILD1>
  sudo config interface breakout <T0_PORTCHANNEL_PARENT> '1x800G[400G]' -f -y
  sudo config interface startup Ethernet48
  sudo config portchannel member add PortChannel101 Ethernet48

  # T1: restore the live routed parent
  sudo config interface breakout <T1_ROUTED_PARENT> '1x800G[400G]' -f -y
  sudo config interface startup <T1_ROUTED_INTERFACE>

  sleep 30

  # T0: recreate the breakout and PortChannel member
  sudo config portchannel member del PortChannel101 Ethernet48
  sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
  sudo config interface startup <T0_CHILD1>
  sudo config interface startup <T0_CHILD2>
  sudo config interface startup <T0_CHILD3>
  sudo config interface startup <T0_CHILD4>
  sudo config portchannel member add PortChannel101 <T0_CHILD1>

  # T1: recreate the breakout and routed interface
  sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
  sudo config interface startup <T1_CHILD1>
  sudo config interface startup <T1_CHILD2>
  sudo config interface startup <T1_CHILD3>
  sudo config interface startup <T1_CHILD4>
  sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
  sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>

  sleep 30

  ping -c 5 10.0.0.57 | tail -2
  ping -c 5 10.0.0.1 | tail -2
  show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
  show interfaces breakout current-mode <T1_ROUTED_PARENT>
  show interfaces portchannel PortChannel101
  show ip bgp summary

  free -m | sed -n 2p
  df -h / | tail -1
  echo "Cycle $i complete"
done | tee /tmp/breakout_cycles.txt
```

If a cycle fails:
- Stop the loop.
- Record the cycle number and both breakout modes.
- Record `PortChannel101`, `<T1_ROUTED_INTERFACE>`, `show ip bgp summary`, disk, memory, and container state.
- Restore the live T0 and T1 state before continuing or retrying.

**Post-cycle resource check:**
1. Re-collect disk, memory, containers, and system health:

   ```text
   df -h / /var/log | tee /tmp/disk_after.txt
   free -m | tee /tmp/mem_after.txt
   docker stats --no-stream | tee /tmp/docker_after.txt
   sudo du -sh /var/log /var/core 2>/dev/null
   ls /var/core 2>/dev/null | wc -l
   sudo monit summary
   show system-health summary
   docker ps -a --format '{{.Names}} {{.Status}}'
   ```

2. Compare baseline and final values:

   ```text
   diff /tmp/disk_before.txt /tmp/disk_after.txt
   diff /tmp/mem_before.txt /tmp/mem_after.txt
   diff /tmp/docker_before.txt /tmp/docker_after.txt
   ```

3. Check OOM and restart events:

   ```text
   show logging | grep -iE "oom|out of memory|memory_checker|killed process"
   sudo dmesg | grep -iE "oom|out of memory"
   show logging | grep -iE "ERR|CRIT"
   ```

**Cleanup:**
1. Restore T0 live `Ethernet48`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

2. Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP and BGP configuration if required.

3. Perform final verification and remove temporary files:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   docker ps
   show system-health summary
   rm -f /tmp/disk_*.txt /tmp/mem_*.txt /tmp/docker_*.txt /tmp/breakout_cycles.txt
   ```

**Expected:**
- Continuous T0 and T1 ping traffic has `0%` loss apart from one allowed temporary first-packet loss during relink.
- Disk usage on `/` grows by less than `1%`.
- No new `/var/core` files are created.
- Free memory and container memory remain stable.
- No OOM, `memory_checker`, container restart, or critical system-health event appears.
- T0 `PortChannel101` remains operational and peer `10.0.0.57` remains `Established`.
- T1 returns to `64` established BGP neighbors after every cycle.
- Cleanup restores `Ethernet48`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes.

### Test Case # 46 - FIPS, password hardening and container hardening with live breakout traffic (T0 and T1)

**Test purpose:**
- Verify FIPS, password hardening, container hardening, and traffic forwarding during breakout operations.
- T0 uses live `PortChannel101` member `Ethernet48` and its physical parent.
- T1 uses the routed interface that carries live peer `10.0.0.1` and its physical parent.
- Keep all T0 live uplinks and all `64` T1 BGP sessions established throughout applicable checks.

**Test setup:**
- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Peer: `10.0.0.57`, AS `64600`.
  - Physical breakout parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
- T1 live values:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical breakout parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Existing `64` T1 BGP sessions.

**Before the test:**
1. Record live T0 and T1 topology:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

2. Record original modes and baseline security state:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   sudo sonic-installer get-fips
   show passw-hardening policies
   docker ps --format '{{.Names}}'
   ```

**Test steps:**

## Prepare live traffic state

1. Prepare T0 live PortChannel breakout:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Prepare T1 live routed breakout:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

3. Verify live T0 and T1 traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63

   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

4. Start continuous ping traffic while security checks run:

   ```text
   nohup ping -i 0.2 10.0.0.57 > /tmp/ping_security_t0.txt 2>&1 &
   nohup ping -i 0.2 10.0.0.1 > /tmp/ping_security_t1.txt 2>&1 &
   ```

## FIPS verification

1. Check FIPS state:

   ```text
   sudo sonic-installer get-fips
   grep -o "sonic_fips=1" /proc/cmdline
   sudo apt list --installed 2>/dev/null | grep -i fips
   show fips
   ```

2. Enable FIPS if the image supports runtime enablement:

   ```text
   sudo config fips enable
   ```

   Reboot if the image requires FIPS activation at boot. After reboot, verify:

   ```text
   sudo sonic-installer get-fips
   grep -o "sonic_fips=1" /proc/cmdline
   show fips
   ```

3. Verify approved and unapproved SSH ciphers:

   ```text
   ssh -Q cipher
   ssh -o Ciphers=aes128-cbc admin@<DUT_MGMT_IP>
   ssh -o Ciphers=aes256-ctr admin@<DUT_MGMT_IP>
   ```

   When FIPS is enabled, the unapproved cipher must be rejected and an approved cipher must work.

## Password hardening

1. Enable password policy:

   ```text
   sudo config passw-hardening policies state enabled
   sudo config passw-hardening policies len-min 8
   sudo config passw-hardening policies upper-class true
   sudo config passw-hardening policies lower-class true
   sudo config passw-hardening policies digits-class true
   sudo config passw-hardening policies special-class true
   show passw-hardening policies
   cat /etc/pam.d/common-password
   ```

2. Add a test user and test weak and strong passwords:

   ```text
   sudo useradd bk_user_test
   echo 'bk_user_test:abc' | sudo chpasswd
   echo "weak_password_rc=$?"
   echo 'bk_user_test:Str0ng#Passw0rd' | sudo chpasswd
   echo "strong_password_rc=$?"
   ```

   The weak password must be rejected. The compliant password must be accepted.

## Container hardening

1. List containers:

   ```text
   docker ps --format '{{.Names}}'
   ```

2. Inspect each hardened container except `pmon`, `syncd`, and `gbsyncd`:

   ```text
   docker inspect --format '{{.Name}} {{.HostConfig.Privileged}}' <container>
   docker exec <container> bash -c "mount | grep /etc/hosts"
   docker exec <container> bash -c "ls <device>"
   ```

   Normal hardened containers must have `HostConfig.Privileged=false` and must not expose host devices or host partitions.

## Verify breakout traffic during hardening

1. Confirm interface and breakout state:

   ```text
   show interfaces status
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces portchannel PortChannel101
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ```

2. Check both traffic streams:

   ```text
   pkill -SIGINT ping
   tail -3 /tmp/ping_security_t0.txt
   tail -3 /tmp/ping_security_t1.txt
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

   The live uplinks and all `64` T1 BGP sessions must remain healthy.

**Cleanup:**
1. Restore password policy and remove the test user:

   ```text
   sudo config passw-hardening policies state disabled
   sudo userdel -r bk_user_test
   ```

2. Stop security traffic and remove temporary files:

   ```text
   pkill -SIGINT ping
   rm -f /tmp/ping_security_t0.txt /tmp/ping_security_t1.txt
   ```

3. Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

4. Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP and BGP configuration if the recreated interface replaced it.

5. Save and verify:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel PortChannel101
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

**Expected:**
- FIPS mode is reported consistently by the boot configuration and SONiC commands.
- An unapproved cipher is rejected and an approved cipher works when FIPS is enabled.
- Weak passwords are rejected and compliant passwords are accepted.
- Password policy settings remain visible in SONiC and PAM.
- Hardened containers are not privileged and do not expose host devices or host partitions.
- T0 `PortChannel101` remains operational and live uplink peers remain `Established`.
- T1 retains all `64` established BGP sessions.
- Security configuration checks do not interrupt breakout traffic or system health.
- Cleanup restores `Ethernet48`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes.

### Test Case # 47 - SSH, SCP, HTTP and DNS with a filter ACL on a live breakout child (T0 and T1)

**Test purpose:**
- Verify that an ingress filter ACL blocks only TCP port `22` from a second source while SSH, SCP, HTTP, and DNS from the permitted source continue to work.
- T0 applies breakout to the physical parent of live `Ethernet48`, which is a member of `PortChannel101`.
- T1 applies breakout to the physical parent of `<T1_ROUTED_INTERFACE>`, the live routed interface that carries peer `10.0.0.1`.
- Keep the live T0 uplinks and all `64` T1 BGP sessions unchanged.

**Test setup:**
- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live PortChannel member: `Ethernet48`.
  - Live peer: `10.0.0.57`, AS `64600`.
  - Physical breakout parent: `<T0_PORTCHANNEL_PARENT>` (the parent of `Ethernet48`).
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.
  - Breakout children: `<T0_CHILD1>` through `<T0_CHILD4>`.
  - ACL binding: `PortChannel101`.
  - Permitted source: `<SRC1>` = `10.0.0.57`.
  - Filtered source: `<SRC2>` = `10.10.10.2/32` on the T0 peer loopback.
- T1 live values:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical breakout parent: `<T1_ROUTED_PARENT>` (the parent of `<T1_ROUTED_INTERFACE>`).
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - Breakout children: `<T1_CHILD1>` through `<T1_CHILD4>`.
  - ACL binding: `<T1_ROUTED_INTERFACE>`.
  - Permitted source: `<SRC1>` = `10.0.0.1`.
  - Filtered source: `<SRC2>` = `10.10.10.2/32` on the T1 peer loopback.
  - All `64` T1 BGP sessions must remain `Established`.
- `<DUT_IP>` is the DUT management IP or another reachable management address used for SSH and SCP.
- `<SERVER_IP>` is a reachable HTTP server. `<DNS_SERVER>` is a reachable DNS server, and `<NAME>` is a name it resolves.

**Before the test:**
1. Record the live topology and original breakout modes:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1

   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

   Confirm that `Ethernet48` is in `PortChannel101`, that `<T1_ROUTED_INTERFACE>` carries peer `10.0.0.1`, and that all `64` T1 sessions are `Established`.

2. Save the live IP configuration so it can be restored exactly:

   ```text
   show ip interface <T1_ROUTED_INTERFACE>
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   show runningconfiguration all | grep -E "PortChannel101|Ethernet48|10.0.0.1"
   ```

**Test steps:**

## 1. Create the live T0 breakout state

1. Remove only live member `Ethernet48` from `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   ```

2. Break out `<T0_PORTCHANNEL_PARENT>` and start all recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Attach one recreated child to the live PortChannel and configure the matching fanout:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

4. Verify T0 breakout and live traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must remain `LACP(A)(Up)`, and all live T0 uplinks must remain `Established`.

## 2. Create the live T1 breakout state

1. Break out `<T1_ROUTED_PARENT>` and start all recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Reapply the original IP configuration of `<T1_ROUTED_INTERFACE>` to the recreated routed child selected for peer `10.0.0.1`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Use the address recorded in the Before-test section; do not create a synthetic IP or route.

3. Verify T1 breakout and all live sessions:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 BGP sessions must remain `Established`.

## 3. Prepare the two traffic sources

Run the applicable T0 or T1 setup only.

### T0 source setup

On the T0 peer `10.0.0.57` or Linux host reachable through it:

```text
# /tmp/filter_acl_table.json
{"ACL_TABLE": {"BK_FILTER": {"policy_desc": "BK_FILTER", "type": "L3", "stage": "ingress", "ports": ["<ACL_PORT>"]}}}

# /tmp/filter_acl_rules.json
{"ACL_RULE": {
  "BK_FILTER|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP",    "IP_PROTOCOL": "6", "L4_DST_PORT": "22", "SRC_IP": "<SRC2>/32"},
  "BK_FILTER|RULE_2": {"PRIORITY": "1000", "PACKET_ACTION": "FORWARD", "ETHER_TYPE": "2048"}}}
```

**Expected:** Step 4 (no filter): for both sources SSH returns `rc=0`, SCP completes at 100% with the same `md5sum` on the DUT, HTTP returns `200` and DNS returns the answer. Step 6 (filter active): `<SRC1>` still passes all four flows; `<SRC2>` is blocked for SSH and SCP (connection timeout, `RULE_1` counter increases) while its HTTP and DNS flows still work. Step 7: after removing the filter `<SRC2>` can use SSH and SCP again. The breakout child stays `up/up` and the ping to the peer works during the test. After cleanup the mode is `1x800G[400G]`.

### Test Case # 46 - MAC learning, aging, move, flush and MAC metadata on breakout child (T0 and T1)

**Test purpose:**
- Verify DUT and breakout-child MAC/MTU metadata.
- Verify FDB learning, aging, MAC move, per-port flush, VLAN flush, and stale-entry removal.
- T0 uses live `PortChannel101` and live `Vlan1000` where available.
- T1 uses the live routed interface for peer `10.0.0.1` and an isolated test VLAN for L2 checks.
- Keep all T0 live uplinks and all `64` T1 BGP sessions active.

**Test setup:**
- T0:
  - Live PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Live peer: `10.0.0.57`, AS `64600`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>` through `<T0_CHILD4>`.
  - T0 VLAN: `Vlan1000`, gateway `192.168.0.1/21`, peer `192.168.0.2/21`.
- T1:
  - Live routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`, AS `65200`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>` through `<T1_CHILD4>`.
  - Isolated test VLAN: `Vlan200`.

### A. Before the test

1. Record live topology and session state:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

   Confirm:
   - `Ethernet48` is a member of `PortChannel101`.
   - `<T1_ROUTED_INTERFACE>` carries peer `10.0.0.1`.
   - All `64` T1 BGP sessions are `Established`.

2. Record MAC and MTU metadata:

   ```text
   redis-cli -n 4 HGET "DEVICE_METADATA|localhost" mac
   ip link show <T0_PORTCHANNEL_PARENT> | grep -E "ether|mtu"
   ip link show <T1_ROUTED_PARENT> | grep -E "ether|mtu"
   redis-cli -n 4 HGET "PORT|<T0_PORTCHANNEL_PARENT>" mtu
   redis-cli -n 4 HGET "PORT|<T1_ROUTED_PARENT>" mtu
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Record the DUT MAC, parent MTU, original breakout modes, and platform MTU.

### B. Create live breakout state

#### B1. T0 live PortChannel

1. Remove live member `Ethernet48`:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   ```

2. Break out `<T0_PORTCHANNEL_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Add `<T0_CHILD1>` back to `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

4. Verify live T0 traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel PortChannel101
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

#### B2. T1 live routed interface

1. Break out `<T1_ROUTED_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Reapply the original routed IP configuration:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

3. Verify T1 traffic and BGP:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

### C. MAC and MTU metadata

Verify child MAC and MTU values:

```text
DUT_MAC=$(redis-cli -n 4 HGET "DEVICE_METADATA|localhost" mac)
echo "DUT_MAC=$DUT_MAC"

for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
  echo "== $p"
  ip link show $p | grep -E "ether|mtu"
  redis-cli -n 4 HMGET "PORT|$p" mtu speed alias index
 done
```

The DUT MAC must be valid. Child ports should show the DUT MAC format and the platform MTU, commonly `9100`.

### D. T0 FDB learning and MAC move

Run this section only if `Vlan1000` is available on the DUT.

1. Add `<T0_CHILD2>` and `<T0_CHILD3>` to `Vlan1000`:

   ```text
   sudo config vlan member add -u 1000 <T0_CHILD2>
   sudo config vlan member add -u 1000 <T0_CHILD3>
   ```

   Configure the matching peer/fanout ports as untagged VLAN `1000` members.

2. Verify the VLAN setup:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|<T0_CHILD2>"
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|<T0_CHILD3>"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

3. Clear and confirm the FDB:

   ```text
   sonic-clear fdb all
   show mac
   show mac | grep "00:11:22:33:44"
   ```

   The test MAC range must not be present before learning.

4. Send 10 test frames from the peer port of `<T0_CHILD2>`:

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(src='00:11:22:33:44:%02x'%i, dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:%02x'%i, psrc='192.168.100.%d'%(100+i), pdst='192.168.0.1'), iface='<T0_PEER_IF2>', verbose=0) for i in range(1,11)]"
   ```

5. Verify learning:

   ```text
   show mac | grep "00:11:22:33:44"
   show mac | grep -c "00:11:22:33:44"
   redis-cli -n 6 KEYS "FDB_TABLE|Vlan1000:*"
   redis-cli -n 6 HGETALL "FDB_TABLE|Vlan1000:00:11:22:33:44:01"
   ```

   Ten entries must be learned on `<T0_CHILD2>` in VLAN `1000`.

6. Move MAC `00:11:22:33:44:01` to `<T0_CHILD3>`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(src='00:11:22:33:44:01', dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:01', psrc='192.168.100.101', pdst='192.168.0.1'), iface='<T0_PEER_IF3>', verbose=0)"
   ```

7. Verify the move:

   ```text
   show mac | grep "00:11:22:33:44:01"
   show mac | grep -c "00:11:22:33:44"
   redis-cli -n 6 HGETALL "FDB_TABLE|Vlan1000:00:11:22:33:44:01"
   ```

   The moved MAC must point to `<T0_CHILD3>` and the total must remain `10`.

### E. FDB aging and flush

1. Set a short aging time:

   ```text
   sudo config mac aging_time 60
   show mac aging-time
   ```

2. Wait 70–130 seconds and verify aging:

   ```text
   show mac | grep "00:11:22:33:44"
   ```

   The test MAC entries should be removed.

3. Restore the default aging time:

   ```text
   sudo config mac aging_time 600
   show mac aging-time
   ```

4. Relearn the 10 test MACs:

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(src='00:11:22:33:44:%02x'%i, dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:%02x'%i, psrc='192.168.100.%d'%(100+i), pdst='192.168.0.1'), iface='<T0_PEER_IF2>', verbose=0) for i in range(1,11)]"
   ```

5. Flush entries of `<T0_CHILD2>`:

   ```text
   sonic-clear fdb port <T0_CHILD2>
   show mac | grep "00:11:22:33:44"
   ```

6. Flush all FDB entries in `Vlan1000`:

   ```text
   sonic-clear fdb vlan Vlan1000
   show mac
   redis-cli -n 6 KEYS "FDB_TABLE|Vlan1000:*"
   ```

### F. Stale FDB checks after breakout mode change

1. Relearn test MACs again.
2. Change T0 parent to `2x400G[200G]`:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '2x400G[200G]' -f -y
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

3. Check STATE_DB, ASIC_DB, and logs:

   ```text
   show mac
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:*" | wc -l
   show logging | grep -iE "fdb|mac" | tail -20
   ```

   No FDB entry may refer to removed T0 children or removed PortChannel members.

4. Restore T0 to `4x200G[100G]`:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

### G. T1 routed and isolated-VLAN variant

Use this section instead of T0 FDB steps if the T1-only variant is required.

1. Verify routed neighbor state:

   ```text
   show mac
   show arp
   show ndp
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   ```

   The routed peer should appear in ARP/NDP, not in FDB.

2. Create isolated VLAN `200`:

   ```text
   sudo config vlan add 200
   sudo config vlan member add -u 200 <T1_CHILD2>
   ```

   Configure the matching peer/fanout port as an untagged VLAN `200` member.

3. Send 10 test MAC frames:

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(src='00:11:22:33:44:%02x'%i, dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:%02x'%i, psrc='192.168.200.%d'%(100+i), pdst='192.168.200.1'), iface='<T1_PEER_IF2>', verbose=0) for i in range(1,11)]"
   ```

4. Verify isolation:

   ```text
   show mac
   redis-cli -n 6 KEYS "FDB_TABLE|Vlan200:*"
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   show arp
   ```

   Ten test MACs must appear on `<T1_CHILD2>` in VLAN `200`; the routed peer must remain in ARP/NDP.

5. Change T1 parent mode:

   ```text
   sudo config vlan member del 200 <T1_CHILD2>
   sudo config interface breakout <T1_ROUTED_PARENT> '2x400G[200G]' -f -y
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

6. Verify stale cleanup:

   ```text
   show mac
   show arp
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   ```

   No entry may refer to removed `<T1_CHILD2>`.

7. Restore T1 `4x200G[100G]`:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   ```

### H. Cleanup

1. Restore MAC aging:

   ```text
   sudo config mac aging_time 600
   show mac aging-time
   ```

2. Remove temporary VLAN membership:

   ```text
   sudo config vlan member del 1000 <T0_CHILD2>
   sudo config vlan member del 1000 <T0_CHILD3>
   sudo config vlan del 200
   ```

   Remove `Vlan200` only if this test created it.

3. Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

4. Restore T1 routed state:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply original T1 IP/IPv6/BGP configuration if required.

5. Save and verify:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel PortChannel101
   show ip bgp summary
   show mac
   redis-cli -n 4 HGET "DEVICE_METADATA|localhost" mac
   redis-cli -n 4 HGET "PORT|<T0_PORTCHANNEL_PARENT>" mtu
   redis-cli -n 4 HGET "PORT|<T1_ROUTED_PARENT>" mtu
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

**Expected:**
- The DUT and breakout-child MAC/MTU metadata is valid.
- T0 learns 10 MACs, moves one MAC between children, ages entries, and removes entries by port/VLAN flush.
- No stale FDB or ASIC FDB entry refers to removed children.
- T1 routed interfaces use ARP/NDP, not test FDB entries.
- T1 VLAN `200` entries are isolated to the recreated VLAN child and removed after mode change.
- T0 `PortChannel101` is restored with `Ethernet48`.
- All `64` T1 BGP sessions remain `Established`.
- The physical and fanout parent modes are restored to their original values.

### Test Case # 47 - Reload, reboot, upgrade, container restart and factory reset with breakout child (T0 and T1)

**Test purpose:**
- Verify that breakout configuration and live L3 state survive reload, reboot, image upgrade, and container restart.
- Verify the behavior of each supported factory-reset mode.
- Verify that configuration can be restored after factory reset.
- T0 uses live `PortChannel101` and member `Ethernet48`.
- T1 uses the live routed interface carrying peer `10.0.0.1`.
- Preserve all live T0 uplinks and all `64` T1 BGP sessions.

**Safety notice:**
- Steps for image upgrade and factory reset are disruptive.
- Run them in a maintenance window.
- Keep serial-console or KVM access available.
- Run state checks from the sonic-mgmt controller.
- Because `/tmp` is lost after reboot and `/home` may be removed by factory reset, keep baseline files on the controller.

**Test setup:**
- T0:
  - Live PortChannel: `PortChannel101`.
  - Live member: `Ethernet48`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Live peer: `10.0.0.57`, AS `64600`.
- T1:
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Live reference peer: `10.0.0.1`, AS `65200`.
  - All `64` T1 BGP sessions must remain `Established`.

**Before the test:**

1. Record live T0 and T1 topology:

   ```text
   show interfaces portchannel PortChannel101
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface <T1_ROUTED_INTERFACE>
   show ipv6 interface <T1_ROUTED_INTERFACE>
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1

   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm that `<T0_PORTCHANNEL_PARENT>` is the parent of `Ethernet48` and `<T1_ROUTED_PARENT>` is the parent of `<T1_ROUTED_INTERFACE>`.

2. Prepare live T0 breakout:

   ```text
   sudo config portchannel member del PortChannel101 Ethernet48
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

3. Prepare live T1 breakout:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

4. Verify live traffic before saving the baseline:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces portchannel PortChannel101
   show ip interface <T1_ROUTED_INTERFACE>
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

### C. Save baseline state

Run these commands from the DUT:

```text
sudo config save -y
grep -c "BREAKOUT_CFG" /etc/sonic/config_db.json
show version
sonic-installer list
show interfaces breakout current-mode
show ip bgp summary
```

Run this command from the sonic-mgmt controller. It records the state after each test step:

```text
ssh admin@<DUT_MGMT_IP> 'show interfaces breakout current-mode; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"; show interfaces status | grep -E "<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>|<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>"; show interfaces portchannel; show ip interfaces; show ip bgp summary | grep -E "Established|Active|Idle|Connect"; ping -c 5 10.0.0.57 | grep -o "[0-9]*% packet loss"; ping -c 5 10.0.0.1 | grep -o "[0-9]*% packet loss"' > state_before.txt

scp admin@<DUT_MGMT_IP>:/etc/sonic/config_db.json ./config_db_before.json
```

Keep `state_before.txt` and `config_db_before.json` on the controller.

To compare later steps, use:

```text
ssh admin@<DUT_MGMT_IP> 'show interfaces breakout current-mode; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"; show interfaces status | grep -E "<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>|<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>"; show interfaces portchannel; show ip interfaces; show ip bgp summary | grep -E "Established|Active|Idle|Connect"; ping -c 5 10.0.0.57 | grep -o "[0-9]*% packet loss"; ping -c 5 10.0.0.1 | grep -o "[0-9]*% packet loss"' > state_<STEP>.txt

diff state_before.txt state_<STEP>.txt
```

Differences in BGP uptime or counters are acceptable. Breakout mode, child ports, PortChannel, routed IP, peer state, and packet loss must match.

### D. Non-disruptive state-preservation checks

#### D1. Config reload

Run:

```text
sudo config reload -y
```

Wait for containers and system health:

```text
 docker ps
 show system-health summary
```

Set `STEP=reload`, run the controller state command, and compare:

```text
diff state_before.txt state_reload.txt
```

Expected:
- Live breakout modes remain `4x200G[100G]`.
- Live PortChannel and routed configuration return.
- T0 uplinks remain established.
- All `64` T1 BGP sessions return to `Established`.

#### D2. Cold reboot

Run:

```text
sudo reboot
```

Wait for SSH to return, then verify:

```text
docker ps
show system-health summary
show interfaces breakout current-mode
show interfaces portchannel PortChannel101
show ip bgp summary
ping -c 5 10.0.0.57
ping -c 5 10.0.0.1
```

Set `STEP=reboot`, capture the controller state, and compare:

```text
diff state_before.txt state_reboot.txt
```

#### D3. Container restart

Use a container that is safe to restart, such as `lldp` or `snmp`. Do not restart `swss` or `syncd` in this step unless the test explicitly requires them.

Check available containers:

```text
docker images
docker ps
```

Pull a newer image only if an upgrade is part of the maintenance window:

```text
sudo docker pull <REGISTRY>/<IMAGE>:<TAG>
```

Restart the selected container:

```text
sudo systemctl restart lldp
```

Verify:

```text
docker ps
docker exec lldp supervisorctl status
show interfaces breakout current-mode
show interfaces portchannel PortChannel101
show ip bgp summary
ping -c 5 10.0.0.57
ping -c 5 10.0.0.1
```

Set `STEP=container`, capture the controller state, and compare:

```text
diff state_before.txt state_container.txt
```

### E. Image upgrade test

Record the original and target images:

```text
show version
sonic-installer list
```

Install a compatible image that supports dynamic breakout:

```text
sudo sonic-installer install -y <IMAGE_URL_OR_PATH>
sonic-installer list
```

Reboot into the new image:

```text
sudo reboot
```

After SSH returns, verify:

```text
show version
show interfaces breakout current-mode
show interfaces portchannel PortChannel101
show ip interface <T1_ROUTED_INTERFACE>
show ip bgp summary
ping -c 5 10.0.0.57
ping -c 5 10.0.0.59
ping -c 5 10.0.0.61
ping -c 5 10.0.0.63
ping -c 5 10.0.0.1
show logging | grep -i db_migrator | tail -20
```

Set `STEP=upgrade`, capture the controller state, and compare:

```text
diff state_before.txt state_upgrade.txt
```

The upgraded image must preserve:
- `4x200G[100G]` breakout modes.
- Live `PortChannel101` membership and traffic.
- `<T1_ROUTED_INTERFACE>` IP and route.
- All T1 BGP sessions.

### F. Factory reset tests

Factory reset is disruptive. Run each flavor separately and restore the DUT between runs.

#### F1. Run one flavor

Run only the selected flavor:

```text
sudo reset-factory keep-all-config
```

or:

```text
sudo reset-factory only-config
```

or:

```text
sudo reset-factory keep-basic
```

or:

```text
sudo reset-factory
```

After the DUT returns, use the console if SSH is unavailable.

#### F2. Inspect factory-reset state

```text
show interfaces breakout current-mode
redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"
redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"
show interfaces status | grep -E "Ethernet(0|2|4|6)"
show vlan brief
show interfaces portchannel
show ip interfaces
ls /etc/sonic
docker ps
```

Interpretation by flavor:
- `keep-all-config`: DUT configuration is preserved; breakout and L3 state should return.
- `only-config`: configuration is reset; logs and files remain.
- `keep-basic`: basic configuration remains; logs and files are deleted.
- Default `reset-factory`: all test configuration, logs, and files are deleted as defined by the image.

#### F3. Restore configuration after a reset

Recover management access:

```text
config load_minigraph -y
```

Upload the saved configuration from the controller:

```text
scp ./config_db_before.json admin@<DUT_MGMT_IP>:/tmp/config_db_before.json
```

On the DUT:

```text
sudo cp /tmp/config_db_before.json /etc/sonic/config_db.json
sudo config reload -y
```

Verify:

```text
show interfaces breakout current-mode
show interfaces status
show interfaces portchannel
show ip interface
show ip bgp summary
ping -c 5 10.0.0.57
ping -c 5 10.0.0.1
```

If configuration cannot be restored from `config_db.json`, recreate it manually:

```text
sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
sudo config interface startup <T0_CHILD1>
sudo config interface startup <T0_CHILD2>
sudo config interface startup <T0_CHILD3>
sudo config interface startup <T0_CHILD4>

sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
sudo config interface startup <T1_CHILD1>
sudo config interface startup <T1_CHILD2>
sudo config interface startup <T1_CHILD3>
sudo config interface startup <T1_CHILD4>
```

Then reapply the T0 and T1 variant configuration and verify again.

Set `STEP=restored`, capture state, and compare:

```text
diff state_before.txt state_restored.txt
```

### G. Restore original software image

If the DUT was upgraded, return to the original image:

```text
sonic-installer list
sudo sonic-installer set-default <ORIGINAL_IMAGE>
sudo reboot
```

Verify after reboot:

```text
show version
show interfaces breakout current-mode
show interfaces portchannel
show ip bgp summary
```

### H. Final cleanup

1. Remove T1 test neighbor if one was created:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"
   ```

   Run this only if the T1 test neighbor was not part of the live `64` BGP sessions.

2. Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup Ethernet48
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

3. Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP/IPv6/BGP configuration if required.

4. Save and verify:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel PortChannel101
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

5. Remove controller state files:

   ```text
   rm -f state_*.txt config_db_before.json
   ```

**Expected:**
- Reload, reboot, container restart, and image upgrade preserve breakout modes and live L3 configuration.
- T0 `PortChannel101` remains operational and T0 live uplinks remain established.
- T1 routed state remains operational and all `64` BGP sessions remain established.
- `keep-all-config` preserves breakout and test configuration.
- A factory reset with configuration removal returns the DUT to its default breakout mode and removes test VLAN/PortChannel/IP/BGP entries.
- Configuration restoration recreates `4x200G[100G]` breakout state and live traffic successfully.
- Final cleanup restores `Ethernet48`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes.

### Test Case # 48 - VLAN sub-interface on breakout child, L3 forwarding and L2 isolation (T0 and T1)

**Purpose:** Verify that a VLAN sub-interface can be created on a breakout child, carries tagged IPv4/IPv6 traffic, does not leak traffic to an L2 sibling, inherits MTU, blocks changes while the sub-interface exists, and is removed safely before breakout restoration.

**Test setup:**
- DUT breakout test mode: `4x200G[100G]`.
- DUT final restoration mode: `1x800G[400G]`.
- Sub-interface: `<SUB>` = `<PARENT_CHILD>.10` with VLAN ID `10`.
- DUT IPv4/IPv6: `10.10.10.1/24`, `2001:db8:10::1/64`.
- Peer IPv4/IPv6: `10.10.10.2/24`, `2001:db8:10::2/64`.
- Sibling routed child: `<SIBLING_CHILD>` = `<T0_CHILD2>` or `<T1_CHILD2>`.
- Peer sibling address: `172.16.4.0/31`; DUT sibling address: `172.16.4.1/31`.
- `<PEER_IF>` is the peer interface connected to `<PARENT_CHILD>`.
- `<PEER_IF4>` is the peer interface connected to `<SIBLING_CHILD>`.
- On Linux peers, VLAN sub-interface commands use `<PEER_IF>.10`.
- Do not place a breakout child that has a sub-interface directly under `PortChannel101` or under a VLAN member set.

#### 1. Record the live baseline
1. On the DUT, record the live topology and current mode:

   ```bash
   show interfaces breakout current-mode
   show interfaces status
   show ip interface brief
   show ipv6 interface brief
   show vlan brief
   show interfaces portchannel
   show ip bgp summary
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   ```

2. Confirm the live T0 state:
   - `PortChannel101` exists and is `Up`.
   - `Ethernet48` is a live member of `PortChannel101`.
   - The live T0 peer addresses `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, and `10.0.0.63` are reachable where applicable.
   - Peer `10.0.0.57` uses AS `64600`; the DUT uses AS `65100`.

3. Confirm the live T1 state:
   - `<T1_ROUTED_INTERFACE>` is routed and has its live peer configuration.
   - `10.0.0.1` is reachable and belongs to AS `65200`.
   - `show ip bgp summary` shows all `64` expected sessions, and none is administratively disabled.

#### 2. Prepare the live T0 topology
1. T0 VLAN variant:
   - Select `<T0_PORTCHANNEL_PARENT>` and `<T0_FANOUT_PARENT>` from the live T0 topology.
   - Temporarily remove only the live dependencies required for breakout:

     ```bash
     sudo config portchannel member del PortChannel101 Ethernet48
     sudo config interface breakout <T0_PORTCHANNEL_PARENT> '4x200G[100G]' -f -y
     sudo config interface startup <T0_CHILD1>
     sudo config interface startup <T0_CHILD2>
     sudo config interface startup <T0_CHILD3>
     sudo config interface startup <T0_CHILD4>
     sudo config interface breakout <T0_FANOUT_PARENT> '4x200G[100G]' -f -y
     ```

   - Set `<PARENT_CHILD>` = `<T0_CHILD1>`.
   - Set `<SIBLING_CHILD>` = `<T0_CHILD2>`.
   - Leave `Ethernet48` out of `PortChannel101` until cleanup unless the live topology requires it as a recreated member.
   - Ensure `<PARENT_CHILD>` is not in `PortChannel101` or in a VLAN member set.

2. T0 PortChannel variant:
   - Break out `<T0_PORTCHANNEL_PARENT>` and recreate the children.
   - Keep `Ethernet48` removed from `PortChannel101` before changing breakout.
   - Set `<PARENT_CHILD>` = one recreated child that is dedicated to the sub-interface test, for example `<T0_CHILD1>`.
   - Set `<SIBLING_CHILD>` = another recreated child, for example `<T0_CHILD2>`.
   - Re-add `Ethernet48` to `PortChannel101` only after the live parent/children are recreated, if `Ethernet48` is a recreated child and the topology permits it:

     ```bash
     sudo config portchannel member add PortChannel101 Ethernet48
     show interfaces portchannel
     ```

   - Do not use `PortChannel101` itself as `<SUB>`.
   - Do not put `<PARENT_CHILD>` in `PortChannel101` while testing its `.10` sub-interface.

#### 3. Prepare the live T1 topology
1. If testing T1, break out `<T1_ROUTED_PARENT>` and configure the fanout:

   ```bash
   sudo config interface breakout <T1_ROUTED_PARENT> '4x200G[100G]' -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> '4x200G[100G]' -f -y
   ```

2. Set `<PARENT_CHILD>` = `<T1_CHILD1>` and `<SIBLING_CHILD>` = `<T1_CHILD2>`.
3. Preserve `<T1_ROUTED_INTERFACE>` and all live T1 routed/BGP configuration.
4. Confirm that all `64` T1 BGP sessions remain present and that the live sessions are `Established` before proceeding:

   ```bash
   show ip bgp summary
   show ip bgp neighbors
   ```

#### 4. Verify breakout and prepare the sibling link
1. Verify the breakout state:

   ```bash
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status
   ```

   Use `<T1_ROUTED_PARENT>` instead when running the T1 variant.

2. Configure the sibling routed child on the DUT and peer:

   ```bash
   sudo config interface startup <SIBLING_CHILD>
   sudo config interface ip add <SIBLING_CHILD> 172.16.4.1/31
   ping -c 5 172.16.4.0
   ```

   On the peer, configure `<PEER_IF4>` with `172.16.4.0/31` and verify `172.16.4.1`.

3. Start a sibling reachability monitor:

   ```bash
   nohup ping -i 0.2 172.16.4.0 > /tmp/ping_sibling.txt 2>&1 &
   ```

#### 5. Create the VLAN sub-interface
1. Set the DUT sub-interface name:

   ```bash
   SUB=<PARENT_CHILD>.10
   ```

2. Remove only test-incompatible dependencies from `<PARENT_CHILD>`:

   ```bash
   sudo config interface startup <PARENT_CHILD>
   sudo config subinterface add <PARENT_CHILD>.10 10
   sudo config interface ip add <PARENT_CHILD>.10 10.10.10.1/24
   sudo config interface ip add <PARENT_CHILD>.10 2001:db8:10::1/64
   ```

   Do not use `PortChannel101`, `Vlan100`, or `<T1_ROUTED_INTERFACE>` as `<SUB>` for this case.

3. Create the matching peer sub-interface:

   ```bash
   sudo ip link add link <PEER_IF> name <PEER_IF>.10 type vlan id 10
   sudo ip addr replace 10.10.10.2/24 dev <PEER_IF>.10
   sudo ip -6 addr replace 2001:db8:10::2/64 dev <PEER_IF>.10
   sudo ip link set <PEER_IF>.10 up
   ```

4. Verify the sub-interface:

   ```bash
   show subinterfaces status
   ip link show <PARENT_CHILD>.10
   show ip interfaces
   redis-cli -n 4 HGETALL "VLAN_SUB_INTERFACE|<PARENT_CHILD>.10"
   ```

#### 6. Verify tagged L3 forwarding
1. Run IPv4 and IPv6 reachability tests:

   ```bash
   ping -c 5 10.10.10.2
   ping6 -c 5 2001:db8:10::2
   ping -c 5 -s 1400 10.10.10.2
   ```

2. Capture an ICMP frame on the peer physical interface:

   ```bash
   sudo tcpdump -nn -e -i <PEER_IF> -c 5 'vlan 10 and icmp'
   ```

   Confirm that the frame carries VLAN tag `10`.

3. Verify counters and preserve live state:

   ```bash
   show interfaces counters -i <PARENT_CHILD>
   show interfaces counters -i <SIBLING_CHILD>
   show ip bgp summary
   show interfaces portchannel
   ```

#### 7. Verify untagged and L2 isolation
1. Untagged test: remove or bypass the peer `.10` interface and send ARP to `10.10.10.1`:

   ```bash
   sudo arping -I <PEER_IF> -c 3 10.10.10.1
   ```

   The DUT must not reply to the untagged request.

2. Restore `<PEER_IF>.10`, send a tagged broadcast/ARP, and capture on the sibling peer:

   ```bash
   sudo tcpdump -nn -e -i <PEER_IF4> -c 5 -w /tmp/sibling.pcap 'vlan 10'
   sudo arping -I <PEER_IF>.10 -c 5 10.10.10.200
   ```

   Confirm that no VLAN 10 frame appears on `<PEER_IF4>` and that `<SIBLING_CHILD>` does not receive VLAN 10 traffic:

   ```bash
   tcpdump -nn -e -r /tmp/sibling.pcap 'vlan 10'
   portstat -i <SIBLING_CHILD>
   ```

#### 8. Verify admin state and MTU
1. Shut down the sub-interface:

   ```bash
   sudo config interface shutdown <PARENT_CHILD>.10
   show subinterfaces status
   ping -c 3 10.10.10.2
   ping -c 3 172.16.4.0
   ```

   The sub-interface reachability must fail, while the sibling link remains reachable.

2. Start the sub-interface:

   ```bash
   sudo config interface startup <PARENT_CHILD>.10
   sleep 10
   ping -c 5 10.10.10.2
   ping -c 3 172.16.4.0
   ```

3. Compare the sub-interface and parent MTU:

   ```bash
   ip link show <PARENT_CHILD>.10 | grep mtu
   ip link show <PARENT_CHILD> | grep mtu
   ```

   Both MTU values must match, for example `9100`.

#### 9. Verify breakout dependency while the sub-interface exists
1. Attempt to change the breakout parent to `2x400G[200G]` without force:

   ```bash
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '2x400G[200G]' -y
   echo $?
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   ```

   Use `<T1_ROUTED_PARENT>` for the T1 variant.

2. Record the result:
   - Preferred result: the command is rejected and the sub-interface remains in ConfigDB and in the kernel.
   - Image-dependent result: the command succeeds only after removing the sub-interface.
   - In no case may the sub-interface remain attached to a removed child port as a stale entry.

#### 10. Remove the sub-interface before mode change
1. Remove the DUT sub-interface addresses and sub-interface:

   ```bash
   sudo config interface ip remove <PARENT_CHILD>.10 10.10.10.1/24
   sudo config interface ip remove <PARENT_CHILD>.10 2001:db8:10::1/64
   sudo config subinterface del <PARENT_CHILD>.10
   ```

2. If `config subinterface del` is unavailable, remove the ConfigDB entry directly:

   ```bash
   redis-cli -n 4 DEL "VLAN_SUB_INTERFACE|<PARENT_CHILD>.10"
   ```

3. Remove the peer sub-interface:

   ```bash
   sudo ip link del <PEER_IF>.10
   ```

4. Verify that the sub-interface is gone:

   ```bash
   show subinterfaces status
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   ip link show <PARENT_CHILD>.10
   ```

5. Change the breakout mode only after cleanup:

   ```bash
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '2x400G[200G]' -f -y
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status
   ```

   Use `<T1_ROUTED_PARENT>` for the T1 variant.

#### 11. Cleanup and restore live topology
1. Stop the sibling ping monitor and inspect loss:

   ```bash
   pkill -SIGINT ping
   tail -3 /tmp/ping_sibling.txt
   ```

2. Remove the temporary sibling routed link:

   ```bash
   sudo config interface ip remove <SIBLING_CHILD> 172.16.4.1/31
   ```

   Remove `172.16.4.0/31` from `<PEER_IF4>`.

3. Restore T0 live state:

   ```bash
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '1x800G[400G]' -f -y
   sudo config interface breakout <T0_FANOUT_PARENT> '1x800G[400G]' -f -y
   sudo config portchannel member add PortChannel101 Ethernet48
   sudo config interface startup Ethernet48
   sudo config save -y
   ```

4. Restore T1 live state:

   ```bash
   sudo config interface breakout <T1_ROUTED_PARENT> '1x800G[400G]' -f -y
   sudo config interface breakout <T1_FANOUT_PARENT> '1x800G[400G]' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config save -y
   ```

5. Final live-state checks:

   ```bash
   show interfaces breakout current-mode
   show interfaces status
   show vlan brief
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   rm -f /tmp/ping_sibling.txt /tmp/sibling.pcap
   ```

**Expected:**
- `<PARENT_CHILD>.10` is `up/up` with VLAN `10` and exists in ConfigDB.
- IPv4, IPv6, and 1400-byte pings have zero loss.
- Peer captures show frames carrying VLAN tag `10`.
- Untagged ARP receives no reply.
- Tagged traffic does not appear on `<SIBLING_CHILD>` or `<PEER_IF4>`.
- Shutting down `<PARENT_CHILD>.10` stops sub-interface ping but does not stop the sibling ping.
- Starting `<PARENT_CHILD>.10` restores forwarding; sub-interface MTU equals the breakout-child MTU.
- A breakout mode change is rejected while the sub-interface exists or leaves no stale sub-interface entry.
- Removing the sub-interface before the mode change allows breakout configuration to succeed.
- T0 `PortChannel101` and live Ethernet48 membership are restored; live T0 peers remain reachable.
- T1 `<T1_ROUTED_INTERFACE>` remains usable and all `64` BGP sessions remain established.
- Final physical and fanout modes are `1x800G[400G]`, with no VLAN 10 sub-interface left behind.


### Test Case # 49 - QoS/buffer on breakout child (T0 and T1)
1. Breakout the parent port and start the children: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); verify with `show interfaces breakout current-mode Ethernet0`.
2. Configure the breakout child and ping the peer:
   - T0 VLAN: `sudo config vlan add 100`, `sudo config vlan member add -u 100 Ethernet0`, `sudo config interface ip add Vlan100 192.168.100.1/24`; `ping -c 5 192.168.100.2`. Tested child = `Ethernet0`.
   - T0 PortChannel: `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet2`, `sudo config interface ip add PortChannel10 192.0.2.1/31`; `ping -c 5 192.0.2.0`. Tested child = `Ethernet2`.
   - T1 routed: `sudo config interface ip add Ethernet0 192.0.2.1/31`; `ping -c 5 192.0.2.0`. Tested child = `Ethernet0`.
3. Configure and verify QoS/buffer/queue settings on the child (`<child>`):
   - Generate the defaults for the child (image dependent): `sudo config qos reload --ports <child>`.
   - Set a port setting: `sudo pfc config asymmetric on <child>`; `show pfc asymmetric <child>`.
   - Verify the entries: `redis-cli -n 4 KEYS "*|<child>|*"`, `redis-cli -n 4 HGETALL "PORT_QOS_MAP|<child>"`, `redis-cli -n 4 KEYS "BUFFER_PG|<child>|*"`, `redis-cli -n 4 KEYS "BUFFER_QUEUE|<child>|*"`.
   - Send marked traffic: `ping -Q 0x68 -c 20 <peer IP>` and check `show queue counters <child>` (the queue mapped to that DSCP increments).
   - Record the ASIC queue count: `redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_QUEUE:*" | wc -l`.
4. Change the breakout mode: `sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y`; `show interfaces breakout current-mode Ethernet0`.
5. Verify old settings do not remain on removed ports (`Ethernet2` and `Ethernet6` no longer exist): `redis-cli -n 4 KEYS "*|Ethernet2|*"`, `redis-cli -n 4 KEYS "*|Ethernet6|*"`, `redis-cli -n 4 KEYS "PORT_QOS_MAP|Ethernet2"`, `show queue counters Ethernet2`, `show interfaces status`; compare `redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_QUEUE:*" | wc -l` with the count from step 3 (no leftover queues of removed ports).
6. Configure and verify settings on the recreated children (`Ethernet0` 400G and `Ethernet4` 400G):
   - `sudo config interface startup Ethernet0`, `sudo config interface startup Ethernet4`
   - `sudo config qos reload --ports Ethernet0,Ethernet4` (image dependent)
   - `redis-cli -n 4 HGETALL "PORT_QOS_MAP|Ethernet0"`, `redis-cli -n 4 KEYS "BUFFER_PG|Ethernet0|*"`, `redis-cli -n 4 KEYS "BUFFER_QUEUE|Ethernet0|*"`
   - Re-add the L3 config of step 2 on the recreated child, then `ping -Q 0x68 -c 20 <peer IP>` and `show queue counters Ethernet0`.
7. Cleanup: remove the VLAN/PortChannel/IP (`sudo config interface ip remove <interface> <ip>`, `sudo config vlan member del 100 Ethernet0`, `sudo config vlan del 100`, `sudo config portchannel member del PortChannel10 Ethernet2`, `sudo config portchannel del PortChannel10`), `sudo pfc config asymmetric off Ethernet0`, restore `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`, then `sudo config qos reload` and `sudo config save -y`.

**Expected:** The child has PORT_QOS_MAP, BUFFER_PG and BUFFER_QUEUE entries and its queue counters increment for the marked traffic. After the mode change no QoS, buffer or queue entry in CONFIG_DB, no queue counter and no ASIC queue object remains for the removed ports (`Ethernet2`, `Ethernet6`). The recreated children get QoS/buffer entries generated for their new speed (400G), forward traffic, and their queue counters increment. After cleanup the mode is `1x800G[400G]` and the default QoS is restored.

### Test Case # 50 - Service health (monit, containers, procdockerstatsd) during breakout child flap (T0 and T1)
This case checks that a breakout child that is flapped 20 times (shutdown and startup) does not disturb the system services: no `monit` failure, no container restart, `procdockerstatsd` keeps exporting, and the neighbor recovers after each flap. All commands run on the DUT unless it is written otherwise. `<PORT>` is the flapped child and `<PEER_IP>` the neighbor.
1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Configure the variant:
   - T0 VLAN (apply `SETUP-T0-VLAN`, 6.3): `sudo config vlan add 100`, `sudo config vlan member add -u 100 Ethernet0`, `sudo config interface ip add Vlan100 192.168.100.1/24`. `<PORT>` = `Ethernet0`, `<PEER_IP>` = `192.168.100.2`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet2`, `sudo config interface ip add PortChannel10 192.0.2.1/31`. `<PORT>` = `Ethernet2`, `<PEER_IP>` = `192.0.2.0`.
   - T1 routed (apply `SETUP-T1`, 6.3): `sudo config interface ip add Ethernet0 192.0.2.1/31`; configure the BGP neighbor `192.0.2.0` as in the bgp case (6.18). `<PORT>` = `Ethernet0`, `<PEER_IP>` = `192.0.2.0`.
   - Check `ping -c 5 <PEER_IP>` (T1 also `show ip bgp summary`, `Established`).
3. Baseline of the services (the container start time is used as the restart counter, because SONiC containers are restarted by `systemd`):

   ```text
   sudo monit summary | tee /tmp/monit_before.txt
   sudo monit status | head -40
   show feature status | tee /tmp/feature_before.txt
   show feature autorestart | tee /tmp/autorestart_before.txt
   docker ps --format '{{.Names}} {{.Status}}' | sort | tee /tmp/docker_before.txt
   docker inspect -f '{{.Name}} {{.State.StartedAt}}' $(docker ps -q) | sort | tee /tmp/started_before.txt
   docker exec lldp supervisorctl status
   docker exec lldp cat /etc/supervisor/critical_processes
   systemctl show procdockerstatsd -p ActiveState -p SubState
   redis-cli -n 6 KEYS "DOCKER_STATS|*" | wc -l
   redis-cli -n 6 KEYS "PROCESS_STATS|*" | wc -l
   redis-cli -n 6 HGETALL "PROCESS_STATS|<pid>" | tee /tmp/pstats_before.txt
   show system-health summary
   ```

   `<pid>` is a key from `redis-cli -n 6 KEYS "PROCESS_STATS|*" | head -1`. Start a background ping: `nohup ping -i 0.2 <PEER_IP> > /tmp/ping_flap.txt 2>&1 &`.
4. Flap `<PORT>` 20 times with a time stamp per cycle:

   ```text
   for i in $(seq 20); do
     echo "flap $i $(date -u +%FT%T)"
     sudo config interface shutdown <PORT>; sleep 3
     sudo config interface startup <PORT>; sleep 10
   done | tee /tmp/flap_loop.txt
   ```

   T1: after each flap (or at least after the last one) `show ip bgp summary` shows `Established`. T0 PortChannel: `show interfaces portchannel` shows `LACP(A)(Up)`. Wait 60 s after the loop.
5. Re-collect the services and compare with step 3:

   ```text
   sudo monit summary | tee /tmp/monit_after.txt
   sudo monit summary | grep -iE "not ok|fail|error|stopped|timeout|does not exist"
   show feature status | diff /tmp/feature_before.txt -
   show feature autorestart | diff /tmp/autorestart_before.txt -
   docker ps --format '{{.Names}} {{.Status}}' | sort | diff /tmp/docker_before.txt -
   docker inspect -f '{{.Name}} {{.State.StartedAt}}' $(docker ps -q) | sort | diff /tmp/started_before.txt -
   systemctl show procdockerstatsd -p ActiveState -p SubState
   redis-cli -n 6 KEYS "DOCKER_STATS|*" | wc -l
   redis-cli -n 6 KEYS "PROCESS_STATS|*" | wc -l
   redis-cli -n 6 HGETALL "PROCESS_STATS|<pid>" | diff /tmp/pstats_before.txt -
   show system-health summary
   sudo grep 'ERR monit' /var/log/syslog | tail -20
   show logging | grep -iE "monit|container_checker|critical_process|procdockerstatsd" | tail -30
   pkill -SIGINT ping; tail -3 /tmp/ping_flap.txt
   ```

   The `diff` of the process statistics shows refreshed values (for example the update time); the other `diff` commands and the `grep` for errors are empty. If `<pid>` no longer exists, take another key.
6. Check that the breakout and the neighbor are unchanged after the flaps: `show interfaces breakout current-mode Ethernet0` (`4x200G[100G]`); `redis-cli -n 4 HGETALL "BREAKOUT_CFG|Ethernet0"`; `show interfaces status | grep -E "Ethernet(0|2|4|6) "` (all four children `up/up`); T0 VLAN: `show vlan brief`; T0 PortChannel: `show interfaces portchannel`; T1: `show ip bgp summary`; `ping -c 5 <PEER_IP>`.
7. Cleanup: T1: `vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.0.2.0 remote-as <PEER_ASN>"`; remove the VLAN/PortChannel/IP (`sudo config interface ip remove <interface> <ip>`, `sudo config vlan member del 100 Ethernet0`, `sudo config vlan del 100`, `sudo config portchannel member del PortChannel10 Ethernet2`, `sudo config portchannel del PortChannel10`); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; restore the fanout port: `sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y` (on the fanout, use the original mode of the fanout); `rm -f /tmp/*_before.txt /tmp/*_after.txt /tmp/ping_flap.txt /tmp/flap_loop.txt`.

**Expected:** After the 20 flaps all `monit` services are OK (the `grep` for errors has no output), the containers are `Up` with an unchanged start time, `show feature status` and `show feature autorestart` are unchanged, `procdockerstatsd` is `active` and `running`, `DOCKER_STATS` and `PROCESS_STATS` have entries and their values are refreshed, `show system-health summary` is `OK`, and `monit` and `container_checker` log no alert. The ping recovers after every flap; T1: BGP re-establishes after every flap; T0 PortChannel: LACP returns to `Up`. Step 6: the breakout mode stays `4x200G[100G]`, the four children are `up/up` and the VLAN member, PortChannel member or BGP neighbor is unchanged. After cleanup the mode is `1x800G[400G]`.

### Test Case # 51 - SRv6 uN SID, static route and dataplane forwarding through a breakout child (T0 and T1)
This case checks the SRv6 uN SID configuration and the forwarding of an SRv6 packet (uSID shift) out of a breakout child. All commands run on the DUT unless it is written otherwise. `<L3_IF>` is the interface of the variant (`Vlan100`, `PortChannel10` or `Ethernet0`), `<PORT>` the breakout child of the variant (`Ethernet0` or `Ethernet2`), `<PEER_IPV6>` the IPv6 address of the neighbor, `<PEER_IF>` the peer port of `<PORT>` and `<PEER_IF4>` the peer port of `Ethernet4` (the ingress child that sends the SRv6 packet). `<DUT_MAC>` is `ip link show Ethernet4 | grep link/ether`.
1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Configure the variant (egress side) and the ingress child `Ethernet4`:
   - T0 VLAN (apply `SETUP-T0-VLAN`, 6.3): `sudo config vlan add 100`, `sudo config vlan member add -u 100 Ethernet0`, `sudo config interface ip add Vlan100 192.168.100.1/24`, `sudo config interface ip add Vlan100 2001:db8:100::1/64`; `<PEER_IPV6>` = `2001:db8:100::2`, `<L3_IF>` = `Vlan100`, `<PORT>` = `Ethernet0`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet2`, `sudo config interface ip add PortChannel10 192.0.2.1/31`, `sudo config interface ip add PortChannel10 2001:db8:1::1/127`; `<PEER_IPV6>` = `2001:db8:1::`, `<L3_IF>` = `PortChannel10`, `<PORT>` = `Ethernet2`.
   - T1 routed (apply `SETUP-T1`, 6.3): `sudo config interface ip add Ethernet0 192.0.2.1/31`, `sudo config interface ip add Ethernet0 2001:db8:1::1/127`; `<PEER_IPV6>` = `2001:db8:1::`, `<L3_IF>` = `Ethernet0`, `<PORT>` = `Ethernet0`.
   - Ingress child (all variants): `sudo config interface ip add Ethernet4 172.16.4.1/31`, `sudo config interface ip add Ethernet4 2001:db8:4::1/127`; peer `<PEER_IF4>`: `2001:db8:4::`.
   - Check `ping6 -c 5 <PEER_IPV6>` and `ping6 -c 5 2001:db8:4::`.
3. Configure the locator and the uN SID (`test_srv6_static_config.py` `test_uN_config`) and check that they are programmed:

   ```text
   sonic-db-cli CONFIG_DB HSET "SRV6_MY_LOCATORS|loc1" prefix fcbb:bbbb:1:: func_len 0
   sonic-db-cli CONFIG_DB HSET "SRV6_MY_SIDS|loc1|fcbb:bbbb:1::/48" action uN decap_dscp_mode pipe
   sleep 5
   vtysh -c "show running-config" | grep -E "locator loc1|sid fcbb:bbbb:1::/48 locator loc1 behavior uN"
   sonic-db-cli APPL_DB hget "SRV6_MY_SID_TABLE:32:16:0:0:fcbb:bbbb:1::" action
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_MY_SID_ENTRY:*"
   ```

4. Configure the static routes (as in `test_srv6_dataplane.py` and `test_srv6_vlan_forwarding.py`): the route toward the next uSID `fcbb:bbbb:2::/48` through the variant and the blackhole route for the rest of the block:

   ```text
   sonic-db-cli CONFIG_DB HSET "STATIC_ROUTE|default|fcbb:bbbb:2::/48" nexthop <PEER_IPV6> ifname <L3_IF>
   sonic-db-cli CONFIG_DB HSET "STATIC_ROUTE|default|fcbb:bbbb::/32" blackhole true
   show ipv6 route fcbb:bbbb:2::/48
   show ipv6 route fcbb:bbbb::/32
   ```

   T0 VLAN only: enable the proxy ARP/NDP of the VLAN as `test_srv6_vlan_forwarding.py` does: `sudo config vlan proxy_arp 100 enabled`; `sonic-db-cli CONFIG_DB HGET "VLAN_INTERFACE|Vlan100" proxy_arp` (`enabled`).
5. Forward an SRv6 packet from the ingress child to the variant (`test_srv6_dataplane` and `test_srv6_vlan_forwarding`). On the peer of `<PORT>` capture: `sudo tcpdump -nn -e -i <PEER_IF> -c 5 ip6 and dst fcbb:bbbb:2::`. On the peer of `Ethernet4` send 5 packets with the destination `fcbb:bbbb:1:2::` (uN SID `fcbb:bbbb:1::/48`, next uSID `2`):

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IPv6(src='2001:db8:4::', dst='fcbb:bbbb:1:2::', hlim=64)/ICMPv6EchoRequest(), iface='<PEER_IF4>', count=5)"
   ```

   Then `show interfaces counters -i Ethernet4,<PORT>` (the RX counter of `Ethernet4` and the TX counter of `<PORT>` increase by 5). The optional SRH variant (`with_srh`) adds `IPv6ExtHdrSegmentRouting(addresses=['fcbb:bbbb:2::'], segleft=0)` after the IPv6 header.
6. Flap the egress child: `sudo config interface shutdown <PORT>`, wait 10 s, `show ipv6 route fcbb:bbbb:2::/48` (the route is inactive or not installed), repeat the traffic of step 5 (no packet on `<PEER_IF>`); `sudo config interface startup <PORT>`, wait 30 s (T0 PortChannel: wait for LACP), `ping6 -c 5 <PEER_IPV6>`, `show ipv6 route fcbb:bbbb:2::/48` (installed), repeat the traffic of step 5 (the packets are forwarded again). `redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_MY_SID_ENTRY:*"` still lists the SID entry.
7. Persistency (`test_srv6_dataplane_after_config_reload`): `sudo config save -y`; `sudo config reload -y`; wait 180 s; `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6` if a child is down); `show interfaces breakout current-mode Ethernet0` (`4x200G[100G]`); repeat the checks of step 3 and the traffic of step 5.
8. Recreate the child with the SRv6 route configured: remove the L3 configuration of the variant (`sudo config interface ip remove <L3_IF> <ip>`, then the VLAN member or PortChannel member); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `show ipv6 route fcbb:bbbb:2::/48` (the route is not installed, the SID entry in step 3 stays); `redis-cli -n 4 KEYS "STATIC_ROUTE|default|fcbb:bbbb:*"` (both entries stay); `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`; `sudo config interface startup Ethernet0` (and `Ethernet2`, `Ethernet4`, `Ethernet6`); apply the variant of step 2 again; the route of step 4 is installed again and the traffic of step 5 is forwarded.
9. Cleanup: `sonic-db-cli CONFIG_DB DEL "SRV6_MY_SIDS|loc1|fcbb:bbbb:1::/48"`; `sonic-db-cli CONFIG_DB DEL "SRV6_MY_LOCATORS|loc1"`; `sonic-db-cli CONFIG_DB DEL "STATIC_ROUTE|default|fcbb:bbbb:2::/48"`; `sonic-db-cli CONFIG_DB DEL "STATIC_ROUTE|default|fcbb:bbbb::/32"`; T0 VLAN: `sonic-db-cli CONFIG_DB HDEL "VLAN_INTERFACE|Vlan100" proxy_arp`; remove the VLAN/PortChannel/IP (`sudo config interface ip remove <interface> <ip>`, `sudo config interface ip remove Ethernet4 172.16.4.1/31`, `sudo config interface ip remove Ethernet4 2001:db8:4::1/127`, `sudo config vlan member del 100 Ethernet0`, `sudo config vlan del 100`, `sudo config portchannel member del PortChannel10 Ethernet2`, `sudo config portchannel del PortChannel10`); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; restore the fanout port: `sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y` (on the fanout, use the original mode of the fanout).

**Expected:** Step 3: FRR has `locator loc1` and `sid fcbb:bbbb:1::/48 locator loc1 behavior uN`, APPL_DB `SRV6_MY_SID_TABLE:32:16:0:0:fcbb:bbbb:1::` has `action` `un`, and ASIC_DB has a `MY_SID_ENTRY`. Step 4: `fcbb:bbbb:2::/48` is installed with the nexthop `<PEER_IPV6>` on `<L3_IF>`. Step 5: the 5 packets arrive on `<PEER_IF>` with the destination `fcbb:bbbb:2::` (the uSID is shifted) and a hop limit lower by 1. Step 6: no forwarding while `<PORT>` is down, forwarding again after `startup`, and the SID entry is not removed. Step 7: after the reload the mode is `4x200G[100G]`, the SID and the routes are present and the traffic is forwarded. Step 8: the route is removed with the child and installed again after the child is recreated; the SID and the `STATIC_ROUTE` entries in ConfigDB remain. After cleanup the mode is `1x800G[400G]` and no `SRV6_*` or `STATIC_ROUTE|default|fcbb:*` entry remains.

### Test Case # 52 - MPLS pop, swap and push through breakout children (T1 and T0 PortChannel)
This case checks the MPLS label operations (pop, swap, push) with a breakout child as the ingress and another breakout child as the egress, as `tests/mpls/test_mpls.py` does with `src_port` and `dst_port`. `<SRC_IF>` is the ingress (`Ethernet0` for T1, `PortChannel10` for T0 PortChannel), `<PEER_IF>` the peer port of `Ethernet0`, `<PEER_IF4>` the peer port of the egress `Ethernet4`, and `<DUT_MAC>` is `ip link show Ethernet0 | grep link/ether`. `test_mpls.py` runs on `t1` only; for the T0 PortChannel variant the case is image dependent. A VLAN interface does not carry MPLS labels, so T0 VLAN is not applicable.
1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Configure the variant and the egress child:
   - T1 routed (apply `SETUP-T1`, 6.3): `sudo config interface ip add Ethernet0 192.0.2.1/31`; `<SRC_IF>` = `Ethernet0`; `<SRC_PEER>` = `192.0.2.0`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet0`, `sudo config interface ip add PortChannel10 192.0.2.1/31`; `<SRC_IF>` = `PortChannel10`; `<SRC_PEER>` = `192.0.2.0`.
   - Egress child (all variants): `sudo config interface ip add Ethernet4 172.16.4.1/31`; peer `<PEER_IF4>` `172.16.4.0/31`; `<DST_PEER>` = `172.16.4.0`.
   - Check `ping -c 5 192.0.2.0` and `ping -c 5 172.16.4.0`.
3. Enable MPLS on both interfaces (`config interface mpls add` is the command of the repository test) and check it: `sudo config interface mpls add <SRC_IF>`; `sudo config interface mpls add Ethernet4`; `redis-cli -n 4 HGETALL "INTERFACE|Ethernet4"` (field `mpls` `enable`; for a PortChannel use `PORTCHANNEL_INTERFACE|PortChannel10`); `sysctl net.mpls.conf.Ethernet4.input` (`1`).
4. Pop (`test_pop_label`). Create the label routes in the SWSS container (the same JSON as `configs/label_pop_routes.j2`):

   ```text
   cat > /tmp/label_pop_routes.json <<'EOF'
   [
     {"LABEL_ROUTE_TABLE:1000001": {"nexthop": "<DST_PEER>", "ifname": "Ethernet4", "mpls_pop": "1", "weight": "1"}, "OP": "SET"},
     {"LABEL_ROUTE_TABLE:1000003": {"nexthop": "<SRC_PEER>", "ifname": "<SRC_IF>", "mpls_pop": "1", "weight": "1"}, "OP": "SET"}
   ]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/label_pop_routes.json
   redis-cli -n 0 HGETALL "LABEL_ROUTE_TABLE:1000001"
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_INSEG_ENTRY:*"
   ```

   On the peer of `Ethernet4` capture `sudo tcpdump -nn -e -i <PEER_IF4> -c 3 icmp`; on the peer of `Ethernet0` send label 1000001:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/MPLS(label=1000001, ttl=64)/IP(src='10.10.10.1', dst='10.10.10.2')/ICMP(), iface='<PEER_IF>', count=3)"
   ```

   The frames on `<PEER_IF4>` have no MPLS header (the label is popped). Remove the routes with the same file name pattern (`OP` `DEL` for `LABEL_ROUTE_TABLE:1000001` and `LABEL_ROUTE_TABLE:1000003`, as `configs/label_del_routes.j2`).
5. Swap (`test_swap_label`). Repeat step 4 with `"mpls_nh": "swap1000002"` and `"mpls_pop": "1"` in `LABEL_ROUTE_TABLE:1000001` (as `configs/label_swap_routes.j2`) and the same packet. The frames on `<PEER_IF4>` carry `MPLS label 1000002` with the TTL decremented by 1. Remove the routes.
6. Push (`test_push_label`). Create the IP route with a label in the SWSS container (as `configs/label_push_routes.j2`): `{"ROUTE_TABLE:192.168.0.1": {"nexthop": "<DST_PEER>", "ifname": "Ethernet4", "mpls_nh": "push1000001", "weight": "1"}, "OP": "SET"}` in `/tmp/label_push_routes.json`, `docker exec -i swss swssconfig /dev/stdin < /tmp/label_push_routes.json`. On the peer of `Ethernet0` send an IP packet: `sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='10.10.10.1', dst='192.168.0.1', ttl=64)/ICMP(), iface='<PEER_IF>', count=3)"`. The frames on `<PEER_IF4>` have `MPLS label 1000001` and the IP TTL is lower by 1. Remove the route (`ROUTE_TABLE:192.168.0.1` with `OP` `DEL`).
7. Flap the egress child with the swap route configured (repeat step 5 to create the route): `sudo config interface shutdown Ethernet4`, wait 10 s, repeat the packet (no frame on `<PEER_IF4>`); `redis-cli -n 0 HGETALL "LABEL_ROUTE_TABLE:1000001"` (the entry is still in APPL_DB); `sudo config interface startup Ethernet4`, wait 30 s, `ping -c 5 172.16.4.0`, repeat the packet (the swapped frames are forwarded again).
8. Recreate the egress child: remove the label routes (step 5 `DEL`); `sudo config interface mpls remove <SRC_IF>`; `sudo config interface mpls remove Ethernet4`; `sudo config interface ip remove Ethernet4 172.16.4.1/31`; change the breakout mode of the parent: `sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y`; `show interfaces breakout current-mode Ethernet0`; `redis-cli -n 4 KEYS "INTERFACE|Ethernet*"` (no entry with the field `mpls` for a removed child); restore `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, `sudo config interface startup` on the four children, and check that `redis-cli -n 4 HGETALL "INTERFACE|Ethernet4"` has no `mpls` field (MPLS is disabled again on the new children by default).
9. Cleanup: remove the label routes if they exist; `sudo config interface mpls remove <SRC_IF>`; `sudo config interface mpls remove Ethernet4`; remove the PortChannel/IP (`sudo config interface ip remove <interface> <ip>`, `sudo config interface ip remove Ethernet4 172.16.4.1/31`, `sudo config portchannel member del PortChannel10 Ethernet0`, `sudo config portchannel del PortChannel10`); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; `rm -f /tmp/label_*_routes.json`; restore the fanout port: `sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y` (on the fanout, use the original mode of the fanout).

**Expected:** Step 3: `mpls` is `enable` on the ingress and the egress; step 4: `LABEL_ROUTE_TABLE:1000001` is in APPL_DB and an `INSEG_ENTRY` is in ASIC_DB, and the frame on `<PEER_IF4>` has no MPLS header; step 5: the frame has the label 1000002 and a TTL lower by 1; step 6: the frame has the label 1000001; step 7: no forwarding while `Ethernet4` is down, the APPL_DB entry stays, and the forwarding returns after `startup`; step 8: no stale `mpls` field for a removed child and the new children have MPLS disabled. After cleanup no `LABEL_ROUTE_TABLE` entry remains and the mode is `1x800G[400G]`.

### Test Case # 53 - VRF create, bind, isolation, attributes and unbind on a breakout child (T0 and T1)
This case checks VRF binding of a breakout child and of its VLAN or PortChannel (`TestVrfCreateAndBind`, `TestVrfNeigh`, `TestVrfIsolation`, `TestVrfUnbindIntf` and `TestVrfDeletion` of `test_vrf.py`, and `TestVrfAttrSrcMac` and `TestVrfAttrTTL` of `test_vrf_attr.py`). `<L3_IF>` is the interface bound to `Vrf1` (`Vlan100`, `PortChannel10` or `Ethernet0`), `<PEER_IF>` is the peer port of the variant, and `<PEER_IP>` the neighbor of the variant (`192.168.100.2` for T0 VLAN, `192.0.2.0` for T0 PortChannel and T1). `Ethernet4` is bound to `Vrf2` and `Ethernet6` is a second `Vrf1` child used for the TTL test.
1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Create the VRFs and bind the interfaces. The `bind` removes the IP addresses of the interface, so add them again after the bind:
   - T0 VLAN (apply `SETUP-T0-VLAN`, 6.3): `sudo config vlan add 100`, `sudo config vlan member add -u 100 Ethernet0`; `sudo config vrf add Vrf1`; `sudo config interface vrf bind Vlan100 Vrf1`; `sudo config interface ip add Vlan100 192.168.100.1/24`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet2`; `sudo config vrf add Vrf1`; `sudo config interface vrf bind PortChannel10 Vrf1`; `sudo config interface ip add PortChannel10 192.0.2.1/31`.
   - T1 routed (apply `SETUP-T1`, 6.3): `sudo config vrf add Vrf1`; `sudo config interface vrf bind Ethernet0 Vrf1`; `sudo config interface ip add Ethernet0 192.0.2.1/31`.
   - Second and third child (all variants): `sudo config vrf add Vrf2`; `sudo config interface vrf bind Ethernet4 Vrf2`; `sudo config interface ip add Ethernet4 172.16.4.1/31` (peer `172.16.4.0/31`); `sudo config interface vrf bind Ethernet6 Vrf1`; `sudo config interface ip add Ethernet6 172.16.6.1/31` (peer `172.16.6.0/31`).
3. Check the VRF objects (`TestVrfCreateAndBind`): `show vrf`; `ip link show Vrf1`; `ip link show <L3_IF> | grep master` (`master Vrf1`); `redis-cli -n 4 HGETALL "VRF|Vrf1"`; `redis-cli -n 0 KEYS "VRF_TABLE:*"` (`Vrf1`, `Vrf2`); `redis-cli -n 0 HGETALL "INTF_TABLE:<L3_IF>"` (`vrf_name` `Vrf1`); `redis-cli -n 1 KEYS "*VIRTUAL_ROUTER*"` (at least 3 entries: default, `Vrf1`, `Vrf2`); `show ip interfaces`.
4. Neighbors and routes in the VRF (`TestVrfNeigh`, `TestVrfFib`): `ping -c 5 -I Vrf1 <PEER_IP>`; `ping -c 5 -I Vrf2 172.16.4.0`; `ip neigh show vrf Vrf1`; `ping -c 3 <PEER_IP>` in the default VRF fails; add a route in `Vrf1`: `vtysh -c "configure terminal" -c "ip route 10.60.0.0/24 172.16.6.0 vrf Vrf1"`; `show ip route vrf Vrf1`; `show ip route vrf Vrf2`; T1: `show ip bgp vrf Vrf1 summary` if a BGP neighbor is configured in `Vrf1`.
5. Isolation (`TestVrfIsolation`): `ping -c 3 -I Vrf1 172.16.4.0` fails; `ping -c 3 -I Vrf2 <PEER_IP>` fails; `ip route show vrf Vrf1 | grep 172.16.4` has no output and `ip route show vrf Vrf2 | grep -E "192.0.2|192.168.100"` has no output.
6. Source MAC attribute (`TestVrfAttrSrcMac`): `sudo redis-cli -n 4 HSET "VRF|Vrf1" src_mac 00:12:34:56:78:9a`; `redis-cli -n 4 HGET "VRF|Vrf1" src_mac`; on the peer `sudo tcpdump -nn -e -i <PEER_IF> -c 3 icmp` and on the DUT `ping -c 3 -I Vrf1 <PEER_IP>`: the source MAC of the frames is `00:12:34:56:78:9a`; `ping -c 3 -I Vrf2 172.16.4.0` on `Ethernet4` still uses the default router MAC. Remove: `sudo redis-cli -n 4 HDEL "VRF|Vrf1" src_mac`.
7. TTL attribute (`TestVrfAttrTTL`): `sudo redis-cli -n 4 HSET "VRF|Vrf1" ttl_action drop`. On the peer of `Ethernet6` capture `sudo tcpdump -nn -i <PEER_IF6> -c 3 icmp`, on the peer of the variant send packets to the `Vrf1` route of step 4: `sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='<PEER_IP>', dst='10.60.0.1', ttl=1)/ICMP(), iface='<PEER_IF>', count=3)"` (no packet on `<PEER_IF6>`), then the same with `ttl=2` (3 packets with `ttl=1` on `<PEER_IF6>`). `sudo redis-cli -n 4 HSET "VRF|Vrf1" ttl_action forward`; send `ttl=1` again (the packets are forwarded on `<PEER_IF6>`). Remove: `sudo redis-cli -n 4 HDEL "VRF|Vrf1" ttl_action`.
8. Unbind and delete (`TestVrfUnbindIntf`, `TestVrfDeletion`): `sudo config interface vrf unbind <L3_IF>`; `show ip interfaces` (the IP address of `<L3_IF>` is flushed); `ip neigh show dev <L3_IF>` (no neighbor); `redis-cli -n 4 HGETALL "<INTERFACE_TABLE>|<L3_IF>"` has no `vrf_name` (`<INTERFACE_TABLE>` is `VLAN_INTERFACE`, `PORTCHANNEL_INTERFACE` or `INTERFACE`); `sudo config interface ip add <L3_IF> <ip>` (the same address as in step 2); `ping -c 5 <PEER_IP>` works in the default VRF; bind again: `sudo config interface vrf bind <L3_IF> Vrf1` and add the IP; `ping -c 5 -I Vrf1 <PEER_IP>` works. Delete `Vrf2`: `sudo config interface ip remove Ethernet4 172.16.4.1/31`; `sudo config interface vrf unbind Ethernet4`; `sudo config vrf del Vrf2`; `show vrf` (only `Vrf1`).
9. Breakout change with a bound child: `sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y`; `show interfaces breakout current-mode Ethernet0`; `redis-cli -n 4 KEYS "*INTERFACE|Ethernet0*"` (no entry with `vrf_name` for the removed child); `show vrf` (`Vrf1` still exists); `ip link show Vrf1`; restore `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, `sudo config interface startup` on the four children, and repeat steps 2 and 4 for the variant (the new child is in the default VRF until it is bound again).
10. Cleanup: `sudo config interface ip remove Ethernet6 172.16.6.1/31`; `sudo config interface vrf unbind Ethernet6`; `vtysh -c "configure terminal" -c "no ip route 10.60.0.0/24 172.16.6.0 vrf Vrf1"`; `sudo config interface vrf unbind <L3_IF>`; `sudo config vrf del Vrf1`; `sudo config vrf del Vrf2` (if it exists); remove the VLAN/PortChannel/IP (`sudo config interface ip remove <interface> <ip>`, `sudo config vlan member del 100 Ethernet0`, `sudo config vlan del 100`, `sudo config portchannel member del PortChannel10 Ethernet2`, `sudo config portchannel del PortChannel10`); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; `show vrf` (no `Vrf1` or `Vrf2`); restore the fanout port: `sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y` (on the fanout, use the original mode of the fanout).

**Expected:** Step 3: `Vrf1` and `Vrf2` exist in the kernel, ConfigDB, APPL_DB and ASIC_DB, and `<L3_IF>` has `master Vrf1`. Step 4: the VRF ping works, the ping without `-I` in the default VRF fails, and the static route is only in `Vrf1`. Step 5: no reachability and no route between `Vrf1` and `Vrf2`. Step 6: the frames of `Vrf1` use the new source MAC and `Vrf2` does not. Step 7: `ttl=1` is dropped with `ttl_action drop`, `ttl=2` is forwarded, and `ttl=1` is forwarded with `forward`. Step 8: after `unbind` the IP address and the neighbors are flushed, ping works in the default VRF and after the new bind in `Vrf1`; `Vrf2` is deleted. Step 9: the removed child has no stale `vrf_name` entry and `Vrf1` remains. After cleanup no VRF remains and the mode is `1x800G[400G]`.

### Test Case # 54 - VXLAN tunnel, VLAN-VNI map and VNET decap on a breakout underlay (T0 and T1)
This case checks the VXLAN decapsulation and the VNET (VXLAN tunnel, VLAN to VNI map, VNET interface binding) when the underlay or the overlay port is a breakout child. `<LO_IP>` is the IPv4 address of `Loopback0` (`show ip interface | grep Loopback0`), `<DUT_MAC>` is `ip link show Ethernet4 | grep link/ether`, `<PEER_IF>` is the peer port of the variant, `<PEER_IF4>` the peer port of the underlay child `Ethernet4`. The overlay packets enter on `Ethernet4` (underlay) and leave on the variant (overlay).
1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Configure the base setup and the underlay child:
   - T0 VLAN (apply `SETUP-T0-VLAN`, 6.3): `sudo config vlan add 100`, `sudo config vlan member add -u 100 Ethernet0`, `sudo config interface ip add Vlan100 192.168.100.1/24`; overlay host `192.168.100.2`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet2`, `sudo config interface ip add PortChannel10 192.0.2.1/31`; overlay host `192.0.2.0`; `<L3_IF>` = `PortChannel10`.
   - T1 routed (apply `SETUP-T1`, 6.3): `sudo config interface ip add Ethernet0 192.0.2.1/31`; overlay host `192.0.2.0`; `<L3_IF>` = `Ethernet0`.
   - Underlay child (all variants): `sudo config interface ip add Ethernet4 172.16.4.1/31`; peer `<PEER_IF4>` `172.16.4.0/31`; `ping -c 5 172.16.4.0`.
3. Set the VXLAN UDP port in the SWSS container (`vxlan_switch.j2`): `echo '[{"SWITCH_TABLE:switch": {"vxlan_port": "4789"}, "OP": "SET"}]' > /tmp/vxlan.switch.json`; `docker cp /tmp/vxlan.switch.json swss:/vxlan.switch.json`; `docker exec swss sh -c "swssconfig /vxlan.switch.json"`; `sleep 3`.
4. T0 VLAN: VXLAN tunnel and VLAN to VNI map (`test_vxlan_decap.py`). Create the files and load them (the VLAN ID 100 maps to the VNI 436, the base 336 plus the VLAN ID):

   ```text
   echo '{"VXLAN_TUNNEL": {"tlVxlan": {"src_ip": "<LO_IP>", "dst_ip": "8.8.8.8"}}}' > /tmp/vxlan_db.tunnel.json
   echo '{"VXLAN_TUNNEL_MAP": {"tlVxlan|mapVlan100": {"vni": 436, "vlan": "Vlan100"}}}' > /tmp/vxlan_db.maps.json
   sonic-cfggen -j /tmp/vxlan_db.tunnel.json --write-to-db
   sonic-cfggen -j /tmp/vxlan_db.maps.json --write-to-db
   redis-cli -n 4 HGETALL "VXLAN_TUNNEL|tlVxlan"
   redis-cli -n 4 HGETALL "VXLAN_TUNNEL_MAP|tlVxlan|mapVlan100"
   show vxlan interface
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL*"
   ```

   On the peer of `Ethernet0` capture `sudo tcpdump -nn -e -i <PEER_IF> -c 3 icmp`; on the peer of `Ethernet4` send a VXLAN packet (outer source `8.8.8.8`, VNI 436) that carries a frame for the host in `Vlan100`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='8.8.8.8', dst='<LO_IP>')/UDP(sport=1234, dport=4789)/VXLAN(vni=436)/Ether(dst='<PEER_MAC>', src='00:11:22:33:44:55')/IP(src='192.168.100.50', dst='192.168.100.2')/ICMP(), iface='<PEER_IF4>', count=3)"
   ```

   `<PEER_MAC>` is the MAC of the peer port of `Ethernet0`. The frames on `<PEER_IF>` are the inner frames without the VXLAN header. Send the same packet with `vni=437` (no map): no frame on `<PEER_IF>`.
5. T0 PortChannel and T1: VNET with the interface bound to the VNET (`test_vnet_vxlan.py` and `test_vnet_decap.py`):

   ```text
   cat > /tmp/vnet_cfg.json <<'EOF'
   {"VXLAN_TUNNEL": {"tunnel_v4": {"src_ip": "<LO_IP>"}},
    "VNET": {"Vnet1": {"vxlan_tunnel": "tunnel_v4", "vni": "10001", "peer_list": ""}}}
   EOF
   sudo config load /tmp/vnet_cfg.json -y
   sudo config interface ip remove <L3_IF> 192.0.2.1/31
   redis-cli -n 4 HSET "<INTERFACE_TABLE>|<L3_IF>" vnet_name Vnet1
   sudo config interface ip add <L3_IF> 192.0.2.1/31
   redis-cli -n 4 HSET "NEIGH|<L3_IF>|192.0.2.0" family IPv4
   show vnet brief
   show vnet interfaces
   show vnet neighbors
   ```

   `<INTERFACE_TABLE>` is `INTERFACE` (T1) or `PORTCHANNEL_INTERFACE` (T0 PortChannel). On the peer of `<L3_IF>` capture `sudo tcpdump -nn -e -i <PEER_IF> -c 3 icmp`; on the peer of `Ethernet4` send a VXLAN packet to the DUT with VNI 10001 and the inner IPv4 packet for `192.0.2.0`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='8.8.8.8', dst='<LO_IP>')/UDP(sport=1234, dport=4789)/VXLAN(vni=10001)/Ether(dst='<DUT_MAC>', src='00:11:22:33:44:55')/IP(src='10.99.0.1', dst='192.0.2.0')/ICMP(), iface='<PEER_IF4>', count=3)"
   ```

   The inner packet appears on `<PEER_IF>` without the VXLAN header (the repository VNET decap test runs only on Cisco-8000 and Mellanox ASICs, see the closing note).
6. T0 only, VNET route leak (`test_vnet_route_leak.py`, Mellanox): create a VNET route (JSON `VNET_ROUTE_TUNNEL_TABLE:Vnet1:100.1.1.1/32` with `endpoint` `200.0.0.1` loaded with `docker exec -i swss swssconfig /dev/stdin < /tmp/vnet_route.json`); `show vnet routes all`; for every BGP neighbor `show ip bgp neighbor <NEIGHBOR> advertised-routes` does not list `100.1.1.1/32` (no leak). Remove the route (`OP` `DEL`).
7. Flap the overlay child: `sudo config interface shutdown <PORT>` (`Ethernet0` for the VLAN and the T1 variant, `Ethernet2` for the PortChannel), wait 10 s, repeat the packet of step 4 or 5 (no frame on `<PEER_IF>`), `sudo config interface startup <PORT>`, wait 30 s, repeat the packet (the frames return); `redis-cli -n 4 HGETALL "VXLAN_TUNNEL|tlVxlan"` (or `tunnel_v4`) is unchanged.
8. Recreate the overlay child: remove the VNET binding and the IP (`sudo config interface ip remove <L3_IF> 192.0.2.1/31`, `redis-cli -n 4 DEL "<INTERFACE_TABLE>|<L3_IF>"`), or the VLAN member (T0 VLAN); `sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y`; `redis-cli -n 4 KEYS "VXLAN_TUNNEL*"` (tunnel and map stay), `show vxlan interface`; restore `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, `sudo config interface startup` on the four children, apply the variant of step 2 and the binding of step 5 again, and repeat the packet.
9. Cleanup: T0 VLAN: `redis-cli -n 4 DEL "VXLAN_TUNNEL_MAP|tlVxlan|mapVlan100"`, `redis-cli -n 4 DEL "VXLAN_TUNNEL|tlVxlan"`; T0 PortChannel and T1: `sudo config interface ip remove <L3_IF> 192.0.2.1/31`, `redis-cli -n 4 DEL "NEIGH|<L3_IF>|192.0.2.0"`, `redis-cli -n 4 HDEL "<INTERFACE_TABLE>|<L3_IF>" vnet_name`, `redis-cli -n 4 DEL "VNET|Vnet1"`, `redis-cli -n 4 DEL "VXLAN_TUNNEL|tunnel_v4"`; remove the VLAN/PortChannel/IP (`sudo config interface ip remove <interface> <ip>`, `sudo config interface ip remove Ethernet4 172.16.4.1/31`, `sudo config vlan member del 100 Ethernet0`, `sudo config vlan del 100`, `sudo config portchannel member del PortChannel10 Ethernet2`, `sudo config portchannel del PortChannel10`); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; `rm -f /tmp/vxlan_db.*.json /tmp/vxlan.switch.json /tmp/vnet_cfg.json /tmp/vnet_route.json`; restore the fanout port: `sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y` (on the fanout, use the original mode of the fanout).

**Expected:** Step 4: the tunnel `tlVxlan` and the map `mapVlan100` are in ConfigDB, a tunnel object is in ASIC_DB, `show vxlan interface` lists the tunnel, the VNI 436 packet leaves `<PEER_IF>` as the inner frame and the VNI 437 packet is dropped. Step 5: `show vnet brief` lists `Vnet1` with VNI `10001`, the VNET interface and neighbor are shown, and the inner packet leaves on `<PEER_IF>`. Step 6: no VNET route is advertised to a BGP neighbor. Step 7: no forwarding while the child is down, forwarding after `startup`, and the tunnel and the VNET are unchanged. Step 8: the tunnel, the map and the VNET stay in ConfigDB when the child is recreated, and the traffic works after the variant and the binding are applied again. After cleanup no `VXLAN_TUNNEL`, `VXLAN_TUNNEL_MAP` or `VNET` entry remains and the mode is `1x800G[400G]`.

### Test Case # 55 - VXLAN overlay ECMP routes, underlay ECMP, BFD, CRM and route advertisement over breakout children (T1 and T0 PortChannel)
This case checks the VNET tunnel routes with two endpoints whose underlay paths are two breakout children, as in `test_vxlan_ecmp.py` (`Test_VxLAN_underlay_ecmp`, `Test_VxLAN_ecmp_create`). `Ethernet0` (or `PortChannel10` with the member `Ethernet0` for T0 PortChannel) and `Ethernet2` are the two underlay paths, `Ethernet4` is the overlay port in the VNET and `Ethernet6` is not used. The repository tests run on `t1` only (T0 PortChannel is image dependent; T0 VLAN is not applicable). `<DUT_MAC>` is `ip link show Ethernet4 | grep link/ether`; `<UL_IF>` is `Ethernet0` (T1) or `PortChannel10` (T0 PortChannel); `<LO_IP>` is the address of `Loopback0`.
1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> '4x200G[100G]' -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Configure the underlay and the neighbors:
   - T1 routed (apply `SETUP-T1`, 6.3): `sudo config interface ip add Ethernet0 192.0.2.1/31`; `sudo config interface ip add Ethernet2 172.16.2.1/31`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): `sudo config portchannel add PortChannel10`, `sudo config portchannel member add PortChannel10 Ethernet0`, `sudo config interface ip add PortChannel10 192.0.2.1/31`; `sudo config interface ip add Ethernet2 172.16.2.1/31`.
   - Peers: `192.0.2.0` on `<UL_IF>` and `172.16.2.0` on `Ethernet2`; `ping -c 5 192.0.2.0`, `ping -c 5 172.16.2.0`.
   - Underlay ECMP route to the endpoints `200.0.0.1` and `200.0.0.2`: `vtysh -c "configure terminal" -c "ip route 200.0.0.0/24 192.0.2.0" -c "ip route 200.0.0.0/24 172.16.2.0"`; `show ip route 200.0.0.1` (two nexthops).
3. Create the VXLAN tunnel and the VNET (the JSON of `create_vxlan_tunnel` and `create_vnets`) and bind `Ethernet4` to it:

   ```text
   cat > /tmp/vnet_ecmp.json <<'EOF'
   {"VXLAN_TUNNEL": {"tunnel_v4": {"src_ip": "<LO_IP>"}},
    "VNET": {"Vnet-0": {"vxlan_tunnel": "tunnel_v4", "vni": "10000", "peer_list": "", "advertise_prefix": "false", "overlay_dmac": "<OVERLAY_DMAC>"}}}
   EOF
   sudo config load /tmp/vnet_ecmp.json -y
   redis-cli -n 4 HSET "INTERFACE|Ethernet4" vnet_name Vnet-0
   sudo config interface ip add Ethernet4 172.16.4.1/31
   redis-cli -n 4 HSET "NEIGH|Ethernet4|172.16.4.0" family IPv4
   show vnet brief
   ```

4. Create the tunnel route with two endpoints in the SWSS container (JSON of `create_single_route`; add `"endpoint_monitor": "200.0.0.1,200.0.0.2"` for the BFD variant):

   ```text
   cat > /tmp/vnet_route.json <<'EOF'
   [{"VNET_ROUTE_TUNNEL_TABLE:Vnet-0:100.1.1.1/32": {"endpoint": "200.0.0.1,200.0.0.2"}, "OP": "SET"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/vnet_route.json
   show vnet routes all
   redis-cli -n 0 KEYS "VNET_ROUTE_TUNNEL_TABLE:*"
   ```

5. Send overlay traffic with different source ports (`test_vxlan_random_hash`, `test_vxlan_varying_src_ip`) and capture the VXLAN packets on both underlay paths: on the peer of `Ethernet0` and the peer of `Ethernet2` `sudo tcpdump -nn -i <PEER_IF> -c 20 udp port 4789`; on the peer of `Ethernet4`:

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(dst='<DUT_MAC>')/IP(src='172.16.4.0', dst='100.1.1.1')/UDP(sport=1000+i, dport=2000)/Raw(b'x'*20), iface='<PEER_IF4>') for i in range(100)]"
   ```

   The captured packets have the outer destination `200.0.0.1` or `200.0.0.2`, UDP port `4789`, VNI `10000` and the inner packet to `100.1.1.1`. Both underlay children carry packets (ECMP); `show interfaces counters -i Ethernet0,Ethernet2,Ethernet4`.
6. Underlay child flap (`test_vxlan_underlay_ecmp`, `test_underlay_portchannel_shutdown`, `test_vxlan_ecmp_switchover`): `sudo config interface shutdown Ethernet2`, wait 10 s, `show ip route 200.0.0.1` (one nexthop), repeat step 5 (all packets leave on `<UL_IF>`, no loss to the tunnel route: `show vnet routes all` is unchanged); `sudo config interface startup Ethernet2`, wait 30 s, `ping -c 5 172.16.2.0`, `show ip route 200.0.0.1` (two nexthops), repeat step 5 (both paths again). BFD variant: `show bfd summary` (the endpoint `200.0.0.2` is `Down` while the path is down and `Up` after it) and, for TSA (`test_vxlan_bfd_tsa.py`), `sudo TSA` and `sudo TSB`, `show vnet routes all` (the endpoint is withdrawn in TSA and restored with TSB).
7. Modify the route (`test_vxlan_modify_route_different_endpoint`, `test_vxlan_remove_all_route`): set the route with one endpoint (`"endpoint": "200.0.0.1"`, `OP` `SET`), repeat step 5 (all packets use `200.0.0.1`); remove it (`OP` `DEL`, `show vnet routes all` has no `100.1.1.1/32`, `redis-cli -n 0 KEYS "VNET_ROUTE_TUNNEL_TABLE:*"` is empty), repeat step 5 (no VXLAN packet); create it again.
8. CRM (`test_vxlan_crm.py`): `crm config polling interval 1`; `crm show resources all | grep -E "ipv4_route|nexthop_group|nexthop_group_member"` before and after the creation of 100 routes (a loop of `VNET_ROUTE_TUNNEL_TABLE:Vnet-0:100.1.<i>.1/32` with the endpoints of step 4 loaded with `swssconfig`); the `used` counters increase and return to the first values after the `DEL` of the routes.
9. Route advertisement (`test_vxlan_route_advertisement.py`, `test_vnet_bgp_route_precedence.py`, T1): add `"adv_prefix": "100.1.0.0/24"` and `"profile": "<PROFILE>"` to the route of step 4 (the profile with a BGP community is defined in `BGP_PROFILE_TABLE`); `vtysh -c "show ip bgp 100.1.0.0/24"`; `show ip bgp neighbor <NEIGHBOR> advertised-routes` (the prefix with the community); `sudo config interface shutdown <both underlay children>` (the endpoints are down: the advertised prefix is withdrawn with BFD) and `startup` (it returns).
10. Recreate the underlay child: `sudo config interface ip remove <UL_IF> 192.0.2.1/31` (T0 PortChannel: remove the member `sudo config portchannel member del PortChannel10 Ethernet0` and the PortChannel after the IP removal); `sudo config interface breakout Ethernet0 '2x400G[200G]' -f -y`; `show ip route 200.0.0.1` (one nexthop through `Ethernet2`); `show vnet routes all` (the route has the two endpoints); repeat step 5 (all packets use `Ethernet2`); restore `sudo config interface breakout Ethernet0 '4x200G[100G]' -f -y`, `sudo config interface startup` on the four children, apply the underlay of step 2 again, and repeat step 5 (both paths again).
11. Cleanup: `docker exec -i swss swssconfig /dev/stdin <<< '[{"VNET_ROUTE_TUNNEL_TABLE:Vnet-0:100.1.1.1/32": {}, "OP": "DEL"}]'`; `redis-cli -n 4 DEL "NEIGH|Ethernet4|172.16.4.0"`; `sudo config interface ip remove Ethernet4 172.16.4.1/31`; `redis-cli -n 4 HDEL "INTERFACE|Ethernet4" vnet_name`; `redis-cli -n 4 DEL "VNET|Vnet-0"`; `redis-cli -n 4 DEL "VXLAN_TUNNEL|tunnel_v4"`; `vtysh -c "configure terminal" -c "no ip route 200.0.0.0/24 192.0.2.0" -c "no ip route 200.0.0.0/24 172.16.2.0"`; remove the IPs and the PortChannel (`sudo config interface ip remove <UL_IF> 192.0.2.1/31`, `sudo config interface ip remove Ethernet2 172.16.2.1/31`, `sudo config portchannel member del PortChannel10 Ethernet0`, `sudo config portchannel del PortChannel10`); `sudo config interface breakout Ethernet0 '1x800G[400G]' -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; `rm -f /tmp/vnet_ecmp.json /tmp/vnet_route.json`; restore the fanout port: `sudo config interface breakout <FANOUT_PORT> '1x800G[400G]' -f -y` (on the fanout, use the original mode of the fanout).

**Expected:** Step 2: `show ip route 200.0.0.1` has two nexthops. Step 4: `show vnet routes all` lists `100.1.1.1/32` with the two endpoints. Step 5: VXLAN packets (UDP 4789, VNI 10000) leave on both underlay children and the sum of the packets on the two children equals the number sent. Step 6: with one underlay child down all the packets use the other child with no loss in the VNET route, and both children are used again after `startup`; with BFD the endpoint state follows the path. Step 7: the traffic follows the endpoint list and stops after the route is removed. Step 8: the CRM counters increase with the routes and return to the first values after the removal. Step 9: the prefix is advertised with the community while an endpoint is up and withdrawn when all endpoints are down. Step 10: while `Ethernet0` is removed all the traffic uses `Ethernet2` and the route is not removed, then ECMP returns after the child is recreated. After cleanup no `VNET`, `VXLAN_TUNNEL` or `VNET_ROUTE_TUNNEL_TABLE` entry remains and the mode is `1x800G[400G]`.

