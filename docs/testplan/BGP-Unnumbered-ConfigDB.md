# BGP Unnumbered CONFIG_DB / bgpcfgd Test Plan

- [Overview](#overview)
    - [Scope](#scope)
    - [Testbed](#testbed)
    - [Related DUT CLI commands](#related-dut-cli-commands)
    - [Sample CONFIG_DB and rendered FRR configuration](#sample-config_db-and-rendered-frr-configuration)
- [Setup configuration](#setup-configuration)
- [Test cases](#test-cases)

## Overview

The goal of this test plan is to verify the CONFIG_DB configuration path for BGP Unnumbered neighbors added in [sonic-net/sonic-buildimage#27370](https://github.com/sonic-net/sonic-buildimage/pull/27370).

With this feature, the `BGP_NEIGHBOR` table accepts an interface name as the key. The interface must exist in the `PORT`, `PORTCHANNEL`, `VLAN` or `VLAN_SUB_INTERFACE` table. bgpcfgd renders the neighbor in FRR as an interface-based neighbor bound to the `PEER_UNNUMBERED` peer-group, which carries `capability extended-nexthop` (RFC 5549) and the `FROM_BGP_PEER_UNNUMBERED_V4/_V6` and `TO_BGP_PEER_UNNUMBERED_V4/_V6` route-maps. The optional `address_family` field (`v4`, `v6` or `both`, default `both`) selects which address-families are activated for the neighbor.

Internal and VoQ chassis neighbors use the `INTERNAL_PEER_UNNUMBERED` and `VOQ_CHASSIS_PEER_UNNUMBERED` peer-groups. Confederation-external unnumbered neighbors use the `PEER_EXTERNAL_UNNUMBERED` peer-group.

### Scope

This test plan covers the configuration path from CONFIG_DB through bgpcfgd to FRR:
- YANG validation of interface-keyed neighbors
- Rendering of the neighbor and the unnumbered peer-groups in FRR
- `address_family`, `admin_status`, and neighbor deletion handling
- bgpcfgd handling of neighbors added before their interface exists, and of unsupported in-place updates
- `BGP_PEER_CONFIGURED_TABLE` updates in STATE_DB
- Interaction with numbered neighbors, BBR, IDF isolation, confederation, and configuration persistence
- `BGP_INTERNAL_NEIGHBOR` and `BGP_VOQ_CHASSIS_NEIGHBOR` variants

Functional and resilience coverage (route exchange, traffic, ECMP, BFD, VRF/VNET, reboot) is in the BGP Unnumbered test plan ([sonic-net/sonic-mgmt#26874](https://github.com/sonic-net/sonic-mgmt/pull/26874)).

Existing coverage: [`tests/bgp/test_bgp_link_local.py`](../../tests/bgp/test_bgp_link_local.py) already configures `BGP_NEIGHBOR|<intf>` through CONFIG_DB for the `ethernet` and `portchannel` variants and verifies that sessions establish and routes are received. These variants are currently skipped until [sonic-net/sonic-buildimage#26960](https://github.com/sonic-net/sonic-buildimage/issues/26960) is closed. Test cases in this plan that overlap with it (test cases #1 and #4) will be implemented by extending that test rather than duplicating it.

Out of scope:
- `next-hop-self` is not rendered for unnumbered neighbors, by design.
- Route-reflector-client is not supported for unnumbered neighbors on VoQ chassis.
- Route propagation across confederation boundaries is covered by [sonic-net/sonic-mgmt#29649](https://github.com/sonic-net/sonic-mgmt/pull/29649).

### Testbed

Applicable to T0, T1, and T2 topologies, with these exceptions:
- Test case #9 applies to T1 (LeafRouter) only.
- Test case #10 applies to spine-role topologies only (`t2`, `lt2`, `lrh`, `urh`), because `idf_isolation` is only supported on SpineRouter devices.
- Test case #12 applies to T2 chassis only.
- Test case #14 requires a topology with BGP confederation configured.

### Related DUT CLI commands

| Command | Comment |
| ------- | ------- |
| Configuration commands | |
| `sudo config interface ipv6 enable use-link-local-only <intf>` | Enable IPv6 link-local-only on the interface |
| `sonic-db-cli CONFIG_DB HSET "BGP_NEIGHBOR\|<intf>" <field> <value> ...` | Add or modify an unnumbered neighbor |
| `sonic-db-cli CONFIG_DB DEL "BGP_NEIGHBOR\|<intf>"` | Delete an unnumbered neighbor |
| `sudo config apply-patch <patch.json>` | Apply a YANG-validated configuration change |
| Show commands | |
| `sonic-db-cli CONFIG_DB HGETALL "BGP_NEIGHBOR\|<intf>"` | Display the neighbor entry in CONFIG_DB |
| `sonic-db-cli STATE_DB HGETALL "BGP_PEER_CONFIGURED_TABLE\|<intf>"` | Display the neighbor entry bgpcfgd applied to FRR |
| `show runningconfiguration bgp` | Display the FRR BGP configuration rendered by bgpcfgd |
| `show ip bgp summary` / `show ipv6 bgp summary` | Display neighbor session state |

### Sample CONFIG_DB and rendered FRR configuration

CONFIG_DB:
```json
{
  "BGP_NEIGHBOR": {
    "PortChannel101": {
      "name": "spine1",
      "asn": "65200",
      "holdtime": "180",
      "keepalive": "60",
      "admin_status": "up",
      "address_family": "both"
    }
  }
}
```

Rendered FRR configuration (the `interface peer-group` line is rendered first, because FRR rejects attributes on an interface neighbor that does not exist yet):
```
router bgp 65100
  neighbor PortChannel101 interface peer-group PEER_UNNUMBERED
  neighbor PortChannel101 remote-as 65200
  neighbor PortChannel101 description spine1
  neighbor PortChannel101 timers connect 10
  address-family ipv4
    neighbor PortChannel101 activate
  exit-address-family
  address-family ipv6
    neighbor PortChannel101 activate
  exit-address-family
```

## Setup configuration

1. Remove any existing numbered `BGP_NEIGHBOR` entries for the peer on the interfaces under test.
2. Enable IPv6 link-local-only on each DUT interface used for unnumbered peering. This keeps the router interface when the last global address is removed in the next step:
   ```
   sudo config interface ipv6 enable use-link-local-only <intf>
   ```
3. Remove the IPv4 and global IPv6 addresses from each DUT interface used for unnumbered peering:
   ```
   sudo config interface ip remove <intf> <ipv4>/<prefixlen>
   sudo config interface ip remove <intf> <ipv6>/<prefixlen>
   ```
   bgpcfgd does not render `v6only` for unnumbered neighbors, so if an IPv4 address (e.g. a /31) stays on the interface, FRR derives the peer from it and peers over IPv4 instead of IPv6 link-local.
4. Configure the peer device for interface-based BGP peering on the connected interface, with IPv6 Router Advertisements and extended next-hop enabled.
5. Restore the original configuration after each test case.

## Test cases

### Test case #1 - Configure an Unnumbered Neighbor through CONFIG_DB

#### Test objective

Verify an interface-keyed `BGP_NEIGHBOR` entry is rendered by bgpcfgd into FRR and the session establishes.

Steps:
1. Add `BGP_NEIGHBOR|PortChannel101` with `asn`, `name`, default `holdtime` (180) and `keepalive` (60), and `admin_status: up`
2. Check `show runningconfiguration bgp` and `BGP_PEER_CONFIGURED_TABLE|PortChannel101` in STATE_DB
3. Check the BGP session state
4. Delete the neighbor and add it again with non-default `keepalive` and `holdtime` (e.g. 30 and 90)

Expected Result:
1. FRR contains `neighbor PortChannel101 interface peer-group PEER_UNNUMBERED`, `remote-as <asn>`, `description <name>`, and `timers connect 10`, with the `interface peer-group` line rendered before the other neighbor lines
2. With default timers, no `neighbor PortChannel101 timers <keepalive> <holdtime>` line is rendered; with non-default timers, `timers 30 90` is rendered
3. The neighbor is activated in both IPv4 and IPv6 address-families
4. STATE_DB `BGP_PEER_CONFIGURED_TABLE|PortChannel101` contains the neighbor attributes
5. The session is Established over the IPv6 link-local address
6. No bgpcfgd errors are logged in syslog

### Test case #2 - PEER_UNNUMBERED Peer-Group Definition

#### Test objective

Verify the `PEER_UNNUMBERED` peer-group and its policies are rendered correctly.

Steps:
1. Configure an unnumbered neighbor as in test case #1
2. Check `show runningconfiguration bgp` for the `PEER_UNNUMBERED` peer-group and its route-maps

Expected Result:
1. `neighbor PEER_UNNUMBERED peer-group` and `neighbor PEER_UNNUMBERED capability extended-nexthop` are present
2. In the IPv4 address-family, `PEER_UNNUMBERED` has `soft-reconfiguration inbound`, `route-map FROM_BGP_PEER_UNNUMBERED_V4 in`, and `route-map TO_BGP_PEER_UNNUMBERED_V4 out`
3. In the IPv6 address-family, `PEER_UNNUMBERED` has `soft-reconfiguration inbound`, `route-map FROM_BGP_PEER_UNNUMBERED_V6 in`, and `route-map TO_BGP_PEER_UNNUMBERED_V6 out`
4. The four route-maps exist, and `TO_BGP_PEER_UNNUMBERED_V4` / `TO_BGP_PEER_UNNUMBERED_V6` call `CHECK_IDF_ISOLATION`
5. On T0 (ToRRouter), `neighbor PEER_UNNUMBERED allowas-in 1` is present in both address-families
6. `next-hop-self` is not configured for `PEER_UNNUMBERED`

### Test case #3 - address_family Field

#### Test objective

Verify the `address_family` field controls which address-families are activated for the neighbor.

Steps:
1. Configure an unnumbered neighbor without `address_family`
2. Repeat with `address_family` set to `v4`, `v6`, and `both`, deleting the neighbor between iterations
3. For each iteration, check the rendered FRR configuration and the routes received from the peer
4. With the neighbor configured as `v4`, change `address_family` to `both` in CONFIG_DB without deleting the neighbor

Expected Result:

| `address_family` | IPv4 activated | IPv6 activated |
| ---------------- | -------------- | -------------- |
| not set | Yes | Yes |
| `v4` | Yes | No |
| `v6` | No | Yes |
| `both` | Yes | Yes |

1. Only routes of the activated address-families are received
2. The session is Established in all iterations
3. The in-place `address_family` change is not applied to FRR, because bgpcfgd only supports updating `admin_status` on an existing neighbor; bgpcfgd logs `Can't update the peer. Only 'admin_status' attribute is supported`

### Test case #4 - Supported Interface Name Types

#### Test objective

Verify all interface name types supported as `BGP_NEIGHBOR` keys are accepted and rendered.

Steps:
1. Create the interfaces under test, then configure unnumbered neighbors keyed by each supported interface type available on the testbed:
   * Ethernet, from the `PORT` table (e.g. `Ethernet0`)
   * PortChannel, from the `PORTCHANNEL` table (e.g. `PortChannel101`)
   * Vlan, from the `VLAN` table (e.g. `Vlan1000`)
   * Ethernet sub-interface from the `VLAN_SUB_INTERFACE` table, long form (e.g. `Ethernet0.10`) and short form (e.g. `Eth0.10`)
   * PortChannel sub-interface from the `VLAN_SUB_INTERFACE` table, short form only (e.g. `Po101.10`), with the `vlan` field set. The long form (e.g. `PortChannel101.10`) exceeds the 15-character sub-interface name limit.
2. Check the rendered FRR configuration and session state for each

Expected Result:
1. Each entry passes YANG validation
2. Each neighbor is rendered with `interface peer-group PEER_UNNUMBERED`
3. Sessions establish on interfaces connected to a configured peer

### Test case #5 - Invalid Neighbor Keys Are Rejected

#### Test objective

Verify YANG validation rejects invalid `BGP_NEIGHBOR` keys and values, and protects interfaces used by unnumbered neighbors.

Steps:
1. Use `config apply-patch` to add `BGP_NEIGHBOR` entries with invalid keys:
   * Malformed names (e.g. `Foo0`, `Ethernet`, `PortChannel-1`)
   * Interfaces that do not exist on the DUT (e.g. `Ethernet999`, `PortChannel999`, `Vlan3999`)
   * The reserved `Vlan4095`
2. Use `config apply-patch` to add an unnumbered neighbor with an invalid `address_family` value (e.g. `v5`)
3. With an unnumbered neighbor configured on `PortChannel101`, use `config apply-patch` to remove `PORTCHANNEL|PortChannel101`
4. Check CONFIG_DB and the rendered FRR configuration

Expected Result:
1. Each patch is rejected by YANG validation
2. Removing an interface that is referenced by an unnumbered neighbor is rejected
3. CONFIG_DB and FRR are unchanged

### Test case #6 - admin_status Down and Up

#### Test objective

Verify `admin_status` changes shut down and re-enable the unnumbered neighbor.

Steps:
1. Configure an unnumbered neighbor and wait for the session to be Established
2. Set `admin_status` to `down`
3. Set `admin_status` to `up`
4. Delete the neighbor, set `DEVICE_METADATA|localhost` `default_bgp_status` to `down`, and add the neighbor again without `admin_status`
5. Restore the original `default_bgp_status`

Expected Result:
1. With `admin_status: down`, FRR has `neighbor <intf> shutdown`, the session goes down, and routes from the neighbor are withdrawn
2. With `admin_status: up`, the shutdown is removed, the session returns to Established, and routes are reinstalled
3. With `default_bgp_status: down` and no `admin_status`, the neighbor is rendered with `neighbor <intf> shutdown`

### Test case #7 - Delete an Unnumbered Neighbor

#### Test objective

Verify deleting the `BGP_NEIGHBOR` entry removes the neighbor from FRR.

Steps:
1. Configure an unnumbered neighbor and wait for the session to be Established
2. Delete the `BGP_NEIGHBOR|<intf>` entry
3. Check the rendered FRR configuration, session state, and routing table

Expected Result:
1. The neighbor is removed from FRR
2. The `BGP_PEER_CONFIGURED_TABLE|<intf>` entry is removed from STATE_DB
3. The session is removed and routes from the neighbor are withdrawn
4. The `PEER_UNNUMBERED` peer-group definition remains
5. Re-adding the entry restores the neighbor and session

### Test case #8 - Numbered and Unnumbered Neighbors Together

#### Test objective

Verify numbered neighbors are not affected when unnumbered neighbors are configured on the same DUT.

Steps:
1. Record the rendered FRR configuration and session state of the existing numbered neighbors
2. Add one or more unnumbered neighbors
3. Compare the numbered neighbors' configuration and session state
4. Delete the unnumbered neighbors

Expected Result:
1. Numbered neighbors remain bound to `PEER_V4` / `PEER_V6` with unchanged configuration
2. Numbered sessions stay Established and their routes are unchanged throughout
3. Unnumbered and numbered sessions are Established at the same time

### Test case #9 - BBR (BGP Bounce Back Routing) with Unnumbered Neighbors

#### Test objective

Verify the BBR (BGP Bounce Back Routing) feature adds and removes `allowas-in` for `PEER_UNNUMBERED`.

On T0 (ToRRouter), `allowas-in 1` is always rendered for `PEER_UNNUMBERED` and is checked in test case #2. On T1 (LeafRouter), it depends on the BBR status.

Steps:
1. On a T1 (LeafRouter) DUT, configure an unnumbered neighbor
2. Enable BBR by setting `BGP_BBR|all` `status` to `enabled`
3. Disable BBR by setting `BGP_BBR|all` `status` to `disabled`
4. Check the rendered FRR configuration after each change

Expected Result:
1. With BBR enabled, `neighbor PEER_UNNUMBERED allowas-in 1` is present in both IPv4 and IPv6 address-families
2. With BBR disabled, `allowas-in` is removed for `PEER_UNNUMBERED`
3. The unnumbered session stays Established through the changes

### Test case #10 - IDF Isolation with Unnumbered Neighbors

#### Test objective

Verify IDF isolation applies to unnumbered neighbors through the `TO_BGP_PEER_UNNUMBERED_V4` and `TO_BGP_PEER_UNNUMBERED_V6` route-maps.

This test case runs on spine-role topologies only (`t2`, `lt2`, `lrh`, `urh`). On other device types, `idf_isolation` exits with "Operation is not supported on this platform".

Steps:
1. Configure an unnumbered neighbor and confirm IPv4 and IPv6 routes are advertised to the peer
2. Isolate the device:
   * `sudo idf_isolation isolated_no_export`
   * `sudo idf_isolation isolated_withdraw_all`
3. Check the `CHECK_IDF_ISOLATION` route-map and the IPv4 and IPv6 routes received by the peer after each step
4. Un-isolate the device:
   * `sudo idf_isolation unisolated`

Expected Result:
1. While isolated, the peer receives IPv4 and IPv6 routes according to the isolation mode, the same as numbered peers
2. After un-isolating, the peer receives the full set of routes again
3. The unnumbered session stays Established throughout

### Test case #11 - Configuration Persistence

#### Test objective

Verify unnumbered neighbors are restored from the saved configuration.

Steps:
1. Configure an unnumbered neighbor with a non-default `address_family` and wait for the session to be Established
2. Run `sudo config save -y`
3. Run `sudo config reload -y`
4. Check CONFIG_DB, the rendered FRR configuration, and session state

Expected Result:
1. The `BGP_NEIGHBOR|<intf>` entry, including `address_family`, is restored in CONFIG_DB
2. The rendered FRR configuration matches the configuration before reload
3. The session returns to Established and routes are reinstalled

### Test case #12 - Internal and VoQ Chassis Neighbor Tables (T2 only)

#### Test objective

Verify interface-keyed neighbors are accepted and rendered in the `BGP_INTERNAL_NEIGHBOR` and `BGP_VOQ_CHASSIS_NEIGHBOR` tables.

Steps:
1. On a T2 chassis, add an interface-keyed `BGP_INTERNAL_NEIGHBOR` entry
2. On a VoQ chassis, add an interface-keyed `BGP_VOQ_CHASSIS_NEIGHBOR` entry
3. Check the rendered FRR configuration and session state
4. Check that existing numbered internal and VoQ chassis neighbors are unchanged

Expected Result:
1. Each entry passes YANG validation
2. The internal neighbor is rendered with `interface peer-group INTERNAL_PEER_UNNUMBERED`. The peer-group has `capability extended-nexthop`, `allowas-in 1`, `send-community`, and the `FROM_BGP_INTERNAL_PEER_UNNUMBERED_V4/_V6` and `TO_BGP_INTERNAL_PEER_UNNUMBERED_V4/_V6` route-maps
3. The VoQ chassis neighbor is rendered with `interface peer-group VOQ_CHASSIS_PEER_UNNUMBERED`. The peer-group has `capability extended-nexthop`, `addpath-tx-all-paths`, `send-community`, and the `FROM_VOQ_CHASSIS_PEER_UNNUMBERED_V4/_V6` and `TO_VOQ_CHASSIS_PEER_UNNUMBERED_V4/_V6` route-maps. `allowas-in 1` is not rendered, because it is only added when the device type is ToRRouter and T2 linecards are SpineRouter
4. `address_family` is applied the same way as for `BGP_NEIGHBOR`
5. On VoQ chassis, the unnumbered neighbor is not configured as a route-reflector-client
6. Sessions establish where a peer is configured
7. Numbered internal and VoQ chassis neighbors and their `local_addr` validation are unchanged

### Test case #13 - Neighbor Added Before Its Interface Exists

#### Test objective

Verify bgpcfgd waits for the interface to exist before rendering an unnumbered neighbor.

Steps:
1. Write `BGP_NEIGHBOR|PortChannel102` directly to CONFIG_DB with `sonic-db-cli` (bypassing YANG validation) before `PortChannel102` exists
2. Check the rendered FRR configuration and STATE_DB
3. Create `PortChannel102`, add its member, and enable IPv6 link-local-only on it
4. Check the rendered FRR configuration, STATE_DB, and session state

Expected Result:
1. Before the interface exists, the neighbor is not rendered in FRR and has no `BGP_PEER_CONFIGURED_TABLE` entry
2. After the interface is created, bgpcfgd renders the neighbor with `interface peer-group PEER_UNNUMBERED` without a bgpcfgd restart
3. The session establishes

### Test case #14 - Confederation-External Unnumbered Neighbor

#### Test objective

Verify a confederation-external unnumbered neighbor is bound to the `PEER_EXTERNAL_UNNUMBERED` peer-group.

Steps:
1. On a DUT with `BGP_DEVICE_GLOBAL|CONFED` configured (`asn` and `peers`), add an unnumbered neighbor whose ASN is a confederation member
2. Add an unnumbered neighbor whose ASN is neither the local ASN nor a confederation member
3. Check the rendered FRR configuration and session state

Expected Result:
1. The confederation-member neighbor is bound to `PEER_UNNUMBERED`
2. The confederation-external neighbor is bound to `PEER_EXTERNAL_UNNUMBERED`
3. `PEER_EXTERNAL_UNNUMBERED` has `capability extended-nexthop` and uses the same `FROM_BGP_PEER_UNNUMBERED_V4/_V6` and `TO_BGP_PEER_UNNUMBERED_V4/_V6` route-maps as `PEER_UNNUMBERED`
4. Both sessions establish
