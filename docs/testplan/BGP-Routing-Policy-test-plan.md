# BGP Routing Policy through CONFIG_DB (frrcfgd) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/03/2026 | Khozema Miyaji | Initial version of test plan |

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
| frrcfgd | Daemon in the `bgp` container that translates CONFIG_DB routing tables into FRR commands when `DEVICE_METADATA\|localhost.frr_mgmt_framework_config` is `true` |
| bgpcfgd | Default daemon that renders FRR configuration from the minigraph-style BGP tables. Not used by this plan |
| Runtime path | frrcfgd handling a CONFIG_DB change while FRR is running, by sending `vtysh` commands |
| Startup path | FRR configuration built when the `bgp` container starts. `docker_init.sh` renders it from CONFIG_DB with the frrcfgd Jinja templates. frrcfgd replays CONFIG_DB instead only in `unified` mode with `DEVICE_METADATA\|localhost.use_template_render_for_restore` set to `false` |
| Routing config mode | `DEVICE_METADATA\|localhost.docker_routing_config_mode`: `separated` (default when not set), `split`, `split-unified`, or `unified` |
| Policy tables | `ROUTE_MAP_SET`, `ROUTE_MAP`, `PREFIX_SET`, `PREFIX`, `COMMUNITY_SET`, `EXTENDED_COMMUNITY_SET`, `AS_PATH_SET`, `TAG_SET`, `ROUTE_REDISTRIBUTE` |
| Attachment points | Fields that bind a route-map to BGP: `BGP_NEIGHBOR_AF` and `BGP_PEER_GROUP_AF` `route_map_in`, `route_map_out` and `default_rmap`, `ROUTE_REDISTRIBUTE.route_map`, `BGP_GLOBALS_AF_NETWORK.policy`, `BGP_GLOBALS_AF_AGGREGATE_ADDR.policy` |
| GCU | Generic Config Updater (`config apply-patch`), which validates the whole resulting CONFIG_DB against the SONiC YANG models |
| exabgp | BGP speaker on the PTF container that `tests/common/helpers/bgp.py` `BGPNeighbor` uses to peer with the DUT |

## Introduction

### Objective

SONiC can program FRR from CONFIG_DB in two ways. In the default mode, bgpcfgd renders a fixed data center policy from its own templates. In the FRR management framework mode, frrcfgd renders generic routing primitives from a set of policy tables. These tables are the only way to define BGP routing policy in CONFIG_DB, and they are used by GCU, by the management framework, by the cSONiC converged topologies, and by operators that run frrcfgd mode.

This test plan validates that a routing policy defined in CONFIG_DB:

1. is rendered into the FRR configuration that the tables describe, for every table and field in the YANG models;
2. has the expected effect on the routes that BGP accepts, selects, installs in APPL_DB and the ASIC, and advertises;
3. is applied correctly when it is modified or deleted at runtime, independent of the order in which the rows are written;
4. produces the same FRR configuration and the same routing result after a `bgp` container restart, config reload, or reboot, as it did at runtime;
5. is validated by YANG through GCU.

## Feature Overview

### Tables

All tables are defined in `sonic-route-map.yang`, `sonic-routing-policy-sets.yang`, and `sonic-route-common.yang`.

| Table | Key | Main fields | FRR command |
| ----- | --- | ----------- | ----------- |
| `ROUTE_MAP_SET` | `name` | (none) | Target of the route-map leafrefs |
| `ROUTE_MAP` | `name\|stmt_name` (sequence) | `route_operation` (permit/deny), `match_*`, `set_*`, `call_route_map` | `route-map <name> <permit\|deny> <seq>` |
| `PREFIX_SET` | `name` | `mode` (IPv4/IPv6) | Owner of the prefix-list |
| `PREFIX` | `set\|seq\|ip_prefix\|masklength_range` | `action` (permit/deny) | `ip\|ipv6 prefix-list <set> seq <seq> <action> <prefix> [ge <n>] [le <n>]` |
| `COMMUNITY_SET` | `name` | `set_type` (STANDARD/EXPANDED), `match_action` (ANY/ALL), `community_member` | `bgp community-list <standard\|expanded> <name> permit ...` |
| `EXTENDED_COMMUNITY_SET` | `name` | same as `COMMUNITY_SET`; members are `route-target:<x>` or `route-origin:<x>` | `bgp extcommunity-list ... permit rt\|soo ...` |
| `AS_PATH_SET` | `name` | `as_path_set_member` (regular expressions) | `bgp as-path access-list <name> permit <regex>` |
| `TAG_SET` | `name` | `tag_value` | Used by `match_tag` |
| `ROUTE_REDISTRIBUTE` | `vrf\|src_protocol\|dst_protocol\|addr_family` | `route_map`, `metric` | `redistribute <src> [metric <m>] [route-map <rm>]` under `router bgp`; `dst_protocol` must be `bgp` |

`masklength_range` is `exact` or `<min>..<max>`. `ge <min>` is rendered only when `<min>` is greater than the prefix length, and `le <max>` is always rendered. FRR then omits `le` from its running configuration when `<max>` is the address length (32 or 128).

The `ROUTE_MAP` fields handled by frrcfgd (`route_map_key_map` in `frrcfgd.py`) are:

- **Match:** `match_prefix_set`, `match_next_hop_set`, `match_interface`, `match_neighbor`, `match_tag`, `match_protocol`, `match_med`, `match_origin`, `match_local_pref`, `match_community`, `match_ext_community`, `match_as_path`, `match_src_vrf`
- **Set:** `set_origin`, `set_local_pref`, `set_next_hop`, `set_ipv6_next_hop_global`, `set_ipv6_next_hop_prefer_global`, `set_metric_action` with `set_metric`, `set_med`, `set_asn` with `set_repeat_asn`, `set_asn_list`, `set_community_inline`, `set_community_ref`, `set_ext_community_inline`, `set_ext_community_ref`
- **Flow:** `call_route_map`

`set_tag` is in the YANG model but is not in `route_map_key_map`, so it is not rendered (tracked in [sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482)).

### Two configuration paths

A policy reaches FRR in two different ways, implemented by different code:

| Path | When | Code |
| ---- | ---- | ---- |
| Runtime | A CONFIG_DB change while the `bgp` container is running | frrcfgd table handlers and `route_map_key_map`, which send `vtysh -c` commands |
| Startup, template render (default) | The `bgp` container starts (`systemctl restart bgp`, `config reload`, reboot) | `docker_init.sh` runs `sonic-cfggen` with the frrcfgd templates. On master, in `separated` and `unified` modes, it renders one integrated `/etc/frr/frr.conf` from `gen_frr.conf.j2`, which includes the frrcfgd `frr/frr.conf.j2` and `bgpd.conf.db.j2`. On 202511 in `separated` mode, it renders per-daemon files from `bgpd/gen_bgpd.conf.j2`. In both cases the policy is rendered by `bgpd.conf.db.pref_list.j2`, `bgpd.conf.db.comm_list.j2`, and `bgpd.conf.db.route_map.j2`. frrcfgd then loads its cache from CONFIG_DB and treats the rows as already applied |
| Startup, replay | Same events, in `unified` mode with `DEVICE_METADATA\|localhost.use_template_render_for_restore` set to `false` | frrcfgd replays every CONFIG_DB row through the runtime handlers |
| Startup, none | `split-unified` mode | No startup path loads the policy tables into FRR ([sonic-buildimage#29846](https://github.com/sonic-net/sonic-buildimage/pull/29846), open) |

Because the runtime path and the template render are independent implementations of the same schema, every policy test is run on both paths and the results are compared (TC-5.x).

### FRR behavior that the tests depend on

- A change to a route-map, prefix-list, community-list, or as-path access-list that is used by a neighbor is applied after the route-map delay timer (`bgp route-map delay-timer`, 5 seconds by default). Inbound changes are applied with route refresh, without a session reset.
- eBGP routes are discarded without an inbound or outbound policy when `bgp ebgp-requires-policy` is in effect (FRR default). bgpcfgd renders `no bgp ebgp-requires-policy`; frrcfgd does not (see N6).
- `ROUTE_MAP` is sent to `bgpd`, `zebra`, and `ospfd`, and `PREFIX` to `bgpd`, `zebra`, `ospfd`, and `pimd` (`frrcfgd.py` daemon table). `show ip prefix-list` therefore lists each prefix-list once per daemon.

## Existing Coverage and Gap Analysis

| Artifact | What it covers | Policy table coverage |
| -------- | -------------- | --------------------- |
| sonic-buildimage `src/sonic-frr-mgmt-framework/tests` | frrcfgd unit tests for BGP globals, neighbors, peer-groups, confederation | No test references `ROUTE_MAP`, `PREFIX_SET`, `COMMUNITY_SET`, `EXTENDED_COMMUNITY_SET`, `AS_PATH_SET`, or `TAG_SET` |
| [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) (open) | Runs the existing BGP suites in both bgpcfgd and frrcfgd modes by translating the bgpcfgd baseline into the frrcfgd schema, with a check that no route-map, prefix-list, or community-list is lost in the translation | Covers the policies that the bgpcfgd baseline uses, after translation. Does not test individual table fields, runtime changes, write order, or startup-path equivalence |
| `tests/bgp/test_frr_config_check.py`, `tests/bgp/test_frr_set_src_route_map.py`, `tests/route/test_route_map_check.py` | bgpcfgd-rendered route-maps | bgpcfgd mode only. `test_frr_config_check` skips in frrcfgd mode |
| sonic-mgmt `ansible/roles/sonic/templates/configdb.j2`, `configdb-csonic-converged.j2` | vSONiC and cSONiC neighbor configuration in frrcfgd schema | Testbed setup only |
| `docs/testplan/PrefixListMgr-Refactor-Test-Plan.md` | bgpcfgd `PREFIX_LIST` (anchor prefixes) | Different table and daemon |

So this plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No test of the FRR configuration rendered from each policy table and field. |
| G2 | No test that a CONFIG_DB policy has the expected effect on accepted, selected, installed, and advertised routes. |
| G3 | No test of runtime modification and deletion of policy rows. |
| G4 | No test of write order and field defaults. Bugs in these areas are being fixed in open PRs ([sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759)). |
| G5 | No test that the startup path produces the same policy as the runtime path. Open PR [sonic-buildimage#29912](https://github.com/sonic-net/sonic-buildimage/pull/29912) fixes one such difference. |
| G6 | No test of YANG validation of policy tables through GCU. |
| G7 | No scale test for policy tables. |

## Scope

### In scope

- All policy tables and attachment points listed in [Definition/Abbreviation](#definitionabbreviation), for IPv4 and IPv6 unicast, in the default VRF and one non-default VRF.
- Configuration through `config load`, GCU, and `config_db.json` with `config reload`, and direct CONFIG_DB writes for negative tests.
- Runtime and startup paths, in the `separated` and `unified` routing config modes.
- Checks in the FRR running configuration, BGP RIB, APPL_DB `ROUTE_TABLE`, ASIC_DB, data plane, and the routes received by the peer.

### Out of scope

- bgpcfgd mode, including `PREFIX_LIST` and the bgpcfgd data center policy.
- BGP configuration itself (`BGP_GLOBALS`, `BGP_NEIGHBOR`, peer-groups, timers), which [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) and the BGP Unnumbered test plans cover. This plan uses them only to create the sessions.
- OSPF use of route-maps and prefix-lists.
- Tables and fields that are proposed but not merged: `PROTOCOL_ROUTE_MAP` and `set_src` ([sonic-buildimage#27192](https://github.com/sonic-net/sonic-buildimage/pull/27192)), `set_on_match_*` and `ebgp_requires_policy` ([sonic-buildimage#28543](https://github.com/sonic-net/sonic-buildimage/pull/28543)), `LARGE_COMMUNITY_SET` ([sonic-buildimage#26966](https://github.com/sonic-net/sonic-buildimage/pull/26966)), `set_as_path_replace` ([sonic-buildimage#26963](https://github.com/sonic-net/sonic-buildimage/pull/26963)). The plan is extended when they merge (Q5).

## Current Implementation Notes

The following behaviors were seen on a Broadcom-based DUT running a 202511 image (FRR 10.4.1, `separated` routing config mode), and checked against the master source. N3, N4, and N5 are in the startup templates, which master uses unchanged for the default startup path in both `separated` and `unified` modes. The affected test cases describe the expected behavior. The automation marks them as expected failures with the tracking reference, and removes the mark when the implementation changes.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | When `PREFIX_SET` and `PREFIX` rows are written in one `config load`, the `PREFIX` rows are delivered first (table name order). frrcfgd drops them because the set is not yet known, and no `ip prefix-list` is created. Route-maps that match the set then match nothing. Writing the `PREFIX` rows again after the set exists creates the prefix-list. | TC-4.1, TC-4.2 | [sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759) (open) replays `PREFIX` rows when a set is registered |
| N2 | A `PREFIX_SET` without `mode`, or a `PREFIX` without `action`, is not rendered, although YANG accepts both. | TC-4.3 | [sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759) |
| N3 | On the startup path, `bgpd.conf.db.pref_list.j2` compares the range bounds as strings. `100.0.0.0/8 32..32` is rendered as `ge 32` at runtime and as `le 32` after a restart. In pre-validation this accepted two more prefixes after a restart. | TC-1.1, TC-5.1 | [sonic-buildimage#29912](https://github.com/sonic-net/sonic-buildimage/pull/29912) (open) |
| N4 | On the startup path, `bgpd.conf.db.route_map.j2` reads `set_local_preference`, but the YANG model and the runtime path use `set_local_pref`. After a restart, every `set local-preference` is missing. frrcfgd does not reapply it because its cache is loaded from CONFIG_DB at startup, so the value stays lost until the field is written again. | TC-1.7, TC-5.1, TC-7.2 | [sonic-buildimage#31321](https://github.com/sonic-net/sonic-buildimage/issues/31321) |
| N5 | On the startup path, `bgpd.conf.db.route_map.j2` compares `set_repeat_asn` (a string) with an integer. With `set_asn` and `set_repeat_asn` in any `ROUTE_MAP` row, `sonic-cfggen` fails with `TypeError: '>' not supported between instances of 'str' and 'int'`, and the FRR startup configuration is not generated. frrcfgd does not replay CONFIG_DB in the default startup path. In pre-validation on 202511, the DUT came up with no BGP configuration at all after `systemctl restart bgp`. | TC-1.7, TC-5.1 | [sonic-buildimage#31320](https://github.com/sonic-net/sonic-buildimage/issues/31320) |
| N6 | frrcfgd does not render `no bgp ebgp-requires-policy`. An eBGP neighbor without `route_map_in` (or `route_map_out`) shows `(Policy)` and accepts (or advertises) no routes. | TC-2.6, all tests (setup) | [sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482), #28543 |
| N7 | frrcfgd error messages (for example `could not find prefix-set`) were not found in the host `/var/log/syslog` during pre-validation, so failures such as N1 and N2 are silent. | TC-4.x, TC-6.2 | To be confirmed (Q3) |
| N8 | In `split-unified` mode, no startup path loads the policy tables into FRR. | TC-5.4 | [sonic-buildimage#29846](https://github.com/sonic-net/sonic-buildimage/pull/29846) (open) |

## Testbed

### Topology

The tests run on standard `sonic-mgmt` PTF topologies, with the DUT in frrcfgd mode:

- **DUT mode:** The `frr_config_mode` fixture from [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) switches the DUT to `frr_mgmt_framework` mode and back. On a DUT that runs frrcfgd natively, the tests run directly.
- **Test peers:** Two exabgp peers on the PTF, created with `tests/common/helpers/bgp.py` `BGPNeighbor`, the same way as `tests/bgp/test_bgp_update_timer.py`. Each peer has a direct eBGP session (IPv4 and IPv6) to the DUT on a test port. Using exabgp peers, not the VM neighbors, lets the test control every attribute of the announced routes, and keeps the policy under test away from the baseline sessions.
- **Data plane:** PTF sends traffic to the DUT from a third port and captures it on the peer ports.

| Topology | Use |
| -------- | --- |
| `t0`, `t1`, `t1-lag` | All test cases |
| `t1-multi-asic` | TC-8.1 |
| `t2` | TC-8.1 on a linecard |
| KVM (`vs`) | All control plane test cases (all except TC-7.x and TC-6.3) |

### Prefixes announced by the test peers

| Prefix | Attributes | Used by |
| ------ | ---------- | ------- |
| `100.64.1.0/24` | community `65100:100`, MED 10 | prefix exact, community |
| `100.64.2.0/24` | AS path `65001 65002` (prepended by the peer) | as-path |
| `100.64.3.0/24` | extended community `rt 65100:300`, origin incomplete | extcommunity, origin |
| `100.64.4.0/24`, `100.64.4.0/25`, `100.64.4.128/26` | none | ge/le ranges |
| `100.64.5.1/32`, `100.64.6.0/28` | none | `100.0.0.0/8 32..32` (N3) |
| `fc00:100:1::/64` | community `65100:100` | IPv6, community |
| `fc00:100:2::/64`, `fc00:100:3::/80` | none | IPv6 ranges |

Peer 2 announces `100.64.1.0/24` and `fc00:100:1::/64` too, for best-path tests (TC-7.2).

## Setup Configuration

The sample below is the baseline policy used by most test cases. It is applied with `config load rp_policy.json -y`, after the BGP sessions exist. Because of N1, the test writes `PREFIX_SET` before `PREFIX` (two `config load` calls) unless a test case says otherwise.

```json
{
    "PREFIX_SET": {
        "PS_V4_EXACT": {"mode": "IPv4"},
        "PS_V4_RANGE": {"mode": "IPv4"},
        "PS_V4_32": {"mode": "IPv4"},
        "PS_V6": {"mode": "IPv6"},
        "PS_LO": {"mode": "IPv4"}
    },
    "PREFIX": {
        "PS_V4_EXACT|10|100.64.1.0/24|exact": {"action": "permit"},
        "PS_V4_RANGE|10|100.64.4.0/24|25..26": {"action": "permit"},
        "PS_V4_32|10|100.0.0.0/8|32..32": {"action": "permit"},
        "PS_V6|10|fc00:100:1::/64|exact": {"action": "permit"},
        "PS_LO|10|10.1.0.1/32|exact": {"action": "permit"}
    },
    "COMMUNITY_SET": {
        "CS_100": {"set_type": "STANDARD", "match_action": "ANY", "community_member": ["65100:100"]}
    },
    "EXTENDED_COMMUNITY_SET": {
        "ECS_RT300": {"set_type": "STANDARD", "match_action": "ANY", "community_member": ["route-target:65100:300"]}
    },
    "AS_PATH_SET": {
        "AS_65001": {"as_path_set_member": ["_65001_"]}
    },
    "ROUTE_MAP_SET": {
        "RM_IN_V4": {}, "RM_IN_V6": {}, "RM_OUT": {}, "RM_REDIST": {}
    },
    "ROUTE_MAP": {
        "RM_IN_V4|10": {"route_operation": "permit", "match_prefix_set": "PS_V4_EXACT", "set_local_pref": "210"},
        "RM_IN_V4|20": {"route_operation": "permit", "match_as_path": "AS_65001", "set_local_pref": "220"},
        "RM_IN_V4|30": {"route_operation": "permit", "match_ext_community": "ECS_RT300", "set_local_pref": "230"},
        "RM_IN_V4|40": {"route_operation": "permit", "match_prefix_set": "PS_V4_RANGE", "set_med": "40"},
        "RM_IN_V4|50": {"route_operation": "permit", "match_prefix_set": "PS_V4_32", "set_local_pref": "250"},
        "RM_IN_V6|10": {"route_operation": "permit", "match_community": "CS_100", "set_local_pref": "300"},
        "RM_REDIST|10": {"route_operation": "permit", "match_prefix_set": "PS_LO"},
        "RM_OUT|10": {"route_operation": "permit", "match_prefix_set": "PS_LO",
                      "set_community_inline": ["65200:10"], "set_med": "77",
                      "set_asn": "65200", "set_repeat_asn": "2"}
    },
    "BGP_NEIGHBOR_AF": {
        "default|<peer1_v4>|ipv4_unicast": {"admin_status": "up", "route_map_in": ["RM_IN_V4"],
                                           "route_map_out": ["RM_OUT"], "send_community": "both"},
        "default|<peer1_v6>|ipv6_unicast": {"admin_status": "up", "route_map_in": ["RM_IN_V6"]}
    },
    "ROUTE_REDISTRIBUTE": {
        "default|connected|bgp|ipv4": {"route_map": ["RM_REDIST"]}
    }
}
```

Notes on the sample:

- `admin_status` in `BGP_NEIGHBOR_AF` must be `up` or `down` (YANG `stypes:admin_status`). frrcfgd also accepts `true` and `false`, but GCU then rejects every patch on the DUT, because GCU validates the whole CONFIG_DB.
- `ROUTE_MAP_SET` rows are needed for YANG validity: `ROUTE_REDISTRIBUTE.route_map` and the attachment points are leafrefs to `ROUTE_MAP_SET`.
- `RM_OUT|10` uses `set_asn` with `set_repeat_asn`, which triggers N5 on the startup path. Test cases that are not about N5 remove these two fields before a restart.

The expected result of the sample at runtime, which pre-validation confirmed, is:

| Prefix | Expected |
| ------ | -------- |
| `100.64.1.0/24` | accepted, local-preference 210 |
| `100.64.2.0/24` | accepted, local-preference 220 |
| `100.64.3.0/24` | accepted, local-preference 230 |
| `100.64.4.0/25`, `100.64.4.128/26` | accepted, MED 40 |
| `100.64.5.1/32` | accepted, local-preference 250 |
| `100.64.4.0/24`, `100.64.6.0/28` | denied (implicit deny) |
| `fc00:100:1::/64` | accepted, local-preference 300 |
| `fc00:100:2::/64`, `fc00:100:3::/80` | denied |
| Advertised to peer 1 | only `10.1.0.1/32` (Loopback0), with AS path `<dut_asn> <dut_asn> <dut_asn>`, MED 77, community `65200:10` |

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Configure | `config load <file> -y`, `config apply-patch <file>`, `sonic-db-cli CONFIG_DB HSET/DEL` |
| Validate only | `config apply-patch -d <file>` |
| FRR configuration | `vtysh -c "show running-config"` (route-maps, prefix-lists, community-lists, as-path lists are outside `router bgp`) |
| Route-map state | `vtysh -c "show route-map <name>"` |
| Prefix-lists | `vtysh -c "show ip prefix-list"`, `vtysh -c "show ipv6 prefix-list"` |
| Received and accepted routes | `vtysh -c "show bgp ipv4 unicast"`, `vtysh -c "show bgp ipv4 unicast <prefix> json"` |
| Advertised routes | `vtysh -c "show bgp ipv4 unicast neighbors <peer> advertised-routes"` |
| Session policy state | `vtysh -c "show bgp summary"` (`(Policy)` means no policy, see N6) |
| Startup render | On master: `docker exec bgp sonic-cfggen -d -y /etc/sonic/constants.yml -T /usr/local/sonic/frrcfgd -t /usr/share/sonic/templates/gen_frr.conf.j2,<out>`, the same command as `docker_init.sh`. On 202511 in `separated` mode, render `bgpd/gen_bgpd.conf.j2` and add `-t /usr/local/sonic/frrcfgd/bfdd.conf.j2,<out2>`, which puts the frrcfgd template directory in the search path as `docker_init.sh` does |
| APPL_DB | `sonic-db-cli APPL_DB EXISTS "ROUTE_TABLE:<prefix>"` (host routes are stored without `/32` or `/128`) |
| ASIC_DB | `sonic-db-cli ASIC_DB KEYS "*ROUTE_ENTRY*"` and check the `dest` field |

## Test Cases

Unless a test case says otherwise:

- The baseline policy is applied, and both exabgp peers announce the prefixes in [Testbed](#testbed).
- **Render check:** The FRR running configuration contains exactly the commands that the rows describe, and no others.
- **Route check:** The BGP RIB, APPL_DB `ROUTE_TABLE`, and ASIC_DB contain exactly the accepted prefixes, with the expected attributes in the RIB.
- Each check waits up to 15 seconds (route-map delay timer plus route refresh).
- Each test case removes the rows it added, and checks that FRR no longer has the corresponding commands.

### 1. Policy Tables and Fields

#### TC-1.1 Prefix sets and ranges

- **Parametrize:** `entry` takes these values:

  | Entry | Expected FRR command | Accepted test prefixes |
  | ----- | -------------------- | ---------------------- |
  | `100.64.1.0/24\|exact` | `permit 100.64.1.0/24` | `/24` only |
  | `100.64.4.0/24\|25..26` | `permit 100.64.4.0/24 ge 25 le 26` | `/25`, `/26` |
  | `100.64.4.0/24\|24..26` | `permit 100.64.4.0/24 le 26` | `/24`, `/25`, `/26` |
  | `100.0.0.0/8\|32..32` | `permit 100.0.0.0/8 ge 32` | `100.64.5.1/32` only |
  | `100.0.0.0/8\|24..28` | `permit 100.0.0.0/8 ge 24 le 28` | `/24`, `/25`, `/26`, `/28` |
  | `fc00:100::/32\|64..64` | `permit fc00:100::/32 ge 64 le 64` | `/64` only |
  | `fc00:100::/32\|80..128` | `permit fc00:100::/32 ge 80` | `/80` only |
  | `fc00::/9\|10..64` | `permit fc00::/9 ge 10 le 64` | `/64` only |
  | `action deny` before a broader permit | `deny ...` then `permit ...` | prefixes in the deny range are rejected |

- **Steps:**
  1. Write a `PREFIX_SET` and one `PREFIX` entry, and a route-map `RM_T|10 permit match_prefix_set <set>` bound as `route_map_in`.
  2. Restart the `bgp` container (startup path), and repeat the checks.
- **Expected:**
  - After step 1, the render check and route check pass.
  - After step 2, the FRR command and the accepted prefixes are the same as after step 1.
- **Current behavior (N3):** The entries where the lower bound and the prefix length have a different text order and number order (`100.0.0.0/8 32..32`, `100.0.0.0/8 24..28`, `fc00::/9 10..64`) render `le` without `ge` after the restart. With `/8 32..32`, pre-validation accepted `100.64.4.0/24` and `100.64.6.0/28` after the restart. For `/8 24..28` and `/9 10..64` only the rendering changes, because no test prefix is shorter than the lower bound; the test checks the rendering for them.

#### TC-1.2 Community sets

- **Parametrize:** `set_type` takes `STANDARD` and `EXPANDED` (member `^65100:1.*$`), and `match_action` takes `ANY` and `ALL`, with members `65100:100` and `65100:999`.
- **Steps:** Bind `RM_T|10 permit match_community <set>` and have peer 1 announce routes with:
  - only `65100:100`
  - both communities
  - no community
- **Expected:**
  - `STANDARD` renders `bgp community-list standard <set> seq <n> permit <member>`, and `EXPANDED` renders `bgp community-list expanded <set> ...`.
  - With `ANY`, each member is one line and a route with either community is accepted.
  - With `ALL`, all members are on one line and only a route that has every member is accepted.

#### TC-1.3 Extended community sets

- **Parametrize:** members `route-target:65100:300`, `route-origin:65100:300`, and both; `match_action` `ANY` and `ALL`.
- **Steps:** Bind `RM_T|10 permit match_ext_community <set>`. Peer 1 announces routes with `rt 65100:300`, `soo 65100:300`, and neither.
- **Expected:** The community-list renders `rt` and `soo` members correctly, and the route check matches the members.

#### TC-1.4 AS path sets

- **Parametrize:** members `_65001_`, `^65100$`, `_6500[0-9]_`, and two members in one set.
- **Expected:** One `bgp as-path access-list <set> seq <n> permit <regex>` per member, and routes are accepted according to the regular expressions.

#### TC-1.5 Route-map match fields

- **Parametrize:** each match field, with a value that matches one test prefix:
  - `match_prefix_set` with an IPv4 set and with an IPv6 set
  - `match_next_hop_set`
  - `match_community`, `match_ext_community`, `match_as_path`
  - `match_med`, `match_origin`, `match_local_pref`
  - `match_neighbor`
  - `match_tag` (with `TAG_SET`, on a `redistribute static` route-map)
  - `match_interface` and `match_protocol` (on the zebra route-map path), `match_src_vrf` (with the VRF test case TC-2.7)
- **Expected:** One `match ...` line with the expected syntax, and only the matching prefix is accepted.
- **Note:** `match_next_hop_set` with an IPv6 set renders `match ip next-hop prefix-list` (a comment in `frrcfgd.py` says FRR does not support the IPv6 form). The test checks this rendering and that FRR does not reject it.

#### TC-1.6 Route-map flow: deny, implicit deny, and call

- **Steps:**
  1. Add `RM_IN_V4|5 deny match_prefix_set PS_V4_EXACT`.
  2. Remove it, and add `call_route_map RM_SUB` to `RM_IN_V4|10`, where `RM_SUB|10 permit set_med 55`.
- **Expected:**
  - After step 1, `100.64.1.0/24` is rejected, and the other prefixes are not affected. Prefixes that match no sequence are rejected (implicit deny).
  - After step 2, `call RM_SUB` is rendered and `100.64.1.0/24` has local-preference 210 and MED 55.

#### TC-1.7 Route-map set fields

- **Parametrize:** each set field, on the inbound route-map (attribute visible in the DUT RIB) or the outbound route-map (attribute visible at the exabgp peer):

  | Field | Direction | Expected attribute |
  | ----- | --------- | ------------------ |
  | `set_local_pref` | in | local-preference |
  | `set_med` | in, out | MED |
  | `set_metric_action` with `set_metric`: `METRIC_SET_VALUE`, `METRIC_ADD_VALUE`, `METRIC_SUBTRACT_VALUE` | in | MED set, increased, decreased |
  | `set_origin` | in | origin |
  | `set_asn` with `set_repeat_asn` | out | AS path prepended `set_repeat_asn` times |
  | `set_asn_list` | out | AS path prepended with the list |
  | `set_community_inline`, `set_community_ref` | out | communities |
  | `set_ext_community_inline`, `set_ext_community_ref` | out | `rt` and `soo` extended communities |
  | `set_next_hop`, `set_ipv6_next_hop_global`, `set_ipv6_next_hop_prefer_global` | in | next hop in the RIB and APPL_DB |
  | `set_tag` | in | Not rendered ([sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482)). The test checks that no command is rendered and that frrcfgd does not fail |

- **Steps:** Apply the field, check the attribute, restart the `bgp` container, and check again.
- **Expected:** The same attribute before and after the restart.
- **Current behavior:**
  - `set_local_pref` is lost after the restart (N4).
  - `set_asn` with `set_repeat_asn` makes the startup render fail, and the DUT comes up without BGP configuration (N5).

### 2. Attachment Points

#### TC-2.1 Neighbor inbound and outbound policy

- **Steps:** Apply the baseline. Check the received routes on the DUT and the routes that peer 1 receives.
- **Expected:** The results in the [Setup Configuration](#setup-configuration) table. Peer 2, which has no policy, is covered by TC-2.6.

#### TC-2.2 Peer-group policy

- **Steps:** Create `BGP_PEER_GROUP|default|PG_T` and `BGP_PEER_GROUP_AF|default|PG_T|ipv4_unicast` with `route_map_in` `RM_IN_V4`, and make peer 2 a member. Then set `route_map_in` on `BGP_NEIGHBOR_AF` of peer 2 to a different route-map.
- **Expected:**
  - The peer-group policy is rendered under the peer-group and applied to peer 2.
  - The neighbor policy overrides the peer-group policy for peer 2.
  - Removing the neighbor policy restores the peer-group policy.

#### TC-2.3 Redistribution with a route-map

- **Parametrize:** `src_protocol` takes `connected` and `static` (with a `STATIC_ROUTE` blackhole route), `addr_family` takes `ipv4` and `ipv6`, with and without `metric`.
- **Expected:**
  - `redistribute <src> [metric <m>] route-map <rm>` under the address family.
  - Only the prefixes that the route-map permits are in the BGP table and advertised to peer 1. Pre-validation: only Loopback0 out of all connected prefixes.
- **Negative:** `dst_protocol` other than `bgp` is not rendered (frrcfgd logs that only `bgp` is supported).

#### TC-2.4 Network and aggregate policy

- **Steps:** Add `BGP_GLOBALS_AF_NETWORK|default|ipv4_unicast|10.250.0.0/24` with `policy` `RM_NET` (sets community `65200:20`), and `BGP_GLOBALS_AF_AGGREGATE_ADDR|default|ipv4_unicast|100.64.0.0/16` with `policy` `RM_AGG` (sets MED 99) and `summary_only` `true`.
- **Expected:** `network ... route-map RM_NET` and `aggregate-address ... summary-only route-map RM_AGG` are rendered, and peer 1 receives the routes with the attributes. With `summary_only`, the more specific routes are not advertised.

#### TC-2.5 Default-originate with a route-map

- **Steps:** Set `default_rmap` `RM_DEF` on `BGP_NEIGHBOR_AF` of peer 1, where `RM_DEF|10 permit set_community_inline 65200:30`.
- **Expected:** `neighbor <peer> default-originate route-map RM_DEF`, and peer 1 receives `0.0.0.0/0` with community `65200:30`.

#### TC-2.6 eBGP neighbor without policy

- **Steps:** Peer 2 has no `route_map_in` and no `route_map_out`.
- **Expected (target behavior):** The DUT's behavior without policy is the same in frrcfgd mode as in bgpcfgd mode, or it is controlled by a CONFIG_DB field.
- **Current behavior (N6):** `show bgp summary` shows `(Policy)` for peer 2 in both directions, and no route is accepted or advertised.

#### TC-2.7 Non-default VRF

- **Steps:** Create `VRF|Vrf_rp`, bind a test port to it, and repeat TC-2.1 and TC-2.3 with `BGP_GLOBALS|Vrf_rp`, VRF-keyed neighbor and redistribute rows, and `match_src_vrf`.
- **Expected:** The policy is rendered under `router bgp <asn> vrf Vrf_rp`, and the routes are installed in the VRF only.

### 3. Runtime Modification and Deletion

#### TC-3.1 Modify match and set values

- **Steps:** Change `set_local_pref` of `RM_IN_V4|10` to `211`, change a `community_member`, and add a `PREFIX` entry to `PS_V4_EXACT`.
- **Expected:**
  - Each change is rendered, and the route check reflects it within 15 seconds.
  - The BGP sessions are not reset (session uptime continues). The DUT sends a route refresh to the peer.

#### TC-3.2 Change route_operation

- **Steps:** Change `RM_IN_V4|40` from `permit` to `deny`, and back.
- **Expected:** `route-map RM_IN_V4 deny 40` with the same match and set clauses. `100.64.4.0/25` and `100.64.4.128/26` are rejected, then accepted again with MED 40.

#### TC-3.3 Add and delete sequences and route-maps

- **Steps:**
  1. Delete `RM_IN_V4|50`.
  2. Delete all rows of `RM_OUT` while it is bound as `route_map_out`.
  3. Add them back.
- **Expected:**
  - After step 1, `route-map RM_IN_V4 permit 50` is removed and `100.64.5.1/32` is rejected.
  - After step 2, FRR has no `route-map RM_OUT`, and peer 1 receives no routes, because FRR treats a missing route-map as deny-all.
  - After step 3, the advertisement is restored.

#### TC-3.4 Unbind and rebind policy

- **Steps:** Remove `route_map_in` from `BGP_NEIGHBOR_AF` of peer 1, then add it back.
- **Expected:** `neighbor <peer> route-map RM_IN_V4 in` is removed, then added. While it is removed, the result is the same as TC-2.6. Pre-validation confirmed `(Policy)` after the removal.

#### TC-3.5 Delete a referenced set

- **Steps:**
  1. With GCU, try to remove `PREFIX_SET|PS_V4_EXACT` while `RM_IN_V4|10` references it.
  2. With a direct CONFIG_DB write, delete the `PREFIX` rows and the `PREFIX_SET` row.
- **Expected:**
  - After step 1, GCU rejects the patch because of the leafref, and nothing changes.
  - After step 2, the `ip prefix-list PS_V4_EXACT` lines are removed from FRR, and `100.64.1.0/24` is rejected.
- **Note:** The 202511 source deletes the set from frrcfgd's cache but does not send `no ip prefix-list` for a `PREFIX_SET` deletion. Removal of the individual `PREFIX` rows does. The test checks the FRR configuration after each step (Q4).

### 4. Write Order and Defaults

#### TC-4.1 All tables in one write

- **Steps:** Apply the whole baseline, including `PREFIX_SET` and `PREFIX`, in one `config load`.
- **Expected:** The same render check and route check as the two-step setup.
- **Current behavior (N1):** No `ip prefix-list` is created, all prefix-set matches fail, and only `100.64.2.0/24`, `100.64.3.0/24`, and `fc00:100:1::/64` are accepted. Nothing is logged in the host syslog (N7).

#### TC-4.2 Dependency order

- **Parametrize:** `order` takes these values:
  - route-map before the referenced sets
  - `PREFIX` before `PREFIX_SET` (separate writes)
  - binding (`route_map_in`) before the route-map
  - `ROUTE_REDISTRIBUTE` before `BGP_GLOBALS`
- **Expected:** After all rows are written, the render check and route check are the same as with the dependency order. In particular, a route-map written before its prefix-set must still render `match ip address prefix-list` (frrcfgd chooses `ip` or `ipv6` from the set mode).

#### TC-4.3 Field defaults

- **Parametrize:** `PREFIX_SET` without `mode`; `PREFIX` without `action`.
- **Expected:** The defaults are applied (`mode` IPv4, `action` permit), so the prefix-list is created.
- **Current behavior (N2):** Neither is rendered.

### 5. Startup Path

#### TC-5.1 bgp container restart

- **Steps:**
  1. Apply the baseline policy (without `set_repeat_asn`, see step 4). Save the FRR running configuration, the RIB, and the routes received by peer 1.
  2. Run `systemctl restart bgp`, and wait for the sessions to be established.
  3. Compare with step 1.
  4. Add `set_asn` and `set_repeat_asn` to `RM_OUT|10`, and repeat steps 2 and 3.
- **Expected:**
  - After step 3, the route-maps, prefix-lists, community-lists, as-path lists, and their bindings are the same, and the RIB and the advertised routes are the same.
  - After step 4, the same.
  - frrcfgd changes nothing in FRR after the restart unless CONFIG_DB changes.
- **Current behavior:**
  - N3: `PS_V4_32` changes to `le 32` and two more prefixes are accepted.
  - N4: all local-preference values are lost and stay lost.
  - N5: after step 4, `sonic-cfggen` fails, `/etc/frr/bgpd.conf` keeps its old content, and FRR has no BGP configuration.

#### TC-5.2 config reload

- **Steps:** `config save -y`, then `config reload -y`.
- **Expected:** As TC-5.1.

#### TC-5.3 Reboot

- **Parametrize:** `reboot_type` takes `cold`, `fast`, and `warm`.
- **Expected:**
  - As TC-5.1 after the reboot.
  - For `warm`, traffic to the accepted prefixes continues during the reboot, and no denied prefix is installed in the ASIC at any time during the reboot.

#### TC-5.4 Routing config modes

- **Parametrize:** `docker_routing_config_mode` takes `separated`, `unified` (with `DEVICE_METADATA|localhost.use_template_render_for_restore` both `true` and `false`), and `split-unified`.
- **Steps:** Run TC-5.1 in each mode.
- **Expected:** The same result in each mode.
- **Current behavior:**
  - `separated`, and `unified` with `use_template_render_for_restore` `true` (the default): the template render is used, so N3, N4, and N5 apply.
  - `unified` with `use_template_render_for_restore` `false`: frrcfgd replays CONFIG_DB through the runtime handlers, so N3, N4, and N5 do not apply. The replay processes the tables in a fixed order, so the test also checks that the replay renders `PREFIX` rows (see N1).
  - `split-unified` (N8): FRR has no policy after the restart.

### 6. Validation and Robustness

#### TC-6.1 YANG validation through GCU

- **Parametrize:** `invalid_change` takes these values:
  - `match_prefix_set` referencing a set that does not exist
  - `route_map_in` referencing a route-map that does not exist in `ROUTE_MAP_SET`
  - `route_operation` `allow`
  - `PREFIX_SET` `mode` `ipv4` (wrong case)
  - `masklength_range` `33..40` for an IPv4 prefix, and `26..25`
  - `community_member` `65100`
  - `match_action` `SOME`
- **Steps:** For each change, run `config apply-patch`, then apply a valid patch.
- **Expected:**
  - Each invalid patch fails with a `sonic_yang` error that names the value, and CONFIG_DB does not change. Pre-validation: `Leafref ... of value "PS_DOES_NOT_EXIST" points to a non-existing leaf`.
  - The valid patch succeeds and is rendered. Pre-validation: a GCU patch that added `RM_IN_V4|60` was rendered with its match and set clauses.

#### TC-6.2 Invalid data written directly

- **Steps:** Write the invalid values of TC-6.1 with `sonic-db-cli`, then write a valid row.
- **Expected:**
  - frrcfgd does not send a command that FRR rejects, and logs an error for each invalid row.
  - frrcfgd keeps running, and the valid row is rendered.
  - The rows are deleted at the end of the test, because one invalid row makes every later GCU patch fail.

#### TC-6.3 Scale

- **Parametrize:** `scale` takes 1000 `PREFIX` entries in 100 sets, 200 `ROUTE_MAP` sequences, and 100 community sets.
- **Steps:** Apply with GCU, restart the `bgp` container, then remove.
- **Expected:**
  - The render check passes within 120 seconds for apply and for the restart.
  - frrcfgd and bgpd CPU and memory return to the baseline after removal.
  - No errors in syslog.

### 7. Data Plane

#### TC-7.1 Accepted and denied routes in the ASIC

- **Steps:** Send traffic from the PTF to one address in each test prefix.
- **Expected:**
  - Traffic to accepted prefixes is received on the port of the announcing peer.
  - Traffic to denied prefixes is not forwarded to that peer (it follows the default route or is dropped).
  - APPL_DB and ASIC_DB match the RIB. Pre-validation confirmed the ASIC route entries for six accepted prefixes and none for the two denied prefixes.

#### TC-7.2 Best path selection from policy

- **Steps:**
  1. Peer 1 and peer 2 both announce `100.64.1.0/24`. Bind `RM_IN_V4` to peer 1 only (local-preference 210), and a permit-all route-map to peer 2.
  2. Send traffic to `100.64.1.1`.
  3. Change the local-preference of peer 2's route-map to 300.
  4. Restart the `bgp` container.
- **Expected:**
  - After step 2, the next hop in APPL_DB is peer 1 and all traffic is received on peer 1's port.
  - After step 3, the next hop changes to peer 2 and traffic moves to peer 2's port.
  - After step 4, the next hop is still peer 2.
- **Current behavior (N4):** After step 4, both routes have local-preference 100, and the best path depends on the other tie-breakers.

### 8. Multi-ASIC

#### TC-8.1 Per-namespace policy

- **Steps:** Apply a different `RM_IN_V4` in the CONFIG_DB of `asic0` and `asic1` (`sonic-db-cli -n asicN` or GCU with the namespace), and announce the same prefixes to a peer on each ASIC.
- **Expected:** Each namespace's FRR has only its own policy, and the route check passes per namespace.

## Requirements Traceability

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | Every policy table and field in the YANG models is rendered to the matching FRR command, or the field is documented as not rendered. | TC-1.1 to TC-1.7 |
| R2 | The rendered policy has the expected effect on accepted routes and on route attributes, for IPv4 and IPv6. | TC-1.x, TC-2.1, TC-7.1 |
| R3 | Policy is applied at every attachment point: neighbor, peer-group, redistribution, network, aggregate, default-originate, and in a non-default VRF. | TC-2.1 to TC-2.5, TC-2.7 |
| R4 | The behavior of an eBGP neighbor without policy is defined and controllable. | TC-2.6 |
| R5 | Runtime modification and deletion are applied without a session reset, and deletion of referenced objects is handled. | TC-3.1 to TC-3.5 |
| R6 | The result does not depend on the order in which CONFIG_DB rows are written, and YANG defaults are applied. | TC-4.1 to TC-4.3 |
| R7 | The startup path produces the same FRR configuration and the same routing result as the runtime path, in every routing config mode. | TC-1.1, TC-1.7, TC-5.1 to TC-5.4, TC-7.2 |
| R8 | Invalid policy is rejected by YANG through GCU, and invalid data written directly does not break frrcfgd. | TC-6.1, TC-6.2 |
| R9 | Policy scales to the target size. | TC-6.3 |
| R10 | Policy controls forwarding in the ASIC. | TC-7.1, TC-7.2 |
| R11 | Policy is applied per ASIC namespace. | TC-8.1 |

## Topology Applicability Matrix

| Test case | t0 | t1 / t1-lag | t1-multi-asic | t2 | KVM |
| --------- | -- | ----------- | ------------- | -- | --- |
| TC-1.x | Y | Y | Y | Y | Y |
| TC-2.x | Y | Y | Y | Y | Y |
| TC-3.x | Y | Y | Y | Y | Y |
| TC-4.x | Y | Y | Y | Y | Y |
| TC-5.1, TC-5.2, TC-5.4 | Y | Y | Y | Y | Y |
| TC-5.3 | Y | Y | Y | Y (cold only) | N |
| TC-6.1, TC-6.2 | Y | Y | Y | Y | Y |
| TC-6.3 | Y | Y | N | Y | N |
| TC-7.x | Y | Y | Y | Y | N |
| TC-8.1 | N | N | Y | Y | N |

## Automation Notes

- **Location:** A new directory `tests/bgp/routing_policy/` with:
  - `conftest.py`: exabgp peers, baseline policy, and helpers
  - `test_policy_tables.py`: TC-1.x, TC-2.x
  - `test_policy_runtime.py`: TC-3.x, TC-4.x
  - `test_policy_startup.py`: TC-5.x
  - `test_policy_validation.py`: TC-6.x
  - `test_policy_dataplane.py`: TC-7.x, TC-8.1
- **Mode:** The modules use the `frr_config_mode` fixture from [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) restricted to `frr_mgmt_framework`, or skip when the DUT cannot run frrcfgd.
- **Peers:**
  - `BGPNeighbor` from `tests/common/helpers/bgp.py` supports only the AS path in `announce_route`. The plan adds optional `community`, `extended-community`, `med`, and `origin` to the announced route, which exabgp supports in the same `announce route` command.
  - Routes advertised by the DUT are checked with `show bgp ... advertised-routes` and with the received routes logged by exabgp.
- **Render check:** A helper parses `show running-config` into sets of route-map, prefix-list, community-list, and as-path entries, so that the comparison does not depend on line order. FRR may print route-map sequences of different types in a different order (pre-validation showed `deny 40` before `permit 10`).
- **Startup render check:** TC-5.x first renders the startup templates with `sonic-cfggen` into a temporary file (see the command in [Related DUT CLI Commands](#related-dut-cli-commands)) and compares them with the runtime configuration. A failure such as N5 is then reported as a render error instead of a missing BGP configuration.
- **Expected failures:** N1 to N8 use `conditional_mark` entries with the tracking PR or issue, so that they are removed when the fix is merged.
- **Restart rate:** `bgp.service` has `StartLimitBurst=3` in 20 minutes. TC-5.x run `systemctl reset-failed bgp` before each restart, or group restarts, to avoid `start-limit-hit`. This was hit during pre-validation.
- **Loganalyzer:** Expected frrcfgd error messages for TC-6.2 are added to the ignore list for that test only.
- **Pre-validation:** On a Broadcom-based DUT running a 202511 image (FRR 10.4.1, `separated` mode), back to back with a second SONiC device as the BGP peer, the following were run:
  - TC-1.1 (exact, `25..26`, `/8 32..32` at runtime and after restart), TC-1.2 (STANDARD, ANY), TC-1.3 (route-target), TC-1.4
  - TC-1.5 and TC-1.7 for `match_prefix_set`, `match_community`, `match_ext_community`, `match_as_path`, `set_local_pref`, `set_med`, `set_community_inline`, `set_asn` with `set_repeat_asn`
  - TC-2.1, TC-2.3 (connected, IPv4), TC-2.6
  - TC-3.2, TC-3.3 (sequence delete), TC-3.4
  - TC-4.1, TC-4.3, TC-5.1, TC-6.1 (leafref), and TC-7.1 (APPL_DB and ASIC_DB, without traffic)

  The other test cases need the PTF testbed or other images and were not pre-validated.

## Open Questions for Reviewers

1. **Q1 Startup path design:** Should the startup path in `separated` mode keep rendering policy from the Jinja templates, or should frrcfgd replay CONFIG_DB at startup in all modes (as `unified` mode can)? A single path would remove the class of differences in N3, N4, and N5. The plan tests the equivalence either way.
2. **Q2 eBGP without policy (N6):** Is the expected frrcfgd behavior to keep FRR's `ebgp-requires-policy` default, or to match bgpcfgd? [sonic-buildimage#28543](https://github.com/sonic-net/sonic-buildimage/pull/28543) adds `BGP_GLOBALS.ebgp_requires_policy`. TC-2.6 will test that field when it merges.
3. **Q3 Logging (N7):** Where should frrcfgd errors appear on the host? If they are expected in `/var/log/syslog`, TC-4.x and TC-6.2 will check for them.
4. **Q4 Deleting a referenced set:** What is the expected FRR state after a `PREFIX_SET` row is deleted while its `PREFIX` rows remain?
5. **Q5 New fields:** Should the plan add the tables and fields from the open PRs (`PROTOCOL_ROUTE_MAP`, `set_src`, `set_on_match_*`, `LARGE_COMMUNITY_SET`, `set_as_path_replace`) now, marked as pending, or after they merge?
6. **Q6 Scale target:** Is there a target size for policy tables on T0, T1, and T2?

## References

- [sonic-route-map.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-route-map.yang), [sonic-routing-policy-sets.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-routing-policy-sets.yang), [sonic-route-common.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-route-common.yang)
- [frrcfgd.py](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py) and [frrcfgd templates](https://github.com/sonic-net/sonic-buildimage/tree/master/src/sonic-frr-mgmt-framework/templates/bgpd)
- [docker_init.sh](https://github.com/sonic-net/sonic-buildimage/blob/master/dockers/docker-fpm-frr/docker_init.sh)
- [SONiC FRR-BGP Extended Unified Configuration Management Framework HLD](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/SONiC_Design_Doc_Unified_FRR_Mgmt_Interface.md)
- [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461): Dual-mode (bgpcfgd and frr_mgmt_framework) test support
- [sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482): frrcfgd parity gaps with bgpcfgd
- [sonic-buildimage#28543](https://github.com/sonic-net/sonic-buildimage/pull/28543): frrcfgd BGP feature parity
- [sonic-buildimage#29846](https://github.com/sonic-net/sonic-buildimage/pull/29846): Replay CONFIG_DB routing tables at startup in split-unified mode
- [sonic-buildimage#29912](https://github.com/sonic-net/sonic-buildimage/pull/29912): Compare PREFIX masklength bounds as numbers in pref_list.j2
- [sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759): Apply declared defaults for prefix-set mode and prefix action
- [sonic-buildimage#14183](https://github.com/sonic-net/sonic-buildimage/pull/14183): Fix incorrect rendering of route-map references
- [FRR route-map documentation](https://docs.frrouting.org/en/latest/routemap.html), [FRR BGP documentation](https://docs.frrouting.org/en/latest/bgp.html)
