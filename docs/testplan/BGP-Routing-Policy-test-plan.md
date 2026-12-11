# BGP Routing Policy through CONFIG_DB (frrcfgd) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/03/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/06/2026 | Khozema Miyaji | Self-review against master: test loopback and AS path fixed, test peers outside peer-groups, schema and FRR rejections split, reboot save and restore steps, N9 to N15, field coverage inventory, TC-2.8 |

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
| Policy tables | `ROUTE_MAP_SET`, `ROUTE_MAP`, `PREFIX_SET`, `PREFIX`, `COMMUNITY_SET`, `EXTENDED_COMMUNITY_SET`, `AS_PATH_SET`, `ROUTE_REDISTRIBUTE` |
| Attachment points | Fields that bind a route-map to BGP: `BGP_NEIGHBOR_AF` and `BGP_PEER_GROUP_AF` `route_map_in`, `route_map_out`, `default_rmap` (with `send_default_route`), and `unsuppress_map_name`; `ROUTE_REDISTRIBUTE.route_map`; `BGP_GLOBALS_AF_NETWORK.policy`; `BGP_GLOBALS_AF_AGGREGATE_ADDR.policy`; `BGP_GLOBALS_AF.route_download_filter` (`table-map`) and `import_vrf_route_map` |
| GCU | Generic Config Updater (`config apply-patch`), which validates the whole resulting CONFIG_DB against the SONiC YANG models |
| exabgp | BGP speaker on the PTF container. The test module starts it with the `ptfhost.exabgp` module (`ansible/library/exabgp.py`) |

## Introduction

### Objective

SONiC can program FRR from CONFIG_DB in two ways. In the default mode, bgpcfgd renders a fixed data center policy from its own templates. In the FRR management framework mode, frrcfgd renders generic routing primitives from a set of policy tables. These tables are the only way to define BGP routing policy in CONFIG_DB, and they are used by GCU, by the management framework, by the cSONiC converged topologies, and by operators that run frrcfgd mode.

This test plan validates that a routing policy defined in CONFIG_DB:

1. is rendered into the FRR configuration that the tables describe, for every field in the [Field coverage inventory](#field-coverage-inventory) that is not marked as not covered;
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
| `PREFIX_SET` | `name` | `mode` (IPv4/IPv6, YANG default `IPv4`) | Owner of the prefix-list |
| `PREFIX` | `set\|seq\|ip_prefix\|masklength_range` (`PREFIX_LIST`) or `set\|ip_prefix\|masklength_range` (`PREFIX_NOSEQ_LIST`) | `action` (permit/deny, no YANG default) | `ip\|ipv6 prefix-list <set> [seq <seq>] <action> <prefix> [ge <n>] [le <n>]` |
| `COMMUNITY_SET` | `name` | `set_type` (STANDARD/EXPANDED), `match_action` (ANY/ALL), `community_member`, `action` | `bgp community-list <standard\|expanded> <name> permit ...` |
| `EXTENDED_COMMUNITY_SET` | `name` | same as `COMMUNITY_SET`; members are `route-target:<x>` or `route-origin:<x>` | `bgp extcommunity-list ... permit rt\|soo ...` |
| `AS_PATH_SET` | `name` | `as_path_set_member` (regular expressions), `action` | `bgp as-path access-list <name> permit <regex>` |
| `ROUTE_REDISTRIBUTE` | `vrf\|src_protocol\|dst_protocol\|addr_family` | `route_map`, `metric` | `redistribute <src> [metric <m>] [route-map <rm>]` under `router bgp`; `dst_protocol` must be `bgp` |

`masklength_range` is `exact` or `<min>..<max>`. YANG types it as a string with no pattern ([sonic-routing-policy-sets.yang](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-yang-models/yang-models/sonic-routing-policy-sets.yang#L60-L73)). `ge <min>` is rendered only when `<min>` is greater than the prefix length, and `le <max>` is always rendered. FRR then omits `le` from its running configuration when `<max>` is the address length (32 or 128).

frrcfgd also handles a `TAG_SET` table with a `tag_value` field. It is not in any YANG model. frrcfgd stores it in a cache (`tag_set_list`), and no command uses that cache ([frrcfgd.py `__update_bgp`, `TAG_SET` branch](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L3217-L3228)). `match_tag` is a numeric leaf-list in `ROUTE_MAP` and does not refer to `TAG_SET`. `TAG_SET` is out of scope.

The `ROUTE_MAP` fields handled by frrcfgd (`route_map_key_map` in [frrcfgd.py](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1929-L1958)) are:

- **Match:** `match_prefix_set`, `match_next_hop_set`, `match_interface`, `match_neighbor`, `match_tag`, `match_protocol`, `match_med`, `match_origin`, `match_local_pref`, `match_community`, `match_ext_community`, `match_as_path`, `match_src_vrf`
- **Set:** `set_origin`, `set_local_pref`, `set_next_hop`, `set_ipv6_next_hop_global`, `set_ipv6_next_hop_prefer_global`, `set_metric_action` with `set_metric`, `set_med`, `set_asn` with `set_repeat_asn`, `set_asn_list`, `set_community_inline`, `set_community_ref`, `set_ext_community_inline`, `set_ext_community_ref`
- **Flow:** `call_route_map`

`set_tag` and `match_ipv6_prefix_set` are in the YANG model but are not in `route_map_key_map` or in `bgpd.conf.db.route_map.j2`, so neither path renders them. `set_tag` is tracked in [sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482).

### Two configuration paths

A policy reaches FRR in two different ways, implemented by different code:

| Path | When | Code |
| ---- | ---- | ---- |
| Runtime | A CONFIG_DB change while the `bgp` container is running | frrcfgd table handlers and `route_map_key_map`, which send `vtysh -c` commands |
| Startup, template render (default) | The `bgp` container starts (`systemctl restart bgp`, `config reload`, reboot) | `docker_init.sh` runs `sonic-cfggen` with the frrcfgd templates. On master, in `separated` and `unified` modes, it renders one integrated `/etc/frr/frr.conf` from `gen_frr.conf.j2`, which includes the frrcfgd `frr/frr.conf.j2` and `bgpd.conf.db.j2`. On 202511 in `separated` mode, it renders per-daemon files from `bgpd/gen_bgpd.conf.j2`. In both cases the policy is rendered by `bgpd.conf.db.pref_list.j2`, `bgpd.conf.db.comm_list.j2`, `bgpd.conf.db.route_map.j2`, `bgpd.conf.db.j2` (as-path lists), and the bindings by `bgpd.conf.db.addr_family.j2` and `bgpd.conf.db.nbr_af.j2`. frrcfgd then loads its cache from CONFIG_DB and treats the rows as already applied |
| Startup, replay | Same events, in `unified` mode with `DEVICE_METADATA\|localhost.use_template_render_for_restore` set to `false` | frrcfgd replays every CONFIG_DB row through the runtime handlers |
| Startup, none | `split-unified` mode | No startup path loads the policy tables into FRR ([sonic-buildimage#29846](https://github.com/sonic-net/sonic-buildimage/pull/29846), open). FRR loads whatever `/etc/frr/frr.conf` already holds (N8) |

Because the runtime path and the template render are independent implementations of the same schema, every policy test is run on both paths and the results are compared (TC-5.x).

### FRR behavior that the tests depend on

- A change to a route-map, prefix-list, community-list, or as-path access-list that is used by a neighbor is applied after the route-map delay timer (`bgp route-map delay-timer`, 5 seconds by default).
- An inbound change does not reset the session. When `soft-reconfiguration inbound` is set, FRR re-evaluates the stored Adj-RIB-In and sends no route refresh. Without it, FRR sends a route refresh request if the peer supports it ([bgp_routemap.c `bgp_route_map_process_peer()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_routemap.c#L4696-L4734), [bgpd.c `peer_on_policy_change()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgpd.c#L6739-L6757)). The test peers use `soft_reconfiguration_in` `true`.
- eBGP routes are discarded without an inbound or outbound policy when `bgp ebgp-requires-policy` is in effect (FRR default). bgpcfgd renders `no bgp ebgp-requires-policy`; frrcfgd does not (see N6).
- A binding to a route-map that does not exist denies every route ([bgp_route.c `bgp_input_modifier()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_route.c#L2110-L2137)). A match on a prefix-list that does not exist matches no route ([bgp_routemap.c `route_match_address_prefix_list()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_routemap.c#L743-L755)).
- FRR does not send a route back to the peer it came from when that peer is alone in its update subgroup ([bgp_route.c `subgroup_announce_check()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_route.c#L2540-L2541)). Outbound tests therefore use routes that the DUT originates.
- `bgp network import-check` is on by default since FRR 7.4 ([bgp_vty.c `BGP_IMPORT_CHECK`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_vty.c#L75-L82)), and frrcfgd changes it only when `BGP_GLOBALS.network_import_check` is set. A `network` statement is advertised only when a matching route is in the RIB.
- `ROUTE_MAP` is sent to `bgpd`, `zebra`, and `ospfd`, and `PREFIX` to `bgpd`, `zebra`, `ospfd`, and `pimd` (`frrcfgd.py` daemon table). `show ip prefix-list` therefore lists each prefix-list once per daemon.

### Field coverage inventory

The table lists every policy field in the YANG models and every route-map attachment field, how each path renders it, and where it is tested. Runtime entries are from [frrcfgd.py](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py) (`route_map_key_map`, `nbr_af_key_map`, `global_af_key_map`, `route_redist_key_map`, `af_aggregate_key_map`, `af_network_key_map`, and the `__update_bgp` table branches). Startup entries are from the [frrcfgd templates](https://github.com/sonic-net/sonic-buildimage/tree/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd). Both are at sonic-buildimage commit `6024a5ae5` (master on 12/06/2026).

| Field | Runtime command | Startup command | Test case |
| ----- | --------------- | --------------- | --------- |
| `ROUTE_MAP.route_operation` | `route-map <name> <op> <seq>` | same (`route_map.j2`) | TC-1.6, TC-3.2 |
| `ROUTE_MAP.match_prefix_set` | `match ip\|ipv6 address prefix-list <set>`, from the set mode | same | TC-1.1, TC-1.5 |
| `ROUTE_MAP.match_ipv6_prefix_set` | none | none | TC-1.5 (checks that nothing is rendered) |
| `ROUTE_MAP.match_next_hop_set` | `match ip next-hop prefix-list <set>` for both modes | `match ip\|ipv6 next-hop prefix-list <set>`, from the set mode | TC-1.5 (N15) |
| `ROUTE_MAP.match_interface`, `match_neighbor`, `match_tag`, `match_med`, `match_origin`, `match_local_pref` | `match interface`, `match peer`, `match tag`, `match metric`, `match origin`, `match local-preference` | same | TC-1.5 |
| `ROUTE_MAP.match_protocol` | `match source-protocol <p>`, zebra only | `match source-protocol <p>` | TC-1.5 (render check only) |
| `ROUTE_MAP.match_community`, `match_ext_community`, `match_as_path` | `match community`, `match extcommunity`, `match as-path` | same | TC-1.2 to TC-1.5 |
| `ROUTE_MAP.match_src_vrf` | `match source-vrf <vrf>` | same | TC-2.7 |
| `ROUTE_MAP.call_route_map` | `call <rm>` | same | TC-1.6 |
| `ROUTE_MAP.set_origin`, `set_med`, `set_community_inline`, `set_next_hop`, `set_ipv6_next_hop_global`, `set_ipv6_next_hop_prefer_global` | `set origin`, `set metric`, `set community`, `set ip next-hop`, `set ipv6 next-hop global`, `set ipv6 next-hop prefer-global` | same | TC-1.7 |
| `ROUTE_MAP.set_local_pref` | `set local-preference <n>` | none (template reads `set_local_preference`) | TC-1.7 (N4) |
| `ROUTE_MAP.set_metric_action` (value actions) with `set_metric` | `set metric <v>`, `+<v>`, `-<v>` | same | TC-1.7 |
| `ROUTE_MAP.set_metric_action` (RTT actions) | `set metric rtt`, `+rtt`, `-rtt` | same | TC-1.7 (render check only) |
| `ROUTE_MAP.set_asn` with `set_repeat_asn` | `set as-path prepend <asn> ...` | same, but the render fails (N5) | TC-1.7 |
| `ROUTE_MAP.set_asn_list` | `set as-path prepend <list>` | none | TC-1.7 (N10) |
| `ROUTE_MAP.set_community_ref` | `set community <members of the set>` | `set community <set name>` | TC-1.7 (N11) |
| `ROUTE_MAP.set_ext_community_inline` | `set extcommunity rt <rt values>` and `set extcommunity soo <soo values>` | the `soo` line prints the rt values | TC-1.7 (N9) |
| `ROUTE_MAP.set_ext_community_ref` | `set extcommunity rt\|soo <members of the set>` | `set extcommunity <set name>` | TC-1.7 (N11) |
| `ROUTE_MAP.set_tag` | none | none | TC-1.7 (checks that nothing is rendered) |
| `PREFIX_SET.mode` | frrcfgd cache only; chooses `ip` or `ipv6` | chooses `ip` or `ipv6` | TC-1.1, TC-4.3 |
| `PREFIX` with sequence (`PREFIX_LIST`) | `ip\|ipv6 prefix-list <set> seq <n> <action> <prefix> [ge] [le]` | same, with N3 | TC-1.1 |
| `PREFIX` without sequence (`PREFIX_NOSEQ_LIST`) | same without `seq`; FRR assigns the sequence | same without `seq` | TC-1.1 |
| `PREFIX.action` | `permit` or `deny`; row skipped when absent | `permit` when absent | TC-1.1, TC-4.3 (N2) |
| `COMMUNITY_SET.set_type`, `match_action`, `community_member` | `bgp community-list ...` | same (`comm_list.j2`) | TC-1.2 |
| `EXTENDED_COMMUNITY_SET.set_type`, `match_action`, `community_member` | `bgp extcommunity-list ...` | same (`comm_list.j2`) | TC-1.3 |
| `AS_PATH_SET.as_path_set_member` | `bgp as-path access-list <set> permit <regex>` | same (`bgpd.conf.db.j2`) | TC-1.4 |
| `COMMUNITY_SET.action`, `EXTENDED_COMMUNITY_SET.action`, `AS_PATH_SET.action` | none (always `permit`) | none (always `permit`) | Not covered (Q8) |
| `ROUTE_MAP_SET.name` | none (leafref target) | none | TC-6.1 |
| `BGP_NEIGHBOR_AF`, `BGP_PEER_GROUP_AF` `route_map_in`, `route_map_out` | `neighbor <n> route-map <rm> in\|out` | same (`nbr_af.j2`) | TC-2.1, TC-2.2, TC-3.4 |
| `BGP_NEIGHBOR_AF.send_default_route` with `default_rmap` | `neighbor <n> default-originate route-map <rm>`; `default_rmap` alone renders it too | only when `send_default_route` is `true` | TC-2.5 (N14) |
| `BGP_NEIGHBOR_AF.unsuppress_map_name` | `neighbor <n> unsuppress-map <rm>` | same | TC-2.8 |
| `ROUTE_REDISTRIBUTE.route_map` | `redistribute <src> route-map <rm>` | same (`addr_family.j2`) | TC-2.3 |
| `ROUTE_REDISTRIBUTE.metric` | `redistribute <src> metric <m> ...` | none | TC-2.3 (N12) |
| `BGP_GLOBALS_AF_NETWORK.policy` | `network <prefix> route-map <rm>` | same | TC-2.4 |
| `BGP_GLOBALS_AF_AGGREGATE_ADDR.policy` | `aggregate-address <prefix> ... route-map <rm>` | none | TC-2.4 (N13) |
| `BGP_GLOBALS_AF.route_download_filter` | `table-map <rm>` | same | TC-2.8 |
| `BGP_GLOBALS_AF.import_vrf_route_map` | `import vrf route-map <rm>` | same | TC-2.8 |
| `BGP_NEIGHBOR_AF`, `BGP_PEER_GROUP_AF` `prefix_list_in`, `prefix_list_out`, `filter_list_in`, `filter_list_out` | `neighbor <n> prefix-list\|filter-list ...` | same | Not covered (out of scope) |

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

- The policy tables and attachment points listed in [Definition/Abbreviation](#definitionabbreviation), with the fields in the [Field coverage inventory](#field-coverage-inventory), for IPv4 and IPv6 unicast, in the default VRF and one non-default VRF.
- Configuration through `config load`, GCU, and `config_db.json` with `config reload`, and direct CONFIG_DB writes for negative tests.
- Runtime and startup paths, in the `separated` and `unified` routing config modes.
- Checks in the FRR running configuration, BGP RIB, APPL_DB `ROUTE_TABLE`, ASIC_DB, data plane, and the routes received by the peer.

### Out of scope

- bgpcfgd mode, including `PREFIX_LIST` and the bgpcfgd data center policy.
- BGP configuration itself (`BGP_GLOBALS`, `BGP_NEIGHBOR`, peer-groups, timers), which [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) and the BGP Unnumbered test plans cover. This plan uses them only to create the sessions.
- OSPF use of route-maps and prefix-lists.
- `TAG_SET`, which is not in any YANG model (see [Tables](#tables)).
- Neighbor filters that do not use a route-map: `prefix_list_in`, `prefix_list_out`, `filter_list_in`, and `filter_list_out`.
- The routing effect of the RTT metric actions, which depends on the measured round trip time. Their rendering is in scope (TC-1.7).
- Tables and fields that are proposed but not merged: `PROTOCOL_ROUTE_MAP` and `set_src` ([sonic-buildimage#27192](https://github.com/sonic-net/sonic-buildimage/pull/27192)), `set_on_match_*` and `ebgp_requires_policy` ([sonic-buildimage#28543](https://github.com/sonic-net/sonic-buildimage/pull/28543)), `LARGE_COMMUNITY_SET` ([sonic-buildimage#26966](https://github.com/sonic-net/sonic-buildimage/pull/26966)), `set_as_path_replace` ([sonic-buildimage#26963](https://github.com/sonic-net/sonic-buildimage/pull/26963)). The plan is extended when they merge (Q5).

## Current Implementation Notes

N1 to N8 were seen on a Broadcom-based DUT running a 202511 image (FRR 10.4.1, `separated` routing config mode), and checked against the master source. N9 to N15 were found by reading the master source at sonic-buildimage commit `6024a5ae5` and by rendering the master templates offline with Jinja2 3.1; they are not yet seen on a DUT. N3 to N5 and N9 to N15 are in the startup templates, which master uses unchanged for the default startup path in both `separated` and `unified` modes. The affected test cases describe the expected behavior. The automation marks them as expected failures with the tracking reference, and removes the mark when the implementation changes.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | When `PREFIX_SET` and `PREFIX` rows are written in one `config load`, the `PREFIX` rows are delivered first (table name order). frrcfgd drops them because the set is not yet known, and no `ip prefix-list` is created. Route-maps that match the set then match nothing. Writing the `PREFIX` rows again after the set exists creates the prefix-list. | TC-4.1, TC-4.2 | [sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759) (open) replays `PREFIX` rows when a set is registered |
| N2 | A `PREFIX_SET` without `mode`, or a `PREFIX` without `action`, is not rendered at runtime. YANG gives `mode` the default `IPv4`. YANG has no default for `action`; the startup template and frrcfgd's startup cache use `permit` ([`bgpd.conf.db.pref_list.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.pref_list.j2#L25-L33), [frrcfgd.py `__init__`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2436-L2450)). | TC-4.3 | [sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759) |
| N3 | On the startup path, `bgpd.conf.db.pref_list.j2` compares the range bounds as strings. `100.0.0.0/8 32..32` is rendered as `ge 32` at runtime and as `le 32` after a restart. In pre-validation this accepted two more prefixes after a restart. | TC-1.1, TC-5.1 | [sonic-buildimage#29912](https://github.com/sonic-net/sonic-buildimage/pull/29912) (open) |
| N4 | On the startup path, `bgpd.conf.db.route_map.j2` reads `set_local_preference`, but the YANG model and the runtime path use `set_local_pref`. After a restart, every `set local-preference` is missing. frrcfgd does not reapply it because its cache is loaded from CONFIG_DB at startup, so the value stays lost until the field is written again. | TC-1.7, TC-5.1, TC-7.2 | [sonic-buildimage#31321](https://github.com/sonic-net/sonic-buildimage/issues/31321) |
| N5 | On the startup path, `bgpd.conf.db.route_map.j2` compares `set_repeat_asn` (a string) with an integer. With `set_asn` and `set_repeat_asn` in any `ROUTE_MAP` row, `sonic-cfggen` fails with `TypeError: '>' not supported between instances of 'str' and 'int'`, and the FRR startup configuration is not generated. frrcfgd does not replay CONFIG_DB in the default startup path. In pre-validation on 202511, the DUT came up with no BGP configuration at all after `systemctl restart bgp`. | TC-1.7, TC-5.1 | [sonic-buildimage#31320](https://github.com/sonic-net/sonic-buildimage/issues/31320) |
| N6 | frrcfgd does not render `no bgp ebgp-requires-policy`. An eBGP neighbor without `route_map_in` (or `route_map_out`), at the neighbor or inherited from its peer-group, shows `(Policy)` and accepts (or advertises) no routes. | TC-2.6, all tests (setup) | [sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482), #28543 |
| N7 | frrcfgd error messages (for example `could not find prefix-set`) were not found in the host `/var/log/syslog` during pre-validation, so failures such as N1 and N2 are silent. | TC-4.x, TC-6.1, TC-6.2 | To be confirmed (Q3) |
| N8 | In `split-unified` mode, `docker_init.sh` keeps `/etc/frr/frr.conf` ([lines 104-108](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/dockers/docker-fpm-frr/docker_init.sh#L104-L108)), and the supervisord program `vtysh_b` loads it with `vtysh -b` ([`supervisord.conf.common.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L230-L245)). No startup path loads the policy tables from CONFIG_DB. A policy that is in that file from an earlier `write memory` is loaded instead, even when CONFIG_DB has changed. | TC-5.4 | [sonic-buildimage#29846](https://github.com/sonic-net/sonic-buildimage/pull/29846) (open) |
| N9 | On the startup path, [`bgpd.conf.db.route_map.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.route_map.j2#L87-L104) builds the `set extcommunity soo` line from the route-target values (`ec_ns.rt_str`), not from the route-origin values. With `route-target:65200:30` and `route-origin:65200:31`, a restart renders `soo 65200:30` instead of `soo 65200:31`. With route-origin members only, it renders `set extcommunity soo` with no value, which FRR rejects. The runtime path renders the route-origin values ([frrcfgd.py `hdl_set_extcomm()`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L418-L446)). | TC-1.7, TC-5.1 | [sonic-net/sonic-buildimage#26966](https://github.com/sonic-net/sonic-buildimage/pull/26966) (fix in review) |
| N10 | [`bgpd.conf.db.route_map.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.route_map.j2) has no `set_asn_list` block. The runtime path renders `set as-path prepend <list>`, with the commas replaced by spaces ([frrcfgd.py `route_map_key_map`, `hdl_set_asn_list()`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L459-L462)). After a restart, the prepend is missing. | TC-1.7, TC-5.1 | [sonic-net/sonic-buildimage#31421](https://github.com/sonic-net/sonic-buildimage/issues/31421), fix [#31425](https://github.com/sonic-net/sonic-buildimage/pull/31425) |
| N11 | [`bgpd.conf.db.route_map.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.route_map.j2#L83-L108) renders `set community <set name>` for `set_community_ref` and `set extcommunity <set name>` for `set_ext_community_ref`. The runtime path renders the member values of the set ([frrcfgd.py `CommandArgument.__format__()`, formats `com-ref` and `ext-com-ref`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L833-L865)). FRR rejects both startup lines: the first with `% Malformed communities attribute` ([bgp_routemap.c](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_routemap.c#L6990)), and the second because FRR has no `set extcommunity <name>` command. After a restart, both set clauses are missing. | TC-1.7, TC-5.1 | [sonic-net/sonic-buildimage#31422](https://github.com/sonic-net/sonic-buildimage/issues/31422), fix [#31426](https://github.com/sonic-net/sonic-buildimage/pull/31426) |
| N12 | [`bgpd.conf.db.addr_family.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.addr_family.j2#L64-L76) renders `redistribute <src> [route-map <rm>]` and ignores `ROUTE_REDISTRIBUTE.metric`. The runtime path renders `redistribute <src> metric <m> route-map <rm>` ([frrcfgd.py `route_redist_key_map`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1981-L1982)). After a restart, the metric is missing. | TC-2.3, TC-5.1 | [sonic-net/sonic-buildimage#31423](https://github.com/sonic-net/sonic-buildimage/issues/31423), fix [#31427](https://github.com/sonic-net/sonic-buildimage/pull/31427) |
| N13 | [`bgpd.conf.db.addr_family.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.addr_family.j2#L48-L61) renders `aggregate-address <prefix> [as-set] [summary-only]` and ignores `BGP_GLOBALS_AF_AGGREGATE_ADDR.policy`. The runtime path renders `route-map <rm>` ([frrcfgd.py `af_aggregate_key_map`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1984-L1985)). After a restart, the aggregate has no route-map. | TC-2.4, TC-5.1 | [sonic-net/sonic-buildimage#31424](https://github.com/sonic-net/sonic-buildimage/issues/31424), fix [#31428](https://github.com/sonic-net/sonic-buildimage/pull/31428) |
| N14 | With `default_rmap` and without `send_default_route` `true`, the runtime path renders `neighbor <peer> default-originate route-map <rm>` ([frrcfgd.py `nbr_af_key_map`, entry `default_rmap`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1901-L1902)). [`bgpd.conf.db.nbr_af.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.nbr_af.j2#L54-L60) renders `default-originate` only when `send_default_route` is `true`. After a restart, the default route is no longer sent. | TC-2.5, TC-5.1 | [sonic-net/sonic-buildimage#31430](https://github.com/sonic-net/sonic-buildimage/issues/31430) (Q7) |
| N15 | For `match_next_hop_set` with an IPv6 set, the runtime path renders `match ip next-hop prefix-list <set>` ([frrcfgd.py `route_map_key_map`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1935-L1936); its comment says FRR has no IPv6 form). [`bgpd.conf.db.route_map.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.route_map.j2#L37-L43) renders `match ipv6 next-hop prefix-list <set>`, which FRR bgpd supports ([bgp_routemap.c](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_routemap.c#L844-L895)). At runtime the match refers to an IPv4 prefix-list that does not exist, so it matches no route. | TC-1.5, TC-5.1 | [sonic-net/sonic-buildimage#31429](https://github.com/sonic-net/sonic-buildimage/issues/31429) |

## Testbed

### Topology

The tests run on standard `sonic-mgmt` PTF topologies, with the DUT in frrcfgd mode. The [Topology Applicability Matrix](#topology-applicability-matrix) lists the topologies for each test case.

- **DUT mode:** The `frr_config_mode` fixture from [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) switches the DUT to `frr_mgmt_framework` mode and back. On a DUT that runs frrcfgd natively, the tests run directly.
- **Test peers:** Two exabgp peers on the PTF. Each peer has a direct eBGP session (IPv4 and IPv6) to the DUT on a test port. Using exabgp peers, not the VM neighbors, lets the test control every attribute of the announced routes, and keeps the policy under test away from the baseline sessions.
- **Peer-group:** The test peers are not in a peer-group, except in TC-2.2. The test module writes their CONFIG_DB rows itself and does not call `BGPNeighbor.start_session()`. In frrcfgd mode, the [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) version of that method puts the neighbor in peer-group `PEER_V4` or `PEER_V6` (`tests/common/helpers/bgp.py`, `BGPNeighbor._add_frr_mgmt_neighbor()`). The translated baseline gives those peer-groups `route_map_in` and `route_map_out` (`tests/common/helpers/frr/bgp_config_translation.py`, `_build_peer_group_af()`). A neighbor in such a peer-group inherits that policy when its own binding is removed, which would hide the behavior that TC-2.6 and TC-3.4 test.
- **Data plane:** PTF sends traffic to the DUT from a third port and captures it on the peer ports.

### Prefixes announced by the test peers

| Prefix | Attributes | Used by |
| ------ | ---------- | ------- |
| `100.64.1.0/24` | community `65100:100`, MED 10 | prefix exact, community, MED |
| `100.64.2.0/24` | AS path `65001 65002` (prepended by the peer) | as-path |
| `100.64.3.0/24` | extended community `rt 65100:300`, origin incomplete | extcommunity, origin |
| `100.64.4.0/24`, `100.64.4.0/25`, `100.64.4.128/26` | none | ge/le ranges |
| `100.64.5.1/32`, `100.64.6.0/28` | none | `100.0.0.0/8 32..32` (N3) |
| `100.64.7.0/24` | extended community `soo 65100:300` | extcommunity (TC-1.3) |
| `100.64.9.0/24` | extended communities `rt 65100:300` and `soo 65100:300` | extcommunity (TC-1.3) |
| `fc00:100:1::/64` | community `65100:100` | IPv6, community |
| `fc00:100:2::/64`, `fc00:100:3::/80` | none | IPv6 ranges |

Peer 2 announces `100.64.1.0/24` and `fc00:100:1::/64` too, for best-path tests (TC-7.2). Routes without an origin attribute in the table are announced with origin IGP (exabgp default).

### Prefixes originated by the DUT

| Prefix | Source | Used by |
| ------ | ------ | ------- |
| `10.251.0.1/32`, `fc00:251::1/128` | `LOOPBACK_INTERFACE\|Loopback11`, created by the test module | baseline (`PS_LO`), TC-1.5, TC-1.7, TC-2.3 |
| `10.252.1.0/24` with tag 100, `10.252.2.0/24` with tag 200 | `STATIC_ROUTE`, `blackhole` `true` | TC-1.5 (`match_tag`) |
| `10.252.3.0/24`, `10.252.4.0/24`, `fc00:252:3::/64`, `fc00:252:4::/64` | `STATIC_ROUTE`, `blackhole` `true` | TC-2.3 |
| `10.250.0.0/24` | `STATIC_ROUTE`, `blackhole` `true` | TC-2.4, TC-2.8 |

The plan uses `Loopback11`, not Loopback0, because the Loopback0 address differs per testbed. The minigraph default is `10.1.0.32/32` (`ansible/templates/minigraph_template.j2`, line 22).

## Setup Configuration

Before the baseline policy, the test module:

1. Creates `Loopback11` with `10.251.0.1/32` and `fc00:251::1/128`.
2. Creates each test peer with `BGP_NEIGHBOR|default|<peer>` (`asn`, `local_addr`, `name`, `admin_status` `up`, no `peer_group_name`) and `BGP_NEIGHBOR_AF|default|<peer>|ipv4_unicast` or `ipv6_unicast` (`admin_status` `up`, `soft_reconfiguration_in` `true`). `soft_reconfiguration_in` is set the same way as in [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461), so that `received-routes` works.
   Peer 1 uses ASN 64601 and peer 2 uses ASN 64602. No AS path set in this plan matches these numbers.
3. Starts exabgp for each peer, with the dump script in [Automation Notes](#automation-notes).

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
        "PS_LO|10|10.251.0.1/32|exact": {"action": "permit"}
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
- The `BGP_NEIGHBOR_AF` rows are merged into the rows from step 2, so `soft_reconfiguration_in` stays `true`.

The expected result of the sample at runtime is below. Pre-validation confirmed the received-route rows, with the DUT's Loopback0 address in `PS_LO`. The advertised-route row follows from `RM_OUT|10`.

| Prefix | Expected |
| ------ | -------- |
| `100.64.1.0/24` | accepted, local-preference 210 |
| `100.64.2.0/24` | accepted, local-preference 220 |
| `100.64.3.0/24`, `100.64.9.0/24` | accepted, local-preference 230 |
| `100.64.4.0/25`, `100.64.4.128/26` | accepted, MED 40 |
| `100.64.5.1/32` | accepted, local-preference 250 |
| `100.64.4.0/24`, `100.64.6.0/28`, `100.64.7.0/24` | denied (implicit deny) |
| `fc00:100:1::/64` | accepted, local-preference 300 |
| `fc00:100:2::/64`, `fc00:100:3::/80` | denied |
| Advertised to peer 1 | only `10.251.0.1/32`, with AS path `<dut_asn> 65200 65200`, MED 77, community `65200:10`. `<dut_asn>` is 65100 on `t0`, `t1`, and `t1-lag` (`dut_asn` in `ansible/vars/topo_t0.yml`, `topo_t1.yml`, and `topo_t1-lag.yml`), so the AS path is `65100 65200 65200` |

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
| Effective neighbor policy | `vtysh -c "show bgp neighbors <peer> json"`: `addressFamilyInfo.<af>.routeMapForIncomingAdvertisements` and `routeMapForOutgoingAdvertisements` ([bgp_vty.c](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_vty.c#L15760-L15767)); the key is absent when no route-map applies, including one inherited from a peer-group |
| Session resets | `vtysh -c "show bgp neighbors <peer> json"`: `connectionsEstablished` |
| Session policy state | `vtysh -c "show bgp summary"` (`(Policy)` means no policy, see N6) |
| Startup render | On master: `docker exec bgp sonic-cfggen -d -y /etc/sonic/constants.yml -T /usr/local/sonic/frrcfgd -t /usr/share/sonic/templates/gen_frr.conf.j2,<out>`, the same command as `docker_init.sh`. On 202511 in `separated` mode, render `bgpd/gen_bgpd.conf.j2` and add `-t /usr/local/sonic/frrcfgd/bfdd.conf.j2,<out2>`, which puts the frrcfgd template directory in the search path as `docker_init.sh` does |
| APPL_DB | `sonic-db-cli APPL_DB EXISTS "ROUTE_TABLE:<prefix>"` (host routes are stored without `/32` or `/128`) |
| ASIC_DB | `sonic-db-cli ASIC_DB KEYS "*ROUTE_ENTRY*"` and check the `dest` field |
| frrcfgd state | `docker exec bgp supervisorctl status frrcfgd` (`autorestart=false`, so a crash stays visible) |

## Test Cases

Unless a test case says otherwise:

- The baseline policy is applied, and both exabgp peers announce the prefixes in [Testbed](#testbed).
- **Render check:** The FRR running configuration contains exactly the commands that the rows describe, and no others.
- **Route check:** The BGP RIB, APPL_DB `ROUTE_TABLE`, and ASIC_DB contain exactly the accepted prefixes, with the expected attributes in the RIB.
- **Peer check:** The routes and attributes that a peer received are read from the exabgp dump file of that peer.
- Each check waits up to 15 seconds (route-map delay timer plus inbound re-evaluation).
- Each test case removes the rows it added in a `finally` block, and checks that FRR no longer has the corresponding commands.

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
  | Unsequenced key `PS_T\|100.64.1.0/24\|exact` (`PREFIX_NOSEQ_LIST`) | `seq 5 permit 100.64.1.0/24`; FRR assigns the highest existing sequence plus 5 ([filter_cli.c `acl_get_seq()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/filter_cli.c#L84-L96)) | `/24` only |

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

- **Parametrize:** `ECS_T` members and `match_action`:

  | Members | `match_action` | Expected `bgp extcommunity-list standard ECS_T` lines | Accepted prefixes |
  | ------- | -------------- | ----------------------------------------------------- | ----------------- |
  | `route-target:65100:300` | `ANY` | `permit rt 65100:300` | `100.64.3.0/24`, `100.64.9.0/24` |
  | `route-origin:65100:300` | `ANY` | `permit soo 65100:300` | `100.64.7.0/24`, `100.64.9.0/24` |
  | both | `ANY` | `permit rt 65100:300` and `permit soo 65100:300` (two lines) | `100.64.3.0/24`, `100.64.7.0/24`, `100.64.9.0/24` |
  | both | `ALL` | `permit rt 65100:300 soo 65100:300` (one line) | `100.64.9.0/24` only |

- **Steps:**
  1. Bind `RM_T|10 permit match_ext_community ECS_T` as `route_map_in` of peer 1 IPv4. Peer 1 announces `100.64.1.0/24` (no extended community), `100.64.3.0/24` (`rt`), `100.64.7.0/24` (`soo`), and `100.64.9.0/24` (both).
  2. Restart the `bgp` container and repeat the checks.
- **Expected:**
  - The lines in the table, on both paths ([frrcfgd.py `hdl_com_set()`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L983-L1009), [`bgpd.conf.db.comm_list.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.comm_list.j2#L25-L53)).
  - The accepted prefixes in the table. `100.64.1.0/24` is rejected in every row.

#### TC-1.4 AS path sets

- **Parametrize:** members `_65001_`, `^65100$`, `_6500[0-9]_`, and two members in one set.
- **Expected:** One `bgp as-path access-list <set> seq <n> permit <regex>` per member, and routes are accepted according to the regular expressions.

#### TC-1.5 Route-map match fields

- **Parametrize:** each match field, with the value, attachment point, and expected result below. `RM_T|10` is a permit sequence with the one match field. "In" means `route_map_in` of the peer, in place of the baseline map.

  | Field and value | Attachment | Expected FRR line | Expected result |
  | --------------- | ---------- | ----------------- | --------------- |
  | `match_prefix_set` `PS_V4_EXACT` | peer 1 IPv4 in | `match ip address prefix-list PS_V4_EXACT` | only `100.64.1.0/24` accepted |
  | `match_prefix_set` `PS_V6` | peer 1 IPv6 in | `match ipv6 address prefix-list PS_V6` | only `fc00:100:1::/64` accepted |
  | `match_ipv6_prefix_set` `PS_V6` | peer 1 IPv6 in | none on either path (see [Field coverage inventory](#field-coverage-inventory)) | all three IPv6 test prefixes accepted, because a permit sequence without a match clause matches every route |
  | `match_next_hop_set` `PS_NH` (`<peer1_v4>/32 exact`), then `PS_NH` changed to `192.0.2.1/32 exact` | peer 1 IPv4 in | `match ip next-hop prefix-list PS_NH` | all peer 1 IPv4 test prefixes accepted, then none |
  | `match_next_hop_set` `PS_NH6` (IPv6 set, `<peer1_v6>/128 exact`) | peer 1 IPv6 in | `match ipv6 next-hop prefix-list PS_NH6` | all peer 1 IPv6 test prefixes accepted |
  | `match_community` `CS_100` | peer 1 IPv4 in | `match community CS_100` | only `100.64.1.0/24` accepted |
  | `match_ext_community` `ECS_RT300` | peer 1 IPv4 in | `match extcommunity ECS_RT300` | only `100.64.3.0/24` and `100.64.9.0/24` accepted |
  | `match_as_path` `AS_65001` | peer 1 IPv4 in | `match as-path AS_65001` | only `100.64.2.0/24` accepted |
  | `match_med` `10` | peer 1 IPv4 in | `match metric 10` | only `100.64.1.0/24` accepted |
  | `match_origin` `INCOMPLETE` | peer 1 IPv4 in | `match origin incomplete` | only `100.64.3.0/24` accepted |
  | `match_local_pref` `210` | peer 2 IPv4 `route_map_out`; peer 1 keeps `RM_IN_V4` | `match local-preference 210` | peer 2 receives only `100.64.1.0/24` |
  | `match_neighbor` `<peer1_v4>` | peer 1 and peer 2 IPv4 in | `match peer <peer1_v4>` | routes from peer 1 accepted; `100.64.1.0/24` from peer 2 rejected, so the prefix has one path |
  | `match_tag` `[100]` | `ROUTE_REDISTRIBUTE\|default\|static\|bgp\|ipv4` | `match tag 100` | the BGP table has `10.252.1.0/24` and not `10.252.2.0/24` |
  | `match_interface` `Loopback11` | `ROUTE_REDISTRIBUTE\|default\|connected\|bgp\|ipv4` | `match interface Loopback11` | the BGP table has `10.251.0.1/32` and no other connected prefix |
  | `match_protocol` `static` | none | `match source-protocol static`, sent to zebra only (`[zebra]` in `route_map_key_map`) | render check only. No attachment point in this plan uses a zebra route-map |
  | `match_src_vrf` | see TC-2.7 | | |

- **Steps:** Apply the row and check the result. Restart the `bgp` container and check again.
- **Expected:** The FRR line and the result in the table, before and after the restart.
- **Current behavior (N15):** For `PS_NH6`, the runtime path renders `match ip next-hop prefix-list PS_NH6`, so no IPv6 route is accepted until the restart.

#### TC-1.6 Route-map flow: deny, implicit deny, and call

- **Steps:**
  1. Add `RM_IN_V4|5 deny match_prefix_set PS_V4_EXACT`.
  2. Remove it, and add `call_route_map RM_SUB` to `RM_IN_V4|10`, where `RM_SUB|10 permit set_med 55`.
- **Expected:**
  - After step 1, `100.64.1.0/24` is rejected, and the other prefixes are not affected. Prefixes that match no sequence are rejected (implicit deny).
  - After step 2, `call RM_SUB` is rendered and `100.64.1.0/24` has local-preference 210 and MED 55.

#### TC-1.7 Route-map set fields

- **Parametrize:** each set field below. An inbound row is `RM_T|10 permit match_prefix_set PS_V4_EXACT` (or `PS_V6`) plus the field, bound as `route_map_in` of peer 1; the attribute is read from the DUT RIB. An outbound row is `RM_T|10 permit match_prefix_set PS_LO` plus the field, bound as `route_map_out` of peer 1 in place of `RM_OUT`; the attribute is read from the peer 1 dump file.

  | Field and value | Direction and route | Expected attribute |
  | --------------- | ------------------- | ------------------ |
  | `set_local_pref` `250` | in, `100.64.1.0/24` | local-preference 250 |
  | `set_med` `40` | in, `100.64.1.0/24` (MED 10) | MED 40 |
  | `set_med` `40` | out, `10.251.0.1/32` | MED 40 |
  | `set_metric_action` `METRIC_SET_VALUE`, `set_metric` `50` | in, `100.64.1.0/24` | MED 50 |
  | `set_metric_action` `METRIC_ADD_VALUE`, `set_metric` `5` | in, `100.64.1.0/24` | MED 15 |
  | `set_metric_action` `METRIC_SUBTRACT_VALUE`, `set_metric` `5` | in, `100.64.1.0/24` | MED 5 |
  | `set_metric_action` `METRIC_SET_RTT`, `METRIC_ADD_RTT`, `METRIC_SUBTRACT_RTT` | in | render check only: `set metric rtt`, `set metric +rtt`, `set metric -rtt` ([frrcfgd.py `handle_rmap_set_metric()`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L469-L510)) |
  | `set_origin` `INCOMPLETE` | in, `100.64.1.0/24` (origin IGP) | origin incomplete |
  | `set_asn` `65200`, `set_repeat_asn` `2` | out, `10.251.0.1/32` | AS path `<dut_asn> 65200 65200` |
  | `set_asn_list` `65201,65202` | out, `10.251.0.1/32` | AS path `<dut_asn> 65201 65202` |
  | `set_community_inline` `["65200:10"]` | out, `10.251.0.1/32` | community `65200:10` |
  | `set_community_ref` `CS_SET` (`STANDARD`, `ANY`, members `65200:11`, `65200:12`) | out, `10.251.0.1/32` | communities `65200:11 65200:12` |
  | `set_ext_community_inline` `["route-target:65200:30", "route-origin:65200:31"]` | out, `10.251.0.1/32` | `rt 65200:30` and `soo 65200:31` |
  | `set_ext_community_ref` `ECS_SET` (`STANDARD`, `ANY`, member `route-target:65200:32`) | out, `10.251.0.1/32` | `rt 65200:32` |
  | `set_next_hop` `<peer2_v4>` | in, `100.64.1.0/24` | next hop `<peer2_v4>` in the RIB and in APPL_DB `ROUTE_TABLE:100.64.1.0/24` |
  | `set_ipv6_next_hop_global` `<peer2_v6>` | in, `fc00:100:1::/64` | next hop `<peer2_v6>` in the RIB and in APPL_DB |
  | `set_ipv6_next_hop_prefer_global` `true` | in, `fc00:100:1::/64` | render check only: `set ipv6 next-hop prefer-global`. exabgp sends one global next hop and no link-local next hop, so there is no choice to observe |
  | `set_tag` `100` | in | no command on either path ([sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482)); `supervisorctl status frrcfgd` is `RUNNING` |

- **Steps:** Apply the field, check the attribute, restart the `bgp` container, and check again.
- **Expected:** The attribute in the table, before and after the restart.
- **Current behavior:**
  - `set_local_pref` is lost after the restart (N4).
  - `set_asn` with `set_repeat_asn` makes the startup render fail, and the DUT comes up without BGP configuration (N5).
  - `set_ext_community_inline`: after the restart, peer 1 receives `soo 65200:30` instead of `soo 65200:31` (N9).
  - `set_asn_list`: after the restart, the AS path is `<dut_asn>` only (N10).
  - `set_community_ref` and `set_ext_community_ref`: after the restart, the communities are missing (N11).

### 2. Attachment Points

#### TC-2.1 Neighbor inbound and outbound policy

- **Steps:** Apply the baseline. Check the received routes on the DUT and the routes that peer 1 receives.
- **Expected:**
  - The results in the [Setup Configuration](#setup-configuration) table.
  - `routeMapForIncomingAdvertisements` is `RM_IN_V4` and `routeMapForOutgoingAdvertisements` is `RM_OUT` for peer 1 IPv4.
  - Peer 2, which has no policy, is covered by TC-2.6.

#### TC-2.2 Peer-group policy

- **Steps:** Create `BGP_PEER_GROUP|default|PG_T` and `BGP_PEER_GROUP_AF|default|PG_T|ipv4_unicast` with `route_map_in` `RM_IN_V4` and no other route-map, and make peer 2 a member. Then set `route_map_in` on `BGP_NEIGHBOR_AF` of peer 2 to a different route-map.
- **Expected:**
  - The peer-group policy is rendered under the peer-group and applied to peer 2.
  - The neighbor policy overrides the peer-group policy for peer 2.
  - Removing the neighbor policy restores the peer-group policy: `routeMapForIncomingAdvertisements` for peer 2 is `RM_IN_V4` again.

#### TC-2.3 Redistribution with a route-map

- **Parametrize:** `src_protocol` takes `connected` and `static`, `addr_family` takes `ipv4` and `ipv6`, and `metric` is absent or `50`. The route-maps are:
  - `connected`, `ipv4`: `RM_REDIST` (baseline, `PS_LO`).
  - `connected`, `ipv6`: `RM_REDIST6|10 permit match_prefix_set PS_LO6`, with `PS_LO6|10|fc00:251::1/128|exact`.
  - `static`, `ipv4`: `RM_REDIST_ST|10 permit match_prefix_set PS_ST`, with `PS_ST|10|10.252.3.0/24|exact`.
  - `static`, `ipv6`: `RM_REDIST_ST6|10 permit match_prefix_set PS_ST6`, with `PS_ST6|10|fc00:252:3::/64|exact`.
- **Steps:** Write the `ROUTE_REDISTRIBUTE` row, check, restart the `bgp` container, and check again.
- **Expected:**
  - `redistribute <src> [metric 50] route-map <rm>` under the address family.
  - The BGP table has only the permitted prefix from the source, with origin incomplete: `10.251.0.1/32`, `fc00:251::1/128`, `10.252.3.0/24` (not `10.252.4.0/24`), or `fc00:252:3::/64` (not `fc00:252:4::/64`). For `connected`, no port subnet is in the BGP table. Pre-validation (`connected`, `ipv4`, Loopback0 in `PS_LO`): only Loopback0 out of all connected prefixes.
  - With `metric` `50`, the prefix has metric 50 in `show bgp <af> unicast <prefix> json`.
  - The same after the restart.
- **Current behavior (N12):** After the restart, `metric 50` is not rendered and the prefix does not have metric 50.
- **Negative:** `dst_protocol` other than `bgp` is not rendered (frrcfgd logs that only `bgp` is supported).

#### TC-2.4 Network and aggregate policy

- **Steps:**
  1. Add `STATIC_ROUTE|default|10.250.0.0/24` with `blackhole` `true`. Then add `BGP_GLOBALS_AF_NETWORK|default|ipv4_unicast|10.250.0.0/24` with `policy` `RM_NET`, where `RM_NET|10 permit set_community_inline 65200:20`. Bind `RM_OUT_T24` as `route_map_out` of peer 1 in place of `RM_OUT`, where `RM_OUT_T24|10 permit match_prefix_set PS_T24` and `PS_T24|10|10.250.0.0/16|16..24` permits `10.250.0.0/16` and the prefixes inside it up to `/24`.
  2. Add `BGP_GLOBALS_AF_AGGREGATE_ADDR|default|ipv4_unicast|10.250.0.0/16` with `summary_only` `true` and `policy` `RM_AGG`, where `RM_AGG|10 permit set_med 99`.
  3. Restart the `bgp` container.
- **Expected:**
  - After step 1, `network 10.250.0.0/24 route-map RM_NET` is rendered, and peer 1 receives `10.250.0.0/24` with community `65200:20`. The static route is needed because `bgp network import-check` is on (see [FRR behavior](#frr-behavior-that-the-tests-depend-on)).
  - After step 2, `aggregate-address 10.250.0.0/16 summary-only route-map RM_AGG` is rendered. Peer 1 receives `10.250.0.0/16` with MED 99, and `10.250.0.0/24` is withdrawn from peer 1. `10.250.0.0/24` has status `s` (suppressed) in `show bgp ipv4 unicast`.
  - After step 3, the same as after step 2.
- **Current behavior (N13):** After step 3, the aggregate has no route-map, and peer 1 receives `10.250.0.0/16` without MED 99.

#### TC-2.5 Default-originate with a route-map

- **Parametrize:** `fields` on `BGP_NEIGHBOR_AF` of peer 1 takes:
  - `send_default_route` `true` and `default_rmap` `RM_DEF`
  - `default_rmap` `RM_DEF` only

  `RM_DEF|10 permit set_community_inline 65200:30`.
- **Steps:** Write the fields, check, restart the `bgp` container, and check again.
- **Expected:**
  - With both fields: `neighbor <peer1_v4> default-originate route-map RM_DEF` before and after the restart, and peer 1 receives `0.0.0.0/0` with community `65200:30`.
  - With `default_rmap` only: the runtime path and the startup path give the same result. The expected result depends on Q7.
- **Current behavior (N14):** With `default_rmap` only, the runtime path renders `neighbor <peer1_v4> default-originate route-map RM_DEF` and peer 1 receives `0.0.0.0/0`. After the restart, nothing is rendered and `0.0.0.0/0` is withdrawn from peer 1.

#### TC-2.6 eBGP neighbor without policy

- **Steps:** Peer 2 has no `route_map_in` and no `route_map_out`, and is not in a peer-group.
- **Expected (target behavior):** The DUT's behavior without policy is the same in frrcfgd mode as in bgpcfgd mode, or it is controlled by a CONFIG_DB field.
- **Checks:** `show bgp neighbors <peer2_v4> json` has no `routeMapForIncomingAdvertisements` or `routeMapForOutgoingAdvertisements` key for IPv4 unicast. This confirms that no route-map applies, including an inherited one.
- **Current behavior (N6):** `show bgp summary` shows `(Policy)` for peer 2 in both directions, and no route is accepted or advertised.

#### TC-2.7 Non-default VRF

- **Steps:** Create `VRF|Vrf_rp`, bind a test port to it, and repeat TC-2.1 and TC-2.3 with `BGP_GLOBALS|Vrf_rp`, VRF-keyed neighbor and redistribute rows, and `match_src_vrf`.
- **Expected:**
  - The route-maps, prefix-lists, community-lists, and as-path lists stay global, outside any `router bgp` block. Their FRR lines are the same as in the default VRF.
  - The bindings (`neighbor ... route-map`, `redistribute ... route-map`) are under `router bgp <asn> vrf Vrf_rp`.
  - The routes are installed in the VRF only.

#### TC-2.8 Other route-map attachment points

- **Parametrize:** `attachment` takes these values:

  | Field and value | Precondition | Expected FRR line | Expected result |
  | --------------- | ------------ | ----------------- | --------------- |
  | `BGP_NEIGHBOR_AF` of peer 1, `unsuppress_map_name` `RM_UNSUP`, where `RM_UNSUP\|10 permit match_prefix_set PS_NET` and `PS_NET\|10\|10.250.0.0/24\|exact` | TC-2.4 after step 2 | `neighbor <peer1_v4> unsuppress-map RM_UNSUP` under `address-family ipv4 unicast` | peer 1 receives `10.250.0.0/24` again, and still receives `10.250.0.0/16` |
  | `BGP_GLOBALS_AF\|default\|ipv4_unicast`, `route_download_filter` `RM_TBL`, where `RM_TBL\|10 deny match_prefix_set PS_V4_EXACT` and `RM_TBL\|20 permit` | baseline | `table-map RM_TBL` under `address-family ipv4 unicast` | `100.64.1.0/24` stays the best path in the BGP RIB, and is removed from APPL_DB `ROUTE_TABLE` and ASIC_DB. FRR does not install a route that the table-map denies ([bgp_zebra.c `bgp_zebra_announce_table()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_zebra.c#L1746-L1783)). The other accepted prefixes stay installed |
  | `BGP_GLOBALS_AF\|Vrf_rp\|ipv4_unicast`, `import_vrf` `default` and `import_vrf_route_map` `RM_IMP`, where `RM_IMP\|10 permit match_prefix_set PS_V4_EXACT` | TC-2.7 setup, baseline in the default VRF | `import vrf route-map RM_IMP` and `import vrf default` under `router bgp <asn> vrf Vrf_rp`, `address-family ipv4 unicast` | `show bgp vrf Vrf_rp ipv4 unicast` has `100.64.1.0/24` from the default VRF, and none of the other default VRF test prefixes |

- **Steps:** Write the field, check, restart the `bgp` container, and check again.
- **Expected:** The FRR line and the result in the table, before and after the restart. Both paths render all three fields ([frrcfgd.py `nbr_af_key_map`, `global_af_key_map`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L1826-L1908); [`bgpd.conf.db.nbr_af.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.nbr_af.j2#L127-L129) and [`bgpd.conf.db.addr_family.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/templates/bgpd/bgpd.conf.db.addr_family.j2#L22-L27)).

### 3. Runtime Modification and Deletion

#### TC-3.1 Modify match and set values

- **Steps:**
  1. Read `connectionsEstablished` for peer 1.
  2. Change `set_local_pref` of `RM_IN_V4|10` from `210` to `211`.
  3. Change `community_member` of `CS_100` from `["65100:100"]` to `["65100:999"]`.
  4. Add `PS_V4_EXACT|20|100.64.6.0/28|exact` with `action` `permit`.
- **Expected:**
  - After step 2, `100.64.1.0/24` has local-preference 211 within 15 seconds.
  - After step 3, `fc00:100:1::/64` is rejected within 15 seconds, because no route carries `65100:999`.
  - After step 4, `100.64.6.0/28` is accepted with local-preference 211 within 15 seconds.
  - After each step, `connectionsEstablished` for peer 1 is unchanged and the session stays `Established`. The routes are re-evaluated from the Adj-RIB-In, because the test peers use `soft_reconfiguration_in` `true` (see [FRR behavior](#frr-behavior-that-the-tests-depend-on)). The test does not expect a route refresh message.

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
- **Expected:**
  - `neighbor <peer> route-map RM_IN_V4 in` is removed, then added.
  - While it is removed, `routeMapForIncomingAdvertisements` is absent for peer 1, and the result is the same as TC-2.6. Peer 1 is not in a peer-group, so no inherited policy applies.
  - Pre-validation, with a peer that did not inherit a route-map from a peer-group, confirmed `(Policy)` after the removal.

#### TC-3.5 Delete a referenced set

- **Steps:**
  1. With GCU, try to remove `PREFIX_SET|PS_V4_EXACT` while `RM_IN_V4|10` references it.
  2. With a direct CONFIG_DB write, delete the `PREFIX` rows and the `PREFIX_SET` row.
- **Expected:**
  - After step 1, GCU rejects the patch because of the leafref, and nothing changes.
  - After step 2, the `ip prefix-list PS_V4_EXACT` lines are removed from FRR, and `100.64.1.0/24` is rejected.
- **Note:** The master source deletes the set from frrcfgd's cache but does not send `no ip prefix-list` for a `PREFIX_SET` deletion ([frrcfgd.py `__update_bgp`, `PREFIX_SET` branch](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L3099-L3115)). Removal of the individual `PREFIX` rows does. The test checks the FRR configuration after each step (Q4).

### 4. Write Order and Defaults

#### TC-4.1 All tables in one write

- **Steps:** Apply the whole baseline, including `PREFIX_SET` and `PREFIX`, in one `config load`.
- **Expected:** The same render check and route check as the two-step setup.
- **Current behavior (N1):** No `ip prefix-list` is created, all prefix-set matches fail, and only `100.64.2.0/24`, `100.64.3.0/24`, `100.64.9.0/24`, and `fc00:100:1::/64` are accepted. Nothing is logged in the host syslog (N7).

#### TC-4.2 Dependency order

- **Parametrize:** `order` takes these values:
  - route-map before the referenced sets
  - `PREFIX` before `PREFIX_SET` (separate writes)
  - binding (`route_map_in`) before the route-map
  - `ROUTE_REDISTRIBUTE` before `BGP_GLOBALS`
- **Expected:** After all rows are written, the render check and route check are the same as with the dependency order. In particular, a route-map written before its prefix-set must still render `match ip address prefix-list` (frrcfgd chooses `ip` or `ipv6` from the set mode).

#### TC-4.3 Field defaults

- **Parametrize:** `PREFIX_SET` without `mode`; `PREFIX` without `action`.
- **Expected:**
  - `PREFIX_SET` without `mode`: the YANG default `IPv4` applies ([sonic-routing-policy-sets.yang](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-yang-models/yang-models/sonic-routing-policy-sets.yang#L94-L101)), so `ip prefix-list` is created at runtime and after a restart.
  - `PREFIX` without `action`: YANG has no default. The startup template and frrcfgd's startup cache use `permit` (N2). The test expects `permit` on both paths, pending Q9.
- **Current behavior (N2):** At runtime, neither row is rendered. After a restart, the `PREFIX` row is rendered with `permit`, and the `PREFIX_SET` row without `mode` is still not rendered.

### 5. Startup Path

The test cases in this group restart the `bgp` container or the DUT. They use the restoration rules in [Automation Notes](#automation-notes).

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
  - N9 to N15 apply when the policy uses the affected fields (TC-1.5, TC-1.7, TC-2.3 to TC-2.5).

#### TC-5.2 config reload

- **Steps:**
  1. Copy `/etc/sonic/config_db.json` to a backup file.
  2. Run `config save -y`, then `config reload -y`.
  3. Compare with the state before step 2.
- **Expected:** As TC-5.1.
- **Teardown:** Copy the backup file back to `/etc/sonic/config_db.json` (see [Automation Notes](#automation-notes)).

#### TC-5.3 Reboot

- **Parametrize:** `reboot_type` takes `cold`, `fast`, and `warm`.
- **Steps:**
  1. Copy `/etc/sonic/config_db.json` to a backup file.
  2. Run `config save -y`. On a cold boot, `configdb-load.sh` loads CONFIG_DB from `/etc/sonic/config_db.json` ([configdb-load.sh](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/files/scripts/configdb-load.sh#L8-L15)), so policy rows that are not saved are lost.
  3. Reboot with `reboot_type`, and wait for the BGP sessions.
  4. Compare with the state before step 3.
- **Expected:**
  - As TC-5.1 after the reboot.
  - For `warm`, traffic to the accepted prefixes continues during the reboot, and no denied prefix is installed in the ASIC at any time during the reboot.
- **Teardown:** Copy the backup file back to `/etc/sonic/config_db.json`, then run `config reload -y`.

#### TC-5.4 Routing config modes

- **Parametrize:** `docker_routing_config_mode` takes `separated`, `unified` (with `DEVICE_METADATA|localhost.use_template_render_for_restore` both `true` and `false`), and `split-unified`. For `split-unified`, `frr_conf` takes two values, written to `/etc/frr/frr.conf` in the `bgp` container before the restart:
  - `clean`: the FRR running configuration without any `route-map`, `ip prefix-list`, `ipv6 prefix-list`, `bgp community-list`, `bgp extcommunity-list`, or `bgp as-path access-list` lines, and without the neighbor `route-map` lines.
  - `stale`: the FRR running configuration of the baseline, with `set local-preference 999` in `route-map RM_IN_V4 permit 10`.
- **Steps:** Back up `/etc/frr/frr.conf`. Run TC-5.1 in each mode. Restore the file.
- **Expected:** The same result in each mode: the policy in FRR is the policy in CONFIG_DB.
- **Current behavior:**
  - `separated`, and `unified` with `use_template_render_for_restore` `true` (the default): the template render is used, so N3 to N5 and N9 to N15 apply.
  - `unified` with `use_template_render_for_restore` `false`: frrcfgd replays CONFIG_DB through the runtime handlers ([frrcfgd.py `__init__`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L2547-L2552)), so N3 to N5 and N9 to N15 do not apply. The replay processes the tables in a fixed order, so the test also checks that the replay renders `PREFIX` rows (see N1).
  - `split-unified` with `clean` (N8): FRR has no policy after the restart.
  - `split-unified` with `stale` (N8): `100.64.1.0/24` has local-preference 999, not the CONFIG_DB value 210.

### 6. Validation and Robustness

#### TC-6.1 YANG validation through GCU

- **Parametrize:** `change` takes the values in two groups.

  Values that YANG rejects:

  | Change | YANG rule |
  | ------ | --------- |
  | `match_prefix_set` referencing a set that does not exist | leafref to `PREFIX_SET` |
  | `route_map_in` referencing a route-map that does not exist in `ROUTE_MAP_SET` | leafref to `ROUTE_MAP_SET` |
  | `route_operation` `allow` | enumeration `permit`, `deny` |
  | `PREFIX_SET` `mode` `ipv4` (wrong case) | enumeration `IPv4`, `IPv6` |
  | `COMMUNITY_SET` `match_action` `SOME` | enumeration `ANY`, `ALL` |

  Values that YANG accepts and FRR rejects:

  | Change | Why YANG accepts it | Why FRR rejects it |
  | ------ | ------------------- | ------------------ |
  | `PREFIX` `PS_BAD\|10\|100.64.4.0/24\|33..40` | `masklength_range` is a string with no pattern | `ge 33 le 40` is outside the CLI range `ge (0-32)` ([filter_cli.c](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/filter_cli.c#L1544-L1546)) |
  | `PREFIX` `PS_BAD\|20\|100.64.4.0/24\|26..25` | same | `ge 26 le 25` fails `prefix_list_length_validate()` with `Invalid prefix range for 100.64.4.0/24: Make sure that mask length <= ge <= le` ([filter_nb.c](https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/filter_nb.c#L20-L77)) |
  | `COMMUNITY_SET` `CS_BAD` `STANDARD`, `community_member` `["65100"]` | `community_member` is a string | `community_valid()` needs two parts, so FRR prints `% Malformed community-list value` ([bgp_community.c](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_community.c#L634-L656), [bgp_clist.c `community_list_set()`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_clist.c#L910-L946)) |

- **Steps:** For each change, run `config apply-patch`, check, and remove the change. Then apply a valid patch that adds `RM_IN_V4|60`.
- **Expected:**
  - YANG-rejected values: the patch fails with a `sonic_yang` error that names the value, and CONFIG_DB does not change. Pre-validation: `Leafref ... of value "PS_DOES_NOT_EXIST" points to a non-existing leaf`.
  - YANG-accepted values: the patch succeeds and CONFIG_DB has the row. FRR has no `PS_BAD` or `CS_BAD` line. The baseline render check and route check still pass. frrcfgd logs an error for the rejected command (Q3, N7).
  - The valid patch succeeds and is rendered. Pre-validation: a GCU patch that added `RM_IN_V4|60` was rendered with its match and set clauses.

#### TC-6.2 Invalid data written directly

- **Parametrize:** `input` is written with `sonic-db-cli`. The handling column is from the master source.

  | Input | Handling in master | Rejected by |
  | ----- | ------------------ | ----------- |
  | `RM_BAD\|10` with `route_operation` `allow` | frrcfgd sends `route-map RM_BAD allow 10`, logs `failed to configure route-map RM_BAD seq 10`, and skips the match and set fields of the row ([frrcfgd.py `__update_bgp`, `ROUTE_MAP` branch](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L3314-L3353)) | FRR |
  | `RM_T\|10` with `match_prefix_set` `PS_DOES_NOT_EXIST` | frrcfgd does not know the set mode, so it keeps both key map entries and sends `match ip address prefix-list PS_DOES_NOT_EXIST` and `match ipv6 address prefix-list PS_DOES_NOT_EXIST` ([frrcfgd.py `BGPKeyMapList`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L540-L574)). The sequence matches no route | nobody |
  | `route_map_in` `RM_DOES_NOT_EXIST` on peer 1 | frrcfgd sends the binding. FRR denies every route from peer 1 (see [FRR behavior](#frr-behavior-that-the-tests-depend-on)) | nobody |
  | `PREFIX_SET` `PS_LC` with `mode` `ipv4` and `PS_LC\|10\|100.64.1.0/24\|exact` | frrcfgd lowercases the mode and creates `ip prefix-list PS_LC`. The startup template compares the mode with `IPv4` and skips the set | nobody at runtime |
  | `PREFIX` `PS_BAD\|10\|100.64.4.0/24\|33..40` and `PS_BAD\|20\|100.64.4.0/24\|26..25` | frrcfgd sends the command, logs `failed to add prefix ... to set PS_BAD`, and removes the entry from its cache ([frrcfgd.py `__update_bgp`, `PREFIX` branch](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py#L3116-L3175)) | FRR |
  | `COMMUNITY_SET` `CS_BAD` `STANDARD`, `ANY`, `community_member` `["65100"]` | frrcfgd sends `bgp community-list standard CS_BAD permit 65100` and logs `failed running BGP community config command` | FRR |
  | `COMMUNITY_SET` `CS_SOME` `STANDARD`, `match_action` `SOME`, `community_member` `["65100:100"]` | `hdl_com_set()` sends no `permit` line, because the value is neither `any` nor `all`, and logs nothing | frrcfgd, silently |

- **Steps:** For each input, write it, check, and delete it. Then write a valid row `RM_IN_V4|60`.
- **Expected:**
  - The result in the handling column for each input.
  - `supervisorctl status frrcfgd` in the `bgp` container is `RUNNING` after each input. frrcfgd has `autorestart=false` ([`supervisord.conf.common.j2`](https://github.com/sonic-net/sonic-buildimage/blob/6024a5ae53422c7848964d5ed1a2a9698b908fdc/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L167-L176)), so a crash stays visible.
  - The baseline render check and route check pass after each input, except for peer 1 routes while `RM_DOES_NOT_EXIST` is bound.
  - After the input is deleted, the baseline is back, and `RM_IN_V4|60` is rendered within 15 seconds.
  - The invalid rows are deleted in a `finally` block, because one invalid row makes every later GCU patch fail.

#### TC-6.3 Scale

- **Parametrize:** `scale` takes 1000 `PREFIX` entries in 100 sets, 200 `ROUTE_MAP` sequences, and 100 community sets.
- **Steps:**
  1. Record the RSS of `bgpd`, `zebra`, and `frrcfgd` (`ps -o rss`) in the `bgp` container.
  2. Apply the rows with GCU.
  3. Restart the `bgp` container.
  4. Remove the rows with GCU, and wait 120 seconds.
- **Expected:**
  - The render check passes within 120 seconds after step 2 and after step 3.
  - After step 4, the RSS of each process is at most 10 percent above the value from step 1.
  - After step 4, the CPU use of each process, sampled every 5 seconds for 60 seconds with `top -b`, has an average below 10 percent.
  - No `ERR` message from `bgpd` or `frrcfgd` in syslog during the test.
  - The thresholds are proposals until Q6 is answered.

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
| R1 | Every field in the [Field coverage inventory](#field-coverage-inventory) that is not marked as not covered is rendered to the matching FRR command on both paths, or is shown not to be rendered. | TC-1.1 to TC-1.7, TC-2.3 to TC-2.5, TC-2.8 |
| R2 | The rendered policy has the expected effect on accepted routes and on route attributes, for IPv4 and IPv6. | TC-1.x, TC-2.1, TC-7.1 |
| R3 | Policy is applied at every attachment point: neighbor, peer-group, redistribution, network, aggregate, default-originate, unsuppress-map, table-map, VRF import, and in a non-default VRF. | TC-2.1 to TC-2.5, TC-2.7, TC-2.8 |
| R4 | The behavior of an eBGP neighbor without policy is defined and controllable. | TC-2.6 |
| R5 | Runtime modification and deletion are applied without a session reset, and deletion of referenced objects is handled. | TC-3.1 to TC-3.5 |
| R6 | The result does not depend on the order in which CONFIG_DB rows are written, and YANG defaults are applied. | TC-4.1 to TC-4.3 |
| R7 | The startup path produces the same FRR configuration and the same routing result as the runtime path, in every routing config mode. | TC-1.1, TC-1.3, TC-1.5, TC-1.7, TC-2.3 to TC-2.5, TC-2.8, TC-5.1 to TC-5.4, TC-7.2 |
| R8 | Invalid policy is rejected by YANG through GCU, values that YANG accepts and FRR rejects do not change the valid policy, and invalid data written directly does not break frrcfgd. | TC-6.1, TC-6.2 |
| R9 | Policy scales to the target size. | TC-6.3 |
| R10 | Policy controls forwarding in the ASIC. | TC-2.8, TC-7.1, TC-7.2 |
| R11 | Policy is applied per ASIC namespace. | TC-8.1 |

## Topology Applicability Matrix

This matrix is the reference for where each test case runs. On multi-ASIC DUTs, test cases other than TC-8.1 run in the namespace of the test port.

| Test case | t0 | t1 / t1-lag | t1-multi-asic | t2 | KVM | Reason for N or a limit |
| --------- | -- | ----------- | ------------- | -- | --- | ----------------------- |
| TC-1.x | Y | Y | Y | Y | Y | |
| TC-2.x | Y | Y | Y | Y | Y | |
| TC-3.x | Y | Y | Y | Y | Y | |
| TC-4.x | Y | Y | Y | Y | Y | |
| TC-5.1, TC-5.2, TC-5.4 | Y | Y | Y | Y | Y | |
| TC-5.3 | Y | Y | Y | cold only | cold only | T2: fast and warm reboot of a chassis are out of scope for this plan. KVM: `fast` and `warm` check traffic during the reboot, and KVM has no ASIC data plane (as TC-7.x) |
| TC-6.1, TC-6.2 | Y | Y | Y | Y | Y | |
| TC-6.3 | Y | Y | N | Y | N | Multi-ASIC runs the same per-namespace code as t1; KVM CPU and memory values are not representative |
| TC-7.x | Y | Y | Y | Y | N | KVM has no ASIC data plane |
| TC-8.1 | N | N | Y | Y | N | Needs more than one ASIC namespace |

## Automation Notes

- **Location:** A new directory `tests/bgp/routing_policy/` with:
  - `conftest.py`: test loopback, exabgp peers, baseline policy, restoration, and helpers
  - `test_policy_tables.py`: TC-1.x, TC-2.x
  - `test_policy_runtime.py`: TC-3.x, TC-4.x
  - `test_policy_startup.py`: TC-5.x
  - `test_policy_validation.py`: TC-6.x
  - `test_policy_dataplane.py`: TC-7.x, TC-8.1
- **Mode:** The modules use the `frr_config_mode` fixture from [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461) restricted to `frr_mgmt_framework`, or skip when the DUT cannot run frrcfgd.
- **Peers:**
  - The conftest writes the `BGP_NEIGHBOR` and `BGP_NEIGHBOR_AF` rows of the test peers without `peer_group_name` (see [Testbed](#testbed)). It does not call `BGPNeighbor.start_session()`.
  - It starts exabgp with `ptfhost.exabgp(..., dump_script=<path>)`. `BGPNeighbor.start_session()` does not pass `dump_script`. `ansible/library/exabgp.py` `setup_exabgp_conf()` then adds an exabgp process that receives parsed updates in JSON.
  - A new dump script, based on `tests/bgp/bgp_monitor_dump.py`, writes each received announce and withdraw with its attributes (AS path, MED, origin, communities, extended communities, next hop) to one file per peer. `tests/bgp/bgp_monitor_dump.py` writes the prefixes only, so it cannot check attributes.
  - The announced routes need `community`, `extended-community`, `med`, and `origin`. `BGPNeighbor.announce_route()` supports only the AS path, so the conftest sends the `announce route` command to the exabgp HTTP API itself, in the same way.
  - The peer check uses the dump file. `show bgp ... advertised-routes` on the DUT is a second check.
- **Render check:** A helper parses `show running-config` into sets of route-map, prefix-list, community-list, and as-path entries, so that the comparison does not depend on line order. FRR may print route-map sequences of different types in a different order (pre-validation showed `deny 40` before `permit 10`).
- **Startup render check:** TC-5.x first renders the startup templates with `sonic-cfggen` into a temporary file (see the command in [Related DUT CLI Commands](#related-dut-cli-commands)) and compares them with the runtime configuration. A failure such as N5 is then reported as a render error instead of a missing BGP configuration.
- **Expected failures:** N1 to N15 use `conditional_mark` entries with the tracking PR or issue, one entry per affected parameter, so that they are removed when the fix is merged.
- **Restoration:**
  - The module does not use `setup_interfaces` from `tests/bgp/conftest.py`. Its teardown runs `config save -y` before `config_reload()` (lines 694 to 696), which would write any policy row left in CONFIG_DB to `/etc/sonic/config_db.json`. The module configures the test port addresses itself and removes them without `config save`.
  - A module fixture, requested first so that pytest tears it down last, saves at setup: `/etc/sonic/config_db.json`, the `DEVICE_METADATA|localhost` fields `docker_routing_config_mode`, `frr_mgmt_framework_config`, and `use_template_render_for_restore`, and `/etc/frr/frr.conf` in the `bgp` container.
  - At teardown, in a `try`/`finally` chain, it copies back `/etc/sonic/config_db.json` and `/etc/frr/frr.conf`, and then runs `config reload -y` as the last step. The reload restores the `DEVICE_METADATA` fields from the saved file. It then checks that the fields have the saved values and that the BGP sessions of the topology are established.
  - Each test case removes its own rows in a `finally` block. TC-5.2, TC-5.3, TC-5.4, and TC-6.2 restore their files in a `finally` block too, so that a failed assertion does not leave a saved policy, a changed routing config mode, or an invalid row.
- **Restart rate:** `bgp.service` has `StartLimitBurst=3` in 20 minutes. TC-5.x run `systemctl reset-failed bgp` before each restart, or group restarts, to avoid `start-limit-hit`. This was hit during pre-validation.
- **Loganalyzer:** Expected frrcfgd error messages for TC-6.1 and TC-6.2 are added to the ignore list for those tests only.
- **Pre-validation:** On a Broadcom-based DUT running a 202511 image (FRR 10.4.1, `separated` mode), back to back with a second SONiC device as the BGP peer, the following were run:
  - TC-1.1 (exact, `25..26`, `/8 32..32` at runtime and after restart), TC-1.2 (STANDARD, ANY), TC-1.3 (route-target), TC-1.4
  - TC-1.5 and TC-1.7 for `match_prefix_set`, `match_community`, `match_ext_community`, `match_as_path`, `set_local_pref`, `set_med`, `set_community_inline`, `set_asn` with `set_repeat_asn`
  - TC-2.1, TC-2.3 (connected, IPv4), TC-2.6
  - TC-3.2, TC-3.3 (sequence delete), TC-3.4
  - TC-4.1, TC-4.3, TC-5.1, TC-6.1 (leafref), and TC-7.1 (APPL_DB and ASIC_DB, without traffic)

  The pre-validation used the DUT's Loopback0 address in `PS_LO`, and its peer did not inherit a route-map from a peer-group. The other test cases need the PTF testbed or other images and were not pre-validated.

## Open Questions for Reviewers

1. **Q1 Startup path design:** Should the startup path in `separated` mode keep rendering policy from the Jinja templates, or should frrcfgd replay CONFIG_DB at startup in all modes (as `unified` mode can)? A single path would remove the class of differences in N3 to N5 and N9 to N15. The plan tests the equivalence either way.
2. **Q2 eBGP without policy (N6):** Is the expected frrcfgd behavior to keep FRR's `ebgp-requires-policy` default, or to match bgpcfgd? [sonic-buildimage#28543](https://github.com/sonic-net/sonic-buildimage/pull/28543) adds `BGP_GLOBALS.ebgp_requires_policy`. TC-2.6 will test that field when it merges.
3. **Q3 Logging (N7):** Where should frrcfgd errors appear on the host? If they are expected in `/var/log/syslog`, TC-4.x, TC-6.1, and TC-6.2 will check for them.
4. **Q4 Deleting a referenced set:** What is the expected FRR state after a `PREFIX_SET` row is deleted while its `PREFIX` rows remain?
5. **Q5 New fields:** Should the plan add the tables and fields from the open PRs (`PROTOCOL_ROUTE_MAP`, `set_src`, `set_on_match_*`, `LARGE_COMMUNITY_SET`, `set_as_path_replace`) now, marked as pending, or after they merge?
6. **Q6 Scale target:** Is there a target size for policy tables on T0, T1, and T2, and are the TC-6.3 CPU and memory thresholds acceptable?
7. **Q7 `default_rmap` alone (N14):** Should `default_rmap` without `send_default_route` `true` enable default-originate, as the runtime path does, or do nothing, as the startup template does?
8. **Q8 `action` on community and as-path sets:** `COMMUNITY_SET`, `EXTENDED_COMMUNITY_SET`, and `AS_PATH_SET` have an `action` field in YANG, and neither path renders it (both always use `permit`). Should `deny` be rendered, or should the field be removed from YANG?
9. **Q9 `PREFIX` without `action`:** YANG has no default for `action`. Is `permit`, which the startup template uses, the intended default?

## References

- [sonic-route-map.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-route-map.yang), [sonic-routing-policy-sets.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-routing-policy-sets.yang), [sonic-route-common.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-route-common.yang)
- [frrcfgd.py](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-frr-mgmt-framework/frrcfgd/frrcfgd.py) and [frrcfgd templates](https://github.com/sonic-net/sonic-buildimage/tree/master/src/sonic-frr-mgmt-framework/templates/bgpd)
- [docker_init.sh](https://github.com/sonic-net/sonic-buildimage/blob/master/dockers/docker-fpm-frr/docker_init.sh), [supervisord.conf.common.j2](https://github.com/sonic-net/sonic-buildimage/blob/master/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2), [configdb-load.sh](https://github.com/sonic-net/sonic-buildimage/blob/master/files/scripts/configdb-load.sh)
- Line references to sonic-buildimage are at commit [6024a5ae5](https://github.com/sonic-net/sonic-buildimage/commit/6024a5ae53422c7848964d5ed1a2a9698b908fdc). Line references to FRR are at tag [frr-10.7.1](https://github.com/FRRouting/frr/tree/frr-10.7.1).
- [SONiC FRR-BGP Extended Unified Configuration Management Framework HLD](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/SONiC_Design_Doc_Unified_FRR_Mgmt_Interface.md)
- [sonic-mgmt#26461](https://github.com/sonic-net/sonic-mgmt/pull/26461): Dual-mode (bgpcfgd and frr_mgmt_framework) test support
- [sonic-buildimage#28482](https://github.com/sonic-net/sonic-buildimage/issues/28482): frrcfgd parity gaps with bgpcfgd
- [sonic-buildimage#28543](https://github.com/sonic-net/sonic-buildimage/pull/28543): frrcfgd BGP feature parity
- [sonic-buildimage#29846](https://github.com/sonic-net/sonic-buildimage/pull/29846): Replay CONFIG_DB routing tables at startup in split-unified mode
- [sonic-buildimage#29912](https://github.com/sonic-net/sonic-buildimage/pull/29912): Compare PREFIX masklength bounds as numbers in pref_list.j2
- [sonic-buildimage#30759](https://github.com/sonic-net/sonic-buildimage/pull/30759): Apply declared defaults for prefix-set mode and prefix action
- [sonic-buildimage#14183](https://github.com/sonic-net/sonic-buildimage/pull/14183): Fix incorrect rendering of route-map references
- [FRR route-map documentation](https://docs.frrouting.org/en/latest/routemap.html), [FRR BGP documentation](https://docs.frrouting.org/en/latest/bgp.html)
