# Class-Based Forwarding (CBF) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/23/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/23/2026 | Khozema Miyaji | Address review: restore each FC binding field (value and presence) on every touched port and check the ASIC attributes; `config cbf` cases need test-owned maps in every namespace; APPL_DB ownership preflight and explicit cold-start flags before cold restarts; MPLS enabled by `hset`/`hdel` of the `mpls` field of the routed interface; label routes carry `mpls_pop`; the VS hook waits for the syncd acknowledgement; TC-1.10, TC-3.5 and TC-3.7 observe each step before the next; TC-3.6 and TC-4.5 use objects that nothing else references; missing prerequisites of TC-4.13, TC-4.14, TC-7.6; PID check after a restart and per-branch TC-6.2; restarts on ASIC 0 only; TC-5.3 needs FC support and CRM fields; PortChannel member sets in section 7; TC-7.3 uses a selection map with FC 0 and a positive control; G-11 (log format) removed; TC-1.1/TC-1.2 and the three cold-restart cases merged (66 to 63 cases) |
| 0.3 | 12/30/2026 | Khozema Miyaji | Address review: the `config reload` variant of TC-6.1 and TC-6.3 call the framework `config_reload()` with `yang_validate=False`, because its default post-reload YANG check fails while the FC map binding (G-1) or FC 255 is in CONFIG_DB |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Release Branches](#release-branches)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed and Applicability](#testbed-and-applicability)
- [Setup and Restore](#setup-and-restore)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [HLD Traceability](#hld-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [Bugs and Gaps Found](#bugs-and-gaps-found)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| CBF | Class-based forwarding: the forwarding class of a packet selects one member of a next hop group |
| FC | Forwarding class. An 8-bit value that the ingress port assigns from the DSCP or MPLS EXP of the packet |
| FC map | A CONFIG_DB `DSCP_TO_FC_MAP` or `EXP_TO_FC_MAP` entry, programmed as a SAI QoS map of type `SAI_QOS_MAP_TYPE_DSCP_TO_FORWARDING_CLASS` or `SAI_QOS_MAP_TYPE_MPLS_EXP_TO_FORWARDING_CLASS` |
| Selection map | An APPL_DB `FC_TO_NHG_INDEX_MAP_TABLE` entry (FC -> member index), programmed as `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MAP` of type `SAI_NEXT_HOP_GROUP_MAP_TYPE_FORWARDING_CLASS_TO_INDEX` |
| CBF group | An APPL_DB `CLASS_BASED_NEXT_HOP_GROUP_TABLE` entry (ordered member list + selection map), programmed as `SAI_OBJECT_TYPE_NEXT_HOP_GROUP` with `SAI_NEXT_HOP_GROUP_ATTR_TYPE` = `SAI_NEXT_HOP_GROUP_TYPE_CLASS_BASED` |
| Member NHG | An APPL_DB `NEXTHOP_GROUP_TABLE` entry that is a member of a CBF group |
| Max FCs | The value of `SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES`. Valid FC values are `0` to `max - 1` |
| Producer | The application that writes the APPL_DB CBF tables. SONiC has none (fpmsyncd does not write them); the tests use `swssconfig` |
| VS hook | The vs-only unit test channel of the virtual switch SAI (`SAI_VS_UNITTEST_CHANNEL`), used to set a read-only switch attribute (see [KVM FC capability](#kvm-fc-capability)) |
| HW | A physical DUT whose SAI supports CBF |

## Introduction

### Objective

Class-based forwarding lets a route use different paths for the same destination, chosen by the forwarding class of the packet. The ingress port maps the DSCP (IP) or EXP (MPLS) of a packet to an FC. A route that points to a CBF group then forwards the packet through the member that the selection map gives for that FC ([HLD section 1](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L47-L60)).

The HLD ends with "Adding sonic-mgmt unit tests in the near future" ([HLD L233-L235](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L233-L235)). No sonic-mgmt test or plan exists today. This plan validates, on a sonic-mgmt testbed, that:

1. CONFIG_DB `DSCP_TO_FC_MAP` and `EXP_TO_FC_MAP` entries and their `PORT_QOS_MAP` bindings are programmed, updated, unbound and removed, and invalid values are rejected without a crash;
2. the YANG models, GCU and the `config cbf` commands behave as the code says, including the places where they disagree with orchagent;
3. APPL_DB selection maps, CBF groups and routes or label routes that use them are programmed into ASIC_DB with the right types, sizes, member order and references, in any order of arrival;
4. updates and deletes of objects in use are deferred or applied as the code says, and nothing leaks;
5. a platform without FC support rejects the maps cleanly;
6. the state is correct after `config reload`, swss restart, swss warm restart, warm reboot and cold reboot;
7. on hardware, packets with different DSCP or EXP values leave through the member that the maps select, and the five forwarding rules of HLD 2.1 hold.

## Feature Overview

### Configuration and state

| DB | Key | Fields | Written by | Read by |
| -- | --- | ------ | ---------- | ------- |
| CONFIG_DB | `DSCP_TO_FC_MAP\|<name>` | `<dscp>` = `<fc>` (one field per DSCP) | operator, GCU, `config cbf reload` | QosOrch |
| CONFIG_DB | `EXP_TO_FC_MAP\|<name>` | `<exp>` = `<fc>` | operator, GCU, `config cbf reload` | QosOrch |
| CONFIG_DB | `PORT_QOS_MAP\|<port>` | `dscp_to_fc_map` = `<name>`, `exp_to_fc_map` = `<name>` (next to the other QoS map fields) | operator | QosOrch |
| APPL_DB | `FC_TO_NHG_INDEX_MAP_TABLE:<name>` | `<fc>` = `<member index>` | producer | NhgMapOrch |
| APPL_DB | `NEXTHOP_GROUP_TABLE:<name>` | `nexthop`, `ifname` (and `mpls_nh`, `weight`), or `nexthop_group` for a recursive group | producer | NhgOrch |
| APPL_DB | `CLASS_BASED_NEXT_HOP_GROUP_TABLE:<name>` | `members` = comma-separated `NEXTHOP_GROUP_TABLE` keys (order = member index), `selection_map` = `FC_TO_NHG_INDEX_MAP_TABLE` key | producer | CbfNhgOrch |
| APPL_DB | `ROUTE_TABLE:<prefix>`, `LABEL_ROUTE_TABLE:<label>` | `nexthop_group` = a `NEXTHOP_GROUP_TABLE` or `CLASS_BASED_NEXT_HOP_GROUP_TABLE` key, without `nexthop`/`ifname` | producer | RouteOrch |

| ASIC_DB object | Attributes checked |
| -------------- | ------------------ |
| `SAI_OBJECT_TYPE_QOS_MAP` | `SAI_QOS_MAP_ATTR_TYPE` = `SAI_QOS_MAP_TYPE_DSCP_TO_FORWARDING_CLASS` or `SAI_QOS_MAP_TYPE_MPLS_EXP_TO_FORWARDING_CLASS`; `SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST` (JSON `list` of `key.dscp` or `key.mpls_exp` -> `value.fc`) |
| `SAI_OBJECT_TYPE_PORT` | `SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP`, `SAI_PORT_ATTR_QOS_MPLS_EXP_TO_FORWARDING_CLASS_MAP` = QoS map OID, or `oid:0x0` after unbind |
| `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MAP` | `SAI_NEXT_HOP_GROUP_MAP_ATTR_TYPE` = `SAI_NEXT_HOP_GROUP_MAP_TYPE_FORWARDING_CLASS_TO_INDEX`; `SAI_NEXT_HOP_GROUP_MAP_ATTR_MAP_TO_VALUE_LIST` = `{"count":N,"list":[{"key":<fc>,"value":<index>},...]}` (order not fixed) |
| `SAI_OBJECT_TYPE_NEXT_HOP_GROUP` (CBF) | `SAI_NEXT_HOP_GROUP_ATTR_TYPE` = `SAI_NEXT_HOP_GROUP_TYPE_CLASS_BASED`, `SAI_NEXT_HOP_GROUP_ATTR_CONFIGURED_SIZE` = number of members, `SAI_NEXT_HOP_GROUP_ATTR_SELECTION_MAP` = selection map OID |
| `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER` (CBF) | `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID` = CBF group OID, `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID` = member NHG OID (a `NEXT_HOP` OID when the member NHG has one next hop and no group object), `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_INDEX` = position in `members` |
| `SAI_OBJECT_TYPE_ROUTE_ENTRY`, `SAI_OBJECT_TYPE_INSEG_ENTRY` | `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` / `SAI_INSEG_ENTRY_ATTR_NEXT_HOP_ID` = CBF group OID |

There is no `show` command for CBF objects. The tests read the databases, `dump state route` (TC-4.14) and the COUNTERS_DB CRM fields `crm_stats_nexthop_group_map_used` and `crm_stats_nexthop_group_map_available` (the `crm show resources` CLI has no NHG map row).

### Data path

```text
CONFIG_DB DSCP_TO_FC_MAP|M / EXP_TO_FC_MAP|M  -> QosOrch -> QOS_MAP (DSCP/EXP -> FC)
CONFIG_DB PORT_QOS_MAP|<port> dscp_to_fc_map  -> QosOrch -> PORT attr QOS_DSCP_TO_FORWARDING_CLASS_MAP
APPL_DB  FC_TO_NHG_INDEX_MAP_TABLE:S          -> NhgMapOrch -> NEXT_HOP_GROUP_MAP (FC -> index)
APPL_DB  NEXTHOP_GROUP_TABLE:A, :B            -> NhgOrch -> NEXT_HOP (one next hop) or NEXT_HOP_GROUP (ECMP)
APPL_DB  CLASS_BASED_NEXT_HOP_GROUP_TABLE:G   -> CbfNhgOrch -> NEXT_HOP_GROUP type CLASS_BASED,
         members "A,B", selection_map S                         members A (index 0), B (index 1)
APPL_DB  ROUTE_TABLE:<prefix> nexthop_group G -> RouteOrch -> ROUTE_ENTRY next hop = group G
packet DSCP d on a bound port -> FC f -> route lookup -> group G -> member S[f] -> egress
```

### Source references

Links are pinned to the submodule SHAs that sonic-buildimage master [c4acde99](https://github.com/sonic-net/sonic-buildimage/commit/c4acde99bbdad4015ed285f8a040208fd2a58b61) builds: sonic-swss `7bccf36f`, sonic-utilities `52f86e86`, sonic-sairedis `72a1b69d`, sonic-swss-common `83af2430`. The HLD is pinned to SONiC `692b056b`.

| Component | What | Pinned source |
| --------- | ---- | ------------- |
| HLD | Requirements, tables, orchagent design | [cbf_hld.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md): rules [L65-L70](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L65-L70), restriction [L82](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L82), APPL_DB [L89-L146](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L89-L146), CONFIG_DB [L148-L193](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L148-L193), orchagent [L196-L214](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L196-L214) |
| Implementation PRs | Orchagent, fixes, CLI, templates, YANG | [sonic-swss PR 1963](https://github.com/sonic-net/sonic-swss/pull/1963), [sonic-swss PR 2049](https://github.com/sonic-net/sonic-swss/pull/2049) (max FC is a count), [sonic-swss PR 2056](https://github.com/sonic-net/sonic-swss/pull/2056) (wait for a member), [sonic-utilities PR 1799](https://github.com/sonic-net/sonic-utilities/pull/1799) (`config cbf`), [sonic-buildimage PR 8689](https://github.com/sonic-net/sonic-buildimage/pull/8689) (template), [sonic-buildimage PR 9116](https://github.com/sonic-net/sonic-buildimage/pull/9116) (YANG) |
| Table names | APPL_DB names | [schema.h L55-L56, L129](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/schema.h#L55-L129) |
| orchagent | Orch creation and order (`NhgMapOrch`, `NhgOrch`, `CbfNhgOrch` before `RouteOrch` and `QosOrch`) | [orchdaemon.cpp L383-L384](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L383-L384), [L423-L440](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L423-L440), [L547](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L547), [L559](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L559) |
| orchagent | Retry cadence: every select timeout (1000 ms) and after every handled event | [orchdaemon.cpp L26](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L26), [L1167-L1216](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1167-L1216) |
| QosOrch | Port attribute and table maps for `dscp_to_fc_map`, `exp_to_fc_map`; DSCP max 63, EXP max 7 | [qosorch.cpp L59-L73](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L59-L73), [L99-L120](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L99-L120) |
| QosOrch | Generic map SET/DEL: create (`Created [..]`), update (`Set [..]`), delete deferred while referenced, SET waits while a delete is pending | [qosorch.cpp L124-L200](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L124-L200) |
| QosOrch | DSCP_TO_FC and EXP_TO_FC parsing and SAI create | [qosorch.cpp L1039-L1130](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1039-L1130), [L1132-L1216](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1132-L1216) |
| QosOrch | `PORT_QOS_MAP\|global` accepts only `dscp_to_tc_map` | [qosorch.cpp L2006-L2015](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2006-L2015) |
| QosOrch | Port binding: DEL row sets every map to `oid:0x0` and PFC to 0; SET waits for maps, removes fields that went away, applies all maps | [qosorch.cpp L2046-L2229](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2046-L2229) |
| QosOrch | Task status handling (`Failed to process invalid QOS task`) | [qosorch.cpp L2254-L2299](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2254-L2299) |
| NhgMapOrch | Map availability from SAI, SET/DEL, reference count, largest index | [nhgmaporch.cpp L19-L242](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L19-L242) |
| NhgMapOrch | Max FCs from `SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES`, read once per orchagent life (static cache), `0` when the get fails | [nhgmaporch.cpp L299-L325](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L299-L325) |
| NhgMapOrch | Map value validation | [nhgmaporch.cpp L330-L390](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L330-L390) |
| CbfNhgOrch | SET/DEL handling, limit check, deferred delete | [cbfnhgorch.cpp L38-L200](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L38-L200) |
| CbfNhgOrch | Member list validation (not empty, unique) | [cbfnhgorch.cpp L212-L238](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L212-L238) |
| CbfNhgOrch | Group create (type, size, selection map, index check) | [cbfnhgorch.cpp L287-L376](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L287-L376) |
| CbfNhgOrch | Update: remove all members and add the new list; selection map change | [cbfnhgorch.cpp L453-L593](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L453-L593) |
| CbfNhgOrch | Member sync and member attributes | [cbfnhgorch.cpp L603-L743](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L603-L743) |
| CbfNhg | The destructor removes the SAI group | [cbfnhgorch.h L46](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.h#L46) |
| RouteOrch | `nexthop_group` parsing; both `nexthop_group` and `nexthop` is an error | [routeorch.cpp L785-L835](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L785-L835) |
| RouteOrch | Group lookup (NhgOrch first, then CbfNhgOrch) and reference counts | [routeorch.cpp L2789-L2797](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2789-L2797), [L2395-L2406](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2395-L2406), [L3755-L3805](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L3755-L3805) |
| MplsRouteOrch | Label routes with `nexthop_group` | [mplsrouteorch.cpp L155-L173](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/mplsrouteorch.cpp#L155-L173), [L687-L692](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/mplsrouteorch.cpp#L687-L692) |
| NhgOrch | A group of one next hop uses the next hop OID; delete deferred while referenced | [nhgorch.h L85-L93](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.h#L85-L93), [nhgorch.cpp L831-L852](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L831-L852), [L426-L464](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L426-L464) |
| NhgOrch | An update that changes the SAI ID moves routes and label routes only | [nhgorch.cpp L401-L411](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L401-L411), [L987-L1054](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L987-L1054), [L1204-L1219](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L1204-L1219) |
| Orch | Exceptions from `doTask` are caught and logged; the task stays queued | [orch.cpp L629-L658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L629-L658), [L344-L355](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L344-L355) |
| fpmsyncd | Warm restart restores and reconciles `ROUTE_TABLE` and `LABEL_ROUTE_TABLE`; timer 120 s, EOIU hold 3 s | [routesync.cpp L183-L194](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/routesync.cpp#L183-L194), [fpmsyncd.cpp L51-L56](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp#L51-L56), [warmRestartHelper.cpp L186-L211](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/warmrestart/warmRestartHelper.cpp#L186-L211) |
| vs SAI | NHG map availability 512; no value for max FCs (get returns `SAI_STATUS_NOT_IMPLEMENTED` unless the VS hook is used) | [VirtualSwitchSaiInterface.cpp L907-L911](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/VirtualSwitchSaiInterface.cpp#L907-L911), [SwitchStateBase.cpp L2969-L2987](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L2969-L2987) |
| vs SAI | Unit test channel thread, `enable_unittests`, `set_ro` | [Sai.cpp L301](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/Sai.cpp#L301), [SaiUnittests.cpp L12-L98](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SaiUnittests.cpp#L12-L98) |
| YANG | `DSCP_TO_FC_MAP` (DSCP 0-63, FC `[0-7]?`), `EXP_TO_FC_MAP` (EXP `[0-7]?`, FC `[0-7]?`) | [sonic-dscp-fc-map.yang L29-L71](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-dscp-fc-map.yang#L29-L71), [sonic-exp-fc-map.yang L29-L71](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-exp-fc-map.yang#L29-L71) |
| YANG | `PORT_QOS_MAP` leaves (no `dscp_to_fc_map`, no `exp_to_fc_map`) | [sonic-port-qos-map.yang L66-L157](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-port-qos-map.yang#L66-L157) |
| sonic-yang | An unknown field fails the table: `All Keys are not parsed in <table>` -> `Data Loading Failed` | [sonic_yang_ext.py L255-L256](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L255-L256), [L425-L487](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L425-L487), [L560-L578](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L560-L578), [L977-L1004](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L977-L1004) |
| Template | Generic `cbf_config.j2` (`AZURE` maps), installed as a script; no HwSKU directory has `cbf.json.j2` | [cbf_config.j2](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/cbf_config.j2#L1-L82), [rules/scripts.mk L17-L18](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/rules/scripts.mk#L17-L18) |
| swss.sh | Cold start flushes APPL_DB and ASIC_DB; warm start does not | [swss.sh L428-L439](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L439) |
| swss.service | `StartLimitIntervalSec=1200`, `StartLimitBurst=3` | [swss.service.j2 L18-L19](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/swss.service.j2#L18-L19) |
| CLI | `config cbf clear` and `config cbf reload [--dry_run FILE] [--json-data JSON]` | [config/main.py L921-L939](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L921-L939), [L4378-L4450](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4378-L4450) |
| CLI | `config qos reload` clears `PORT_QOS_MAP` but not the FC map tables | [config/main.py L1050-L1071](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1050-L1071) |
| CLI | `config reload` YANG validation of the file | [config/main.py L1924-L1955](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955), [L2414-L2463](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2463) |
| GCU | Full-config YANG validation | [gu_common.py L149-L180](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/generic_config_updater/gu_common.py#L149-L180) |
| dump | `dump state route` follows `CLASS_BASED_NEXT_HOP_GROUP_TABLE` `members` as one key | [dump/plugins/route.py L99-L119](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/dump/plugins/route.py#L99-L119), [L215-L262](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/dump/plugins/route.py#L215-L262) |

## Release Branches

Checked on 12/23/2026 at the submodule SHAs of the release branch heads of sonic-buildimage: `202511` [55f3b56d](https://github.com/sonic-net/sonic-buildimage/commit/55f3b56dfbd1494d40085c954949607bdfeb2d24) (sonic-swss [177c7a00](https://github.com/sonic-net/sonic-swss/commit/177c7a009f5e91a74665c9059773a0d6eff210d0), sonic-utilities [61e324d0](https://github.com/sonic-net/sonic-utilities/commit/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa)), `202605` [ba93c34e](https://github.com/sonic-net/sonic-buildimage/commit/ba93c34e15f23163390a338d0b6c088584cacc49) (sonic-swss [4adc1f71](https://github.com/sonic-net/sonic-swss/commit/4adc1f713fdcc57a9241a6786ad13c895f06f661), sonic-utilities [0767ce9c](https://github.com/sonic-net/sonic-utilities/commit/0767ce9cbdedc0369d6134dbeccb01160e519455)) and `202611` [b7a43d41](https://github.com/sonic-net/sonic-buildimage/commit/b7a43d412bdf41211335d00b2890b9ade61db980) (sonic-swss [77f2a9c6](https://github.com/sonic-net/sonic-swss/commit/77f2a9c663ed60c3da00e71e604d0d211f56263d), sonic-utilities [e01741e3](https://github.com/sonic-net/sonic-utilities/commit/e01741e3786770d35d4d98562f51cbf10896978c)).

| Item | master | 202611 | 202605 | 202511 |
| ---- | ------ | ------ | ------ | ------ |
| `orchagent/cbf/*`, `nhgbase.*` and the FC map code of `qosorch.cpp` | yes | same code (`git diff` empty) | same | same |
| FC map YANG models; `PORT_QOS_MAP` YANG without the FC map leaves | yes | yes | yes | yes |
| vs SAI: NHG map availability 512, no max FC value, unit test channel | yes | yes | yes | yes |
| `config cbf clear`, `config cbf reload` | yes | yes | yes | yes |
| `config cbf reload --dry_run` keeps the live tables | yes ([sonic-utilities PR 5205](https://github.com/sonic-net/sonic-utilities/pull/5205)) | no: clears them ([config/main.py L4220-L4227](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L4220-L4227)) | no ([L3677-L3684](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L3677-L3684)) | no ([L3389-L3396](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L3389-L3396)) |
| `config reload <file>` validates the file with YANG | yes | yes ([L2435-L2441](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L2435-L2441)) | yes ([L2215-L2221](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L2215-L2221)) | yes ([L2087-L2093](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L2087-L2093)) |
| `config reload` (default file, no `-f`) validates `config_db.json` with YANG | yes | yes ([L2392-L2434](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L2392-L2434)) | no | no |
| NhgOrch moves routes when a group update changes its SAI ID ([sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969)) | yes | yes | no (routes keep the old ID too) | no |
| CBF members follow such an ID change | no ([sonic-swss PR 5286](https://github.com/sonic-net/sonic-swss/pull/5286), open) | no | no | no |

So the module runs on all four branches. The cases that depend on a branch say so, and their marks list the branches (see [Automation Notes](#automation-notes)).

## Existing Coverage and Gap Analysis

| Where | What it covers | What it does not cover |
| ----- | -------------- | ---------------------- |
| sonic-mgmt `tests/` | Nothing. `git grep -i -E 'DSCP_TO_FC\|EXP_TO_FC\|\bcbf\b\|FC_TO_NHG\|CLASS_BASED\|selection_map\|forwarding.class'` on master [c94588a7](https://github.com/sonic-net/sonic-mgmt/commit/c94588a7f539024de2b1074d4b3097a3cda4a0d4) finds no test. No test writes `NEXTHOP_GROUP_TABLE` either | Everything in this plan |
| sonic-mgmt `docs/testplan/` | [Dump-State-test-plan.md L574](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/dump/Dump-State-test-plan.md#L574) notes that no CBF route is on the DUT. [Next-hop-split-test-plan.md](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/Next-hop-split-test-plan.md) covers `NEXTHOP_GROUP_TABLE` routes, not CBF | CBF |
| sonic-mgmt open PRs | Searches `cbf OR "class based forwarding" OR DSCP_TO_FC OR "forwarding class"` and `"class based" OR EXP_TO_FC OR CLASS_BASED_NEXT_HOP_GROUP` in `repo:sonic-net/sonic-mgmt` on 12/23/2026 find only unrelated PRs (ECN plan, CRM next hop group fixes) | - |
| sonic-swss DVS | [test_nhg.py L2159-L2734](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_nhg.py#L2159-L2734) (CBF group, selection map, validation, update, reference counts, map exhaustion), [L772-L953](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_nhg.py#L772-L953) (NHG table full), [test_qos_map.py L300-L474](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_qos_map.py#L300-L474) (FC maps, port binding). They set max FCs to 63 with [setReadOnlyAttr](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/conftest.py#L1470-L1491) | CONFIG_DB/YANG/GCU/CLI paths, port unbind, `PORT_QOS_MAP\|global`, out-of-range integers, map update that lowers the largest index, member ID change, restart and reboot, hardware data plane |
| sonic-utilities unit tests | `config cbf reload` rendering (`tests/cbf_config_input`), `dump state route` of a CBF group with one member ([route_test.py L284-L300](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/tests/dump_tests/module_tests/route_test.py#L284-L300)) | A group with two members, a real DUT |
| sonic-buildimage YANG tests | [cbfmaps.json](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/tests/yang_model_tests/tests/cbfmaps.json#L1-L24): valid maps, DSCP 64, EXP 8, FC 8 | Empty values, port binding |

## Scope

### In scope

- CONFIG_DB FC maps and `PORT_QOS_MAP` bindings (section 1), YANG, GCU and CLI (section 2).
- APPL_DB selection maps (section 3), CBF groups and the routes and label routes that use them (section 4).
- Capability handling on platforms without FC support (section 5).
- `config reload`, swss restart, swss warm restart, warm reboot and cold reboot (section 6).
- Hardware data plane for DSCP and EXP (section 7).
- Teardown and regression (section 8).

### Out of scope

- An APPL_DB producer for CBF. fpmsyncd does not write the CBF tables ([HLD L82](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L82)); the tests write them with `swssconfig`.
- The next hop group table-full path with temporary member groups ([HLD L204-L206](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L204-L206)). The DVS test `test_cbf_nhg_exhaust` covers it; filling the table on a shared DUT is too risky.
- `config qos reload`. It clears `PORT_QOS_MAP` (so the FC map bindings go away) and keeps the FC map tables ([config/main.py L1050-L1071](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1050-L1071)), and it rewrites the whole QoS and buffer configuration of a shared DUT. This plan records the behaviour here and does not run it.
- VOQ chassis and the supervisor of a multi-ASIC chassis. VPP (no CBF support in its SAI is known; see Q3).
- Performance and scale beyond the 512 selection maps of the vs SAI.

## Current Implementation Notes

Notes from reading the code at the pinned SHAs. None was run on a device. Items marked **Gap** are also listed in [Bugs and Gaps Found](#bugs-and-gaps-found).

1. **Max FCs is read once.** `NhgMapOrch::getMaxNumFcs()` keeps the value in a function-level static for the life of orchagent. If the SAI get fails it logs `WARN Switch does not support FCs` and uses `0`, so every FC map and selection map is rejected until orchagent restarts ([nhgmaporch.cpp L299-L325](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L299-L325)). The value is read the first time a DSCP_TO_FC, EXP_TO_FC or selection map is processed, or a CBF group is created.
2. **KVM has no FC capability by default.** The vs SAI does not set `SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES`; a get returns `SAI_STATUS_NOT_IMPLEMENTED` and syncd logs `WARN need to recalculate RO: SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES` ([SwitchStateBase.cpp L2969-L2987](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L2969-L2987)). The DVS tests set the attribute through the vs unit test channel. This plan does the same on KVM (the VS hook, Q1). The hook state lives in syncd, so every swss restart, `config reload` or reboot clears it, and only the next orchagent life sees the value if the hook is sent before the first FC map is processed.
3. **APPL_DB objects have no owner.** A cold swss start flushes APPL_DB ([swss.sh L428-L439](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L439)). So after swss restart, `config reload` or cold reboot, the selection maps, member NHGs, CBF groups and routes are gone until the producer writes them again. The CONFIG_DB FC maps and bindings come back from CONFIG_DB.
4. **Warm reboot removes producer routes.** fpmsyncd restores all `ROUTE_TABLE` and `LABEL_ROUTE_TABLE` entries at a warm start and deletes every entry that zebra does not send again, with `NOTICE Warm-Restart reconciliation: deleting stale entry <key> from ROUTE_TABLE` ([warmRestartHelper.cpp L186-L211](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/warmrestart/warmRestartHelper.cpp#L186-L211)). A route that the CBF producer wrote is deleted at the end of the warm restart (EOIU + 3 s, or 120 s at most; [fpmsyncd.cpp L51-L56](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp#L51-L56)). The CBF tables are not reconciled by anyone and stay. TC-6.5 expects this and writes the route again after the reconciliation (Q7).
5. **Retry loops log every pass.** A CBF group that waits for its selection map logs `ERROR FC to NHG map index <map> does not exist` on every retry, and one that waits for a member logs `WARN CBF NHG member <nhg> is not yet synced` and `ERROR Failed to sync CBF next hop group <group>`. Retries run every 1000 ms when idle and after every other handled event ([orchdaemon.cpp L1167-L1216](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1167-L1216)). LogAnalyzer must allow these lines only in the cases that create the wait.
6. **Gap: create and remove on every retry while a member is missing.** `CbfNhg::sync()` creates the SAI group, takes the selection map reference and the CRM count, then fails on the missing member; the object goes out of scope and its destructor removes the SAI group ([cbfnhgorch.cpp L95-L124](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L95-L124), [L287-L376](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L287-L376), [cbfnhgorch.h L46](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.h#L46)). So each retry is one create and one remove in `sairedis.rec`. A single ASIC_DB read can see the transient group; checks for "not created" must sample (TC-4.7, TC-4.8).
7. **An update removes all members first.** `CbfNhg::update()` removes every member and adds the new list, because `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_INDEX` is create-only ([cbfnhgorch.cpp L506-L553](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L506-L553), [HLD L208](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L208)). If a new member does not exist yet, the group stays with no members until it does, and a route that uses the group has no path for that time (TC-4.9). The group OID and the routes do not change.
8. **A member with one next hop is a next hop.** A non-recursive `NEXTHOP_GROUP_TABLE` entry with one next hop has no SAI group; its ID is the next hop OID ([nhgorch.cpp L831-L852](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L831-L852)). The CBF member then has `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID` = that `SAI_OBJECT_TYPE_NEXT_HOP` OID. A recursive entry (`nexthop_group` field) always has a group object.
9. **Gap: member ID changes are not followed.** When a member NHG changes between one and several next hops, its SAI ID changes. [sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969) moves routes and label routes in `replaceNhg()` and says "Not covered: a CBF group member that references the group still programs the old ID". The open [sonic-swss PR 5286](https://github.com/sonic-net/sonic-swss/pull/5286) adds it. On `202511` and `202605`, `NextHopGroup::update()` replaces the object in place and neither routes nor CBF members follow (TC-4.11).
10. **Name clash.** When the same key is in `NEXTHOP_GROUP_TABLE` and `CLASS_BASED_NEXT_HOP_GROUP_TABLE`, RouteOrch uses the plain group ([routeorch.cpp L3755-L3767](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L3755-L3767), [HLD L212](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L212)).
11. **Unsupported SAI.** A SAI that rejects the `CLASS_BASED` create with a status other than the resource statuses goes through `handleSaiFailure()`: an `ERROR Encountered failure in create operation, SAI API: SAI_API_NEXT_HOP_GROUP, ...`, a SAI failure dump, and the orchagent health error that is logged again every second ([saihelper.cpp L645-L685](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L645-L685), [L837-L869](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L837-L869), [orchdaemon.cpp L1147-L1151](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1147-L1151)). `parseHandleSaiStatusFailure(task_failed)` returns `true`, so `CbfNhgOrch` then stores a group with no SAI ID, and a route that uses it is given next hop `oid:0x0` ([routeorch.cpp L2395-L2406](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2395-L2406)). This plan never creates a CBF group on a platform that is not listed as supporting CBF (section 5, Q3).
12. **`PORT_QOS_MAP` side effects.** A SET of a `PORT_QOS_MAP|<port>` row applies all map fields of the row and the PFC bits again; a DEL of the row sets every QoS map of the port to `oid:0x0` and PFC to 0 ([qosorch.cpp L2060-L2110](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2060-L2110)). The tests add and remove only the `dscp_to_fc_map` and `exp_to_fc_map` fields (`hset`/`hdel`) and never delete a row that existed before.
13. **Log levels.** orchagent logs at NOTICE by default. INFO lines (for example `Unable to remove group <nhg> which is referenced` in NhgOrch, [nhgorch.cpp L450](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L450), or `Port QoS map <map> is not yet created`) are not in syslog; the tests check the DB state for those steps.
14. **HLD text differs from the code.** The HLD says there is no CLI ([HLD L224-L225](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L224-L225)), but `config cbf clear|reload` exists. Its CONFIG_DB examples use `DSCP_TO_FC_MAP_TABLE:AZURE` and its APPL_DB example uses `CLASS_BASED_NEXT_HOP_GROUP:CbfNhg1` ([HLD L118, L161, L183](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L118-L183)); the real keys are `DSCP_TO_FC_MAP|AZURE` and `CLASS_BASED_NEXT_HOP_GROUP_TABLE:CbfNhg1`.

## Testbed and Applicability

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t0` or `vms-kvm-t1-lag` (vs) | Sections 1 to 5 and 8, with the VS hook for the positive cases (Q1). Section 6 only for the CONFIG_DB and APPL_DB part (the hook is lost on every restart, note 2). The vs SAI writes ASIC_DB but does not forward by FC, and routes that only exist in APPL_DB are not in the kernel, so section 7 does not run |
| Physical t0, t1 or t1-lag with a SAI that supports `SAI_NEXT_HOP_GROUP_TYPE_CLASS_BASED`, `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MAP` and the FC QoS maps | All sections. The platforms must be listed in `tests_mark_conditions.yaml` (Q3); on any other platform sections 3, 4, 6 and 7 skip, section 5 runs its read-only checks |
| Physical DUT with MPLS support in addition | TC-7.7 (EXP) |
| Multi-ASIC | The tables are per ASIC namespace. The module runs on ASIC 0 and skips when ASIC 0 is not a front-end ASIC, because the restart helper restarts only `swss@0` ([dut_utils.py L187-L190](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L187-L190)); it uses `sonic-db-cli -n asic0` and `docker exec swss0 swssconfig`. Not on the supervisor or a VOQ chassis |

Neighbor types: the member next hops are the DUT's existing BGP neighbors (EOS, cEOS or SONiC VMs on KVM; the T1 or T2 neighbors on hardware). The tests do not change the neighbors.

## Setup and Restore

### Test constants

All names and values are this plan's choice. The preflight fails the module if any of them is in use.

| Item | Value |
| ---- | ----- |
| DSCP map | `DSCP_TO_FC_MAP\|CBF_T_DSCP` = `{"10": "1", "18": "2", "26": "3", "46": "5", "48": "6"}` (DSCP 0 is not mapped) |
| EXP map | `EXP_TO_FC_MAP\|CBF_T_EXP` = `{"1": "1", "3": "3", "5": "5"}` |
| Selection maps | `FC_TO_NHG_INDEX_MAP_TABLE:cbf_t_map1` = `{"1": "0", "2": "0", "5": "1", "6": "1"}` (FC 3 not mapped); `cbf_t_map2` = `{"1": "1", "2": "1", "5": "0", "6": "0"}` |
| Neighbors | A and B: two BGP neighbors of the DUT on different ports or PortChannels, from minigraph facts, with resolved IPv4 and IPv6 neighbor entries |
| Member NHGs | `cbf_t_nhg_a` = A (one next hop), `cbf_t_nhg_b` = B (one next hop), `cbf_t_nhg_ab` = A and B (ECMP); IPv6: `cbf_t_nhg6_a`, `cbf_t_nhg6_b` |
| CBF groups | `cbf_t_grp` = `{"members": "cbf_t_nhg_a,cbf_t_nhg_b", "selection_map": "cbf_t_map1"}`; `cbf_t_grp6` = `{"members": "cbf_t_nhg6_a,cbf_t_nhg6_b", "selection_map": "cbf_t_map1"}` |
| Routes | `198.51.100.0/24` -> `cbf_t_grp`; `2001:db8:cbf::/64` -> `cbf_t_grp6`; control route `203.0.113.0/24` -> `cbf_t_nhg_a` (not CBF) |
| Label route | `LABEL_ROUTE_TABLE:1001` = `{"nexthop_group": "cbf_t_grp", "mpls_pop": "1"}`. `mpls_pop` is always given: orchagent sends it as `SAI_INSEG_ENTRY_ATTR_NUM_OF_POP` and does not initialize it when the field is absent ([routeorch.h L243-L255](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.h#L243-L255), [mplsrouteorch.cpp L131-L149](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/mplsrouteorch.cpp#L131-L149), [L621-L623](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/mplsrouteorch.cpp#L621-L623)) |
| Selection map with FC 0 | `cbf_t_map0` = `{"0": "1", "1": "0", "2": "0", "5": "1", "6": "1"}` (TC-7.3 only) |
| Bound port P | One front-panel port that is up and has no `dscp_to_fc_map` or `exp_to_fc_map` field at start (the preflight picks one), with or without a `PORT_QOS_MAP` row; on hardware, also every member of the ingress port or PortChannel of section 7 |
| Max FCs set by the VS hook | `16` (so FC 8 to 15 are valid for orchagent but not for YANG) |

APPL_DB entries are written and deleted with `swssconfig`, as in [tests/bfd/test_bfd.py L284](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/bfd/test_bfd.py#L284) (`docker exec -i swss swssconfig /dev/stdin < file`). `swssconfig` uses the text before the first `:` as the table name, so IPv6 prefixes work. Example:

```json
[
  {"NEXTHOP_GROUP_TABLE:cbf_t_nhg_a": {"nexthop": "<A ip>", "ifname": "<A ifname>"}, "OP": "SET"},
  {"FC_TO_NHG_INDEX_MAP_TABLE:cbf_t_map1": {"1": "0", "2": "0", "5": "1", "6": "1"}, "OP": "SET"},
  {"CLASS_BASED_NEXT_HOP_GROUP_TABLE:cbf_t_grp": {"members": "cbf_t_nhg_a,cbf_t_nhg_b", "selection_map": "cbf_t_map1"}, "OP": "SET"},
  {"ROUTE_TABLE:198.51.100.0/24": {"nexthop_group": "cbf_t_grp"}, "OP": "SET"}
]
```

A delete is `{"ROUTE_TABLE:198.51.100.0/24": {}, "OP": "DEL"}`. Direct `redis-cli hset` into APPL_DB does not notify orchagent and is not used.

### KVM FC capability

The VS hook does what DVS `setReadOnlyAttr` does ([conftest.py L1470-L1491](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/conftest.py#L1470-L1491)), from the DUT host with `swsscommon`:

1. Read the switch VID from the only `ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:*` key of ASIC_DB and its RID from `VIDTORID`.
2. On ASIC_DB, `NotificationProducer("SAI_VS_UNITTEST_CHANNEL")`: send `enable_unittests` `true`, then `set_ro` with key `SAI_OBJECT_TYPE_SWITCH:<RID>` and field `SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES` = `16`.
3. Wait (at most 30 s, this plan's choice) for the syncd syslog line `NOTICE ... SUCCESS to set SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES to 16 on oid:<RID>` ([SaiUnittests.cpp L159-L168](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SaiUnittests.cpp#L159-L168)). The vs SAI handles the channel in its own thread and warns that the value reaches the switch only after a delay ([L273-L277](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SaiUnittests.cpp#L273-L277)). Only after this line is any FC map written; an earlier get would cache 0 for the life of orchagent (note 1). If the line does not come, the KVM positive cases fail; they do not skip.

Rules:

- The hook must reach syncd before orchagent reads max FCs (note 1). So the module restarts swss first (with `restart_service_with_startlimit_guard()`, [dut_utils.py L170-L185](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/helpers/dut_utils.py#L170-L185)), waits for the critical processes, sends the hook, and writes FC maps only after the acknowledgement of step 3. The preflight requires that CONFIG_DB has no `DSCP_TO_FC_MAP` or `EXP_TO_FC_MAP` entry; otherwise orchagent reads max FCs at start before the hook, and the KVM positive cases skip with that reason.
- `enable_unittests` also stops the vs SAI from failing other read-only gets that it does not compute. The module teardown restarts swss again to clear it.
- `swss.service` allows 3 starts in 1200 s ([swss.service.j2 L18-L19](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/swss.service.j2#L18-L19)). Each module restarts swss at most twice; section 6 is a separate module. The guard helper handles a `start-limit-hit`, and `config reload` runs `systemctl reset-failed` on all services before it restarts them ([config/main.py L2597-L2602](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2597-L2602)).

### Standard checks

| Check | How |
| ----- | --- |
| **S1 QoS map(type, pairs)** | Exactly one new `ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*` key (compared with the key set before the step) with `SAI_QOS_MAP_ATTR_TYPE` = type and a `SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST` whose `list` gives exactly the expected `key.dscp` (or `key.mpls_exp`) -> `value.fc` pairs |
| **S2 selection map(pairs)** | Exactly one new `ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MAP:*` key with `SAI_NEXT_HOP_GROUP_MAP_ATTR_TYPE` = `SAI_NEXT_HOP_GROUP_MAP_TYPE_FORWARDING_CLASS_TO_INDEX` and `SAI_NEXT_HOP_GROUP_MAP_ATTR_MAP_TO_VALUE_LIST` equal to the expected pairs as a set |
| **S3 CBF group(route, members, map)** | The ASIC route entry of the route (or the INSEG entry of the label) has `NEXT_HOP_ID` = G. G is a `SAI_OBJECT_TYPE_NEXT_HOP_GROUP` with `SAI_NEXT_HOP_GROUP_ATTR_TYPE` = `SAI_NEXT_HOP_GROUP_TYPE_CLASS_BASED`, `SAI_NEXT_HOP_GROUP_ATTR_CONFIGURED_SIZE` = number of members, `SAI_NEXT_HOP_GROUP_ATTR_SELECTION_MAP` = the S2 OID. Exactly that many `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER` keys have `..._NEXT_HOP_GROUP_ID` = G; member `i` has `..._INDEX` = `i` and `..._NEXT_HOP_ID` = the ID of member NHG `i` (the `NEXT_HOP` OID of neighbor A or B for a one-next-hop NHG, the ECMP group OID for `cbf_t_nhg_ab`) |
| **S4 no crash** | The orchagent and syncd PIDs (`docker exec swss pgrep -x orchagent`, `docker exec syncd pgrep -x syncd`) are the same as before the case, and `systemctl is-active swss syncd` is `active`. In a case that restarts on purpose (section 6, the KVM module setup and teardown), the PIDs are taken once the critical processes are up after the restart and must stay the same for the next 60 s |
| **S5 logs** | LogAnalyzer around each case: no `ERR` from orchagent or syncd and no `Exception caught` except the lines that the case expects |
| **S6 clean** | None of the test keys in CONFIG_DB or APPL_DB; the counts of `QOS_MAP`, `NEXT_HOP_GROUP_MAP`, `NEXT_HOP_GROUP`, `NEXT_HOP_GROUP_MEMBER`, `ROUTE_ENTRY` and `INSEG_ENTRY` keys in ASIC_DB equal the baseline; the port attributes of P equal the baseline; `crm_stats_nexthop_group_map_used` equals the baseline after one CRM polling interval |

"Unchanged" in a case means the keys and attributes of S1 to S3 are the same as before the step.

### Setup

1. Preflight (fails the module, it does not skip, when it cannot run safely): the test names, prefixes and label are unused in CONFIG_DB, APPL_DB and `show ip route`/`show ipv6 route`; `SYSTEM_DEFAULTS|swss_zmq` `status` is not `enabled` ([orch_zmq_config.cpp L122-L145](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/lib/orch_zmq_config.cpp#L122-L145); with it, `ROUTE_TABLE` may reach orchagent over ZMQ); neighbors A and B are resolved. In every namespace, `DSCP_TO_FC_MAP` and `EXP_TO_FC_MAP` have no entry other than the test's; otherwise the `config cbf` cases (TC-2.7 to TC-2.11) skip, because the command deletes both tables in every namespace ([config/main.py L921-L939](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L921-L939)).
2. Ownership preflight before any cold restart (KVM module setup and teardown, section 6): a cold swss start flushes all of APPL_DB ([swss.sh L428-L439](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L428-L439)), and only the producers write their entries again. So `NEXTHOP_GROUP_TABLE`, `CLASS_BASED_NEXT_HOP_GROUP_TABLE`, `FC_TO_NHG_INDEX_MAP_TABLE` and `LABEL_ROUTE_TABLE` must have no key that the test did not write, and every `ROUTE_TABLE` key must be a route that FRR has (`vtysh -c "show ip route json"`, `show ipv6 route json`). Otherwise the cases that restart do not run (on KVM this includes the positive cases, which need the restart for the VS hook). Before each cold restart the module records the value and presence of the STATE_DB `enable` fields of `WARM_RESTART_ENABLE_TABLE|swss`, `WARM_RESTART_ENABLE_TABLE|system` and `FAST_RESTART_ENABLE_TABLE|system` and sets them to `false`, so that swss.sh takes the cold path ([swss.sh L53-L72](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/scripts/swss.sh#L53-L72)).
3. Record the baseline of S6 and of every global value a case may change: the touched-port set (P, `global`, and in section 7 every member of I) with, for each row, its presence and the value and presence of `dscp_to_fc_map` and `exp_to_fc_map`, and the two ASIC port attributes; the `PORT_QOS_MAP|global` row; `CRM|Config` `polling_interval`, the warm and fast restart flags above (value and presence), the `mpls` field (value and presence) of the routed interface entry of the section 7 ingress, the admin state of the ports of A and B.
4. KVM: run TC-5.1 first (it needs a vs switch without the hook), then restart swss and send the VS hook (see above). Hardware: check that the platform is in the supported list (Q3).
5. Write the member NHGs (`swssconfig`), wait for their ASIC objects.

### Restore

Every case restores what it changed in its own `finally`, in this order, and the module teardown repeats it for anything left after a partial setup:

| Artifact | Restore and verify |
| -------- | ------------------ |
| APPL_DB routes, label routes, CBF groups, member NHGs, selection maps | `swssconfig` DEL in that order (routes first, so the reference counts allow the deletes); wait until the ASIC_DB counts are back to the baseline (S6) |
| CONFIG_DB `DSCP_TO_FC_MAP\|CBF_T_*`, `EXP_TO_FC_MAP\|CBF_T_*` | `hdel` the binding fields first, then `del` the map rows; wait until the `QOS_MAP` count is back |
| `PORT_QOS_MAP` rows of the touched-port set and `\|global` | For every row in the set, each of `dscp_to_fc_map` and `exp_to_fc_map` is written back with its recorded value (`hset`) or removed if it was absent (`hdel`); a row that did not exist is deleted only if the test added no other field. Then the row and the ASIC attributes `SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP` and `SAI_PORT_ATTR_QOS_MPLS_EXP_TO_FORWARDING_CLASS_MAP` of every port in the set are compared with the baseline (a removed field becomes `oid:0x0`, [qosorch.cpp L2158-L2204](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2158-L2204)) |
| `CRM\|Config` `polling_interval` | Write the recorded value back, or `hdel` it if it was absent |
| VS hook and orchagent max FC cache | Module teardown restarts swss with the guard helper and waits for the BGP sessions that were up before. Verify: the syncd PID differs from the PID that got the hook (a new vs switch state), `systemctl is-active swss syncd` is `active` |
| `/etc/sonic/config_db.json` (and `config_db<N>.json`) | Section 6 only: copied to `/etc/sonic/cbf_t_backup/` with its SHA-256 before any `config save`; restored and its hash checked in `finally`; then the backup directory and `$HOME/cbf_t_running.json` are removed |
| Running CONFIG_DB | Section 6 only: the module runs only when a `config save` would not change the saved file. It writes `sonic-cfggen -d --print-data` to `$HOME/cbf_t_running.json` and compares it with `/etc/sonic/config_db.json` as JSON; on any difference it skips. After the saved file is restored, `config reload -y -f` (no file name, so no YANG check on any branch) brings the running CONFIG_DB back to that content; the module compares it again with `$HOME/cbf_t_running.json` |
| `<hwsku dir>/cbf.json.j2` | TC-2.7 only: the case runs only if the file does not exist; `finally` removes it and checks that it is gone |
| STATE_DB `WARM_RESTART_ENABLE_TABLE\|swss`, `\|system` and `FAST_RESTART_ENABLE_TABLE\|system` | Section 6 and the KVM restarts: each `enable` field written back to its recorded value, or deleted if it was absent (`config warm_restart disable` writes `false`, it does not restore absence) |
| `mpls` field of the section 7 ingress interface entry | TC-7.7 only: written back with `hset` or removed with `hdel`, as recorded; never with `config interface mpls add/remove`, which rewrite the whole entry with `set_entry` and drop the other fields ([config/main.py L7683-L7721](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L7683-L7721)); the entry is compared with the baseline |

## Related DUT CLI Commands

| Command | Use |
| ------- | --- |
| `sonic-db-cli CONFIG_DB hset "DSCP_TO_FC_MAP\|<name>" <dscp> <fc>` (and `EXP_TO_FC_MAP`) | Write an FC map |
| `sonic-db-cli CONFIG_DB hset "PORT_QOS_MAP\|<port>" dscp_to_fc_map <name>` | Bind an FC map; `hdel` unbinds |
| `docker exec -i swss swssconfig /dev/stdin < file.json` | Write or delete APPL_DB entries |
| `config cbf clear`, `config cbf reload [--dry_run <file>] [--json-data <json>]` | CBF CLI |
| `config apply-patch <file>` | GCU |
| `dump state route <prefix>` | Route, group and member keys in all DBs |
| `sonic-db-cli COUNTERS_DB hgetall "CRM:STATS"` | `crm_stats_nexthop_group_map_used`, `..._available` |
| `sonic-db-cli ASIC_DB keys "ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP*"`, `hgetall` | ASIC objects |
| `grep NEXT_HOP_GROUP /var/log/swss/sairedis.rec` | SAI create (`\|c\|`) and remove (`\|r\|`) calls |

On images where Redis TCP is disabled, the commands need the same `-s --authenticate` options that [config_reload.py L436](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/config_reload.py#L436) uses; the automation uses the framework helpers.

## Test Cases

Each case starts from the [setup](#setup) and ends with S4, S5 and the [restore](#restore) of what it changed; the last case of each module checks S6. Waits for orchagent are polls of at most 30 s (this plan's choice; orchagent retries every 1000 ms, [orchdaemon.cpp L26](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L26)). A check that something is "not created" samples ASIC_DB 10 times, 1 s apart, after the wait. "KVM" means KVM with the VS hook unless the case says otherwise. FC values above 15 are written as `255`, which every platform rejects (the attribute is an 8-bit count, so the largest valid FC is 254).

### 1. CONFIG_DB FC Maps and Port Binding

#### TC-1.1 DSCP_TO_FC and EXP_TO_FC maps are programmed

1. `sonic-db-cli CONFIG_DB hset "DSCP_TO_FC_MAP|CBF_T_DSCP" 10 1 18 2 26 3 46 5 48 6`.
2. `hset "EXP_TO_FC_MAP|CBF_T_EXP" 1 1 3 3 5 5`.

Expected: after step 1, S1(`SAI_QOS_MAP_TYPE_DSCP_TO_FORWARDING_CLASS`, {10:1, 18:2, 26:3, 46:5, 48:6}) and `NOTICE ... Created [DSCP_TO_FC_MAP:CBF_T_DSCP]` ([qosorch.cpp L170](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L170)). After step 2, S1(`SAI_QOS_MAP_TYPE_MPLS_EXP_TO_FORWARDING_CLASS`, {1:1, 3:3, 5:5}) with the pairs in `key.mpls_exp`, and `Created [EXP_TO_FC_MAP:CBF_T_EXP]`. Fails if a map type is another QoS map type, a pair is missing, or the FC values are all `0` (the default).



#### TC-1.2 Map update keeps the object

1. From TC-1.1, `hset "DSCP_TO_FC_MAP|CBF_T_DSCP" 10 4`, then `hdel "DSCP_TO_FC_MAP|CBF_T_DSCP" 48`.

Expected: the same `QOS_MAP` OID; its list is {10:4, 18:2, 26:3, 46:5}; `NOTICE ... Set [DSCP_TO_FC_MAP:CBF_T_DSCP]` ([qosorch.cpp L157](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L157)). No new `QOS_MAP` key.

#### TC-1.3 Bind to a port

1. From TC-1.1, `hset "PORT_QOS_MAP|<P>" dscp_to_fc_map CBF_T_DSCP exp_to_fc_map CBF_T_EXP`.

Expected: on the ASIC port of P, `SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP` and `SAI_PORT_ATTR_QOS_MPLS_EXP_TO_FORWARDING_CLASS_MAP` equal the two map OIDs; every other `SAI_PORT_ATTR_QOS_*` and PFC attribute of P equals the baseline; `NOTICE ... Applied QoS maps to ports` ([qosorch.cpp L2227](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2227)). No other port changes.

#### TC-1.4 Unbind one field

1. From TC-1.3, `hdel "PORT_QOS_MAP|<P>" dscp_to_fc_map`.
2. `hdel "PORT_QOS_MAP|<P>" exp_to_fc_map`.

Expected: after step 1, `SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP` = `oid:0x0`, the EXP map stays, and `NOTICE PORT_QOS_MAP|<P> dscp_to_fc_map was configured but is not any more. Remove it` ([qosorch.cpp L2169](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2169)). After step 2 both are `oid:0x0`. The other QoS attributes of P equal the baseline (the row SET re-applies them with the same values).

#### TC-1.5 Delete of a bound map waits for the unbind

1. From TC-1.3, `del "DSCP_TO_FC_MAP|CBF_T_DSCP"`; wait 5 s.
2. `hset "DSCP_TO_FC_MAP|CBF_T_DSCP" 10 7`; wait 5 s.
3. `hdel "PORT_QOS_MAP|<P>" dscp_to_fc_map`.

Expected: after step 1 the `QOS_MAP` and the port attribute are unchanged and `NOTICE Can't remove object CBF_T_DSCP due to being referenced (...)` is logged ([qosorch.cpp L184](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L184)). After step 2 still unchanged, with `NOTICE Entry DSCP_TO_FC_MAP CBF_T_DSCP is pending remove, need retry` ([L138](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L138)). After step 3 the old `QOS_MAP` is removed and a new one with {10:7} is created (new OID), not bound to P; this matches CONFIG_DB.

#### TC-1.6 Binding before the map exists

1. `hset "PORT_QOS_MAP|<P>" dscp_to_fc_map CBF_T_LATE` (no such map); wait 5 s.
2. `hset "DSCP_TO_FC_MAP|CBF_T_LATE" 10 1`.

Expected: after step 1 the port attributes equal the baseline (the whole row waits; the INFO line is not in syslog, note 13). After step 2, within 30 s, `SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP` = the new map OID.

#### TC-1.7 Invalid values are rejected

For each row, write a new map `CBF_T_BAD` with the one pair, check, then `del` it.

| Table | Pair | Expected ERROR before `Failed to process invalid QOS task` |
| ----- | ---- | ---------------------------------------------------------- |
| `DSCP_TO_FC_MAP` | `64: 1` | `DSCP value 64 is greater than max value 63` |
| `DSCP_TO_FC_MAP` | `-1: 1` | `DSCP value -1 is negative` |
| `DSCP_TO_FC_MAP` | `10: -1` | `FC value -1 is either negative, or bigger than max value` |
| `DSCP_TO_FC_MAP` | `10: 255` | `FC value 255 is either negative, or bigger than max value` |
| `DSCP_TO_FC_MAP` | `10: a` | `Got exception during conversion: stoi` |
| `DSCP_TO_FC_MAP` | `10: ""` (empty) | `Got exception during conversion: stoi` |
| `EXP_TO_FC_MAP` | `8: 1` | `EXP value 8 is greater than max value 7` |
| `EXP_TO_FC_MAP` | `1: 255` | `FC value 255 is either negative, or bigger than max value` |

Expected: the ERROR lines of [qosorch.cpp L1053-L1090](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1053-L1090) and [L1147-L1184](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1147-L1184) (only the stable prefix is asserted, because the maximum depends on the platform), then `Failed to process invalid QOS task` ([L2282](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2282)); no new `QOS_MAP`; S4. The `del` after each row logs `ERROR Object with name:CBF_T_BAD not found.` and `Failed to process invalid QOS task` ([qosorch.cpp L174-L180](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L174-L180)), because no object was created. Then a valid `hset "DSCP_TO_FC_MAP|CBF_T_BAD" 10 1` creates the map within 30 s, which shows the bad task was dropped, not left queued.

#### TC-1.8 FC values above the YANG range (KVM)

1. `hset "DSCP_TO_FC_MAP|CBF_T_HIGH" 10 8 18 15` (max FCs is 16 through the VS hook).

Expected: S1 with {10:8, 18:15}. orchagent accepts every FC below max FCs; YANG accepts only 0 to 7 (TC-2.2, G-5). Hardware: skipped, because max FCs is not readable from any DB.

#### TC-1.9 Out-of-range integer does not crash orchagent

1. `hset "DSCP_TO_FC_MAP|CBF_T_OOR" 10 99999999999`; wait 10 s.
2. `del "DSCP_TO_FC_MAP|CBF_T_OOR"`; wait 5 s.

Expected: after step 1, `ERROR ... Exception caught: type=logic_error, table=DSCP_TO_FC_MAP, error=stoi` ([orch.cpp L642-L646](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L642-L646)) at least 5 times (one per retry pass), no new `QOS_MAP`, S4. After step 2 the line stops (its count does not grow over the next 5 s); the DEL itself logs `ERROR Object with name:CBF_T_OOR not found.` (as in TC-1.7). Fails if orchagent restarts or the line keeps growing after the delete.

#### TC-1.10 A stuck map does not block other maps

Marked (G-3); the case holds only this check.

1. `hset "DSCP_TO_FC_MAP|CBF_T_OOR" 10 99999999999`; wait until `Exception caught: type=logic_error, table=DSCP_TO_FC_MAP` has been logged twice (the task is stuck).
2. `hset "DSCP_TO_FC_MAP|CBF_T_ZZZ" 10 1` (sorts after `CBF_T_OOR` in the consumer's ordered queue).

Expected (design): `CBF_T_ZZZ` is programmed within 30 s. Derived from code: it is not, while `CBF_T_OOR` is queued, because the exception leaves `QosOrch::doTask()` before the later keys ([qosorch.cpp L2263-L2298](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2263-L2298)).

#### TC-1.11 `PORT_QOS_MAP|global` ignores FC maps

1. `hset "PORT_QOS_MAP|global" dscp_to_fc_map CBF_T_DSCP` (from TC-1.1).

Expected: `WARN Qos map type dscp_to_fc_map is not supported at global level` ([qosorch.cpp L2013](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L2013)); the ASIC `SAI_OBJECT_TYPE_SWITCH` attributes are unchanged, including `SAI_SWITCH_ATTR_QOS_DSCP_TO_TC_MAP` if the row has `dscp_to_tc_map`. Restore with `hdel` (or delete the row if the test created it).

### 2. YANG, GCU and CLI

TC-2.7 to TC-2.11 run `config cbf`, which deletes `DSCP_TO_FC_MAP` and `EXP_TO_FC_MAP` in every namespace. They run only when the preflight found no entry other than the test's in any namespace (setup step 1).

#### TC-2.1 GCU adds and removes valid FC maps

1. `config apply-patch` with `add /DSCP_TO_FC_MAP/CBF_T_DSCP` = the TC-1.1 pairs and `add /EXP_TO_FC_MAP/CBF_T_EXP` = the EXP pairs of TC-1.1 (add the table path when the table does not exist).
2. A patch that removes them (`remove /DSCP_TO_FC_MAP` when `CBF_T_DSCP` is its only key, else the key; the same for EXP).

Expected: both exit 0; after step 1, CONFIG_DB has the two maps and S1 holds for both; after step 2 they are gone from CONFIG_DB and ASIC_DB.

#### TC-2.2 GCU rejects values outside the YANG model

For each row, `config apply-patch` adding a map with the one pair.

| Table | Pair or name | YANG rule |
| ----- | ------------ | --------- |
| `DSCP_TO_FC_MAP` | `"10": "8"` | FC `[0-7]?` ([sonic-dscp-fc-map.yang L62-L70](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-dscp-fc-map.yang#L62-L70)) |
| `DSCP_TO_FC_MAP` | `"64": "1"` | DSCP `6[0-3]\|[1-5][0-9]?\|[0-9]?` ([L52-L60](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-dscp-fc-map.yang#L52-L60)) |
| `EXP_TO_FC_MAP` | `"8": "1"` | EXP `[0-7]?` ([sonic-exp-fc-map.yang L52-L60](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-exp-fc-map.yang#L52-L60)) |
| `DSCP_TO_FC_MAP` | name `_CBF` (first character not alphanumeric) | name pattern ([L35-L44](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-dscp-fc-map.yang#L35-L44)) |
| `DSCP_TO_FC_MAP` | a 33-character name | length 1..32 |

Expected: each patch exits non-zero and CONFIG_DB is unchanged. Only the exit code and the unchanged CONFIG_DB are asserted (libyang error texts differ between versions).

#### TC-2.3 GCU accepts an empty FC

Marked (G-5); the case holds only this check.

1. `config apply-patch` adding `/DSCP_TO_FC_MAP/CBF_T_EMPTY` = `{"10": ""}`.

Expected (design): rejected, because orchagent rejects it (TC-1.7). Derived from the pattern `[0-7]?`, which matches the empty string: GCU accepts it and orchagent then logs `Got exception during conversion: stoi`. The restore removes the map.

#### TC-2.4 GCU binds an FC map to a port

Marked (G-1); the case holds only this check.

1. With `CBF_T_DSCP` present, `config apply-patch` with `add /PORT_QOS_MAP/<P>/dscp_to_fc_map` = `CBF_T_DSCP`.

Expected (design): exit 0 and the port attribute of TC-1.3. Derived from code: the patch fails, because `sonic-port-qos-map.yang` has no `dscp_to_fc_map` leaf and sonic-yang fails the table with `All Keys are not parsed in PORT_QOS_MAP`.

#### TC-2.5 GCU works while a binding exists

Marked (G-1); the case holds only this check.

1. Bind with `hset "PORT_QOS_MAP|<P>" dscp_to_fc_map CBF_T_DSCP` (TC-1.3).
2. `config apply-patch` with an unrelated valid change: `add /EXP_TO_FC_MAP/CBF_T_EXP2` = `{"1": "1"}`.

Expected (design): exit 0. Derived from code: GCU validates the whole target config with YANG ([gu_common.py L149-L180](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/generic_config_updater/gu_common.py#L149-L180)), so any patch fails while the running config has the field.

#### TC-2.6 GCU works again after the unbind

1. From TC-2.5, `hdel "PORT_QOS_MAP|<P>" dscp_to_fc_map`.
2. The same patch as TC-2.5 step 2.

Expected: exit 0 and `CBF_T_EXP2` in CONFIG_DB. This case is not marked; it shows that TC-2.5 fails only because of the field. Fails if GCU also fails here (then TC-2.5 tells nothing about G-1).

#### TC-2.7 `config cbf reload` renders the HwSKU template

Runs only if `<hwsku dir>/cbf.json.j2` does not exist (no HwSKU in sonic-buildimage has one).

1. Write `<hwsku dir>/cbf.json.j2` with the JSON of `CBF_T_DSCP` and `CBF_T_EXP` (TC-1.1).
2. `sudo config cbf reload`.

Expected: exit 0; the command line `sonic-cfggen ... -t <hwsku dir>/cbf.json.j2,config-db ...` is printed ([config/main.py L4439-L4446](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4439-L4446)); CONFIG_DB has exactly the two maps; S1 for both. `finally` removes the template file.

#### TC-2.8 `config cbf reload` without a template deletes the maps

1. Create `CBF_T_DSCP` and `CBF_T_EXP` (not bound). Make sure `<hwsku dir>/cbf.json.j2` does not exist.
2. `sudo config cbf reload`.

Expected (from code, G-8, Q6): exit 0; the yellow line `CBF definition template not found at <hwsku dir>/cbf.json.j2` ([L4448-L4450](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4448-L4450)); both tables are gone from CONFIG_DB, because `_clear_cbf()` runs before the template lookup ([L4410-L4411](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4410-L4411)); their `QOS_MAP` objects are removed.

#### TC-2.9 `config cbf reload --dry_run` writes the file

1. As TC-2.7 step 1. Create `CBF_T_DSCP` with `{"10": "2"}` (different from the template).
2. `sudo config cbf reload --dry_run $HOME/cbf_t_dry.json --json-data '{}'`.

Expected: exit 0; `$HOME/cbf_t_dry.json` has the template maps. This case does not check the live tables (TC-2.10). `finally` removes both files.

#### TC-2.10 `config cbf reload --dry_run` keeps the live tables

Marked for `202511`, `202605` and `202611` (G-7); the case holds only this check.

1. As TC-2.9 steps 1 and 2.

Expected: `DSCP_TO_FC_MAP|CBF_T_DSCP` is still `{"10": "2"}` and its `QOS_MAP` is unchanged. Master passes ([config/main.py L4408-L4412](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4408-L4412)); the release branches clear the tables (see [Release Branches](#release-branches)).

#### TC-2.11 `config cbf clear` with a bound map

1. From TC-1.3 (both maps bound), `sudo config cbf clear`; wait 10 s.
2. `hdel "PORT_QOS_MAP|<P>" dscp_to_fc_map exp_to_fc_map`.

Expected: after step 1 both tables are gone from CONFIG_DB, both `QOS_MAP` objects and the port attributes stay, and `Can't remove object CBF_T_DSCP due to being referenced` is logged (the command does not touch `PORT_QOS_MAP`, G-9). After step 2 both `QOS_MAP` objects are removed within 30 s.

### 3. FC to NHG Index Maps (APPL_DB)

#### TC-3.1 Selection map is programmed

1. Set `CRM|Config` `polling_interval` to `5`.
2. `swssconfig` SET `FC_TO_NHG_INDEX_MAP_TABLE:cbf_t_map1`.

Expected: S2({1:0, 2:0, 5:1, 6:1}); after 10 s `crm_stats_nexthop_group_map_used` = baseline + 1. Fails if the type or a pair differs.

#### TC-3.2 Update keeps the object

1. From TC-3.1, SET `cbf_t_map1` = `{"1": "0", "2": "0", "5": "1", "6": "1", "7": "1"}`.

Expected: the same `NEXT_HOP_GROUP_MAP` OID; its list has the five pairs; no new key.

#### TC-3.3 Invalid selection maps are dropped

For each row, SET `cbf_t_bad` with the fields, check, then SET a valid `{"1": "0"}` for the same key.

| Fields | Expected ERROR before `Failed to extract NHG map cbf_t_bad` |
| ------ | ---------------------------------------------------------- |
| `{"255": "0"}` | `FC value 255 is either negative or greater than max value` |
| `{"-1": "0"}` | `FC value -1 is either negative or greater than max value` |
| `{"1": "-1"}` | `NH index -1 is negative` |
| `{"a": "0"}`, `{"1": "a"}` | `Got exception during conversion: stoi` |

Expected: the lines of [nhgmaporch.cpp L330-L390](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L330-L390) and [L69](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L69); no new `NEXT_HOP_GROUP_MAP` for the bad SET; the valid SET then creates it within 30 s (the bad task was dropped, [HLD L200](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L200)).

#### TC-3.4 Out-of-range integer does not crash orchagent

1. SET `cbf_t_oor` = `{"1": "99999999999"}`; wait 10 s.
2. DEL `cbf_t_oor`; wait 5 s.

Expected: as TC-1.9, with `Exception caught: type=logic_error, table=FC_TO_NHG_INDEX_MAP_TABLE, error=stoi`; after step 2 `WARN NHG map cbf_t_oor does not exist to deleted` ([nhgmaporch.cpp L197](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L197)) and the exception line stops.

#### TC-3.5 A stuck selection map does not block other maps

Marked (G-3); the case holds only this check.

1. SET `cbf_t_oor` as in TC-3.4; wait until `Exception caught: type=logic_error, table=FC_TO_NHG_INDEX_MAP_TABLE` has been logged twice.
2. SET `cbf_t_zzz` = `{"1": "0"}`.

Expected (design): `cbf_t_zzz` is programmed within 30 s. Derived from code: it waits until `cbf_t_oor` is deleted.

#### TC-3.6 Delete of a referenced map waits

Uses its own objects, so that no route or other group refers to them.

1. SET `cbf_t_map4` = `{"1": "0"}` and `CLASS_BASED_NEXT_HOP_GROUP_TABLE:cbf_t_grp_m4` = `{"members": "cbf_t_nhg_a", "selection_map": "cbf_t_map4"}`; wait for the group. DEL `cbf_t_map4`; wait 5 s.
2. SET `cbf_t_map4` = `{"1": "0", "5": "0"}` while the DEL of step 1 is still queued.
3. DEL `cbf_t_grp_m4`, then DEL `cbf_t_map4`.

Expected: after step 1 the map stays and `WARN Can not delete referenced NHG map cbf_t_map4` is logged ([nhgmaporch.cpp L199-L203](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L199-L203)). After step 2 the same OID has the list {1:0, 5:0} (the DEL is skipped because a SET follows, [L184-L194](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L184-L194)). After step 3 the group and then the map are removed within 30 s.

#### TC-3.7 Map update that lowers the largest index

Marked (G-2); the case holds only this check.

1. SET `cbf_t_map3` = `{"1": "0", "5": "2"}`; wait until ASIC_DB has its `NEXT_HOP_GROUP_MAP` with {1:0, 5:2} and record the OID.
2. SET `cbf_t_map3` = `{"1": "0", "5": "0"}`; wait until the same OID has {1:0, 5:0}. (Two quick SETs can merge in the producer table before orchagent reads them, and the case would then not test the update.)
3. SET `CLASS_BASED_NEXT_HOP_GROUP_TABLE:cbf_t_grp1m` = `{"members": "cbf_t_nhg_a", "selection_map": "cbf_t_map3"}`.

Expected (design): the group is created (the map now uses index 0 only). Derived from code: the update does not refresh the stored largest index ([nhgmaporch.cpp L150-L170](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L150-L170)), so every retry logs `ERROR FC to NHG map references more NHG members than exist in group cbf_t_grp1m` ([cbfnhgorch.cpp L327-L331](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L327-L331)) and the group is not created.

#### TC-3.8 Selection map capacity

1. Read `crm_stats_nexthop_group_map_used` (U) and `..._available` (A) after one polling interval. KVM: U + A = 512 ([VirtualSwitchSaiInterface.cpp L907-L911](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/VirtualSwitchSaiInterface.cpp#L907-L911)). Hardware: runs only if A <= 1024 (this plan's limit on run time).
2. SET A maps `cbf_t_cap<i>` = `{"0": "0"}`, then one more, `cbf_t_capx`.
3. DEL `cbf_t_cap0`.

Expected: after step 2, U + A `NEXT_HOP_GROUP_MAP` objects exist, `cbf_t_capx` is not created, and `WARN No more resources left for new next hop group map cbf_t_capx` is logged ([nhgmaporch.cpp L105-L108](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L105-L108)). After step 3, `cbf_t_capx` is created within 30 s. Restore deletes all maps.

### 4. CBF Next Hop Groups and Routes (APPL_DB)

Precondition: the member NHGs of the [setup](#setup) and `cbf_t_map1` (TC-3.1) exist.

#### TC-4.1 CBF group and route are programmed (IPv4 and IPv6)

1. SET `cbf_t_grp`, then `ROUTE_TABLE:198.51.100.0/24` = `{"nexthop_group": "cbf_t_grp"}`.
2. SET `cbf_t_grp6`, then `ROUTE_TABLE:2001:db8:cbf::/64` = `{"nexthop_group": "cbf_t_grp6"}`.

Expected: S3(198.51.100.0/24, [NH A, NH B], `cbf_t_map1`) and S3(2001:db8:cbf::/64, [NH6 A, NH6 B], `cbf_t_map1`): each member's `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID` is the `SAI_OBJECT_TYPE_NEXT_HOP` OID of the neighbor (note 8); `crm_stats_nexthop_group_used` grows by 2 after one CRM polling interval (one per CBF group). Fails if the type is `ECMP`, the size or index is wrong, or the selection map is another object.

#### TC-4.2 A member that is an ECMP group

1. SET `cbf_t_grp_e` = `{"members": "cbf_t_nhg_ab,cbf_t_nhg_b", "selection_map": "cbf_t_map1"}` and a route `198.51.100.0/24` -> `cbf_t_grp_e`.

Expected: S3 with member 0 = the OID of the `SAI_NEXT_HOP_GROUP_TYPE_ECMP` group of `cbf_t_nhg_ab` (two members, A and B) and member 1 = NH B.

#### TC-4.3 Reordering members keeps the group and the route

1. From TC-4.1, SET `cbf_t_grp` = `{"members": "cbf_t_nhg_b,cbf_t_nhg_a", "selection_map": "cbf_t_map1"}`.

Expected: the CBF group OID, its `SELECTION_MAP` and the route `NEXT_HOP_ID` are unchanged; both member objects are new (the old ones are removed, [cbfnhgorch.cpp L506-L553](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L506-L553)); index 0 is NH B and index 1 is NH A.

#### TC-4.4 A member NHG in use cannot be deleted; it goes after the replacement

1. From TC-4.2, DEL `cbf_t_nhg_ab`; wait 10 s.
2. SET `cbf_t_grp_e` = `{"members": "cbf_t_nhg_a,cbf_t_nhg_b", "selection_map": "cbf_t_map1"}`.

Expected: after step 1 the ECMP group of `cbf_t_nhg_ab` and its two members are still in ASIC_DB (the reference count blocks the DEL, [nhgorch.cpp L447-L451](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L447-L451)). After step 2 the CBF member 0 is NH A, and the ECMP group of `cbf_t_nhg_ab` is removed within 30 s (the queued DEL completes once the CBF member releases it).

#### TC-4.5 Selection map change

1. From TC-4.1, DEL the route `2001:db8:cbf::/64` and `cbf_t_grp6` (the other user of `cbf_t_map1`). SET `cbf_t_map2` (TC constants), then SET `cbf_t_grp` = `{"members": "cbf_t_nhg_a,cbf_t_nhg_b", "selection_map": "cbf_t_map2"}`.
2. DEL `cbf_t_map1` (no group uses it now).

Expected: after step 1 the group OID is unchanged and `SAI_NEXT_HOP_GROUP_ATTR_SELECTION_MAP` = the `cbf_t_map2` OID ([cbfnhgorch.cpp L557-L590](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L557-L590)). The two member objects are also new: an update without temporary members always removes and adds all members, even when the list is the same ([L463](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L463), G-11). After step 2 the `cbf_t_map1` object is removed within 30 s, which shows that its reference was released.

#### TC-4.6 Invalid CBF groups

For each row, SET `cbf_t_bad` with the fields and check; then the "Then" column.

| `members` | `selection_map` | Expected log | Task | Then |
| --------- | --------------- | ------------ | ---- | ---- |
| `""` | `cbf_t_map1` | `ERROR CBF next hop group members list is empty.`, `ERROR CBF next hop group cbf_t_bad data is invalid.` | dropped | a valid SET creates the group within 30 s |
| `cbf_t_nhg_a,cbf_t_nhg_a` | `cbf_t_map1` | `ERROR CBF next hop group members are not unique.`, `... data is invalid.` | dropped | as above |
| `cbf_t_nhg_a,cbf_t_nhg_b` | `cbf_t_nomap` | `ERROR FC to NHG map index cbf_t_nomap does not exist` on each retry | queued | SET `cbf_t_nomap` = `{"1": "0"}`: the group is created within 30 s |
| `cbf_t_nhg_a` | `cbf_t_map1` (uses index 1) | `ERROR FC to NHG map references more NHG members than exist in group cbf_t_bad` on each retry | queued | DEL `cbf_t_bad`: the line stops |

Expected: no `CLASS_BASED` group with members for `cbf_t_bad` until the "Then" step; S4. Sources: [cbfnhgorch.cpp L80-L90](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L80-L90), [L212-L238](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L212-L238), [L319-L332](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L319-L332).

#### TC-4.7 Any order of arrival converges

1. SET the route `198.51.100.0/24` -> `cbf_t_grp` before `cbf_t_grp` exists; wait 10 s.
2. SET `cbf_t_grp` with members `cbf_t_nhg_a,cbf_t_nhg_late` (`cbf_t_nhg_late` does not exist yet); wait 10 s.
3. SET `NEXTHOP_GROUP_TABLE:cbf_t_nhg_late` = neighbor B.

Expected: after step 1 no ASIC route for the prefix (sampled). After step 2 still no route and no `CLASS_BASED` group with members (sampled); `WARN CBF NHG member cbf_t_nhg_late is not yet synced` and `ERROR Failed to sync CBF next hop group cbf_t_grp` are logged ([cbfnhgorch.cpp L635-L638](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L635-L638), [L369-L373](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L369-L373)). After step 3, within 30 s, S3(198.51.100.0/24, [NH A, NH B], `cbf_t_map1`).

#### TC-4.8 No SAI churn while a member is missing

Marked (G-6); the case holds only this check.

1. As TC-4.7 steps 1 and 2. Count the `|c|SAI_OBJECT_TYPE_NEXT_HOP_GROUP:` lines with `SAI_NEXT_HOP_GROUP_TYPE_CLASS_BASED` that `/var/log/swss/sairedis.rec` gets in the next 10 s.

Expected (design): 0. Derived from code: about one create and one remove per retry pass (at least 10 in 10 s on an idle DUT), note 6.

#### TC-4.9 Update to a member that does not exist yet

1. From TC-4.1, SET `cbf_t_grp` with members `cbf_t_nhg_a,cbf_t_nhg_late` (missing); wait 10 s.
2. SET `cbf_t_nhg_late` = neighbor B.

Expected (from code, note 7, Q4): after step 1 the CBF group and the route stay, but the group has no members (sampled); `Failed to sync members of CBF next hop group cbf_t_grp` is logged ([cbfnhgorch.cpp L547-L553](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L547-L553)). After step 2, within 30 s, the group has two members again (index 1 = NH B).

#### TC-4.10 Delete of a group in use

1. From TC-4.1, DEL `cbf_t_grp`; wait 10 s.
2. DEL the route `198.51.100.0/24`.
3. Repeat TC-4.1 step 1. DEL `cbf_t_grp`, then, while it is queued, SET `cbf_t_grp` with members `cbf_t_nhg_b,cbf_t_nhg_a`. Then DEL the route.

Expected: after step 1 the group, its members and the route are unchanged and `WARN Skipping removal of CBF next hop group cbf_t_grp which is still referenced` is logged ([cbfnhgorch.cpp L165-L171](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L165-L171)). After step 2 the route and then the group are removed within 30 s. In step 3 the SET wins: the members are updated, and after the route DEL the group stays ([L145-L155](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L145-L155)); the restore deletes it.

#### TC-4.11 A member whose SAI ID changes

Marked (G-4) on every branch until [sonic-swss PR 5286](https://github.com/sonic-net/sonic-swss/pull/5286) or another fix merges; the case holds only this check.

1. From TC-4.1 (member 0 = NH A), SET `NEXTHOP_GROUP_TABLE:cbf_t_nhg_a` = neighbors A and B.

Expected (design): CBF member 0 `SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID` = the new ECMP group OID of `cbf_t_nhg_a`. Derived from code: it stays on the `NEXT_HOP` OID of A. On master and `202611`, `NOTICE Next hop group cbf_t_nhg_a replaced: 0x... -> 0x... for ..., routes moved in <n> ms` ([nhgorch.cpp L1038-L1043](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L1038-L1043)) is logged.

#### TC-4.12 Same key in both group tables

1. SET `NEXTHOP_GROUP_TABLE:cbf_t_clash` = neighbor B and `CLASS_BASED_NEXT_HOP_GROUP_TABLE:cbf_t_clash` = members `cbf_t_nhg_a,cbf_t_nhg_b`, map `cbf_t_map1`.
2. SET the route `198.51.100.0/24` -> `cbf_t_clash`.

Expected: the route `NEXT_HOP_ID` = NH B OID (the plain group), not the `CLASS_BASED` group (note 10).

#### TC-4.13 Route with `nexthop_group` and `nexthop`

Precondition: `cbf_t_grp` exists (TC-4.1 step 1 without its route).

1. SET `ROUTE_TABLE:198.51.100.0/24` = `{"nexthop_group": "cbf_t_grp", "nexthop": "<A ip>", "ifname": "<A ifname>"}`.
2. SET the route again with `nexthop_group` only.

Expected: after step 1 `ERROR Route 198.51.100.0/24 has both nexthop_group and ips/aliases` ([routeorch.cpp L830-L835](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L830-L835)) and no ASIC route. After step 2 the route uses `cbf_t_grp` (the bad task was dropped).

#### TC-4.14 Label route to a CBF group

Precondition: `cbf_t_grp` exists and no route uses it (TC-4.1 step 1 without its route).

1. SET `LABEL_ROUTE_TABLE:1001` = `{"nexthop_group": "cbf_t_grp", "mpls_pop": "1"}`.
2. DEL `cbf_t_grp`; wait 10 s; DEL the label route.

Expected: an `ASIC_STATE:SAI_OBJECT_TYPE_INSEG_ENTRY` key with `"label":"1001"` whose `SAI_INSEG_ENTRY_ATTR_NEXT_HOP_ID` = the CBF group OID and `SAI_INSEG_ENTRY_ATTR_NUM_OF_POP` = `1` ([mplsrouteorch.cpp L617-L623](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/mplsrouteorch.cpp#L617-L623), [L687-L692](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/mplsrouteorch.cpp#L687-L692)). In step 2 the group stays while the label route exists and is removed within 30 s after the label route DEL. On KVM this is expected to work as in the DVS test `delete_referenced_cbf_nhg_test`; not verified.

#### TC-4.15 `dump state route` of a CBF route

1. From TC-4.1, `dump state route 198.51.100.0/24`.

Expected: the output lists `ROUTE_TABLE:198.51.100.0/24`, `CLASS_BASED_NEXT_HOP_GROUP_TABLE:cbf_t_grp`, the ASIC route entry, the CBF group, its two members, the two `NEXT_HOP` objects and their router interfaces.

#### TC-4.16 `dump state route` lists the member NHG keys

Marked (G-10); the case holds only this check.

1. As TC-4.15.

Expected (design): the APPL_DB keys also include `NEXTHOP_GROUP_TABLE:cbf_t_nhg_a` and `NEXTHOP_GROUP_TABLE:cbf_t_nhg_b`. Derived from code: the plugin looks up the whole `members` string as one key ([route.py L109-L119](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/dump/plugins/route.py#L109-L119)), so a group with two members gets no member key.

### 5. Capability and Unsupported Platforms

#### TC-5.1 KVM without FC capability

Runs first in the KVM module, before the VS hook, on an orchagent that has not read max FCs (the KVM preflight).

1. `hset "DSCP_TO_FC_MAP|CBF_T_DSCP" 10 1`; SET `FC_TO_NHG_INDEX_MAP_TABLE:cbf_t_map1` = `{"1": "0"}`.
2. Delete both.

Expected: `WARN ... Switch does not support FCs` once ([nhgmaporch.cpp L317-L321](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L317-L321)); syncd `WARN ... need to recalculate RO: SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES`; `ERROR FC value 1 is either negative, or bigger than max value -1` and `Failed to process invalid QOS task`; `ERROR FC value 1 is either negative or greater than max value -1` and `Failed to extract NHG map cbf_t_map1`; no new `QOS_MAP` or `NEXT_HOP_GROUP_MAP`; S4. The deletes of step 2 log `ERROR Object with name:CBF_T_DSCP not found.` and `WARN NHG map cbf_t_map1 does not exist to deleted`.

#### TC-5.2 FC map on a hardware platform without CBF

Runs only on platforms listed as not supporting CBF (Q3). It does not create a CBF group (note 11).

1. `hset "DSCP_TO_FC_MAP|CBF_T_DSCP" 10 1`; wait 30 s; delete it.

Expected: either S1 (the SAI supports the FC QoS map) or the lines of TC-5.1 for the DSCP map; in both cases S4 and no `Encountered failure in create operation` line. The result is recorded per platform.

#### TC-5.3 No NHG map resources

Runs only when both conditions hold: FC support is known (TC-1.1 programmed its maps, so max FCs is above 0; with max FCs 0 every selection map is rejected by `getMap()` before the capacity check, [nhgmaporch.cpp L54-L71](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L54-L71) and [L105-L108](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L105-L108)), and COUNTERS_DB `CRM:STATS` has both `crm_stats_nexthop_group_map_used` and `crm_stats_nexthop_group_map_available`, with a sum of 0, after one polling interval. A missing field means that CRM does not report the resource; the case then skips with that reason (it is not taken as zero capacity).

1. SET `cbf_t_map1` = `{"1": "0"}`; wait 10 s; DEL it.

Expected: `WARN No more resources left for new next hop group map cbf_t_map1` on each retry, no `NEXT_HOP_GROUP_MAP`, S4; after the DEL the line stops. If the availability query failed at start, orchagent also logged `WARN Switch does not support NHG maps` ([nhgmaporch.cpp L25-L34](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L25-L34)).

### 6. Persistence and Restart

A separate module. It runs only when the running CONFIG_DB equals the saved file at start and the ownership preflight passes (setup step 2), and it backs up `config_db.json` first (see [Restore](#restore)). Before each cold restart it sets the warm and fast restart flags to `false` (setup step 2). Each case starts with `CBF_T_DSCP` and `CBF_T_EXP` bound to P and the APPL_DB objects of TC-4.1. OIDs are never compared across a restart (new OIDs after a cold start; new view after a warm start); the checks compare counts and attributes. On KVM only the CONFIG_DB and APPL_DB parts and the "nothing left" checks run (note 2): after the restart the FC maps are rejected as in TC-5.1, and those lines are expected.

#### TC-6.1 Cold restarts keep the CONFIG_DB part

Three parametrized variants with the same checks:

| Variant | Step 1 |
| ------- | ------ |
| `config reload` | `config save -y`; `config reload -y -f` (the framework `config_reload(..., yang_validate=False)`, [config_reload.py L448-L457](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/config_reload.py#L448-L457)) |
| swss restart | Restart swss with the guard helper (CONFIG_DB is not flushed) |
| cold reboot | `config save -y`; cold reboot with the framework |

2. Write the APPL_DB objects of TC-4.1 again.

Expected: after step 1, CONFIG_DB has both maps and both binding fields; the test keys are absent from APPL_DB (flushed, note 3); ASIC_DB has no `CLASS_BASED` group and no `NEXT_HOP_GROUP_MAP` of the test (counts equal the pre-setup baseline); S4 in its restart form. Hardware also: S1 for both maps and the port attributes set to the new OIDs. After step 2 (hardware): S3 for both routes.

`yang_validate=False`: by default `config_reload()` asserts `yang_validate()` after the reload ([config_reload.py L540-L544](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/config_reload.py#L540-L544)), which applies an empty GCU patch ([multi_asic.py L990-L1002](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/devices/multi_asic.py#L990-L1002)). GCU validates the whole running config also for an empty patch ([main.py L361-L367](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/generic_config_updater/main.py#L361-L367), [patch_sorter.py L2402-L2416](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/generic_config_updater/patch_sorter.py#L2402-L2416)), so the check fails while the binding fields are in CONFIG_DB (G-1). TC-6.2 is the case that checks G-1 on `config reload`.

#### TC-6.2 `config reload` validates the saved binding with YANG

Two parametrized variants, each with its own mark (G-1). After `config save -y` (the saved file has the binding fields):

| Variant | Command | master, `202611` | `202605`, `202511` |
| ------- | ------- | ---------------- | ------------------ |
| default file | `config reload -y` (no `-f`) | aborts (marked) | no YANG check of the default file ([config/main.py L2087-L2097](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L2087-L2097) on `202511`): the reload runs and the case passes (not marked) |
| explicit file | `config reload -y -f /etc/sonic/config_db.json` | aborts (marked) | aborts (marked) |

Expected (design): the reload runs and CONFIG_DB keeps both binding fields afterwards (TC-6.1 checks). Derived from code, where it aborts: exit non-zero with `/etc/sonic/config_db.json fails YANG validation! Error: Data Loading Failed` ([config/main.py L1942-L1948](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1942-L1948)), before any service is stopped ([L2414-L2468](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2468)), so `systemctl is-active swss` stays `active` with the same orchagent PID. Where it runs, the restart checks of TC-6.1 apply.

#### TC-6.3 Invalid value in the saved file

1. Add `DSCP_TO_FC_MAP|CBF_T_BAD` = `{"10": "255"}` to CONFIG_DB; `config save -y`; `config reload -y -f` (no file name, so no YANG check on any branch) with the framework `config_reload(..., yang_validate=False)`, as in TC-6.1; here FC `255` would also fail the post-reload check (YANG pattern `[0-7]?`).

Expected: all critical processes come up; `FC value 255 is either negative, or bigger than max value` and `Failed to process invalid QOS task` for `CBF_T_BAD`; no `QOS_MAP` for it; hardware: S1 for `CBF_T_DSCP`; the orchagent PID does not change in the 60 s after the critical processes are up.



#### TC-6.4 swss warm restart (hardware)

1. Record the counts of `QOS_MAP`, `NEXT_HOP_GROUP_MAP`, `NEXT_HOP_GROUP` (by type), `NEXT_HOP_GROUP_MEMBER` and the test route entries. `config warm_restart enable swss` (STATE_DB value and presence recorded first); `systemctl restart swss`; wait for `WARM_RESTART_TABLE|orchagent` `state` = `reconciled`.

Expected: APPL_DB still has all test keys (no flush, note 3); the counts equal step 1; S3 holds for both routes (with the new OIDs); no `ERR` from orchagent or syncd. The restore puts `WARM_RESTART_ENABLE_TABLE|swss` back to its recorded value or presence.

#### TC-6.5 Warm reboot (hardware)

1. As TC-6.4 step 1. Warm reboot with the framework `reboot(..., reboot_type="warm")`.
2. Wait for `WARM_RESTART_TABLE|bgp` `state` = `reconciled` (at most 120 s after fpmsyncd starts, note 4).
3. Write the routes and the label route again.

Expected: right after the boot, APPL_DB has all test keys and the counts equal step 1. After step 2, `NOTICE Warm-Restart reconciliation: deleting stale entry 198.51.100.0/24...` (and the IPv6 prefix and label) is logged, the routes are gone from APPL_DB and ASIC_DB, and the CBF groups, member NHGs and selection maps stay. After step 3, S3 holds again.



### 7. Data Plane (Hardware)

Setup: the ingress PTF port I is a port facing a neighbor other than A and B (on t0 a VLAN port, on t1 a downstream port); all DUT ports of I get `dscp_to_fc_map` `CBF_T_DSCP`. PA and PB are the sets of PTF ports of all DUT ports of A and of B: for a PortChannel, every member, taken from `minigraph_ptf_indices` as [tests/ipfwd/conftest.py L25-L36](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/ipfwd/conftest.py#L25-L36) does; counts are summed over each set. All members of I are in the touched-port set. The objects of TC-4.1 and the control route `203.0.113.0/24` -> `cbf_t_nhg_a` exist. Each check sends 100 TCP packets (this plan's choice) with destination `198.51.100.10` (or `2001:db8:cbf::10`), TTL 64 and varied source ports, and counts the masked expected packet (DUT router MAC as source, neighbor MAC as destination, TTL 63) on PA and PB.

#### TC-7.1 DSCP selects the member (IPv4 and IPv6)

| DSCP | FC (`CBF_T_DSCP`) | Index (`cbf_t_map1`) | Expected |
| ---- | ----------------- | -------------------- | -------- |
| 10 | 1 | 0 | 100 on PA, 0 on PB |
| 18 | 2 | 0 | 100 on PA, 0 on PB |
| 46 | 5 | 1 | 100 on PB, 0 on PA |
| 48 | 6 | 1 | 100 on PB, 0 on PA |

Expected: as in the table, for IPv4 and for IPv6 (DSCP in the traffic class). This is HLD rule 4 ([HLD L69](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L69)). Fails if both members get packets (no CBF, plain ECMP) or all go to one member.

#### TC-7.2 FC without a member is dropped

1. Send DSCP 26 (FC 3, not in `cbf_t_map1`).

Expected: 0 packets on PA and PB (HLD rule 5, [HLD L70](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L70)). Platform results are recorded (Q4).

#### TC-7.3 No FC match on a CBF route is dropped

Precondition: SET `cbf_t_map0` and `cbf_t_grp` = `{"members": "cbf_t_nhg_a,cbf_t_nhg_b", "selection_map": "cbf_t_map0"}`. `cbf_t_map0` maps FC 0 to member 1 (B), so a platform that gives unmatched packets FC 0 sends them to PB instead of dropping them.

1. Send DSCP 10 on I (positive control).
2. Send DSCP 0 (not in `CBF_T_DSCP`) on I.
3. Send DSCP 10 on a PTF port J whose DUT port has no `dscp_to_fc_map` (J is not changed by the test).

Expected: step 1: 100 on PA, 0 on PB (the group and the binding work). Steps 2 and 3: 0 on PA and PB (HLD rule 2, [HLD L67](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L67)). Packets on PB in step 2 or 3 mean that the platform assigns FC 0 instead of dropping; the case then fails and the platform result goes to Q4.

#### TC-7.4 A route without CBF ignores the FC

1. Send DSCP 10 and DSCP 0 to `203.0.113.10` on I.

Expected: 100 on PA for each (HLD rules 1 and 3, [HLD L66-L68](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L66-L68)).

#### TC-7.5 An ECMP member spreads its flows

1. Point `198.51.100.0/24` to `cbf_t_grp_e` (TC-4.2). Send DSCP 10 with 100 different source ports, then DSCP 46.

Expected: DSCP 10 packets arrive only on PA and PB, each gets at least 10 (this plan's lower bound for a 2-way hash of 100 flows); DSCP 46 gives 100 on PB.

#### TC-7.6 Changes take effect

After each step wait until ASIC_DB shows the change, plus 2 s (this plan's choice), then send DSCP 10.

1. SET `cbf_t_grp` = `{"members": "cbf_t_nhg_a,cbf_t_nhg_b", "selection_map": "cbf_t_map2"}`.
2. `hset "DSCP_TO_FC_MAP|CBF_T_DSCP" 10 5`.
3. `hdel "PORT_QOS_MAP|<I ports>" dscp_to_fc_map`.

Expected: step 1: 100 on PB (FC 1 -> index 1); step 2: 100 on PA (FC 5 -> index 0 in `cbf_t_map2`); step 3: 0 on PA and PB (the unbind takes effect; `cbf_t_map2` has no FC 0, so this step does not test HLD rule 2, TC-7.3 does).

#### TC-7.7 EXP selects the member (hardware with MPLS)

1. Find the routed interface entry of I: `INTERFACE|<port>`, `PORTCHANNEL_INTERFACE|<pc>`, or on t0 `VLAN_INTERFACE|Vlan<id>` of the VLAN that the ingress member belongs to (not the physical member). Record its `mpls` field (value and presence), then `hset <entry> mpls enable`. Bind `exp_to_fc_map` `CBF_T_EXP` on the physical ports of I.
2. SET `cbf_t_mnhg_a` = A with `"mpls_nh": "swap201"`, `cbf_t_mnhg_b` = B with `"mpls_nh": "swap202"`, `cbf_t_mgrp` = members `cbf_t_mnhg_a,cbf_t_mnhg_b`, map `cbf_t_map1`, and `LABEL_ROUTE_TABLE:1001` = `{"nexthop_group": "cbf_t_mgrp", "mpls_pop": "1"}`.
3. Send MPLS packets with label 1001 and EXP 1, 5 and 3.

Expected: the INSEG entry of label 1001 has `SAI_INSEG_ENTRY_ATTR_NUM_OF_POP` = `1`. EXP 1 (FC 1): 100 on PA with top label 201; EXP 5 (FC 5): 100 on PB with label 202; EXP 3 (FC 3): 0 on PA and PB. Only the port and the label are asserted. The restore puts the `mpls` field back with `hset`/`hdel`.

### 8. Teardown and Regression

#### TC-8.1 Nothing is left

1. After the last case of each module, run the restore.

Expected: S6; the `PORT_QOS_MAP` rows of P and `global` equal the baseline; CONFIG_DB (`sonic-cfggen -d --print-data`) equals the module baseline; no test key in APPL_DB; `crm_stats_nexthop_group_map_used` and `crm_stats_nexthop_group_used` equal the baseline after one polling interval.

#### TC-8.2 Other routes and sessions are not affected

1. During sections 1 to 5 and 7, sample every 60 s.

Expected: the number of `ROUTE_ENTRY` keys in ASIC_DB other than the test prefixes, and the BGP sessions in `Established`, equal the baseline (outside the restarts of the KVM module setup and teardown).

## HLD Traceability

| HLD item | Test cases |
| -------- | ---------- |
| Packet flow, selection by FC ([L47-L58](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L47-L58)) | TC-4.1, TC-7.1 |
| Several FCs to one member, one member per FC ([L58](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L58)) | TC-3.1, TC-7.1 |
| 2.1 rules 1 to 5 ([L65-L70](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L65-L70)) | TC-7.4 (1, 3), TC-7.3 (2), TC-7.1 (4), TC-7.2 (5) |
| 2.2 maps in CONFIG_DB, no CLI needed ([L73](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L73)) | TC-1.1 to TC-1.11, TC-2.1 to TC-2.11 |
| 2.4 warm boot unchanged ([L79](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L79)), 4 ([L227-L231](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L227-L231)) | TC-6.4, TC-6.5 |
| 2.5 no fpmsyncd support ([L82](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L82)) | Setup (`swssconfig`), note 4, TC-6.5 |
| `FC_TO_NHG_INDEX_MAP_TABLE` ([L92-L106](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L92-L106)) | TC-3.1 to TC-3.8 |
| `CLASS_BASED_NEXT_HOP_GROUP_TABLE` ([L108-L122](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L108-L122)) | TC-4.1 to TC-4.10 |
| `ROUTE_TABLE` and `LABEL_ROUTE_TABLE` `nexthop_group` ([L124-L146](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L124-L146)) | TC-4.1, TC-4.13, TC-4.14, TC-7.7 |
| `DSCP_TO_FC_MAP`, `EXP_TO_FC_MAP` ([L148-L193](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L148-L193)) | TC-1.1, TC-1.2, TC-1.7 |
| NhgMapOrch: validation drops the task, capacity, max FCs, delete while referenced ([L200](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L200)) | TC-3.3, TC-3.6, TC-3.8, TC-5.1, TC-5.3 |
| CBF group waits for members and map ([L202](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L202)) | TC-4.6, TC-4.7, TC-4.8 |
| NHG table full, temporary members ([L204-L206](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L204-L206)) | Out of scope (DVS) |
| Update removes and adds members, map update ([L208](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L208)) | TC-4.3, TC-4.5, TC-4.9 |
| Remove only when not referenced ([L210](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L210)) | TC-4.4, TC-4.10, TC-4.14 |
| Key clash uses the plain group ([L212](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L212)) | TC-4.12 |
| QosOrch FC map types ([L214](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L214)) | TC-1.1, TC-1.3 |
| vs NHG map availability 512 ([L219](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L219)) | TC-3.8 |
| No CLI ([L224-L225](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L224-L225)); the code has `config cbf` | TC-2.7 to TC-2.11, note 14 |
| sonic-mgmt tests to come ([L235](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md#L235)) | This plan |

## Topology Applicability Matrix

Y = runs, P = runs in part (see the case), N = does not run, with the reason in the last column.

| Cases | KVM t0 / t1-lag (VS hook) | HW t0 / t1 / t1-lag with CBF | HW without CBF | Multi-ASIC (ASIC 0, front-end) | Reason for N or P |
| ----- | ------------------------- | ---------------------------- | -------------- | ------------------------------- | ----------------- |
| TC-1.1 to TC-1.7, TC-1.9 to TC-1.11 | Y | Y | N | Y | Without CBF the maps may be rejected (TC-5.2) |
| TC-1.8 | Y | N | N | N | Needs a known max FCs above 15 |
| TC-2.1 to TC-2.6, TC-2.8 to TC-2.11 | Y | Y | Y (no ASIC checks) | P (GCU and `config cbf` per namespace) | - |
| TC-2.7 | Y | Y | N | P | Writes into the HwSKU directory; skipped when the file exists |
| TC-3.1 to TC-3.7 | Y | Y | N | Y | - |
| TC-3.8 | Y | P (available <= 1024) | N | P | Run time |
| TC-4.1 to TC-4.16 | Y | Y | N | Y | A CBF create on an unsupported SAI raises a SAI failure (note 11) |
| TC-5.1 | Y (without the hook) | N | N | N | KVM only |
| TC-5.2 | N | N | Y | Y | - |
| TC-5.3 | N | P (FC support, CRM fields present, used + available = 0) | N | P | - |
| TC-6.1 to TC-6.3 | P (CONFIG_DB, APPL_DB, nothing left) | Y | N | Y | The VS hook is lost on restart (note 2) |
| TC-6.4, TC-6.4 | N | Y | N | Y | The VS hook does not survive the restart (note 2), so the restored FC maps would be rejected on KVM |
| TC-7.1 to TC-7.6 | N | Y | N | Y | The vs SAI does not forward by FC |
| TC-7.7 | N | P (MPLS support) | N | P | - |
| TC-8.1, TC-8.2 | Y | Y | Y | Y | - |

Estimated run time (this plan's estimate): KVM sections 1 to 5 and 8, about 25 min including the two swss restarts; section 6, about 15 min on KVM and 45 min on hardware (two reloads, one swss restart, one warm restart, one warm and one cold reboot); section 7, about 15 min.

## Automation Notes

- Modules: `tests/cbf/test_cbf_config.py` (sections 1, 2, 5), `tests/cbf/test_cbf_nhg.py` (sections 3, 4), `tests/cbf/test_cbf_persistence.py` (section 6), `tests/cbf/test_cbf_dataplane.py` (section 7); section 8 is the last test of each module. The KVM setup (TC-5.1, then swss restart, VS hook and its acknowledgement) is a module-scoped fixture of the first two modules; each module restarts swss at most twice. Multi-ASIC: ASIC 0 only (the guard helper restarts `swss@0`).
- APPL_DB writes and deletes use `swssconfig` (`duthost.shell("docker exec -i swss swssconfig /dev/stdin < ...")`, or `docker_exec_swssconfig()` of the multi-ASIC host for namespaces). The VS hook is a small Python snippet run on the DUT host with `swsscommon`.
- Every case with a known gap holds only the check for that gap, so that its mark covers nothing else (TC-1.10, TC-2.3, TC-2.4, TC-2.5, TC-2.10, TC-3.5, TC-3.7, TC-4.8, TC-4.11, TC-4.16, both variants of TC-6.2). Each mark is a conditional `xfail` in `tests_mark_conditions.yaml` tied to an open issue whose scope is exactly that gap; no such issue exists yet (Q2), so the automation PR waits for them. `strict: True` only where no branch passes: TC-2.10 has `release in ['202511', '202605', '202611']`, and the default-file variant of TC-6.2 has `release in ['master', '202611']` (it passes on `202511` and `202605`) (with `conditions_logical_operator` as needed).
- Platform gate: sections 3, 4, 6 and 7 skip on hardware that is not in the supported list (Q3); the gate is a mark condition on `asic_type`/`platform`, not a runtime probe (a probe would create a CBF group, note 11).
- LogAnalyzer: each case adds only the regexes of its expected lines; the retry lines of notes 5 and 6 are allowed only inside TC-4.6 to TC-4.9 and TC-3.7.
- Checks parse the ASIC_DB JSON lists and compare sets of pairs, never the list order.
- `restart_service_with_startlimit_guard()` for every swss restart; `config_reload()` and `reboot()` of the framework for section 6. TC-6.1 (`config reload` variant) and TC-6.3 pass `yang_validate=False` (see TC-6.1).

## Open Questions for Reviewers

1. **VS hook on KVM.** The KVM positive cases need the vs SAI unit test channel to set `SAI_SWITCH_ATTR_MAX_NUMBER_OF_FORWARDING_CLASSES`, as the DVS tests do. No sonic-mgmt test uses it today. Is this acceptable, or should the vs SAI report a fixed max FC value (as it reports 512 NHG maps), so that KVM needs no hook?
2. **Issues for the gaps.** None of G-1 to G-12 has an issue. The marks of the automation need one issue per gap. Should they be filed in sonic-buildimage (G-1, G-5), sonic-swss (G-2, G-3, G-6, G-11), sonic-utilities (G-7, G-8, G-9, G-10) and SONiC (G-12)? For G-4, should the mark wait for [sonic-swss PR 5286](https://github.com/sonic-net/sonic-swss/pull/5286)?
3. **Supported platforms.** Which ASICs and SAI versions support `SAI_NEXT_HOP_GROUP_TYPE_CLASS_BASED`, `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MAP` and the FC QoS maps? No STATE_DB capability exists for CBF, so the gate is a list. Is VPP expected to support it?
4. **Forwarding without a mapped FC, and updates.** HLD rules 2 and 5 say "dropped". Is that the required behaviour on all platforms, or is it SAI-defined? Is the empty-group window of TC-4.9 and the member re-creation of TC-4.5 (G-11) acceptable for an update under traffic?
5. **`PORT_QOS_MAP` YANG (G-1).** Should `dscp_to_fc_map` and `exp_to_fc_map` be added to `sonic-port-qos-map.yang`? The sibling fields `mpls_tc_to_tc_map` and `tc_to_dot1p_map`, which QosOrch also reads ([qosorch.cpp L62, L65](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L62-L65)), are missing there too.
6. **`config cbf` semantics (G-8, G-9).** Is it intended that `config cbf reload` deletes the maps when the HwSKU has no template, and that `clear`/`reload` leave the `PORT_QOS_MAP` references (so the delete waits)?
7. **Warm reboot.** fpmsyncd deletes producer routes at the end of a warm restart (note 4). Should a CBF producer write them again after the reconciliation, as TC-6.5 does, or should fpmsyncd leave routes it did not write?
8. **Redis options.** Should the plan's commands carry `-s --authenticate` for images with Redis TCP disabled, or leave that to the framework helpers?

## Bugs and Gaps Found

Found by reading the code at the pinned SHAs; none was run on a device. Each has a test case that can show it.

| ID | Gap | Evidence | Branches | Case |
| -- | --- | -------- | -------- | ---- |
| G-1 | `PORT_QOS_MAP` YANG has no `dscp_to_fc_map` or `exp_to_fc_map`, although QosOrch reads both. sonic-yang fails the whole table on an unknown field, so: GCU cannot bind an FC map; while a binding exists every GCU patch fails; `config reload <file>` (all branches) and `config reload` without `-f` (master, `202611`) abort when the saved file has a binding | [sonic-port-qos-map.yang L66-L157](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-port-qos-map.yang#L66-L157), [qosorch.cpp L59-L73](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L59-L73), [sonic_yang_ext.py L255-L256, L560-L578](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-mgmt/sonic_yang_ext.py#L255-L578), [gu_common.py L149-L180](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/generic_config_updater/gu_common.py#L149-L180), [config/main.py L2414-L2463](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2463) | all | TC-2.4, TC-2.5, TC-6.2 |
| G-2 | An update of a selection map does not refresh the stored largest member index; the bound check of a new or updated CBF group uses the value from the map's creation (a lowered map rejects valid groups; a raised map is not checked against groups that use it) | [nhgmaporch.cpp L74-L90, L143, L150-L170](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L74-L170), [cbfnhgorch.cpp L327-L331](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L327-L331) | all | TC-3.7 |
| G-3 | The FC parsers catch `std::invalid_argument` but not `std::out_of_range`. A value such as `99999999999` throws out of `doTask`; the task stays queued, the exception is logged on every pass, and the keys after it in the same table are not processed. The DSCP and EXP parsers also leak their `new[]` list on each throw | [qosorch.cpp L1048, L1084-L1089](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1048-L1089), [L1142, L1178-L1183](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1142-L1183), [nhgmaporch.cpp L358-L386](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/nhgmaporch.cpp#L358-L386), [orch.cpp L629-L658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L629-L658). The dot1p parser catches both ([qosorch.cpp L370-L384](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L370-L384)) | all | TC-1.9, TC-1.10, TC-3.4, TC-3.5 |
| G-4 | A CBF member keeps the old SAI ID when its member NHG changes between one and several next hops (known: "Not covered" in [sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969); fix in the open [sonic-swss PR 5286](https://github.com/sonic-net/sonic-swss/pull/5286)) | [nhgorch.cpp L987-L1054](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/nhgorch.cpp#L987-L1054), [cbfnhgorch.cpp L463-L503](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L463-L503) (only temporary members are followed) | all | TC-4.11 |
| G-5 | YANG and orchagent disagree on FC values: YANG allows only 0 to 7 but orchagent accepts up to max FCs - 1; YANG `[0-7]?` (and the DSCP and EXP patterns) match the empty string, which orchagent rejects | [sonic-dscp-fc-map.yang L52-L70](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-dscp-fc-map.yang#L52-L70), [qosorch.cpp L1070-L1076](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L1070-L1076) | all | TC-1.8, TC-2.3 |
| G-6 | While a member NHG is missing, each retry creates and removes the SAI `CLASS_BASED` group (and takes and returns the selection map reference and the CRM count) | Note 6 | all | TC-4.8 |
| G-7 | `config cbf reload --dry_run` deletes the live FC map tables (fixed on master by [sonic-utilities PR 5205](https://github.com/sonic-net/sonic-utilities/pull/5205); the open [sonic-utilities PR 5118](https://github.com/sonic-net/sonic-utilities/pull/5118) changes the same lines) | [Release Branches](#release-branches) | `202511`, `202605`, `202611` | TC-2.10 |
| G-8 | `config cbf reload` deletes the FC map tables before it looks for the template; no HwSKU ships `cbf.json.j2`, so on every shipped HwSKU `reload` is `clear` plus a yellow message, with exit code 0 | [config/main.py L4410-L4450](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4410-L4450) | all | TC-2.8 |
| G-9 | `config cbf clear` and `reload` do not touch the `PORT_QOS_MAP` fields that reference the maps, so the delete of a bound map waits forever, and a `reload` that renders the same name cannot update it (the SET waits behind the pending delete) | [config/main.py L921-L939](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L921-L939), [qosorch.cpp L134-L140, L181-L187](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/qosorch.cpp#L134-L187) | all | TC-2.11 |
| G-10 | `dump state route` uses the whole `members` string as one `NEXTHOP_GROUP_TABLE` key, so a CBF group with two or more members shows no member keys; the unit test covers one member only | [route.py L109-L119](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/dump/plugins/route.py#L109-L119), [route_test.py L284-L300](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/tests/dump_tests/module_tests/route_test.py#L284-L300) | all | TC-4.16 |
| G-11 | Any update of a CBF group without temporary members removes and re-creates all members, also when only the selection map changes; each update has a moment with fewer members | [cbfnhgorch.cpp L463-L553](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/cbf/cbfnhgorch.cpp#L463-L553) | all | TC-4.5, TC-7.6 |
| G-12 | The HLD says there is no CLI and shows the wrong CONFIG_DB and APPL_DB key formats | Note 14 | - | - |

## References

- [Class Based Forwarding HLD](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cbf/cbf_hld.md)
- [SONiC PR 796](https://github.com/sonic-net/SONiC/pull/796) (CBF HLD)
- [sonic-swss PR 1963](https://github.com/sonic-net/sonic-swss/pull/1963), [sonic-swss PR 2049](https://github.com/sonic-net/sonic-swss/pull/2049), [sonic-swss PR 2056](https://github.com/sonic-net/sonic-swss/pull/2056)
- [sonic-swss PR 4969](https://github.com/sonic-net/sonic-swss/pull/4969), [sonic-swss PR 5286](https://github.com/sonic-net/sonic-swss/pull/5286)
- [sonic-utilities PR 1799](https://github.com/sonic-net/sonic-utilities/pull/1799), [sonic-utilities PR 5205](https://github.com/sonic-net/sonic-utilities/pull/5205), [sonic-utilities PR 5118](https://github.com/sonic-net/sonic-utilities/pull/5118)
- [sonic-buildimage PR 8689](https://github.com/sonic-net/sonic-buildimage/pull/8689), [sonic-buildimage PR 9116](https://github.com/sonic-net/sonic-buildimage/pull/9116)
- [Next hop split test plan](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/docs/testplan/Next-hop-split-test-plan.md)
- DVS tests: [test_nhg.py](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_nhg.py#L2159-L2734), [test_qos_map.py](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_qos_map.py#L300-L474)
