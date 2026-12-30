# Packet Trimming Dynamic Queue Resolution Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/22/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/30/2026 | Khozema Miyaji | Issue links in N1, N3 and Q6; TC-3.1 runs first and expects no `ERR` line; TC-4.2 and TC-4.5 reload commands; log analyzer ignore lists |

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
| PT | Packet trimming. On a failed admission to the shared buffer, a packet on a trim-eligible queue is cut to `size` bytes, gets a new DSCP, and is sent on another queue |
| Static queue mode | `SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_STATIC`. The trimmed packet goes to the queue `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX`. CONFIG_DB `queue_index` is an integer |
| Dynamic queue mode | `SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_DYNAMIC`. The queue is resolved through the QoS maps (DSCP to TC to queue) from the new DSCP of the trimmed packet. CONFIG_DB `queue_index` is `dynamic` |
| Symmetric DSCP | `dscp_value` is an integer 0-63. All trimmed packets get this DSCP (`SAI_PACKET_TRIM_DSCP_RESOLUTION_MODE_DSCP_VALUE`) |
| Asymmetric DSCP | `dscp_value` is `from-tc` and `tc_value` is set. The DSCP comes from the `TC_TO_DSCP_MAP` of the egress port (`SAI_PACKET_TRIM_DSCP_RESOLUTION_MODE_FROM_TC`) |
| `S` | The static queue index of the test, `PacketTrimmingConfig.get_trim_queue()` (6 by default) |
| `B` | The blocked queue: the queue of the original packets, blocked by the scheduler `SCHEDULER_BLOCK_DATA_PLANE` |
| `Q(d)` | `TC_TO_QUEUE_MAP[DSCP_TO_TC_MAP[d]]` of the test port, computed by `get_queue_id_by_dscp()` |
| `D1`, `D2` | Trim DSCP values chosen at run time so that `Q(D1)`, `Q(D2)`, `S` and `B` are four different lossy queues |
| Switch OID | The only key of `ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:*` in ASIC_DB |
| Trim attributes | The fields `SAI_SWITCH_ATTR_PACKET_TRIM_*` of the switch object in ASIC_DB |

## Introduction

### Objective

Packet trimming has two ways to choose the queue of a trimmed packet. The static mode uses one queue index for all
trimmed packets. The dynamic mode (`config switch-trimming global --queue dynamic`) sends each trimmed packet to the
queue that its new DSCP maps to, so the drop notification follows the normal QoS classification. The HLD lists
"Static/Dynamic queue resolution" as requirement 4. The code for both modes is merged in sonic-swss,
sonic-utilities, sonic-buildimage (YANG) and sonic-sairedis (VS), and is on master, 202611, 202605 and 202511.

The existing [Packet Trimming Test Plan](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/Packet_Trimming_Testplan.md?plain=1#L133-L138)
states that it covers only the static mode. No test in `tests/packet_trimming` uses `dynamic`. This plan covers the
dynamic mode only.

This test plan validates that:

1. the switch advertises its queue resolution modes in STATE_DB, and the CLI accepts `dynamic` only when the mode is
   advertised;
2. `dynamic` is written to CONFIG_DB by the CLI and by GCU, shown by `show switch-trimming global`, and rejected in
   other spellings by the CLI and by YANG;
3. orchagent programs `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_RESOLUTION_MODE` for every transition between the two
   modes, with both DSCP modes, and handles a field removal, an invalid value and an unsupported mode as the code
   says;
4. the dynamic mode survives `config reload`, a cold reboot and a warm reboot, and an invalid saved value does not
   break the boot;
5. on hardware, a trimmed packet leaves on `Q(D)` in the dynamic mode and on `S` in the static mode, follows a DSCP
   change, and returns to `S` after a switch back to the static mode.

## Feature Overview

### Configuration and state

```text
CONFIG_DB SWITCH_TRIMMING|GLOBAL
    size        = <uint32>
    dscp_value  = <0-63> | "from-tc"
    tc_value    = <uint8>            (asymmetric DSCP only)
    queue_index = <uint8> | "dynamic"

STATE_DB SWITCH_CAPABILITY|switch   (written once by orchagent at start)
    SWITCH_TRIMMING_CAPABLE                      = "true" | "false"
    SWITCH|PACKET_TRIMMING_DSCP_RESOLUTION_MODE  = "DSCP_VALUE,FROM_TC" | subset | "N/A"
    SWITCH|PACKET_TRIMMING_QUEUE_RESOLUTION_MODE = "STATIC,DYNAMIC" | subset | "N/A"
    SWITCH|NUMBER_OF_TRAFFIC_CLASSES             = <n> | "N/A"
    SWITCH|NUMBER_OF_UNICAST_QUEUES              = <n> | "N/A"

ASIC_DB ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:<oid>
    SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_RESOLUTION_MODE = SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_STATIC | _DYNAMIC
    SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX           = <uint8>  (kept, not removed, in the dynamic mode)
```

### Programming flow

```text
 config switch-trimming global --queue dynamic        GCU apply-patch        sonic-db-cli / config_db.json
   QueueTypeValidator: STATE_DB capability check       YANG pattern "dynamic"   (no validation)
                 \                                          |                  /
                  +---------------> CONFIG_DB SWITCH_TRIMMING|GLOBAL <--------+
                                              |
                     orchagent SwitchOrch::doCfgSwitchTrimmingTableTask()
                       parseTrimQueue(): "dynamic" (any case) -> DYNAMIC, integer -> STATIC + index
                       setSwitchTrimming(): validateTrimQueueModeCap() -> SAI set QUEUE_RESOLUTION_MODE
                       cache keeps the old index on STATIC -> DYNAMIC
                                              |
                                   ASIC_DB switch object -> syncd -> vendor SAI
                                              |
     data plane (hardware): trimmed packet DSCP d -> DSCP_TO_TC -> TC_TO_QUEUE -> egress queue Q(d)
```

There is no APPL_DB table and no result table: orchagent reads CONFIG_DB directly
([orchdaemon.cpp L224](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L224)),
and `show switch-trimming global` reads CONFIG_DB only.

### Behaviors from the source

Permalinks are pinned to the submodules of sonic-buildimage master `6e13309b` (12/22/2026): sonic-swss `7bccf36f`,
sonic-utilities `02bbb60e`, sonic-sairedis `72a1b69d` (SAI `5664fda1`). The HLD is pinned to SONiC `7382cb1e`, the
last commit of the file. sonic-mgmt references are pinned to `bfbbc14d`.

| # | Behavior | Source |
| - | -------- | ------ |
| B1 | Requirement 4 of the HLD is "Static/Dynamic queue resolution". With `queue_index` = `dynamic`, "the `dscp_value` is used for mapping to queue". Field removal and configuration removal are not supported. | HLD [L136](https://github.com/sonic-net/SONiC/blob/7382cb1e8a1ec9dea6754586b73a1942155a009d/doc/packet_trimming/packet-trimming-design.md?plain=1#L136), [L393-L407](https://github.com/sonic-net/SONiC/blob/7382cb1e8a1ec9dea6754586b73a1942155a009d/doc/packet_trimming/packet-trimming-design.md?plain=1#L393-L407) |
| B2 | SAI: in the dynamic mode "a new queue for the trimmed packet is resolved using QOS maps (DSCP value to TC to Queue), applied to a new DSCP value". The default mode is STATIC. `PACKET_TRIM_QUEUE_INDEX` is `@validonly` in the STATIC mode. | SAI `saiswitch.h` [L651-L670](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h#L651-L670), [L3252-L3269](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h#L3252-L3269) |
| B3 | orchagent parses `queue_index`: the value is lower-cased and compared with `dynamic`, so `DYNAMIC` and `Dynamic` also select the dynamic mode. Any other value must be an integer that fits in `uint8`, else `Failed to parse field(queue_index): ...` and the whole SET is dropped. | `helper.cpp` [L153-L185](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/helper.cpp#L153-L185), [L187-L246](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/helper.cpp#L187-L246); `schema.h` [L10-L13](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/schema.h#L10-L13) |
| B4 | On a mode change orchagent checks the capability, then sets `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_RESOLUTION_MODE`. On STATIC to DYNAMIC it keeps the old index in its cache, so a later switch back to the same index sets only the mode. A SET without `queue_index` after one with it fails with `Failed to remove switch trimming queue configuration: operation is not supported`. | `switchorch.cpp` [L1254-L1263](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1254-L1263), [L1421-L1472](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1421-L1472), [L1481-L1512](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1481-L1512) |
| B5 | The fields are applied in the order size, DSCP mode, DSCP, TC, queue mode, queue index. A failure returns at once: fields applied before it stay in SAI, and the cache is not updated. Any failure logs `Failed to set switch trimming: ASIC and CONFIG DB are diverged`. A DEL logs `Failed to remove switch trimming: operation is not supported`. No retry. | `switchorch.cpp` [L1276-L1320](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1276-L1320), [L1519-L1574](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1519-L1574) |
| B6 | When the switch is not trimming capable, the whole SET is skipped with a WARN and no error. | `switchorch.cpp` [L1291-L1295](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1291-L1295) |
| B7 | The capability check passes when the SAI enum query failed (STATE_DB `N/A`). Otherwise the mode must be in the queried set, else `Failed to validate queue resolution mode: value(SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_DYNAMIC) is not supported`. | `capabilities.cpp` [L228-L250](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/capabilities.cpp#L228-L250), [L465-L495](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/capabilities.cpp#L465-L495) |
| B8 | STATE_DB `SWITCH|PACKET_TRIMMING_QUEUE_RESOLUTION_MODE` is the queried set joined with `,` in enum order (`STATIC,DYNAMIC`), or `N/A`. It is written once, when orchagent starts. | `capabilities.cpp` [L102-L116](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/capabilities.cpp#L102-L116), [L142-L146](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/capabilities.cpp#L142-L146), [L700-L706](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/capabilities.cpp#L700-L706), [L724-L745](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/capabilities.cpp#L724-L745) |
| B9 | CLI: `--queue` accepts exactly `dynamic` (case-sensitive) or an integer. `dynamic` fails with `dynamic queue resolution mode is not supported` when STATE_DB lists modes without `DYNAMIC`. The integer range is `0..NUMBER_OF_UNICAST_QUEUES-1` (or `0..255` for `N/A`). The help metavar is `[INTEGER|dynamic]`, `INTEGER` or `dynamic` by capability. A switch that is not trimming capable fails with `Failed to configure switch trimming: operation is not supported`. | sonic-utilities `config/plugins/sonic-trimming.py` [L43-L49](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/plugins/sonic-trimming.py#L43-L49), [L128-L178](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/plugins/sonic-trimming.py#L128-L178), [L244-L292](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/plugins/sonic-trimming.py#L244-L292) |
| B10 | The CLI merges the given options into the existing row and does not write when nothing changes. It does not validate with YANG. | `sonic-trimming.py` [L186-L226](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/plugins/sonic-trimming.py#L186-L226) |
| B11 | `show switch-trimming global` prints CONFIG_DB: the row `Packet trimming queue index` in a grid table, or `"queue_index"` with `--json`; `No configuration is present in CONFIG DB` without a row. | `show/plugins/sonic-trimming.py` [L64-L138](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/plugins/sonic-trimming.py#L64-L138) |
| B12 | The CLI and the show command use the default-namespace databases only (`db.cfgdb`, `db.db`); there is no `-n` option. | `sonic-trimming.py` [L267-L288](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/plugins/sonic-trimming.py#L267-L288); `utilities_common/db.py` [L7-L37](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/db.py#L7-L37) |
| B13 | YANG: `queue_index` is a union of `uint8` and a string with the pattern `dynamic` (YANG patterns are anchored, so only the lower-case word). | `sonic-trimming.yang` [L51-L61](https://github.com/sonic-net/sonic-buildimage/blob/6e13309b8dc7492ce268172d71eac558c6c7cbbb/src/sonic-yang-models/yang-models/sonic-trimming.yang#L51-L61) |
| B14 | VS (`asic_type` `vs`): every attribute is create/set/get capable, and the queue mode capability is `STATIC`, `DYNAMIC`. VS has no trimming data plane. | sonic-sairedis `vslib/SwitchStateBase.cpp` [L4355-L4371](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4355-L4371), [L4531-L4534](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4531-L4534), [L4607-L4657](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4607-L4657) |
| B15 | VPP (`asic_type` `vpp`, master and 202611): the queue mode capability is `STATIC` only and the DSCP mode capability is `DSCP_VALUE` only. A SAI set of `DYNAMIC` returns `SAI_STATUS_NOT_SUPPORTED` with `Unsupported trim queue-resolution mode 1`. The VPP HLD lists dynamic resolution as not supported. | `vslib/vpp/SwitchVppTrim.cpp` [L113-L119](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppTrim.cpp#L113-L119), [L790-L820](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppTrim.cpp#L790-L820); `vslib/vpp/SwitchVpp.cpp` [L1262-L1317](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L1262-L1317); VPP HLD [L124-L128](https://github.com/sonic-net/SONiC/blob/49644775733ae18bce46ae42c8faea48e1b176a1/doc/vpp/vpp-packet-trimming-HLD.md?plain=1#L124-L128), [L818](https://github.com/sonic-net/SONiC/blob/49644775733ae18bce46ae42c8faea48e1b176a1/doc/vpp/vpp-packet-trimming-HLD.md?plain=1#L818) |
| B16 | The HLD gives no special warm or fast boot handling. | HLD [L1202-L1204](https://github.com/sonic-net/SONiC/blob/7382cb1e8a1ec9dea6754586b73a1942155a009d/doc/packet_trimming/packet-trimming-design.md?plain=1#L1202-L1204) |
| B17 | The default `AZURE` maps map DSCP 48 to TC 6 to queue 6, DSCP 8 to TC 0, DSCP 5 to TC 2, DSCP 46 to TC 5, and DSCP 1 to TC 1; TC n goes to queue n. Many SKUs replace these maps. | sonic-buildimage `qos_config.j2` [L231-L242](https://github.com/sonic-net/sonic-buildimage/blob/6e13309b8dc7492ce268172d71eac558c6c7cbbb/files/build_templates/qos_config.j2#L231-L242), [L269-L336](https://github.com/sonic-net/sonic-buildimage/blob/6e13309b8dc7492ce268172d71eac558c6c7cbbb/files/build_templates/qos_config.j2#L269-L336) |
| B18 | SAI counts `SAI_QUEUE_STAT_TX_TRIM_PACKETS` (`trimsentpacket`) and `SAI_QUEUE_STAT_DROPPED_TRIM_PACKETS` (`trimdroppacket`) on the original trimming-eligible queue, not on the queue that sends the trimmed packet. | SAI `saiqueue.h` [L462-L466](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiqueue.h#L462-L466) |
| B19 | `config reload` without a file name and without `-f` validates `/etc/sonic/config_db.json` with YANG and aborts (`<file> fails YANG validation! Error: ...`, then `Aborted!`) before it stops any service, on master and 202611. With `-f`, the default file is not validated. A reload with a file name always validates that file. On 202605 and 202511 only a reload with a file name validates. | sonic-utilities `config/main.py` [L2413-L2462](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2413-L2462); 202611 [L2392-L2441](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L2392-L2441); 202605 [L2215-L2221](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L2215-L2221); 202511 [L2087-L2093](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L2087-L2093) |

### Branch presence

The functions above were compared on each branch at the submodule SHAs of the sonic-buildimage branch head on
12/22/2026. `setSwitchTrimming()`, `helper.cpp`, both CLI plugins and the YANG leaf have the same text on all four
branches (only the line numbers of `switchorch.cpp` and of the YANG file differ).

| Branch | sonic-buildimage | sonic-swss `setSwitchTrimming()` | sonic-utilities plugin | YANG `queue_index` | VS capability | VPP trimming |
| ------ | ---------------- | -------------------------------- | ---------------------- | ------------------ | ------------- | ------------ |
| master | `6e13309b` | [`7bccf36f` L1276-L1517](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1276-L1517) | [`02bbb60e`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/plugins/sonic-trimming.py#L128-L178) | [L51-L61](https://github.com/sonic-net/sonic-buildimage/blob/6e13309b8dc7492ce268172d71eac558c6c7cbbb/src/sonic-yang-models/yang-models/sonic-trimming.yang#L51-L61) | [`72a1b69d` L4355-L4371](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4355-L4371) | Yes, STATIC only (B15) |
| 202611 | `b8a8e7d4` | [`77f2a9c6` L1276-L1517](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/orchagent/switchorch.cpp#L1276-L1517) | [`e01741e3`](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/plugins/sonic-trimming.py#L128-L178) | [L51-L61](https://github.com/sonic-net/sonic-buildimage/blob/b8a8e7d407c7e24a01de0a95ca33dc3a2a6c097b/src/sonic-yang-models/yang-models/sonic-trimming.yang#L51-L61) | [`18d5724e` L4355-L4371](https://github.com/sonic-net/sonic-sairedis/blob/18d5724e4df8d18d38ad55f750a0e51ce08324e2/vslib/SwitchStateBase.cpp#L4355-L4371) | Yes, same `SwitchVppTrim.cpp` as master |
| 202605 | `79de7921` | [`4adc1f71` L1067-L1308](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/switchorch.cpp#L1067-L1308) | [`0767ce9c`](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/plugins/sonic-trimming.py#L128-L178) | [L51-L61](https://github.com/sonic-net/sonic-buildimage/blob/79de7921521804e24f42d13bccc43ac1f28b0fad/src/sonic-yang-models/yang-models/sonic-trimming.yang#L51-L61) | [`3a898d31` L4248-L4264](https://github.com/sonic-net/sonic-sairedis/blob/3a898d3115f4ab120dccb330d2b5b83c20022099/vslib/SwitchStateBase.cpp#L4248-L4264) | No `SwitchVppTrim.cpp` |
| 202511 | `55f3b56d` | [`177c7a00` L1062-L1303](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/orchagent/switchorch.cpp#L1062-L1303) | [`61e324d0`](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/plugins/sonic-trimming.py#L128-L178) | [L49-L59](https://github.com/sonic-net/sonic-buildimage/blob/55f3b56dfbd1494d40085c954949607bdfeb2d24/src/sonic-yang-models/yang-models/sonic-trimming.yang#L49-L59) | [`a1451b4e` L4244-L4260](https://github.com/sonic-net/sonic-sairedis/blob/a1451b4e4f0d59d561922bd934af540ce07991dc/vslib/SwitchStateBase.cpp#L4244-L4260) | No `SwitchVppTrim.cpp` |

On 202605 and 202511 a VPP image has no trimming code in `vslib/vpp`, so it uses the VS base class and advertises
`STATIC,DYNAMIC` without a trimming data plane (derived from code). The VPP cases of this plan (TC-1.4, TC-3.7) apply
to master and 202611 only. The existing `packet_trimming` mark skips release `202505`; this plan adds no other
release limit.

## Existing Coverage and Gap Analysis

| Item | What it covers | Dynamic queue mode |
| ---- | -------------- | ------------------ |
| [Packet Trimming Test Plan](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/Packet_Trimming_Testplan.md?plain=1#L133-L138) (14 cases) | Static queue index with symmetric and asymmetric DSCP: CLI and CONFIG_DB, packet size, DSCP remap, buffer models, physical and LAG ports, lossless queues, ACL `DISABLE_TRIM`, reload and reboot, port admin toggles, feature toggles, SRv6, GCU, counters at switch, port and queue level, warm reboot | Not covered. Limitation 5 (L138) says the cases cover only the static mode; it calls the keyword `--queue auto`, the code uses `dynamic` |
| `tests/packet_trimming/test_packet_trimming_symmetric.py`, `test_packet_trimming_asymmetric.py`, `base_packet_trimming.py` | The cases above and a port mirror case, with `PacketTrimmingConfig.TRIM_QUEUE` = 6 or a SKU value | `configure_trimming_global()` always passes an integer `--queue` ([L49-L79](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_helper.py#L49-L79)) |
| `tests/packet_trimming/test_packet_trimming_config_symmetric.py`, `..._asymmetric.py` | GCU add and replace of `SWITCH_TRIMMING/GLOBAL` with integer `queue_index` ([L109-L139](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/test_packet_trimming_config_symmetric.py#L109-L139)) | Not covered |
| sonic-swss DVS `tests/test_trimming.py` | ASIC_DB attributes for `dynamic` with both DSCP modes on a fresh VS switch | Unit level in the swss repository; not a sonic-mgmt test, no CLI, no capability gating, no persistence, no data plane |
| Open sonic-mgmt PRs (searched `trimming`, 12/22/2026) | Fixes for SKUs, SRv6 cases, warm-reboot skips, GCU isolation | None adds the dynamic mode |

This plan does not repeat the static mode, the DSCP remap checks, the counters, ACL, SRv6, mirror or buffer model
cases of the existing plan. It reuses their fixtures and helpers for the hardware section.

## Scope

### In scope

- STATE_DB queue mode capability and the CLI gating on it.
- CLI, `show`, GCU and YANG handling of `queue_index` = `dynamic`.
- orchagent programming of the queue mode for all transitions, with symmetric and asymmetric DSCP; field removal;
  invalid values; an unsupported mode.
- Persistence over `config reload`, cold reboot and warm reboot.
- Data plane on hardware that advertises `DYNAMIC`: the queue of the trimmed packet.

### Out of scope

- The static mode and everything in the existing plan.
- Multi-ASIC: the trimming CLI has no namespace option (B12, N1). GCU with per-namespace paths is possible, but no
  multi-ASIC platform in the existing trimming mark supports trimming today.
- VOQ chassis and DPU.
- Fast reboot: the existing plan does not run it for trimming either; the result is the same as cold reboot for
  CONFIG_DB (Redis dump) and is not separately derived here.

## Current Implementation Notes

These notes were found while reading the code for this plan. N1 is tracked in
[sonic-utilities issue 5242](https://github.com/sonic-net/sonic-utilities/issues/5242) and N3 in
[sonic-buildimage issue 31679](https://github.com/sonic-net/sonic-buildimage/issues/31679); the plan asserts the
current code and marks the cases that would change.

| # | Note | Evidence | Effect on this plan |
| - | ---- | -------- | ------------------- |
| N1 | Gap: on a multi-ASIC system `config switch-trimming global` checks the host STATE_DB, which has no `SWITCH_CAPABILITY|switch` written by an orchagent, so it fails with `operation is not supported`; it would also write only the host CONFIG_DB (derived from code, not run). Tracked in [sonic-utilities issue 5242](https://github.com/sonic-net/sonic-utilities/issues/5242). | B12; capability writer B8 runs in each ASIC orchagent | Multi-ASIC out of scope; Open question Q6 |
| N2 | orchagent accepts `DYNAMIC` or `Dynamic` (B3), but the CLI (B9) and YANG (B13) accept only `dynamic`. A value written with `sonic-db-cli` or in `config_db.json` can program the dynamic mode while the CONFIG_DB content fails YANG. GCU validates the whole target configuration, so a later unrelated `apply-patch` is expected to fail on it (derived from code, not run). | B3, B13 | TC-3.6 asserts the current orchagent result; TC-2.2 the YANG result; Q5 |
| N3 | A SET that fails part-way leaves the fields before the failure programmed in SAI (B5). Example: on VPP, `size` changed together with `queue_index` = `dynamic` changes the size in SAI and is still reported as `diverged`. orchagent's cache keeps the old values of those fields, so a later SET that writes them back is skipped ([sonic-buildimage issue 31679](https://github.com/sonic-net/sonic-buildimage/issues/31679); the open fix [sonic-swss PR 5359](https://github.com/sonic-net/sonic-swss/pull/5359) records each field after its SAI write and keeps the applied fields). | B5, B15 | TC-3.7 step 3 checks it (the same result with and without the fix); the restore reloads instead of writing values back |
| N4 | There is no feedback of a rejected configuration outside syslog: `show switch-trimming global` prints `dynamic` even when orchagent rejected it (B11). | B5, B11 | TC-3.7 records it |
| N5 | After STATIC to DYNAMIC, ASIC_DB keeps `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX`, which is `@validonly` in STATIC mode (B2, B4). After a warm reboot, a new orchagent sets only the mode; the old index stays in the restored view. How syncd's view comparison treats the extra attribute is not derived here. | B2, B4 | TC-4.4 records it; Q4 |
| N6 | The existing plan names the keyword `--queue auto`; the code has no `auto`. | [Packet_Trimming_Testplan.md L138](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/Packet_Trimming_Testplan.md?plain=1#L138), B3, B9 | Documentation only |
| N7 | An open PR changes the capability gating of the same function: [sonic-swss PR 3730](https://github.com/sonic-net/sonic-swss/pull/3730) ("switch-trimming global config capability check", open since 06/2025, merge conflict). If it merges, TC-3.7 must be re-derived. | PR head | Re-check before automation |

## Testbed

| Testbed | ASIC type | Sections | Notes |
| ------- | --------- | -------- | ----- |
| KVM `vms-kvm-t0` | `vs` | 1, 2, 3 (not TC-3.7), 4 | VS advertises `STATIC,DYNAMIC` (B14). No trimming data plane |
| KVM `vms-kvm-t0` or `t1-lag` with VPP | `vpp` | TC-1.1, TC-1.4, TC-3.7 | master and 202611 only (B15). The other cases skip because `DYNAMIC` is not advertised |
| Physical t0 or t1, single ASIC | `mellanox`, `broadcom` | All | Only SKUs already enabled by the `packet_trimming` mark ([L4080-L4091](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L4080-L4091)) and whose STATE_DB lists `DYNAMIC` (TC-1.1). Which SKUs do is Q3 |

The config mode of FRR and `docker_routing_config_mode` do not apply: no routing configuration is changed. YANG
validation of the CLI does not apply either (B10); GCU always validates with YANG, and `config reload` validates the
saved file on master and 202611 unless `-f` is given (B19).

## Setup Configuration

### Test constants

| Name | Value | Source |
| ---- | ----- | ------ |
| `SIZE` | `PacketTrimmingConfig.get_trim_size()`, 256 or 206 | [packet_trimming_config.py L7-L11](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_config.py#L7-L11) |
| `S` | `PacketTrimmingConfig.get_trim_queue()`, 6 or a SKU value | [L22-L32](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_config.py#L22-L32) |
| `DSCP_SYM` | 48 for the control plane cases | Plan choice. With the default maps `Q(48)` = 6 = `S`, so this value is never used for a data plane check (B17) |
| `D1`, `D2` | Chosen at run time: the first two DSCP values with `Q(d)` lossy and not in `{S, B}`, and `Q(D1)` != `Q(D2)`. With the default maps: `D1` = 8 (queue 0), `D2` = 5 (queue 2) | Plan choice; `get_queue_id_by_dscp()` [L3089-L3116](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_helper.py#L3089-L3116); B17. The case fails, it does not skip, when no such pair exists on a SKU with at least 4 lossy queues |
| `TC_ASYM` | `PacketTrimmingConfig.get_asym_tc()` | [L92-L93](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_config.py#L92-L93) |
| `N` | `PacketTrimmingConfig.get_verify_packet_count()`, 1000 or 100 packets per packet type and check | [L107-L113](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_config.py#L107-L113) |
| `T_ASIC` | 10 s, poll every 1 s: wait for an ASIC_DB change after a CONFIG_DB write | Plan choice. orchagent applies a SWITCH_TRIMMING SET in one task without retry (B5) |
| `T_NEG` | 5 s: the time a negative case waits before it checks that ASIC_DB did not change | Plan choice; at least the `T_ASIC` time of a positive change on the same DUT, measured in TC-3.1 |

### Snapshot and restore (shared DUT)

orchagent cannot remove a trimming configuration (B1, B5), and writing the old values back is not a restore:

- `hset` cannot remove a field that a case added (for example `tc_value` in TC-3.4);
- after a SET that failed part-way, orchagent's cache and SAI differ (N3). Example: after TC-3.7 step 3, SAI has
  SIZE+16 and the cache still has SIZE, so writing SIZE back is skipped as "up-to-date" and SAI keeps SIZE+16
  ([switchorch.cpp L1297-L1309, L1474-L1479](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1297-L1309)).

The module therefore keeps two snapshots and always restores by reload. The snapshot fixture is set up before any
other fixture of the module and torn down after all of them (the hardware setup of section 5 depends on it, see
[Automation Notes](#automation-notes)).

| Artifact | Written by | Restore |
| -------- | ---------- | ------- |
| Running CONFIG_DB | All cases | At module start: `config save -y /etc/sonic/tp_trim_dyn_running.json` (with a file name, `config save` writes only that file). At the end: `config reload -y /etc/sonic/tp_trim_dyn_running.json`. This also gives orchagent a new cache and creates the switch object again, so SAI matches CONFIG_DB |
| ASIC_DB trim attributes | All cases | Follow the reload above |
| `/etc/sonic/config_db.json` | TC-4.1, TC-4.2, TC-4.3, TC-4.5 (`config save -y` or file edit); on hardware also the teardown of the existing `setup_trimming` fixture, which copies the running configuration of its start over this file ([conftest.py L198-L200, L305-L316](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/conftest.py#L198-L200)) | At module start: copied to `/etc/sonic/config_db.json.tp_trim_dyn_bak` and its md5 recorded. At the end, after the reload above and after every other teardown: copied back. It is not loaded; it is the saved configuration for the next boot |
| GCU checkpoint `tp_trim_dyn` | TC-2.1, TC-2.2 | `config rollback tp_trim_dyn`, then `config delete-checkpoint tp_trim_dyn` |
| `TC_TO_DSCP_MAP|trim_dyn_map` and the `tc_to_dscp_map` field of the egress `PORT_QOS_MAP` entries | TC-5.5 | The original field values are read first; they are written back (or the field is deleted when it was absent) and the map is deleted in `finally`. The final reload also covers them |
| Hardware: blocking scheduler, block-queue and trim-queue buffer profiles, `sai.profile` key | Section 5 | The existing `setup_trimming` fixture, unchanged |
| Snapshot files `tp_trim_dyn_running.json`, `config_db.json.tp_trim_dyn_bak` | Module start | Deleted after the checks below pass; kept for debugging when a check fails |

Verification after restore: `SWITCH_TRIMMING|GLOBAL` equals the row in the running snapshot (or is absent when the
snapshot has none); the trim attributes in ASIC_DB match that row (mode, index when static, size, DSCP mode and
value), not a history of earlier attribute values (N5); the md5 of `/etc/sonic/config_db.json` equals the one
recorded at module start; `swss`, `syncd` and `bgp` are `active`. The restore runs in `finally` blocks and in module
teardown; the checks run after it. Between cases, a case that leaves orchagent's cache different from SAI (TC-3.7)
reloads the running snapshot in its own `finally`. The module restarts no single swss daemon
and no service directly: the only restarts are `config reload` and reboots, at most 8 per module on the hardware DUT
(two in TC-4.1, one each in TC-4.3, TC-4.4, TC-4.5 and TC-5.7, one in TC-3.7 where it runs, and the final restore)
and 6 on KVM `vs`. TC-4.2 aborts before any restart.

### Standard checks

- `trim_attrs()`: `sonic-db-cli ASIC_DB hgetall ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:<oid>` filtered to
  `SAI_SWITCH_ATTR_PACKET_TRIM_*`. The switch OID is read once per boot. A missing switch key fails the case.
- `trim_log(marker)`: the `ERR` lines of `/var/log/syslog` after a loganalyzer marker with the tag
  `swss#orchagent` that contain one of `switch trimming`, `queue resolution mode`, or `Failed to parse field(` (the
  parser errors of
  [helper.cpp L153-L185](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switch/trimming/helper.cpp#L153-L185),
  for example `Failed to parse field(queue_index): ...` and `Failed to parse field(queue_index): empty value is
  prohibited`). All expected lines are `SWSS_LOG_ERROR`, which is above the default `NOTICE` level, so they reach
  syslog. The `NOTICE` lines `Set switch trimming in SAI` and `Switch trimming in SAI is up-to-date`
  ([switchorch.cpp L1474-L1479, L1514](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1474-L1479))
  also contain `switch trimming` and are not returned. The cases that expect `ERR` lines add them to the log
  analyzer ignore list (see [Automation Notes](#automation-notes)).
- `queue_tx(port)`: `show queue counters <port> --all --json`. Per `UC<n>`: `totalpacket`, and where the platform
  supports queue-level trim counters, `trimsentpacket` and `trimdroppacket`
  ([`get_queue_trim_counters_json()` L3222](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_helper.py#L3222),
  [`is_queue_level_trim_sent_drop_supported()` L3380](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_helper.py#L3380)).
  SAI counts `TX_TRIM_PACKETS` and `DROPPED_TRIM_PACKETS` on the original trim-eligible queue (`B`), not on the queue
  that sends the trimmed packet (B18). The queue that sends the trimmed packet is therefore found only from the
  `totalpacket` deltas. The existing fixture sets the queue poll interval to `TRIMMING_COUNTER_INTERVAL` = 2000 ms
  ([constants.py L162-L170](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/constants.py#L162-L170)).
  The test reads the interval in effect (`FLEX_COUNTER_TABLE|QUEUE` `POLL_INTERVAL`) and reads the counters 2
  intervals after the last packet (4 s with the fixture value). A background delta is read over the same 2 intervals
  just before each traffic step; a queue whose background delta is not 0 fails the step as "not idle" instead of
  giving a false pass.

## Related DUT CLI Commands

```text
config switch-trimming global [--size N] [--dscp N|from-tc] [--tc N] [--queue N|dynamic]
config switch-trimming global --help
show switch-trimming global [--json]
sonic-db-cli STATE_DB hgetall 'SWITCH_CAPABILITY|switch'
sonic-db-cli CONFIG_DB hgetall 'SWITCH_TRIMMING|GLOBAL'
sonic-db-cli ASIC_DB hgetall 'ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:<oid>'
show queue counters <port> --all --json
config apply-patch <file>; config checkpoint|rollback|delete-checkpoint <name>
```

Example on a VS DUT after `config switch-trimming global --size 256 --dscp 48 --queue dynamic` (derived from code):

```text
admin@vlab-01:~$ show switch-trimming global --json
{
    "size": "256",
    "dscp_value": "48",
    "tc_value": "N/A",
    "queue_index": "dynamic"
}
admin@vlab-01:~$ sonic-db-cli ASIC_DB hget 'ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:oid:0x21000000000000' \
    SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_RESOLUTION_MODE
SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_DYNAMIC
```

## Test Cases

Each case lists where it runs: KVM `vs`, KVM `vpp`, or HW (hardware with `DYNAMIC` in STATE_DB). Every case starts
from the module snapshot and compares only what it changes. A case that needs `DYNAMIC` and finds STATE_DB without
it skips with the STATE_DB value in the reason; a missing STATE_DB field fails the case (orchagent always writes it,
B8). No case was run on a DUT for this version of the plan: every expected value is derived from the code at the
pinned SHAs.

### 1. Capability and CLI

#### TC-1.1 Queue mode capability in STATE_DB

Runs on: KVM `vs`, KVM `vpp`, HW.

- **Steps:** Read `SWITCH_CAPABILITY|switch` from STATE_DB.
- **Expected:**
  - `SWITCH_TRIMMING_CAPABLE` is `true`. `SWITCH|PACKET_TRIMMING_QUEUE_RESOLUTION_MODE` exists.
  - `vs`: the value is exactly `STATIC,DYNAMIC` (B8, B14).
  - `vpp` on master or 202611: the value is exactly `STATIC`, and `SWITCH|PACKET_TRIMMING_DSCP_RESOLUTION_MODE` is
    exactly `DSCP_VALUE` (B15).
  - HW: the value is a comma list of `STATIC` and `DYNAMIC` in this order, an empty string, or `N/A` (HLD
    [L454-L456](https://github.com/sonic-net/SONiC/blob/7382cb1e8a1ec9dea6754586b73a1942155a009d/doc/packet_trimming/packet-trimming-design.md?plain=1#L454-L456)).
    The value is recorded and gates the dynamic cases. `N/A` means orchagent does not check the mode (B7): the
    cases still run, and a SAI rejection then shows in TC-3.1 as an error log. An empty string makes the CLI refuse
    every `--queue` value (B9); the dynamic cases then skip with this reason.
- **Fails when:** the field is missing, the `vs` or `vpp` value differs, or the list has an unknown word.

#### TC-1.2 CLI sets `dynamic`, and `show` displays it

Runs on: KVM `vs`, HW.

- **Steps:**
  1. `config switch-trimming global --size SIZE --dscp DSCP_SYM --queue S`.
  2. `config switch-trimming global --queue dynamic`.
  3. Read `SWITCH_TRIMMING|GLOBAL`, `show switch-trimming global`, and `show switch-trimming global --json`.
  4. Repeat step 2.
- **Expected:**
  - Steps 1, 2 and 4 exit with 0 and print nothing on stderr.
  - After step 2 the row has `queue_index` = `dynamic`, and every other field keeps its value read after step 1
    (`size` = SIZE, `dscp_value` = DSCP_SYM, and any field that was there before the case): B10 merges, it does not
    replace.
  - The grid table has the row `Packet trimming queue index` with `dynamic`; the JSON has `"queue_index":
    "dynamic"`, and `"tc_value"` is `"N/A"` when the row has no `tc_value` field (B11).
  - Step 4 does not write CONFIG_DB: a `psubscribe` on `__keyspace@4__:SWITCH_TRIMMING|GLOBAL`, opened before
    step 4, sees no event in 2 s (B10).
- **Fails when:** the CLI rejects `dynamic` on a switch that advertises it, a field is lost, or step 4 writes.

#### TC-1.3 CLI help follows the capability

Runs on: KVM `vs`, KVM `vpp`, HW.

- **Steps:** `config switch-trimming global --help`.
- **Expected:** the `-q, --queue` line shows `[INTEGER|dynamic]` when STATE_DB is `STATIC,DYNAMIC` or `N/A`, and
  `INTEGER` when it is `STATIC` (B9). On `vpp` (master, 202611) it is `INTEGER`.
- **Fails when:** the metavar does not match the STATE_DB value of TC-1.1.

#### TC-1.4 CLI rejects `dynamic` when the switch does not advertise it

Runs on: KVM `vpp` (master, 202611); HW whose STATE_DB value is `STATIC`.

- **Steps:**
  1. Read `SWITCH_TRIMMING|GLOBAL`.
  2. `config switch-trimming global --size SIZE --dscp DSCP_SYM --queue dynamic`.
  3. Read the row again.
- **Expected:** step 2 exits with 2 and stderr contains `dynamic queue resolution mode is not supported` (only this
  token is asserted; the prefix comes from click). The row of step 3 equals the row of step 1, including `size`:
  click rejects the option before the command writes anything (B9).
- **Fails when:** the command succeeds or the row changes.

#### TC-1.5 CLI rejects other spellings

Runs on: KVM `vs`, HW.

- **Steps:** For each value `Dynamic`, `DYNAMIC`, `dyn`, ` dynamic`, `-1`: read the row,
  `config switch-trimming global --queue <value>`, read the row.
- **Expected:** each command exits with 2; for the first four, stderr contains `is not a valid integer` (the value
  is not exactly `dynamic`, so it goes to the integer check, B9); for `-1`, stderr contains `is not in the range
  0<=x<=` followed by `NUMBER_OF_UNICAST_QUEUES` - 1, or 255 when it is `N/A`. These are the click 8.0 and 8.1
  texts; sonic-utilities requires `click>=8.0, <8.2`
  ([setup.py L256](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/setup.py#L256)).
  The row does not change.
- **Fails when:** a value other than `dynamic` is accepted, or the row changes.

### 2. YANG and GCU

#### TC-2.1 GCU switches the mode both ways

Runs on: KVM `vs`, HW.

- **Steps:**
  1. `config checkpoint tp_trim_dyn`. Set the static row of TC-1.2 step 1.
  2. Apply `[{"op": "replace", "path": "/SWITCH_TRIMMING/GLOBAL/queue_index", "value": "dynamic"}]`.
  3. Read the row and `trim_attrs()`.
  4. Apply the same patch with the value `"<S>"` (a string, as GCU stores CONFIG_DB values).
  5. Read the row and `trim_attrs()`.
- **Expected:** steps 2 and 4 print `Patch applied successfully.` After step 3 `queue_index` = `dynamic` and the
  mode is `..._DYNAMIC` within `T_ASIC`. After step 5 `queue_index` = S, the mode is `..._STATIC` and the index is S.
- **Fails when:** a patch fails YANG, or ASIC_DB does not follow.

#### TC-2.2 YANG rejects other spellings

Runs on: KVM `vs`, HW.

- **Steps:** From the dynamic row, apply the replace patch with `"Dynamic"`, then with `"auto"`, then with `"256"`.
- **Expected:** each `apply-patch` exits with a non-zero code and its output contains a YANG validation failure for
  `queue_index`; the row and `trim_attrs()` do not change (B13). `"auto"` is included because the existing plan uses
  this word (N6). `"256"` is outside `uint8`.
- **Fails when:** a patch is applied.
- **Restore:** `config rollback tp_trim_dyn`, `config delete-checkpoint tp_trim_dyn`.

### 3. orchagent programming

All cases of this section write CONFIG_DB with the CLI unless the step says `sonic-db-cli`, and wait up to `T_ASIC`.

#### TC-3.1 Dynamic from no configuration

Runs on: KVM `vs`, HW.

- **Precondition:** this case needs a DUT where `SWITCH_TRIMMING|GLOBAL` does not exist at module start. TC-1.2
  step 1 writes the row, and orchagent cannot remove it (B1, B5), so this case is the first test function of
  `test_packet_trimming_dynamic_queue_config.py`, before TC-1.1. It is gated by the STATE_DB read at module start
  and is skipped (with the row content in the reason) only when the row exists at module start.
- **Steps:** `config switch-trimming global --queue dynamic`; read the row and `trim_attrs()`.
- **Expected:** the row has only `queue_index` = `dynamic`. `trim_attrs()` has
  `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_RESOLUTION_MODE` = `SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_DYNAMIC` and no
  `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX`, `..._SIZE` or `..._DSCP_*`: a SET with one field programs one attribute
  (B3, B4, B5). `trim_log()` has no `ERR` line; the `NOTICE` line `Set switch trimming in SAI`
  ([switchorch.cpp L1514](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1514))
  is expected. The time until ASIC_DB changes is recorded and sets `T_NEG`.
- **Fails when:** the mode is not set, other attributes appear, or an `ERR` line is logged.

#### TC-3.2 Static to dynamic keeps the index

Runs on: KVM `vs`, HW.

- **Steps:** Set the static row (`--size SIZE --dscp DSCP_SYM --queue S`); wait for ASIC_DB. Then
  `--queue dynamic`; read `trim_attrs()`.
- **Expected:** after the first step the mode is `..._STATIC` and the index is S. After the second, the mode is
  `..._DYNAMIC`, the index is still S, the size is SIZE and the DSCP is DSCP_SYM. The index is not removed (N5).
- **Fails when:** the mode does not change, or a field that the step did not change is changed.

#### TC-3.3 Dynamic to static, with a new and with the old index

Runs on: KVM `vs`, HW.

- **Steps:**
  1. From the state after TC-3.2 (static S, then dynamic), set `--queue S1` with S1 = a valid index != S.
  2. Set `--queue dynamic`, then `--queue S1` again.
  3. Set `--queue dynamic`, then `--queue S` (the index that the cache keeps from TC-3.2 is now S1).
- **Expected:** after step 1 the mode is `..._STATIC` and the index is S1. After step 2 the same. After step 3 the
  mode is `..._STATIC` and the index is S. On `vs`, `/var/log/swss/sairedis.rec` after a marker at the start of
  step 2 has one `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_RESOLUTION_MODE` set per mode change and no
  `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX` set for the return to S1 (B4: the cache kept S1). This sairedis check
  documents why TC-5.4 is needed; it is a record, not a pass condition.
- **Fails when:** the mode or index in ASIC_DB is wrong after any step.

#### TC-3.4 DSCP mode changes while the queue mode is dynamic

Runs on: KVM `vs`, HW whose DSCP capability has `FROM_TC`.

- **Steps:**
  1. From the dynamic row with `dscp_value` = DSCP_SYM, set `--dscp from-tc --tc TC_ASYM`.
  2. Set `--dscp DSCP_SYM` again.
- **Expected:** after step 1 `..._DSCP_RESOLUTION_MODE` = `SAI_PACKET_TRIM_DSCP_RESOLUTION_MODE_FROM_TC`,
  `..._TC_VALUE` = TC_ASYM, and the queue mode is still `..._DYNAMIC`. After step 2 the DSCP mode is
  `..._DSCP_VALUE` and the queue mode is still `..._DYNAMIC`. On `vs`, sairedis.rec has no set of
  `..._QUEUE_RESOLUTION_MODE` in this case: the queue mode did not change.
- **Fails when:** a DSCP change moves the queue mode or resets it.

#### TC-3.5 Removing `queue_index` is refused

Runs on: KVM `vs`, HW.

- **Steps:** From the dynamic row with `size` and `dscp_value`, set a marker, then
  `sonic-db-cli CONFIG_DB hdel 'SWITCH_TRIMMING|GLOBAL' queue_index`. Wait `T_NEG`. Then write `queue_index` =
  `dynamic` back with `hset`.
- **Expected:** after the `hdel`, `trim_log()` has `Failed to remove switch trimming queue configuration: operation is
  not supported` and `Failed to set switch trimming: ASIC and CONFIG DB are diverged`; `trim_attrs()` is unchanged
  (mode still `..._DYNAMIC`). After the `hset`, no new error line, and `trim_attrs()` is unchanged (B4, B5).
- **Fails when:** the mode changes, the error lines are missing, or the `hset` logs an error.
- **Restore:** this case removes a field, so the module ends with `config reload` (see the restore table).

#### TC-3.6 Direct CONFIG_DB values

Runs on: KVM `vs`, HW.

- **Steps:** From the static row, for each value: set a marker, `sonic-db-cli CONFIG_DB hset 'SWITCH_TRIMMING|GLOBAL'
  queue_index <value>`, wait `T_ASIC` (positive) or `T_NEG` (negative), read `trim_attrs()` and `trim_log()`, then
  write the static row back.
  1. `DYNAMIC`, 2. `Dynamic`, 3. `dyn`, 4. `256`, 5. empty string.
- **Expected:**
  - 1 and 2: the mode becomes `..._DYNAMIC`, no error (B3). This is the current behavior; N2 asks whether it
    should be refused like the CLI and YANG.
  - 3, 4 and 5: `trim_log()` has `Failed to parse field(queue_index)` (3 and 4) or `empty value is prohibited` (5),
    and `trim_attrs()` is unchanged, including `size`: a parse error drops the whole SET (B3).
- **Fails when:** an invalid value changes ASIC_DB, or 1 and 2 give a different result than B3 (this then also
  closes N2).

#### TC-3.7 Dynamic on a switch that does not advertise it

Runs on: KVM `vpp` (master, 202611); HW whose STATE_DB value is `STATIC`.

- **Steps:**
  1. Set the static row with the CLI; wait for ASIC_DB; record `trim_attrs()`.
  2. Set a marker. `sonic-db-cli CONFIG_DB hset 'SWITCH_TRIMMING|GLOBAL' queue_index dynamic`. Wait `T_NEG`.
  3. Set a marker. `sonic-db-cli CONFIG_DB hset 'SWITCH_TRIMMING|GLOBAL' size <SIZE+16> queue_index dynamic` in
     one command. Wait `T_NEG`.
  4. Run `show switch-trimming global --json`.
- **Expected:**
  - Step 2: `trim_log()` has `Failed to validate queue resolution mode: value(SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_DYNAMIC) is not supported`,
    `Failed to validate switch trimming queue mode: capability is not supported`, and `Failed to set switch
    trimming: ASIC and CONFIG DB are diverged` (B5, B7). `trim_attrs()` equals step 1: mode `..._STATIC`, index S.
    orchagent does not call SAI, so syncd logs nothing.
  - Step 3: the same three lines; the mode stays `..._STATIC`; `SAI_SWITCH_ATTR_PACKET_TRIM_SIZE` becomes SIZE+16
    (N3: fields before the queue mode are applied).
  - Step 4: `"queue_index": "dynamic"` and `"size"` = SIZE+16, although ASIC_DB is static (N4).
- **Fails when:** the mode changes, a log line is missing, or the size is not applied in step 3. If
  [sonic-swss PR 3730](https://github.com/sonic-net/sonic-swss/pull/3730) merges, step 3 must be re-derived (N7).
- **Restore:** after step 3 SAI has SIZE+16 while orchagent's cache has SIZE, so writing the old row back would not
  restore SAI (see [Snapshot and restore](#snapshot-and-restore-shared-dut)). The case ends with
  `config reload -y /etc/sonic/tp_trim_dyn_running.json` in `finally`.

### 4. Persistence and restart

These cases back up `/etc/sonic/config_db.json` first (restore table). The boot types differ in where CONFIG_DB
comes from: `config reload` and cold reboot load `/etc/sonic/config_db.json`; warm reboot restores the Redis dump of
CONFIG_DB taken before the reboot, so an unsaved row survives it.

#### TC-4.1 `config reload` and cold reboot keep the dynamic mode

Runs on: KVM `vs`, HW.

- **Steps:** Set the row `--size SIZE --dscp DSCP_SYM --queue dynamic`; `config save -y`. Then (a) `config reload -y`,
  (b) cold reboot (`reboot`). After each, wait for the critical services and read the row, TC-1.1 and `trim_attrs()`.
- **Expected:** after (a) and after (b): the row is unchanged, STATE_DB has the same value as in TC-1.1, the mode is
  `..._DYNAMIC`, the size is SIZE, the DSCP is DSCP_SYM, and there is no `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX`
  (a fresh orchagent with this row never sets an index, B4). `trim_log()` since the boot has no error.
- **Fails when:** the row is lost or the mode is not `..._DYNAMIC`.

#### TC-4.2 Default `config reload` refuses an invalid saved value

Runs on: KVM `vs`, HW; master and 202611 only. On 202605 and 202511 a reload without a file name does not validate
(B19); this case is skipped there by a release condition and TC-4.5 covers the result.

- **Steps:** Edit `/etc/sonic/config_db.json` so that `SWITCH_TRIMMING.GLOBAL` is `{"size": "<SIZE>", "dscp_value":
  "<DSCP_SYM>", "queue_index": "dyn"}`. Record the running `SWITCH_TRIMMING|GLOBAL` row and the `StartedAt` time of
  the `swss` container (`docker inspect -f '{{.State.StartedAt}}' swss`). Run `config reload -y` directly with
  `duthost.shell(..., module_ignore_errors=True)`, not with the `config_reload()` helper: the helper adds `-f` when
  `config reload -h` lists it
  ([config_reload.py L137-L141, L448-L457](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/config_reload.py#L137-L141)),
  and `-f` skips the check under test (B19).
- **Expected:** the command exits with 1 and its output contains `fails YANG validation` and `Aborted!` (B19, B13:
  `dyn` is neither `uint8` nor `dynamic`). The running row and the `swss` `StartedAt` time are unchanged: no service
  was stopped.
- **Fails when:** the reload runs, or it fails for another reason (the output has no `fails YANG validation`).
- **Restore:** the file is copied back from the module backup in `finally`.

#### TC-4.3 Unsaved change and cold reboot

Runs on: KVM `vs`, HW.

- **Steps:** With the static row saved in `/etc/sonic/config_db.json`, set `--queue dynamic` without `config save`.
  Cold reboot.
- **Expected:** after the reboot the row has `queue_index` = S and the mode is `..._STATIC` with index S.
- **Fails when:** the unsaved `dynamic` survives a cold reboot.

#### TC-4.4 Warm reboot with the dynamic mode

Runs on: KVM `vs` (the t0 KVM job already runs `test_advanced_reboot.py::test_warm_reboot`,
[pr_test_scripts.yaml L210](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/.azure-pipelines/pr_test_scripts.yaml#L210)); HW where the existing
`test_trimming_during_warm_reboot` runs.

- **Steps:** Set the static row, then `--queue dynamic`, without `config save` (the index S stays in ASIC_DB, N5).
  Record `trim_attrs()`. Warm reboot (`warm-reboot` with the advanced-reboot helper). Wait for the warm restart to
  finish (`show warm_restart state`: `orchagent` `reconciled`).
- **Expected:** the row survives (Redis dump). The mode is `..._DYNAMIC`, size and DSCP are unchanged. `trim_log()`
  and the syncd lines since the reboot have no `ERR` that mentions `PACKET_TRIM`. The value of
  `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX` after the reboot (S, absent, or 0) is recorded, not asserted (N5, Q4).
- **Fails when:** the mode is not `..._DYNAMIC`, the row is lost, or an error mentions the trim attributes.

#### TC-4.5 Forced reload of an invalid saved value

Runs on: KVM `vs`, HW; all four branches.

- **Steps:** Edit the saved file as in TC-4.2. Reload with `config_reload(duthost, safe_reload=True,
  yang_validate=False)`. The helper runs `config reload -y -f` on all four branches (on master and 202611 `-f` skips
  the YANG check of the default file, B19; on 202605 and 202511 the default file is not checked anyway). With the
  default `yang_validate=True` the helper then applies an empty GCU patch, which fails while CONFIG_DB has
  `queue_index` = `dyn`, so the helper would fail with `Yang validation failed after config_reload` on a correct DUT
  ([config_reload.py L540-L544](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/config_reload.py#L540-L544),
  [multi_asic.py L990-L1002](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/devices/multi_asic.py#L990-L1002)).
- **Expected:** the reload completes, `swss`, `syncd` and `bgp` are `active`, the row is loaded as written,
  `trim_log()` has `Failed to parse field(queue_index)`, and the switch object has no trim attribute: the whole SET
  is dropped (B3), so `size` is not applied either.
- **Fails when:** a service fails, or any trim attribute is set.
- **Restore:** the file is copied back from the module backup in `finally`; the final reload of the running
  snapshot restores CONFIG_DB.

### 5. Data plane (hardware)

These cases use the hardware setup of the existing `setup_trimming` fixture (blocking scheduler on `B`,
trim-eligible buffer profile on `B`) and the packet builders of `packet_trimming_helper.py`. The original packets
use `DEFAULT_DSCP` = 1 (queue `B`). `Q(D1)`, `Q(D2)` and `S` are not blocked.

Each check sends `N` packets of `DEFAULT_PACKET_SIZE` per packet type after the buffer of `B` is filled, as
`verify_packet_trimming()` does. That helper verifies only one matching packet per packet type
([L976-L1003](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_helper.py#L976-L1003)),
so the new test counts all matching packets with `ptf.testutils.count_matched_packets_all_ports()` on the egress
PTF ports: `M` is the number of received packets of `SIZE` bytes (+- `PACKET_SIZE_MARGIN` = 4) with the expected
DSCP. `M` must be at least 1 for every packet type; no lower bound relative to `N` is asserted, because the number of
packets trimmed after the fill depends on the buffer.

The queue check of every case uses `queue_tx(egress)`:

- queue resolution: the `totalpacket` delta of `UC<expected>` is at least `M`, and the `totalpacket` deltas of the
  other two candidate queues are 0. `trimsentpacket` is not used for this, because SAI counts it on `B` (B18);
- trim accounting, where queue-level trim counters are supported: the `trimsentpacket` delta of `UC<B>` is at least
  `M`.

A delta on the wrong queue fails the case even when PTF received the packets: the queue is the point of this section.

#### TC-5.1 Dynamic: the trimmed packet uses `Q(D1)`

- **Steps:** `--size SIZE --dscp D1 --queue dynamic`. Send.
- **Expected:** `M` >= 1 per packet type, all with DSCP D1. `totalpacket` of `Q(D1)` grows by at least `M`; `S` and
  `Q(D2)` by 0 (B2).
- **Fails when:** the packets leave on `S` (static index kept in SAI) or on another queue.

#### TC-5.2 A DSCP change moves the queue

- **Steps:** From TC-5.1, `--dscp D2`. Send.
- **Expected:** DSCP D2 at PTF; `Q(D2)` grows by at least `M`; `Q(D1)` and `S` by 0.
- **Fails when:** the queue does not follow the DSCP.

#### TC-5.3 Back to static

- **Steps:** From TC-5.2, `--queue S`. Send.
- **Expected:** DSCP D2 at PTF; `S` grows by at least `M`; `Q(D2)` and `Q(D1)` by 0.
- **Fails when:** the queue stays dynamic.

#### TC-5.4 Static S, dynamic, static S again

- **Steps:** `--dscp D1 --queue S`; send (check A). `--queue dynamic`; send (check B). `--queue S`; send (check C).
- **Expected:** A: `S`. B: `Q(D1)`. C: `S`. In C orchagent sets only the mode, not the index (B4, TC-3.3).
- **Fails when:** C uses another queue (for example queue 0): the vendor SAI reset the index when the mode changed,
  and orchagent did not set it again.

#### TC-5.5 Asymmetric DSCP with the dynamic mode

Runs on: HW whose DSCP capability has `FROM_TC`.

- **Steps:**
  1. Choose `Da`: a DSCP value with `Q(Da)` lossy, `Q(Da)` not in `{S, B}`, and `Q(Da)` !=
     `TC_TO_QUEUE_MAP[TC_ASYM]`. The existing `configure_tc_to_dscp_map()` cannot be used: it maps TC_ASYM to the
     fixed DSCP 10 and 20 ([L2864-L2879](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/packet_trimming_helper.py#L2864-L2879),
     [constants.py L47-L48](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/constants.py#L47-L48)),
     and with the default maps both go to TC 1, which is `B` (B17).
  2. Read the `tc_to_dscp_map` field of `PORT_QOS_MAP|<member>` for every member of the egress port (the
     `setup_trimming` fixture sets `spine_trim_map` or `host_trim_map` there).
  3. Write `TC_TO_DSCP_MAP|trim_dyn_map` with `TC_ASYM` -> `Da`, and set `tc_to_dscp_map` = `trim_dyn_map` on every
     member of the egress port.
  4. `--dscp from-tc --tc TC_ASYM --queue dynamic`. Send.
- **Expected:** DSCP `Da` at PTF, and `totalpacket` of `Q(Da)` grows by at least `M`; `S`, `B` and
  `TC_TO_QUEUE_MAP[TC_ASYM]` by 0. SAI resolves the queue from the new DSCP through DSCP to TC to queue (B2). With
  the default constants `TC_ASYM` = `S` = 6, so a queue taken from `TC_ASYM` directly would be queue 6 and fails
  the case.
- **Fails when:** the queue is not `Q(Da)`, in particular when it is `TC_TO_QUEUE_MAP[TC_ASYM]` (the platform
  ignores the new DSCP) or `S`.
- **Restore (in `finally`):** write back the fields read in step 2 (delete the field where it was absent), then
  delete `TC_TO_DSCP_MAP|trim_dyn_map`. The final reload of the running snapshot also covers both.

#### TC-5.6 The trimmed packet maps to the blocked queue

- **Steps:** Choose `Db` with `Q(Db)` = `B` (with the default maps, DSCP 1). `--dscp Db --queue dynamic`. Send.
- **Expected:** PTF gets no trimmed packet within the existing receive timeout. Queue `B` `trimdroppacket` (or the
  port `TRIM_DRP_PKTS`, where queue level is `N/A`) grows by at least 1. This is the expected effect of a blocked
  trim queue, also stated for VPP in [sonic-sairedis PR 2017](https://github.com/sonic-net/sonic-sairedis/pull/2017).
- **Fails when:** trimmed packets reach PTF (the queue was not resolved to `B`), or no drop is counted where the
  counters are supported.

#### TC-5.7 Warm reboot keeps the dynamic queue

Runs on: HW where `test_trimming_during_warm_reboot` runs (it is skipped on platforms without warm reboot).

- **Steps:** From TC-5.1, warm reboot as in TC-4.4. After `orchagent` is `reconciled`, send.
- **Expected:** as TC-5.1: `Q(D1)` grows by at least `M`, `S` by 0.
- **Fails when:** the trimmed packets use `S` or the index left in ASIC_DB (N5).

## Requirements Traceability

| Requirement (source) | Test cases |
| -------------------- | ---------- |
| HLD requirement 4: static/dynamic queue resolution (B1) | TC-3.1 to TC-3.4, TC-5.1 to TC-5.4 |
| HLD 2.6.1.1 `queue-index = 1*3DIGIT / "dynamic"`; field and configuration removal not supported (B1) | TC-1.5, TC-3.5, TC-3.6 |
| HLD 2.6.2.1 STATE_DB queue mode capability (B8) | TC-1.1, TC-1.3 |
| HLD 1.2.3 frontend and backend error handling (B5, B7, B9) | TC-1.4, TC-1.5, TC-3.5, TC-3.6, TC-3.7, TC-4.2, TC-4.5 |
| HLD 2.8.2.1 `config switch-trimming global ... --queue dynamic` (B9) | TC-1.2 |
| HLD 2.9 YANG (B13) | TC-2.1, TC-2.2 |
| HLD 2.10 warm/fast boot (B16) | TC-4.4, TC-5.7 |
| SAI dynamic queue semantics (B2) | TC-5.1, TC-5.2, TC-5.5, TC-5.6 |
| VPP HLD: dynamic not supported (B15) | TC-1.1, TC-1.3, TC-1.4, TC-3.7 |

## Topology Applicability Matrix

| Case | KVM `vs` t0 | KVM `vpp` (master, 202611) | HW t0 / t1 | Multi-ASIC | Approx. time |
| ---- | ----------- | -------------------------- | ---------- | ---------- | ------------ |
| TC-1.1 | Y | Y | Y | N (N1) | 5 s |
| TC-1.2, TC-1.3, TC-1.5 | Y | TC-1.3 only | Y | N | 30 s |
| TC-1.4 | N (advertises `DYNAMIC`) | Y | If `STATIC` only | N | 10 s |
| TC-2.1, TC-2.2 | Y | N (needs `DYNAMIC`) | Y | N | 2 min |
| TC-3.1 | If no row at start | N | If no row at start | N | 15 s |
| TC-3.2 to TC-3.6 | Y | N | Y | N | 3 min |
| TC-3.7 | N | Y | If `STATIC` only | N | 30 s |
| TC-4.1, TC-4.3 | Y | N | Y | N | 3 reloads or reboots, about 15 min |
| TC-4.2 | Y (master, 202611) | N | Y (master, 202611) | N | No reload, 1 min |
| TC-4.4 | Y | N | Y (warm reboot supported) | N | 1 warm reboot, about 8 min |
| TC-5.1 to TC-5.6 | N (no data plane) | N | Y | N | 6 min |
| TC-5.7 | N | N | Y (warm reboot supported) | N | 8 min |

The reasons: `vs` has the full control plane (B14) and no trimming data plane; `vpp` advertises only `STATIC` on
master and 202611 (B15); multi-ASIC has no usable CLI (N1).

## Automation Notes

- Two new modules, because the fixtures in `tests/packet_trimming/conftest.py` are selected by module name:
  - `test_packet_trimming_dynamic_queue_config.py`: sections 1 to 4 (no traffic);
  - `test_packet_trimming_dynamic_queue.py`: section 5.
- The module-scoped autouse fixture `setup_trimming` saves and reloads the configuration, applies buffer profiles,
  the blocking scheduler, `TC_TO_DSCP_MAP` and counter polling, and on some platforms edits `sai.profile` and the
  service port ([conftest.py L173-L270](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/conftest.py#L173-L270)).
  Its bypass and the bypass of the function-scoped autouse `clear_counters`
  ([L408-L422](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/conftest.py#L408-L422))
  recognize only the two existing GCU modules. Even with the bypass, the fixtures `test_params` and
  `trim_counter_params` are built first, because they are arguments of `setup_trimming` (L174) and need upstream and
  downstream links and QoS maps. The automation therefore changes `conftest.py`:
  - add `test_packet_trimming_dynamic_queue_config` to both bypass lists (a module-level marker such as
    `pytest.mark.trimming_control_plane_only` read with `request.node.get_closest_marker()` would avoid a third name);
  - in `setup_trimming`, check the bypass first and get `test_params` and `trim_counter_params` with
    `request.getfixturevalue()` only after it, so the control-plane module never builds them.
- In `test_packet_trimming_dynamic_queue.py`, the snapshot fixture of
  [Snapshot and restore](#snapshot-and-restore-shared-dut) must be set up before `setup_trimming` and torn down
  after it. pytest sets up autouse fixtures of `conftest.py` before those of the module, so the snapshot fixture is
  defined in `conftest.py` above `setup_trimming` and `setup_trimming` requests it for this module (or the hardware
  setup becomes an opt-in fixture that requests it).
- The folder entry `packet_trimming:` of `tests_mark_conditions.yaml` skips `asic_type` `vs`. The control-plane
  module needs its own entry with `use_longest: true`
  ([`find_all_matches()` L507-L513](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/plugins/conditional_mark/__init__.py#L507-L513)).
  With `use_longest`, the folder entry no longer applies, so the new entry repeats its conditions (release `202505`;
  unsupported `asic_type` and HWSKU) with `vs` added to the allowed ASIC types. The data-plane module keeps the
  folder entry and adds a skip for `asic_type in ['vpp']`. TC-4.2 has a skip for `release in ['202511', '202605']`
  (B19). Section 4 and TC-3.1 change the whole DUT state and are separate test functions so that a skip or a mark
  covers one check only.
- Add the control-plane module to the `t0` job and the `t0-vpp` job of `.azure-pipelines/pr_test_scripts.yaml`.
- Log analyzer: both new modules keep the autouse `loganalyzer` fixture enabled (the existing GCU modules disable it
  for the whole module,
  [test_packet_trimming_config_symmetric.py L9-L14](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/packet_trimming/test_packet_trimming_config_symmetric.py#L9-L14)).
  It fails a case on every new line with ` ERR `
  ([loganalyzer_common_match.txt L6](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_match.txt#L6)),
  and the common ignore list has only the trimming capability query errors
  ([loganalyzer_common_ignore.txt L441-L452](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt#L441-L452)).
  A case that expects `ERR` lines adds exactly these regexes to `loganalyzer[duthost.hostname].ignore_regex` before
  its first step, so any other `ERR` line still fails it:
  - TC-2.2, TC-4.2 (GCU `validate_patch()` and `config_file_yang_validation()` call `loadData()` without `quiet`,
    sonic-utilities
    [generic_config_updater/main.py L195-L244](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/main.py#L195-L244),
    [config/main.py L1923-L1953](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L1923-L1953)):
    `.* ERR sonic_yang: Data Loading Failed.*`
  - TC-3.5: `.* ERR swss#orchagent: .*Failed to remove switch trimming queue configuration: operation is not supported.*`
    and `.* ERR swss#orchagent: .*Failed to set switch trimming: ASIC and CONFIG DB are diverged.*`
  - TC-3.6, TC-4.5: `.* ERR swss#orchagent: .*Failed to parse field\(queue_index\): .*`
  - TC-3.7: `.* ERR swss#orchagent: .*Failed to validate queue resolution mode: value\(SAI_PACKET_TRIM_QUEUE_RESOLUTION_MODE_DYNAMIC\) is not supported.*`,
    `.* ERR swss#orchagent: .*Failed to validate switch trimming queue mode: capability is not supported.*` and
    `.* ERR swss#orchagent: .*Failed to set switch trimming: ASIC and CONFIG DB are diverged.*`
- Capability gating reads STATE_DB at module start; it never infers support from the HWSKU.

## Open Questions for Reviewers

| # | Question |
| - | -------- |
| Q1 | Which port's `DSCP_TO_TC_MAP` and `TC_TO_QUEUE_MAP` does a SAI use in the dynamic mode: the ingress port's or the egress port's? The SAI text does not say. The plan uses maps that are the same on both ports. |
| Q2 | SAI defines the dynamic queue as DSCP to TC to queue applied to the new DSCP (B2), also with asymmetric DSCP, and TC-5.5 asserts this. Vendors: please confirm that your SAI does not take the queue from `tc_value` directly in this mode. |
| Q3 | Which hardware SKUs advertise `DYNAMIC` today (Mellanox SN5640, Arista 7060X6)? Without one, section 5 cannot run. |
| Q4 | After STATIC then DYNAMIC and a warm reboot, the restored ASIC_DB has `SAI_SWITCH_ATTR_PACKET_TRIM_QUEUE_INDEX`, which the new orchagent never sets. Does syncd's view comparison keep it, remove it, or set it to the default 0 while the mode is DYNAMIC (N5)? |
| Q5 | Should orchagent accept only `dynamic`, like the CLI and YANG (N2)? |
| Q6 | Should the trimming CLI get a `-n` option for multi-ASIC (N1, [sonic-utilities issue 5242](https://github.com/sonic-net/sonic-utilities/issues/5242)), and should this plan then add multi-ASIC rows? |

## References

- SONiC Packet Trimming HLD: [packet-trimming-design.md](https://github.com/sonic-net/SONiC/blob/7382cb1e8a1ec9dea6754586b73a1942155a009d/doc/packet_trimming/packet-trimming-design.md)
- SONiC-VPP packet trimming HLD: [vpp-packet-trimming-HLD.md](https://github.com/sonic-net/SONiC/blob/49644775733ae18bce46ae42c8faea48e1b176a1/doc/vpp/vpp-packet-trimming-HLD.md)
- Existing plan: [Packet_Trimming_Testplan.md](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/Packet_Trimming_Testplan.md)
- Implementation: [sonic-swss PR 3594](https://github.com/sonic-net/sonic-swss/pull/3594) (orchagent),
  [sonic-swss PR 3705](https://github.com/sonic-net/sonic-swss/pull/3705) (asymmetric DSCP),
  [sonic-utilities PR 3830](https://github.com/sonic-net/sonic-utilities/pull/3830) (CLI),
  [sonic-utilities PR 3920](https://github.com/sonic-net/sonic-utilities/pull/3920) (asymmetric DSCP CLI),
  [sonic-sairedis PR 2017](https://github.com/sonic-net/sonic-sairedis/pull/2017) (VPP)
- Related open PR: [sonic-swss PR 3730](https://github.com/sonic-net/sonic-swss/pull/3730)
- SAI: [saiswitch.h](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h)
