# Router Interface (RIF) Counters Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/18/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review: TC-6.2 step 4 moved to the new TC-6.4, tag fallback check moved to the new TC-7.7, KVM `vs` and VPP applicability, VOQ and multi-ASIC (`-n`, per-ASIC backup), non-default interval in TC-8.2, TC-8.3 checks only defaults, `sudo -u admin` in TC-7.2, short sub-port name in TC-2.2, N3 `-- -1`, answers to Q1, Q2, Q3, Q9, Q11, full links |
| 0.3 | 12/19/2026 | Khozema Miyaji | Link the filed issues of N3, N4 and Q9 (TC-5.3, TC-6.4, TC-7.7) |
| 0.4 | 12/21/2026 | Khozema Miyaji | Address review: `syncd`, restore and polling checks of TC-5.3 moved to the new TC-5.5 without a mark; TC-6.4 peaks about 1.9 R after each restore (182, 198, 197) and 10 or 11 polls in step 2.3; empty line after the applicability matrix |
| 0.5 | 12/30/2026 | Khozema Miyaji | Address review: `config rate smoothing-interval` is implemented. Rates HLD row, N6, N7, scope, Q4, and Q7 corrected; new source row, CLI row, and R8 source; new TC-1.6 sets `5 rif` and checks `RATES:RIF`, the EMA update, the range, and the restore |
| 0.6 | 12/30/2026 | Khozema Miyaji | Address review: TC-5.5 sends test traffic through `PortChannel101` during its poll check, as in TC-5.2 step 3, and uses the sampler; own matrix row with no traffic step on KVM `vs` |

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
- [Pre-validation Summary](#pre-validation-summary)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| RIF | Router interface. A SAI object of type `SAI_OBJECT_TYPE_ROUTER_INTERFACE`. In SONiC a RIF is created for a routed Ethernet port, a PortChannel with an IP address, a VLAN with a `VLAN_INTERFACE` entry, and a sub-port interface |
| RIF OID | The SAI virtual object ID of a RIF, for example `oid:0x6000000000a39` |
| `COUNTERS_RIF_NAME_MAP` | COUNTERS_DB hash. Field: RIF name (`PortChannel101`, `Vlan1000`, ...). Value: RIF OID |
| `COUNTERS_RIF_TYPE_MAP` | COUNTERS_DB hash. Field: RIF OID. Value: `SAI_ROUTER_INTERFACE_TYPE_PORT`, `SAI_ROUTER_INTERFACE_TYPE_VLAN`, or `SAI_ROUTER_INTERFACE_TYPE_SUB_PORT` |
| `COUNTERS:<oid>` | COUNTERS_DB hash with the 8 `SAI_ROUTER_INTERFACE_STAT_*` values of one RIF, written by syncd |
| RIF flex counter group | Flex counter group `RIF_STAT_COUNTER`. It is configured by CONFIG_DB `FLEX_COUNTER_TABLE\|RIF` (`counterpoll rif ...`) and shown as `RIF_STAT` by `counterpoll show` |
| `RATES:<oid>` | COUNTERS_DB hash with the smoothed `RX_BPS`, `RX_PPS`, `TX_BPS`, `TX_PPS` of one RIF and the `*_last` counter values. Written by the Lua plugin `rif_rates.lua` |
| `RATES:<oid>:RIF` | COUNTERS_DB hash with the plugin state `INIT_DONE` (`COUNTERS_LAST`, then `DONE`) |
| `RATES:RIF` | COUNTERS_DB hash with `RIF_ALPHA` and `RIF_SMOOTH_INTERVAL` |
| EMA | Exponential moving average: `rate = ALPHA * new + (1 - ALPHA) * old` |
| `intfstat` | sonic-utilities script behind `show interfaces counters rif` and `sonic-clear rifcounters` |
| Snapshot | The JSON file that `intfstat -c` writes in the per-user cache directory. "Clear" in this feature means "take a snapshot"; COUNTERS_DB is not changed |
| N | Number of test packets sent by PTF in one step. Default 1000 |
| Background check | The delta of a counter over an idle window of the same length as the test window, measured just before the traffic step. See [Setup Configuration](#standard-checks) |
| PTF | Packet Test Framework container of the sonic-mgmt testbed |

## Introduction

### Objective

RIF counters give the per-L3-interface view of routed traffic: packets and bytes received and sent, and packets and bytes dropped with an L3 error, for every routed port, PortChannel, VLAN interface, and sub-port interface. Operators use them to see where routed traffic enters and leaves, and to find L3 drops. Several sonic-mgmt suites (`ip/test_ip_packet.py`, `drop_packets`, `snmp`, `iface_loopback_action`) already read the RIF error columns to make their own checks, but no test checks the RIF counter feature itself.

This test plan validates that:

1. the counter maps `COUNTERS_RIF_NAME_MAP` and `COUNTERS_RIF_TYPE_MAP` list exactly the RIFs of the DUT with the right type, and follow the creation and removal of RIFs;
2. the RIF flex counter group polls all 8 SAI RIF statistics, and `counterpoll rif enable|disable|interval` controls it as documented;
3. the packet and byte counters count routed IPv4 and IPv6 traffic exactly once on the ingress RIF and once on the egress RIF, for each RIF type, and do not count bridged traffic;
4. the error counters count L3 drops on the ingress RIF and egress drops on the egress RIF;
5. the rates (`RATES` table, `RX_BPS`, `RX_PPS`, `TX_BPS`, `TX_PPS`) follow the traffic with the documented EMA smoothing;
6. `show interfaces counters rif`, `intfstat`, and `sonic-clear rifcounters` show, snapshot, and compare the counters correctly, per user and per tag;
7. the feature survives `config reload`, a swss restart, and warm, fast, and cold reboot;
8. a platform that does not support RIF statistics is detected and reported, so the suite skips cleanly instead of failing on `N/A`.

The plan also lists the behaviors where the code differs from the HLD and the gaps that were found while writing it. See [Current Implementation Notes](#current-implementation-notes).

### What the closed 2020 draft ([sonic-mgmt PR #1639](https://github.com/sonic-net/sonic-mgmt/pull/1639)) got wrong

A draft plan for this feature was opened in 2020 ([sonic-mgmt #1639](https://github.com/sonic-net/sonic-mgmt/pull/1639)) and closed without merge in April 2026. This plan avoids its problems:

| Problem in [sonic-mgmt #1639](https://github.com/sonic-net/sonic-mgmt/pull/1639) | How this plan handles it |
| ---------------- | ------------------------ |
| Marked "DRAFT, UNDER DEVELOPMENT"; steps such as "verify the counters" with no expected values | Every test case has concrete expected values, tolerances, and timeouts |
| TX test: "SONiC DUT sends a specific amount of packets to PTF host" (the DUT does not generate data-plane traffic) | TX is measured on the egress RIF of traffic that PTF sends through the DUT ([TC-3.1](#tc-31-portchannel-rif-to-vlan-rif-ipv4)) |
| RX error test sends a frame with a VLAN tag that is not allowed. That is an L2 ingress drop, not a RIF error | L3 drop reasons are used, and the plan states that the counting is platform dependent ([TC-4.1](#tc-41-ingress-l3-drops-count-in-rx_err)) |
| New IP addresses on Ethernet, VLAN, and PortChannel interfaces of a t1-lag testbed only | Uses the RIFs that t0 and t1 already have; creates temporary RIFs only for the lifecycle cases |
| No rates, no `counterpoll`, no maps, no persistence | Covered in sections 1, 2, 5, 6, and 8 |
| Unrelated `port_utils.py` change, spaces in the file name, unclosed `<pre>` tags | Documentation only, file name without spaces, plain Markdown |

## Feature Overview

### Data path

```text
 CONFIG_DB FLEX_COUNTER_TABLE|RIF            APPL_DB INTF_TABLE (intfmgrd)
 (counterpoll rif enable|disable|interval)            |
          |                                           v
          v                                  orchagent IntfsOrch: create RIF (SAI)
 orchagent FlexCounterOrch --- "RIF" enable ---> generateInterfaceMap(): start 1 s timer
          |                                           |  every 1 s, for each new RIF:
          |                                           |  COUNTERS_RIF_NAME_MAP  name -> oid
          |                                           |  COUNTERS_RIF_TYPE_MAP  oid  -> type
          v                                           v
 FLEX_COUNTER_DB FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER   FLEX_COUNTER_TABLE:RIF_STAT_COUNTER:<oid>
   POLL_INTERVAL, STATS_MODE_READ, RIF_PLUGIN_LIST              RIF_COUNTER_ID_LIST = 8 stats
          |                                           |
          +-------------------> syncd FlexCounter <---+
                                     |  every POLL_INTERVAL ms: sai_get_router_interface_stats()
                                     v
                        COUNTERS_DB COUNTERS:<oid>   (8 SAI_ROUTER_INTERFACE_STAT_* fields)
                                     |  then the plugin rif_rates.lua
                                     v
                        COUNTERS_DB RATES:<oid> (RX/TX BPS/PPS), RATES:<oid>:RIF (INIT_DONE)
                                     |
                                     v
     intfstat  <-- show interfaces counters rif [-p N] [-j] [IF]  /  sonic-clear rifcounters [IF]
```

### Counters

| CLI column (`show interfaces counters rif`) | Single-interface line | COUNTERS_DB field |
| ------------------------------------------- | --------------------- | ----------------- |
| `RX_OK` | RX packets | `SAI_ROUTER_INTERFACE_STAT_IN_PACKETS` |
| (none) | RX bytes | `SAI_ROUTER_INTERFACE_STAT_IN_OCTETS` |
| `RX_ERR` | RX error packets | `SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS` |
| (none) | RX error bytes | `SAI_ROUTER_INTERFACE_STAT_IN_ERROR_OCTETS` |
| `TX_OK` | TX packets | `SAI_ROUTER_INTERFACE_STAT_OUT_PACKETS` |
| (none) | TX bytes | `SAI_ROUTER_INTERFACE_STAT_OUT_OCTETS` |
| `TX_ERR` | TX error packets | `SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS` |
| (none) | TX error bytes | `SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_OCTETS` |
| `RX_BPS`, `RX_PPS`, `TX_BPS`, `TX_PPS` | (not shown) | `RATES:<oid>` fields of the same name |

The byte counters are shown only by the single-interface view (`show interfaces counters rif <IF>`) and are read from COUNTERS_DB by the test.

### Behaviors from the source

Permalinks are pinned to sonic-swss `1b47784f`, sonic-utilities `02bbb60e`, sonic-sairedis `dde9cf92` (`syncd/Syncd.cpp` at `4e4db1ff`, which has the same `syncd/FlexCounter.cpp`; `vslib` at `72a1b69d`, which also has the same `syncd/FlexCounter.cpp`), sonic-swss-common `06fcf671`, sonic-buildimage `5ac5cce5`, sonic-mgmt `167ee4e6`, and SONiC `e7a41e21` (master on 12/18/2026 and 12/19/2026). sonic-swss `7bccf36f` has the same `intfsorch.cpp` and `rif_rates.lua` as `1b47784f`.

| Behavior | Source |
| -------- | ------ |
| The HLD requires RX and TX OK and ERR, in packets and bytes, for routed ports and VLAN interfaces, a `-p` period option, a per-interface and global clear, and a warning when the name is not in `COUNTERS_RIF_NAME_MAP`. Default poll interval 1 s. | HLD [L47-L50](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rif-counters/RIF_counters.md?plain=1#L47-L50), [L56-L85](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rif-counters/RIF_counters.md?plain=1#L56-L85), [L105](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rif-counters/RIF_counters.md?plain=1#L105), [L173](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rif-counters/RIF_counters.md?plain=1#L173) |
| The HLD defines the period rate as `BPS = (new_OCTETS - old_OCTETS) / delta` and `PPS = (new_PACKETS - old_PACKETS) / delta`, with `delta` the period. | HLD [L73-L77](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rif-counters/RIF_counters.md?plain=1#L73-L77) |
| The rates HLD defines `ALPHA = 2/(N+1)` and `EMA = ALPHA * VALUE + (1 - ALPHA) * EMA_last`, with N = `RIF_SMOOTH_INTERVAL`. It also proposes `counterpoll rif_rates`, which is not implemented, and `config rate smoothing_interval [all\|port\|rif] <interval>`, which is implemented with another syntax as `config rate smoothing-interval` (see below, N6). | Rates HLD [L72-L80](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rates-and-utilization/Rates_and_utilization_HLD.md?plain=1#L72-L80), [L137-L147](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rates-and-utilization/Rates_and_utilization_HLD.md?plain=1#L137-L147), [L196-L202](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rates-and-utilization/Rates_and_utilization_HLD.md?plain=1#L196-L202) |
| orchagent registers 8 statistics per RIF: IN/OUT PACKETS, OCTETS, ERROR_PACKETS, ERROR_OCTETS. | `intfsorch.cpp` [L50-L60](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L50-L60) |
| orchagent loads `rif_rates.lua` and sets the group `RIF_STAT_COUNTER` to `STATS_MODE_READ` with the plugin. A failure to load the plugin is only a `WARN` (`RIF flex counter group plugins was not set successfully`). | `intfsorch.cpp` [L85-L102](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L85-L102) |
| A new RIF is put in a pending list. A 1 s timer (`UPDATE_MAPS_SEC`) registers it at the next tick; only in the traditional flex counter mode (orchagent `-c traditional`, which the master `orchagent.sh` does not pass) it also waits until its VID has a RID in `ASIC_DB VIDTORID`. The type is `..._TYPE_PORT` for a physical port, a LAG, or a system port, `..._TYPE_VLAN` for a VLAN, and `..._TYPE_SUB_PORT` for a sub-port. | `intfsorch.cpp` [L46](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L46), [L1831-L1871](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1831-L1871); `main.cpp` [L529-L533](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/main.cpp#L529-L533) |
| Registration writes `COUNTERS_RIF_NAME_MAP[name] = oid`, `COUNTERS_RIF_TYPE_MAP[oid] = type`, and the flex counter key `RIF_STAT_COUNTER:<oid>`. Removal deletes the two map fields and stops polling. syncd then deletes `COUNTERS:<oid>`, `RATES:<oid>`, and `RATES:<oid>:RIF` when it removes the RIF from the group (N5). In both flex counter modes syncd mirrors the group and the per-RIF keys into FLEX_COUNTER_DB. | `intfsorch.cpp` [L1760-L1807](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1760-L1807), called on RIF removal at [L1576-L1580](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1576-L1580); sonic-sairedis `syncd/FlexCounter.cpp` [L5144-L5150](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L5144-L5150), [L4373-L4390](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L4373-L4390); `syncd/Syncd.cpp` [L4135](https://github.com/sonic-net/sonic-sairedis/blob/4e4db1ff330b6fd233ff41962769111ccd3b6ad2/syncd/Syncd.cpp#L4135), [L4235](https://github.com/sonic-net/sonic-sairedis/blob/4e4db1ff330b6fd233ff41962769111ccd3b6ad2/syncd/Syncd.cpp#L4235) |
| The map timer is started when `FLEX_COUNTER_TABLE\|RIF` becomes `enable`. The CONFIG_DB key `RIF` maps to the group `RIF_STAT_COUNTER`; a key `RIF_RATES` is also mapped. | `flexcounterorch.cpp` [L86-L87](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/flexcounterorch.cpp#L86-L87), [L289-L292](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/flexcounterorch.cpp#L289-L292), `intfsorch.cpp` [L1809-L1812](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1809-L1812) |
| syncd queries which of the requested statistics the SAI supports. If none is supported, it logs `<group> <instance> does not have supported counters` at NOTICE and does not poll; `COUNTERS:<oid>` is never written. | sonic-sairedis `syncd/FlexCounter.cpp` [L1140-L1161](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L1140-L1161) |
| `rif_rates.lua` reads `RIF_ALPHA` from `RATES:RIF` and does nothing if it is missing. Per RIF: the first poll only stores the `*_last` values (`INIT_DONE=COUNTERS_LAST`); the second stores the raw rate (`INIT_DONE=DONE`); later polls store `ALPHA * new + (1 - ALPHA) * old`. The rate is `(counter - counter_last) / POLL_INTERVAL_ms * 1000`. | `rif_rates.lua` [L19-L26](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/rif_rates.lua#L19-L26), [L44-L89](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/rif_rates.lua#L44-L89) |
| `rif_rates.lua` returns from the whole script (not only skips the RIF) when one RIF has no counter values or no `*_last` values. The RIFs after it in the key list get no rate update in that poll (N4). | `rif_rates.lua` [L40-L42](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/rif_rates.lua#L40-L42), [L51-L53](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/rif_rates.lua#L51-L53) |
| `RATES:RIF` is written by `enable_counters.py` in the swss container: `RIF_SMOOTH_INTERVAL=10`, `RIF_ALPHA=0.18`, 180 s after boot if the uptime is less than 300 s, else after 60 s. | sonic-buildimage `dockers/docker-orchagent/enable_counters.py` [L6-L20](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/dockers/docker-orchagent/enable_counters.py#L6-L20), [L38-L47](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/dockers/docker-orchagent/enable_counters.py#L38-L47) |
| `config rate smoothing-interval <interval> [all\|port\|rif\|flowcnt-trap]` (from [sonic-utilities #1750](https://github.com/sonic-net/sonic-utilities/pull/1750)) takes an interval of 1 to 1000 (`click.IntRange`) and a type with the default `all`. For `rif` and `all` it writes `RIF_SMOOTH_INTERVAL` = interval and `RIF_ALPHA` = `2.0/(interval + 1)` to `RATES:RIF` in COUNTERS_DB; `set` stores `str(value)`, so 5 gives `0.3333333333333333`. `all` also writes `RATES:PORT` and `RATES:TRAP`. It has no namespace option and connects to the COUNTERS_DB of the default namespace. The value is not in CONFIG_DB: 60 s or 180 s after each swss start, `enable_counters.py` writes `10` and `0.18` again without reading the old value. | sonic-utilities `config/main.py` [L10904-L10928](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L10904-L10928), `tests/config_test.py` [L3558-L3565](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/tests/config_test.py#L3558-L3565); sonic-swss-common `common/sonicv2connector.h` [L98-L102](https://github.com/sonic-net/sonic-swss-common/blob/06fcf67185416e859710e5d3d597c45ba0d2e972/common/sonicv2connector.h#L98-L102) |
| `counterpoll rif enable|disable` writes `FLEX_COUNTER_STATUS`. `counterpoll rif interval <v>` writes `POLL_INTERVAL` with no type or range check, while `queue` and `port` use `click.IntRange(100, 30000)` (N3). `counterpoll show` prints `RIF_STAT` with `default (1000)` when `POLL_INTERVAL` is absent. | sonic-utilities `counterpoll/main.py` [L274-L312](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L274-L312), [L75](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L75), [L116](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L116), [L25](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L25), [L869](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L869), [L899-L900](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L899-L900) |
| `show interfaces counters rif [IF] [-p N] [-j] [--verbose]` runs `intfstat [-p N] [-i IF] [-j]`, after an alias-to-name conversion. It has no `-n` namespace option. | sonic-utilities `show/interfaces/__init__.py` [L1063-L1083](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/interfaces/__init__.py#L1063-L1083) |
| `sonic-clear rifcounters [IF]` runs `intfstat -c` or `intfstat -i IF -c`. It has no namespace option. | sonic-utilities `clear/main.py` [L193-L200](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/clear/main.py#L193-L200) |
| `intfstat` options: `-c -d -D -j -t TAG -i IF -p N -v`. The table columns are `IFACE RX_OK RX_BPS RX_PPS RX_ERR TX_OK TX_BPS TX_PPS TX_ERR`, sorted with `natsorted`. A missing counter field is `N/A`. | `scripts/intfstat` [L35-L73](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L35-L73), [L86-L142](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L86-L142), [L270-L278](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L270-L278) |
| Unknown name: `Interface <IF> missing from COUNTERS_RIF_NAME_MAP! Make sure it exists`, exit 2. The `No COUNTERS_RIF_NAME_MAP in the DB!` branch (exit 1) tests for `None`, but the swsscommon `SonicV2Connector.get_all` returns an empty map for a missing key, so the branch is not reached: with no map the table has only the header (exit 0), and `-i IF` gives the "missing" message (exit 2). | `scripts/intfstat` [L124-L132](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L124-L132); sonic-swss-common `common/dbinterface.cpp` [L99-L123](https://github.com/sonic-net/sonic-swss-common/blob/06fcf67185416e859710e5d3d597c45ba0d2e972/common/dbinterface.cpp#L99-L123), [L208-L211](https://github.com/sonic-net/sonic-swss-common/blob/06fcf67185416e859710e5d3d597c45ba0d2e972/common/dbinterface.cpp#L208-L211) |
| `-c` writes the current counters to `<cache>/intfstat` (merging with an existing file), prints `Cleared counters`, exits 0. With `-t TAG` it also merges into the untagged file when that file exists (`-c -t TAG` alone does not create it). COUNTERS_DB is not changed. | `scripts/intfstat` [L308-L332](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L308-L332) |
| Without `-p`: if a snapshot exists, prints `Last cached time was <time>` and the difference; a RIF missing from the snapshot shows its absolute value, and a negative difference is shown as `0`. With `-t TAG`, the untagged snapshot is used when the tagged one does not exist; only when neither exists it prints `File '<path>' does not exist`. | `scripts/intfstat` [L171-L211](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L171-L211), [L334-L358](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L334-L358), `utilities_common/netstat.py` [L10-L22](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/netstat.py#L10-L22) |
| With `-p N`: sleeps N s, prints `The rates are calculated within N seconds period`, and prints the counter differences over N s. The BPS and PPS columns are read from `RATES:<oid>` (the EMA), not computed over the period (N2). | `scripts/intfstat` [L359-L367](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L359-L367), [L103-L116](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L103-L116) |
| The snapshot directory is `/tmp/cache/intfstat/<uid>` or `<uid>-<tag>`, or under `$SONIC_CLI_CACHE_DIR`. `-d` removes the directory of the current user and tag. `-D` removes the directories of all users. | sonic-utilities `utilities_common/cli.py` [L929-L966](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L929-L966), `scripts/intfstat` [L288-L303](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L288-L303) |

## Existing Coverage and Gap Analysis

sonic-mgmt master `d656d3d77` was searched for `COUNTERS_RIF`, `counters rif`, `rifcounters`, `intfstat`, `ROUTER_INTERFACE_STAT`, `RIF_STAT`, and `counterpoll rif`.

| Artifact | What it does with RIF counters | Coverage of the feature |
| -------- | ------------------------------ | ----------------------- |
| `tests/ip/test_ip_packet.py` | Clears with `sonic-clear rifcounters`, then reads `RX_ERR` of the ingress RIF and `TX_ERR` (and in one case `TX_OK`) of the egress RIFs to find where a malformed IPv4 packet is dropped. Skips the RIF part when `RX_ERR` is `N/A`, and skips all counts on VS. | Error columns as a side check. No byte counters, no VLAN or IPv6 RIF, no exact count |
| `tests/drop_packets/test_drop_counters.py`, `drop_packets.py` | Uses `intfstat -j` `RX_ERR` as the L3 drop column (`L3_COL_KEY`) for L3 drop reasons. Runs `counterpoll rif enable`, `intfstat -D`, and `sonic-clear rifcounters` in setup. | `RX_ERR` for drop reasons only |
| `tests/common/helpers/drop_counters/drop_counters.py` | Fails when `RX_ERR` grows on an interface where no drop is expected. | Negative side check |
| `tests/snmp/test_snmp_interfaces.py` | Compares RIF `IN/OUT_ERROR_PACKETS` with the SNMP error counters. Disables `counterpoll rif` and `port` in a fixture and writes counter fields. | SNMP mapping, not the counters |
| `tests/iface_loopback_action/` | Checks the exact `TX_ERR` of RIFs whose loopback action is drop, on Ethernet, VLAN, PortChannel, sub-port, and PortChannel sub-port RIFs. | `TX_ERR` for one drop reason, all RIF types |
| `tests/ip/link_local/test_link_local_ip.py` | Reads the RIF OID from `COUNTERS_RIF_NAME_MAP` and reads RIF counters. | One map lookup |
| `tests/disk/test_disk_exhaustion.py`, `tests/platform_tests/conftest.py`, `ansible/roles/test/files/ptftests/py3/advanced-reboot.py` | Run `show interfaces counters rif` or `sonic-clear rifcounters` as a health or log collection step. | The command runs |
| `tests/platform_tests/counterpoll/` | Watermark counterpoll and CPU usage. | No RIF group behavior |
| `spytest/apis/system/interface.py` | spytest APIs for `show interfaces counters rif`, `sonic-clear rifcounters`, and `counters rif interval`. | Not part of the pytest suites |

Open PRs (12/18/2026) that touch RIF counters are fixes of the suites above: [sonic-mgmt #27571](https://github.com/sonic-net/sonic-mgmt/pull/27571), [#27437](https://github.com/sonic-net/sonic-mgmt/pull/27437), and [#29670](https://github.com/sonic-net/sonic-mgmt/pull/29670) (SNMP error counters), and [#23425](https://github.com/sonic-net/sonic-mgmt/pull/23425) (timeout fix). None is a RIF counter test plan or test.

Gaps that this plan covers:

| Gap | Covered by |
| --- | ---------- |
| G1. No check that the maps list exactly the RIFs, with the right type | TC-1.2, TC-1.3 |
| G2. No check of map and flex counter registration when a RIF is created or removed | TC-2.1 to TC-2.3, TC-5.4 |
| G3. `RX_OK`, `TX_OK`, and the byte counters are never checked against a known number of packets | TC-3.1 to TC-3.5 |
| G4. The OK and byte counters of VLAN, sub-port, and IPv6 traffic are never checked (`iface_loopback_action` checks only `TX_ERR` on these RIF types) | TC-3.1, TC-3.2, TC-3.4, TC-3.5 |
| G5. Bridged traffic must not be counted on a RIF | TC-3.6 |
| G6. `counterpoll rif enable`, `disable`, and `interval` are never checked | TC-5.1 to TC-5.5 |
| G7. The rates and the EMA are never checked | TC-1.6, TC-6.1 to TC-6.4 |
| G8. `intfstat` snapshots, tags, per-user cache, JSON, and the single-interface view are never checked | TC-7.1 to TC-7.7 |
| G9. Persistence across reload, restart, and reboot | TC-8.1 to TC-8.3 |
| G10. Platforms without RIF statistics show `N/A` and are skipped ad hoc in each suite | TC-1.1 (a shared gate) |

## Scope

### In scope

- The COUNTERS_DB maps `COUNTERS_RIF_NAME_MAP` and `COUNTERS_RIF_TYPE_MAP`, and their update when a RIF is created or removed.
- The flex counter group `RIF_STAT_COUNTER`: FLEX_COUNTER_DB content, `counterpoll rif enable`, `disable`, `interval`, and `counterpoll show`.
- The 8 counters of `COUNTERS:<oid>` for RIFs of type port (routed Ethernet and PortChannel), VLAN, and sub-port, with IPv4 and IPv6 routed traffic from PTF.
- The error counters, for L3 ingress drops and egress drops that the platform counts on the RIF.
- The rates: `RATES:RIF`, `RATES:<oid>`, `RATES:<oid>:RIF`, the EMA behavior of `rif_rates.lua`, and `config rate smoothing-interval` with the type `rif`.
- The CLI: `show interfaces counters rif` (with `-p`, `-j`, an interface name, and alias mode), `intfstat` (`-c -d -D -t -i -j -p`), and `sonic-clear rifcounters`.
- Persistence: `config save` and `config reload`, swss restart, and warm, fast, and cold reboot.
- Detection of a platform that does not support RIF statistics.

### Out of scope

- SNMP and gNMI or telemetry views of the RIF counters (covered by `tests/snmp` and the telemetry suites). The HLD telemetry virtual path `RIF_COUNTERS/...` is listed as an open question (Q6).
- The drop reason classification itself (covered by `tests/drop_packets`). This plan only checks that a drop lands in the RIF error counters.
- VRF-specific behavior beyond one non-default VRF smoke check (Q5), and the management VRF (it has no RIF counters).
- Line rate and the accuracy of rates above 1 Gbit/s. PTF is not a traffic generator; rate checks use 100 to 1000 packets per second.
- Dual ToR. The VLAN RIF is shared between two ToRs and the mux state changes where traffic is counted.
- `counterpoll rif_rates` from the rates HLD. It is not implemented (N6).

## Current Implementation Notes

These notes come from the source at the commits above and from read-only commands on a lab DUT. "N" numbers are referenced in the test cases.

| # | Note | Impact on testing |
| - | ---- | ----------------- |
| N1 | On a Broadcom DUT (`x86_64-juniper_qfx5241-r0`, `Juniper-QFX5241-64-OD`, SONiC `202511I20261217004920`, t0) RIF statistics are not supported. The RIF group is enabled and registered, but syncd logs `bulkAddObject: Rif Counter RIF_STAT_COUNTER does not have supported counters`, `COUNTERS:<oid>` does not exist, and every column of `show interfaces counters rif` is `N/A`. `counterpoll show` still prints `RIF_STAT default (1000) enable`, and nothing above NOTICE is logged. | The suite needs a capability gate (TC-1.1). A user cannot tell "not supported" from "not polled yet" in the CLI. Q1 asks whether `counterpoll show` or `intfstat` should say so. |
| N2 | `intfstat -p N` prints `The rates are calculated within N seconds period`, but the BPS and PPS columns are the EMA from `RATES:<oid>`, not `(new - old) / N` as in the HLD. Only the OK and ERR columns are computed over the period. | TC-6.3 checks the real behavior and reports the difference from the HLD. |
| N3 | `counterpoll rif interval` has no type or range check. `abc` and `0` are written to CONFIG_DB. `-1` is written too, but only as `counterpoll rif interval -- -1`: without `--`, click reads `-1` as an option and stops with `No such option: -1` (the argument has no type, `counterpoll/main.py` [L286-L289](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L286-L289)). `counterpoll port interval` and `queue interval` reject values outside 100 to 30000; `rif` is the only `counterpoll` group without a range check. | TC-5.3 expects a rejection and is marked xfail until the CLI is fixed; TC-5.5 (no mark) checks that `syncd` keeps polling. On a DUT they use only `99` and `30001`, which syncd can parse. `abc`, `0`, and `-1` belong in a sonic-utilities unit test: syncd parses the value with `stoi`, which throws for `abc` with no catch in `processFlexCounterGroupEvent` (sonic-sairedis `syncd/Syncd.cpp` [L4122-L4157](https://github.com/sonic-net/sonic-sairedis/blob/4e4db1ff330b6fd233ff41962769111ccd3b6ad2/syncd/Syncd.cpp#L4122-L4157)); `0` stops the polling (`m_pollInterval > 0`, `syncd/FlexCounter.cpp` [L4946](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L4946)); `-1` becomes 4294967295 ms. |
| N4 | `rif_rates.lua` ends the whole script, not only the current RIF, when one RIF has no counter values or no `*_last` values. The RIFs after it in the key list get no rate update in that poll. A RIF whose statistics read fails keeps the `COUNTERS:<oid>` of its last good poll (syncd skips the write, sonic-sairedis `syncd/FlexCounter.cpp` [L1631-L1648](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L1631-L1648), but still passes the RIF to the plugin, [L1677-L1694](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L1677-L1694)), so the early return needs a RIF that was never read, a SAI without one of the 4 OK statistics, or a missing `*_last` field. A missing `*_last` field is never written again (the script returns before L86-L89), so the stop is permanent until the RIF is removed. | TC-6.4 deletes one `*_last` field on purpose and checks the other RIFs (xfail until fixed). The fix is to put the body for one RIF in a function, as `compute_rate(port)` in `port_rates.lua` (Q11). |
| N5 | When a RIF is removed, orchagent deletes the map fields and the flex counter key, and syncd deletes `COUNTERS:<oid>`, `RATES:<oid>`, and `RATES:<oid>:RIF` (moved from orchagent to syncd by [sonic-swss #2488](https://github.com/sonic-net/sonic-swss/pull/2488) to avoid a race with the plugin). [sonic-swss #2193](https://github.com/sonic-net/sonic-swss/issues/2193), which reported the stale keys, is still open, but it was fixed by [sonic-swss #2199](https://github.com/sonic-net/sonic-swss/pull/2199) and [sonic-swss #2488](https://github.com/sonic-net/sonic-swss/pull/2488) (Q3). | TC-2.1 step 5 checks that the three keys are deleted. [sonic-swss #2193](https://github.com/sonic-net/sonic-swss/issues/2193) can be closed (Q3). |
| N6 | HLD and code differ: the clear command is `sonic-clear rifcounters` (HLD: `sonic-clear interface rifcounters`), the script is `intfstat` (HLD: `rifstat`), and `counterpoll rif_rates` does not exist. The HLD's `config rate smoothing_interval [all\|port\|rif] <interval>` exists as `config rate smoothing-interval <interval> [all\|port\|rif\|flowcnt-trap]`, and it writes `RATES:RIF` in COUNTERS_DB, not in CONFIG_DB as in rates HLD L196-L202. `flexcounterorch` maps a key `RIF_RATES`, but no CLI writes it. | The plan tests the code; TC-1.6 checks `config rate smoothing-interval`. The HLD update is listed in Q7. |
| N7 | `intfstat`, `show interfaces counters rif`, and `sonic-clear rifcounters` have no namespace option; they read the database of the default namespace. `counterpoll rif` has `-n`, and without it changes only the CONFIG_DB of the host (`counterpoll/main.py` [L38-L46](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L38-L46), [L274-L283](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py#L274-L283)). `config rate smoothing-interval` has no namespace option either: it writes `RATES:RIF` of the default namespace, which on multi-ASIC is the host COUNTERS_DB, while `rif_rates.lua` reads the `RATES:RIF` of its own ASIC namespace. | On multi-ASIC the value checks read `sonic-db-cli -n <ns>` (TC-9.1); TC-9.1 records what the CLI shows. TC-1.6 is not run on multi-ASIC. The CLI gap is Q4. Every `counterpoll rif` step and the `restore_rif_flex_counter` fixture use `-n <ns>` for each namespace under test. |
| N8 | "Clear" is a per-user snapshot. COUNTERS_DB is never reset. `intfstat -D` deletes the snapshots of all users, and there is no CLI that removes `POLL_INTERVAL` to go back to `default (1000)`. | Tests set `SONIC_CLI_CACHE_DIR` to a private directory, never run `-D` outside it, and restore `FLEX_COUNTER_TABLE\|RIF` field by field (see [Setup Configuration](#setup-configuration)). |
| N9 | SAI does not define whether `*_OCTETS` counts the L3 packet or the L2 frame (with or without FCS and VLAN tag), and whether a dropped packet is also counted in `IN_PACKETS`. | Byte checks use a range and record the per-packet value. The drop cases record whether `RX_OK` also grows. |
| N10 | A new RIF is registered by a 1 s timer. In the traditional flex counter mode (orchagent `-c traditional`) it also waits until its VID has a RID in `ASIC_DB VIDTORID`; the master default does not use this mode. | Map checks wait up to 10 s, not 1 s. |
| N11 | On a VOQ chassis (t2 linecard), orchagent also creates a RIF for each remote system port and system LAG of the CHASSIS_APP_DB `SYSTEM_INTERFACE` table (`intfsorch.cpp` [L937-L948](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L937-L948), [L1021](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1021), [L1543](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1543)). So `COUNTERS_RIF_NAME_MAP` also lists them, with names such as `<hostname>\|Asic0\|Ethernet0`, and the type map has `SAI_ROUTER_INTERFACE_TYPE_PORT` for them (`Port::SYSTEM`, [L1844-L1848](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp#L1844-L1848)). The same remote entry is in the map of each namespace. | TC-1.2, TC-1.3, and TC-9.1 add the remote entries of `SYSTEM_INTERFACE` to the expected set on VOQ, and the "one namespace only" check of TC-9.1 uses only the local RIFs (names without `\|`). |
| N12 | KVM. The `vs` SAI returns success and `0` for each counter of an object that is not a port (sonic-sairedis `vslib/SwitchState.cpp` [L315-L363](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchState.cpp#L315-L363)). It has no stats capability for RIFs (`vslib/SwitchStateBase.cpp` [L4880-L4900](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4880-L4900)), so syncd tests each counter with a read and polls all 8 (`syncd/FlexCounter.cpp` [L2237-L2241](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L2237-L2241), [L2299-L2322](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L2299-L2322)): `COUNTERS:<oid>` exists with 8 fields that stay `0`. The VPP SAI reads the counters of the VPP interface of the RIF: packets, octets, and error packets; the two error octet counters are always `0`, and a RIF without a VPP interface gives `0` for all 8 (`vslib/vpp/SwitchVpp.cpp` [L808-L828](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L808-L828), [L849-L923](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L849-L923)). `ip/test_ip_packet.py` already checks RIF counters on VPP; it skips only `vs` ([L281](https://github.com/sonic-net/sonic-mgmt/blob/167ee4e6c29f74112787279c6d13cb45072d1ce5/tests/ip/test_ip_packet.py#L281)) and sends in chunks on VPP KVM ([L65-L79](https://github.com/sonic-net/sonic-mgmt/blob/167ee4e6c29f74112787279c6d13cb45072d1ce5/tests/ip/test_ip_packet.py#L65-L79)). (Q2) | On `vs` the key checks run (TC-1.1 step 2, TC-2.1 steps 3 and 5, TC-5.4 steps 3 and 4, TC-6.1); only the traffic values are skipped. On VPP (PR CI jobs `t0-vpp` and `t1-lag-vpp`) the traffic cases of sections 3 and 6 also run; the error octet checks are skipped, and a RIF without a VPP interface (the SAI logs `getRifStatsExt: no VPP stats for RIF <oid>` at WARN, L865-L866) is recorded and its value checks are skipped. See the [matrix](#topology-applicability-matrix). |

Observed on the DUT of N1 with read-only commands:

```text
admin@dut:~$ counterpoll show | grep RIF
RIF_STAT                    default (1000)      enable
admin@dut:~$ sonic-db-cli COUNTERS_DB hgetall COUNTERS_RIF_NAME_MAP
{'PortChannel101': 'oid:0x6000000000a39', 'PortChannel102': 'oid:0x6000000000a3a', 'PortChannel103': 'oid:0x6000000000a3b',
 'PortChannel104': 'oid:0x6000000000a3c', 'Vlan1000': 'oid:0x6000000000a84'}
admin@dut:~$ sonic-db-cli COUNTERS_DB hgetall COUNTERS_RIF_TYPE_MAP
{'oid:0x6000000000a39': 'SAI_ROUTER_INTERFACE_TYPE_PORT', ... 'oid:0x6000000000a84': 'SAI_ROUTER_INTERFACE_TYPE_VLAN'}
admin@dut:~$ sonic-db-cli FLEX_COUNTER_DB hgetall FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER
{'POLL_INTERVAL': '1000', 'STATS_MODE': 'STATS_MODE_READ', 'RIF_PLUGIN_LIST': '0338...4920', 'FLEX_COUNTER_STATUS': 'enable'}
admin@dut:~$ sonic-db-cli COUNTERS_DB exists COUNTERS:oid:0x6000000000a39
0
admin@dut:~$ show interfaces counters rif
         IFACE    RX_OK    RX_BPS    RX_PPS    RX_ERR    TX_OK    TX_BPS    TX_PPS    TX_ERR
--------------  -------  --------  --------  --------  -------  --------  --------  --------
PortChannel101      N/A       N/A       N/A       N/A      N/A       N/A       N/A       N/A
...
      Vlan1000      N/A       N/A       N/A       N/A      N/A       N/A       N/A       N/A
syslog: NOTICE syncd#syncd: :- bulkAddObject: Rif Counter RIF_STAT_COUNTER does not have supported counters
```

## Testbed

| Topology | RIFs used | Notes |
| -------- | --------- | ----- |
| t0 | `Vlan1000` (VLAN), `PortChannel101..104` (port) | Main topology. Server-facing PTF ports are `Vlan1000` members |
| t1, t1-lag | Routed `Ethernet*` (port), `PortChannel*` (port) | Routed Ethernet RIF |
| t0 or t1 with sub-port interfaces (for example `t0-backend`, `t1-backend`), or a temporary sub-port | `Ethernet<x>.<vlan>` or `PortChannel<x>.<vlan>` (sub-port) | Sub-port RIF |
| KVM `vs` t0 and t1 | All of the above | Maps, flex counter, counter keys, CLI, and persistence cases. The `vs` SAI polls all 8 counters but they stay `0`, so only the traffic values are skipped (N12) |
| KVM VPP (`t0-vpp`, `t1-lag-vpp`, PR CI) | All of the above that the topology has | As `vs`, and also the traffic cases of sections 3 and 6: the VPP SAI counts RIF packets, octets, and error packets (N12). PTF sends in chunks, as `ip/test_ip_packet.py` does |
| Multi-ASIC (t2 linecard, multi-ASIC t1) | Per namespace | Section 9 |

PTF traffic is used for every counter case. No traffic generator is needed.

## Setup Configuration

No permanent configuration is needed. Cases that create a RIF use the scratch names below and remove them at teardown.

### Scratch objects

| Object | Value | Used by |
| ------ | ----- | ------- |
| VLAN RIF | `Vlan3901`, IP `192.168.239.1/24` and `fc00:3901::1/64`, one tagged member (a `Vlan1000` member port on t0, or a free port) | TC-2.1, TC-5.4 |
| Sub-port RIF | `<port>.3902`, IP `192.168.240.1/24`. The name must have at most 15 characters (`config subinterface add` refuses a longer one, `IFACE_NAME_MAX_LEN`, sonic-swss-common `common/interface.h` [L10](https://github.com/sonic-net/sonic-swss-common/blob/29ab589786574d7971b99138d6e2864bd7899ac7/common/interface.h#L10)): use a port below `Ethernet100` (for example `Ethernet4.3902`), or the short form `Eth<N>.3902` | TC-2.2, TC-3.5 |
| Second IP on an existing RIF | `Vlan1000` + `192.168.238.1/24` | TC-2.3 |

### Fixtures

- `rif_counters_supported` (module scope): runs TC-1.1 and skips the traffic cases with the reason `RIF statistics not supported by the platform SAI` when the gate fails. On `vs` ASIC types (`vs`, `nokia-vs`, `micas-vs`) the gate runs and checks the keys, but it skips the traffic value checks, as `ip/test_ip_packet.py` does, because the `vs` SAI returns `0` for every RIF counter (N12). On VPP the traffic value checks run (N12).
- `restore_rif_flex_counter` (function scope): saves `FLEX_COUNTER_TABLE|RIF` with `hgetall` and restores it at teardown, in each namespace under test on multi-ASIC (`sonic-db-cli -n <ns>`, `counterpoll rif -n <ns>`, N7). orchagent acts only on the fields present in an update, so deleting `POLL_INTERVAL` alone does not change the poll interval. The fixture first sets `POLL_INTERVAL` to the saved value (or `1000` when the field was absent) and `FLEX_COUNTER_STATUS` to the saved value, waits until `FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER` has both values, and then deletes the fields that were absent with `hdel` (N8). It then checks that the CONFIG_DB key equals the saved one.
- `intfstat_cache` (function scope): sets `SONIC_CLI_CACHE_DIR=/tmp/rif_tp_cache_<pid>` for every `intfstat`, `show interfaces counters rif`, and `sonic-clear rifcounters` command of the test, and deletes that directory at teardown. The snapshots of other users are never touched (N8). The fixture does not create the directory itself: `intfstat` creates it with umask 0 (`utilities_common/cli.py` [L947-L951](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L947-L951)), so both root and `admin` can write in it (TC-7.2).
- `loganalyzer`: no `ERR` from `orchagent` or `syncd`. The NOTICE of N1 is allowed.

### Test packet

- IPv4: Ether / IPv4 (TTL 64, DSCP 0) / UDP (sport 1234, dport 5000), frame length 512 bytes without FCS. IP total length 498.
- IPv6: Ether / IPv6 (hop limit 64) / UDP, frame length 512 bytes without FCS. IPv6 header plus payload 498.
- Destination MAC: the router MAC (`Vlan1000` MAC on t0). Source MAC: the PTF port MAC.
- N = 1000 packets, sent with `testutils.send(ptfadapter, port, pkt, count=N)`.

### Standard checks

- **Counter read:** `sonic-db-cli COUNTERS_DB hgetall COUNTERS:<oid>` gives the raw integers and is the reference. The CLI is compared with it in TC-3.7.
- **Sampler:** every read at a fixed period below 1 s (settle, TC-5.2, TC-5.5, TC-6.1 to TC-6.4) is done by one loop that runs on the DUT in a single `duthost.shell` call (for example `redis-cli -n 2` in a `bash` loop with `date +%s.%N`, writing one line per sample to a file under the test's private directory), and the file is fetched and parsed after the loop ends. One `duthost.shell` call through Ansible takes about 0.5 to 1.5 s, so it cannot sample at 0.1 s. `COUNTERS:<oid>` and `RATES:<oid>` are read in the same `MULTI`/`EXEC` block so that both come from the same poll.
- **Settle:** after the last packet, sample every 0.5 s until two samples one `POLL_INTERVAL` apart are equal, at most 10 s. A counter that is still growing after 10 s fails the test.
- **Background check:** before the traffic step, read the counters of the RIFs under test over an idle window of the same length as the traffic step. `extra = max(10, 2 * background)` packets. Routing protocol packets to the DUT (BGP, BFD) can be counted on a RIF by some platforms.
- **Packet check:** `N <= delta_packets <= N + extra`.
- **Byte check:** `N * 498 <= delta_bytes <= N * 520 + extra * 1518`. 498 is the L3 length; 520 is the frame with FCS and one VLAN tag. The test records `B = round((delta_bytes - background_bytes) / N)` as the platform convention (N9). For the same RIF type and direction, `B` must be the same in every case of the run.
- **Zero check:** `delta <= extra` for a counter that must not count the test traffic.

## Related DUT CLI Commands

| Command | Purpose |
| ------- | ------- |
| `show interfaces counters rif [IF] [-p N] [-j] [--verbose]` | Show the counters (all RIFs, or one in the detailed view) |
| `sonic-clear rifcounters [IF]` | Take a snapshot for the current user |
| `intfstat [-c] [-d] [-D] [-j] [-t TAG] [-i IF] [-p N]` | The script behind the two commands |
| `counterpoll rif enable \| disable` | Enable or disable the RIF flex counter group |
| `counterpoll rif interval <ms>` | Set the poll interval |
| `counterpoll show` | Show the groups (`RIF_STAT`) |
| `config rate smoothing-interval <1-1000> [all \| port \| rif \| flowcnt-trap]` | Set `RIF_SMOOTH_INTERVAL` and `RIF_ALPHA` in `RATES:RIF` (type `rif`; the default `all` also sets `RATES:PORT` and `RATES:TRAP`) |
| `sonic-db-cli COUNTERS_DB hgetall COUNTERS_RIF_NAME_MAP` | Name to OID |
| `sonic-db-cli COUNTERS_DB hgetall COUNTERS_RIF_TYPE_MAP` | OID to type |
| `sonic-db-cli COUNTERS_DB hgetall COUNTERS:<oid>` | The 8 counters |
| `sonic-db-cli COUNTERS_DB hgetall RATES:<oid>` / `RATES:<oid>:RIF` / `RATES:RIF` | Rates, plugin state, and EMA configuration |
| `sonic-db-cli FLEX_COUNTER_DB hgetall FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER` | Group state in syncd |
| `sonic-db-cli FLEX_COUNTER_DB hgetall FLEX_COUNTER_TABLE:RIF_STAT_COUNTER:<oid>` | Per-RIF counter list |
| `sonic-db-cli CONFIG_DB hgetall 'FLEX_COUNTER_TABLE\|RIF'` | Configured state |

## Test Cases

Each case states if it was run on a DUT. "Pre-validated" means that the listed steps were run on the DUT of N1 (read-only) and gave the stated result. Steps that change the DUT, clear counters, or need working RIF statistics were not run there.

Unless stated otherwise, the counter checks are the [standard checks](#standard-checks). The cases in sections 3, 4, and 6, and the steps of other sections that check counter values or rates, use the `rif_counters_supported` gate.

### 1. Capability and Database Schema

#### TC-1.1 Capability gate

**Pre-validated on 202511** (the "not supported" branch).

- **Steps:**
  1. Read `COUNTERS_RIF_NAME_MAP`. Take the OID of the first RIF.
  2. Wait up to 10 s (10 times the poll interval) for `COUNTERS:<oid>` to exist.
  3. If it does not exist, search the syslog files (`/var/log/syslog*`) for `RIF_STAT_COUNTER does not have supported counters`. syncd logs it only when a RIF is added, so after a long uptime the line can be rotated out. If it is not found, set a loganalyzer marker, create and remove the scratch `Vlan3901` RIF of TC-2.1, and search again after the marker for up to 10 s.
  4. If it exists, list which of the 8 `SAI_ROUTER_INTERFACE_STAT_*` fields are present.
- **Expected:**
  - Supported: after step 2 the key exists with all 8 fields, and every value is a non-negative integer. The gate passes.
  - Partly supported: some fields are absent. The gate passes, the test records the absent fields, and the checks of those fields are skipped (`N/A` in the CLI). When one of `IN_PACKETS`, `IN_OCTETS`, `OUT_PACKETS`, or `OUT_OCTETS` is absent, `rif_rates.lua` returns before it writes any rate (L40-L42), so the rate cases (section 6) are skipped too.
  - Not supported: the key does not exist after 10 s and step 3 finds the message. The gate skips the traffic cases with `RIF statistics not supported by the platform SAI`.
  - The key does not exist and the message is not found, also after the scratch RIF: the test fails (the group is enabled but nothing is polled).
  - `vs` ASIC types: the key exists after step 2 with all 8 fields, and every value is `0` (N12). The gate passes for the key checks and skips the traffic value checks (see [Fixtures](#fixtures)).
  - On the DUT: `exists COUNTERS:oid:0x6000000000a39` is `0` after 22 h of uptime, `RATES:<oid>` is empty, and the syslog has `NOTICE syncd#syncd: :- bulkAddObject: Rif Counter RIF_STAT_COUNTER does not have supported counters` at each RIF creation. Result: not supported.

#### TC-1.2 `COUNTERS_RIF_NAME_MAP` lists exactly the RIFs

**Pre-validated on 202511** (map content; the cross-check with CONFIG_DB and ASIC_DB was not run).

- **Steps:**
  1. Build the expected set: the interface names of the CONFIG_DB keys of `INTERFACE`, `PORTCHANNEL_INTERFACE`, `VLAN_INTERFACE`, and `VLAN_SUB_INTERFACE` (the part before `|`). On a VOQ chassis, add the remote system ports and system LAGs of the CHASSIS_APP_DB `SYSTEM_INTERFACE` table that are not on this ASIC (N11).
  2. Read `COUNTERS_RIF_NAME_MAP`.
  3. For each OID, read `ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:<oid>` in ASIC_DB.
- **Expected:**
  - The field set of the map equals the expected set. `Loopback*`, `eth0`, PortChannel members, and VLAN members without their own IP are not in the map.
  - Every value is a distinct OID, and every OID exists in ASIC_DB as a router interface.
  - On the DUT (t0): 5 fields, `PortChannel101` to `PortChannel104` and `Vlan1000`, with OIDs `oid:0x6000000000a39` to `oid:0x6000000000a3c` and `oid:0x6000000000a84`.

#### TC-1.3 `COUNTERS_RIF_TYPE_MAP` gives the right type

**Pre-validated on 202511** (t0 types).

- **Steps:** Read `COUNTERS_RIF_TYPE_MAP` and `SAI_ROUTER_INTERFACE_ATTR_TYPE` of each RIF in ASIC_DB.
- **Expected:**
  - The field set of the type map equals the value set of the name map.
  - Routed `Ethernet*` and `PortChannel*`: `SAI_ROUTER_INTERFACE_TYPE_PORT`. `Vlan*`: `SAI_ROUTER_INTERFACE_TYPE_VLAN`. Sub-ports: `SAI_ROUTER_INTERFACE_TYPE_SUB_PORT`. On VOQ, the remote system ports and system LAGs: `SAI_ROUTER_INTERFACE_TYPE_PORT` (N11). The value equals the ASIC_DB type.
  - On the DUT: the 4 PortChannels are `SAI_ROUTER_INTERFACE_TYPE_PORT` and `Vlan1000` is `SAI_ROUTER_INTERFACE_TYPE_VLAN`.

#### TC-1.4 Flex counter registration

**Pre-validated on 202511.**

- **Steps:**
  1. Read `FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER` in FLEX_COUNTER_DB.
  2. List the keys `FLEX_COUNTER_TABLE:RIF_STAT_COUNTER:*` and read one.
- **Expected:**
  - Step 1: `FLEX_COUNTER_STATUS` `enable`, `POLL_INTERVAL` `1000` (or the configured value), `STATS_MODE` `STATS_MODE_READ`, and a non-empty `RIF_PLUGIN_LIST` (the SHA of `rif_rates.lua`).
  - Step 2: one key per OID of the name map, and no other key. `RIF_COUNTER_ID_LIST` has exactly the 8 statistics of `intfsorch.cpp` L50-L60.
  - On the DUT: as expected, 5 keys, and `RIF_PLUGIN_LIST` `03380075809fb1143905cc18158a8bf46fa54920`.

#### TC-1.5 Rate configuration `RATES:RIF`

**Partly pre-validated on 202511** (step 1).

- **Steps:**
  1. Wait until the `swss` container has run for at least 180 s, then read `RATES:RIF` in COUNTERS_DB (up to 30 s more for the key).
  2. On supported platforms, with PTF sending 100 packets per second through `PortChannel101`: `hdel RATES:RIF RIF_ALPHA`, read `RATES:<oid>` for 5 polls, set `RIF_ALPHA` back to the saved value, and read `RATES:<oid>` for 5 polls.
- **Expected:**
  - Step 1: `RIF_SMOOTH_INTERVAL` `10` and `RIF_ALPHA` `0.18`. `0.18` is `2 / (10 + 1)` rounded to 2 digits. `enable_counters.py` writes them 180 s after swss starts when the uptime is less than 300 s, else after 60 s.
  - Step 2: without `RIF_ALPHA`, `RX_PPS` and the `*_last` fields of `RATES:<oid>` stop changing within 2 polls (the plugin returns before the RIF loop, `rif_rates.lua` L21-L24). After `RIF_ALPHA` is set back, they change again within 2 polls. The fixture restores `RIF_ALPHA` in a `finally` block, because `enable_counters.py` writes it only once after swss starts.
  - On the DUT: `{'RIF_SMOOTH_INTERVAL': '10', 'RIF_ALPHA': '0.18'}`.

#### TC-1.6 `config rate smoothing-interval`

**Not run on a DUT.** Not run on multi-ASIC (N7).

- **Steps:**
  1. Wait as in TC-1.5 step 1, so that `enable_counters.py` has already written its defaults and does not overwrite the new value later. Save `hgetall` of `RATES:RIF`, `RATES:PORT`, and `RATES:TRAP`.
  2. Run `config rate smoothing-interval 5 rif` and read the three hashes.
  3. On supported platforms: read the poll interval P of the group, wait until `RX_PPS` of the ingress RIF of TC-6.2 is at most the background rate, and let PTF send R = 100 packets per second for 10 s. The [sampler](#standard-checks) reads `COUNTERS:<oid>` and `RATES:<oid>` as in TC-6.2 step 3.
  4. Run `config rate smoothing-interval 0 rif` and `config rate smoothing-interval 1001 rif`, and read the three hashes.
  5. In a `finally` block, set each field of the saved `RATES:RIF` back with `sonic-db-cli COUNTERS_DB hset RATES:RIF <field> <value>`, and read `RATES:RIF`. The CLI is not used for the restore: for 10 it writes `0.18181818181818182`, not the `0.18` of `enable_counters.py`, and nothing else writes the value until the next swss start.
- **Expected:**
  - Step 2: exit code 0 and no output. `RIF_SMOOTH_INTERVAL` is `5`, and `RIF_ALPHA` is `0.3333333333333333` (compared as a float with 2/6 within 1e-9). `RATES:PORT` and `RATES:TRAP` are unchanged; the case always passes the type `rif`, because the default `all` also writes them.
  - Step 3: the exact update of TC-6.2 holds with the `RIF_ALPHA` of step 2 for 10 polls from the first poll with traffic. `rif_rates.lua` reads `RIF_ALPHA` in every run (L19-L24), so no restart is needed. In each of the first 4 full polls, the raw rate `(IN_PACKETS_k - IN_PACKETS_last_(k-1)) / P * 1000` minus `RX_PPS_(k-1)` is about `R * (2/3)^(k-1)`, at least 26 with R - 10 %, so an update with the old ALPHA 0.18 differs by at least 4 pps and fails the check.
  - Step 4: each command exits with code 2 and a usage error for `<interval>` (the wording depends on the click version). The three hashes are the same as after step 2.
  - Step 5: `RATES:RIF` equals the hash saved in step 1.

### 2. Map Lifecycle

#### TC-2.1 Add and remove a VLAN RIF

**Not run on a DUT.**

- **Steps:**
  1. Record the name map and the type map.
  2. `config vlan add 3901`, `config vlan member add 3901 <port>` (tagged), `config interface ip add Vlan3901 192.168.239.1/24`.
  3. Wait up to 10 s for `Vlan3901` in the name map (N10).
  4. `config interface ip remove Vlan3901 192.168.239.1/24`. Wait up to 10 s for the RIF to leave ASIC_DB.
  5. Wait up to 10 s until `COUNTERS:<oid>`, `RATES:<oid>`, and `RATES:<oid>:RIF` of the removed OID do not exist.
  6. Add the IP again (step 2), wait as in step 3, and read the counters of the new OID.
  7. Remove the IP, the member, and the VLAN.
- **Expected:**
  - After step 3: `Vlan3901` maps to a new OID; the type map has `<oid>`: `SAI_ROUTER_INTERFACE_TYPE_VLAN`; `FLEX_COUNTER_TABLE:RIF_STAT_COUNTER:<oid>` exists with the 8 statistics. The other fields of both maps have not changed. When supported, `COUNTERS:<oid>` exists within 3 s more, and `RATES:<oid>:RIF` has `INIT_DONE` `DONE` within 5 s.
  - After step 4: `Vlan3901` and `<oid>` are not in the maps, and the flex counter key is gone. The other fields have not changed.
  - Step 5: the three keys are deleted by syncd (N5). On a platform without RIF statistics they never existed; the step then only checks that they do not exist.
  - After step 6: the new OID is registered as after step 3, and `IN_PACKETS` and `OUT_PACKETS` are at most `extra` (the counters start from zero; they do not continue the old values).
  - No `ERR` log from `orchagent` or `syncd`.

#### TC-2.2 Add and remove a sub-port RIF

**Not run on a DUT.**

- **Steps:** On a port that is not a PortChannel member (t1) and whose sub-port name has at most 15 characters (see [Scratch objects](#scratch-objects)), `config subinterface add <port>.3902 3902` and `config interface ip add <port>.3902 192.168.240.1/24`. Wait up to 10 s for `<port>.3902` in the name map. Remove the IP and the sub-interface, and wait up to 10 s for the RIF to leave ASIC_DB.
- **Expected:** As TC-2.1, with the name `<port>.3902` and the type `SAI_ROUTER_INTERFACE_TYPE_SUB_PORT`. The parent port, if it is a routed RIF, keeps its OID.

#### TC-2.3 A second IP address does not create a new RIF

**Not run on a DUT.**

- **Steps:**
  1. Record the OID and the counters of `Vlan1000` (t0) or a routed port (t1).
  2. `config interface ip add Vlan1000 192.168.238.1/24`. Wait up to 10 s for `INTF_TABLE:Vlan1000:192.168.238.1/24` in APPL_DB and the route `192.168.238.0/24` in ASIC_DB.
  3. Add `fc00:3800::1/64` to the same interface. Wait in the same way for the IPv6 entry and route.
  4. Remove both addresses. Wait up to 10 s until both APPL_DB entries and both routes are gone.
- **Expected:**
  - The OID of the interface is the same after each step. The name map has no new field.
  - `IN_PACKETS` and `OUT_PACKETS` do not decrease.

### 3. Packet and Byte Counters

#### TC-3.1 PortChannel RIF to VLAN RIF, IPv4

**Not run on a DUT** (N1).

- **Topology:** t0.
- **Steps:**
  1. Pick a server IP in the `Vlan1000` subnet on a PTF port that is a `Vlan1000` member. Make the DUT resolve its neighbor (PTF sends a GARP, or `ping` from the DUT), as `ip/test_ip_packet.py` does.
  2. Run the background check on all RIFs.
  3. Read the counters of all RIFs.
  4. PTF sends N IPv4 [test packets](#test-packet) on one member port of `PortChannel101`, destination the server IP.
  5. Settle and read the counters again. Count the packets that PTF receives on the server port.
- **Expected:**
  - PTF receives exactly N packets with TTL 63 (a smaller number is a forwarding problem, and the counter checks are not evaluated).
  - `PortChannel101`: `IN_PACKETS` and `IN_OCTETS` pass the packet and byte checks. `IN_ERROR_PACKETS` passes the zero check.
  - `Vlan1000`: `OUT_PACKETS` and `OUT_OCTETS` pass the packet and byte checks. `OUT_ERROR_PACKETS` passes the zero check.
  - `PortChannel101` `OUT_*` and `Vlan1000` `IN_*` pass the zero check. All counters of `PortChannel102` to `PortChannel104` pass the zero check.
  - The recorded `B` of RX and TX is in [498, 520].

#### TC-3.2 VLAN RIF to PortChannel RIF, IPv4

**Not run on a DUT** (N1).

- **Topology:** t0.
- **Steps:**
  1. PTF sends N IPv4 test packets on a `Vlan1000` member port, source the server IP, destination the BGP peer address of `PortChannel102` (the neighbor end of its /31). The egress RIF is exactly `PortChannel102`.
  2. Repeat with destination an address in a prefix learned from all 4 T1 neighbors (ECMP), with 64 different UDP source ports.
- **Expected:**
  - Step 1: `Vlan1000` `IN_*` and `PortChannel102` `OUT_*` pass the packet and byte checks. PTF receives N packets on the member ports of `PortChannel102`. The other PortChannel RIFs pass the zero check.
  - Step 2: the sum of `OUT_PACKETS` over the 4 PortChannel RIFs is in `[N, N + 4 * extra]`. Each RIF counts at most its share plus `extra`, and the per-RIF value equals the PTF count on the member ports of that PortChannel within `extra`.

#### TC-3.3 Routed Ethernet RIF to routed Ethernet RIF

**Not run on a DUT.**

- **Topology:** t1 (routed `Ethernet*`), or t1-lag with one routed port.
- **Steps:** PTF sends N IPv4 test packets on routed port A, destination the peer address of routed port B.
- **Expected:** RIF A `IN_*` and RIF B `OUT_*` pass the packet and byte checks. The other counters of A and B and all counters of the other RIFs pass the zero check. `B` is the same value as for `PortChannel` RIFs on the same platform.

#### TC-3.4 IPv6

**Not run on a DUT.**

- **Steps:** Repeat TC-3.1, TC-3.2 step 1, and TC-3.3 with IPv6 test packets (hop limit 64), using the IPv6 addresses of the same interfaces and peers.
- **Expected:** The same as for IPv4. The recorded `B` equals the IPv4 value of the same RIF and direction.

#### TC-3.5 Sub-port RIF

**Not run on a DUT.**

- **Steps:** Create the scratch sub-port of TC-2.2 and make the PTF side reply to ARP for `192.168.240.2` on VLAN 3902. Send N packets tagged 3902 from PTF to the sub-port, destination a peer behind another RIF. Then send N packets from that RIF to `192.168.240.2`.
- **Expected:** The sub-port RIF counts `IN_*` in the first step and `OUT_*` in the second step (packet and byte checks; the frame carries the tag, so `B` can be 4 more than for an untagged RIF). The parent port RIF, if it exists, passes the zero check.

#### TC-3.6 Bridged traffic is not counted

**Not run on a DUT.**

- **Topology:** t0.
- **Steps:**
  1. PTF learns two hosts on two `Vlan1000` member ports (GARP from each).
  2. PTF sends N IPv4 test packets from host A to host B: destination MAC of host B (not the router MAC), destination IP of host B.
  3. PTF sends 100 ICMP echo requests at 10 per second to the `Vlan1000` IP of the DUT.
- **Expected:**
  - Step 2: PTF receives N packets on the port of host B. All counters of `Vlan1000` pass the zero check.
  - Step 3: the test records the `Vlan1000` `IN_PACKETS` delta (traffic to the CPU is platform dependent) and checks that it is at most `100 + extra`.

#### TC-3.7 The CLI shows the COUNTERS_DB values

**Partly pre-validated on 202511** (format with `N/A` only).

- **Steps:** After TC-3.1, read in this order: COUNTERS_DB, `show interfaces counters rif`, `intfstat -j`, `show interfaces counters rif PortChannel101`, COUNTERS_DB.
- **Expected:**
  - For each RIF and column, the CLI value without commas is between the two COUNTERS_DB reads: `RX_OK` = `IN_PACKETS`, `RX_ERR` = `IN_ERROR_PACKETS`, `TX_OK` = `OUT_PACKETS`, `TX_ERR` = `OUT_ERROR_PACKETS`.
  - The single-interface view of `PortChannel101` has 8 lines in this order: RX packets, bytes, error packets, error bytes, then TX the same; each equals its COUNTERS_DB field in the same way.
  - On the DUT, with no counters: every column is `N/A` in the table, in JSON, and in the single-interface view.

### 4. Error Counters

#### TC-4.1 Ingress L3 drops count in `RX_ERR`

**Not run on a DUT.**

- **Parametrize:** `drop` takes the L3 drop reasons of `tests/drop_packets` that the suite expects in `L3_COL_KEY` (`RX_ERR`) on the platform, for example destination IP `127.0.0.1`, source IP `127.0.0.1`, destination IP `0.0.0.0`, source IP `224.0.0.5`, and a wrong IPv4 header checksum. The packets are 512-byte frames to the router MAC, sent on a `PortChannel101` member (t0) or a routed port (t1).
- **Steps:** For each `drop`: background check, send N = 100 packets, settle, read the counters of the ingress RIF and of all egress RIFs.
- **Expected:**
  - PTF receives no copy on any port.
  - When the platform table of `drop_packets` says that the reason is counted in `RX_ERR`: `IN_ERROR_PACKETS` passes the packet check and `IN_ERROR_OCTETS` passes the byte check with N = 100.
  - When it says that the reason is counted elsewhere (for example the port `RX_DRP`): `IN_ERROR_PACKETS` passes the zero check, and the test records it.
  - `OUT_*` of all RIFs pass the zero check.
  - The test records whether `IN_PACKETS` also counted the dropped packets (N9). The value must be either within the zero check or within the packet check; anything in between fails.
  - `RX_ERR` in `show interfaces counters rif` equals `IN_ERROR_PACKETS` as in TC-3.7.

#### TC-4.2 Egress drops count in `TX_ERR`

**Not run on a DUT.**

- **Steps:**
  1. On t1, `config interface mtu <routed port B> 1500`.
  2. PTF sends N = 100 IPv4 packets of 2000 bytes with DF set on routed port A, destination the peer of B.
  3. Restore the MTU of B.
- **Expected:**
  - PTF receives no packet on B. The DUT may send ICMP "fragmentation needed" packets (CoPP rate-limited).
  - When the platform counts an egress MTU drop on the RIF: B `OUT_ERROR_PACKETS` passes the packet check with N = 100, and B `OUT_PACKETS` passes the zero check. Otherwise the test records where the drop was counted (Q8).
  - A `IN_PACKETS` passes the packet check (the packet was received and routed).
  - The exact `TX_ERR` for the loopback action drop is already checked by `tests/iface_loopback_action` and is not repeated here.

### 5. Counter Polling Control

All cases in this section use the `restore_rif_flex_counter` fixture.

#### TC-5.1 `counterpoll rif disable` and `enable`

**Not run on a DUT** (it changes the DUT). The traffic steps need the gate.

- **Steps:**
  1. Record `FLEX_COUNTER_TABLE|RIF`, both maps, and `COUNTERS:<oid>` and `RATES:<oid>` of `PortChannel101` (t0) or a routed port (t1).
  2. `counterpoll rif disable`. Wait up to 10 s for `FLEX_COUNTER_STATUS` `disable` in `FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER`.
  3. Read `COUNTERS:<oid>` and `RATES:<oid>`. PTF sends N packets through the RIF as in TC-3.1. Wait 3 s. Read both again.
  4. `counterpoll rif enable`. Wait up to 10 s for `FLEX_COUNTER_STATUS` `enable` in the group table, then settle and read `COUNTERS:<oid>`.
- **Expected:**
  - After step 2: CONFIG_DB `FLEX_COUNTER_STATUS` is `disable`, and `counterpoll show` prints `RIF_STAT` with status `disable` and the same interval as before. The maps and the `FLEX_COUNTER_TABLE:RIF_STAT_COUNTER:<oid>` keys have not changed (no RIF-specific action on disable: `flexcounterorch.cpp` L289-L292 acts only on `enable`).
  - Step 3: `COUNTERS:<oid>` and `RATES:<oid>` are equal in the two reads (no polling, so the plugin does not run either). `show interfaces counters rif` still prints the last polled values, not `N/A`.
  - After step 4: the `IN_PACKETS` delta from the read of step 3 to the read of step 4 passes the packet check (the ASIC counted the packets while they were not polled; the group uses `STATS_MODE_READ`, so nothing was lost).
  - No `ERR` log from `orchagent` or `syncd`.

#### TC-5.2 `counterpoll rif interval`

**Not run on a DUT** (it changes the DUT). Step 3 needs the gate.

- **Steps:**
  1. `counterpoll rif interval 5000`. Wait up to 10 s for `POLL_INTERVAL` `5000` in `FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER`.
  2. Run `counterpoll show`.
  3. PTF sends 100 packets per second through `PortChannel101` for 30 s. The [sampler](#standard-checks) reads `COUNTERS:<oid>` and `RATES:<oid>` of the RIF every 0.25 s and records the times when `SAI_ROUTER_INTERFACE_STAT_IN_PACKETS` changes.
  4. `counterpoll rif interval 1000` and repeat step 3 for 10 s.
- **Expected:**
  - Step 1: CONFIG_DB `POLL_INTERVAL` is `5000`.
  - Step 2: `RIF_STAT` with `5000` and the status that was set before the case.
  - Step 3: the gaps between value changes are 5 s +/- 0.5 s. For each pair of consecutive polls k-1 and k after the first full 5 s of traffic, the raw rate `(IN_PACKETS_k - IN_PACKETS_last_(k-1)) / 5000 * 1000` is 100 +/- 10, and `RX_PPS_k` follows the exact update of TC-6.2 with P = 5000 (the plugin divides by the configured interval, `FlexCounter.cpp` [L4826](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L4826)). `RX_PPS` itself is not compared with 100: after 6 updates the EMA is only `1 - 0.82^6` = 0.70 of the step.
  - Step 4: the gaps are 1 s +/- 0.5 s.

#### TC-5.3 Invalid poll interval is rejected

**Not run on a DUT.** Runs on KVM and on any DUT with the two integer values below (N3). The case is marked `xfail` until the CLI is fixed (N3, [sonic-utilities#5227](https://github.com/sonic-net/sonic-utilities/issues/5227)), so it checks only the exit code, the output, and CONFIG_DB. The `syncd`, restore, and polling checks are in TC-5.5, which has no mark, so that the `xfail` does not hide a failure there.

- **Steps:** For each value of `99` and `30001`: run `counterpoll rif interval <value>`, record the exit code and the output, read `FLEX_COUNTER_TABLE|RIF`, and restore it at once with the fixture. The values `abc`, `0`, and `-1` are not sent on a DUT (N3); the same check for them belongs in the sonic-utilities unit tests of `counterpoll` with the fix.
- **Expected (target):** the same as `counterpoll port interval`: exit code 2, a click usage error that names `POLL_INTERVAL` (the wording depends on the click version), and CONFIG_DB not changed.
- **Expected (current code):** exit code 0 and `POLL_INTERVAL` set to the value (N3).

#### TC-5.4 RIF created while the group is disabled

**Not run on a DUT.**

- **Steps:**
  1. `counterpoll rif disable` and wait as in TC-5.1 step 2.
  2. Create the scratch `Vlan3901` RIF of TC-2.1. Wait up to 10 s for it in the name map.
  3. Wait 5 s and check `COUNTERS:<oid>` of the new OID.
  4. `counterpoll rif enable`. Wait up to 10 s for the group status.
  5. Remove the scratch RIF.
- **Expected:**
  - Step 2: `Vlan3901` is in both maps and has a `FLEX_COUNTER_TABLE:RIF_STAT_COUNTER:<oid>` key. The 1 s map timer was started at the first `enable` and is not stopped by `disable` (`intfsorch.cpp` L80-L82, L1809-L1812), so registration does not depend on the current status.
  - Step 3: `COUNTERS:<oid>` does not exist (the group is not polled).
  - Step 4 (supported platforms): `COUNTERS:<oid>` exists within 3 s with the 8 fields.
  - Step 5: as TC-2.1 after step 4.

#### TC-5.5 `syncd` keeps polling after an out-of-range poll interval

**Not run on a DUT.** Runs on KVM and on any DUT, like TC-5.3. The traffic step needs the gate. This case has no `xfail` mark: its checks hold with the current code (the value is written and then restored) and after the fix of N3 (the value is rejected and the restore changes nothing).

- **Steps:** Record the PID of `syncd` (`docker exec syncd pgrep -x syncd`). For each value of `99` and `30001`: run `counterpoll rif interval <value>`, log the exit code and whether `POLL_INTERVAL` was written (not checked, see TC-5.3), and restore `FLEX_COUNTER_TABLE|RIF` at once with the fixture. On supported platforms, after the restore, read `COUNTERS:<oid>` of `PortChannel101`. Then PTF sends 100 packets per second through `PortChannel101` for 3 P + 1 s, as in TC-5.2 step 3, where P is the restored `POLL_INTERVAL`. During the traffic, the [sampler](#standard-checks) reads `COUNTERS:<oid>` every 0.25 s and records the time when `SAI_ROUTER_INTERFACE_STAT_IN_PACKETS` changes.
- **Expected:** after each restore, the group table has the old `POLL_INTERVAL` again, the `syncd` PID is the one recorded at the start (syncd did not restart), and on supported platforms `IN_PACKETS` of `PortChannel101` is higher than in the read after the restore within 3 polls (3 P) of the start of the traffic. The test traffic is needed: without it, only control packets can change the counter, and only some platforms count them on a RIF ([background check](#standard-checks)). syncd parses the value with `stoi` (sonic-sairedis `syncd/FlexCounter.cpp` [L4424-L4427](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L4424-L4427)); `99` and `30001` are valid integers for it.

### 6. Rates

All cases in this section use the `rif_counters_supported` gate, and the traffic runs from `PortChannel101` to `Vlan1000` (t0) or between two routed ports (t1). TC-6.1 sends no traffic and also runs on `vs` (N12). R is the PTF send rate, 100 packets per second, and B is the per-packet byte value recorded in section 3.

#### TC-6.1 Rate state of a new RIF

**Not run on a DUT** (N1).

- **Steps:** Create the scratch `Vlan3901` RIF of TC-2.1. From the time `Vlan3901` is in the name map, the [sampler](#standard-checks) reads `RATES:<oid>:RIF`, `RATES:<oid>`, and `COUNTERS:<oid>` every 0.25 s for 5 s.
- **Expected:**
  - The first value of `INIT_DONE` is `COUNTERS_LAST`, and it is `DONE` from the next poll on (`rif_rates.lua` L79, L82).
  - With `INIT_DONE` `COUNTERS_LAST`, `RATES:<oid>` has the 4 fields `SAI_ROUTER_INTERFACE_STAT_{IN,OUT}_{OCTETS,PACKETS}_last` and no rate field.
  - With `INIT_DONE` `DONE`, `RATES:<oid>` also has `RX_BPS`, `RX_PPS`, `TX_BPS`, and `TX_PPS`. With no traffic, each is at most the background rate.
  - Each `*_last` value equals the `COUNTERS:<oid>` field of the same name read in the same poll.

#### TC-6.2 EMA rise, decay, and the exact update

**Not run on a DUT** (N1).

- **Steps:**
  1. Read `RATES:RIF` and the poll interval P of the group.
  2. Wait until `RX_PPS` of the ingress RIF is at most the background rate.
  3. PTF sends R packets per second for 40 s. During the traffic, the [sampler](#standard-checks) reads `COUNTERS:<oid>` and `RATES:<oid>` every 0.1 s, and the test runs `show interfaces counters rif` every 5 s. A sample is used only when its `*_last` fields equal the `COUNTERS:<oid>` fields of the same sample (both were read after the same poll). For each poll k the test keeps the first such sample.
  4. Stop the traffic and read `RATES:<oid>` after each poll for 20 s.
- **Expected:**
  - Exact update: for two consecutive polls k-1 and k with `INIT_DONE` `DONE`, `RX_PPS_k = ALPHA * (IN_PACKETS_k - IN_PACKETS_last_(k-1)) / P * 1000 + (1 - ALPHA) * RX_PPS_(k-1)` within a relative error of 1e-6. The same for `RX_BPS` with `IN_OCTETS`, and for `TX_PPS` and `TX_BPS` of the egress RIF with the `OUT_*` counters. This is checked for at least 10 polls.
  - Rise: after 17 polls of traffic (the first poll can hold only part of a second of traffic), `RX_PPS` of the ingress RIF and `TX_PPS` of the egress RIF are at least 0.86 R (with ALPHA 0.18, `1 - 0.82^16` is 0.958, less the 10 % tolerance of the PTF send rate). After 30 s they are R +/- 10 %, and `RX_BPS` is `R * B` +/- 10 %.
  - The `RX_BPS` and `RX_PPS` columns of `show interfaces counters rif` are the `RATES:<oid>` values with 2 decimals. `RX_BPS` is shown in `B/s`, `KB/s` above 10000, or `MB/s` above 10000000 (`netstat.py` `format_brate`); `RX_PPS` is shown in `/s`.
  - Decay: 17 polls after the traffic stops, each rate is at most 0.05 R (or 0.05 R B for BPS) plus the background rate.
  - This case has no `xfail` mark. The early return of the plugin (N4) changes these rates, so it is checked separately in TC-6.4.

#### TC-6.3 `-p` period

**Not run on a DUT** (N1).

- **Steps:**
  1. Start `show interfaces counters rif -p 10` in the background.
  2. 2 s later, PTF sends N = 500 packets through the RIFs of TC-3.1 at R packets per second.
  3. When the command returns, stop the sampler of the expected result below.
  4. Repeat steps 1 to 3 with `show interfaces counters rif PortChannel101 -p 10` and with `-j`.
- **Expected:**
  - The first line is `The rates are calculated within 10 seconds period`.
  - `RX_OK` of the ingress RIF and `TX_OK` of the egress RIF pass the packet check with N = 500. The other RIFs pass the zero check.
  - The `RX_BPS`, `RX_PPS`, `TX_BPS`, and `TX_PPS` columns are `RATES:<oid>` values, not `500 * B / 10` and `500 / 10` as in the HLD (N2). The [sampler](#standard-checks) runs from second 8 of the command until 2 s after it returns; each column, parsed back from its unit and 2 decimals, equals one of the sampled `RATES:<oid>` values within 0.01 (or 0.01 KB/s or MB/s) of the unit shown. The test records both and passes on the current behavior.
  - The single-interface view of step 4 prints the 8 differences of the period. The `-j` output has the same values as the table.
  - A snapshot in the cache (TC-7.1) does not change the `-p` output (`-p` compares two reads and ignores the snapshot, `intfstat` L359-L367).

#### TC-6.4 Plugin early return

**Not run on a DUT** (N1). The case is marked `xfail` until the plugin is fixed (N4, Q11, [sonic-swss#5326](https://github.com/sonic-net/sonic-swss/issues/5326)). It is a separate case so that the `xfail` does not hide a failure of TC-6.2, and it runs after TC-6.2 and TC-6.3 so that its rate changes do not affect them.

- **Steps:**
  1. PTF sends R packets per second from `PortChannel101` to `Vlan1000` (t0) or between two routed ports (t1) during the whole case. Wait until `RX_PPS` of the ingress RIF and `TX_PPS` of the egress RIF are R +/- 10 % (up to 30 polls).
  2. For each other RIF X in turn (`PortChannel102` to `PortChannel104` on t0, the other routed ports on t1):
     1. `HDEL RATES:<oid of X> SAI_ROUTER_INTERFACE_STAT_IN_OCTETS_last`. The [sampler](#standard-checks) reads `RATES:<oid>` of the ingress and egress RIFs for 5 polls.
     2. Restore X with `DEL RATES:<oid of X>:RIF` (the plugin starts X again with `INIT_DONE` `COUNTERS_LAST`) and wait up to 5 s for `INIT_DONE` `DONE` of X. The restore runs in a `finally` block.
     3. Wait until both rates are R +/- 10 % again (up to 30 polls) before the next X.
  3. Stop the traffic.
- **Expected:**
  - Step 2.1 (target): the rates and `*_last` fields of the ingress and egress RIFs change in every poll whatever X is; only X stops. Current code: when X comes before them in the plugin key list, they stop changing too, for as long as the field is missing (N4).
  - Step 2.2: after each restore, both rates change again within 2 polls. With the current code, the first update after the restore divides the counts of all the stopped polls by one poll interval, so the rate goes above R. Step 2.3 brings the rates back to R +/- 10 % first, so each restore starts from about R and each peak is about `0.18 * 6R + 0.82 * R` = 1.9 R (with R = 100, ALPHA 0.18, and 5 stopped polls: 182, 198, and 197 after the 3 restores on t0 in a run of the `master` `rif_rates.lua` in redis 8.0.2 during the review, and the same in a model of its EMA; the first is lower because step 1 ends when the rates first reach R - 10 %, the others start near R + 10 %, where step 2.3 ends). The test records these values.
  - Step 2.3: both rates are R +/- 10 % again within 30 polls (10 or 11 polls from about 190 in the run above).

### 7. CLI and Snapshots

All cases in this section use the `intfstat_cache` fixture. Steps that check counter values use the gate; the format, error, and file steps run on every platform.

#### TC-7.1 `sonic-clear rifcounters` and `show interfaces counters rif`

**Not run on a DUT** (it writes a snapshot; the value steps need the gate).

- **Steps:**
  1. Read `COUNTERS:<oid>` of all RIFs. Run `sonic-clear rifcounters`.
  2. Run `show interfaces counters rif` and read `COUNTERS:<oid>` again.
  3. PTF sends N packets as in TC-3.1. Settle. Run `show interfaces counters rif`.
  4. `sonic-clear rifcounters PortChannel101`. PTF sends N packets as in TC-3.1 again. Settle. Run `show interfaces counters rif` and `show interfaces counters rif PortChannel101`.
- **Expected:**
  - Step 1: the output is `Cleared counters`, exit code 0, and `<cache>/intfstat/<uid>/intfstat` exists.
  - Step 2: the first line is `Last cached time was <time of step 1>`. Each `RX_OK`, `RX_ERR`, `TX_OK`, and `TX_ERR` is at most `extra`. No `COUNTERS:<oid>` field is smaller than in step 1 (the clear does not change COUNTERS_DB).
  - Step 3: `PortChannel101` `RX_OK` and `Vlan1000` `TX_OK` pass the packet check against the snapshot.
  - Step 4: `PortChannel101` `RX_OK` passes the packet check with N (its snapshot was replaced). `Vlan1000` `TX_OK` passes the packet check with 2 N (its snapshot from step 1 was kept, because `-i` merges one RIF into the file, `intfstat` L320-L325). The `Last cached time was` line shows the time of step 4, because the merge also replaces `time`, although the `Vlan1000` entry is from step 1. The test records this. The single-interface view prints 8 differences; RX packets and bytes pass the packet and byte checks with N.

#### TC-7.2 Snapshots are per user

**Not run on a DUT.**

- **Steps:**
  1. As `admin`: `sudo -u admin env SONIC_CLI_CACHE_DIR=<cache> sonic-clear rifcounters`.
  2. As root: `sudo env SONIC_CLI_CACHE_DIR=<cache> intfstat`.
  3. As root: `sudo env SONIC_CLI_CACHE_DIR=<cache> intfstat -c`, then as `admin`: `sudo -u admin env SONIC_CLI_CACHE_DIR=<cache> intfstat`.
- **Expected:**
  - Step 1: `<cache>/intfstat/<uid of admin>/intfstat` is created.
  - Step 2: no `Last cached time was` line; the absolute counters are shown (root has no snapshot).
  - Step 3: `<cache>/intfstat/0/intfstat` is created. The `admin` output still has the time of step 1.
  - `duthost` runs every command as root (`become=True`, `tests/common/devices/base.py` [L144](https://github.com/sonic-net/sonic-mgmt/blob/167ee4e6c29f74112787279c6d13cb45072d1ce5/tests/common/devices/base.py#L144)), so the `admin` steps need `sudo -u admin`; without it all 3 steps use the directory of uid 0, and step 2 shows the snapshot of step 1. `sudo` drops `SONIC_CLI_CACHE_DIR` unless it is passed with `env`, so every step passes it with `env` and the test never writes to `/tmp/cache/intfstat`.

#### TC-7.3 Tags, `-d`, and `-D`

**Not run on a DUT.**

- **Steps:**
  1. With an empty cache: `intfstat -t t1`.
  2. `intfstat -c -t t1`. List the cache.
  3. `intfstat -c` (untagged), then `intfstat -c -t t2`. List the cache and compare the untagged file before and after.
  4. Delete the directory of `t1` with `intfstat -d -t t1` and list the cache at once.
  5. `intfstat -D`. List the cache.
- **Expected:**
  - Step 1: `File '<cache>/intfstat/<uid>-t1/intfstat' does not exist` and `Did you run 'intfstat -c -t t1' to record the counters via tag t1?`.
  - Step 2: the file `<uid>-t1/intfstat` is created. The untagged file `<uid>/intfstat` is not created (`-t` merges into the untagged file only when it exists, `intfstat` L311-L319). Every `intfstat` run creates both the tagged and the untagged directory (`UserCache` creates its directory, `cli.py` L941-L954), so the checks are on the files, not on the directories.
  - Step 3: `<uid>-t2/intfstat` is created, and the untagged file is updated with the same time as the `t2` file.
  - Step 4: right after `-d`, the directory `<uid>-t1` does not exist (the next `intfstat -t t1` creates it again, empty). What `intfstat -t t1` prints then is checked in TC-7.7.
  - Step 5: `<cache>/intfstat` is removed, with the directories of all users. The fixture's private cache makes this safe (N8).

#### TC-7.4 Single interface, alias, and unknown names

**Partly pre-validated on 202511** (step 2 with `Ethernet0` and the `N/A` single-interface view).

- **Steps:**
  1. `show interfaces counters rif PortChannel101` (t0) or `show interfaces counters rif <routed port>` (t1).
  2. `show interfaces counters rif Ethernet0` on t0 (a `Vlan1000` member, not a RIF) and `show interfaces counters rif Vlan4094` (not configured).
  3. On t1: `SONIC_CLI_IFACE_MODE=alias show interfaces counters rif <alias of a routed port>`.
- **Expected:**
  - Step 1: the header is the name and a line of `-` of the same length, then `RX:` with 4 lines and `TX:` with 4 lines, as TC-3.7.
  - Step 2: `Interface <name> missing from COUNTERS_RIF_NAME_MAP! Make sure it exists` and exit code 2. On the DUT, `intfstat -i Ethernet0` printed this message.
  - Step 3: the same counters as step 1, but in alias mode `run_command` replaces the first word of every `intfstat` line that is a port name with its alias and strips the leading spaces (`utilities_common/cli.py` [L593-L626](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L593-L626), [L643-L663](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L643-L663)). So the header line is the alias, the `RX:` and `TX:` lines start at column 0, and each value is between the values of `show interfaces counters rif <port name>` run in default mode just before and just after it. The alias given on the command line is converted to the name before `intfstat` runs (`try_convert_interfacename_from_alias`, `show/interfaces/__init__.py` L1078).

#### TC-7.5 JSON output

**Pre-validated on 202511** (with `N/A` values).

- **Steps:** Run `show interfaces counters rif -j` and `intfstat -j`.
- **Expected:**
  - Valid JSON. The keys are exactly the names of `COUNTERS_RIF_NAME_MAP`. Each value has the 8 keys `RX_OK`, `RX_BPS`, `RX_PPS`, `RX_ERR`, `TX_OK`, `TX_BPS`, `TX_PPS`, and `TX_ERR` (`netstat.py` `table_as_json`), with the same strings as the table (numbers with commas).
  - On the DUT: 5 keys, and every value is `N/A`.

#### TC-7.6 Snapshot older than the counters

**Not run on a DUT.**

- **Steps:**
  1. Send N packets through the scratch `Vlan3901` RIF of TC-2.1, settle, and run `sonic-clear rifcounters`.
  2. Remove the IP address of `Vlan3901` and add it again (the RIF gets a new OID and counters that start from zero). Wait for the new OID in the name map.
  3. Run `show interfaces counters rif` and `show interfaces counters rif Vlan3901`.
- **Expected:** `Vlan3901` shows `0` for every OK and ERR counter, not a negative number (`ns_diff` returns `max(0, new - old)`, `netstat.py` L22). The other RIFs are not affected. The test records that the differences after a RIF re-creation are hidden until the next clear.

#### TC-7.7 A tag without a snapshot does not use the untagged snapshot

**Not run on a DUT.** The case is marked `xfail` until `intfstat` is fixed (Q9, [sonic-utilities#5226](https://github.com/sonic-net/sonic-utilities/issues/5226)). It is a separate case so that the `xfail` does not hide a failure of TC-7.3.

- **Steps:**
  1. With an empty cache: `intfstat -c` (untagged).
  2. `intfstat -t t3` (no snapshot was taken with tag `t3`).
- **Expected:**
  - Target, as `portstat -t TAG` (sonic-utilities `scripts/portstat` [L236-L252](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/portstat#L236-L252)): `File '<cache>/intfstat/<uid>-t3/intfstat' does not exist` and `Did you run 'intfstat -c -t t3' to record the counters via tag t3?`, as in TC-7.3 step 1.
  - Current code: `intfstat` uses the untagged file when the tagged file does not exist (`intfstat` [L335-L341](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat#L335-L341)) and prints `Last cached time was` with the time of step 1. The fallback came with [sonic-utilities #1732](https://github.com/sonic-net/sonic-utilities/pull/1732), which fixed `-i` after a global clear and does not mention tags; it is not intended for tags (Q9).

### 8. Persistence

The cases in this section back up the saved configuration with `save_backup_test_config()` and restore it with `restore_backup_test_config()` at teardown (`tests/common/gu_utils.py` [L635-L680](https://github.com/sonic-net/sonic-mgmt/blob/167ee4e6c29f74112787279c6d13cb45072d1ce5/tests/common/gu_utils.py#L635-L680)), which also copy the per-ASIC `/etc/sonic/config_db<N>.json` files on multi-ASIC, followed by `config reload`. On multi-ASIC, every `counterpoll rif` step runs with `-n <ns>` for each namespace (N7).

#### TC-8.1 `config reload`

**Not run on a DUT.**

- **Steps:**
  1. `counterpoll rif interval 2000`, `config save -y`, `config reload -y`.
  2. Wait for the critical processes and for all RIFs of CONFIG_DB in `COUNTERS_RIF_NAME_MAP` (up to 300 s).
  3. Wait up to 120 s for `RIF_ALPHA` in `RATES:RIF`.
  4. Run TC-1.2, TC-1.4, and on supported platforms TC-3.1.
  5. `counterpoll rif disable`, `config save -y`, `config reload -y`. Wait for the critical processes, for all RIFs of CONFIG_DB in ASIC_DB, and for `FLEX_COUNTER_STATUS` `disable` in the group table. Then wait 10 s (10 periods of the map timer) before step 6.
  6. Run `show interfaces counters rif` and read `COUNTERS_RIF_NAME_MAP`.
- **Expected:**
  - After step 2: CONFIG_DB and the group table have `POLL_INTERVAL` `2000`. `counterpoll show` prints `RIF_STAT 2000 enable`.
  - Step 3: `RATES:RIF` is written by `enable_counters.py` about 60 s after swss starts (180 s when the uptime is less than 300 s).
  - Step 4 passes. The OIDs can differ from the ones before the reload; the test reads them again.
  - Step 6: the group status is `disable`. The map is created only when the group is enabled (`flexcounterorch.cpp` L289-L292), so `COUNTERS_RIF_NAME_MAP` does not exist. `show interfaces counters rif` prints only the header line and the dashes, with exit code 0, and `show interfaces counters rif PortChannel101` prints `Interface PortChannel101 missing from COUNTERS_RIF_NAME_MAP! Make sure it exists` with exit code 2. The `No COUNTERS_RIF_NAME_MAP in the DB!` message is not printed, because `get_all` returns an empty map (see [Behaviors from the source](#behaviors-from-the-source)). Q1 covers the message.

#### TC-8.2 `swss` restart

**Not run on a DUT.**

- **Steps:**
  1. `counterpoll rif interval 2000`. Wait up to 10 s for `POLL_INTERVAL` `2000` in `FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER`. No `config save` is needed: the restart does not reload CONFIG_DB.
  2. `sudo systemctl restart swss`. Wait as in TC-8.1 steps 2 and 3.
  3. Read `FLEX_COUNTER_TABLE|RIF` in CONFIG_DB and `FLEX_COUNTER_GROUP_TABLE:RIF_STAT_COUNTER` in FLEX_COUNTER_DB. Run `counterpoll show` and TC-1.2 to TC-1.4.
- **Expected:** CONFIG_DB and the group table have `POLL_INTERVAL` `2000` and `FLEX_COUNTER_STATUS` `enable`, and `counterpoll show` prints `RIF_STAT 2000 enable`. The default interval is 1000 (`RIF_FLEX_STAT_COUNTER_POLL_MSECS`, sonic-swss `orchagent/intfsorch.h` [L21](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.h#L21)), so `2000` shows that orchagent applied the configured value after the restart. TC-1.2 to TC-1.4 pass as in TC-8.1 step 4, with `POLL_INTERVAL` `2000` in TC-1.4. The `restore_rif_flex_counter` fixture restores the interval.

#### TC-8.3 Cold, fast, and warm reboot

**Not run on a DUT.**

- **Steps:** This case is a check added before and after the reboots of the existing reboot tests (`tests/platform_tests/test_reboot.py`, `tests/platform_tests/test_advanced_reboot.py`): record `COUNTERS_RIF_NAME_MAP`, `COUNTERS_RIF_TYPE_MAP`, `FLEX_COUNTER_TABLE|RIF`, and the counters of all RIFs, reboot, then wait as in TC-8.1 steps 2 and 3.
- **Expected:**
  - Every reboot type: the same set of RIF names and types, and the same `FLEX_COUNTER_TABLE|RIF` values. TC-1.4 passes.
  - The existing reboot tests do not change or save the configuration, so this case checks only the default values (`FLEX_COUNTER_STATUS` `enable` from `init_cfg.json`, no `POLL_INTERVAL`, which gives 1000). It cannot find an error in applying a saved non-default value after a reboot; that is covered by TC-8.1 (saved `2000` after `config reload`) and TC-8.2 (`2000` after a swss restart).
  - Cold and fast reboot: on supported platforms the counters restart from small values (at most the traffic since boot).
  - Warm reboot: the name map has the same OIDs as before (the VIDs are kept). The test records whether the counters continued from the values before the reboot or restarted; the SAI decides this (Q10).

### 9. Multi-ASIC

#### TC-9.1 Per-namespace maps and polling

**Not run on a DUT.**

- **Topology:** a multi-ASIC DUT.
- **Steps:**
  1. For each namespace: `sonic-db-cli -n <ns> COUNTERS_DB hgetall COUNTERS_RIF_NAME_MAP` and the CONFIG_DB interface tables of that namespace.
  2. `counterpoll rif -n asic0 interval 5000`. Wait for the group table of `asic0`.
  3. Run `show interfaces counters rif` on the host and `sudo ip netns exec asic0 intfstat`.
  4. Restore the interval of `asic0`.
- **Expected:**
  - Step 1: each namespace map lists exactly the RIFs of that namespace (TC-1.2 per namespace; on VOQ with the remote entries of N11). No local RIF is in two namespaces; on VOQ the remote system ports and system LAGs (names with `|`) are excluded from this check, because each namespace has them (N11).
  - Step 2: `POLL_INTERVAL` is `5000` in `asic0` only; the other namespaces keep their value.
  - Step 3: the commands have no namespace option (N7). The test records which database each command reads; Q4 asks for a namespace option. The counter checks of the other sections read `sonic-db-cli -n <ns>`.

## Requirements Traceability

| ID | Requirement | Source | Test cases |
| -- | ----------- | ------ | ---------- |
| R1 | Every RIF (routed port, PortChannel, VLAN, sub-port) is in `COUNTERS_RIF_NAME_MAP` with its OID and in `COUNTERS_RIF_TYPE_MAP` with its type, and nothing else is. | HLD L47-L50; `intfsorch.cpp` L1760-L1787, L1831-L1871 | TC-1.2, TC-1.3, TC-9.1 |
| R2 | The RIF group polls the 8 SAI RIF statistics in `STATS_MODE_READ` with the `rif_rates.lua` plugin, at 1000 ms by default. | HLD L105; `intfsorch.cpp` L50-L60, L85-L102 | TC-1.4 |
| R3 | A platform without RIF statistics is detected; the suite skips the value checks. | `FlexCounter.cpp` L1140-L1161 | TC-1.1 |
| R4 | Creating or removing a RIF adds or removes its map fields and flex counter key, without changing the other RIFs; removal also deletes its `COUNTERS` and `RATES` keys. | `intfsorch.cpp` L1576-L1580, L1789-L1802; sonic-sairedis `FlexCounter.cpp` L5144-L5150 | TC-2.1, TC-2.2, TC-2.3, TC-5.4 |
| R5 | RX and TX packets and bytes count routed IPv4 and IPv6 traffic once on the ingress and once on the egress RIF, for each RIF type, and not bridged traffic. | HLD L47-L50 | TC-3.1 to TC-3.6 |
| R6 | RX and TX error counters count L3 drops on the RIF. | HLD L47-L50 | TC-4.1, TC-4.2 |
| R7 | `counterpoll rif enable`, `disable`, and `interval` control the polling and are shown by `counterpoll show`; invalid intervals are rejected. | `counterpoll/main.py` L274-L312, L899-L900 | TC-5.1 to TC-5.5 |
| R8 | The rates follow the EMA with `RIF_ALPHA` from `RATES:RIF`, which `config rate smoothing-interval` sets. | Rates HLD L72-L80; `rif_rates.lua`; `enable_counters.py` L6-L20; `config/main.py` L10904-L10928 | TC-1.5, TC-1.6, TC-6.1, TC-6.2, TC-6.4 |
| R9 | `-p N` shows the counter differences over N seconds. | HLD L56-L85 | TC-6.3 |
| R10 | `show interfaces counters rif` shows the COUNTERS_DB values, in a table, in JSON, and per interface; an unknown name gives a warning. | HLD L56-L85; `intfstat` L124-L251 | TC-3.7, TC-7.4, TC-7.5 |
| R11 | `sonic-clear rifcounters [IF]` takes a per-user snapshot; tags and deletion work as documented. | HLD L56-L85; `intfstat` L288-L358; `cli.py` L929-L966 | TC-7.1, TC-7.2, TC-7.3, TC-7.6, TC-7.7 |
| R12 | Configuration and function persist across `config reload`, `swss` restart, and cold, fast, and warm reboot. | `FLEX_COUNTER_TABLE` in CONFIG_DB | TC-8.1, TC-8.2, TC-8.3 |

## Topology Applicability Matrix

| Test case | t0 | t1 / t1-lag | t0-backend / t1-backend | Multi-ASIC | KVM `vs` | KVM VPP |
| --------- | -- | ----------- | ----------------------- | ---------- | -------- | ------- |
| TC-1.1 to TC-1.4 | Y | Y | Y | Y (per namespace) | Y (counter values `0`, N12) | Y |
| TC-1.5 | Y | Y | Y | Y | Y (step 1 only; step 2 needs traffic) | Y |
| TC-1.6 | Y | Y | Y | N (the CLI writes only the host COUNTERS_DB, N7) | Y (no traffic step) | Y |
| TC-2.1, TC-2.3 | Y | Y | Y | Y | Y | Y |
| TC-2.2 | N | Y | Y | Y | Y | Y |
| TC-3.1, TC-3.2, TC-3.6 | Y | N | Y (with a VLAN RIF) | Y | N | Y (t0-vpp) |
| TC-3.3 | N | Y | Y (t1-backend) | Y | N | Y (t1-lag-vpp) |
| TC-3.4 | Y | Y | Y | Y | N | Y |
| TC-3.5 | N | Y | Y | Y | N | Y |
| TC-3.7 | Y | Y | Y | Y | Y (values `0`) | Y |
| TC-4.1, TC-4.2 | Y (4.1) | Y | Y | Y | N | N (not checked which drops VPP counts) |
| TC-5.1, TC-5.2 | Y | Y | Y | Y | Y (no traffic steps) | Y |
| TC-5.3 | Y | Y | Y | Y | Y | Y |
| TC-5.4 | Y | Y | Y | Y | Y (step 4: 8 fields, values `0`) | Y |
| TC-5.5 | Y | Y | Y | Y | Y (no traffic step) | Y |
| TC-6.1 | Y | Y | Y | Y | Y (rates `0`) | Y |
| TC-6.2 to TC-6.4 | Y | Y | Y | Y | N | Y |
| TC-7.1 to TC-7.7 | Y | Y | Y | Y (host only, N7) | Y (no value checks) | Y |
| TC-8.1, TC-8.2 | Y | Y | Y | Y | Y | Y |
| TC-8.3 | Y | Y | Y | Y (no warm reboot) | N | N |
| TC-9.1 | N | N | N | Y | N | N |

On every topology, the value checks of a case run only when TC-1.1 passes. On KVM VPP the error octet checks are skipped, and a RIF without a VPP interface is recorded and its value checks are skipped (N12). PR CI runs the `t0-vpp` and `t1-lag-vpp` KVM jobs. Dual ToR is out of scope.

## Pre-validation Summary

The DUT of N1 (Broadcom, `Juniper-QFX5241-64-OD`, SONiC `202511I20261217004920`, t0, read-only commands, 12/18/2026) does not support RIF statistics. So only the schema, registration, and CLI-format parts could be run. No counter value, rate, error count, or persistence behavior of this plan has been validated on hardware.

| Test case | Run on the DUT | Result |
| --------- | -------------- | ------ |
| TC-1.1 | Yes ("not supported" branch) | `COUNTERS:<oid>` absent for all 5 RIFs after 22 h; syncd NOTICE found. Gate result: not supported |
| TC-1.2 | Map content only | 5 RIFs as expected; CONFIG_DB and ASIC_DB cross-check not run |
| TC-1.3 | Yes | 4 `..._TYPE_PORT`, 1 `..._TYPE_VLAN` |
| TC-1.4 | Yes | As expected |
| TC-1.5 | Step 1 only | `RIF_SMOOTH_INTERVAL` `10`, `RIF_ALPHA` `0.18` |
| TC-3.7 | Format only | All columns `N/A` in the table, JSON, and single-interface view |
| TC-7.4 | Step 2 with `intfstat -i Ethernet0` (not through `show`), step 1 format | Message as expected; exit code not recorded |
| TC-7.5 | Yes, `N/A` values | 5 keys, 8 columns each |
| All other cases | No | They change the DUT or need RIF statistics |

The source behaviors in the [table above](#behaviors-from-the-source) were read at the listed commits and re-checked on 12/19/2026: sonic-swss and sonic-utilities master are still at the pinned commits, and sonic-sairedis master `4e4db1ff` has the same `syncd/FlexCounter.cpp` as `dde9cf92`. `rif_rates.lua`, `counterpoll/main.py` (RIF commands), and `removeRifFromFlexCounter` are the same on the `202511` branches of sonic-swss and sonic-utilities, and the syncd RIF key cleanup is also on the `202511` branch of sonic-sairedis. `intfstat` on `202511` differs from master only in the database connection (TCP instead of `cli_uses_unix_socket()`). The `config rate smoothing-interval` row was read on 12/30/2026: the function is the same at sonic-utilities `52f86e86` (the submodule commit of sonic-buildimage master `a0a238cc`), and on `202511` it differs only in the database connection (`SonicV2Connector()` over TCP).

## Automation Notes

- **Location:** A new module `tests/rif_counters/test_rif_counters.py` with a `conftest.py` for the fixtures of [Setup Configuration](#fixtures). Topology marks `t0`, `t1`, and `any` for the schema and CLI cases.
- **Capability gate:** `rif_counters_supported` checks `COUNTERS:<oid>` of the first RIF with `wait_until(10, 1, 0, ...)`, on every platform. On `vs` ASIC types it then skips only the traffic value checks (the counters stay `0`, N12). Otherwise, if the key is absent, it searches the syslog (`sudo zgrep -h "RIF_STAT_COUNTER does not have supported counters" /var/log/syslog*`); if the line was rotated out, it adds and removes the scratch `Vlan3901` RIF after a loganalyzer marker and searches again (TC-1.1 step 3). It skips with the platform, HwSKU, and SONiC version in the reason. The absent fields of a partly supported SAI are stored in the fixture so that each check can skip them. The gate replaces the ad hoc `N/A` skips in each test; `ip/test_ip_packet.py` and `drop_packets` could use it later.
- **Poll state restore:** `restore_rif_flex_counter` saves `FLEX_COUNTER_TABLE|RIF`. orchagent acts only on the fields present in a SET (`flexcounterorch.cpp` L201-L222), so deleting `POLL_INTERVAL` does not change the group table. The teardown therefore first sets `POLL_INTERVAL` to the saved value, or to `1000` when it was absent, waits for the group table, and then deletes the field when it was absent. It restores `FLEX_COUNTER_STATUS` the same way. `ConterpollHelper.restore_counterpoll_status` (`tests/common/helpers/counterpoll_helper.py`) restores only the status, and the module-level config check in `tests/conftest.py` compares only `FLEX_COUNTER_STATUS` of `FLEX_COUNTER_TABLE`, so neither would catch a left-over interval.
- **Waits:** Every wait checks an explicit state with `wait_until`: the map field, the flex counter key, the group table field, `INIT_DONE`, the critical processes, or the counter settle rule. No fixed sleep is used as a check, except the windows that are part of a measurement (the 3 s of TC-5.1 step 3, the `-p` period). Reads at a period below 1 s use the on-DUT [sampler](#standard-checks), never a loop of `duthost.shell` calls.
- **Traffic:** `ptfadapter` with `testutils.send` for bursts and a paced loop for the rate cases. On KVM VPP the bursts are sent in chunks, as `TestIPPacket.send_packets` in `tests/ip/test_ip_packet.py` does. Forwarding is verified with `testutils.count_matched_packets_all_ports` on the expected egress ports before the counters are evaluated. The router MAC, the PTF port indexes, and the PortChannel members come from `config_facts`, `minigraph_facts`, and `tbinfo`, as in `tests/ip/test_ip_packet.py`.
- **Tolerances:** The packet, byte, zero, and settle rules of [Standard checks](#standard-checks) are in one helper. Rate checks use +/- 10 % of the PTF send rate. The recorded `B` values and the background values are written to the test log for each platform.
- **Drop reasons:** TC-4.1 reads the reason list and the expected counter column from `tests/drop_packets` (`L3_COL_KEY` in `drop_packets.py`) instead of keeping its own platform table.
- **CLI cache:** Every CLI command is run with `SONIC_CLI_CACHE_DIR=<private dir>` (with `sudo env` for root, and `sudo -u admin env` for the `admin` steps of TC-7.2, because `duthost` runs every command as root), so the snapshots of other users and other suites are not touched.
- **Scratch RIFs:** Created and removed with `config` commands in a fixture with a `finally` block; the teardown waits until the RIF is gone from ASIC_DB and the maps.
- **Persistence cases:** TC-8.1 and TC-8.2 back up the saved configuration with `save_backup_test_config()` and restore it with `restore_backup_test_config()` (`tests/common/gu_utils.py`), which also handle the per-ASIC `config_db<N>.json` files on multi-ASIC. TC-8.3 is added as a check to the existing reboot tests instead of rebooting in the new module.
- **Known issues:** TC-5.3 (N3, [sonic-utilities#5227](https://github.com/sonic-net/sonic-utilities/issues/5227)), TC-6.4 (N4, [sonic-swss#5326](https://github.com/sonic-net/sonic-swss/issues/5326)), and TC-7.7 (Q9, [sonic-utilities#5226](https://github.com/sonic-net/sonic-utilities/issues/5226)) use an `xfail` mark through `conditional_mark`, each tied to the issue of its gap. Each of them is a separate case, so that the `xfail` does not hide the other checks. N2 is recorded in the log and does not fail the test until Q7 is answered.
- **Loganalyzer:** Enabled for every case. The NOTICE of N1 is not an error and needs no ignore rule. TC-8.x add the usual reload and restart ignore rules.

## Open Questions for Reviewers

1. **Q1 Unsupported platform (N1, resolved):** `counterpoll show` prints `RIF_STAT enable` and the CLI prints `N/A` when the SAI supports no RIF statistic; the only trace is a NOTICE. After `counterpoll rif disable` and a reload, the CLI prints an empty table: the `No COUNTERS_RIF_NAME_MAP in the DB!` check in `intfstat` tests for `None` and is not reached with swsscommon. Should `counterpoll show` or `intfstat` say "not supported" or "disabled"? The same symptom was reported for Tomahawk and Trident2 in [sonic-buildimage #6877](https://github.com/sonic-net/sonic-buildimage/issues/6877). If yes, TC-1.1, TC-3.7, and TC-8.1 will check the new output. **Answered:** yes, and the analysis is correct for a DUT: with the real swsscommon and an empty COUNTERS_DB, `intfstat` prints only the header (exit code 0), and `-i PortChannel101` gives the "missing" message (exit code 2). The mock DB of the sonic-utilities unit tests returns `None` here, so a unit test shows `No COUNTERS_RIF_NAME_MAP in the DB!`. A fix needs a unit test with an empty map. Until a fix is merged, TC-1.1, TC-3.7, and TC-8.1 check the current output.
2. **Q2 KVM (resolved):** Does the VS SAI return RIF statistics that change with traffic? **Answered:** the `vs` SAI polls all 8 counters, but they stay `0`; the VPP SAI counts RIF packets, octets, and error packets (N12). The key checks run on `vs`, and the traffic cases of sections 3 and 6 also run on KVM VPP (see the [matrix](#topology-applicability-matrix)).
3. **Q3 Stale keys (N5, resolved):** [sonic-swss #2193](https://github.com/sonic-net/sonic-swss/issues/2193) (stale `COUNTERS:<oid>` after a RIF is removed) is still open, but it was fixed by [sonic-swss #2199](https://github.com/sonic-net/sonic-swss/pull/2199) and the cleanup was moved to syncd by [sonic-swss #2488](https://github.com/sonic-net/sonic-swss/pull/2488). Can it be closed? TC-2.1 step 5 checks the deletion. **Answered (resolved):** yes. On master syncd deletes the three keys (sonic-sairedis `syncd/FlexCounter.cpp` [L4373-L4390](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L4373-L4390), [L5144-L5150](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp#L5144-L5150)).
4. **Q4 Multi-ASIC CLI (N7):** Should `intfstat`, `show interfaces counters rif`, `sonic-clear rifcounters`, and `config rate smoothing-interval` get a `-n` option like `counterpoll rif`?
5. **Q5 VRF:** Is one check with a RIF in a non-default VRF wanted in section 3?
6. **Q6 Telemetry:** The HLD describes a telemetry path for RIF counters. Is it covered by the gNMI suites, or should this plan add a case?
7. **Q7 HLD:** Should the HLDs be updated for the names of N6 (`intfstat`, `sonic-clear rifcounters`, and `config rate smoothing-interval <interval> [all|port|rif|flowcnt-trap]`, which writes `RATES:RIF` in COUNTERS_DB), for `counterpoll rif_rates` (not implemented), and for the `-p` behavior of N2?
8. **Q8 Egress drops:** On which platforms is an egress MTU drop counted in `SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS`? TC-4.2 records the result until this is known.
9. **Q9 Tag fallback (resolved):** `intfstat -t TAG` uses the untagged snapshot when the tagged one does not exist. Is this intended, or should it print the "does not exist" message? **Answered:** it is not intended. `portstat -t TAG` has no fallback and prints the message (sonic-utilities `scripts/portstat` [L236-L252](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/portstat#L236-L252)). The `intfstat` fallback came with [sonic-utilities #1732](https://github.com/sonic-net/sonic-utilities/pull/1732), which fixed `-i` after a global clear and does not mention tags. TC-7.7 expects the message and is marked `xfail` until `intfstat` is fixed.
10. **Q10 Warm reboot:** Should RIF counters continue across a warm reboot? TC-8.3 records the result.
11. **Q11 Plugin early return (N4, resolved):** Should `rif_rates.lua` skip only the RIF without counters (as a `goto continue` or an `if` around the body) instead of returning, as `port_rates.lua` does? The check was added by [sonic-swss #3218](https://github.com/sonic-net/sonic-swss/pull/3218). **Answered (resolved):** yes. `port_rates.lua` puts the body for one port in `compute_rate(port)`, so its `return` skips only that port (sonic-swss `orchagent/port_rates.lua` [L278-L360](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port_rates.lua#L278-L360)). The same change in `rif_rates.lua` fixes N4, and TC-6.4 then passes.

## References

- [RIF counters HLD](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rif-counters/RIF_counters.md)
- [Rates and utilization HLD](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/rates-and-utilization/Rates_and_utilization_HLD.md)
- sonic-swss: [intfsorch.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/intfsorch.cpp), [rif_rates.lua](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/rif_rates.lua), [flexcounterorch.cpp](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/flexcounterorch.cpp)
- sonic-sairedis: [syncd/FlexCounter.cpp](https://github.com/sonic-net/sonic-sairedis/blob/dde9cf925de0bd6d864d1321c91c08e54560606d/syncd/FlexCounter.cpp)
- sonic-utilities: [scripts/intfstat](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/intfstat), [counterpoll/main.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/counterpoll/main.py), [show/interfaces/\_\_init\_\_.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/interfaces/__init__.py), [clear/main.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/clear/main.py), [utilities_common/netstat.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/netstat.py), [utilities_common/cli.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py)
- sonic-buildimage: [dockers/docker-orchagent/enable_counters.py](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/dockers/docker-orchagent/enable_counters.py)
- sonic-mgmt: [tests/ip/test_ip_packet.py](https://github.com/sonic-net/sonic-mgmt/blob/master/tests/ip/test_ip_packet.py), [tests/drop_packets](https://github.com/sonic-net/sonic-mgmt/tree/master/tests/drop_packets), [tests/snmp/test_snmp_interfaces.py](https://github.com/sonic-net/sonic-mgmt/blob/master/tests/snmp/test_snmp_interfaces.py), [tests/iface_loopback_action](https://github.com/sonic-net/sonic-mgmt/tree/master/tests/iface_loopback_action), [tests/common/helpers/counterpoll_helper.py](https://github.com/sonic-net/sonic-mgmt/blob/master/tests/common/helpers/counterpoll_helper.py)
- [sonic-mgmt PR #1639: RIF counters test plan draft (closed)](https://github.com/sonic-net/sonic-mgmt/pull/1639)
- [sonic-swss issue #2193: Stale counter DB table exists after a RIF is deleted](https://github.com/sonic-net/sonic-swss/issues/2193)
- [sonic-swss PR #2199: Stale rif counter db removal (merged)](https://github.com/sonic-net/sonic-swss/pull/2199)
- [sonic-swss PR #2488: Fixing race condition for rif counters (cleanup moved to syncd, merged)](https://github.com/sonic-net/sonic-swss/pull/2488)
- [sonic-swss PR #3218: fix error in rif_rates.lua](https://github.com/sonic-net/sonic-swss/pull/3218)
- [sonic-buildimage issue #6877: L3 RIF counters show](https://github.com/sonic-net/sonic-buildimage/issues/6877)
- SAI: [sairouterinterface.h](https://github.com/opencomputeproject/SAI/blob/master/inc/sairouterinterface.h) (`sai_router_interface_stat_t`)
