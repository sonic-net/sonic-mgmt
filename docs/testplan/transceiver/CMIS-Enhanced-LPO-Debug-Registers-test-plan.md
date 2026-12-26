# CMIS Enhanced LPO Debug Registers Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/26/2026 | Khozema Miyaji | Initial version of test plan |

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
- [Topology and Platform Applicability](#topology-and-platform-applicability)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| LPO | Linear Pluggable Optics: an optical module without a DSP. The host SerDes drives the optics directly |
| Enhanced LPO module | A CMIS module that has the Arista debug pages C1h and C2h. In the code this is any module whose vendor part number is in `ARISTA_ENHANCED_LPO_PN_LIST`, which today is only `LPO-800G-2DR4` (N1) |
| LPO API | `CmisEnhancedLpoApi` in sonic-platform-common. It extends `CmisApi` and adds the LPO keys to the four CMIS getters |
| LPO port | A logical port whose module is an Enhanced LPO module. The checks use the first subport of the breakout group unless stated |
| First subport | The first logical port of a physical port (`lport_to_first_subport_mapping`). xcvrd writes DOM and flag rows only for it |
| VMA | Voltage Modulation Amplitude of the electrical host input on a Tx lane, in mV |
| OMA | Optical Modulation Amplitude of the optical input on an Rx lane. The code publishes it in mW (N5) |
| OER | Outer Extinction Ratio, in dB |
| C1h, C2h | CMIS pages 0xC1 and 0xC2, bank 0. C1h holds the capability byte, the polarity, the accuracy values, the OER and the thresholds. C2h holds the per-lane values, flags and masks |
| Capability byte | C1h:128. Bit 2 (0x04) advertises OER, bit 3 (0x08) VMA, bit 4 (0x10) OMA |
| COR | Clear on read. The C2h flag bytes 141-144 and 157-160 are latched and clear when read (N13) |
| I | The DOM polling interval of xcvrd in seconds: the `--dom_update_interval` value in the pmon supervisord `command=` line, or 60 when the option is not there |
| M | `max_update_time_sec` from the DOM attributes of the port in the transceiver inventory, or 0 when it is not set |
| Metadata tables | `TRANSCEIVER_DOM_FLAG_CHANGE_COUNT`, `TRANSCEIVER_DOM_FLAG_SET_TIME` and `TRANSCEIVER_DOM_FLAG_CLEAR_TIME` in STATE_DB, one row per first subport |
| Peer | The far end of the link of a DUT port, from `resolve_remote_peer`. On a self-loopback testbed the peer is another port of the same DUT |
| Bracketing reads | Two EEPROM reads, R0 just before and R1 just after one xcvrd DOM poll, so the value that xcvrd read is between them |

## Introduction

### Objective

An LPO module has no DSP, so a bad link is hard to debug: the host SerDes drives the optics, and the standard CMIS monitors do not show the electrical input swing or the optical modulation per lane. The Arista Enhanced LPO module adds debug registers on pages C1h and C2h for that. The HLD extends the CMIS API in sonic-platform-common to read these registers, and xcvrd publishes the values to STATE_DB.

This test plan validates that:

1. the LPO API is used for the Enhanced LPO module and not for other CMIS modules;
2. `TRANSCEIVER_INFO` has the five LPO keys on every subport, with the exact decoded values of C1h, and the CLI shows them;
3. `TRANSCEIVER_DOM_SENSOR` has the 16 per-lane VMA and OMA values on the first subport, decoded with the right offset, scale and byte order, and refreshed every I seconds;
4. `TRANSCEIVER_DOM_THRESHOLD` has the eight LPO thresholds on every subport, with the exact decoded values;
5. `TRANSCEIVER_DOM_FLAG` and the metadata tables have the 64 per-lane LPO flags, which follow a real alarm (loss of light) and are refreshed after a link change, and the tests never read the clear-on-read flag bytes themselves;
6. each optional key follows its capability bit in C1h:128;
7. the LPO keys come back correctly after a module reset, a DOM polling toggle, an xcvrd or pmon restart, `config reload`, and cold, warm and fast reboot;
8. multi-ASIC systems publish the keys in the right namespace, and images without the feature (202511, 202605) treat the module as plain CMIS;
9. the LPO code paths log no error, and the platform API returns the same values as STATE_DB.

## Feature Overview

### Data model

STATE_DB, in the namespace of the port on multi-ASIC systems (key names from `arista_lpo_consts.py`; the HLD names differ in places, N9):

```text
TRANSCEIVER_INFO|<every subport>                    SfpStateUpdateTask, at start and on insertion
    LPOTxPolarityInverted                     str(int)    C1h:133, one bit per lane, always read
    LPORxPolarityInverted                     str(int)    C1h:134, one bit per lane, always read
    LPOTxHostInputVMAMonAccuracySupported     str(float)  mV, (C1h:135 & 0x0F) x 5, or N/A when bit 3 of C1h:128 is 0
    LPORxInputOMAMonAccuracySupported         str(float)  dB, (C1h:140 & 0x0F) x 0.2, or N/A when bit 4 is 0
    LPOTxOuterExtinctionRatioMax              str(float)  dB, C1h:129 x 0.1, or N/A when bit 2 is 0

TRANSCEIVER_DOM_THRESHOLD|<every subport>           SfpStateUpdateTask
    LPOTxHostInputVMA{HighAlarm,LowAlarm,HighWarning,LowWarning}Threshold   mV, C1h:136..139 x 5
    LPORxInputOMA{HighAlarm,LowAlarm,HighWarning,LowWarning}Threshold       mW, C1h:141/143/145/147, U16 big endian x 0.0001
    last_update_time

TRANSCEIVER_DOM_SENSOR|<first subport>              DomInfoUpdateTask, every I seconds
    LPOHostInputVMATx1 .. LPOHostInputVMATx8  mV, C2h:145..152 x 5
    LPOInputOMARx1 .. LPOInputOMARx8          mW, C2h:161,163,..,175, U16 big endian x 0.0001
    last_update_time

TRANSCEIVER_DOM_FLAG|<first subport>                DomInfoUpdateTask, every I seconds and 1 s after a link change
    LPOTxHostInputVMA{HighAlarm,LowAlarm,HighWarning,LowWarning}Flag1..8    True/False/N/A, C2h:141..144 bit (lane-1), COR
    LPORxInputOMA{HighAlarm,LowAlarm,HighWarning,LowWarning}Flag1..8        True/False/N/A, C2h:157..160 bit (lane-1), COR
    last_update_time
TRANSCEIVER_DOM_FLAG_CHANGE_COUNT|<first subport>   the same 64 keys, '0' at the first post
TRANSCEIVER_DOM_FLAG_SET_TIME|<first subport>       the same 64 keys, 'never' at the first post
TRANSCEIVER_DOM_FLAG_CLEAR_TIME|<first subport>     the same 64 keys, 'never' at the first post

Not published: C2h:153..156 and C2h:177..180 (masks), 01h:195..196 (advertisement)
```

All values are strings. `last_update_time` and the set and clear times use the format `%a %b %d %H:%M:%S %Y` in UTC.

### Data path

```text
 module EEPROM, bank 0                 sonic-platform-common                  xcvrd in pmon                         STATE_DB
 +----------------------+   read    +---------------------------+   +-----------------------------------+
 | C1h 128..148         |---------->| CmisEnhancedLpoApi        |-->| SfpStateUpdateTask                |--> TRANSCEIVER_INFO (5 keys)
 | cap, OER, polarity,  |           |  get_transceiver_info     |   |  post_port_info_to_db             |--> TRANSCEIVER_DOM_THRESHOLD (8 keys)
 | accuracy, thresholds |           |  get_transceiver_         |   |  post_port_thresholds_to_db       |
 +----------------------+           |   threshold_info          |   +-----------------------------------+
 | C2h 145..156,161..180|---------->|  get_transceiver_dom_     |-->| DomInfoUpdateTask (every I s)     |--> TRANSCEIVER_DOM_SENSOR (16 keys)
 | values and masks     |           |   real_value              |   |  post_port_dom_sensor_info_to_db  |
 +----------------------+           |  get_transceiver_dom_     |-->|  post_port_dom_flags_to_db        |--> TRANSCEIVER_DOM_FLAG (64 keys)
 | C2h 141..144,157..160|---------->|   flags                   |   |  (also 1 s after flap_count       |--> 3 metadata tables (64 keys each)
 | latched flags, COR   |           +---------------------------+   |   changes in APPL_DB PORT_TABLE)  |
 +----------------------+            selected by XcvrApiFactory     +-----------------------------------+
                                     (vendor PN == LPO-800G-2DR4)
```

### Behaviors from the source

The source references are pinned: SONiC HLD `692b056b`, sonic-platform-common master `95262970`, sonic-platform-daemons master `1cadc9b1`, sonic-utilities master `52f86e86`, sonic-buildimage master `cbd80551` (which pins the three before and sonic-swss `7bccf36f`), sonic-mgmt `10040841`. Full links are in [References](#references).

| Behavior | Source |
| -------- | ------ |
| The factory picks `CmisEnhancedLpoApi` and `CmisEnhancedLpoMemMap` when the vendor part number, read from page 0 bytes 148-163 and stripped, is in `ARISTA_ENHANCED_LPO_PN_LIST = ["LPO-800G-2DR4"]`. It does not check the vendor name or 01h:195 | [xcvr_api_factory.py L47](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L47), [L99-L101](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L99-L101), [eeprom_rw.py L51-L56](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/eeprom_rw.py#L51-L56) |
| A factory exception is caught and printed as `Error creating API`; the platform caches the API object until `refresh_xcvr_api` | [xcvr_api_factory.py L129-L154](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L129-L154), [sfp_base.py L457-L472](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sfp_base.py#L457-L472) |
| The LPO pages are always bank 0 | [cmis_enhanced_lpo.py (mem map) L127-L135](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L127-L135) |
| Each getter calls the `CmisApi` getter first and then reads C1h:128. If either returns None, the getter returns None, so the standard CMIS data of the port is lost too (N11) | [cmis_enhanced_lpo.py (API) L109-L115](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L109-L115), [L132-L138](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L132-L138), [L154-L160](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L154-L160), [L176-L182](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L176-L182) |
| Polarity is always read. VMA accuracy, OMA accuracy and OER are read only when their capability bit is set, else they are `N/A` | [API L10-L13](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L10-L13), [L117-L129](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L117-L129) |
| DOM values, thresholds and flags of VMA and OMA are read only when bit 3 or bit 4 is set, else every key of the group is `N/A`. A failed flag read gives `N/A` for the eight lanes | [API L140-L150](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L140-L150), [L162-L172](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L162-L172), [L184-L196](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L184-L196) |
| Register offsets and sizes: C1h fields at 128-148, C2h flags at 141-144 and 157-160, VMA values at 145-152 (U8), OMA values at 161-175 (U16 big endian), masks at 153-156 and 177-180 | [mem map L26-L61](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L26-L61), [L64-L124](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L64-L124) |
| Decoding: `float("{:.3f}".format(raw * factor))`, factor 5 for VMA and VMA accuracy, 0.0001 for OMA, 0.1 for OER, 0.2 for OMA accuracy; accuracy uses only bits 3-0; a flag byte gives one bool per lane, lane n = bit n-1 | [cmis_enhanced_lpo.py (fields) L6-L50](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/cmis_enhanced_lpo.py#L6-L50) |
| Key names | [arista_lpo_consts.py L19-L79](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/arista_lpo_consts.py#L19-L79) |
| xcvrd writes each `TRANSCEIVER_INFO` value as `str(value)` for every logical port; if the info is None the port goes to the EEPROM retry set (every 60 s) and its thresholds are not written | [xcvrd.py L304-L308](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L304-L308), [L333-L335](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L333-L335), [L407-L426](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L407-L426), [L163](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L163) |
| DOM sensor and flag values are posted for the first subport only; values that are None or empty are skipped without a log | [dom_mgr.py L138-L144](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L138-L144), [db/utils.py L19-L55](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L19-L55) |
| Non-string values are converted with `str()`; the row gets `last_update_time` | [beautify.py L26-L42](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/dom_sensor/beautify.py#L26-L42), [db/utils.py L172-L188](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L172-L188) |
| A None flag dict logs ERR `Post DOM flags to db failed for <port> as no flags found` and writes nothing | [db/utils.py L146-L149](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L146-L149), [dom_sensor/db_utils.py L47-L59](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/dom_sensor/db_utils.py#L47-L59) |
| Flag metadata: with no flag row the tables are set to `0` and `never`; an `N/A` value is skipped; a value counts as a change only when the stored string differs; True updates the set time, False the clear time | [db/utils.py L235-L282](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L235-L282), [L301-L317](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L301-L317), [L319-L352](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L319-L352) |
| The set or clear time and the row `last_update_time` come from two calls of `get_current_time()` | [db/utils.py L151-L155](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L151-L155), [L186](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L186) |
| DOM polling: the default I is 60 s, a negative value logs a WARNING and uses 60; the first pass is one interval after start; the next pass is scheduled from the start of the previous one | [dom_mgr.py L192](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L192), [L209-L218](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L209-L218), [L348-L381](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L348-L381) |
| A port is skipped when `dom_polling` is `disabled` on the first subport, when any subport has a `cmis_state` that is not FAILED, READY or REMOVED, or when the port is in error or not present | [dom_mgr.py L88-L121](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L88-L121), [L127-L161](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L127-L161), [L230-L254](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L230-L254), [common.py L40-L44](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/common.py#L40-L44) |
| Only `KeyError` and `TypeError` are caught per port; a DOM sensor exception skips the flags of that pass | [dom_mgr.py L398-L413](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L398-L413) |
| A change of `flap_count` in APPL_DB `PORT_TABLE` queues the port; 1 s later the flags (only) of the first subport are read again with NOTICE `Updating port db diagnostics post link change for port <physical index>` | [dom_mgr.py L193-L196](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L193-L196), [L321-L336](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L321-L336), [L470-L506](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L470-L506), [portsorch.cpp L3994-L4021](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L3994-L4021) |
| When xcvrd stops it deletes the DOM, flag, metadata and threshold rows, and keeps `TRANSCEIVER_INFO` | [xcvrd.py L1118-L1148](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L1118-L1148), [xcvr_table_helper.py L204-L224](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/xcvr_table_helper.py#L204-L224) |
| When a port is admin down or `host_tx_ready` is not true, the CMIS manager deinits the datapath and forces the Tx laser off | [cmis_manager_task.py L1042-L1060](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L1042-L1060) |
| Any change of the CONFIG_DB `PORT` row (for example `admin_status` or `dom_polling`) forces a CMIS reinit of the subport; with no application change it returns to READY without a datapath change | [port_event_helper.py L7-L11](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/port_event_helper.py#L7-L11), [cmis_manager_task.py L106-L157](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L106-L157), [L1131-L1140](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L1131-L1140) |
| fast-reboot and warm-reboot keep `TRANSCEIVER_INFO|` keys in the STATE_DB dump and delete the other transceiver keys | [fast-reboot L536-L584](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/fast-reboot#L536-L584) |
| `show interfaces transceiver info` and `eeprom`, and `sfputil show eeprom`, print every key of the info dict, including unknown keys, as `<8 spaces><key>: <value>`; DOM and status output print only keys in their maps | [sfpshow L324-L374](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow#L324-L374), [sfputil main.py L340-L370](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/sfputil/main.py#L340-L370) |
| pmon supervisord adds `--dom_update_interval` only when it is set in the platform file; `autorestart=unexpected`, `startsecs=10` | [docker-pmon.supervisord.conf.j2 L136-L172](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/dockers/docker-platform-monitor/docker-pmon.supervisord.conf.j2#L136-L172) |

### Branch differences

| Item | 202511 (`f932828d`, `9456e469`, `61e324d0`) | 202605 (`ebc7a377`, `80cc6c3d`, `0767ce9c`) | 202611 (`f9a7216c`, `6224bc86`, `e01741e3`) | master |
| ---- | ------ | ------ | ------ | ------ |
| LPO API, mem map, fields, factory branch | Not present: [xcvr_api_factory.py](https://github.com/sonic-net/sonic-platform-common/blob/f932828dae5db8080a00c36955e67a35333cecea/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py) has no LPO branch | Not present: [xcvr_api_factory.py](https://github.com/sonic-net/sonic-platform-common/blob/ebc7a377ac5b9a8a88b25da7b13fb5aa7b7c0e20/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py) | Present: [PN list L47](https://github.com/sonic-net/sonic-platform-common/blob/f9a7216cee66db5782c62bc197095319fe546840/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L47), [LPO branch L76-L78](https://github.com/sonic-net/sonic-platform-common/blob/f9a7216cee66db5782c62bc197095319fe546840/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L76-L78); the LPO API, mem map and fields files are the same as master | Present: [L47](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L47), [L99-L101](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L99-L101) |
| `--dom_update_interval` (I) | Not present, fixed [60 s](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L142) | [xcvrd.py L1249](https://github.com/sonic-net/sonic-platform-daemons/blob/80cc6c3d45f92741a8343512fe57c43ff3797cbe/sonic-xcvrd/xcvrd/xcvrd.py#L1249) | [xcvrd.py L1306](https://github.com/sonic-net/sonic-platform-daemons/blob/6224bc863064557d55db7a82e28ac0e47d71813d/sonic-xcvrd/xcvrd/xcvrd.py#L1306) | [xcvrd.py L1322](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L1322) |
| Flags refreshed on `flap_count` change | [L145](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L145), NOTICE [L293](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L293) | [L147](https://github.com/sonic-net/sonic-platform-daemons/blob/80cc6c3d45f92741a8343512fe57c43ff3797cbe/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L147), [L280](https://github.com/sonic-net/sonic-platform-daemons/blob/80cc6c3d45f92741a8343512fe57c43ff3797cbe/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L280) | [L189](https://github.com/sonic-net/sonic-platform-daemons/blob/6224bc863064557d55db7a82e28ac0e47d71813d/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L189), [L328](https://github.com/sonic-net/sonic-platform-daemons/blob/6224bc863064557d55db7a82e28ac0e47d71813d/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L328) | [L195](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L195), [L334](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L334) |
| `config interface transceiver dom` | [L6148-L6173](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L6148-L6173) | [L6581-L6606](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L6581-L6606) | [L7419-L7444](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L7419-L7444) | [L7638-L7667](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L7638-L7667) |
| fast-reboot keeps `TRANSCEIVER_INFO` | [L286](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/scripts/fast-reboot#L286) | [L512](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/scripts/fast-reboot#L512) | [L550](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/scripts/fast-reboot#L550) | [L576](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/fast-reboot#L576) |
| `sfputil read-eeprom` | [L1816](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/sfputil/main.py#L1816) | [L1816](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/sfputil/main.py#L1816) | [L1860](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/sfputil/main.py#L1860) | [L1858](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/sfputil/main.py#L1858) |

The feature exists only on 202611 and master. On 202511 and 202605 the module gets the plain `CmisApi` (TC-8.2).

## Existing Coverage and Gap Analysis

| Item | State | What it covers | Gap that this plan fills |
| ---- | ----- | -------------- | ------------------------ |
| sonic-platform-common unit tests [test_cmis_enhanced_lpo.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py) | Merged with the feature | Getters with a mocked EEPROM ([L137-L156](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L137-L156), [L208-L246](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L208-L246), [L278-L319](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L278-L319), [L345-L403](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L345-L403)), the N/A gating, a None capability read, offsets and sizes ([L420-L470](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L420-L470)), decoders ([L474-L499](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L474-L499)), and the factory ([L505-L515](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py#L505-L515)) | No real module, no xcvrd, no STATE_DB, no CLI, no restart or reboot, no flag events |
| sonic-mgmt `tests/transceiver/dom/` ([test_dom_availability.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/dom/test_dom_availability.py#L40-L60), [test_dom_consistency.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/dom/test_dom_consistency.py#L361-L403)) | Merged | Standard DOM fields named in the inventory DOM attributes, the `last_update_time` cadence with `max_update_time_sec`, no DOM on non-first subports | No LPO key is in any attribute or test. Nothing checks decoding against the EEPROM, or the flag metadata |
| [test_sfp.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L545-L681) | Merged | Platform API info and threshold keys | The LPO info and threshold keys are reported as unexpected keys ([L599-L605](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L599-L605), [L677-L680](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L677-L680)), so the test fails on an LPO port (N15, TC-10.2) |
| [dom_test_plan.md](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/docs/testplan/transceiver/dom_test_plan.md) | Plan | Standard DOM attributes and scenarios | No LPO key, no C1h or C2h register |
| [test_plan.md](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/docs/testplan/transceiver/test_plan.md#L408) | Plan | Lists LPO as a transceiver type | No LPO-specific check |

## Scope

### In scope

- The five `TRANSCEIVER_INFO`, eight `TRANSCEIVER_DOM_THRESHOLD`, 16 `TRANSCEIVER_DOM_SENSOR` and 64 `TRANSCEIVER_DOM_FLAG` LPO keys and the three metadata tables, compared with the C1h and C2h registers.
- API selection by part number, and no LPO keys on other CMIS modules.
- Capability gating by C1h:128.
- Flag behavior for a real loss of light, and the flag refresh after a link change.
- Module reset, `dom_polling`, xcvrd and pmon restart, `config reload`, cold, warm and fast reboot.
- CLI output, platform API, multi-ASIC namespaces, 202511 and 202605 images.
- The change to `test_sfp.py` that the LPO keys need.
- The feature adds no CONFIG_DB field, so there is no new input to validate; `dom_polling` is an existing field and TC-7.1 covers it with the LPO keys.

### Out of scope

- Reading C2h 141-144 or 157-160 from a test, or any CLI or API that reads them (`sfputil show eeprom-hexdump -n 0xc2`, `get_transceiver_dom_flags`): the bytes clear on read, so the test would steal the flag events from xcvrd (N13).
- Writing any register (the OMA masks are RW in the HLD, N8).
- Failure injection of a None capability read: it needs a broken module. The unit tests cover it, and N11 describes the effect.
- Physical insertion and removal: the OIR plan covers the insertion path; TC-6.1 uses a remote reseat instead.
- gNMI or telemetry export of the keys.
- KVM: the transceiver suite does not run there (see [Topology and Platform Applicability](#topology-and-platform-applicability)).

## Current Implementation Notes

These notes compare the HLD with the code. Each one says what the tests expect.

- **N1 Selection by part number only.** The HLD selects the API when the vendor is `Arista` and the part number matches a regular expression ([HLD L257-L281](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L257-L281), [L272](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L272)), and it describes the 01h:195 advertisement byte ([L44-L53](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L44-L53)). The code compares the stripped part number with the list `["LPO-800G-2DR4"]` only ([xcvr_api_factory.py L47](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L47), [L99-L101](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L99-L101)). Tests select LPO ports by that part number, and record the vendor name and 01h:195-196 without asserting them (Q2).
- **N2 No LPO codes class.** The HLD has `CmisEnhancedLpoCodes` ([L290](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L290)); the code passes `CmisCodes` ([xcvr_api_factory.py L99-L101](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L99-L101)). No test impact.
- **N3 Page 01h bytes 195-196 are mapped but not read.** [mem map L15-L23](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L15-L23) defines them; no getter reads them. Tests read them with `sfputil read-eeprom` only to log them.
- **N4 Flags extend the DOM flags.** The HLD API sketch names `get_transceiver_status_flags` ([L246-L247](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L246-L247)), but the HLD STATE_DB section puts the flags in `TRANSCEIVER_DOM_FLAG` ([L335](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L335)), and the code extends `get_transceiver_dom_flags` ([API L176-L198](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L176-L198)). Tests read `TRANSCEIVER_DOM_FLAG` (Q4).
- **N5 OMA unit.** The HLD C2h table gives the OMA values in "0.1mW increments" ([L205-L220](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L205-L220)) and the C1h thresholds in 0.1 uW ([L170-L177](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L170-L177)). The code uses 0.1 uW for both and publishes mW (factor 0.0001, [fields L28-L29](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/cmis_enhanced_lpo.py#L28-L29)). Tests expect the code (raw x 0.0001 mW), and TC-3.1 bounds the values at 6.554 mW (Q3).
- **N6 OMA threshold text.** The HLD describes the OMA thresholds as "for LPOHostInputVMATx monitor" ([L170-L177](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L170-L177)). The code maps them to the OMA keys. No test impact.
- **N7 Missing section.** The HLD refers to section 1.3.2 ([L60](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L60)); the section is 1.2.2 ([L152](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L152)). No test impact.
- **N8 Masks are not published.** The HLD marks the VMA masks RO ([L197-L200](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L197-L200)) and the OMA masks "RW Adv." ([L221-L224](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L221-L224)). The code maps them ([mem map L91-L96](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L91-L96), [L118-L124](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L118-L124)) but no getter returns them. Tests read the masks (they are not COR) only to leave masked lanes out of TC-5.4 (Q6).
- **N9 Key names in the HLD.** The HLD STATE_DB section lists the flags without the lane suffix ([L335](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L335)) and has a name without a dash ([L343](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L343)). Tests use the code names from [arista_lpo_consts.py L38-L79](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/arista_lpo_consts.py#L38-L79).
- **N10 OMA precision.** The decoder rounds to 3 decimals ([fields L11-L15](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/cmis_enhanced_lpo.py#L11-L15)), so 0.1 uW steps are lost: raw 1 to 4 shows `0.0`, raw 5 shows `0.001` (the float of 5 x 0.0001 is just above 0.0005), raw 12345 shows `1.235`. Tests compute the expected string with the same formula and never compare raw counts.
- **N11 A failed capability read loses the port data.** If C1h:128 reads None, every getter returns None ([API L113-L115](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L113-L115)): `TRANSCEIVER_INFO` is not written and the port goes to the 60 s retry set without thresholds ([xcvrd.py L333-L335](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L333-L335), [L407-L426](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L407-L426)); DOM values are skipped without a log ([db/utils.py L45-L47](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L45-L47)); flags log an ERR ([L146-L149](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L146-L149)). The standard CMIS data of the port is lost too. TC-9.1 fails on these logs; the injection is out of scope (Q9).
- **N12 First subport only.** DOM values and flags are on the first subport ([dom_mgr.py L138-L144](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L138-L144)); info and thresholds are on every subport ([xcvrd.py L383-L428](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L383-L428)). Tests check both sides.
- **N13 Clear-on-read flags.** C2h 141-144 and 157-160 are latched and clear on read ([HLD L185-L188](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L185-L188), [L201-L204](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L201-L204)). xcvrd reads them every I seconds and after each link change. A read from a test clears a flag before xcvrd sees it, so the tests read only C2h 145-156 and 161-180 and use STATE_DB for the flags.
- **N14 CLI shows only the info keys.** `sfpshow` and `sfputil` print unknown info keys ([sfpshow L368-L372](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow#L368-L372), [sfputil main.py L367-L370](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/sfputil/main.py#L367-L370)), but the DOM and status outputs are map-driven ([sfpshow L377](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow#L377), [L570-L597](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow#L570-L597)), so the DOM, threshold and flag LPO keys are not in any CLI. TC-2.4 checks only the info keys and logs the rest.
- **N15 test_sfp.py rejects the new keys.** `test_get_transceiver_info` and `test_get_transceiver_threshold_info` fail on any key that is not in their lists ([test_sfp.py L599-L605](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L599-L605), [L677-L680](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L677-L680)). TC-10.2 adds the LPO keys.
- **N16 Branches.** Only 202611 and master have the feature (see [Branch differences](#branch-differences)).
- **N17 Polarity has no capability bit.** Polarity is always read and published as the decimal string of the raw byte, one bit per lane ([API L118-L119](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L118-L119), [HLD L162-L163](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L162-L163)). Tests compare the string with the byte (Q8).
- **N18 N/A to True or False counts as a change.** The metadata code counts any stored string that differs, so a lane that goes from `N/A` to `False` increments the count and sets the clear time ([db/utils.py L275-L278](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L275-L278)). Tests allow a count above 0 with the value `False` and check the times only.
- **N19 A DUT admin flap reinitializes the module.** Any change of a CONFIG_DB `PORT` row, `dom_polling` included, forces a CMIS reinit of that subport ([port_event_helper.py L7-L11](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/port_event_helper.py#L7-L11), [L175-L184](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/port_event_helper.py#L175-L184), [cmis_manager_task.py L106-L157](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L106-L157)). With no application change the state machine goes back to READY with NOTICE `<port>: no CMIS application update required...READY` and does not touch the datapath ([L1131-L1140](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L1131-L1140)); an admin down deinits the datapath and turns the laser off ([L1042-L1060](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L1042-L1060)). While any subport is not in a terminal CMIS state the DOM task skips the port, the link-change flag update included ([dom_mgr.py L230-L254](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L230-L254)). So TC-5.3 and TC-5.4 flap the link from the peer, never by `config interface shutdown` of the port under test, and TC-7.1 waits for READY after each `dom_polling` write.

## Testbed

- PTP testbed of the transceiver suite ([test_plan.md L44-L71](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/docs/testplan/transceiver/test_plan.md#L44-L71)): each DUT port is cabled to a port of another SONiC DUT, or to another port of the same DUT (self-loopback). There is no fanout.
- At least one `LPO-800G-2DR4` module on a DUT running a 202611 or master image. TC-1.2 also needs one other CMIS module. TC-8.1 needs a multi-ASIC DUT. TC-8.2 needs a 202511 or 202605 image.
- The transceiver inventory lists the module (`vendor_pn` `LPO-800G-2DR4` in the base attributes); the DOM attributes may set `max_update_time_sec`; TC-6.1 needs the remote reseat attributes.
- The peer of each LPO port under test is reachable through `resolve_remote_peer` ([topology.py L126-L139](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/topology.py#L126-L139)), is a CMIS module, and runs xcvrd with the CMIS manager.
- Hardware SKU, platform, image and module firmware are recorded in the test log.

## Setup Configuration

### Snapshot and restore

1. Record for each LPO port and its peer: CONFIG_DB `PORT|<port>` `admin_status` and, on the first subport, `dom_polling`, each with its presence (absent is a state to restore), and the oper status from `show interfaces status`. Use `-n <namespace>` on multi-ASIC systems.
2. Record whether the running config equals `/etc/sonic/config_db.json` (normalized JSON of `show runningconfiguration all` against the file). TC-7.4, TC-7.5 and TC-7.6 need them equal and skip otherwise, because a reload or reboot would apply the saved file.
3. Each test that changes `dom_polling` or a peer `admin_status` restores it in `finally`: the old value with the same CLI, or `sonic-db-cli [-n <ns>] CONFIG_DB HDEL 'PORT|<port>' dom_polling` when the field was absent. Then it reads the field back and fails if the value or the presence differs. A `dom_polling` write or delete is a CONFIG_DB `PORT` change, so the test then waits until every subport is READY again (N19).
4. Each test that stops xcvrd starts it again in `finally` and waits for `RUNNING`.
5. The file that starts the platform API server (TC-10.1) stops it and closes port 8000 at its end.
6. At the end of each test file: every LPO port and peer is oper up again within 120 s (this plan chooses 120 s), and the saved config file has the same checksum as at the start.

### Standard checks

- **Health:** the suite fixture `_per_test_health_check` ([conftest.py L565-L584](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/conftest.py#L565-L584)) checks the PIDs of `xcvrd`, `syncd` and `orchagent` ([health_checks.py L17-L21](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/health_checks.py#L17-L21)) and core files, and a failed post-test check aborts the session by default ([conftest.py L77-L83](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/conftest.py#L77-L83)). A test that restarts xcvrd or pmon adds `xcvrd` to `expected_pid_changes` ([L544-L562](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/conftest.py#L544-L562)). TC-7.4 to TC-7.6 add all three, as the suite reboot tests do ([test_eeprom_scenario.py L179](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/eeprom/test_eeprom_scenario.py#L179)).
- **Readiness:** before reading DOM or flag rows, every subport of the port has `cmis_state` READY in `TRANSCEIVER_STATUS_SW` and the row has a `last_update_time` later than the last restart (the DOM task skips a port in CMIS init, [dom_mgr.py L230-L254](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L230-L254)).
- **Timing:** after an xcvrd start, `TRANSCEIVER_INFO` and `TRANSCEIVER_DOM_THRESHOLD` LPO keys must appear within 120 s, and DOM and flag LPO keys within 120 s + 2 x I (this plan chooses these; the first DOM pass is one interval after start, [dom_mgr.py L350-L352](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L350-L352)).
- **Missing data fails:** a missing row or key on an LPO port fails the test; a test skips only for a missing testbed resource (no LPO module, no peer, unsupported reboot type), with the reason in the skip message.
- **EEPROM reads:** only `sfputil read-eeprom` on C1h 128-148, C2h 145-156 and 161-180, page 0 129-163 and page 1 195-196. Never C2h 141-144 or 157-160 (N13). `sfputil` has no namespace option; its `-n` is the page.
- **Loganalyzer:** enabled for every test except TC-7.4 to TC-7.6, which use `disable_loganalyzer` like the suite reboot tests ([test_eeprom_scenario.py L151](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/eeprom/test_eeprom_scenario.py#L151)), with the ignore list in [Automation Notes](#automation-notes).

## Related DUT CLI Commands

| Command | Purpose |
| ------- | ------- |
| `sonic-db-cli [-n <ns>] STATE_DB HGETALL 'TRANSCEIVER_INFO\|<port>'` | LPO info keys |
| `sonic-db-cli [-n <ns>] STATE_DB HGETALL 'TRANSCEIVER_DOM_SENSOR\|<port>'` | LPO VMA and OMA values |
| `sonic-db-cli [-n <ns>] STATE_DB HGETALL 'TRANSCEIVER_DOM_THRESHOLD\|<port>'` | LPO thresholds |
| `sonic-db-cli [-n <ns>] STATE_DB HGETALL 'TRANSCEIVER_DOM_FLAG\|<port>'` | LPO flags |
| `sonic-db-cli [-n <ns>] STATE_DB HGETALL 'TRANSCEIVER_DOM_FLAG_CHANGE_COUNT\|<port>'` (also `_SET_TIME`, `_CLEAR_TIME`) | Flag metadata |
| `sonic-db-cli [-n <ns>] STATE_DB HGET 'TRANSCEIVER_STATUS_SW\|<port>' cmis_state` | CMIS state |
| `sonic-db-cli [-n <ns>] APPL_DB HGET 'PORT_TABLE:<port>' flap_count` | Link change counter |
| `sfputil read-eeprom -p <port> -n 0xc1 -o 128 -s 21` | C1h capability, OER, polarity, accuracy, thresholds |
| `sfputil read-eeprom -p <port> -n 0xc2 -o 145 -s 12` | C2h VMA values and VMA masks |
| `sfputil read-eeprom -p <port> -n 0xc2 -o 161 -s 20` | C2h OMA values and OMA masks |
| `sfputil read-eeprom -p <port> -n 0 -o 129 -s 16`, `-n 0 -o 148 -s 16`, `-n 1 -o 195 -s 2` | Vendor name, part number, advertisement |
| `show interfaces transceiver info [-n <ns>] <port>` | Info keys in the CLI |
| `show interfaces transceiver eeprom [-n <ns>] --dom <port>` | Info and DOM in the CLI |
| `sfputil show eeprom -p <port> [--dom]` | Info and DOM from the module |
| `config interface [-n <ns>] transceiver dom <port> enable\|disable` | `dom_polling` |
| `config interface [-n <ns>] shutdown\|startup <port>` | Peer admin state |
| `docker exec pmon supervisorctl stop\|start\|status xcvrd` | xcvrd lifecycle |
| `docker exec pmon cat /etc/supervisor/conf.d/supervisord.conf` | xcvrd `command=` line (I) |

## Test Cases

Each test case states whether it was pre-validated and where it runs. No test case in this revision was run on a device; the expected results are derived from the code at the pinned SHAs. "LPO ports" means every LPO port found in TC-1.1; each check runs for each of them.

### 1. API Selection

#### TC-1.1 LPO keys are present on an LPO-800G-2DR4 module

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:**
  1. Build the LPO port list: first subports whose `TRANSCEIVER_INFO` `model` is `LPO-800G-2DR4`, and ports whose inventory `vendor_pn` is `LPO-800G-2DR4`. Skip every LPO test when both lists are empty.
  2. Read page 0 bytes 129-144 and 148-163 and page 1 bytes 195-196 with `sfputil read-eeprom`.
  3. Wait for the readiness check, then read `TRANSCEIVER_INFO` and `TRANSCEIVER_DOM_THRESHOLD` of every subport, and `TRANSCEIVER_DOM_SENSOR`, `TRANSCEIVER_DOM_FLAG` and the three metadata rows of the first subport.
- **Expected:**
  - The two lists in step 1 are the same. A port in the inventory list without the `model` fails (the factory did not see the part number, or the inventory is wrong).
  - Bytes 148-163 decode as ASCII and strip to `LPO-800G-2DR4`, the factory input ([eeprom_rw.py L51-L56](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/eeprom_rw.py#L51-L56)).
  - The keys that start with `LPO` are exactly: the five info keys, the eight threshold keys, the 16 DOM keys, and the 64 flag keys in the flag row and in each metadata row ([arista_lpo_consts.py L19-L79](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/arista_lpo_consts.py#L19-L79)). A missing key means the LPO API was not selected or a getter failed; an extra key (for example a flag without the lane suffix, N9) means a naming change.
  - The standard CMIS keys are still there (for example `rx1power`, `tx1bias`, `temperature` in the DOM row), so the LPO API extends `CmisApi` and does not replace it ([API L7](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L7), [L102](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L102)).
  - The vendor name and 01h:195-196 are logged, not asserted (N1, N3).

#### TC-1.2 Other CMIS modules have no LPO keys

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC, on a DUT that also has a CMIS module that is not LPO.

- **Steps:** pick up to four present CMIS ports (`TRANSCEIVER_INFO` has `cmis_rev`) whose `model` is not `LPO-800G-2DR4` (this plan chooses four to bound the time). Skip if there is none. Read the same seven rows as TC-1.1 with the same helper.
- **Expected:** no key that starts with `LPO` in any row. A key here means the factory chose the LPO API for another module ([xcvr_api_factory.py L99-L101](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L99-L101)). The helper is the one that finds the keys in TC-1.1, so it can see them when they are there.

### 2. TRANSCEIVER_INFO

#### TC-2.1 Polarity matches C1h:133 and C1h:134

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** read C1h 128-148 (`-n 0xc1 -o 128 -s 21`), then `TRANSCEIVER_INFO` of every subport.
- **Expected:**
  - `LPOTxPolarityInverted` is `str(byte 133)` and `LPORxPolarityInverted` is `str(byte 134)`, decimal, for example `0` or `5` ([mem map L38-L40](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L38-L40), [xcvrd.py L304-L308](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L304-L308)). A wrong value means a wrong offset or page.
  - The keys are present and not `N/A` whatever the capability byte is ([API L118-L119](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L118-L119)); `N/A` means a read failure (N17).

#### TC-2.2 Accuracy and OER match C1h and follow the capability bits

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** use the C1h read and the info rows of TC-2.1.
- **Expected:** with `cap` = byte 128 and `fmt(x)` = `str(float("{:.3f}".format(x)))` ([fields L13-L21](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/cmis_enhanced_lpo.py#L13-L21)):
  - `LPOTxHostInputVMAMonAccuracySupported` is `fmt((byte135 & 0x0F) * 5)` when `cap & 0x08`, else `N/A`; the value is at most 75.0 mV ([HLD L164](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L164)).
  - `LPORxInputOMAMonAccuracySupported` is `fmt((byte140 & 0x0F) * 0.2)` when `cap & 0x10`, else `N/A`.
  - `LPOTxOuterExtinctionRatioMax` is `fmt(byte129 * 0.1)` when `cap & 0x04`, else `N/A` ([API L120-L128](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L120-L128)).
  - A value where `N/A` is expected, or `N/A` where a value is expected, means the gating uses the wrong bit. The test logs which branch each key took, because one module type covers only one side of each bit; the unit tests cover the other side.

#### TC-2.3 The info keys are the same on every subport

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** read the five LPO info keys on every subport of each LPO port in breakout mode. Skip a port that has one subport.
- **Expected:** every subport has the same five strings as the first subport ([xcvrd.py L383-L428](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L383-L428) writes every logical port of the module).

#### TC-2.4 The CLI shows the info keys

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** run `show interfaces transceiver info [-n <ns>] <port>`, `show interfaces transceiver eeprom [-n <ns>] --dom <port>` and `sfputil show eeprom -p <port>` for each LPO port.
- **Expected:**
  - Each output has five lines `<8 spaces><key>: <value>` for the five info keys ([sfpshow L368-L372](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow#L368-L372), [sfputil main.py L367-L370](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/sfputil/main.py#L367-L370)). The values in the two `show` outputs equal STATE_DB; the `sfputil` values (read from the module) equal STATE_DB too, because the C1h fields are static.
  - The test logs whether any DOM or threshold LPO key appears in the DOM part and does not assert it (N14, Q7).

### 3. TRANSCEIVER_DOM_SENSOR

#### TC-3.1 The 16 DOM keys are on the first subport only, in range

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** after the readiness check, read `TRANSCEIVER_DOM_SENSOR` of every subport and the capability byte.
- **Expected:**
  - The first subport has the 16 keys. Other subports have no LPO key (N12).
  - When `cap & 0x08`: each `LPOHostInputVMATx<n>` parses as a float, is a multiple of 5.0, and is between 0.0 and 1275.0 mV (U8 x 5, [mem map L79-L88](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L79-L88)). Else all eight are `N/A`.
  - When `cap & 0x10`: each `LPOInputOMARx<n>` parses as a float between 0.0 and 6.554 mW (U16 x 0.0001, [L107-L116](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L107-L116)) with at most 3 decimals. Else all eight are `N/A`.
  - A value above the range means a wrong scale (for example the HLD 0.1 mW, N5); a value that is not a multiple of 5 means a wrong VMA factor.

#### TC-3.2 DOM values match C2h

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:**
  1. Read `last_update_time` L0 of the DOM row. Wait until about 10 s before the next poll (L0 + I - 10 s; this plan chooses 10 s), then read R0: C2h 145-156 and 161-180.
  2. Read the row every 1 s until `last_update_time` changes, for at most I + M + 30 s (this plan chooses 30 s).
  3. Read R1 at once, then the row.
  4. Repeat steps 1-3 three times (this plan chooses three).
- **Expected:** for each lane, with the decode of TC-2.2:
  - When the decoded R0 and R1 are equal, the STATE_DB string equals `fmt(decode)` exactly. This catches a wrong offset (for example 146 for lane 1), a wrong scale, a little-endian OMA decode, and a wrong page or bank ([mem map L64-L135](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L64-L135)).
  - Otherwise the STATE_DB value is between the two decoded values, widened by a tolerance that this plan chooses: +/-10 mV for VMA (two 5 mV counts) and +/-max(5 %, 0.002 mW) for OMA.
  - Each attempt must have at least one lane with R0 equal to R1, so the exact check runs. A module with all lanes changing on every read fails here; this is Q1.

#### TC-3.3 The DOM row keeps updating on LPO ports

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** read I from the xcvrd `command=` line in pmon supervisord.conf (60 when `--dom_update_interval` is not there or is negative, [dom_mgr.py L209-L218](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L209-L218)). Read the DOM row every 1 s for 5 x I + 30 s and record each new `last_update_time`.
- **Expected:**
  - At least four gaps between consecutive `last_update_time` values. Each gap is at least I / 2 s and at most max(I, M) + 10 s (this plan chooses these bounds; xcvrd starts the next pass I seconds after the start of the last one, [L378-L381](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L378-L381)). A missing update means the LPO getter raised an exception that skipped the port ([L403-L407](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L403-L407)) or the port is stuck in CMIS init.
  - All 16 LPO keys are in every sample. The existing DOM consistency test checks the same cadence for the standard keys; this case adds the LPO port and keys.

### 4. TRANSCEIVER_DOM_THRESHOLD

#### TC-4.1 Thresholds match C1h on every subport

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** read C1h 128-148 and `TRANSCEIVER_DOM_THRESHOLD` of every subport.
- **Expected:**
  - When `cap & 0x08`: the four VMA thresholds are `fmt(byte * 5)` of bytes 136, 137, 138, 139 in the order HighAlarm, LowAlarm, HighWarning, LowWarning ([mem map L48-L53](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L48-L53)). Else all four are `N/A`.
  - When `cap & 0x10`: the four OMA thresholds are `fmt(U16BE * 0.0001)` of bytes 141, 143, 145, 147 in the same order ([L56-L61](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py#L56-L61)). Else all four are `N/A`.
  - Every subport has the same eight strings.
  - HighAlarm >= HighWarning >= LowWarning >= LowAlarm for each group. A broken order means swapped offsets or bad module data; the failure message shows the raw bytes.

### 5. TRANSCEIVER_DOM_FLAG

#### TC-5.1 Flag keys and metadata are consistent

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** after the readiness check, read the flag row and the three metadata rows of the first subport, and the flag rows of the other subports.
- **Expected:**
  - The flag row has the 64 keys with values `True`, `False` or `N/A`. All 32 VMA keys are `N/A` when bit 3 is clear, and all 32 OMA keys when bit 4 is clear ([API L184-L196](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L184-L196)).
  - Each metadata row has the same 64 keys. Each count is a decimal integer >= 0.
  - Count `0` means both times are `never` ([db/utils.py L301-L317](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L301-L317)).
  - Value `True` with count > 0 means the set time is a valid time that is not later than the row `last_update_time`; value `False` with count > 0 means the same for the clear time ([L319-L352](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L319-L352), N18).
  - Other subports have no LPO flag key (N12).

#### TC-5.2 Flags are False when the values are inside the warning thresholds

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** read the DOM row, the thresholds and the flag row at three consecutive polls.
- **Expected:**
  - For each lane whose VMA (or OMA) value is strictly between LowWarning and HighWarning at the three polls, its four VMA (or OMA) flags are `False` at the third poll. The first of the three polls can still show a flag latched before it; it is ignored.
  - A `True` on such a lane means a wrong flag byte (for example the mask bytes 153-156 decoded as flags) or a wrong lane bit order ([fields L44-L50](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/cmis_enhanced_lpo.py#L44-L50)).
  - The test lists the lanes it checked; at least one lane must qualify, else it fails, because a check of no lane proves nothing.

#### TC-5.3 A link change refreshes the flags

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC, with a peer port on another module.

- **Steps:**
  1. Resolve the peer of the LPO port with `resolve_remote_peer`. Skip when the peer is on the same physical port (a self-loopback inside one module), because the peer action would put the port under test into CMIS init (N19). Require peer `admin_status` `up`, and both ends oper up.
  2. Wait for a periodic DOM poll (flag `last_update_time` changes), then read `flap_count` of the port in APPL_DB.
  3. On the peer host: `config interface [-n <ns>] shutdown <peer port>`. Every 1 s, read `flap_count` and the flag `last_update_time` of the DUT port, for at most 60 s (this plan chooses 60 s).
  4. On the peer host: `config interface [-n <ns>] startup <peer port>`; wait for the DUT port to be oper up within 120 s; read as in step 3.
  5. In `finally`, restore the peer `admin_status` and check it as in the [Snapshot and restore](#snapshot-and-restore) steps.
- **Expected:**
  - `flap_count` changes after step 3 and after step 4 ([portsorch.cpp L3994-L4021](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L3994-L4021)).
  - When I >= 30 s, after each `flap_count` change the flag `last_update_time` changes within 10 s (this plan chooses 10 s; xcvrd waits 1 s, [dom_mgr.py L193](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L193)), before the next periodic poll. When I < 30 s a periodic poll can come first, so the delay is logged and not asserted.
  - The syslog has `NOTICE pmon#DomInfoUpdateTask[<pid>]: Updating port db diagnostics post link change for port <physical index>` at least once after each change ([L334](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L334)). If CONFIG_DB `LOGGER|DomInfoUpdateTask` sets `LOGLEVEL` above NOTICE, the log check is not made and the test says so ([syslogger.py L24](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/src/sonic-py-common/sonic_py_common/syslogger.py#L24), [L43-L67](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/src/sonic-py-common/sonic_py_common/syslogger.py#L43-L67)).
  - `cmis_state` of every DUT subport stays READY (no reinit of the port under test).
  - The 64 flag keys are present after each refresh, and the TC-5.1 checks pass.

#### TC-5.4 Loss of light sets and clears the OMA low flags

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC, with a peer port on another module.

- **Steps:**
  1. Same peer rules as TC-5.3. Read C2h 177-180 (OMA masks). Require `cap & 0x10` and an OMA LowAlarm threshold above 0.0, else skip.
  2. Read the flag and metadata rows (baseline).
  3. Shut down the peer port. The peer CMIS manager turns its Tx laser off ([cmis_manager_task.py L1042-L1060](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py#L1042-L1060)). From here on, read the DOM, flag and metadata rows every 1 s and keep each sample with a new flag `last_update_time`. A periodic poll updates the DOM row and the flag row; a link-change refresh updates only the flag row. The dark lanes are the lanes whose OMA falls below LowAlarm in the DOM row within 2 x I s. Skip when there is none (the peer did not turn its laser off).
  4. Keep reading until one more periodic poll has passed.
  5. Start up the peer port, wait for oper up within 120 s, and keep reading every 1 s until two periodic polls have passed.
  6. In `finally`, restore the peer `admin_status` and check it.
- **Expected:**
  - After step 4, on each dark lane: `LPORxInputOMALowAlarmFlag<n>` is `True` when its bit in C2h:178 (LowAlarm mask) is 0, and `LPORxInputOMALowWarningFlag<n>` is `True` when its bit in C2h:180 (LowWarning mask) is 0; each count is the baseline + 1 when the baseline value was `False`; the set time is not later than the `last_update_time` of the first sample in which the flag is `True`, and at most 2 s earlier (this plan chooses 2 s; the flag can first be set by the link-change refresh or by a periodic poll, and the two times come from two calls, [db/utils.py L151-L155](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L151-L155), [L186](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L186)).
  - Lanes with the mask bit set are logged and not asserted (Q6).
  - On lanes that are not dark, the OMA flags do not change. The VMA flags do not change on any lane (the DUT Tx side is not touched); a change means a wrong lane bit or byte.
  - After the second periodic poll of step 5, the flags of the dark lanes are `False`; the count is one more than after step 4, or at least one more when `flap_count` changed more than once in step 5 (the peer link can flap while it starts); the clear time is checked the same way against the first sample in which the flag is `False`.

### 6. Module Reset

#### TC-6.1 LPO keys come back after a remote reseat

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC, on a port with remote reseat attributes.

- **Steps:** skip when the port has no remote reseat attributes. Read the info and threshold rows. Run `perform_remote_reseat` ([oir_helpers.py L406-L434](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/oir/oir_helpers.py#L406-L434)) on the LPO port: it disables DOM, shuts the port down, resets the module, starts the port and enables DOM again, also when a step fails. Fail on any step failure it returns. Wait for the readiness check. In `finally`, restore and check `dom_polling` as in the [Snapshot and restore](#snapshot-and-restore) steps, because the helper leaves it `enabled` even when it was absent.
- **Expected:**
  - Info and threshold LPO strings equal the values before the reset (C1h is static).
  - The DOM and flag rows have a `last_update_time` later than the DOM enable, with all LPO keys, and the TC-3.1 and TC-5.1 checks pass.
  - At the second poll after the enable, the TC-5.2 check passes (flags latched during the reset are cleared by the first read).

### 7. Daemon and Config Lifecycle

#### TC-7.1 dom_polling stops and resumes the LPO updates

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:**
  1. Record `dom_polling` of the first subport (value and presence).
  2. `config interface [-n <ns>] transceiver dom <first subport> disable`. Wait until every subport has `cmis_state` READY. Record the DOM and flag rows. Wait 2 x I + 10 s and read them again. Log `flap_count` before and after; it is not asserted.
  3. `config interface [-n <ns>] transceiver dom <first subport> enable`. Wait until every subport has `cmis_state` READY (each write is a CONFIG_DB `PORT` change, N19), then read the rows every 1 s for max(I, M) + 10 s.
  4. In `finally`, restore and check `dom_polling` as in the [Snapshot and restore](#snapshot-and-restore) steps.
- **Expected:**
  - While disabled, `last_update_time` of the two rows does not change and the LPO keys and values stay ([dom_mgr.py L152-L153](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L152-L153)).
  - After enable and READY, both `last_update_time` values change within max(I, M) + 10 s (this plan chooses 10 s), with the 16 and 64 LPO keys. No change means `dom_polling` is still read as disabled or the port is stuck in CMIS init.
  - After the restore, `dom_polling` has the old value, or is absent when it was absent.

#### TC-7.2 xcvrd stop and start

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:**
  1. Add `xcvrd` to `expected_pid_changes`. Record the info and threshold rows.
  2. `docker exec pmon supervisorctl stop xcvrd`; wait for `STOPPED`. Read the seven rows of each LPO port.
  3. `docker exec pmon supervisorctl start xcvrd` (in `finally` as well); wait for `RUNNING` (`startsecs=10`, [supervisord.conf.j2 L169](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/dockers/docker-platform-monitor/docker-pmon.supervisord.conf.j2#L169)). Read the rows every 1 s until all LPO keys are back, within the timing of the standard checks.
- **Expected:**
  - After the stop, the DOM, flag, three metadata and threshold rows of the port are gone, and `TRANSCEIVER_INFO` is there with the same five LPO strings ([xcvrd.py L1140-L1148](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L1140-L1148)).
  - After the start, the info and threshold strings equal step 1, within 120 s.
  - At the first read of the new flag row, if its `last_update_time` is the first one seen, every count is `0` and every time is `never` ([db/utils.py L264-L269](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L264-L269)); after that the TC-5.1 checks pass.

#### TC-7.3 pmon restart

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** add `xcvrd` to `expected_pid_changes`; restart pmon with `restart_service_with_startlimit_guard(duthost, "pmon")` ([dut_utils.py L170-L180](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/helpers/dut_utils.py#L170-L180)), which avoids the start limit of 3 starts in 1200 s ([pmon.service.j2 L7-L8](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/files/build_templates/pmon.service.j2#L7-L8)). This is the only pmon restart in `test_lpo_debug_registers.py`.
- **Expected:** the same end state as TC-7.2: info and threshold strings equal the values before, DOM and flag rows come back within the standard timing, and the TC-3.1 and TC-5.1 checks pass.

#### TC-7.4 config reload

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC; in `test_lpo_reboot.py`.

- **Steps:** skip unless the running config equals the saved file. Record the info and threshold rows. Add `xcvrd`, `syncd` and `orchagent` to `expected_pid_changes`. Run `perform_config_reload(duthost)` ([scenario_ops.py L193-L202](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/scenario_ops.py#L193-L202)), which calls `config_reload` ([config_reload.py L361](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/config_reload.py#L361)) without waiting. Wait for the critical processes and the readiness check.
- **Expected:** the info and threshold LPO strings equal the values before; the DOM and flag rows come back with all LPO keys; the TC-3.1 and TC-5.1 checks pass. Counts can be above 0 after the reload (a self-loopback peer also goes down, which can set the OMA flags); only the TC-5.1 rules apply.

#### TC-7.5 Cold reboot

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC; in `test_lpo_reboot.py`.

- **Steps:** skip unless the running config equals the saved file. Record the info and threshold rows. Add `xcvrd`, `syncd` and `orchagent` to `expected_pid_changes`. Cold reboot with `perform_cold_reboot(duthost, localhost)` ([scenario_ops.py L178-L180](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/scenario_ops.py#L178-L180)), which calls `reboot` ([reboot.py L377](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/reboot.py#L377)) and returns at the SSH reconnect. Wait for the critical processes and the readiness check.
- **Expected:** the same as TC-7.4. STATE_DB starts empty, so every LPO key comes from the module again.

#### TC-7.6 Warm and fast reboot

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC, on platforms that support the reboot type; in `test_lpo_reboot.py`.

- **Steps:** parametrized by `warm` and `fast`. Skip a type whose `warm_reboot_supported` or `fast_reboot_supported` system attribute is false, as the suite does ([test_eeprom_scenario.py L165-L169](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/eeprom/test_eeprom_scenario.py#L165-L169)). Record the rows and add `xcvrd`, `syncd` and `orchagent` to `expected_pid_changes`. Reboot with `perform_warm_reboot` or `perform_fast_reboot` ([scenario_ops.py L183-L190](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/scenario_ops.py#L183-L190)), which return at the first SSH connection. Read `TRANSCEIVER_INFO` then, and wait for the readiness check.
- **Expected:**
  - The five LPO info strings equal the values before the reboot at every read: the key is in the STATE_DB dump ([fast-reboot L576](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/fast-reboot#L576)) and xcvrd writes the same values again.
  - The DOM, flag and threshold rows have a `last_update_time` later than the boot time, with all LPO keys, and the TC-3.1 and TC-5.1 checks pass.

### 8. Platforms and Branches

#### TC-8.1 Multi-ASIC namespaces

**Not pre-validated.** Runs on multi-ASIC hardware only (PTP testbed, including a VOQ line card).

- **Steps:** on a multi-ASIC DUT, find the namespace of each LPO port (`resolve_port_namespace`, [db_helpers.py L109](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/db_helpers.py#L109)). Run TC-1.1 and TC-2.4 with `-n <ns>`. Read the seven rows of the port in every other namespace.
- **Expected:** the LPO keys are in the port namespace only. `sfputil read-eeprom` works without a namespace option. The CLI with `-n <ns>` shows the info keys.

#### TC-8.2 202511 and 202605 treat the module as plain CMIS

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM) with a 202511 or 202605 image, single-ASIC and multi-ASIC.

- **Steps:** on a 202511 or 202605 image, read the seven rows of the `LPO-800G-2DR4` port and the syslog since the last xcvrd start.
- **Expected:** no key that starts with `LPO`; the standard CMIS keys are there; no line from TC-9.1 for the port. The factory of these branches has no LPO branch ([202605 factory](https://github.com/sonic-net/sonic-platform-common/blob/ebc7a377ac5b9a8a88b25da7b13fb5aa7b7c0e20/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py), [202511 factory](https://github.com/sonic-net/sonic-platform-common/blob/f932828dae5db8080a00c36955e67a35333cecea/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py)).

### 9. Syslog

#### TC-9.1 No LPO path errors

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** restart xcvrd (as in TC-7.2) and collect the syslog from the restart for 3 x I + 120 s (this plan chooses three polls after the start window).
- **Expected:**
  - The window has `NOTICE pmon#xcvrd[<pid>]: Starting up...` ([xcvrd.py L1155](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L1155)) and `NOTICE pmon#DomInfoUpdateTask[<pid>]: Start DOM monitoring loop` ([dom_mgr.py L339](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L339)), so the reader sees both tags (the absence checks below can see a line when it is there).
  - No line for an LPO port matches:
    - `ERR pmon#xcvrd[<pid>]: Failed to get transceiver info for physical port <n>. Exception: ` ([xcvrd.py L118](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L118));
    - `WARNING pmon#xcvrd[<pid>]: <port>: SFP EEPROM is not ready. One more try...` ([L645](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L645));
    - `ERR pmon#DomInfoUpdateTask[<pid>]: Post DOM flags to db failed for <port> as no flags found` ([db/utils.py L146-L148](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L146-L148));
    - `WARNING pmon#DomInfoUpdateTask[<pid>]: Got exception .* while processing dom (info|flags) for port <port>, ignored` ([dom_mgr.py L406](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L406), [L411-L412](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L411-L412)).
  - The tag format is `pmon#<identifier>[<pid>]` ([rsyslog-container.conf.j2 L73](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/files/image_config/rsyslog/rsyslog-container.conf.j2#L73), [syslogger.py L37](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/src/sonic-py-common/sonic_py_common/syslogger.py#L37)); the ERR and WARNING levels are above the default NOTICE level, so they are logged unless the level is changed.

### 10. Platform API

#### TC-10.1 Platform API values equal STATE_DB

**Not pre-validated.** Runs on hardware only (PTP testbed, not KVM), single-ASIC and multi-ASIC.

- **Steps:** start the platform API server with `start_platform_api_server` ([device_utils.py L1272-L1296](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/platform/device_utils.py#L1272-L1296)) and connect as `oir_platform_api_conn` does ([oir/conftest.py L170-L177](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/oir/conftest.py#L170-L177)). The test file imports `stop_platform_api_service` ([device_utils.py L1378-L1388](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/platform/device_utils.py#L1378-L1388)), which stops the server and closes port 8000 when the file ends. Call `get_transceiver_info`, `get_transceiver_threshold_info` and `get_transceiver_dom_real_value` for each LPO port ([sfp.py L65-L79](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/helpers/platform_api/sfp.py#L65-L79)). Never call `get_transceiver_dom_flags` (N13).
- **Expected:** for the info and threshold keys, `str(value)` equals STATE_DB. For the DOM keys, the value is within the TC-3.2 tolerance of the STATE_DB value read at the closest poll.

#### TC-10.2 test_sfp.py accepts the LPO keys

**Not pre-validated.** Runs on hardware only (not KVM), on any topology (`topology('any')`), single-ASIC and multi-ASIC, on a DUT with an LPO module and another CMIS module.

- **Steps:** change [test_sfp.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L154-L159): add the five info keys and the eight threshold keys as lists; when the `model` of the transceiver is `LPO-800G-2DR4`, add them to the expected keys, else leave them out. Run `test_get_transceiver_info` and `test_get_transceiver_threshold_info` on a DUT with an LPO module and another CMIS module.
- **Expected:**
  - Both tests pass on the LPO port: the 13 keys are no longer unexpected.
  - On the LPO port the 13 keys are required, so a missing LPO key fails through the existing missing-key check ([L586-L588](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L586-L588), [L672-L675](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L672-L675)).
  - On the other module an LPO key is still reported as unexpected, so a wrong API selection still fails.

## Requirements Traceability

| Requirement | Source | Test cases |
| ----------- | ------ | ---------- |
| API selection for the Enhanced LPO module | [HLD L257-L281](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L257-L281), [factory L99-L101](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py#L99-L101) | TC-1.1, TC-1.2, TC-8.2 |
| C1h info fields and capability gating | [HLD L156-L177](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L156-L177), [API L109-L130](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L109-L130) | TC-2.1, TC-2.2, TC-2.3 |
| CLI | [HLD L310-L346](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L310-L346), [sfpshow L324-L374](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow#L324-L374) | TC-2.4, TC-8.1 |
| C2h VMA and OMA values | [HLD L179-L224](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L179-L224), [API L132-L152](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L132-L152) | TC-3.1, TC-3.2, TC-3.3, TC-10.1 |
| C1h thresholds | [HLD L165-L177](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L165-L177), [API L154-L174](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L154-L174) | TC-4.1, TC-10.1 |
| C2h flags and metadata | [HLD L185-L204](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L185-L204), [API L176-L198](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py#L176-L198), [db/utils.py L114-L170](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py#L114-L170) | TC-5.1, TC-5.2, TC-5.3, TC-5.4 |
| STATE_DB tables | [HLD L310-L346](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md#L310-L346) | TC-1.1, TC-5.1, TC-8.1 |
| Lifecycle | [xcvrd.py L1118-L1148](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L1118-L1148), [fast-reboot L536-L584](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/fast-reboot#L536-L584) | TC-6.1, TC-7.1 to TC-7.6 |
| No errors on the LPO path | [xcvrd.py L108-L121](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py#L108-L121), [dom_mgr.py L398-L413](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py#L398-L413) | TC-9.1 |
| Platform API test compatibility | [test_sfp.py L545-L681](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py#L545-L681) | TC-10.2 |

## Topology and Platform Applicability

The transceiver suite marks every test `topology("ptp")` ([conftest.py L107-L139](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/conftest.py#L107-L139)) and skips on a virtual switch ([L459-L463](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/conftest.py#L459-L463)). The LPO tests live in that suite, so they follow both rules; TC-10.2 is in `tests/platform_tests/api` with `topology('any')`.

| Platform | Test cases | Notes |
| -------- | ---------- | ----- |
| t0, t1-lag, t2 | TC-10.2 only | The transceiver suite is PTP only; `test_sfp.py` runs on any topology with a module |
| PTP, single ASIC | All but TC-8.1 and TC-8.2 | Needs an `LPO-800G-2DR4` module and a 202611 or master image |
| PTP, multi-ASIC | All but TC-8.2 | Every STATE_DB, APPL_DB, CONFIG_DB and `show` or `config` command takes `-n <ns>`; `sfputil` and the platform API take none |
| VOQ chassis | Same as multi-ASIC on the line card that holds the module | The module is on a line card; the supervisor has no front panel module |
| KVM vs | None | xcvrd does not run (`skip_xcvrd` is true, [pmon_daemon_control.json L3](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/device/virtual/x86_64-kvm_x86_64-r0/pmon_daemon_control.json#L3)), and the suite skips on `vs` |
| KVM VPP | None | No transceiver, and the suite skips |
| DPU | None | No front panel LPO module |
| 202511, 202605 images | TC-8.2 only | No LPO support (N16) |

## Automation Notes

- **Location:** `tests/transceiver/lpo/test_lpo_debug_registers.py` (sections 1 to 6, 8, 9, 10.1, TC-7.1 to TC-7.3) and `tests/transceiver/lpo/test_lpo_reboot.py` (TC-7.4 to TC-7.6), with an `lpo_helpers.py` for the decode and the safe EEPROM reads. TC-10.2 changes `tests/platform_tests/api/test_sfp.py`.
- **Pattern:** use the suite helpers: `sfputil_read_eeprom` and `parse_read_eeprom` ([cli_helpers.py L290-L301](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/cli_helpers.py#L290-L301), [cli_parser_helper.py L93-L116](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/cli_parser_helper.py#L93-L116)), `hgetall_dict` and `parse_update_time` ([db_helpers.py L259](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/db_helpers.py#L259), [L88](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/db_helpers.py#L88)), `set_dom_polling` ([cli_helpers.py L377-L391](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/cli_helpers.py#L377-L391)), `resolve_remote_peer`, and the shutdown and startup helpers ([L394-L419](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/cli_helpers.py#L394-L419)) on the peer host. The decode helper uses `float("{:.3f}".format(...))` like the code. The safe-read helper refuses any C2h range that overlaps 141-144 or 157-160. Restores are in `finally`; flake8 clean.
- **Time:** about 50 min for `test_lpo_debug_registers.py` with I = 60 s and M = 0. Most of it is waiting for polls: TC-3.2 about 3 x I, TC-3.3 5 x I + 30 s, TC-5.4 about 6 x I + 120 s, TC-9.1 3 x I + 120 s, and TC-5.2, TC-5.3, TC-7.1 to TC-7.3 and TC-6.1 about 3 to 5 min each. The waits scale with I. The other cases check all LPO ports in the same poll window; TC-5.3, TC-5.4 and TC-6.1 add their time for each port. `test_lpo_reboot.py` takes about 30 min.
- **Branch conditions:** a conditional mark skips the LPO modules on `release in ['202511', '202605']` except TC-8.2, which runs only there.
- **Loganalyzer:** enabled, except in `test_lpo_reboot.py` (`disable_loganalyzer`). Ignore during TC-5.3, TC-5.4, TC-6.1 and the xcvrd and pmon restarts: the expected link down and up lines of the port and the peer, and the CMIS state lines of the reset port. The TC-9.1 patterns are never ignored.
- **Known issues:** none linked. If a check fails because of N5 or N11, the issue is filed first and a conditional mark covers only that check.

### Pre-validation

| Test case | Result |
| --------- | ------ |
| All | Not run. No DUT with an `LPO-800G-2DR4` module was available; the expected results are derived from the code at the pinned SHAs |

## Open Questions for Reviewers

- **Q1** Is the TC-3.2 tolerance (+/-10 mV for VMA, +/-max(5 %, 0.002 mW) for OMA) right for this module, and does it refresh C2h values between two reads less than 1 s apart?
- **Q2** Should selection follow the HLD (vendor `Arista`, a part number pattern, and 01h:195 equal to 0x4C) instead of the exact part number list (N1)?
- **Q3** Which OMA unit is right, 0.1 uW (code) or 0.1 mW (HLD C2h table) (N5)? At 0.1 mW the published values would be 1000 times too small.
- **Q4** Should the flags stay in `TRANSCEIVER_DOM_FLAG`, or move to a status flags table as the HLD API sketch says (N4)?
- **Q5** Should the code check 01h:195-196 before it reads C1h and C2h (N3)?
- **Q6** Do the C2h masks stop the flag from latching, or only the interrupt? TC-5.4 leaves masked lanes out until this is known. Should the masks be published (N8)?
- **Q7** Should the DOM, threshold and flag LPO keys be in `show interfaces transceiver eeprom --dom` (N14)?
- **Q8** Should polarity be published as a per-lane value instead of the decimal byte (N17)?
- **Q9** Should a failed capability read keep the standard CMIS data of the port (N11)?

## References

- SONiC HLD:
  - [cmis-lpo-enhancement.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/cmis-lpo-enhancement/cmis-lpo-enhancement.md)
- sonic-platform-common (master `95262970`):
  - [api/arista/cmis_enhanced_lpo.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/api/arista/cmis_enhanced_lpo.py)
  - [mem_maps/arista/cmis_enhanced_lpo.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/mem_maps/arista/cmis_enhanced_lpo.py)
  - [fields/cmis_enhanced_lpo.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/cmis_enhanced_lpo.py)
  - [fields/arista_lpo_consts.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/fields/arista_lpo_consts.py)
  - [xcvr_api_factory.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py)
  - [eeprom_rw.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sonic_xcvr/eeprom_rw.py)
  - [sfp_base.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/sonic_platform_base/sfp_base.py)
  - [tests/sonic_xcvr/test_cmis_enhanced_lpo.py](https://github.com/sonic-net/sonic-platform-common/blob/95262970080eae5e11796dd106f5b308991f95d7/tests/sonic_xcvr/test_cmis_enhanced_lpo.py)
- sonic-platform-common branches:
  - [202611 `f9a7216c` xcvr_api_factory.py](https://github.com/sonic-net/sonic-platform-common/blob/f9a7216cee66db5782c62bc197095319fe546840/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py)
  - [202605 `ebc7a377` xcvr_api_factory.py](https://github.com/sonic-net/sonic-platform-common/blob/ebc7a377ac5b9a8a88b25da7b13fb5aa7b7c0e20/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py)
  - [202511 `f932828d` xcvr_api_factory.py](https://github.com/sonic-net/sonic-platform-common/blob/f932828dae5db8080a00c36955e67a35333cecea/sonic_platform_base/sonic_xcvr/xcvr_api_factory.py)
- sonic-platform-daemons (master `1cadc9b1`):
  - [xcvrd.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd.py)
  - [dom/dom_mgr.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/dom_mgr.py)
  - [dom/utilities/db/utils.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/db/utils.py)
  - [dom/utilities/dom_sensor/db_utils.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/dom_sensor/db_utils.py)
  - [dom/utilities/dom_sensor/beautify.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/dom/utilities/dom_sensor/beautify.py)
  - [xcvrd_utilities/xcvr_table_helper.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/xcvr_table_helper.py)
  - [xcvrd_utilities/common.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/xcvrd_utilities/common.py)
  - [cmis/cmis_manager_task.py](https://github.com/sonic-net/sonic-platform-daemons/blob/1cadc9b173b6b53c0b88f7954aeb81dfdceb71a1/sonic-xcvrd/xcvrd/cmis/cmis_manager_task.py)
- sonic-platform-daemons branches:
  - [202611 `6224bc86` dom_mgr.py](https://github.com/sonic-net/sonic-platform-daemons/blob/6224bc863064557d55db7a82e28ac0e47d71813d/sonic-xcvrd/xcvrd/dom/dom_mgr.py)
  - [202605 `80cc6c3d` dom_mgr.py](https://github.com/sonic-net/sonic-platform-daemons/blob/80cc6c3d45f92741a8343512fe57c43ff3797cbe/sonic-xcvrd/xcvrd/dom/dom_mgr.py)
  - [202511 `9456e469` dom_mgr.py](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-xcvrd/xcvrd/dom/dom_mgr.py)
- sonic-utilities (master `52f86e86`):
  - [sfputil/main.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/sfputil/main.py)
  - [scripts/sfpshow](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/sfpshow)
  - [scripts/fast-reboot](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/fast-reboot)
  - [config/main.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py)
- sonic-buildimage (master `cbd80551`):
  - [docker-pmon.supervisord.conf.j2](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/dockers/docker-platform-monitor/docker-pmon.supervisord.conf.j2)
  - [KVM pmon_daemon_control.json](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/device/virtual/x86_64-kvm_x86_64-r0/pmon_daemon_control.json)
  - [syslogger.py](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/src/sonic-py-common/sonic_py_common/syslogger.py)
  - [rsyslog-container.conf.j2](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/files/image_config/rsyslog/rsyslog-container.conf.j2)
  - [pmon.service.j2](https://github.com/sonic-net/sonic-buildimage/blob/cbd805516d447590cbfaa934ee0a444a66673b2f/files/build_templates/pmon.service.j2)
- sonic-swss (`7bccf36f`, pinned by sonic-buildimage):
  - [orchagent/portsorch.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp)
- sonic-mgmt (`10040841`):
  - [tests/transceiver/conftest.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/conftest.py)
  - [tests/transceiver/common/topology.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/topology.py)
  - [tests/transceiver/common/cli_helpers.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/common/cli_helpers.py)
  - [tests/transceiver/oir/oir_helpers.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/transceiver/oir/oir_helpers.py)
  - [tests/platform_tests/api/test_sfp.py](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/platform_tests/api/test_sfp.py)
  - [docs/testplan/transceiver/test_plan.md](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/docs/testplan/transceiver/test_plan.md)
- Pull requests:
  - [SONiC#2205](https://github.com/sonic-net/SONiC/pull/2205): the HLD
  - [sonic-platform-common#688](https://github.com/sonic-net/sonic-platform-common/pull/688): the implementation, merged as `95ddbe58`
