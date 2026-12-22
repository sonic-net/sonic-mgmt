# SRv6 Path Tracing Midpoint Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/22/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/22/2026 | Khozema Miyaji | Address review: restore accepts absent or `0` and always removes the fields, also on platforms without the capability; every port the module writes is tracked and restored (TC-7.5, TC-7.6); running CONFIG_DB and the saved file are snapshotted and restored separately; swss warm-restart flag, the test loopback and `PORT_C` admin status are restored; TC-2.8 compares with the state before the step; section 6 sets a template on `PORT_A`; TC-7.3 expects a routed IPv4 packet |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed and Applicability](#testbed-and-applicability)
- [Setup and Restore](#setup-and-restore)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Bugs and Gaps Found](#bugs-and-gaps-found)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| PT | Path Tracing ([draft-filsfils-spring-path-tracing-05](https://www.ietf.org/archive/id/draft-filsfils-spring-path-tracing-05.html)) |
| PT Midpoint | A transit node that forwards an IPv6 packet (plain forwarding or SRv6 endpoint processing) and records its PT information in the HbH-PT option |
| HbH-PT | IPv6 Hop-by-Hop option for PT. Its data is the MCD stack |
| DOH-PT | IPv6 Destination option for PT, written by the PT source and sink only (12 bytes: T64, session ID, IF_ID, IF_LD) |
| MCD | Midpoint Compressed Data, 3 bytes: OIF (12-bit outgoing interface ID), OIL (4-bit outgoing interface load), TTS (8-bit truncated timestamp) |
| Interface ID | CONFIG_DB `PORT\|<port>` field `pt_interface_id`; SAI `SAI_PORT_ATTR_PATH_TRACING_INTF` |
| Timestamp template | CONFIG_DB `PORT\|<port>` field `pt_timestamp_template` (`template1`..`template4`); SAI `SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE`. It selects which 8 bits of the egress timestamp go into the TTS |
| PT TAM | The three SAI objects that portsorch creates once for all PT ports: a `TAM_REPORT` (type `VENDOR_EXTN`), a `TAM_INT` (type `PATH_TRACING`) and a `TAM` that lists the `TAM_INT`. Each PT-enabled port has `SAI_PORT_ATTR_TAM_OBJECT` = this `TAM` |
| vs | The virtual SAI used by KVM testbeds (`asic_type` `vs`) |
| PT-capable HW | A physical platform whose SAI reports the PT capability (STATE_DB `PATH_TRACING_CAPABLE` `true`) and pushes MCDs in the forwarding pipeline |

## Introduction

SRv6 Path Tracing records, in each probe packet, the sequence of egress interface IDs, a truncated egress timestamp and the egress load of every midpoint on the path. The SONiC PT Midpoint feature ([HLD](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md), [SONiC PR 1456](https://github.com/sonic-net/SONiC/pull/1456)) lets the operator set, per physical port, the PT interface ID and the timestamp template. The ASIC then pushes an MCD into the HbH-PT option of each packet that leaves the port.

The merged implementation is in sonic-swss ([sonic-swss PR 2903](https://github.com/sonic-net/sonic-swss/pull/2903), merge commit [3ee7361](https://github.com/sonic-net/sonic-swss/commit/3ee73618d41052ff24234a34e75551f12b5ba940), 05/24/2024). The other two changes listed in the HLD were not merged: the CLI ([sonic-utilities PR 2983](https://github.com/sonic-net/sonic-utilities/pull/2983), closed as stale on 08/22/2026) and the YANG model ([sonic-buildimage PR 16758](https://github.com/sonic-net/sonic-buildimage/pull/16758), open since 09/29/2023). So on every branch the feature is configured only by writing the two fields to CONFIG_DB, and the YANG model does not know them.

This plan validates on a sonic-mgmt testbed that:

1. the capability is reported in STATE_DB, and a platform without it ignores the configuration safely;
2. the two CONFIG_DB fields reach APPL_DB and ASIC_DB (port attributes and the PT TAM objects) on set, change and disable, and invalid values are rejected without side effects;
3. the configuration interacts correctly with PortChannel membership, admin state, dynamic port add/delete and port breakout;
4. GCU, `config reload` and YANG-validated CLI writes behave as expected while the YANG model lacks the fields, and as the HLD says once it has them;
5. the configuration persists across `config reload`, swss restart, swss warm restart, warm reboot and cold reboot;
6. on PT-capable hardware, an IPv6 or SRv6 packet with an HbH-PT option leaves the DUT with the right MCD (interface ID, stack shift, timestamp template), and packets without the option are not changed.

Sections 1 to 6 run on KVM (vs). Section 7 (data plane) needs PT-capable hardware. The plan reuses and corrects the packet construction of the open test PR [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) by Carmine Scarpitta (see [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)).

## Feature Overview

### Configuration flow

```text
CONFIG_DB PORT|Ethernet0 {pt_interface_id: 2741, pt_timestamp_template: template2}
  -> portmgrd: copies every PORT field except mtu/admin_status to APPL_DB (no PT-specific code)
       APPL_DB PORT_TABLE:Ethernet0 {..., pt_interface_id: 2741, pt_timestamp_template: template2}
     (at cold start portsyncd copies the whole CONFIG_DB PORT table the same way)
  -> portsorch (PortHelper parse): pt_interface_id 1..4095 or "None" (= 0, disable);
       pt_timestamp_template template1..template4 or "None" (= template3)
  -> portsorch, existing port (set path):
       id > 0: create the PT TAM once (TAM_REPORT, TAM_INT, TAM), set port SAI_PORT_ATTR_TAM_OBJECT
       id = 0: unset the port TAM_OBJECT; remove the PT TAM when no port uses it
       then SAI_PORT_ATTR_PATH_TRACING_INTF = id
       template != current: SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE
  -> portsorch, new port (addPortBulk, dynamic add or breakout): the PT attributes are create attributes
```

### Data model

| DB | Key | Field / attribute | Values | Source |
| -- | --- | ----------------- | ------ | ------ |
| CONFIG_DB, APPL_DB | `PORT\|<port>`, `PORT_TABLE:<port>` | `pt_interface_id` | `1`..`4095`; `None` disables | [porthlpr.cpp L938-L974](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L938-L974), [swss-schema.md L30-L31](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/doc/swss-schema.md#L30-L31) |
| CONFIG_DB, APPL_DB | same | `pt_timestamp_template` | `template1`..`template4`; `None` = `template3` | [porthlpr.cpp L125-L131, L976-L1003](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L125-L1003) |
| STATE_DB | `SWITCH_CAPABILITY\|switch` | `PATH_TRACING_CAPABLE` | `true` / `false` | [portsorch.cpp L674-L694](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L674-L694), [switchorch.h L27](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.h#L27) |
| ASIC_DB | `ASIC_STATE:SAI_OBJECT_TYPE_PORT:<oid>` | `SAI_PORT_ATTR_PATH_TRACING_INTF` | `0`..`4095` (SAI default `0` = off) | [SAI saiport.h L2749-L2766](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L2749-L2766) |
| ASIC_DB | same | `SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE` | `SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_8_15` / `_12_19` / `_16_23` (SAI default) / `_20_27` | [saiport.h L763-L779](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L763-L779) |
| ASIC_DB | same | `SAI_PORT_ATTR_TAM_OBJECT` | `1:oid:<PT TAM>` when enabled, `0:null` after disable | [saiport.h L2004-L2012](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L2004-L2012), [portsorch.cpp L11992-L12020](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L11992-L12020) |
| ASIC_DB | `SAI_OBJECT_TYPE_TAM_REPORT`, `SAI_OBJECT_TYPE_TAM_INT`, `SAI_OBJECT_TYPE_TAM` | report `SAI_TAM_REPORT_ATTR_TYPE` = `SAI_TAM_REPORT_TYPE_VENDOR_EXTN`; INT `SAI_TAM_INT_ATTR_TYPE` = `SAI_TAM_INT_TYPE_PATH_TRACING`, `SAI_TAM_INT_ATTR_DEVICE_ID` = `0`, `SAI_TAM_INT_ATTR_INT_PRESENCE_TYPE` = `SAI_TAM_INT_PRESENCE_TYPE_UNDEFINED`, `SAI_TAM_INT_ATTR_INLINE` = `false`, `SAI_TAM_INT_ATTR_REPORT_ID` = report; TAM `SAI_TAM_ATTR_INT_OBJECTS_LIST` = `1:<INT>` | one set for all ports | [portsorch.cpp L12022-L12124](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L12022-L12124) |

Template mapping ([porthlpr.cpp L125-L131](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L125-L131)): `template1` = bits 8-15, `template2` = bits 12-19, `template3` = bits 16-23, `template4` = bits 20-27 of the nanosecond timestamp.

### Capability

At start, portsorch sets `PATH_TRACING_CAPABLE` to `true` only when `SAI_SWITCH_ATTR_SUPPORTED_OBJECT_TYPE_LIST` contains `SAI_OBJECT_TYPE_TAM` and `sai_query_attribute_capability()` reports `set_implemented` for the port attributes `PATH_TRACING_INTF`, `PATH_TRACING_TIMESTAMP_TYPE` and `TAM_OBJECT` ([portsorch.cpp L613-L672](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L613-L672), [switchorch.cpp L2533-L2559](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2533-L2559)). The vs SAI lists `SAI_OBJECT_TYPE_TAM` ([SwitchStateBase.cpp L1091-L1114](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L1091-L1114)) and reports every port attribute as implemented ([SwitchStateBase.cpp L4607-L4657](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4607-L4657)); VPP does the same ([SwitchVpp.cpp L1223-L1260](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L1223-L1260)). So KVM reports `true` and programs ASIC_DB fully, but the vs data plane (the Linux kernel) does not push MCDs. This is derived from code, not from a run.

### Source references

| Component | What | Pinned source |
| --------- | ---- | ------------- |
| HLD | Flow, CLI (not merged), CONFIG_DB range `0-4095`, STATE_DB `path_tracing_capable`, YANG | [path_tracing_midpoint.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md): flow [L118-L135](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L118-L135), CLI [L139-L236](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L139-L236), CONFIG_DB [L240-L268](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L240-L268), STATE_DB [L323-L337](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L323-L337), YANG [L437-L500](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L437-L500), tests [L505-L546](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L505-L546), dependencies [L548-L554](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L548-L554) |
| portmgrd | Copies all fields except `mtu`/`admin_status` to APPL_DB with `set` (fields are added or overwritten, never removed) | [cfgmgr/portmgr.cpp L186-L214](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/portmgr.cpp#L186-L214) |
| portsyncd | Copies the whole CONFIG_DB PORT table at cold start | [portsyncd/portsyncd.cpp L182-L219](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/portsyncd/portsyncd.cpp#L182-L219) |
| portsorch | Parse failure drops the whole port update (new port: the whole port) | [orchagent/portsorch.cpp L4795-L4830](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4795-L4830) |
| portsorch | Init: ports whose lanes are not configured are removed | [portsorch.cpp L4838-L4863](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4838-L4863) |
| portsorch | New port: PT create attributes | [portsorch.cpp L1436-L1514](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L1436-L1514) |
| portsorch | Existing port: set path (interface ID, then template) | [portsorch.cpp L5679-L5781](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5679-L5781) |
| portsorch | Port delete: unset TAM first | [portsorch.cpp L5838-L5848](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5838-L5848) |
| portsorch | PT TAM life cycle and SAI setters | [portsorch.cpp L11869-L12172](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L11869-L12172) |
| portsorch | Defaults of a new `Port` object: interface ID `0`, template `16_23` | [orchagent/port.h L286-L287](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port.h#L286-L287) |
| YANG | `PORT_LIST` has no `pt_*` leaf | [sonic-port.yang L32-L259](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-models/sonic-port.yang#L32-L259) |
| sonic-yang-mgmt | An unknown field raises `KeyError` in the translation; the table then fails with `All Keys are not parsed in PORT` | [sonic_yang_ext.py L255-L256](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-mgmt/sonic_yang_ext.py#L255-L256), [L425-L486](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-mgmt/sonic_yang_ext.py#L425-L486), [L561-L578](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-mgmt/sonic_yang_ext.py#L561-L578) |
| GCU | Target config validated in `StrictPatchSorter.sort()`: `Given patch will produce invalid config. Error: ...` | [generic_config_updater/patch_sorter.py L2402-L2416](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/patch_sorter.py#L2402-L2416) |
| `config reload` | Master validates the default `config_db.json` unless `-f`, and every named file | [config/main.py L1923-L1954, L2413-L2462](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L1923-L2462) |
| DPB | `config interface breakout` loads the full running config into sonic-yang first | [config/main.py L255-L261](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L255-L261), [config/config_mgmt.py L64-L81](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/config_mgmt.py#L64-L81) |
| Validated CLI | `ValidatedConfigDBConnector` uses `apply_patch(..., sort=False)` | [config/validated_config_db_connector.py L94-L103](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/validated_config_db_connector.py#L94-L103) |
| sonic-mgmt | `config_reload()` uses `config reload -y -f` when `-f` is supported | [tests/common/config_reload.py L445-L455](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/config_reload.py#L445-L455) |
| PT draft | Midpoint: shift the MCD stack right by 3 bytes and write the new MCD at the start (the option length does not change) | [draft-05 section 7](https://www.ietf.org/archive/id/draft-filsfils-spring-path-tracing-05.html#section-7), HbH-PT [section 9.1](https://www.ietf.org/archive/id/draft-filsfils-spring-path-tracing-05.html#section-9.1) |

### Branches

All links above are pinned to the code that sonic-buildimage master [37d21e6](https://github.com/sonic-net/sonic-buildimage/commit/37d21e618824151c4d1611d09e359ef465698a6e) builds (checked on 12/22/2026). The release branches were checked at the submodule commit of each branch head on the same day.

| Item | master | `202611` | `202605` | `202511` |
| ---- | ------ | -------- | -------- | -------- |
| sonic-buildimage head | [37d21e6](https://github.com/sonic-net/sonic-buildimage/commit/37d21e618824151c4d1611d09e359ef465698a6e) | [b8a8e7d](https://github.com/sonic-net/sonic-buildimage/commit/b8a8e7d407c7e24a01de0a95ca33dc3a2a6c097b) | [79de792](https://github.com/sonic-net/sonic-buildimage/commit/79de7921521804e24f42d13bccc43ac1f28b0fad) | [55f3b56](https://github.com/sonic-net/sonic-buildimage/commit/55f3b56dfbd1494d40085c954949607bdfeb2d24) |
| sonic-swss | [7bccf36](https://github.com/sonic-net/sonic-swss/commit/7bccf36f21bad27895f52c6872675f07a3640fb5) | [77f2a9c](https://github.com/sonic-net/sonic-swss/commit/77f2a9c663ed60c3da00e71e604d0d211f56263d) | [4adc1f7](https://github.com/sonic-net/sonic-swss/commit/4adc1f713fdcc57a9241a6786ad13c895f06f661) | [177c7a0](https://github.com/sonic-net/sonic-swss/commit/177c7a009f5e91a74665c9059773a0d6eff210d0) |
| PT code in portsorch/porthlpr/portmgrd | Yes | Yes, same | Yes, same | Yes, same |
| B-1 and B-2 code (see [Bugs](#bugs-and-gaps-found)) | Present | Present | Present ([portsorch.cpp L1441-L1458](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/portsorch.cpp#L1441-L1458)) | Present ([portsorch.cpp L1398-L1415](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/orchagent/portsorch.cpp#L1398-L1415)) |
| Extra ERR `Failed to parse configuration update for port <port>, skipping it` on a bad value | Yes | Yes | No (update dropped silently) | No (same) |
| `pt_*` leaves in `sonic-port.yang` | No | No | No | No |
| PT CLI (`config interface path-tracing`, `show interfaces path-tracing`) | No | No | No | No |
| `config reload -y` (no `-f`, no file) validates `/etc/sonic/config_db.json` with YANG | Yes ([L2413-L2455](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2413-L2455)) | Yes ([L2392-L2434](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L2392-L2434)) | No, only a named file ([L2215-L2221](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L2215-L2221)) | No, only a named file ([L2087-L2093](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/config/main.py#L2087-L2093)) |
| vs capability (TAM in object list, all port attributes implemented) | Yes | Yes | Yes | Yes |

So the module runs on all four branches. The expected results differ only where a case says so (TC-3.1 log line, TC-6.2).

## Existing Coverage and Gap Analysis

Checked on sonic-mgmt master [bfbbc14](https://github.com/sonic-net/sonic-mgmt/commit/bfbbc14dc803c5a1550c9f211d2e436a560c463b) on 12/22/2026: `git grep -n -i -E "path_tracing|pt_interface_id|pt_timestamp_template|PATH_TRACING"` returns nothing. `docs/testplan/srv6` has only `SRv6-phoenixwing-ptf-testplan.md` and `SRv6-static-ptf-testplan.md`; `docs/testplan/snappi/srv6_performance_test.md` is about SRv6 performance. A GitHub search of sonic-mgmt pull requests for "path tracing", `path_tracing` and `pt_interface_id` finds one related PR, [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) (open, tests only, no test plan).

| Source | What it covers | Gap |
| ------ | -------------- | --- |
| [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) (open since 10/25/2023, head [86a30af](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py)) | `tests/path_tracing/test_path_tracing_midpoint.py`, t1: scapy classes for MCD, HbH-PT and DOH-PT; skip unless `PATH_TRACING_CAPABLE` is `true`; three PTF cases (base forwarding, MCD push, two egress ports) | See the list after this table. Configures PT with the CLI of [sonic-utilities PR 2983](https://github.com/sonic-net/sonic-utilities/pull/2983), which was never merged. Its pre-commit check fails on flake8 (for example undefined `ipaddr` and `setup_info`); the code also uses an undefined `ingress_router_mac` |
| sonic-swss DVS [tests/test_port.py L356-L415](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_port.py#L356-L415) | Re-adds `Ethernet124` with PT fields on vs, then changes them; checks APPL_DB and ASIC_DB port attributes | The checks are inside `for fv in fvs: if fv[0] == ...` loops, so they also pass when the attribute is missing. No TAM check, so it does not see B-1. No YANG, GCU, reload, reboot or traffic |
| sonic-swss unit tests ([portsorch_ut.cpp L2601-L3110](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/portsorch_ut.cpp#L2601-L3110), [portmgr_ut.cpp L127-L203](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/portmgr_ut.cpp#L127-L203)) | Parse, SAI failure handling, unsupported capability on the set path, portmgrd copy | The unsupported case does not cover a new port (B-2) |

Use of [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) in this plan:

- Reused: the `MCD` and `HopByHopHdrPathTracing` scapy classes ([L21-L58](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L21-L58)), the capability fixture ([L84-L94](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L84-L94)), the neighbor discovery of `setup_info` ([L95-L139](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L95-L139)) and the three scenarios (TC-7.1, TC-7.2, TC-7.5).
- Changed, because the PR does not match the draft or cannot pass:
  1. `test_path_tracing` and `test_path_tracing_ecmp` send `ipv6_packet_no_hbh_pt()` (a packet without any HbH header) and expect an MCD in the output ([L342-L344](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L342-L344), [L394-L396](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L394-L396)). A midpoint updates an existing HbH-PT option; it does not add one. This plan sends a packet with an HbH-PT option and also checks that a packet without it is not changed (TC-7.3).
  2. The expected packet appends the MCD to the stack ([L230](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L230)) and masks extra bytes. The draft shifts the stack and writes the MCD at the start, so the length does not change ([section 7](https://www.ietf.org/archive/id/draft-filsfils-spring-path-tracing-05.html#section-7)). This plan checks the shift byte by byte.
  3. In `expected_mask_path_tracing_push_mcd_packet` the `None` arguments are replaced by `0` before the `is None` checks, so OIL and TTS are never masked ([L220-L246](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L220-L246)) and the check needs a zero timestamp.
  4. The DOH-PT class has `optlen` `4` ([L63](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L63)); the draft says 12. It is put in the Hop-by-Hop header ([L207](https://github.com/cscarpitta/sonic-mgmt/blob/86a30af40338f738ea3939417108f743d87fbf52/tests/path_tracing/test_path_tracing_midpoint.py#L207)), not in a Destination Options header.
  5. `test_path_tracing_ecmp` sends to the address of the first neighbor, so the packet has one egress port, and it checks only that port. TC-7.5 uses a prefix with several next hops and checks the OIF of each received packet against the port it arrived on.
  6. The capability fixture alone lets the cases run on KVM, where `PATH_TRACING_CAPABLE` is `true` but the kernel data plane does not push MCDs. Section 7 also requires `asic_type` not `vs`.

## Scope

### In scope

- STATE_DB capability, and behaviour on a platform without the capability.
- CONFIG_DB `PORT` fields `pt_interface_id` and `pt_timestamp_template`: set, change, disable (`None`), field removal, invalid values; propagation to APPL_DB and ASIC_DB, PT TAM life cycle.
- Interaction: PortChannel member ports, admin state, dynamic port delete and add, port breakout.
- YANG and GCU (add, replace, remove), `config reload` validation, YANG-validated CLI writes with `yang_config_validation` `enable` (including sonic-utilities issue [5219](https://github.com/sonic-net/sonic-utilities/issues/5219)).
- Persistence: `config save` and `config reload`, swss restart, swss warm restart, warm reboot, cold reboot.
- Data plane on PT-capable hardware: MCD push for IPv6 and SRv6 packets, interface ID, stack shift, timestamp template, ECMP and LAG egress, disable.

### Out of scope

- PT source and sink behaviour (the DUT is only a midpoint; SONiC has no source or sink feature).
- The value of the OIL (load) field: it needs a known egress load, see Q5.
- A CLI: none is merged. If one is added, its cases can be added to section 2 with the same DB checks.
- Multi-ASIC and VOQ chassis (see the matrix).

## Current Implementation Notes

These notes come from reading the code at the pinned commits. Items marked **Gap** are differences from the HLD that a test sees. B-x items are product bugs, listed in [Bugs and Gaps Found](#bugs-and-gaps-found).

1. **No CLI, no YANG.** See [Introduction](#introduction). The tests write CONFIG_DB with `sonic-db-cli` (the same as `config load` of a JSON file). The HLD error path "the CLI checks `path_tracing_capable` and returns an error" ([HLD L170-L172](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L170-L172)) does not exist; on an unsupported platform the value is accepted in CONFIG_DB and ignored by portsorch (TC-1.2).
2. **Gap: STATE_DB field name.** The HLD calls the field `path_tracing_capable` with the key `SWITCH_CAPABILITY:switch` ([HLD L323-L337](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L323-L337)). The code writes `PATH_TRACING_CAPABLE` in `SWITCH_CAPABILITY|switch` ([switchorch.h L27](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.h#L27), [orchdaemon.cpp L220](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L220)). The tests read the code name.
3. **Gap: interface ID 0.** The HLD CONFIG_DB and APPL_DB schema say `0-4095` ([HLD L266](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L266)); its YANG says `1..4095`. portsorch rejects `0` ([porthlpr.cpp L948-L951](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L948-L951)) and disables PT only with the string `None`, which is what `mod_entry(..., {'pt_interface_id': None})` of the unmerged CLI writes. The HLD YANG range would reject `None`, so with that YANG there is no YANG-valid way to disable PT except removing the field, and field removal does not disable (note 4).
4. **Gap: removing a field does not disable PT.** portmgrd writes the current CONFIG_DB fields to APPL_DB with `set`, which never deletes a field ([portmgr.cpp L186-L214](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/portmgr.cpp#L186-L214)). After `HDEL PORT|<port> pt_interface_id`, APPL_DB keeps the old value and portsorch never sees a change, so PT stays on in ASIC_DB until swss restarts (TC-2.7). This is the same for every PORT field, but for PT it means that the natural "remove the field" (and a GCU `remove`) does not turn the feature off.
5. **Template default not written.** A port object starts with template `16_23` ([port.h L286-L287](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port.h#L286-L287)), and the set path calls SAI only when the value differs ([portsorch.cpp L5761](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5761)). So `template3` on an existing port that never had another template leaves `SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE` absent from ASIC_DB (SAI default `16_23`). The tests use non-default templates for checks that must be able to fail.
6. **Template without interface ID is accepted.** The HLD YANG has `when "current()/../pt_interface_id"` on the template ([HLD L489-L494](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L489-L494)). portsorch programs a template without an interface ID (TC-2.8).
7. **A bad value drops the whole update.** For an existing port, a parse error drops the whole APPL_DB update of that port ([portsorch.cpp L4819-L4830](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4819-L4830)). portmgrd sends all CONFIG_DB fields of the port on every change, so while a bad PT value is in CONFIG_DB every other change of that port (`fec`, `speed`, ...) is dropped too (TC-3.2). At start the whole port is dropped and the init comparison removes the SAI port ([L4795-L4806](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4795-L4806), [L4838-L4863](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4838-L4863)), TC-3.3.
8. **Gap: missing YANG blocks GCU, DPB and default `config reload`.** sonic-yang-mgmt fails the whole `PORT` table on an unknown field (see [Source references](#source-references)). While any port has a `pt_*` field: every GCU `apply-patch`/`replace`/`rollback` fails, because GCU validates the full target config (TC-5.4); `config interface breakout` fails in `load_ConfigMgmt()` (TC-4.4); on master and `202611`, `config reload -y` without `-f` aborts (TC-6.2). A leftover PT field therefore breaks other test modules on a shared DUT; the restore in [Setup and Restore](#setup-and-restore) is mandatory.
9. **YANG-validated CLI writes and sonic-utilities issue [5219](https://github.com/sonic-net/sonic-utilities/issues/5219).** With `yang_config_validation` `enable`, many `config` commands write through `ValidatedConfigDBConnector`, which calls GCU with `sort=False` ([validated_config_db_connector.py L94-L103](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/validated_config_db_connector.py#L94-L103)). Since [sonic-utilities PR 4317](https://github.com/sonic-net/sonic-utilities/pull/4317) (a GCU debug "path trace" option, not related to SRv6 Path Tracing) that path skips the YANG validation (issue [5219](https://github.com/sonic-net/sonic-utilities/issues/5219), open). So today these commands still work while `pt_*` fields are in CONFIG_DB. The fix under review, [sonic-utilities PR 5220](https://github.com/sonic-net/sonic-utilities/pull/5220), validates the full target config again; with it, and without the YANG leaves, every validated command fails while a `pt_*` field exists (TC-5.5).
10. **The swss DVS test re-adds the port with PT fields**, which is the path of B-1; its loop checks cannot fail on a missing attribute (see the coverage table).

## Testbed and Applicability

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t0` or `vms-kvm-t1-lag` (vs) | Sections 1 to 6, except TC-1.2, TC-4.4 (only if `BREAKOUT_CFG` exists), TC-4.5 and TC-6.6 (best effort). The vs SAI reports the capability and ASIC_DB shows all PT attributes and TAM objects (see [Capability](#capability)). TC-3.3 and TC-4.3 are disruptive and run only on a KVM testbed of one user |
| Physical t0, t1 or t1-lag with PT-capable HW | All sections. Section 7 needs this. The HLD lists Cisco Silicon One (the ASIC of the Cisco 8000 platforms), Cisco Light Speed, Broadcom Jericho and Jericho2 and Marvell as PT-capable ASICs ([HLD L59-L72](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L59-L72)); which SONiC SAI builds implement it was not verified (Q1) |
| Physical platform whose SAI does not report the capability | TC-1.2 (and TC-4.5 on a DUT of one user) |
| PTF | Section 7 sends and captures packets on the PTF ports, as `tests/srv6` does |

Neighbor type does not matter for sections 1 to 6 (no protocol change). Section 7 uses only the PTF and the BGP routes of the topology.

## Setup and Restore

### Test constants

| Item | Value | Why |
| ---- | ----- | --- |
| `PORT_A`, `PORT_B` | Two front-panel ports chosen at run time: on t0 and t1-lag the first member of the first and of the second PortChannel; on t1 the first two ports to T2 neighbors. Neither may have a `pt_*` field at start | PortChannel members also serve TC-4.1 |
| `PORT_C` | A front-panel port that is not a PortChannel member and not `PORT_A`/`PORT_B`, with CONFIG_DB `admin_status` `up` and oper status `up` at start | TC-3.2 (`fec` change), TC-4.2 (admin down and up) |
| `PT_PORTS` | The set of every port the module writes a `pt_*` field to (`PORT_A`, `PORT_B`, `PORT_C`, `PORT_D` and the upstream ports and LAG members of TC-7.5 and TC-7.6). A port is added to the set before its first write | Restore and S6 cover exactly these ports |
| `LO_TEST` | The first name in `Loopback9000`..`Loopback9099` that is neither a `LOOPBACK_INTERFACE` key nor a kernel netdev at start | TC-5.5; never a loopback that existed before |
| Interface IDs | `2741` (0xAB5: three different nibbles, above 255 so a truncation to 8 bits is seen), `1`, `4095`, `130` | Boundaries and non-default values |
| Templates | `template2` and `template4` (non-default), `template1`, `template3` | Note 5 |
| Poll limits (this plan's choice) | APPL_DB 30 s, ASIC_DB 60 s, polled every 1 s with `wait_until` | As in our other plans |

### Standard checks

| Check | How |
| ----- | --- |
| **S1 port OID** | `sonic-db-cli COUNTERS_DB hget COUNTERS_PORT_NAME_MAP <port>`; read it again after any restart |
| **S2 port PT state(port, id, type)** | `sonic-db-cli ASIC_DB hgetall "ASIC_STATE:SAI_OBJECT_TYPE_PORT:<S1>"`: `SAI_PORT_ATTR_PATH_TRACING_INTF` = `<id>`; `SAI_PORT_ATTR_TAM_OBJECT` = `1:<S3 TAM>` when id > 0, `0:null` when PT was disabled, absent when PT was never enabled; `SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE` = `<type>` (absent is accepted only for `_16_23` on a port that never had another template, note 5) |
| **S3 PT TAM(n)** | Find the `SAI_OBJECT_TYPE_TAM_INT` keys with `SAI_TAM_INT_ATTR_TYPE` = `SAI_TAM_INT_TYPE_PATH_TRACING`. n = 1: exactly one, with the attributes of the [data model](#data-model); its `SAI_TAM_INT_ATTR_REPORT_ID` is a `SAI_OBJECT_TYPE_TAM_REPORT` with type `SAI_TAM_REPORT_TYPE_VENDOR_EXTN`; exactly one `SAI_OBJECT_TYPE_TAM` has `SAI_TAM_ATTR_INT_OBJECTS_LIST` = `1:<that INT>`. n = 0: no such `TAM_INT`, and the `TAM` and `TAM_REPORT` OIDs recorded at n = 1 are gone. Other TAM objects (other features) are recorded at start and must be unchanged |
| **S4 APPL_DB** | `sonic-db-cli APPL_DB hgetall "PORT_TABLE:<port>"` has the CONFIG_DB values of `pt_interface_id` and `pt_timestamp_template` |
| **S5 logs** | LogAnalyzer around each case: no `ERR` from orchagent or syncd except the expected ones of the case. Expected NOTICE lines (default orchagent level, [portsorch.cpp L5743-L5746, L5776-L5779](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5743-L5779), [L12050-L12120](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L12050-L12120), [L12141-L12167](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L12141-L12167)): `Set port <port> Intf ID to <id>`, `Set port <port> Timestamp Template to <value>`, `Created TAM Report object <hex> for Path Tracing`, `Created TAM INT object <hex> for Path Tracing`, `Created TAM object <hex> for Path Tracing`, `Removed TAM <hex>`, `Removed TAM INT <hex>`, `Removed TAM Report <hex>`. The capability lines `Path Tracing is supported` / `is not supported` are INFO and not in syslog by default; the tests do not use them |
| **S6 clean** | For every port in `PT_PORTS`: no `pt_*` field in CONFIG_DB and APPL_DB; S2 shows `PATH_TRACING_INTF` absent or `0`, `TAM_OBJECT` absent or `0:null`, `TIMESTAMP_TYPE` absent or `_16_23`. S3(0). `PORT_C` `fec` and `admin_status` as recorded. Running CONFIG_DB equal to the start snapshot (`sonic-cfggen -d --print-data`, compared table by table). `/etc/sonic/config_db.json` hash as recorded. `DEVICE_METADATA\|localhost` `yang_config_validation` and STATE_DB `WARM_RESTART_ENABLE_TABLE\|swss` `enable` as recorded (value, or absent). No `LO_TEST` in `LOOPBACK_INTERFACE` |

### Restore on a shared DUT

| Artifact written | Restore step | Verified by |
| ---------------- | ------------ | ----------- |
| CONFIG_DB `pt_*` fields, every port in `PT_PORTS` | Capability `true`: write `None` to both fields and wait (60 s at most) until S2 shows `PATH_TRACING_INTF` absent or `0` and `TAM_OBJECT` absent or `0:null` (a port that never got PT keeps no attribute: the setters run only when the value changes, [portsorch.cpp L5690, L5761](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5690-L5761)), and S3(0). Capability `false`: no wait (portsorch ignores the write, TC-1.2). Then `HDEL` both fields in a `finally`, so the fields are removed even if the wait fails; the wait failure fails the teardown. Only `HDEL` would leave PT on (note 4) | S6 |
| APPL_DB `pt_*` fields (`None` left by the step above) | `sonic-db-cli APPL_DB hdel "PORT_TABLE:<port>" pt_interface_id pt_timestamp_template`. This edits the hash only; orchagent gets no notification, and the value `None` is the disabled state anyway | S6 |
| `PORT_C` `fec` | Write the recorded value; if the field was absent, write the value that ASIC_DB showed (`SAI_PORT_FEC_MODE_NONE` -> `none`, ...) and then `HDEL` it | S6 |
| Running CONFIG_DB (changed by every `config reload` and reboot case: a reload flushes CONFIG_DB and loads a file, [config/main.py L2548-L2580](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2548-L2580)) | At start, `config save -y /etc/sonic/config_db.pt_running.json` (writes the running config to that file, [L2086-L2096](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2086-L2096)). After each case that reloads or reboots, and at module end if any did, `config reload -y -f /etc/sonic/config_db.pt_running.json`. A named file is YANG-validated on all four branches, so the module validates the snapshot at start with the same `sonic_yang` load and `validate_data_tree()` that `config reload` uses ([L1923-L1954](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L1923-L1954)) and skips the reload and reboot cases if it fails | S6 (running CONFIG_DB) |
| `/etc/sonic/config_db.json` (section 6 runs `config save`) | Copy to `/etc/sonic/config_db.json.pt_bak` at start; copy it back after the running config is restored, and compare the sha256. The running config and the saved file are restored separately: they can differ at start | S6 (file hash) |
| STATE_DB `WARM_RESTART_ENABLE_TABLE\|swss` `enable` (TC-6.5) | Record value and presence at start. In `finally`: write the recorded value, or delete the field if it was absent. `config warm_restart disable` writes `false` and is not used for the restore ([config/main.py L4819-L4845](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L4819-L4845)) | S6 |
| `PORT_C` `admin_status` (TC-4.2) | Write the recorded value (`up`, by the choice of `PORT_C`) | S6; `PORT_C` oper up |
| `DEVICE_METADATA\|localhost` `yang_config_validation` (TC-5.5) | Write the recorded value, or `HDEL` if it was absent | S6 |
| `LO_TEST` (TC-5.5) | `config loopback del <LO_TEST>` only if the case created it (the name did not exist at start); never another loopback, because the delete also removes its addresses ([config/main.py L10133-L10149](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L10133-L10149)) | S6 |
| Ports deleted and re-added (TC-3.3, TC-4.3, TC-4.4), BREAKOUT_CFG | The running-config restore above (`config reload -y -f /etc/sonic/config_db.pt_running.json`) | All recorded ports in ASIC_DB and `admin_status` as recorded; S6 |

The module records at start: the non-PT TAM objects, the running CONFIG_DB snapshot, the hash of `config_db.json`, `yang_config_validation`, the swss warm-restart flag, `fec` and `admin_status` of `PORT_C`, the ASIC_DB port count and `LO_TEST`. If any port already has a `pt_*` field or a PT `TAM_INT` exists, the module fails at start with the list of ports: the TAM is shared, so the S3 counts would not hold, and the module must not change another user's PT configuration. Restore runs in a fixture `finally` and its checks run after it, so a failed case still restores. A leftover `pt_*` field breaks GCU and DPB for later modules (note 8), so the module fails at teardown if S6 does not pass.

## Test Cases

Unless a case says otherwise, a case starts with S6 true and ends with the restore and S6. "Write" means `sonic-db-cli CONFIG_DB hset "PORT|<port>" <field> <value>`. Each expected ASIC_DB value is polled with the limits above. "Unchanged" means the CONFIG_DB, APPL_DB and ASIC_DB values of the case ports, and S3, are the same as before the step.

### 1. Capability

#### TC-1.1 Capability is reported

1. `sonic-db-cli STATE_DB hget "SWITCH_CAPABILITY|switch" PATH_TRACING_CAPABLE`.

Expected: the value is `true` or `false`; an empty value fails the case (portsorch always writes the field, [portsorch.cpp L674-L694](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L674-L694)). On vs it is `true` (see [Capability](#capability)). On hardware it is recorded and compared with the platform list of Q1. The sections that need the capability use this value to select themselves; they do not skip on an empty value.

#### TC-1.2 Platform without the capability ignores the configuration

HW only, on a platform where TC-1.1 gives `false`.

1. Write `pt_interface_id` `2741` and `pt_timestamp_template` `template2` to `PORT_A`.

Expected:

- CONFIG_DB and APPL_DB have both values (S4): nothing above portsorch checks the capability (note 1).
- ASIC_DB is unchanged for `PORT_A` (S2: no `PATH_TRACING_INTF`, `TAM_OBJECT`, `TIMESTAMP_TYPE`) and S3(0).
- Syslog has WARNING `Failed to set Path Tracing Interface ID: Path Tracing is not supported by the switch` ([portsorch.cpp L5681-L5687](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5681-L5687)) and no ERR.
- Exactly one such WARNING per write and no `Failed to set Path Tracing Timestamp Template` WARNING: the task is erased at the first PT field, not retried ([portsorch.cpp L5681-L5687](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5681-L5687)). A second write (`pt_interface_id` `130`) gives exactly one more WARNING.

What makes it fail: a PT attribute or a PT TAM object in ASIC_DB, repeated WARNING lines (a retry loop), an orchagent ERR or restart, `PORT_A` oper status changing.

### 2. CONFIG_DB to APPL_DB and ASIC_DB

#### TC-2.1 Enable with an interface ID only

1. Record S1 and S3(0). Write `pt_interface_id` `2741` to `PORT_A`.

Expected: S4; S2(`PORT_A`, `2741`, `_16_23`); S3(1) and `PORT_A` `TAM_OBJECT` = `1:<S3 TAM>`; NOTICE lines `Created TAM Report object`, `Created TAM INT object`, `Created TAM object` (once each) and `Set port <PORT_A> Intf ID to 2741`. Fails if the interface ID is truncated (for example `181` = 0xB5), the TAM is missing or created twice.

#### TC-2.2 Enable with a non-default template

1. Write `pt_interface_id` `130` and `pt_timestamp_template` `template2` to `PORT_B` (one `hset` with both fields).

Expected: S2(`PORT_B`, `130`, `SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_12_19`); NOTICE `Set port <PORT_B> Timestamp Template to template2`.

#### TC-2.3 All templates

1. On `PORT_B` from TC-2.2, write `pt_timestamp_template` `template1`, `template4`, `template3`, `template2`, in this order, waiting for ASIC_DB after each.

Expected: `TIMESTAMP_TYPE` = `_8_15`, `_20_27`, `_16_23`, `_12_19`. `template3` is written to SAI here because the current value differs (note 5). Interface ID and TAM unchanged.

#### TC-2.4 Change the interface ID while enabled

1. From TC-2.1, record the S3 OIDs. Write `pt_interface_id` `1`, then `4095` to `PORT_A`.

Expected: `PATH_TRACING_INTF` = `1`, then `4095`; S3 OIDs and `TAM_OBJECT` unchanged (the port already has the TAM, [portsorch.cpp L11869-L11880](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L11869-L11880)); no new `Created TAM` line.

#### TC-2.5 Two ports share one PT TAM

1. Enable `PORT_A` (TC-2.1) and `PORT_B` (TC-2.2).

Expected: S3(1) (not 2); both ports have `TAM_OBJECT` = `1:<S3 TAM>`.

#### TC-2.6 Disable with `None`

1. From TC-2.5, write `pt_interface_id` `None` to `PORT_A`.
2. Write `pt_interface_id` `None` to `PORT_B`.
3. Write `pt_timestamp_template` `None` to `PORT_B`.

Expected:

- Step 1: `PORT_A` `PATH_TRACING_INTF` = `0`, `TAM_OBJECT` = `0:null`; S3(1) with the same OIDs (still used by `PORT_B`); NOTICE `Set port <PORT_A> Intf ID to 0`.
- Step 2: same for `PORT_B`; S3(0) and the NOTICE lines `Removed TAM`, `Removed TAM INT`, `Removed TAM Report` ([portsorch.cpp L11916-L11950](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L11916-L11950)); `TIMESTAMP_TYPE` of `PORT_B` still `_12_19`.
- Step 3: `PORT_B` `TIMESTAMP_TYPE` = `_16_23` (`None` = `template3`).

Fails if a TAM object is removed while a port still uses it, or left after the last port.

#### TC-2.7 Removing the field does not disable PT

This case records the behaviour of note 4; see Q3 for the intended behaviour.

1. From TC-2.1, `sonic-db-cli CONFIG_DB hdel "PORT|<PORT_A>" pt_interface_id`. Wait 30 s.

Expected (current code): CONFIG_DB has no `pt_interface_id`; APPL_DB still has `2741`; ASIC_DB unchanged (`PATH_TRACING_INTF` `2741`, TAM attached); no `Set port ... Intf ID` line. The case then restores with `None` as in [Restore](#restore-on-a-shared-dut). If Q3 decides that removal must disable, this case changes to expect TC-2.6 step 1 results.

#### TC-2.8 Template without an interface ID

1. Write only `pt_timestamp_template` `template4` to `PORT_A`.

Expected (current code, note 6): `TIMESTAMP_TYPE` = `_20_27`; `PATH_TRACING_INTF` and `TAM_OBJECT` as before the step (absent, or `0` and `0:null` after an earlier enable and restore; a template write does not touch them, [portsorch.cpp L5750-L5781](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5750-L5781)); no TAM attached; S3(0). If the YANG of the HLD is merged, this configuration is rejected by YANG (TC-5.3) but still accepted by a direct CONFIG_DB write.

### 3. Invalid values

#### TC-3.1 Invalid values are rejected without side effects

From TC-2.2 (`PORT_B` `130`, `template2`). Write each row alone, check, then write the valid value back before the next row.

| Field | Value | Expected ERR (stable tokens) |
| ----- | ----- | --------------------------- |
| `pt_interface_id` | `0` | `Failed to parse field(pt_interface_id)` and `Out of range Path Tracing Interface ID: 0` (Gap: the HLD schema allows 0, note 3) |
| `pt_interface_id` | `4096` | `Failed to parse field(pt_interface_id)` and `Out of range Path Tracing Interface ID: 4096` |
| `pt_interface_id` | `65536`, `-1`, `abc`, `""`, `12a` | `Failed to parse field(pt_interface_id)` |
| `pt_interface_id` | `0x10`, `010` | None: accepted as `16` and `8`. `to_uint()` converts with base 0 ([converter.h L14-L35](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L14-L35)); Gap G-7, the schema says `1*4DIGIT`. Expected: `PATH_TRACING_INTF` `16`, then `8`; APPL_DB keeps the string |
| `pt_timestamp_template` | `template5`, `Template1`, `""` | `Failed to parse field(pt_timestamp_template): invalid value(<value>)` |

Expected for each row except `0x10`/`010`: APPL_DB has the invalid value (portmgrd does not validate); ASIC_DB of `PORT_B` unchanged (`130`, `_12_19`, TAM attached) and S3 OIDs unchanged; the ERR line above from orchagent ([porthlpr.cpp L938-L1003](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L938-L1003)). On master and `202611` also ERR `Failed to parse configuration update for port <PORT_B>, skipping it` ([portsorch.cpp L4826](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4826)); not on `202605` and `202511`. After the valid value is written back, ASIC_DB is still the same and orchagent is running. The ERR lines are added to the LogAnalyzer expected list for this case only.

#### TC-3.2 A bad PT value blocks other updates of the port

KVM only: it changes FEC on a port.

1. Record `fec` of `PORT_C` in CONFIG_DB and `SAI_PORT_ATTR_FEC_MODE` in ASIC_DB. Write `pt_interface_id` `4096` to `PORT_C`.
2. Write `fec` `rs` to `PORT_C`. Wait 30 s.
3. Write `pt_interface_id` `2741` to `PORT_C`.

Expected: after step 2, APPL_DB has `fec` `rs` but ASIC_DB `SAI_PORT_ATTR_FEC_MODE` is unchanged (the whole update was dropped, note 7). After step 3, `SAI_PORT_ATTR_FEC_MODE` = `SAI_PORT_FEC_MODE_RS` and S2(`PORT_C`, `2741`, `_16_23`). Restore `fec` and PT. This case documents that one bad optional field blocks the port's other settings; see Q4.

#### TC-3.3 Invalid value in the saved configuration

Disruptive. KVM testbed of one user only.

1. Back up `config_db.json`. Add `"pt_interface_id": "4096"` to `PORT_A` in `/etc/sonic/config_db.json`.
2. When the system is up (`config reload` refuses to run while the system starts), `config reload -y` (no `-f`).
3. `config reload -y -f`.

Expected:

- Step 2, master and `202611`: exits non-zero before any service stops, with `/etc/sonic/config_db.json fails YANG validation! Error:` and `All Keys are not parsed in PORT` (unknown leaf, note 8); CONFIG_DB unchanged. `202605` and `202511`: the default file is not validated (see [Branches](#branches)) and the reload runs; continue with the step 3 result.
- Step 3 (derived from code, [portsorch.cpp L4795-L4806, L4838-L4863](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4795-L4863)): ERR `Failed to parse field(pt_interface_id)`; on master and `202611` also `Failed to parse configuration for port <PORT_A>, skipping it`; `PORT_A` is not in ASIC_DB (port count = recorded count - 1) because its lanes are not in the parsed configuration. The case records whether the other ports and the BGP sessions come up (the plan does not predict whether `PortInitDone` is sent without the `PORT_A` host interface).
- Restore: the saved-file backup and the running-config restore of [Restore](#restore-on-a-shared-dut); port count as recorded.

### 4. Interaction

#### TC-4.1 PortChannel member ports

t0 or t1-lag (KVM and HW). `PORT_A` and `PORT_B` are members of two PortChannels.

1. Write `pt_interface_id` `2741` to `PORT_A` and `130` to `PORT_B`.
2. Only where the PortChannel of `PORT_A` has at least two members (t1-lag), so that it stays up: `config portchannel member del <PC of PORT_A> <PORT_A>`; then `config portchannel member add <PC of PORT_A> <PORT_A>`. On t0 (one member per PortChannel) the case is step 1 only.

Expected: S2 for both ports after step 1; the LAG object has no PT attribute (`ASIC_STATE:SAI_OBJECT_TYPE_LAG:*` has no `PATH_TRACING` field). After each command of step 2, `PORT_A` S2 is unchanged (`2741`, same TAM) and S3 OIDs unchanged (LAG membership code does not touch PT; the only PT callers are listed in [Source references](#source-references)); the PortChannel stays oper up and `PORT_A` is `selected` in `teamdctl <PC> state` again within 90 s of the add (this plan's choice: three LACP slow periods of 30 s).

#### TC-4.2 Admin down and up

`PORT_C` is admin `up` and oper `up` at start (see [Test constants](#test-constants)); its `admin_status` is restored in `finally`.

1. Write `pt_interface_id` `130` and `pt_timestamp_template` `template2` to `PORT_C`. `config interface shutdown <PORT_C>`, then `config interface startup <PORT_C>`.

Expected: S2(`PORT_C`, `130`, `_12_19`) and S3 OIDs unchanged after each step; `PORT_C` oper up again within 60 s of the startup (this plan's choice). On t1, where every port has a BGP neighbor, this case runs only on a testbed of one user.

#### TC-4.3 Dynamic port delete and re-add with PT fields

Disruptive. KVM testbed of one user only (the same flow as the sonic-swss DVS test). Checks B-1.

1. Enable `PORT_B` with `130` (set path, reference). Choose `PORT_D`, a port that is not a PortChannel member; remove the CONFIG_DB rows that reference it (`VLAN_MEMBER`, `INTERFACE`, `BUFFER_PG`, `BUFFER_QUEUE`, `PORT_QOS_MAP`, `QUEUE`, `CABLE_LENGTH` field; match the port name as a whole key component, so that `Ethernet4` does not also match `Ethernet40`), shut it down, record its `PORT` entry, and delete `PORT|<PORT_D>`. Wait until ASIC_DB has one port less.
2. Write the recorded `PORT` entry back with `pt_interface_id` `2741` and `pt_timestamp_template` `template2` in the same `hset`.

Expected: a new port OID (S1 read again) with `PATH_TRACING_INTF` `2741`, `TIMESTAMP_TYPE` `_12_19` and `TAM_OBJECT` = `1:<S3 TAM>` (same TAM as `PORT_B`; S3(1)). Current code (B-1): `TAM_OBJECT` is missing on the new port; the reference port `PORT_B` shows the check can see it. The case is reported as a failure until B-1 is fixed; a conditional mark needs an issue for B-1 (Q2). Restore: the running-config restore of [Restore](#restore-on-a-shared-dut).

#### TC-4.4 Port breakout while a PT field exists

Runs where CONFIG_DB has `BREAKOUT_CFG` for a port that has a second mode in `platform.json` (the vs `platform.json` lists `1x400G` and `8x50G`; whether the KVM testbed configuration has `BREAKOUT_CFG` was not checked, Q6). Port of one user only.

1. Write `pt_interface_id` `2741` to `PORT_A` (not the breakout port).
2. `sudo config interface breakout <port> <other mode> -y -f`.

Expected without the YANG leaves (all branches today): exits non-zero with `Failed to load the config. Error: ConfigMgmt Class creation failed` and no `PORT` row changes ([config/main.py L255-L261](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L255-L261)). With the YANG leaves: the breakout completes, `PORT_A` keeps S2, the new ports have no PT attribute. Restore the mode with the reverse breakout, or with the running-config restore if step 2 changed ports.

#### TC-4.5 New port on a platform without the capability

HW without the capability (TC-1.1 `false`), port of one user only, after B-2 is fixed. Checks B-2.

1. As TC-4.3 step 1 and 2 with `pt_interface_id` `2741`.

Expected: the port is created with no PT attribute, WARNING `Failed to set Path Tracing Interface ID: Path Tracing is not supported by the switch`, other attributes (speed, lanes) as in the entry. Current code (B-2): the `continue` at [portsorch.cpp L1438-L1444](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L1438-L1444) skips the attribute list of this port, so `create_ports()` gets fewer attribute lists than ports. The result is undefined (derived from code); do not run this case on a shared DUT before the fix.

### 5. YANG and GCU

The expected result depends on whether the image has the leaves. The module checks `grep -c pt_interface_id /usr/local/yang-models/sonic-port.yang` at start (0 on all branches today). With 0, the "without leaves" result is expected; otherwise the "with leaves" result. So no mark is needed.

#### TC-5.1 GCU add

1. `config apply-patch` with `[{"op": "add", "path": "/PORT/<PORT_A>/pt_interface_id", "value": "2741"}, {"op": "add", "path": "/PORT/<PORT_A>/pt_timestamp_template", "value": "template2"}]`.

Expected without leaves: exit non-zero, output has `Given patch will produce invalid config` and `All Keys are not parsed in PORT`; CONFIG_DB unchanged. With leaves: exit 0 and the TC-2.2 checks pass for `PORT_A`.

#### TC-5.2 GCU replace and remove

With leaves only.

1. From TC-5.1, `replace` `/PORT/<PORT_A>/pt_interface_id` with `4095` and `pt_timestamp_template` with `template4`.
2. `remove` both fields.

Expected: step 1, S2(`PORT_A`, `4095`, `_20_27`). Step 2: CONFIG_DB has no `pt_*` field; ASIC_DB keeps `4095` (note 4, the same as TC-2.7). The plan asks in Q3 whether a GCU remove should disable PT; this step follows that answer.

#### TC-5.3 YANG range and enum

With leaves only. One `add` patch per row.

| Patch value | Expected |
| ----------- | -------- |
| `pt_interface_id` `1`, `4095` | Accepted |
| `pt_interface_id` `0`, `4096`, `abc` | Rejected, CONFIG_DB unchanged |
| `pt_interface_id` `None` | Rejected by the HLD range; note 3, Q3 |
| `pt_timestamp_template` `template5` | Rejected |
| `pt_timestamp_template` `template1` without `pt_interface_id` | Rejected (`when` in the HLD YANG) |

The leaves in [sonic-buildimage PR 16758](https://github.com/sonic-net/sonic-buildimage/pull/16758) may differ from the HLD (the HLD uses `int16` with range `1..4095`); the table follows the merged model when it exists.

#### TC-5.4 A PT field blocks unrelated GCU patches

1. Write `pt_interface_id` `2741` to `PORT_A` with `sonic-db-cli`.
2. `config apply-patch` with `[{"op": "add", "path": "/PORT/<PORT_C>/description", "value": "pt-gcu-check"}]`.

Expected without leaves: exit non-zero with `Given patch will produce invalid config` and `All Keys are not parsed in PORT`, although the patch does not touch PT; `PORT_C` description unchanged. With leaves: exit 0. Restore the description. This shows why the restore is mandatory (note 8).

#### TC-5.5 YANG-validated CLI with a PT field present

Config mode: `yang_config_validation` `enable` (record and restore).

1. Write `pt_interface_id` `2741` to `PORT_A`. `config yang_config_validation enable`.
2. `config loopback add <LO_TEST>`.

Expected (note 9):

| Image | Step 2 |
| ----- | ------ |
| Without [sonic-utilities PR 5220](https://github.com/sonic-net/sonic-utilities/pull/5220) (all branches on 12/22/2026) | Exit 0, `LOOPBACK_INTERFACE\|<LO_TEST>` created. The YANG check is skipped (issue [5219](https://github.com/sonic-net/sonic-utilities/issues/5219)) |
| With [sonic-utilities PR 5220](https://github.com/sonic-net/sonic-utilities/pull/5220), without the leaves | Exit non-zero, `Given patch will produce invalid config`; `<LO_TEST>` not created |
| With the leaves | Exit 0, `<LO_TEST>` created |

No version string shows whether an image has the fix. Until [sonic-utilities PR 5220](https://github.com/sonic-net/sonic-utilities/pull/5220) merges, the case asserts the first row on all branches; after it merges, the case asserts the second row on images that build a sonic-utilities commit with the fix (Q7). Restore `<LO_TEST>` (only if this case created it) and `yang_config_validation`.

### 6. Persistence and Restart

Each case starts from `PORT_A` = `2741`/`template4` and `PORT_B` = `130`/`template2` (both fields written for both ports, so that the saved file has them; `config save` writes only the fields in CONFIG_DB, it does not add SAI defaults) unless it says otherwise, and checks after recovery: S1 again, S2 for both ports, S3(1) with no duplicate PT `TAM_INT`, S4. OIDs are not compared across a restart.

#### TC-6.1 `config save` and `config reload -f`

1. Back up `config_db.json`. `config save -y`; check the file has both fields for both ports.
2. `config_reload(duthost, safe_reload=True)` (runs `config reload -y -f`).

Expected: the checks above. B-1 note: on a platform where SAI does not create the ports at switch init, the ports are created by `addPortBulk()` and `TAM_OBJECT` is missing (B-1); on vs the ports exist at init (the vs SAI creates them from the lane map when the switch is created), so this case passes on KVM (derived from code).

#### TC-6.2 `config reload -y` without `-f` while PT fields are saved

1. From TC-6.1 step 1, `config reload -y`.

Expected: `202605` and `202511`: the reload runs and the checks of TC-6.1 pass. Master and `202611`, without the leaves: exit non-zero with `fails YANG validation` and `All Keys are not parsed in PORT`, before any service stops; services and DBs unchanged. With the leaves: as `202605`. This is the per-branch table of [Branches](#branches).

#### TC-6.3 `config reload` without `config save`

1. With the saved file without PT fields (backup), enable both ports, then `config_reload(duthost, safe_reload=True)`.

Expected: S6 for the DB part (no `pt_*` fields, no PT attributes, S3(0)). This proves that TC-6.1 reads the saved file.

#### TC-6.4 swss restart

1. Enable both ports without `config save`. `sudo systemctl restart swss`; wait for the critical services.

Expected: the checks above (CONFIG_DB stays in Redis; portsyncd copies it at start). The TAM objects are new.

#### TC-6.5 swss warm restart

KVM best effort, HW.

1. Record STATE_DB `WARM_RESTART_ENABLE_TABLE|swss` `enable` (value or absent). `sudo config warm_restart enable swss`; `sudo systemctl restart swss`. Wait (300 s at most, this plan's choice) for STATE_DB `WARM_RESTART_TABLE|orchagent` `state` = `reconciled`. In `finally`, restore the recorded `enable` value or presence (not `config warm_restart disable`, which writes `false` even if the flag was `true` or absent before).

Expected: the checks above; exactly one PT `TAM_INT`, `TAM`, `TAM_REPORT` (no leak from the new view); in `/var/log/swss/sairedis.rec`, after the `APPLY_VIEW` record, no `create` or `remove` of `SAI_OBJECT_TYPE_TAM*` and no `set` of a `PATH_TRACING` port attribute. OIDs are recorded, not compared (orchagent creates a new view).

#### TC-6.6 Warm reboot

HW t0 (KVM best effort).

1. Save with `PORT_A` = `2741`/`template4`. Then write `PORT_A` `pt_interface_id` `1` without saving. `sudo warm-reboot`.

Expected: `PORT_A` = `1` (CONFIG_DB comes from the Redis dump on a warm boot, not from `config_db.json`; this is what makes the case able to fail); the checks above; data plane loss within the sonic-mgmt warm-reboot limit (0 s by default for `warm-reboot` on hardware, 215 s on KVM, or the `--reboot_limit` of the run, [advanced_reboot.py L149-L155](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/fixtures/advanced_reboot.py#L149-L155)). A fast reboot also restores CONFIG_DB from the Redis dump, so the same `PORT_A` = `1` result applies; it is not a separate case.

#### TC-6.7 Cold reboot

1. As TC-6.6 step 1, then `sudo reboot`.

Expected: `PORT_A` = `2741` (the saved value; the unsaved `1` is lost); the checks above.

### 7. Data Plane (PT-capable HW)

Runs only when TC-1.1 gives `true`, `asic_type` is not `vs` and the platform is in the list of Q1. KVM is excluded: vs programs ASIC_DB but the kernel data plane does not push MCDs, so the cases would fail there for a test-bed reason.

#### Packets

Built with the reused classes of [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486), corrected as listed in [Existing Coverage](#existing-coverage-and-gap-analysis):

```text
Ether(dst=router_mac)
/ IPv6(src=<downstream neighbor>, dst=<target>, nh=0, hlim=64)
/ IPv6ExtHdrHopByHop(options=[HbH-PT(otype=PT_OPT_TYPE, optlen=36, mcdstack=MCD[0..11])])
/ [IPv6ExtHdrSegmentRouting(...)]                       (TC-7.8 only)
/ IPv6ExtHdrDestOpt(options=[DOH-PT(otype=0x13, optlen=12, t64, session_id=1, if_id=100, if_ld=0)])
/ UDP(sport, dport=5000) / payload
```

- `PT_OPT_TYPE` = `0x32` as in the PR (the draft has no assigned value yet; Q8).
- HbH header = 2 + 2 + 36 = 40 bytes (8-byte aligned, no padding); 36 bytes = 12 MCDs, the 38-byte option the draft recommends.
- Input MCD[i] for i = 0..11 = OIF `0x100 + i`, OIL `0x5`, TTS `0x10 + i`: no MCD is zero, so a missing shift or a wrong position is visible.
- Expected output: Ether src/dst and IPv6 `hlim` masked; MCD[0] = OIF of the egress port, OIL and TTS masked; MCD[1..11] = input MCD[0..10] byte for byte; option length and packet length unchanged; everything else unchanged.
- `target`: the IPv6 address of an upstream neighbor (one egress port) or a BGP-learned IPv6 prefix with several next hops (TC-7.5, TC-7.6).

#### TC-7.1 PT disabled: option unchanged

1. With no PT on the egress port, send 10 packets to an upstream neighbor address.

Expected: all 10 received on the egress PTF port with the MCD stack byte for byte equal to the input. Fails if the DUT writes an MCD while PT is off.

#### TC-7.2 PT enabled: MCD pushed with the interface ID

1. Write `pt_interface_id` `2741` to the egress port; wait for S2. Send 10 packets.

Expected: all received with MCD[0].OIF = `2741` and the shift above. Fails on a wrong ID (for example 8-bit truncated `0xB5`), an appended MCD, a changed length, or a packet trapped to the CPU (PT must be in the forwarding pipeline, draft section 7).

#### TC-7.3 Packets without the option are not changed

1. With PT enabled (TC-7.2), send 10 IPv6 UDP packets without any extension header to the neighbor's IPv6 address, and 10 IPv4 UDP packets to the same neighbor's IPv4 address.

Expected: IPv6 packets received with only the masked fields changed (Ether addresses, hop limit) and no HbH header added. IPv4 packets are routed: expected packet with TTL decremented by 1 and the IP checksum recomputed, Ether addresses masked (this plan checks the TTL and checksum values; `tests/ipfwd/test_nhop_group.py` masks both for its routed IPv4 packets, [L291-L315](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/ipfwd/test_nhop_group.py#L291-L315)); no IP option or extra header added.

#### TC-7.4 Interface ID change and disable at run time

1. From TC-7.2, write `1`, send 10 packets; write `4095`, send 10; write `None`, send 10.

Expected: OIF `1`, then `4095`; after `None` the stack is unchanged as in TC-7.1.

#### TC-7.5 ECMP: the OIF names the real egress port

1. Give each upstream port its own interface ID (`1001`, `1002`, ...); each port is added to `PT_PORTS` before the write, so the restore covers it. Send 200 packets to a BGP-learned IPv6 prefix with N >= 2 next hops, with a different UDP source port in each packet.

Expected: every packet is received on one of the upstream PTF ports, and its MCD[0].OIF is the ID of the port it was received on; at least 2 ports receive packets (200 flows over N >= 2 next hops; if the hash puts all on one port the case fails and the platform hash is recorded).

#### TC-7.6 LAG: each member has its own ID

t1-lag or t0 with multi-member PortChannels.

1. Give every member of the upstream PortChannels its own ID (each added to `PT_PORTS` first). Send 200 flows as in TC-7.5.

Expected: as TC-7.5, per member port (the draft asks for a different ID per LAG member, section 3).

#### TC-7.7 Timestamp template

The TTS of consecutive packets moves by a known amount when the template is coarse. The unit is the nanosecond, as the SAI enum says ("Timestamp nanosecond bits", [saiport.h L763-L779](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L763-L779)). Constants are this plan's choice: 20 packets, one every 20 ms; tolerance +-3 counts.

1. Set `template4` (bits 20-27: one count = 2^20 ns = 1.048576 ms, wrap after 2^28 ns = 268.4 ms) on the egress port with ID `2741`. Send the packets and record the PTF receive time of each.
2. Set `template1` (bits 8-15: one count = 256 ns, wrap after 65.5 us) and repeat.

Expected: step 1, for at least 17 of the 19 consecutive pairs, `(TTS[k+1] - TTS[k]) mod 256` is within 3 of `round(rx_delta_ns / 2^20) mod 256` (a pair may cross a wrap of the nanosecond field at a second boundary; the PTF receive time has a jitter of about 1 ms). Step 2: fewer than half of the pairs meet the step 1 rule (with 256 ns counts the TTS difference is uniformly spread for a 20 ms spacing, so about 7/256 of the pairs match by chance). Fails if the timestamp is not running (all TTS equal), or if the template has no effect.

#### TC-7.8 SRv6 packets

1. Transit: send packets with an SRH (two segments, `segments_left` 1) whose IPv6 destination is a remote SID routed to an upstream neighbor. Expected: MCD pushed as in TC-7.2; SRH unchanged.
2. Endpoint (on platforms that run `tests/srv6`, with the static uN configuration of `tests/srv6/srv6_utils.py`): destination = a uN SID of the DUT followed by a next uSID routed upstream. Expected: the destination is shifted as `test_srv6_dataplane.py` expects, and the MCD is pushed with the egress port ID (the draft: a midpoint also records during SR endpoint processing).

#### TC-7.9 Data plane after persistence

1. After TC-6.1 and TC-6.6 (HW), repeat TC-7.2.

Expected: OIF as configured. On a platform where the ports are created by `addPortBulk()` at start, this also shows the effect of B-1 on the data plane.

## Requirements Traceability

| HLD item | Test cases |
| -------- | ---------- |
| Configure the PT interface ID and timestamp template of a physical port ([HLD L98-L103](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L98-L103)) | TC-2.1 to TC-2.6, TC-3.1, TC-4.1, TC-4.2 |
| Verify the configuration (show) | Not testable: CLI not merged (note 1); DB checks S2, S4 replace it |
| CLI (`config interface path-tracing add/del`, `show interfaces path-tracing`) ([HLD L139-L236](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L139-L236)) | Not testable (note 1). The `del` semantics (`None`) are covered by TC-2.6 |
| CLI rejects PT on a platform without the capability | TC-1.2 checks the remaining layer (portsorch) |
| CONFIG_DB schema ([HLD L240-L268](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L240-L268)) | TC-2.1, TC-2.3, TC-3.1 (range gap, note 3) |
| portsyncd and portmgrd copy the fields ([HLD L270-L280](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L270-L280)) | TC-2.1 (S4), TC-2.7, TC-6.4 |
| APPL_DB schema ([HLD L282-L315](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L282-L315)) | S4 in all of section 2 |
| PortsOrch sets interface ID, template, TAM ([HLD L317-L321](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L317-L321)) | TC-2.1 to TC-2.6, TC-4.3 |
| STATE_DB capability ([HLD L323-L337](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L323-L337)) | TC-1.1, TC-1.2, TC-4.5 (name gap, note 2) |
| SAI attributes and TAM INT type ([HLD L339-L435](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L339-L435)) | S2, S3 in sections 2 and 6 |
| YANG ([HLD L437-L500](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L437-L500)) | TC-5.1 to TC-5.5, TC-4.4, TC-6.2 |
| MCD push with interface ID and template (HLD "PT Midpoint" example, [L74-L94, L225-L237](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L74-L237)) | TC-7.1 to TC-7.9 |
| HLD system tests `test_PortPtDefaultTimestampTemplate`, `test_PortPtNonDefaultTimestampTemplate` ([HLD L541-L546](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md#L541-L546)) | TC-2.1, TC-2.2 (the DVS test that exists is `test_PortPathTracing`, see coverage table) |

## Topology Applicability Matrix

**DB** = DB checks only. **HW** = needs a physical DUT. **PT-HW** = needs PT-capable hardware. **Own** = disruptive, run only on a testbed of one user.

| Cases | KVM t0 / t1-lag (vs) | KVM VPP | HW, capability `true` | HW, capability `false` | Multi-ASIC | Needs | Priority |
| ----- | -------------------- | ------- | --------------------- | ---------------------- | ---------- | ----- | -------- |
| TC-1.1 | Yes (`true`) | Yes (`true`, derived from code) | Yes | Yes | Per namespace, not planned | DB | P1 |
| TC-1.2 | No (vs is `true`) | No | No | Yes | Not planned | HW | P1 |
| TC-2.1 to TC-2.8 | Yes | Expected (not verified) | Yes | No | Not planned | DB | P1 (TC-2.7, TC-2.8 P2) |
| TC-3.1 | Yes | Expected | Yes | No | Not planned | DB | P1 |
| TC-3.2 | Yes | Expected | No (changes FEC) | No | Not planned | DB | P2 |
| TC-3.3 | Own | No | No | No | Not planned | DB, Own | P3 |
| TC-4.1, TC-4.2 | Yes (t0, t1-lag) | Expected | Yes | No | Not planned | DB | P1 |
| TC-4.3 | Own | No | Own | No | Not planned | DB, Own | P1 (bug B-1) |
| TC-4.4 | If `BREAKOUT_CFG` exists (Q6), Own | No | Own | Own | Not planned | DB, Own | P2 |
| TC-4.5 | No | No | No | Own, after the B-2 fix | Not planned | HW, Own | P2 |
| TC-5.1, TC-5.4, TC-5.5 | Yes | Yes | Yes | Yes | Not planned | DB | P1 |
| TC-5.2, TC-5.3 | With the leaves | With the leaves | With the leaves | No | Not planned | DB | P1 once the leaves merge |
| TC-6.1 to TC-6.4, TC-6.7 | Yes | Expected | Yes | No | Not planned | DB | P1 |
| TC-6.5 | Best effort | No | Yes | No | Not planned | DB | P2 |
| TC-6.6 | Best effort | No | Yes (t0) | No | Not planned | HW | P2 |
| TC-7.1 to TC-7.9 | No (kernel data plane) | No | PT-HW (list in Q1) | No | Not planned | PT-HW, PTF | P1 (TC-7.7, TC-7.8 P2) |

Dual-ToR: sections 1 to 6 apply to one ToR; section 7 is not planned. VOQ chassis: not planned (ports are per line card; Q1).

## Automation Notes

- Module: `tests/srv6/test_srv6_path_tracing_midpoint.py` (sections 1 to 6) and `tests/srv6/test_srv6_path_tracing_dataplane.py` (section 7), `pytest.mark.topology("t0", "t1")`. PT scapy classes in `tests/srv6/path_tracing_utils.py`, starting from the classes of [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) with the changes of the coverage section and credit to its author. If that PR is updated, this plan's section 7 can be implemented on top of it instead.
- DB access with `sonic-db-cli` (local sockets, as master now requires), not `redis-cli -n`.
- Each case that depends on B-1, B-2 or a missing YANG leaf contains only that check (TC-4.3, TC-4.5, TC-5.x, TC-6.2), so a later conditional mark covers only that check.
- Gating: section 7 checks TC-1.1, `asic_type` and the platform list; section 5 checks the leaves at start; a missing STATE_DB field fails, it does not skip.
- Group the reload and reboot cases (TC-3.3, TC-4.3, TC-4.4, section 6) at the end of the module.
- Disruptive cases (Own) are selected with a command-line option that is off by default.
- Restore: one module fixture records the state of [Setup and Restore](#setup-and-restore) and restores it in `finally`; the S6 check runs after the restore and fails the teardown.

## Bugs and Gaps Found

Found by reading the code at the pinned commits; not reproduced on a device. Not filed yet (Q2).

| ID | Kind | Finding | Evidence | Test |
| -- | ---- | ------- | -------- | ---- |
| B-1 | Bug | A port created with `pt_interface_id` (dynamic add, breakout, or at start on platforms where SAI does not pre-create the ports) never gets `SAI_PORT_ATTR_TAM_OBJECT`. `addPortBulk()` fills `attr` for `TAM_OBJECT` but does not `push_back` it, and then reuses `attr` for `PATH_TRACING_INTF`; it still records the port in `m_portPtTam` and increments the reference count. The later set path sees the port in `m_portPtTam` and skips the TAM attach | [portsorch.cpp L1472-L1488](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L1472-L1488), [L11876-L11883](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L11876-L11883); same code on `202511`, `202605`, `202611` | TC-4.3, TC-6.1, TC-7.9 |
| B-2 | Bug | On a platform without the capability, `addPortBulk()` does `continue` for a port with a `pt_*` field. That skips the `push_back` of the port's attribute list, so `attrCountList`/`attrPtrList` have fewer entries than `portCount` passed to `create_ports()` | [portsorch.cpp L1334-L1336, L1438-L1444, L1492-L1498, L1505-L1514](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L1334-L1514) | TC-4.5 |
| B-3 | Latent bug | `addPortBulk()` sets the enum `SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE` through `attr.value.u16`; the setter uses `attr.value.s32`. `attr` is reused without reset, so the upper 16 bits of the `s32` come from an earlier attribute (for example `speed` `100000` = 0x186A0 leaves 0x0001) when no `TAM_OBJECT` attribute was written just before, and the value is then not a valid enum | [portsorch.cpp L1500-L1502](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L1500-L1502), [L11972-L11976](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L11972-L11976) | Not tested directly (depends on the attribute order of a new port with a template and no interface ID) |
| G-1 | Gap | YANG leaves missing ([sonic-buildimage PR 16758](https://github.com/sonic-net/sonic-buildimage/pull/16758) open): GCU, DPB and the default `config reload` fail while any `pt_*` field exists | Note 8 | TC-4.4, TC-5.1, TC-5.4, TC-6.2 |
| G-2 | Gap | CLI missing ([sonic-utilities PR 2983](https://github.com/sonic-net/sonic-utilities/pull/2983) closed) | Note 1 | Traceability |
| G-3 | Gap | HLD STATE_DB name `path_tracing_capable` vs code `PATH_TRACING_CAPABLE` | Note 2 | TC-1.1 |
| G-4 | Gap | HLD range `0-4095` vs code and HLD YANG `1..4095`; disable needs `None`, which the HLD YANG rejects | Note 3 | TC-3.1, TC-5.3 |
| G-5 | Gap | Field removal (also a GCU `remove`) does not disable PT | Note 4 | TC-2.7, TC-5.2 |
| G-6 | Gap | One bad PT value drops all other updates of the port; at start it removes the port | Note 7 | TC-3.2, TC-3.3 |
| G-7 | Gap | `pt_interface_id` accepts hex and octal strings (`0x10` = 16, `010` = 8): CONFIG_DB and APPL_DB show a string that differs from the programmed ID | [converter.h L14-L35](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L14-L35), [porthlpr.cpp L947](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L947) | TC-3.1 |

## Open Questions for Reviewers

1. **PT-capable platforms.** Which SONiC platforms (SAI builds) report `PATH_TRACING_CAPABLE` `true` and push MCDs in the forwarding pipeline? The HLD lists Cisco Silicon One, Cisco Light Speed, Broadcom Jericho/Jericho2 and Marvell ASICs but no SONiC SKU. The list is needed for the section 7 gate and for VOQ applicability.
2. **Filing B-1 and B-2.** Should B-1 and B-2 be filed as sonic-swss issues so TC-4.3 and TC-4.5 can carry a conditional mark with the issue URL? Until then TC-4.3 reports a failure on KVM.
3. **Disable semantics.** Should removing `pt_interface_id` (with `HDEL` or a GCU `remove`) disable PT? Today only the value `None` does, and the HLD YANG range rejects `None`. One option is that portmgrd sends `None` for a removed `pt_*` field.
4. **Bad value handling.** Is it intended that one bad optional field drops every other update of the port (TC-3.2) and removes the port at start (TC-3.3)? This is generic portsorch behaviour, not PT code.
5. **OIL.** How should the load field be checked? It needs a known egress load (for example a snappi or PTF line-rate stream) and the vendor's 4-bit log scale.
6. **Breakout on KVM.** Does the KVM t0/t1-lag configuration have `BREAKOUT_CFG`? If not, TC-4.4 is HW only.
7. **TC-5.5 detection.** Is there a better way than a behaviour probe to know whether an image has [sonic-utilities PR 5220](https://github.com/sonic-net/sonic-utilities/pull/5220)?
8. **HbH-PT option type.** Which option type value do the PT-capable SAIs match? The draft has no IANA value; [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) uses `0x32`. If it is configurable, where?
9. **Fanout.** Do the fanout switches of the HW testbeds forward IPv6 packets with a Hop-by-Hop header in hardware? If a fanout traps them, section 7 cannot run on that testbed.

## References

- HLD: [Path Tracing Midpoint](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/path_tracing/path_tracing_midpoint.md), [SONiC PR 1456](https://github.com/sonic-net/SONiC/pull/1456) (merged 10/31/2023)
- Implementation: [sonic-swss PR 2903](https://github.com/sonic-net/sonic-swss/pull/2903), merge commit [3ee7361](https://github.com/sonic-net/sonic-swss/commit/3ee73618d41052ff24234a34e75551f12b5ba940)
- Not merged: [sonic-utilities PR 2983](https://github.com/sonic-net/sonic-utilities/pull/2983) (CLI, closed), [sonic-buildimage PR 16758](https://github.com/sonic-net/sonic-buildimage/pull/16758) (YANG, open)
- Existing tests: [sonic-mgmt PR 10486](https://github.com/sonic-net/sonic-mgmt/pull/10486) (open), sonic-swss DVS `test_PortPathTracing` ([tests/test_port.py L310-L435](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_port.py#L310-L435))
- GCU YANG validation with `sort=False`: [sonic-utilities issue 5219](https://github.com/sonic-net/sonic-utilities/issues/5219), [sonic-utilities PR 5220](https://github.com/sonic-net/sonic-utilities/pull/5220); [sonic-utilities PR 4317](https://github.com/sonic-net/sonic-utilities/pull/4317) (GCU "path trace" debug option)
- SAI: [saiport.h](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L2749-L2766), [saitam.h](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saitam.h#L540-L611) (SAI commit used by sonic-sairedis [72a1b69](https://github.com/sonic-net/sonic-sairedis/commit/72a1b69deb871b7cedbd4c450cf5a7c457787904))
- [draft-filsfils-spring-path-tracing-05](https://www.ietf.org/archive/id/draft-filsfils-spring-path-tracing-05.html)
