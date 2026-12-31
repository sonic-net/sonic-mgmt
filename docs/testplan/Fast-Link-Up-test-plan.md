# Fast Link-Up Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/23/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/23/2026 | Khozema Miyaji | Address review: fanout peer restored in an unconditional `finally` (TC-8.4); warm-restart flags `system` and `swss` recorded and restored (TC-6.5); port restore replays the recorded ASIC value, also after the module reload; operational counters checked as deltas, not restored; TC-6.2 derives S1 and S2 separately; section 8 programs the timers and derives its windows from them; TC-8.5 is a characterization case; hardware values and out-of-range probes chosen from the published ranges and the field types; G7 narrowed (swss mock test); feature detection independent of the CLI; owned GCU checkpoint |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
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
| Fast link-up | ASIC firmware brings a link up again with the last-known-good equalization (EQ) values instead of a full tuning sequence, on link recovery only ([HLD 1.1](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L56-L69)) |
| Polling time | `polling_time`: seconds during which fast link-up is tried before the regular link-up runs |
| Guard time | `guard_time`: seconds the link must stay up after a fast link-up; at expiry the BER is checked |
| BER threshold | `ber_threshold`: negative exponent `E` of the accepted BER `1e-E` |
| Capable | STATE_DB `SWITCH_CAPABILITY\|switch` field `FAST_LINKUP_CAPABLE` is `true` |
| Ranges | STATE_DB fields `FAST_LINKUP_POLLING_TIMER_RANGE` and `FAST_LINKUP_GUARD_TIMER_RANGE`, each `"<min>,<max>"` |
| vs SAI | The virtual switch SAI (`syncd-vs`) of KVM testbeds |
| Feature image | An image that builds sonic-swss with [sonic-swss PR 4111](https://github.com/sonic-net/sonic-swss/pull/4111), sonic-utilities with [sonic-utilities PR 4182](https://github.com/sonic-net/sonic-utilities/pull/4182) and sonic-buildimage with [sonic-buildimage PR 24983](https://github.com/sonic-net/sonic-buildimage/pull/24983). Master, `202605` and `202611` images are feature images; `202511` images are not (note 1) |

## Introduction

### Objective

Fast Link-Up shortens the time a port needs to come up again after a link flap. SONiC discovers whether the SAI supports it, publishes the capability and the allowed timer ranges in STATE_DB, lets the operator set three global parameters (`SWITCH_FAST_LINKUP|GLOBAL`) and enable the feature per port (`PORT|<ifname>` field `fast_linkup`), and programs the SAI switch and port attributes.

This plan validates on a sonic-mgmt testbed that:

1. the capability and ranges are published in STATE_DB and match what the SAI reports;
2. `config switch-fast-linkup global`, `config interface fast-linkup`, `show switch-fast-linkup global` and `show interfaces fast-linkup status` work and validate their input as the code does;
3. YANG (`sonic-fast-linkup.yang`, `sonic-port.yang`) accepts valid and rejects invalid values through GCU and `config reload`;
4. orchagent programs `SAI_SWITCH_ATTR_FAST_LINKUP_*` and `SAI_PORT_ATTR_FAST_LINKUP_ENABLED`, in both apply orders, while ports are up, and handles invalid direct writes and the not-capable case;
5. the configuration survives `config reload`, a swss restart, warm reboot and cold reboot, and is lost without `config save`;
6. multi-ASIC namespaces are handled by the per-port CLI and GCU, and the current behaviour of the global CLI on multi-ASIC is recorded;
7. on capable hardware, the link-up time after a remote flap is shorter with the feature enabled than without it, and enabling, disabling or changing the parameters does not flap a link.

The HLD lists unit and DVS tests only and leaves its verification section without content ([HLD 3](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L494-L512)). This is the system-level (pytest) plan.

## Feature Overview

### Configuration and state

| DB | Key | Fields | Written by |
| -- | --- | ------ | ---------- |
| STATE_DB | `SWITCH_CAPABILITY\|switch` | `FAST_LINKUP_CAPABLE` = `true`/`false`; if capable and the SAI returns them: `FAST_LINKUP_POLLING_TIMER_RANGE`, `FAST_LINKUP_GUARD_TIMER_RANGE` = `"<min>,<max>"` | SwitchOrch at start ([switchorch.cpp L2561-L2613](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2561-L2613), names in [switchorch.h L35-L37](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.h#L35-L37)) |
| CONFIG_DB | `SWITCH_FAST_LINKUP\|GLOBAL` | `polling_time` (YANG `uint16`), `guard_time` (`uint8`), `ber_threshold` (`uint8`) | `config switch-fast-linkup global`, GCU, `config reload` ([sonic-fast-linkup.yang L19-L34](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-fast-linkup.yang#L19-L34)) |
| CONFIG_DB | `PORT\|<ifname>` | `fast_linkup` = `true`/`false` (YANG `boolean`, default `false`) | `config interface fast-linkup` (through `portconfig -fl`), GCU ([sonic-port.yang L252-L256](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-port.yang#L252-L256)) |
| APPL_DB | `PORT_TABLE:<ifname>` | `fast_linkup` forwarded unchanged | portmgrd forwards every field except `mtu` and `admin_status` ([portmgr.cpp L186-L214](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/portmgr.cpp#L186-L214)) |
| ASIC_DB | `ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:<oid>` | `SAI_SWITCH_ATTR_FAST_LINKUP_POLLING_TIMEOUT` (u16), `SAI_SWITCH_ATTR_FAST_LINKUP_GUARD_TIMEOUT` (u8), `SAI_SWITCH_ATTR_FAST_LINKUP_BER_THRESHOLD` (u8); only the fields present in the CONFIG_DB entry are set | SwitchOrch ([switchorch.cpp L2615-L2688](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2615-L2688)) |
| ASIC_DB | `ASIC_STATE:SAI_OBJECT_TYPE_PORT:<oid>` | `SAI_PORT_ATTR_FAST_LINKUP_ENABLED` = `true`/`false` | PortsOrch ([portsorch.cpp L3638-L3658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L3638-L3658)) |

SAI defaults when nothing is configured: polling 60 s, guard 10 s, BER threshold 12, port disabled ([saiswitch.h L3500-L3551](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h#L3500-L3551), [saiport.h L2931-L2938](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L2931-L2938); SAI `5664fda` is the SAI submodule of sonic-sairedis `72a1b69`, which buildimage master builds).

### Code path

```text
orchagent start
  SwitchOrch() -> setFastLinkupCapability()
    sai_query_attribute_capability(SWITCH, FAST_LINKUP_POLLING_TIMEOUT).set_implemented
      false -> STATE_DB FAST_LINKUP_CAPABLE=false (no ranges)
      true  -> FAST_LINKUP_CAPABLE=true; get POLLING_TIMEOUT_RANGE / GUARD_TIMEOUT_RANGE,
               publish each range only if the get succeeds (else WARN), cache them
  PortsOrch() -> m_fastLinkupPortAttrSupported = query(PORT, FAST_LINKUP_ENABLED).set_implemented

config switch-fast-linkup global --polling-time P --guard-time G --ber B   (host DBs only)
  -> STATE_DB check: capable, BOTH ranges present, P and G in range, B in [1,255]
  -> CONFIG_DB mod_entry SWITCH_FAST_LINKUP|GLOBAL (partial update keeps other fields)
  -> SwitchOrch doCfgSwitchFastLinkupTableTask (any key, SET only; DEL logs ERROR, no SAI call)
       parse each field (bad number: ERROR, field skipped); not capable: NOTICE + ERROR, no SAI call;
       out of cached range: NOTICE + ERROR, no SAI call for any field; else set the present fields

config interface [-n asicN] fast-linkup <if> enabled|disabled
  -> STATE_DB (namespace) capable check -> portconfig -fl -> CONFIG_DB PORT|<if> fast_linkup
  -> portmgrd -> APPL_DB PORT_TABLE -> PortsOrch: parse true/false (else ERROR, whole update dropped)
       -> port attr not supported: NOTICE, no SAI call; else set SAI_PORT_ATTR_FAST_LINKUP_ENABLED
```

### Source references

All links are pinned. Master: sonic-buildimage [c4acde9](https://github.com/sonic-net/sonic-buildimage/commit/c4acde99bbdad4015ed285f8a040208fd2a58b61) (12/22/2026) builds sonic-swss `7bccf36`, sonic-utilities `52f86e8`, sonic-sairedis `72a1b69` and sonic-swss-common `83af243`.

| Component | What | Pinned source |
| --------- | ---- | ------------- |
| HLD | Requirements, CLI, error handling, logging, OA design, schema, YANG, test list | [fast-link-up-hld.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md): requirements [L76-L98](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L76-L98), errors and logs [L100-L153](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L100-L153), OA [L217-L261](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L217-L261), schema [L263-L356](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L263-L356), CLI [L358-L443](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L358-L443) |
| SwitchOrch | Consumer of `SWITCH_FAST_LINKUP` | [orchdaemon.cpp L225-L235](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L225-L235), [switchorch.cpp L1725-L1728](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L1725-L1728) |
| SwitchOrch | Capability query: `set_implemented`; on failure WARN `Could not query switch level DSCP to TC map %d` | [switchorch.cpp L2533-L2559](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2533-L2559) |
| SwitchOrch | Capability and ranges to STATE_DB (called at L240) | [switchorch.cpp L2561-L2613](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2561-L2613), [L2074-L2077](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2074-L2077) |
| SwitchOrch | Not capable (NOTICE), range check (NOTICE), SAI sets (NOTICE on failure), INFO summary | [switchorch.cpp L2615-L2688](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2615-L2688) |
| SwitchOrch | Field parse (ERROR, field skipped), unknown field (WARN), ERROR after a failed apply, DEL (ERROR); the key is not checked | [switchorch.cpp L2690-L2743](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2690-L2743) |
| swss-common | `to_uint` uses `stoul(str, &idx, 0)` (base 0: `0x` hex and leading-zero octal), rejects `-` and out-of-type values | [converter.h L14-L35](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L14-L35) |
| PortsOrch | Port capability, parse, apply on every update with the field (no compare), failure drops the task | [portsorch.cpp L1077-L1081](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L1077-L1081), [L3638-L3658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L3638-L3658), [L5074-L5085](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5074-L5085) |
| PortsOrch | Parse failure of an existing port: whole update skipped | [porthlpr.cpp L703-L727](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L703-L727), [L1142-L1148](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/port/porthlpr.cpp#L1142-L1148), [portsorch.cpp L4819-L4830](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L4819-L4830) |
| PortsOrch | Oper status NOTICE `Port %s oper state set from %s to %s`; APPL_DB `PORT_TABLE` `flap_count`, `last_up_time` (1 s resolution) | [portsorch.cpp L10190-L10194](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L10190-L10194), [L3994-L4024](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L3994-L4024), [L810](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L810) |
| CLI | `config interface` group: `-n` required on multi-ASIC | [config/main.py L5918-L5930](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5918-L5930) |
| CLI | `config switch-fast-linkup global`: checks, messages, NOTICE log | [config/main.py L5933-L5985](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5933-L5985) |
| CLI | `config interface fast-linkup`: alias, name, capability of the namespace, `portconfig -fl [-n]` | [config/main.py L5989-L6020](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5989-L6020), [scripts/portconfig L338-L353](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/portconfig#L338-L353), [L109-L124](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/portconfig#L109-L124), [L432-L439](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/portconfig#L432-L439) |
| Show | `show switch-fast-linkup global [--json]` (CONFIG_DB, `grid` table) | [show/main.py L3102-L3118](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/main.py#L3102-L3118) |
| Show | `show interfaces fast-linkup status` (CONFIG_DB `PORT`, absent = `false`, `outline` table) | [show/interfaces/__init__.py L1362-L1378](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/interfaces/__init__.py#L1362-L1378) |
| CLI | `Db()`: `cfgdb` and `db` are the default (host) namespace | [utilities_common/db.py L8-L37](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/utilities_common/db.py#L8-L37) |
| CLI | `config reload` YANG-validates `/etc/sonic/config_db.json` unless `-f` | [config/main.py L1924-L1955](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955), [L2414-L2463](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2463) |
| Platform | `SAI_KEY_FAST_LINKUP_ENABLED=1` only in three SN2700 SKUs | [Mellanox-SN2700/sai.profile L4](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/device/mellanox/x86_64-mlnx_msn2700-r0/Mellanox-SN2700/sai.profile#L4) (also `Mellanox-SN2700-C28D8`, `Mellanox-SN2700-D48C8`, [sonic-buildimage commit 51833c1](https://github.com/sonic-net/sonic-buildimage/commit/51833c12029772450f98fe47b7b194c75f090fca)) |
| vs SAI | Every attribute reports create/set/get implemented, except four special cases | [SwitchStateBase.cpp L4607-L4657](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4607-L4657) |
| vs SAI | A read-only attribute without a handler returns `SAI_STATUS_NOT_IMPLEMENTED` | [SwitchStateBase.cpp L739-L750](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L739-L750), [L2985-L2987](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L2985-L2987) |
| VPP SAI | Same: every attribute implemented, except three tunnel and router-interface attributes gated by extension features | [SwitchVpp.cpp L1223-L1260](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L1223-L1260) |

### Release branches

| Branch | sonic-buildimage head (12/22/2026) | sonic-swss | sonic-utilities | YANG | Feature |
| ------ | ---------------------------------- | ---------- | --------------- | ---- | ------- |
| master | `c4acde9` | `7bccf36`: [switchorch.cpp L2561-L2743](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2561-L2743) | `52f86e8`: [config/main.py L5933-L6020](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5933-L6020) | yes | yes |
| 202611 | `b7a43d4` | `77f2a9c`: [switchorch.cpp L2561-L2743](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/orchagent/switchorch.cpp#L2561-L2743) | `e01741e`: [config/main.py L5740-L5827](https://github.com/sonic-net/sonic-utilities/blob/e01741e3786770d35d4d98562f51cbf10896978c/config/main.py#L5740-L5827) | yes | yes |
| 202605 | `ba93c34` | `4adc1f7`: [switchorch.cpp L2176-L2358](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/switchorch.cpp#L2176-L2358) | `0767ce9`: [config/main.py L5193-L5280](https://github.com/sonic-net/sonic-utilities/blob/0767ce9cbdedc0369d6134dbeccb01160e519455/config/main.py#L5193-L5280) | yes | yes |
| 202511 | `55f3b56` | `177c7a0`: no `FAST_LINKUP` | `61e324d`: no `fast-linkup` | no | no |

The fast-link-up functions of SwitchOrch and PortsOrch are byte-identical on the three feature branches; the CLI differs only in `Db()` arguments of the per-port capability read. The 202511 backports ([sonic-swss PR 4134](https://github.com/sonic-net/sonic-swss/pull/4134), [sonic-utilities PR 4337](https://github.com/sonic-net/sonic-utilities/pull/4337), [sonic-buildimage PR 25976](https://github.com/sonic-net/sonic-buildimage/pull/25976)) were closed without merge. The vs SAI capability code is the same on the three feature branches ([202605 sairedis L4445-L4495](https://github.com/sonic-net/sonic-sairedis/blob/3a898d3115f4ab120dccb330d2b5b83c20022099/vslib/SwitchStateBase.cpp#L4445-L4495), [202611 sairedis L4581-L4631](https://github.com/sonic-net/sonic-sairedis/blob/18d5724e4df8d18d38ad55f750a0e51ce08324e2/vslib/SwitchStateBase.cpp#L4581-L4631)).

## Existing Coverage and Gap Analysis

Checked on sonic-mgmt master [c94588a](https://github.com/sonic-net/sonic-mgmt/commit/c94588a7f539024de2b1074d4b3097a3cda4a0d4) on 12/23/2026: `git grep -n -i -E "fast_linkup|fast-linkup|FAST_LINKUP|fast link-up|fast linkup|fast-link-up"` returns nothing. GitHub search of sonic-mgmt pull requests (open and closed) for `fast-linkup`, `"fast linkup"`, `"fast link-up"`, `fast_linkup`, `SWITCH_FAST_LINKUP`, `guard_time`, `polling_time` finds no test or plan for this feature (only unrelated link-flap and transceiver PRs).

| Source | What it covers | Gap |
| ------ | -------------- | --- |
| sonic-swss DVS [tests/test_fast_linkup.py](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_fast_linkup.py#L102-L337) | ASIC_DB switch attributes after a CONFIG_DB write; invalid values; unknown field; DEL keeps the attributes; range rejection; per-port invalid values at CONFIG_DB and APPL_DB level | On vs the switch is capable without ranges (note 2), so the range cases and both not-capable cases skip. No ASIC_DB check of the port attribute. No CLI, YANG, reload, reboot, multi-ASIC or hardware |
| sonic-swss mock test [portsorch_ut.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/portsorch_ut.cpp#L3311-L3337) `FastLinkupUnsupportedReturnsSuccess` | PortsOrch: with the port attribute not supported, `setPortFastLinkupEnabled()` returns success and makes no SAI call | Port level only, mocked SAI; no switch-level not-capable or range case |
| sonic-utilities [tests/fast_linkup_test.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/tests/fast_linkup_test.py#L379-L389) | CLI with mock DBs, including the missing-range rejection | Mock DB only |
| sonic-mgmt | Nothing | Everything in this plan |

## Scope

### In scope

- STATE_DB capability and ranges, per platform type.
- `config switch-fast-linkup global`, `config interface fast-linkup`, `show switch-fast-linkup global [--json]`, `show interfaces fast-linkup status`.
- YANG through GCU and `config reload`; direct CONFIG_DB writes that bypass YANG.
- SwitchOrch and PortsOrch programming in ASIC_DB; apply order; updates while ports are up; disable; not-capable behaviour.
- Persistence: `config save` and `config reload`, `config reload` without save, swss restart, warm reboot, cold reboot.
- Multi-ASIC namespace handling of the CLI and GCU.
- Hardware: link-up time with the feature off, on and off again; no flap on configuration changes; strict BER threshold.

### Out of scope

- The firmware algorithm and EQ values (vendor).
- Polling-time expiry (a fast attempt that fails): no generic way to force it from a test.
- Fast reboot and express reboot (see Q10).
- Link-up time on KVM (no physical link).

## Current Implementation Notes

1. **Branches.** Master, `202611` and `202605` images have the feature; `202511` images do not (see [Release branches](#release-branches)). The module decides support without the CLI (see [Automation Notes](#automation-notes), feature detection) and then requires the CLI on a supported image, so a broken CLI registration fails instead of skipping.
2. **vs SAI reports capable, without ranges.** The vs SAI answers every capability query with `set_implemented` true ([SwitchStateBase.cpp L4652-L4656](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L4652-L4656)), so on KVM `FAST_LINKUP_CAPABLE` is `true` and PortsOrch treats the port attribute as supported. The two range attributes are read-only and have no vs handler, so the get returns `SAI_STATUS_NOT_IMPLEMENTED` ([L2985-L2987](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L2985-L2987)); orchagent logs `Failed to get fast linkup polling range: SAI_STATUS_NOT_IMPLEMENTED` and the guard equivalent (WARN) and publishes no range field. Derived from code; not run. Consequences on KVM: (a) the global CLI always fails with `Fast link-up capability ranges are not defined on this platform` (G1); (b) orchagent never range-checks, so any value that parses is programmed; (c) the not-capable orchagent path cannot run on KVM. The VPP SAI behaves the same ([SwitchVpp.cpp L1234-L1251](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L1234-L1251)); expected, not verified.
3. **Range injection on KVM.** The CLI reads the ranges from STATE_DB at each call; orchagent cached them at start. A test can therefore write `FAST_LINKUP_POLLING_TIMER_RANGE` = `5,120` and `FAST_LINKUP_GUARD_TIMER_RANGE` = `1,20` (the HLD sample, [HLD L329-L336](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L329-L336)) into STATE_DB to run the CLI success and range cases on KVM, and remove them after. This changes only what the CLI sees. It is never kept across a swss restart, reload or reboot. In the same way, `FAST_LINKUP_CAPABLE` can be set to `false` for the CLI not-capable case (TC-2.7).
4. **Global parameters are not reset by a delete.** A DEL of `SWITCH_FAST_LINKUP|GLOBAL` logs `Unsupported operation DEL for SWITCH_FAST_LINKUP` (ERR) and makes no SAI call ([switchorch.cpp L2736-L2739](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2736-L2739)); the HLD says unsupported operations are logged and ignored ([HLD L244](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L244)). The SAI keeps the last values until the next swss start. So restore must write values, and exact ASIC_DB restore needs a `config reload` (see [Setup and Restore](#setup-and-restore)).
5. **Field errors are per field, range errors are per update.** A value that does not parse as the field type is skipped with `Invalid <field> value <v>` (ERR) and the other fields of the same update are applied. A value out of a cached range rejects the whole update before any SAI call ([switchorch.cpp L2625-L2641](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2625-L2641)). A SAI set failure stops at that field; earlier fields stay applied ([L2644-L2682](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2644-L2682)).
6. **No success log at the default level.** The SwitchOrch summary `Fast link-up set: ...` and the PortsOrch `Set port %s fast_linkup %s` are INFO, so they are not in syslog at the default NOTICE level. The tests read ASIC_DB. The CLI logs `Configured fast link-up global: {...}` at NOTICE with tag `config` ([config/main.py L5982](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5982); the `config` logger's minimum level is NOTICE, [logger.py L38-L39](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-py-common/sonic_py_common/logger.py#L38-L39)); the per-port CLI log is INFO.
7. **Port attribute is set on every port update that carries the field.** PortsOrch does not compare with the current value ([portsorch.cpp L5074-L5085](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5074-L5085)). portmgrd forwards the whole CONFIG_DB row except `mtu` and `admin_status` on each change, so an unrelated `PORT` change (for example `fec`) sets the attribute again. Harmless on vs; on hardware see Q9.
8. **No dependency between switch and port configuration.** The port attribute does not wait for `SWITCH_FAST_LINKUP`; if the port is enabled first, the SAI defaults apply until the global entry is set. Derived from code (TC-3.6 checks both orders).
9. **Capability query log text.** When the SAI query itself fails, orchagent logs WARN `Could not query switch level DSCP to TC map <status>` (the shared helper's text, [switchorch.cpp L2545](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2545); level lowered by [sonic-swss PR 4471](https://github.com/sonic-net/sonic-swss/pull/4471)). Loganalyzer does not flag WARNING lines; no case depends on it.
10. **Link-up time resolution.** APPL_DB `last_up_time` has 1 s resolution. The SONiC syslog format has microseconds (`%TIMESTAMP:::date-subseconds%`, [rsyslog.conf.j2 L61](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/image_config/rsyslog/rsyslog.conf.j2#L61)), so section 8 uses the timestamp of the orchagent line `Port <if> oper state set from down to up` and the DUT clock.

## Testbed and Applicability

| Testbed | What runs | Why |
| ------- | --------- | --- |
| KVM `vms-kvm-t0` (vs) | Sections 1 to 6 except TC-4.3, TC-5.3, TC-5.6 | vs is capable without ranges (note 2): CLI success cases use range injection (note 3); orchagent writes ASIC_DB for both attributes. Warm reboot runs on KVM t0 in PR testing ([pr_test_scripts.yaml L211](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/.azure-pipelines/pr_test_scripts.yaml#L211)) |
| KVM VPP t0 | Same as vs (expected from [SwitchVpp.cpp L1223-L1260](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVpp.cpp#L1223-L1260); not verified) | |
| KVM multi-ASIC (`vms-kvm-four-asic-t1-lag`) | Section 7; sections 2 to 5 per namespace with `-n` | Each ASIC namespace has its own orchagent and STATE_DB |
| HW, capable (Nvidia SN2700 with `Mellanox-SN2700`, `-C28D8` or `-D48C8` SKU, or any platform whose STATE_DB shows capable with both ranges) | All sections, including TC-4.3, TC-5.3 and section 8 | Real ranges and range enforcement in orchagent; real link-up |
| HW, not capable (platform whose STATE_DB shows `FAST_LINKUP_CAPABLE` `false`) | Sections 1, 2 (TC-2.1, TC-2.7), TC-3.3 rows 1 and 2, TC-4.2, TC-5.6, TC-6.3 | The only place where the orchagent not-capable path runs |

Topology: any topology with one DUT (`t0`, `t1`, `t1-lag`); section 8 needs a physical testbed with a fanout link on the test port (`fanouthosts` and the connection graph). Dual-ToR is skipped (one DUT is configured).

## Setup and Restore

### Test constants

| Item | Value | Reason |
| ---- | ----- | ------ |
| Test ports `P1`, `P2` | First two ports in `PORT` that are admin up, oper up, not in `PORTCHANNEL_MEMBER`, not the management port, and (section 8) have a fanout peer | A flap of `P1`/`P2` must not take down a LAG or the DUT access |
| First values `V1` | `polling_time` 45, `guard_time` 7, `ber_threshold` 11 | Not the SAI defaults 60/10/12, so a missing write is visible (R-07) |
| Second values `V2` | `polling_time` 50, `guard_time` 8, `ber_threshold` 13 | Different from `V1` and from the defaults |
| HW adjustment of `V1`, `V2` | For each timer, a value outside the published range `[min,max]` is replaced by the first value from `min` upward that is in range, is not the SAI default (60 or 10) and is not the other set's value. If no such value exists (range of fewer than 3 values), the cases that need that field to change are skipped for that field with the range in the reason | The text uses the KVM values 45/7/11 and 50/8/13; on HW read them as the adjusted `V1` and `V2` |
| Out-of-range probes | Above: `max+1` only if it fits the field type (`polling_time` `uint16`: `max < 65535`; `guard_time` `uint8`: `max < 255`). Below: `min-1` only if `min > 0`. A probe that does not exist is skipped with the reason; the other probes still run | A `max+1` that does not fit the type is rejected by YANG ([sonic-fast-linkup.yang L22-L32](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-fast-linkup.yang#L22-L32)) and by the orchagent parser, which then applies the other fields of the update ([switchorch.cpp L2710-L2724](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2710-L2724)); that is TC-5.2, not a range check |
| Injected ranges (KVM only) | `5,120` and `1,20` | HLD sample; contain the values above |
| Waits | ASIC_DB and APPL_DB: `wait_until(30, 1, 0, ...)`; "no change" windows: 10 s | Plan choice; orchagent applies within 1 s on vs in the DVS test (`time.sleep(1)`, [test_fast_linkup.py L7-L10](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_fast_linkup.py#L7-L10)) |

### Standard checks

| Check | How |
| ----- | --- |
| **S1 switch attributes** | `sonic-db-cli [-n asicN] ASIC_DB keys "ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:*"` gives one key; `hgetall` it and read the three `SAI_SWITCH_ATTR_FAST_LINKUP_*` fields |
| **S2 port attribute** | Port OID from `COUNTERS_DB hget COUNTERS_PORT_NAME_MAP <port>`; `ASIC_DB hget "ASIC_STATE:SAI_OBJECT_TYPE_PORT:<oid>" SAI_PORT_ATTR_FAST_LINKUP_ENABLED` |
| **S3 no flap** | For every tracked port: APPL_DB `PORT_TABLE:<port>` `oper_status` stays `up` and `flap_count` does not change from its value at the case start over a 10 s window (delta 0); no `Port <port> oper state set from up to down` after the case start |
| **S4 logs** | LogAnalyzer around each case with the expected regexes named in the case; no other ERR from orchagent, portmgrd or syncd |
| **S5 restored** | The [restore](#restore) checks pass |

### Baseline and ownership

Before the first case the module records, per namespace:

1. The running CONFIG_DB (`sonic-cfggen -d --print-data > /tmp/fastlu_running.json`; per ASIC with `-n`) and the SHA-256 of `/etc/sonic/config_db.json` and each `/etc/sonic/config_db<N>.json`; a copy of each saved file is kept on the DUT (`/tmp/fastlu_saved*.json`) before any `config save`.
2. Restorable state, value **and presence**: every `SWITCH_FAST_LINKUP|*` key and field; `PORT|<P>` field `fast_linkup` of every tracked port; STATE_DB `SWITCH_CAPABILITY|switch` fields `FAST_LINKUP_*`; STATE_DB `WARM_RESTART_ENABLE_TABLE|system` and `WARM_RESTART_ENABLE_TABLE|swss` field `enable`; S1 fields; S2 of every tracked port; section 8: the admin state of the fanout peer `F1`.
3. Operational state, not restored: APPL_DB `oper_status` and `flap_count` of every port. At the end, every port that was oper up is up again, and `flap_count` has grown only by the deltas the cases cause on purpose (2 per flap of `P1` in TC-8.4 and TC-8.5, plus the flaps of reloads and reboots, which are not counted); any other port with a `flap_count` change outside the reload and reboot cases fails S3 of the case that caused it.
4. The tracked port set `{P1, P2}` (plus the section 8 port). Every case that touches a port adds it to this set; restore and S3 cover the whole set.
5. The GCU checkpoint name: `fastlu_<8 random hex>`, checked to be absent from `config list-checkpoints` before `create_checkpoint`; the module records it as its own.

A case never asserts a clean start (R-14): if `SWITCH_FAST_LINKUP|GLOBAL` already exists, the expected values are compared with what the case writes, and the recorded entry is written back.

### Restore

Per case (in `finally`, then checked after it):

- CONFIG_DB: write back each recorded `fast_linkup` field and `SWITCH_FAST_LINKUP` field; `hdel` the fields and `del` the keys that were absent. Delete only keys the case created (`SWITCH_FAST_LINKUP|fastlu_test` in TC-5.4).
- STATE_DB: write back or `hdel` the injected `FAST_LINKUP_*` fields (value and presence).
- Port attribute, per tracked port, in this order: (1) if the recorded S2 field exists, write `fast_linkup` = the recorded S2 value and wait for S2 to equal it; if it was absent and S2 is now present, write `false` and wait for S2 = `false` (the closest reachable state without a restart; exact absence comes back with the module reload); (2) then restore the recorded CONFIG_DB presence: `hdel` when the field was absent, or write the recorded value. Step (2) does not change S2 (a removed field is not applied, G4), so a recorded "field absent, S2 `true`" or "field absent, S2 `false`" state is reproduced exactly. This order covers a port whose field is absent while ASIC_DB has a value, and a port that was never enabled (S2 absent or `false`).
- Switch attributes: because a DEL is ignored (note 4), the case writes the recorded values, or the SAI defaults 60/10/12 when the entry was absent, then restores CONFIG_DB. ASIC_DB then holds explicit default values instead of no field.
- Fanout peer (section 8): see TC-8.4; restored in its own unconditional `finally`, before any DUT restore, because a DUT reload does not touch the fanout.
- Warm-restart flags: see TC-6.5.
- GCU: `rollback_or_reload` with the module checkpoint; it does not delete the checkpoint ([gu_utils.py L304-L372](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/gu_utils.py#L304-L372)), so teardown calls `delete_checkpoint(duthost, <module checkpoint>)` and deletes no other checkpoint.

Module teardown:

1. `config reload -y -f /tmp/fastlu_running.json` (on multi-ASIC one command with the comma-separated snapshots of the host and of each namespace, in the order `config reload` expects) so that CONFIG_DB and the SAI state are back to the recorded running state, including the switch attributes being absent from ASIC_DB when they were absent at start.
2. The reload creates new switch and port objects, so recorded ASIC_DB states that CONFIG_DB does not explain are lost: S2 present while `fast_linkup` was absent (G4), and S1 fields present while `SWITCH_FAST_LINKUP|GLOBAL` was absent or different (note 4). For each, replay the per-case procedure after the reload: write the recorded value, wait for S1 or S2, then restore the CONFIG_DB presence (`hdel` or `del`, which leaves the SAI value, notes 4 and G4).
3. Put each saved `config_db*.json` back from `/tmp/fastlu_saved*.json` and check its SHA-256 against the baseline.
4. Verify: the restorable state of step 2 of the baseline is equal (value and presence), the operational state of step 3 meets its rules, `systemctl is-active swss syncd` is `active` (per namespace), and every port that was oper up at start is up again (`check_interface_status_of_up_ports`, [interface_utils.py L57](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/platform/interface_utils.py#L57)).

Service restarts per module: three `config reload` (TC-6.1, TC-6.2, teardown; TC-6.3 aborts before any restart), one `systemctl restart swss` (TC-6.4, preceded by `systemctl reset-failed swss`), one warm reboot (TC-6.5) and one cold reboot (TC-6.6). `config reload` runs `systemctl reset-failed` for the services before it restarts them, so the swss start counter does not reach its limit; `swss.service` allows 3 starts in 1200 s ([swss.service.j2 L18-L19](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/build_templates/per_namespace/swss.service.j2#L18-L19)). No single swss daemon is restarted (R-08).

## Related DUT CLI Commands

| Command | Use |
| ------- | --- |
| `config switch-fast-linkup global [--polling-time <s>] [--guard-time <s>] [--ber\|--ber-threshold <exp>]` | Global parameters (host namespace only) |
| `config interface [-n <asic>] fast-linkup <if> enabled\|disabled` | Per-port enable |
| `show switch-fast-linkup global [--json]` | CONFIG_DB `SWITCH_FAST_LINKUP\|GLOBAL` (host namespace) |
| `show interfaces fast-linkup status` | CONFIG_DB `PORT` field `fast_linkup` (host namespace) |
| `config apply-patch <file>` | GCU |
| `sonic-db-cli [-n <asic>] <DB> hgetall/hset/hdel` | DB checks and direct writes |
| `config save -y`, `config reload -y [-f] [<file>]`, `systemctl restart swss`, `warm-reboot`, `reboot` | Persistence |

## Test Cases

Each case starts from the baseline, ends with S4 and S5, and runs per ASIC namespace on multi-ASIC unless it says otherwise. "Unchanged" means the CONFIG_DB entry, S1 and S2 are the same as before the step. Click usage errors exit 2 with `Error: <message>`; `click.ClickException` exits 1 with `Error: <message>`.

### 1. Capability

#### TC-1.1 Capability and ranges in STATE_DB

1. `sonic-db-cli STATE_DB hgetall "SWITCH_CAPABILITY|switch"`.

Expected (fails if `FAST_LINKUP_CAPABLE` is missing):

| Platform | `FAST_LINKUP_CAPABLE` | Range fields |
| -------- | --------------------- | ------------ |
| KVM vs, VPP | `true` | Both absent (note 2). On vs, the syslog of the last swss start is expected to have `Failed to get fast linkup polling range: SAI_STATUS_NOT_IMPLEMENTED` and `Failed to get fast linkup guard range: SAI_STATUS_NOT_IMPLEMENTED` (WARNING, `swss#orchagent`); recorded, not asserted (the log may have rotated) |
| HW capable | `true` | Each present field matches `^\d+,\d+$` with min <= max, and both are present on the SN2700 SKUs (Q4) |
| HW not capable | `false` | Both absent ([switchorch.cpp L2571-L2576](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2571-L2576)) |

The values are recorded in the test report. The check fails on a capable platform if a range field is present but not `min,max`.

### 2. Global CLI and show

On KVM, TC-2.2 to TC-2.5 run with injected ranges (note 3). On HW, the published ranges are used.

#### TC-2.1 Show with no entry

Precondition: `SWITCH_FAST_LINKUP|GLOBAL` absent (skip the case otherwise; it is not deleted for this case).

1. `show switch-fast-linkup global`; `show switch-fast-linkup global --json`.

Expected: exit 0. Text output is the header only:

```text
+---------+---------+
| Field   | Value   |
+=========+=========+
+---------+---------+
```

JSON output parses to `{}`.

#### TC-2.2 Set all three parameters

1. `sudo config switch-fast-linkup global --polling-time 45 --guard-time 7 --ber 11`.
2. `sonic-db-cli CONFIG_DB hgetall "SWITCH_FAST_LINKUP|GLOBAL"`; `show switch-fast-linkup global`; `show switch-fast-linkup global --json`; S1.

Expected:

- Step 1 exits 0 with no output. Syslog has `config: Configured fast link-up global: {'polling_time': '45', 'guard_time': '7', 'ber_threshold': '11'}` at NOTICE.
- CONFIG_DB = `{polling_time: 45, guard_time: 7, ber_threshold: 11}` (strings).
- Text show (tabulate 0.9.0 `grid`, the version sonic-utilities pins; numeric strings are right-aligned; row order is the Redis hash order and is not asserted):

  ```text
  +---------------+---------+
  | Field         |   Value |
  +===============+=========+
  | polling_time  |      45 |
  +---------------+---------+
  | guard_time    |       7 |
  +---------------+---------+
  | ber_threshold |      11 |
  +---------------+---------+
  ```

- JSON show parses to the same three string values.
- S1: `SAI_SWITCH_ATTR_FAST_LINKUP_POLLING_TIMEOUT` = `45`, `SAI_SWITCH_ATTR_FAST_LINKUP_GUARD_TIMEOUT` = `7`, `SAI_SWITCH_ATTR_FAST_LINKUP_BER_THRESHOLD` = `11`.
- S3 for all tracked ports (the update does not flap a link on vs; on HW see TC-8.2).

#### TC-2.3 Partial update keeps the other fields

1. From TC-2.2: `sudo config switch-fast-linkup global --guard-time 8`.
2. `sudo config switch-fast-linkup global --ber-threshold 13`.

Expected: after step 1, CONFIG_DB = `{45, 8, 11}` and S1 guard = `8` with polling `45` and BER `11` unchanged; after step 2, CONFIG_DB BER = `13`, S1 BER = `13`. The `--ber-threshold` alias works like `--ber`.

#### TC-2.4 Range boundaries are accepted

For each of: polling min, polling max, guard min, guard max (from the ranges), `--ber 1`, `--ber 255`:

1. Run the command with that single option.

Expected: exit 0; CONFIG_DB and S1 have the value. (On HW, an orchagent that rejected a boundary would leave S1 unchanged and log `Invalid polling_time`; the case fails then.)

#### TC-2.5 Invalid values are rejected by the CLI

Run each row; after each, CONFIG_DB and S1 are unchanged.

| Arguments | Exit | Message (stable tokens) |
| --------- | ---- | ----------------------- |
| (none) | 2 | `Failed to configure fast link-up global: no options are provided` |
| `--polling-time <min-1>` | 1 | `polling_time <min-1> out of supported range [<min>, <max>]` |
| `--polling-time <max+1>` | 1 | `polling_time <max+1> out of supported range [<min>, <max>]` |
| `--guard-time <min-1>` (only if min > 0) | 1 | `guard_time <min-1> out of supported range [<min>, <max>]` |
| `--guard-time <max+1>` | 1 | `guard_time <max+1> out of supported range [<min>, <max>]` |
| `--ber 0` | 1 | `ber_threshold 0 out of supported range [1, 255]` |
| `--ber 256` | 1 | `ber_threshold 256 out of supported range [1, 255]` |
| `--polling-time -1` | 1 | `polling_time -1 out of supported range` |
| `--polling-time abc` | 2 | `Invalid value for '--polling-time'` |
| `--polling-time 45 --guard-time <max+1>` | 1 | `guard_time <max+1> out of supported range`; `polling_time` is not written either (all checks run before the write) |

#### TC-2.6 Missing range is rejected

KVM: no injection. HW: record the `FAST_LINKUP_GUARD_TIMER_RANGE` value, `hdel` it, run, then write it back (restore checked).

1. `sudo config switch-fast-linkup global --polling-time 45`.

Expected: exit 1, `Error: Fast link-up capability ranges are not defined on this platform`; CONFIG_DB and S1 unchanged. This is the code behaviour and the sonic-utilities unit test ([fast_linkup_test.py L379-L389](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/tests/fast_linkup_test.py#L379-L389)); the HLD says the ranges are optional (G1).

#### TC-2.7 Not capable: both CLIs reject

On a capable DUT, record `FAST_LINKUP_CAPABLE` and set it to `false` in STATE_DB for this case (CLI only, note 3). On a not-capable HW DUT, no injection.

1. `sudo config switch-fast-linkup global --polling-time 45`.
2. `sudo config interface fast-linkup <P1> enabled`.

Expected: both exit 1 with `Error: Fast link-up is not supported on this platform`; CONFIG_DB `SWITCH_FAST_LINKUP` and `PORT|<P1>` `fast_linkup` unchanged; S1 and S2 unchanged.

### 3. Per-port CLI and PortsOrch

#### TC-3.1 Enable and disable on an up port

1. Record S3 baseline. `sudo config interface fast-linkup <P1> enabled`.
2. CONFIG_DB `PORT|<P1>`, APPL_DB `PORT_TABLE:<P1>` field `fast_linkup`, S2, `show interfaces fast-linkup status`, S3.
3. `sudo config interface fast-linkup <P1> disabled`; repeat step 2.

Expected:

- Both commands exit 0 with no output.
- After step 1: CONFIG_DB and APPL_DB `fast_linkup` = `true`; S2 = `true`; the `<P1>` row of the show is `true`; S3 passes (no flap on vs; HW in TC-8.3).
- After step 3: all three are `false` and S3 passes. A port attribute that never left `false` in ASIC_DB fails the case (it proves the enable step reached the SAI).

#### TC-3.2 Show lists every port with a default

1. Enable `P1` and `P2`; `show interfaces fast-linkup status`.

Expected: header `Interface`, `fast_linkup` (tabulate `outline`); one row per CONFIG_DB `PORT` key in natural sort order (`Ethernet4` before `Ethernet12`); `P1` and `P2` `true`; every port without the field `false`. Example:

```text
+-------------+---------------+
| Interface   | fast_linkup   |
+=============+===============+
| Ethernet0   | true          |
| Ethernet4   | false         |
+-------------+---------------+
```

#### TC-3.3 Invalid per-port input

| Command | Exit | Output | Effect |
| ------- | ---- | ------ | ------ |
| `config interface fast-linkup <P1> on` | 2 | `Invalid value for '<enabled\|disabled>'` | Unchanged |
| `config interface fast-linkup Ethernet9999 enabled` | 1 | `Error: Interface name is invalid. Please enter a valid interface name` | Unchanged |
| `config interface fast-linkup <PortChannel> enabled` (an existing `PORTCHANNEL` key; skip if none) | 1 | `Invalid port <PortChannel>` on stderr (from `portconfig`) | `PORTCHANNEL\|<PortChannel>` and its members unchanged |
| `config interface fast-linkup <P1> enabled` twice | 0, 0 | none | Second call idempotent: S2 `true`, S3 passes |

#### TC-3.4 Alias naming mode

1. Read the alias of `P1` from CONFIG_DB `PORT|<P1>` `alias` (skip if equal to the name).
2. `sudo SONIC_CLI_IFACE_MODE=alias config interface fast-linkup <alias> enabled`.
3. `sudo SONIC_CLI_IFACE_MODE=alias config interface fast-linkup NoSuchAlias enabled`.

Expected: step 2 exits 0 and `PORT|<P1>` `fast_linkup` = `true`, S2 `true`. Step 3 exits 1 with `Error: Interface name is invalid. Please enter a valid interface name`: an unknown alias is returned unchanged by `interface_alias_to_name()` ([config/main.py L353-L359](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L353-L359)) and then fails the name check.

#### TC-3.5 Invalid value written directly to CONFIG_DB

1. From `P1` disabled: `sonic-db-cli CONFIG_DB hset "PORT|<P1>" fast_linkup yes`.
2. S2, S3, `show interfaces fast-linkup status`.
3. Restore `fast_linkup` `false`.

Expected:

- Syslog ERR `Failed to parse field(fast_linkup): invalid value(yes)` and ERR `Failed to parse configuration update for port <P1>, skipping it` (`swss#orchagent`); both are expected in LogAnalyzer for this case.
- S2 stays `false`; S3 passes (the port stays up).
- The show prints `yes` for `P1` (it prints CONFIG_DB as stored).

#### TC-3.6 Apply order

Run as two parametrized cases.

- `port_first`: enable `P1`, wait for S2 `true`, then `SWITCH_FAST_LINKUP|GLOBAL` = 45/7/11.
- `switch_first`: set 45/7/11, wait for S1, then enable `P1`.

Expected for both: S1 = 45/7/11 and S2 = `true`; no ERR from orchagent; S3 passes. Writes use the CLI on HW and GCU on KVM (the CLI needs ranges there).

### 4. YANG and GCU

GCU patches are applied with `apply_patch` and checked with `expect_op_success` or `expect_op_failure` ([gu_utils.py L119-L217](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/gu_utils.py#L119-L217)), with the module-owned checkpoint (baseline step 5), `rollback_or_reload` in teardown and then `delete_checkpoint` of that name only ([L304-L372](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/gu_utils.py#L304-L372)). On multi-ASIC the path has the `/asicN` prefix.

#### TC-4.1 GCU add, replace and remove of the global entry

1. Add `/SWITCH_FAST_LINKUP` = `{"GLOBAL": {"polling_time": "45", "guard_time": "7", "ber_threshold": "11"}}` (or `replace` of each field when the entry exists).
2. Replace `/SWITCH_FAST_LINKUP/GLOBAL/guard_time` with `"8"`.
3. Remove `/SWITCH_FAST_LINKUP`.

Expected: all three succeed. After step 1, S1 = 45/7/11. After step 2, S1 guard = `8`. After step 3, CONFIG_DB has no `SWITCH_FAST_LINKUP` key, syslog has ERR `Unsupported operation DEL for SWITCH_FAST_LINKUP` (expected in LogAnalyzer), and S1 still shows 45/8/11 (note 4; the DVS test `test_global_config_delete_does_not_clear_attrs` checks the same).

#### TC-4.2 GCU rejects values outside the YANG types

Each patch fails (`expect_op_failure`) and leaves CONFIG_DB and S1 unchanged.

| Patch (add or replace under `/SWITCH_FAST_LINKUP/GLOBAL`) | Reason |
| --------------------------------------------------------- | ------ |
| `polling_time` `"65536"` | `uint16` |
| `guard_time` `"256"` | `uint8` |
| `ber_threshold` `"256"` | `uint8` |
| `polling_time` `"abc"` | not a number |
| `unknown_field` `"1"` | not in the model |
| add `/SWITCH_FAST_LINKUP/fastlu_test` with `{"polling_time": "45"}` | only `GLOBAL` is modelled |

#### TC-4.3 GCU accepts a value outside the platform range; orchagent rejects it

HW capable with ranges only (on KVM orchagent has no range, note 2).

1. From S1 = `V1`: GCU replace `polling_time` with `<max+1>` and `guard_time` with `V2` guard in one patch. If the polling `max+1` does not fit `uint16` (see the out-of-range probes rule), use the guard probe instead (`guard_time` `<max+1>` with `polling_time` `V2`); if neither fits, skip with the ranges in the reason.

Expected: GCU succeeds (YANG has no platform range, [HLD L489-L492](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L489-L492)); CONFIG_DB has the new values; syslog NOTICE `Invalid polling_time <max+1>; allowed [<min>,<max>]` and ERR `Failed to configure fast link-up from CONFIG_DB`; S1 unchanged for both fields (the guard value of the same update is not applied, note 5). `show switch-fast-linkup global` shows `<max+1>` although the SAI has 45: the show reads CONFIG_DB only.

#### TC-4.4 GCU per-port field

1. Add `/PORT/<P1>/fast_linkup` `"true"`; then replace with `"false"`; then replace with `"yes"`.

Expected: the first two succeed with S2 `true` then `false`; the third fails (YANG `boolean`) and leaves CONFIG_DB and S2 unchanged. The `port_config_update_validator` of GCU checks only `fec` and `speed` ([field_operation_validators.py L216-L285](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/generic_config_updater/field_operation_validators.py#L216-L285)), so no admin-down step is needed.

#### TC-4.5 GCU remove of the per-port field

1. Add `/PORT/<P1>/fast_linkup` `"true"`; wait for S2 `true`.
2. Remove `/PORT/<P1>/fast_linkup`.
3. CONFIG_DB, `show interfaces fast-linkup status`, S2 after a 10 s window.

Expected (code at the pinned commits, G4): step 2 succeeds; the CONFIG_DB field is gone and the show prints `false` (default); S2 stays `true` because portmgrd forwards only the remaining fields and PortsOrch applies the attribute only when the field is present. The case asserts this current behaviour and records it; it changes when G4 is fixed (Q8). The restore writes `false` first (see [Restore](#restore)).

### 5. Direct CONFIG_DB writes to the global entry

These cases write with `sonic-db-cli CONFIG_DB hset`, bypassing the CLI and YANG, to check orchagent (as a broken `config_db.json` loaded with `config reload -f` would).

#### TC-5.1 Unknown field is ignored

1. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time 50 unknown_field 1`.

Expected: WARNING `Unknown field unknown_field in SWITCH_FAST_LINKUP`; S1 polling = `50`.

#### TC-5.2 Field that does not parse

1. From S1 = 45/7/11: `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time abc guard_time 8`.
2. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time 50 guard_time 300`.
3. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time 50 guard_time 8 ber_threshold -1`.

Expected (note 5; each line ERR, expected in LogAnalyzer):

| Step | Log | S1 after the step |
| ---- | --- | ----------------- |
| 1 | `Invalid polling_time value abc` | polling `45` (unchanged), guard `8` |
| 2 | `Invalid guard_time value 300` (`uint8`) | polling `50`, guard `8` (unchanged) |
| 3 | `Invalid ber_threshold value -1` | polling `50`, guard `8`, BER `11` (unchanged) |

On HW, `50` and `8` are the adjusted `V2` values; on KVM no range applies.

#### TC-5.3 Out-of-range value rejects the whole update

HW capable with ranges only.

1. From S1 = `V1`: `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time <max+1> guard_time <V2 guard>`.
2. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time <V1 polling> guard_time <guard max+1>`.

Each step runs only if its probe fits the field type (out-of-range probes rule); add `polling_time <min-1>` and `guard_time <min-1>` steps when `min > 0`.

Expected: step 1 NOTICE `Invalid polling_time <max+1>; allowed [<min>,<max>]`, step 2 NOTICE `Invalid guard_time <max+1>; allowed [<min>,<max>]`, each followed by ERR `Failed to configure fast link-up from CONFIG_DB`; S1 stays `V1` after every step (the valid field of the same update is not applied either).

#### TC-5.4 A key other than `GLOBAL` is applied

1. From S1 = 45/7/11: `hset "SWITCH_FAST_LINKUP|fastlu_test" polling_time 50`.
2. `del "SWITCH_FAST_LINKUP|fastlu_test"`.

Expected (code, G5): after step 1, S1 polling = `50` (SwitchOrch does not check the key, [switchorch.cpp L2700-L2735](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2700-L2735)); `show switch-fast-linkup global` still shows the `GLOBAL` values (45). After step 2, ERR `Unsupported operation DEL for SWITCH_FAST_LINKUP` and S1 polling stays `50`. Restore writes `GLOBAL` again. The case asserts the current behaviour and changes when G5 is fixed.

#### TC-5.5 Numbers with a `0x` prefix or a leading zero

1. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time 0x32`.
2. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time 055`.

Expected (code, G5): S1 polling = `50` after step 1 and `45` after step 2 (base 0: `0x32` is 50, `055` is octal 45; [converter.h L23](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L23)). On HW, step 1 writes `V2` polling in hex and step 2 writes `V1` polling in octal with a leading `0`. Whether YANG accepts `"055"` (as decimal 55) is Q12; this case records it with one GCU replace of `polling_time` with `"055"` and reports success or failure without asserting it.

#### TC-5.6 Not-capable platform: writes are a no-op

HW not capable only (`FAST_LINKUP_CAPABLE` `false` from the SAI; the vs SAI cannot produce this, note 2).

1. `hset "SWITCH_FAST_LINKUP|GLOBAL" polling_time 45 guard_time 7 ber_threshold 11`.
2. `hset "PORT|<P1>" fast_linkup true`.

Expected:

- Step 1: NOTICE `Fast link-up is not supported on this platform` and ERR `Failed to configure fast link-up from CONFIG_DB` (G3); S1 has none of the three fields.
- Step 2: if the SAI also reports the port attribute as not settable: NOTICE `Fast link-up is not supported on this platform` (PortsOrch) and S2 field absent. If the SAI reports it settable, S2 = `true` is recorded instead (Q11). S3 passes in both cases.

### 6. Persistence

Configuration for these cases: S1 = 45/7/11 and `P1` enabled. On HW the CLI writes it; on KVM GCU writes the global entry and the CLI writes `P1`.

#### TC-6.1 `config save` and `config reload`

1. Back up the saved files (baseline step 1). `sudo config save -y`.
2. `config_reload(duthost, safe_reload=True)` ([config_reload.py L361](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/config_reload.py#L361)).

Expected: CONFIG_DB entry and `PORT|<P1>` field back; TC-1.1 capability fields republished with the same values; S1 = 45/7/11 and S2 = `true` on the new switch object. A failure to re-apply after a cold start of syncd shows as missing S1 fields.

#### TC-6.2 `config reload` without `config save`

1. Saved file restored to the baseline (no feature entry, or the recorded one). Apply the configuration. `config_reload(duthost, safe_reload=True)`.

Expected: the running values are gone: CONFIG_DB equals the saved file. S1 and S2 are derived separately from the saved file (new switch and port objects): S1 has exactly the fields present in the saved `SWITCH_FAST_LINKUP|GLOBAL`, with their values (none when the entry is absent); S2 of `P1` equals the saved `PORT|<P1>` `fast_linkup` when that field is present (`true` enables the port whatever the global entry is, `false` gives an explicit `false`; [portsorch.cpp L5074-L5085](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5074-L5085)) and is absent when the field is absent. The running `V1` and `P1` `true` must not appear unless the saved file has them. This proves TC-6.1 depends on `config save`.

#### TC-6.3 Invalid value in the saved file blocks `config reload`

1. Copy `/etc/sonic/config_db.json`, add `"SWITCH_FAST_LINKUP": {"GLOBAL": {"guard_time": "300"}}`, write it back.
2. `sudo config reload -y` (no `-f`).
3. Restore the file from the copy and check its hash.

Expected: step 2 prints `/etc/sonic/config_db.json fails YANG validation!` and `Aborted!`, exits non-zero, and does not restart any service (swss `ActiveEnterTimestamp` unchanged); running CONFIG_DB unchanged. On multi-ASIC the invalid entry goes into `config_db0.json` and the message names that file.

#### TC-6.4 swss restart

1. `sudo systemctl reset-failed swss`; `sudo systemctl restart swss`; wait for `PORT_TABLE` `PortInitDone` and all baseline-up ports up (300 s).

Expected: TC-1.1 fields republished; S1 = 45/7/11 and S2 = `true` (orchagent re-reads CONFIG_DB at start). Exactly one swss restart in the module.

#### TC-6.5 Warm reboot

1. Record value and presence of STATE_DB `WARM_RESTART_ENABLE_TABLE|system` and `WARM_RESTART_ENABLE_TABLE|swss` field `enable` (per namespace). `config save -y` (saved files backed up first); `reboot(duthost, localhost, reboot_type="warm")` ([reboot.py L377](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/reboot.py#L377)).
2. Wait for the warm-boot finalizer: `systemctl is-active warmboot-finalizer` is not `active` and `WARM_RESTART_ENABLE_TABLE|system` `enable` is `false` (600 s, plan choice). The finalizer runs `config warm_restart disable` ([finalize-warmboot.sh L210-L217](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/files/image_config/warmboot-finalizer/finalize-warmboot.sh#L210-L217)), which writes `enable` `false` and does not delete the key ([config/main.py L4830-L4846](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L4830-L4846)).
3. In `finally` (also when step 1 or 2 fails): for `system` and `swss`, write the recorded `enable` value, or `del` the key when it was absent; check value and presence.

Expected: CONFIG_DB values kept; after reconciliation S1 = 45/7/11 and S2 = `true`, with port OIDs read again from `COUNTERS_PORT_NAME_MAP` after the reboot (R-04: no OID compare across the boot). After step 3 both warm-restart keys are back to their recorded value and presence.

#### TC-6.6 Cold reboot

1. `config save -y`; `reboot(duthost, localhost, reboot_type="cold")`.

Expected: as TC-6.1.

### 7. Multi-ASIC

KVM `vms-kvm-four-asic-t1-lag` or HW multi-ASIC. `P1` is a front-panel port of `asic0`.

#### TC-7.1 Per-port CLI needs `-n` and writes one namespace

1. `sudo config interface fast-linkup <P1> enabled` (no `-n`).
2. `sudo config interface -n asic0 fast-linkup <P1> enabled`.

Expected: step 1 exits 2 with `Missing option` naming `-n` / `--namespace`. Step 2 exits 0; `sonic-db-cli -n asic0 CONFIG_DB hget "PORT|<P1>" fast_linkup` = `true`, asic0 S2 = `true`; no other namespace has a change. The capability read uses the asic0 STATE_DB ([config/main.py L6007-L6011](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L6007-L6011)).

#### TC-7.2 GCU per namespace

1. GCU add `/asic0/SWITCH_FAST_LINKUP` = 45/7/11.

Expected: asic0 S1 = 45/7/11; S1 of the other namespaces unchanged.

#### TC-7.3 Global CLI and show on multi-ASIC

1. `sudo config switch-fast-linkup global --polling-time 45`.
2. With TC-7.1 and TC-7.2 applied: `show switch-fast-linkup global --json`; `show interfaces fast-linkup status`.

Expected (code, G2; derived, not run): step 1 exits 1 with `Error: Fast link-up is not supported on this platform`, because the CLI reads `SWITCH_CAPABILITY|switch` from the host STATE_DB, where no orchagent runs. Step 2: the JSON show prints the host CONFIG_DB entry (`{}` when none), not the asic0 values; the status show does not show `true` for `P1` (it reads the host CONFIG_DB `PORT` table). The case asserts this and changes when G2 is fixed.

### 8. Hardware: link-up behaviour

HW capable only, one test port `P1` with a fanout peer `F1` (`fanouthost.shutdown()` / `no_shutdown()`, [fanout.py L71-L118](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/devices/fanout.py#L71-L118)). These cases flap `P1` only. Every case programs the timers it depends on with the CLI and checks them in S1 before it starts, because the SAI keeps the last values after a delete of the global entry (note 4, [switchorch.cpp L2736-L2739](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2736-L2739)); the windows below are computed from the S1 values `Tp` (polling) and `Tg` (guard), not from defaults.

#### TC-8.1 Platform capability record

1. TC-1.1 on the HW DUT; record `show platform summary` (platform, HwSKU, ASIC), the SKU `sai.profile` line `SAI_KEY_FAST_LINKUP_ENABLED`, and the two ranges.

Expected: capable with both ranges. On an SN2700 SKU of the table in [Source references](#source-references), the key is `1`. The record goes into the report and is used by Q4.

#### TC-8.2 Global update while links are up

1. Record S3 for all ports that are up. Set `V1` with the CLI; then `V2`.

Expected: S1 follows each update; S3 passes for every up port, not only `P1` (a parameter change must not retrain links).

#### TC-8.3 Per-port enable and disable while the link is up

1. Record S3. Enable `P1`; wait 10 s; disable `P1`; wait 10 s.

Expected: S2 follows; S3 passes for `P1` and its fanout peer stays up (`F1` oper up on the fanout). If the SAI retrains the link on this set (Q9), the case fails and the result is recorded.

#### TC-8.4 Link-up time: off, on, off again

Method (plan choice; the HLD gives no method or number, [HLD L512](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L512)):

- Fanout safety: record the admin state of `F1` before the case. The whole case runs in `try`/`finally`; the `finally` is unconditional and does not depend on the DUT: if `F1` was admin up at start, call `no_shutdown(F1)` (also when a wait timed out or an exception was raised between `shutdown` and `no_shutdown`), then wait up to `Tp` + 60 s for `P1` oper up; a failed restore fails the case with the fanout and port names, so the operator can act. The DUT module reload does not restore the fanout.
- Global parameters: set explicitly with the CLI to `polling_time` 60, `guard_time` 10, `ber_threshold` 12 when these are in the published ranges (else the adjusted values), and check S1. `Tp` and `Tg` below are the S1 values.
- One flap: `F1` shutdown; wait until APPL_DB `PORT_TABLE:<P1>` `oper_status` = `down` (10 s); hold 5 s; read the DUT clock `t0` (`date +%s.%N`); `F1` no shutdown; read the DUT clock `t1`; wait until `oper_status` = `up` (`Tp` + 60 s, fail on timeout); take `tu` = the syslog timestamp of the first `Port <P1> oper state set from down to up` after `t0`. Link-up time `T = tu - t0`; command latency `d = t1 - t0`. Then wait `Tg` + 5 s from `tu` before the next flap, so the guard timer has expired.
- Phase A (`fast_linkup` `false`): 1 warm-up flap, then 10 measured flaps.
- Phase B (`enabled`): 1 warm-up flap (the HLD reuses the EQ of the previous successful link-up, [HLD L58-L61](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L58-L61)), then 10 measured flaps.
- Phase C (`disabled` again): 1 warm-up flap, then 10 measured flaps.

Expected (plan choice, see Q1 for the platform numbers):

1. Every flap comes back up within `Tp` + 60 s, and APPL_DB `flap_count` of `P1` grows by exactly 2 per flap (a hidden extra flap, for example a guard fallback, fails the case).
2. `median(T_B) < median(T_A) - max(d)`: the improvement is larger than the worst command latency of the 30 flaps.
3. `median(T_C) > median(T_B) + max(d)`: disabling removes the effect.
4. All `T` and `d` values, the port speed, FEC, cable type and the fanout model are reported.

Run time: 33 flaps x (about 5 s down + T + `Tg` + 5 s) is about 15 min for `T` near 10 s and `Tg` 10 s.

#### TC-8.5 Strict BER threshold (characterization)

This case records behaviour; it does not prove the BER fallback. A measured BER of 0 is below any threshold, including 1e-255, so on a clean link the quality gate can pass and no fallback happens ([saiswitch.h L3529-L3549](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h#L3529-L3549)). A real check needs a non-zero BER stimulus (an attenuator or a degraded cable), which a standard testbed does not have (Q3).

1. Enable `P1`; set `--ber 255` (the CLI maximum) and the guard time `Tg` explicitly; check S1. One warm-up flap with the TC-8.4 fanout safety.
2. One measured flap as in TC-8.4. Start the observation at `tu` (the recovery), not after the inter-flap wait, and observe `P1` for 3 x `Tg`.

Expected: `P1` is up at the end of the observation (else the case fails). The `flap_count` change during the observation, the time of any extra down/up relative to `tu`, and the link-up time `T` are reported; no value of them is asserted. With a BER stimulus, the expected result by the SAI text is a regular link-up after `Tg` (one extra down/up, or the next recovery taking the regular time), to be fixed when Q3 is answered.

## HLD Traceability

| HLD item | Test cases |
| -------- | ---------- |
| 1.2.1 req. 1: capability and ranges in STATE_DB ([HLD L79](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L79)) | TC-1.1, TC-8.1, TC-6.1, TC-6.4 |
| 1.2.1 req. 2: global parameters, support and range validation ([HLD L80](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L80)) | TC-2.2 to TC-2.7, TC-4.1 to TC-4.3, TC-5.1 to TC-5.6 |
| 1.2.1 req. 3: per-port enable programs `SAI_PORT_ATTR_FAST_LINKUP_ENABLED` ([HLD L81](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L81)) | TC-3.1 to TC-3.6, TC-4.4, TC-4.5 |
| 1.2.1 req. 4: fast bring-up on recovery, fallback on failure or high BER ([HLD L82](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L82)) | TC-8.4, TC-8.5 |
| 1.2.1 req. 5: CLI and YANG ([HLD L83](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L83)) | Sections 2, 3, 4 |
| 1.2.2 unsupported platform: global rejected, per-port no-op ([HLD L96-L98](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L96-L98)) | TC-2.7, TC-5.6 |
| 1.2.3 error handling, CLI and OA ([HLD L100-L115](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L100-L115)) | TC-2.5, TC-2.6, TC-2.7, TC-3.3, TC-3.5, TC-5.1 to TC-5.6 |
| 1.2.4 event logging ([HLD L117-L153](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L117-L153)) | TC-2.2 (CLI NOTICE), TC-4.1 (DEL), TC-4.3, TC-5.1 to TC-5.6 (levels as in the code; G3 and G6) |
| 2.3.1 partial updates, idempotent apply ([HLD L229-L245](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L229-L245)) | TC-2.3, TC-3.3 (twice), TC-4.1 |
| 2.3.2 namespace-aware ([HLD L258-L261](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L258-L261)), 2.4.2 namespace note ([HLD L442](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L442)) | TC-7.1 to TC-7.3 |
| 2.4 CLI and show output ([HLD L358-L443](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L358-L443)) | TC-2.1, TC-2.2, TC-3.2, TC-3.4 |
| 2.6 YANG ([HLD L445-L492](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L445-L492)) | TC-4.1 to TC-4.4, TC-6.3 |
| 3.1 unit tests ([HLD L496-L510](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L496-L510)) | System-level equivalents: TC-1.1, TC-2.2, TC-2.5, TC-2.7, TC-3.1, TC-3.2, TC-5.3 |
| 3.2 verification, no content yet ([HLD L512](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L512)) | Section 6, section 8 |

## Topology Applicability Matrix

**KVM** = vs (`vms-kvm-t0`; VPP expected the same). **HW-C** = hardware with `FAST_LINKUP_CAPABLE` `true` and both ranges. **HW-N** = hardware with `false`. **MA** = multi-ASIC (KVM or HW). P1 to P3 = suggested priority.

| Cases | KVM | HW-C | HW-N | MA | Notes | Priority |
| ----- | --- | ---- | ---- | -- | ----- | -------- |
| TC-1.1 | Yes | Yes | Yes | Per namespace | Expected values per platform type | P1 |
| TC-2.1 | Yes | Yes | Yes | No (host DB) | | P2 |
| TC-2.2 to TC-2.5 | Yes, with range injection | Yes | No | No (G2) | | P1 |
| TC-2.6 | Yes (natural) | Yes (one range removed) | No | No | | P2 |
| TC-2.7 | Yes (STATE_DB set to `false`) | Yes (same) | Yes (natural) | No | | P1 |
| TC-3.1 to TC-3.5 | Yes | Yes | TC-3.3 rows 1 and 2 only (the CLI rejects the others as not supported) | With `-n` | | P1 |
| TC-3.6 | Yes (GCU for global) | Yes | No | With `-n` and `/asicN` | | P2 |
| TC-4.1, TC-4.2, TC-4.4 | Yes | Yes | TC-4.2 only | With `/asicN` | | P1 |
| TC-4.3 | No (no range in orchagent) | Yes | No | Per namespace | | P2 |
| TC-4.5 | Yes | Yes | No | Per namespace | Documents G4 | P2 |
| TC-5.1, TC-5.2, TC-5.4, TC-5.5 | Yes | Yes | No | Per namespace | TC-5.4, TC-5.5 document G5 | P2 (TC-5.5 P3) |
| TC-5.3 | No | Yes | No | Per namespace | | P1 |
| TC-5.6 | No (vs is capable) | No | Yes | Per namespace | | P1 |
| TC-6.1, TC-6.2, TC-6.4, TC-6.6 | Yes | Yes | No | Yes | Disruptive | P1 |
| TC-6.3 | Yes | Yes | Yes | Yes (`config_db0.json`) | No reload happens | P2 |
| TC-6.5 | Yes (t0) | Yes (warm-reboot capable platforms) | No | Not planned | Disruptive | P2 |
| TC-7.1 to TC-7.3 | MA only | MA only | MA only | Yes | TC-7.3 documents G2 | P2 |
| TC-8.1 to TC-8.3 | No | Yes | No | Per namespace | | P1 |
| TC-8.4 | No | Yes, fanout link | No | Per namespace | Disruptive for `P1` | P1 |
| TC-8.5 | No | Yes, fanout link | No | Per namespace | Characterization; fallback needs a BER stimulus (Q3) | P3 |

## Automation Notes

- **Module.** `tests/platform_tests/test_fast_linkup.py` with `pytest.mark.topology("any")` and `pytest.mark.device_type("physical")` only on the section 8 cases (as a separate module `tests/platform_tests/test_fast_linkup_hw.py`, so the KVM module has no physical mark). Use `duthosts`, `enum_rand_one_per_hwsku_frontend_hostname`, `enum_frontend_asic_index` for namespaces, `loganalyzer`, `fanouthosts`.
- **Feature detection.** Decide support without the CLI: the image supports the feature when `/usr/local/yang-models/sonic-fast-linkup.yang` exists and STATE_DB `SWITCH_CAPABILITY|switch` has a `FAST_LINKUP_CAPABLE` field (published by every orchagent of a feature image, `true` or `false`; per namespace on multi-ASIC). If neither is present (`202511`), skip the module with that reason. If only one is present, fail (inconsistent image). On a supported image, `show switch-fast-linkup --help`, `config switch-fast-linkup global --help` and `config interface fast-linkup --help` must exit 0; a failure there fails the module, it is not a skip (the commands are registered at [config/main.py L5933-L5949](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5933-L5949)).
- **Platform type.** Decide KVM / HW-C / HW-N at run time from `duthost.facts["asic_type"] == "vs"` and TC-1.1, not from a platform list. The capable and not-capable cases are separate test functions, each skipped by that check, so a skip never hides a failure of another check (R-06).
- **Marks.** No conditional mark is proposed. The cases that document G2, G4 and G5 assert the current code; if issues are opened for them (Q13), each such case gets its own conditional mark with the issue URL.
- **PR testing.** Add the KVM module to `.azure-pipelines/pr_test_scripts.yaml` for `t0` (and the VPP `t0` job when it is verified).
- **Restore.** As in [Setup and Restore](#setup-and-restore); restore in `finally`, check after it; never `return` or `assert` in `finally`.
- **Run time.** KVM module about 30 min (six reloads, restarts or reboots of about 3 to 5 min each, rest under 5 min). HW module about 20 min (TC-8.4 15 min).

## Open Questions for Reviewers

1. **Link-up time numbers.** The HLD has no verification method or target (section 3.2 has no content). Which link-up time with and without fast link-up does Nvidia expect per platform, speed, FEC and cable type? TC-8.4 now asserts only "faster than without, by more than the command latency".
2. **Trigger and peer.** Which events use the fast path: a remote shutdown (TC-8.4), a local `config interface shutdown` and `startup`, a cable pull, a transceiver reset? Does the peer (fanout) need the feature or a specific model?
3. **Strict BER fallback.** At guard-time expiry with a BER above the threshold, does the link go down and train again (one extra flap), or is the next recovery a regular one? Is there a supported way to raise the BER on a test link? TC-8.5 only records behaviour until then.
4. **Platforms.** Only three SN2700 SKUs set `SAI_KEY_FAST_LINKUP_ENABLED=1`. What do other Nvidia SKUs report without the key: capable or not? Which other vendors implement the attributes?
5. **Ranges optional?** Should the CLI accept global values when the SAI publishes no range, as the HLD says (G1)? Today the CLI cannot configure the feature on such a platform, including KVM.
6. **Multi-ASIC global CLI.** Should `config switch-fast-linkup global` and both `show` commands get `-n` (or apply to all namespaces), as the HLD namespace notes suggest (G2)?
7. **Delete of the global entry.** Should a DEL of `SWITCH_FAST_LINKUP|GLOBAL` restore the SAI defaults, and should it be logged below ERR (it fails LogAnalyzer today)?
8. **Removing the per-port field.** Should removing `PORT|<if>` `fast_linkup` (GCU remove) disable the SAI attribute, matching the YANG default `false` and the show (G4)?
9. **Set on an up port.** Does setting `SAI_PORT_ATTR_FAST_LINKUP_ENABLED` retrain the link on Nvidia? PortsOrch sets it again on every port update that carries the field (note 7).
10. **Fast and express reboot.** Ports go down and up during these boots. Should the fast path apply there, and should cases be added?
11. **Port capability.** PortsOrch uses its own port-level capability, but STATE_DB publishes only the switch-level one and the CLI checks only that. Should a port-level capability be published?
12. **Number formats.** Should orchagent reject `0x` and leading-zero numbers that YANG reads differently (G5)? Does libyang accept `"055"` for a `uint16` leaf?
13. **Issues.** Should G1 to G5 be opened as sonic-utilities and sonic-swss issues, so that the cases that document them can carry conditional marks?
14. **Range injection.** Is writing the two range fields (and `FAST_LINKUP_CAPABLE` `false`) into STATE_DB acceptable on KVM to test the CLI, given that orchagent does not read them back?

## Bugs and Gaps Found

Differences between the HLD and the merged code, found by reading the code at the pinned commits. None was run on a device. None is filed yet (Q13).

1. **G1: The CLI requires both ranges; the HLD says they are optional.** The HLD says the ranges are "optional" and that the timers are "validated against STATE_DB range if present" ([HLD L69](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L69), [L383-L384](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L383-L384)), and orchagent works without them ([switchorch.cpp L2626, L2634](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2626-L2634)). The CLI rejects any global command when either range is missing ([config/main.py L5956-L5959](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5956-L5959)), even `--ber` alone, which has no platform range. Effect: on KVM (note 2) and on any SAI that is capable without ranges, the global parameters cannot be set with the CLI (TC-2.6).
2. **G2: Global CLI and both show commands ignore ASIC namespaces.** They use `Db().cfgdb` and `Db().db`, the host namespace ([db.py L14-L19](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/utilities_common/db.py#L14-L19); [config/main.py L5951-L5980](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5951-L5980); [show/main.py L3113](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/main.py#L3113); [show/interfaces/__init__.py L1372-L1373](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/interfaces/__init__.py#L1372-L1373)). On multi-ASIC the capability is published only in the ASIC namespaces, so the global CLI always says "not supported", and the shows do not show the per-ASIC configuration that `config interface -n` writes. The HLD says the OA is namespace-aware and the namespace is propagated ([HLD L260](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L260), [L442](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L442)). TC-7.3.
3. **G3: A not-supported switch update logs ERR.** The HLD says: not supported, emit NOTICE and return without SAI calls (safe no-op), and its event table has NOTICE for this event ([HLD L241](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L241), [L153](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L153)). `setSwitchFastLinkup()` returns `false` on this path and the caller then logs ERR `Failed to configure fast link-up from CONFIG_DB` ([switchorch.cpp L2619-L2623](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2619-L2623), [L2731-L2734](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2731-L2734)). Effect: a configuration with `SWITCH_FAST_LINKUP` (for example a config file moved from a capable device) gives an ERR at each swss start on a not-capable platform, which LogAnalyzer flags. TC-5.6.
4. **G4: Removing the per-port field does not disable the port.** YANG gives `fast_linkup` the default `false` ([sonic-port.yang L252-L256](https://github.com/sonic-net/sonic-buildimage/blob/c4acde99bbdad4015ed285f8a040208fd2a58b61/src/sonic-yang-models/yang-models/sonic-port.yang#L252-L256)) and the show prints `false` for a missing field. But after a remove, portmgrd forwards only the remaining fields ([portmgr.cpp L186-L214](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/portmgr.cpp#L186-L214)) and PortsOrch sets the attribute only when the field is present ([portsorch.cpp L5074-L5085](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5074-L5085)), so the SAI stays enabled until the next swss start. TC-4.5.
5. **G5: orchagent accepts input that YANG and the HLD do not.** (a) Any key of `SWITCH_FAST_LINKUP` is applied, while the schema has only `GLOBAL` ([HLD L271](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L271); [switchorch.cpp L2700-L2735](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/switchorch.cpp#L2700-L2735)). (b) Numbers are parsed in base 0 ([converter.h L23](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L23)), so `055` is programmed as 45. (c) `ber_threshold` `0` passes YANG (`uint8`) and orchagent but the CLI rejects it ([config/main.py L5975-L5977](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L5975-L5977)). TC-5.4, TC-5.5.
6. **G6: HLD text does not match the code.** The SAI attribute names are `SAI_SWITCH_ATTR_FAST_LINKUP_POLLING_TIMEOUT`, `..._GUARD_TIMEOUT` and `..._POLLING_TIMEOUT_RANGE`, `..._GUARD_TIMEOUT_RANGE`, not `..._POLLING_TIME`, `..._GUARD_TIME`, `..._POLLING_TIME_RANGE`, `..._GUARD_TIME_RANGE` ([HLD L193-L200](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L193-L200); [saiswitch.h L3500-L3551](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h#L3500-L3551)). The HLD YANG has `guard_time` `uint16` ([HLD L471-L474](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L471-L474)); the model has `uint8`. The HLD show examples ([HLD L401-L408](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L401-L408), [L429-L434](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L429-L434)) differ from the `grid` and `outline` tables the code prints (TC-2.2, TC-3.2). The CLI logs the applied event at NOTICE, the HLD says INFO ([HLD L127](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md#L127)).
7. **G7: The switch-level not-capable path and the orchagent range check have no automated test on a real or vs SAI.** The port-level no-op is covered by the swss mock test `FastLinkupUnsupportedReturnsSuccess` ([portsorch_ut.cpp L3311-L3337](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/portsorch_ut.cpp#L3311-L3337)), which forces `m_fastLinkupPortAttrSupported` to `false`; no mock or DVS test reaches `setSwitchFastLinkup()` with the switch not capable. The DVS cases `test_global_config_rejected_when_not_capable` and `test_port_fast_linkup_unsupported_no_blocking` skip unless the switch is not capable ([test_fast_linkup.py L48-L52](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_fast_linkup.py#L48-L52)), and the vs SAI always reports capable (note 2). The same holds for the range cases, which skip because vs publishes no range ([L55-L60](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/test_fast_linkup.py#L55-L60)). Only HW-N (TC-5.6) and HW-C (TC-4.3, TC-5.3) runs cover the switch-level not-capable path and the range check end to end.

## References

- HLD: [Fast Link-Up](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/fast-linkup/fast-link-up-hld.md), [SONiC PR 2170](https://github.com/sonic-net/SONiC/pull/2170)
- [sonic-swss PR 4111](https://github.com/sonic-net/sonic-swss/pull/4111) (orchagent, merge commit [1db6082](https://github.com/sonic-net/sonic-swss/commit/1db60827180d8ef4d03956f371013de8fdb294e1)), [sonic-swss PR 4471](https://github.com/sonic-net/sonic-swss/pull/4471) (capability query log level, [66c9275](https://github.com/sonic-net/sonic-swss/commit/66c92757f11f978c85aea312e63995beb48cf23d))
- [sonic-utilities PR 4182](https://github.com/sonic-net/sonic-utilities/pull/4182) (CLI, merge commit [f246da2](https://github.com/sonic-net/sonic-utilities/commit/f246da25f25af109023c873496370b632929971c))
- [sonic-buildimage PR 24983](https://github.com/sonic-net/sonic-buildimage/pull/24983) (YANG and SN2700 `sai.profile`, merge commit [51833c1](https://github.com/sonic-net/sonic-buildimage/commit/51833c12029772450f98fe47b7b194c75f090fca))
- SAI: [saiswitch.h L3500-L3551](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiswitch.h#L3500-L3551), [saiport.h L2931-L2938](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saiport.h#L2931-L2938)
- sonic-mgmt helpers: [gu_utils.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/gu_utils.py#L119-L217), [config_reload.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/config_reload.py#L361), [reboot.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/reboot.py#L377), [fanout.py](https://github.com/sonic-net/sonic-mgmt/blob/c94588a7f539024de2b1074d4b3097a3cda4a0d4/tests/common/devices/fanout.py#L71-L118)
