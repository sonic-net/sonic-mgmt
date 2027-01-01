# Orchagent Error Handling Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/28/2026 | Khozema Miyaji | Initial version of test plan |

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
- [Pre-validation Status](#pre-validation-status)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| SAI failure | A SAI create, set, or remove call whose status `handleSaiCreateStatus()`, `handleSaiSetStatus()`, or `handleSaiRemoveStatus()` passes to `handleSaiFailure()` ([`saihelper.cpp` L645-775](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L645-L775), [`saihelper.cpp` L836-869](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L836-L869)). A failed get call is not a SAI failure: it logs NOTICE and does not call `handleSaiFailure()` ([`saihelper.cpp` L777-807](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L777-L807)) |
| Resource status | `SAI_STATUS_INSUFFICIENT_RESOURCES` (-4), `SAI_STATUS_TABLE_FULL` (-13), `SAI_STATUS_NO_MEMORY` (-3), `SAI_STATUS_NV_STORAGE_FULL` (-21) ([`saihelper.cpp` L828-834](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L828-L834); values: [`saistatus.h` L65](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L65), [`saistatus.h` L70](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L70), [`saistatus.h` L117](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L117), [`saistatus.h` L164](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L164), with the sign from [`saistatus.h` L40-43](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L40-L43)) |
| Health entry | STATE_DB key `PROCESS_HEALTH\|orchagent` with the fields `unhealthy` (`true` or `false`) and `error` ([`saihelper.cpp` L115-116](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L115-L116), [`saihelper.cpp` L1196-1218](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1196-L1218)) |
| Health log | The ERR line that the main loop of orchagent writes about once per second while the health entry says unhealthy. The text is the `error` field. In syslog the line has the function name `start:` ([`orchdaemon.cpp` L1138-1154](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1138-L1154)) |
| Catch-all | The `catch` blocks around `doTask(Consumer&)` in `Consumer::drain()` that log `Exception caught: type=...` and return ([`orch.cpp` L629-658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L629-L658)) |
| Parked rule | An ACL rule whose create failed with a resource status. It is held in the retry cache of the consumer with the constraint `RETRY_CST_SAI_RESOURCE` and the table name ([`aclorch.cpp` L6209-6229](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6209-L6229), [`retrycache.h` L17](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/retrycache.h#L17)) |
| Limiter | The vslib resource limiter. The key `SAI_VS_RESOURCE_LIMITER_FILE` in `sai.profile` names a file with lines `SAI_OBJECT_TYPE_<X>=<limit>`. A create of type `<X>` returns `SAI_STATUS_INSUFFICIENT_RESOURCES` when `<limit>` objects exist ([`saivs.h` L35-43](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/saivs.h#L35-L43), [`ResourceLimiterParser.cpp` L12-85](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/ResourceLimiterParser.cpp#L12-L85), [`SwitchStateBase.cpp` L243-266](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L243-L266)) |
| Forced event | A configuration change that makes orchagent run its select loop and then `doTask()` of all orchs once ([`orchdaemon.cpp` L1206-1216](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1206-L1216)). The plan uses `config vlan add 3003`, waits for VLAN 3003 in ASIC_DB, and runs `config vlan del 3003` |
| vs | The KVM virtual switch image. Its `syncd` uses vslib |
| B | A baseline count of objects of one SAI type in ASIC_DB, read before a limiter is set |

## Introduction

### Objective

Before this work, orchagent called `abort()` on most failed SAI calls. The `swss` service then restarts, and the data plane is disrupted. The HLD sets the goal to handle SAI errors without a crash ([HLD L52-56](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L52-L56)) and describes three ways to handle a failed status ([HLD L92-105](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L92-L105)). The merged code adds four parts on top of the phase 1 status handling ([sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587)):

1. A failed create, set, or remove logs an ERR line, publishes an event, asks `syncd` for a SAI failure dump, and does not abort ([sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040)).
2. The failure is written to the STATE_DB health entry, and an ERR line repeats about once per second until orchagent restarts or an operator resets the entry ([sonic-swss PR 4622](https://github.com/sonic-net/sonic-swss/pull/4622), [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040)).
3. An exception thrown while a table is processed is caught and logged, and orchagent continues with the other tables ([sonic-swss PR 4469](https://github.com/sonic-net/sonic-swss/pull/4469)).
4. An ACL rule whose create fails for lack of resources is parked, and is tried again only when a rule of the same table is removed ([sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470)).

This test plan validates on a single-DUT `t0` and `t1` testbed that:

1. a SAI failure does not restart orchagent, and it sets the health entry, the health log, the event, and the dump request;
2. the health entry is reset at a cold start, and follows an operator who deletes or resets it;
3. an exception in one table is logged with its type and table, orchagent keeps processing other tables, and a corrected entry is applied;
4. a resource failure of a router interface is retried and is applied when the resource is free;
5. a parked ACL rule is not retried on every pass, is applied when a rule of its table is removed, and is dropped by a delete.

No sonic-mgmt test asserts the health entry, the health log, the event, the catch-all log, or the ACL parking today ([Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)).

## Feature Overview

### Merged changes

| Change | Merge commit (sonic-swss) | What it changes | In `202511` (`177c7a00`) | In `202605` (`4adc1f71`) |
| ------ | ------------------------- | --------------- | ------------------------ | ------------------------ |
| [sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587) (phase 1, base) | [`f38f6e44`](https://github.com/sonic-net/sonic-swss/commit/f38f6e445199f7d10ee3e82bb660a7d53dfac233) | Status handling in `handleSai<Op>Status()`, `handleSaiFailure()`, the event and the dump request | Yes | Yes |
| [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040) | [`61d0c0d2`](https://github.com/sonic-net/sonic-swss/commit/61d0c0d2639ce64048d41cde17d3bc9850d7a068) | Create, set, and remove failures call `handleSaiFailure()` with `abort_on_failure` false; the health log in the main loop | Yes, as [sonic-swss PR 4136](https://github.com/sonic-net/sonic-swss/pull/4136) ([`06e0d768`](https://github.com/sonic-net/sonic-swss/commit/06e0d768a44c42b1393aa9bffb877a1aca1e78b8)), with the health state in memory only | Yes |
| [sonic-swss PR 4469](https://github.com/sonic-net/sonic-swss/pull/4469) | [`cb37c045`](https://github.com/sonic-net/sonic-swss/commit/cb37c045314b0934f88a5626ef4e51a3fcbcf222) | Catch-all in `Consumer::drain()` and `Orch::doTask()` | No | Yes |
| [sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470) | [`79fa04b1`](https://github.com/sonic-net/sonic-swss/commit/79fa04b14583827e2d77bfdec612ee3806582752) | `isSaiStatusResourceFull()`, ACL rule parking and release | No | Yes |
| [sonic-swss PR 4622](https://github.com/sonic-net/sonic-swss/pull/4622) | [`84b4df1d`](https://github.com/sonic-net/sonic-swss/commit/84b4df1da4ce3b7c86a0b77a5454c4d1f70d29d5) | The health entry in STATE_DB | No | Yes |
| [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950) (related) | [`ca7b1cfc`](https://github.com/sonic-net/sonic-swss/commit/ca7b1cfcc17e23a8396baf0021c24861e612d447) | A duplicate route create (`SAI_STATUS_ITEM_ALREADY_EXISTS`) is kept for retry without ownership. TC-1.2 depends on it | No | Yes, as [sonic-swss PR 4976](https://github.com/sonic-net/sonic-swss/pull/4976) ([`4c19fd32`](https://github.com/sonic-net/sonic-swss/commit/4c19fd32518cf6d12223d16a4b6a9b672e7503ca)) |

`202611` (`77f2a9c6`) has all six changes and the same behavior as master on the paths of this plan. `202505` (`e9dcd50b`) has [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040) as [sonic-swss PR 4047](https://github.com/sonic-net/sonic-swss/pull/4047), but not the other three changes or [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950); `202405` and `202411` have none of the four changes. [sonic-sairedis PR 1716](https://github.com/sonic-net/sonic-sairedis/pull/1716) is open and is not in scope (see [Scope](#scope)).

### Behaviors from the source

The plan derives every expected result from the code at the pinned SHAs below. B1 to B12 are the behaviors that the test cases check.

**B1. Status handling.** `handleSai<Op>Status()` maps a SAI status to a task status ([`saihelper.cpp` L645-806](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L645-L806)):

| Status | Create | Set | Remove |
| ------ | ------ | --- | ------ |
| `SAI_STATUS_SUCCESS` | success | success | success |
| `SAI_STATUS_ITEM_ALREADY_EXISTS` | success, NOTICE `Returning success for create operation, SAI API: <api>, status: <status>` | success, NOTICE | success, WARN |
| `SAI_STATUS_ITEM_NOT_FOUND`, `SAI_STATUS_ADDR_NOT_FOUND` | success, WARN | success, NOTICE | success, NOTICE |
| `SAI_STATUS_OBJECT_IN_USE` | success, WARN | success, WARN | `task_need_retry`, no log |
| Resource status | `task_need_retry`, no log | `task_need_retry`, no log | success, WARN |
| Any other status | `handleSaiFailure()`, `task_failed` | `handleSaiFailure()`, `task_failed` | `handleSaiFailure()`, `task_failed` |

`parseHandleSaiStatusFailure()` returns `true` (drop the entry) for `task_failed` and `false` (keep it for retry) for `task_need_retry` ([`saihelper.cpp` L809-826](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L809-L826)).

**B2. `handleSaiFailure()`** ([`saihelper.cpp` L836-869](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L836-L869)):

- builds the text `Encountered failure in <oper> operation, SAI API: <api>, status: <status>` (L843-844), writes it to the health entry with `unhealthy` `true` (L845), and logs it as ERR (L846);
- publishes the event `sai-operation-failure` with the parameters `operation`, `api`, and `status` (L849-853) on the publisher `sonic-events-swss` ([`orchdaemon.cpp` L208](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L208));
- sets `SAI_REDIS_SWITCH_ATTR_NOTIFY_SYNCD` to `SAI_REDIS_NOTIFY_SYNCD_INVOKE_DUMP`, and logs `Failed to take sai failure dump <rv>` when that fails (L855-863);
- calls `abort()` only when `abort_on_failure` is true (L864-868). The create, set, and remove handlers pass `false` (B1). The callers that pass `true` are the init and flush paths ([`main.cpp` L203](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L203), [`main.cpp` L865](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L865), [`main.cpp` L896](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L896), [`main.cpp` L911](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L911), [`main.cpp` L983](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L983), [`orchdaemon.cpp` L966-976](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L966-L976)).

**B3. Health entry.** `initSaiFailureTable()` opens STATE_DB table `PROCESS_HEALTH` ([`saihelper.cpp` L1190-1194](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1190-L1194)). At start, `main()` writes `unhealthy` `false` and `error` `""` ([`main.cpp` L616-619](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L616-L619)); this is the only call that writes `false`. `setSaiFailureStatus()` writes both fields and keeps a cache in memory ([`saihelper.cpp` L1196-1218](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1196-L1218)). On a cold start `swss.sh` also deletes `PROCESS_HEALTH*` from STATE_DB before orchagent starts ([`files/scripts/swss.sh` L428-438](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/files/scripts/swss.sh#L428-L438)). No other repository reads the entry (no CLI shows it).

**B4. Health log.** The main loop waits in `select()` with a timeout of 1000 ms ([`orchdaemon.cpp` L26](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L26), [`orchdaemon.cpp` L1125](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1125)). When 1000 ms or more passed since the last run, it flushes and calls `getSaiFailureStatus()`; if that returns true it logs the `error` text as ERR ([`orchdaemon.cpp` L1138-1154](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1138-L1154)). So the interval between two health log lines is at least 1000 ms, and at most about 2000 ms plus the time of one `doTask()` pass.

**B5. Reading the health entry.** `getSaiFailureStatus()` ([`saihelper.cpp` L1220-1268](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1220-L1268)):

- returns false without a STATE_DB read when the cache says healthy (L1225-1228). A raw write of `unhealthy` `true` while healthy is not seen;
- keeps reporting the last error when the key is missing (L1238-1244). It does not write the key again;
- returns the `error` field from STATE_DB, with the default `Orchagent is unhealthy` (L1252-1260);
- clears the cache and returns false when `unhealthy` is not `true` (L1261-1267). This is the operator reset.

**B6. Catch-all.** `Consumer::drain()` catches `std::invalid_argument`, `std::logic_error`, `std::exception`, and any other type, and logs `Exception caught: type=<invalid_argument|logic_error|exception>, table=<table>, error=<what()>` or `Exception caught: type=unknown, table=<table>` as ERR ([`orch.cpp` L629-658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L629-L658)). `Orch::doTask()` has the same `catch` blocks with `, orch=<type name>` around `retryToSync()` and `drain()` ([`orch.cpp` L934-970](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L934-L970)). An exception thrown by `drain()` is caught in `drain()`, so the line without `orch=` is the one that a device test sees.

**B7. A throwing entry stays.** A `doTask(Consumer&)` that throws leaves the entry in `m_toSync` when it erases the entry after the handler. `WatermarkOrch::doTask()` erases at L90, after `handleWmConfigUpdate()` ([`watermarkorch.cpp` L52-92](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/watermarkorch.cpp#L52-L92)), and `IntfsOrch` throws before the entry is erased ([`intfsorch.cpp` L1529-1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1529-L1537)). The entry is processed again at the next pass, and the catch-all line repeats.

**B8. Retry passes are driven by events.** After each select event, the loop runs `doTask()` of every orch, which moves retry entries and drains `m_toSync` ([`orchdaemon.cpp` L1206-1216](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1206-L1216), [`orch.cpp` L934-948](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L934-L948)). On a select timeout, the loop flushes and runs `doTask()` only when the ring buffer is enabled ([`orchdaemon.cpp` L1167-1190](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1167-L1190)). The ring buffer is off by default ([`dockers/docker-orchagent/orchagent.sh` L166-170](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/dockers/docker-orchagent/orchagent.sh#L166-L170)). A timer is a select event. So a kept entry is tried again after the next event, not after a fixed time.

**B9. ACL rule parking.** `AclRule::createRule()` stores the SAI status in `m_lastSaiStatus`, returns true for `SAI_STATUS_ITEM_ALREADY_EXISTS`, and logs ERR `Failed to create ACL rule <rule>, rv:<status>` for other failures ([`aclorch.cpp` L1538-1548](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L1538-L1548)). `AclTable::add()` then logs ERR `Failed to create ACL rule <rule> in table <table>` ([`aclorch.cpp` L3352-3361](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L3352-L3361)). For a SET of a rule ([`aclorch.cpp` L6204-6229](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6204-L6229)):

- create success: STATE_DB `ACL_RULE_TABLE|<table>|<rule>` `status` `Active`, entry erased;
- resource status: WARN `ACL rule <rule> in table <table> failed due to resource exhaustion, parking for retry`, the entry moves to the retry cache with the constraint (`RETRY_CST_SAI_RESOURCE`, `<table>`), `status` `Pending creation`. When the cache refuses it, ERR `Failed to park ACL rule ...` and the entry stays in `m_toSync`.

The status strings are at [`aclorch.cpp` L528-534](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L528-L534), the STATE_DB writes at [`aclorch.cpp` L6637-6648](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6637-L6648), and the table name `ACL_RULE_TABLE` at [`schema.h` L535](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/schema.h#L535). No `handleSaiFailure()` is called on this path, so the health entry does not change.

**B10. ACL release and delete.** A DEL of a rule that existed removes it, deletes the STATE_DB status, and calls `notifyRetry()` with the constraint of its table ([`aclorch.cpp` L6015-6028](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6015-L6028)). `notifyRetry()` marks that constraint resolved ([`orch.cpp` L225-236](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L225-L236)), and `retryToSync()` in the next `Orch::doTask()` moves the parked entries of that constraint back to `m_toSync` ([`orch.cpp` L199-223](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L199-L223), [`orch.cpp` L934-948](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L934-L948)). The release is per table. In the retry cache ([`orch.cpp` L278-306](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L278-L306)):

- an identical SET of a parked rule is skipped (DEBUG);
- a DEL evicts the parked SET; the DEL then finds no rule, logs NOTICE `ACL rule [<rule>] in table [<table>] already deleted` and deletes the status ([`aclorch.cpp` L5356-5360](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L5356-L5360));
- a changed SET moves the parked SET back to `m_toSync`, where it is merged with the new SET and tried again.

**B11. Duplicate route in a bulk.** sairedis validates a bulk create in the orchagent process before it sends it. All statuses start as `SAI_STATUS_NOT_EXECUTED`, and the validation returns at the first entry that fails ([`Meta.cpp` L612-658](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/meta/Meta.cpp#L612-L658)). A route that exists fails with ERR `object key <key> already exists` ([`Meta.cpp` L2445-2453](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/meta/Meta.cpp#L2445-L2453)). So the duplicate gets `SAI_STATUS_ITEM_ALREADY_EXISTS` and every other entry of the bulk gets `SAI_STATUS_NOT_EXECUTED` ([`saistatus.h` L174](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L174)). In `RouteOrch::addRoutePost()`, the duplicate is kept for retry without ownership (INFO, L2956-2960), and the others log ERR `Failed to create route <prefix> with next hop(s) <nh>` and go through `handleSaiCreateStatus()`, which calls `handleSaiFailure()` for `SAI_STATUS_NOT_EXECUTED` and drops them ([`routeorch.cpp` L2913-2979](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2913-L2979)).

**B12. SAI failure dump in syncd.** `syncd` logs NOTICE `Invoking SAI failure dump`, runs `/usr/bin/sai_failure_dump.sh`, and logs ERR `Error in executing SAI failure dump` when the script fails ([`Syncd.cpp` L48](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L48), [`Syncd.cpp` L5506-5518](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L5506-L5518)). The script exits 0 when `/var/log/sai_failure_dump` is empty, and otherwise keeps the newest 10 entries ([`sai_failure_dump.sh` L8-22](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/scripts/sai_failure_dump.sh#L8-L22)). It is installed by `syncd` and by `syncd-vs` ([`syncd.install` L7](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/debian/syncd.install#L7); `debian/syncd-vs.install` is a symbolic link to that file). Only the Mellanox `syncd` container mounts the dump directory from the host ([`files/build_templates/docker_image_ctl.j2` L917](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/files/build_templates/docker_image_ctl.j2#L917)).

### Fault triggers

No product knob injects a SAI failure. The plan uses only triggers that exist in the code:

| Trigger | Status or exception | Where it works | Source | Used in |
| ------- | ------------------- | -------------- | ------ | ------- |
| Two routes in one swssconfig file: the Loopback0 IPv4 address (exists as the IP2ME route) and `192.0.2.0/24` | `SAI_STATUS_ITEM_ALREADY_EXISTS` for the first, `SAI_STATUS_NOT_EXECUTED` for the second, so `handleSaiFailure()` for create | KVM vs and hardware (the validation is in the orchagent process, before `syncd`) | B11; the same input as [`tests/route/test_duplicate_route.py` L131-182](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/route/test_duplicate_route.py#L131-L182) | TC-1.2, TC-1.3, TC-1.4 |
| IP on a PortChannel member port ([`tests/show_techsupport/templates/sai_call_fail_config.j2` L1-6](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/templates/sai_call_fail_config.j2#L1-L6)) | SDK error on router interface create | Mellanox hardware only ([`tests/common/plugins/conditional_mark/tests_mark_conditions.yaml` L5404-5410](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5404-L5410)) | [`tests/show_techsupport/test_auto_techsupport.py` L515-564](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/test_auto_techsupport.py#L515-L564) | TC-1.5 |
| `WATERMARK_TABLE\|TELEMETRY_INTERVAL` `interval` that is not a `uint32` | `std::invalid_argument` or `std::out_of_range` (a `std::logic_error`) from `to_uint<uint32_t>()` | KVM vs and hardware | [`watermarkorch.cpp` L94-114](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/watermarkorch.cpp#L94-L114), [`converter.h` L14-35](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L14-L35), [`converter.h` L63-70](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L63-L70) | TC-2.1, TC-2.2, TC-2.3 |
| Limiter on `SAI_OBJECT_TYPE_ROUTER_INTERFACE` | `SAI_STATUS_INSUFFICIENT_RESOURCES`, then `std::runtime_error` from `IntfsOrch::addRouterIntfs()` | KVM vs only | [`SwitchStateBase.cpp` L243-266](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L243-L266), [`intfsorch.cpp` L1529-1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1529-L1537) | TC-2.4 |
| Limiter on `SAI_OBJECT_TYPE_ACL_ENTRY` | `SAI_STATUS_INSUFFICIENT_RESOURCES` on ACL entry create | KVM vs only | [`SwitchStateBase.cpp` L243-266](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L243-L266) | TC-3.1 to TC-3.4 |
| Fill an ACL table to the CRM `available` count and one more rule | The status of the ASIC (expected a resource status, Q13) | Hardware only | [`crmorch.cpp` L1233-1238](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L1233-L1238) | TC-3.5 |

The limiter is read once, when `syncd` starts. `syncd` gets `-p $HWSKU_DIR/sai.profile` ([`syncd_init_common.sh` L13](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/scripts/syncd_init_common.sh#L13), [`syncd_init_common.sh` L608-618](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/scripts/syncd_init_common.sh#L608-L618)), and `/usr/share/sonic/hwsku` in the container is the host directory `/usr/share/sonic/device/<platform>/<hwsku>` ([`files/build_templates/docker_image_ctl.j2` L980](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/files/build_templates/docker_image_ctl.j2#L980)). vslib reads the key from the profile ([`Sai.cpp` L153-155](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/Sai.cpp#L153-L155)), logs NOTICE `loading resource limits from: <file>` or WARN `failed to open resource limiter file: <file>` ([`ResourceLimiterParser.cpp` L28-35](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/ResourceLimiterParser.cpp#L28-L35)), and a line without a switch index applies to switch 0 (L43-51). The default vs profile has no limiter key ([`src/sonic-device-data/src/sai.vs_profile` L1-6](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/src/sonic-device-data/src/sai.vs_profile#L1-L6)). When the limit is reached, vslib logs ERR `too many <type>, created <limit> is resource limit` (the number is the limit, not the count).

### Event

The event is `sonic-events-swss:sai-operation-failure` with `operation`, `api`, and `status`. The YANG model of the swss events has no container for it (containers `if-state`, `pfc-storm`, `chk_crm_threshold`, `select-operation-failure`, `asic-sdk-health-event`: [`src/sonic-yang-models/yang-models/sonic-events-swss.yang` L28-194](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/src/sonic-yang-models/yang-models/sonic-events-swss.yang#L28-L194)). See N10.

## Existing Coverage and Gap Analysis

| Existing test (sonic-mgmt `7acc5c2f`) | What it checks | What this plan adds |
| ------------------------------------- | -------------- | ------------------- |
| [`tests/route/test_duplicate_route.py` L168-200](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/route/test_duplicate_route.py#L168-L200) (`t0`, `m0`, `any`, `device_type` `vs`: L14-17) | Applies a duplicate Loopback or VLAN route with swssconfig and checks only that the orchagent PID is the same. Its loganalyzer ignores `handleSaiFailure` and the health log (`start:`) lines (L96-113). A module fixture reloads the DUT (L124-128) | TC-1.2 uses the same input with a second route, and asserts the `handleSaiFailure` line, the health entry, the health log count, and the dump request. TC-1.4 asserts the operator reset. HLD system test 7 |
| [`tests/show_techsupport/test_auto_techsupport.py` L515-564](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/test_auto_techsupport.py#L515-L564) (`test_sai_sdk_dump`, Mellanox only, loganalyzer disabled) | A SAI call fails (IP on a PortChannel member) and a new `sai_sdk_dump_*.tar.gz` appears in `/var/log/sai_failure_dump` | TC-1.5 uses the same trigger, and asserts the `handleSaiFailure` line, the health entry, the health log, and the PID. The archive is not checked again |
| [`tests/crm/test_crm.py` L1372](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/crm/test_crm.py#L1372) (`test_acl_entry`), with [`tests/crm/test_crm.py` L122](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/crm/test_crm.py#L122) and [`tests/crm/test_crm.py` L1364](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/crm/test_crm.py#L1364) | Adds a few ACL rules and checks the CRM `used` and `available` counters | TC-3.5 fills an ACL table beyond `available`, and asserts the parking, the `Pending creation` status, and the release. tests/crm never exhausts a resource |
| [`tests/crm/test_crm_available.py` L35](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/crm/test_crm_available.py#L35) (`test_crm_next_hop_group`) | `used` plus `available` next hop groups is at least a per-SKU number | Nothing. HLD system tests 2 to 4 stay a gap (G4) |
| [`tests/database/test_state_db_flush.py` L79-132](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/database/test_state_db_flush.py#L79-L132) | Uses a `PROCESS_HEALTH` key only as a sentinel for a STATE_DB flush (L56) | TC-1.1 asserts the values of `PROCESS_HEALTH\|orchagent` |
| [`tests/vxlan/test_vnet_bgp_route_precedence.py` L174-182](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/vxlan/test_vnet_bgp_route_precedence.py#L174-L182) (Cisco, Mellanox, VPP only: L272-275) | Ignores the `SAI_STATUS_NOT_EXECUTED` create failure of a bulk (L181) | TC-1.2 asserts that line on purpose |
| [`tests/gnmi/events/swss_events.py` L40-93](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/events/swss_events.py#L40-L93) (`test_event`) | The `if-state`, `pfc-storm`, and `chk_crm_threshold` events of `sonic-events-swss`, each validated against the YANG model | TC-1.3 adds `sai-operation-failure` |
| [sonic-mgmt PR 29309](https://github.com/sonic-net/sonic-mgmt/pull/29309) (open, head `540dc2d7`): `test_service_port_invalid_buffer_config_rejected` [`test_buffer.py` L3343-3412](https://github.com/sonic-net/sonic-mgmt/blob/540dc2d743ad28559e12bcebc906306944153bd3/tests/qos/test_buffer.py#L3343-L3412), Spectrum-6 and later service ports only (L3351-3353) | Writes an invalid ingress profile list, waits until `unhealthy` is `true` (L3398-3403), and in cleanup resets the entry with `unhealthy` `false` and `error` `""` (L3409-3410). Its expected lines include the health log of a `SAI_API_PORT` set failure (L3373-3380) | It runs on one platform and does not check the `error` text, the health log count, or that the reset stops the log. TC-1.2 checks these on KVM vs and on every hardware platform, and TC-1.4 checks the reset that this test uses for cleanup |
| [sonic-mgmt PR 28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (open, head `ba13985d`): `orch_health()` [`vxlan_l2_helpers.py` L435-439](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_l2_helpers.py#L435-L439) and `test_swss_warm_restart_keeps_evpn` [`test_vxlan_evpn_l2.py` L1178-1279](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L1178-L1279), hardware only (L1187-1189) | Reads the health entry before and after a swss warm restart, and restarts swss cold when it is set (L1202-1213, L1275-1279) | It reads the entry as a precondition of an EVPN test. TC-1.1 checks the reset at a cold start that its recovery relies on |
| [sonic-mgmt PR 30163](https://github.com/sonic-net/sonic-mgmt/pull/30163) (open, test plan only, head `183bb6ac`): TC-1.9 and TC-1.10 [`Class-Based-Forwarding-test-plan.md` L397-411](https://github.com/sonic-net/sonic-mgmt/blob/183bb6ac79fd10027dacd64ceffb58318cfd29ad/docs/testplan/Class-Based-Forwarding-test-plan.md#L397-L411) | Expect `Exception caught: type=logic_error, table=DSCP_TO_FC_MAP, error=stoi` for an out-of-range value of a QoS map, and ask whether the stuck key blocks the later keys | The same catch-all on another table. TC-2.1 to TC-2.3 add `invalid_argument`, the recovery after a valid value, and TC-2.4 the type `exception`. Its blocking question is Q2 here |
| Loganalyzer ignores [`ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt` L134-138](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt#L134-L138) and [`tests/drop_packets/test_configurable_drop_counters.py` L77](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/drop_packets/test_configurable_drop_counters.py#L77) | Ignore `handleSaiGetStatus`, `handleSaiSetStatus`, `handleSaiRemoveStatus` ERR lines | Nothing. These function names no longer log the failure (B1, B2), so the ignores do not match. They are not changed by this plan (N12) |

A search of `tests/` and `docs/testplan/` at `7acc5c2f` finds no use of the limiter, of `PROCESS_HEALTH|orchagent` values, of `parking for retry`, or of `Exception caught: type`. A search of the 1500 most recently updated open PR heads of sonic-mgmt (on 12/28/2026) for the same strings and for `sai-operation-failure` and `SAI_VS_RESOURCE_LIMITER_FILE` finds only the three open PRs in the table (and copies of the Static Neighbor plan). The Static Neighbor test plan mentions a catch-all line of `nbrmgrd` ([`docs/testplan/neighbor/Static-Neighbor-test-plan.md` L399](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/docs/testplan/neighbor/Static-Neighbor-test-plan.md#L399)); that is a different daemon.

The swss unit tests cover the code paths without a device: `SaiFailureStatusTest` ([`saihelper_ut.cpp` L95-205](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/saihelper_ut.cpp#L95-L205)), the catch-all ([`consumer_ut.cpp` L585-741](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/consumer_ut.cpp#L585-L741)), the ACL parking ([`aclorch_rule_ut.cpp` L453-578](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/aclorch_rule_ut.cpp#L453-L578)), the abort of the flush path ([`orchdaemon_ut.cpp` L498-513](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/orchdaemon_ut.cpp#L498-L513)), and the status table ([`mock_saihelper.cpp` L293-594](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L293-L594)). This plan adds the end-to-end checks on a DUT: the real `syncd`, STATE_DB, syslog, the event channel, and the CLI inputs.

## Scope

### In scope

- The four merged changes and the phase 1 status handling that they use, on a single-ASIC, single-DUT `t0` or `t1`.
- KVM vs for TC-1.1 to TC-1.4 and TC-2.1 to TC-3.4. Hardware for TC-1.1 to TC-1.4, TC-2.1 to TC-2.3, TC-1.5 (Mellanox), and TC-3.5.

### Out of scope (gaps)

| # | Gap | Why | Tracking |
| - | --- | --- | -------- |
| G1 | `SaiObjectCollection` in `syncd` throws `FATAL: object already exists` and `doesn't exist`; the open change makes it an ERR and a return | Not merged. No case asserts the behavior of `syncd` for these inputs | [sonic-sairedis PR 1716](https://github.com/sonic-net/sonic-sairedis/pull/1716) (open) |
| G2 | HLD section 2 (missed notifications) and section 3 (APPL_DB and ASIC_DB out of sync) ([HLD L109-147](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L109-L147)) | Not implemented; no monit script in sonic-buildimage at `a0a238cc` | None |
| G3 | HLD system tests 5 and 6 (dual ToR) and 9 (warm upgrade from an image without the feature) ([HLD L201-213](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L201-L213)) | Dual ToR is not a single-DUT topology; the upgrade path needs two images | Q12 |
| G4 | HLD system tests 1 to 4: more than 128 VRFs, routes, neighbors, and next hop groups beyond the CRM `available` count | Needs hardware exhaustion. TC-2.4 and TC-3.1 run the same retry on other object types with the limiter; they are not counted as coverage of these tests | Q12 |
| G5 | HLD system test 8 (link flaps until ingress buffer exhaustion, `SAI_STATUS_INVALID_PARAMETER` on a priority group set) | Platform specific; no trigger in the code | Q12 |
| G6 | `abort_on_failure` true on the init and flush paths | Covered by [`orchdaemon_ut.cpp` L498-513](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/orchdaemon_ut.cpp#L498-L513); a device test would have to break `syncd` | None |
| G7 | The health entry written by `Srv6Orch` ([`srv6orch.cpp` L1820-1829](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/srv6orch.cpp#L1820-L1829)) | SRv6 is not configured on `t0` or `t1` | None |
| G8 | `Exception caught: type=unknown` | No CLI input throws a non-standard type; covered by [`consumer_ut.cpp` L585-741](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/consumer_ut.cpp#L585-L741) | None |
| G9 | Multi-ASIC, chassis, and dual ToR | The owner limited the plan to single-DUT `t0` and `t1` | None |
| G10 | Async mode, ERROR_DB, SDK error handling | HLD Non-Goals ([HLD L58-62](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L58-L62)) | None |

## Current Implementation Notes

The notes come from the code at the pinned SHAs. They were not run on a device. They decide what the test cases assert and what they only record.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | The health entry stays unhealthy. Only the start of orchagent writes `false` (B3); a later successful SAI call does not clear it. The comment of `getSaiFailureStatus()` names the operator reset as the way to clear it ([`saihelper.cpp` L1222-1224](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1222-L1224)) | TC-1.2, TC-1.4, TC-1.5 | Current behavior. A module that sets the entry ends with a reload |
| N2 | The health log prints the `error` field that it reads from STATE_DB (B5), so a raw edit of `error` changes the logged text. A raw `unhealthy` `true` written while the cache is healthy is not read ([`saihelper.cpp` L1225-1228](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1225-L1228)) | TC-1.4 | Q8, Q9. Not asserted: only a raw write produces these inputs |
| N3 | A table entry that throws stays in `m_toSync` and is processed again after every select event, so the catch-all line repeats with no rate limit (B7, B8) | TC-2.1, TC-2.2, TC-2.4 | Q1. The tests record the number of lines and do not assert it |
| N4 | An exception ends `doTask(Consumer&)` of that table for the pass. The entries after it in `m_toSync` of the same table wait for the next pass | TC-2.4 | Q2. Not asserted |
| N5 | A resource status on create or set returns `task_need_retry` with no log in `saihelper.cpp` (B1), but the callers log their own ERR on each attempt: `IntfsOrch` ([`intfsorch.cpp` L1532-1533](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1532-L1533)), `RouteOrch` ([`routeorch.cpp` L2964-2965](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2964-L2965)), and ACL ([`aclorch.cpp` L1547-1548](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L1547-L1548)). The HLD says that no error is logged for a retry ([HLD L99](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L99)) | TC-2.4, TC-3.1, TC-3.2 | Q3. HLD difference (table below). TC-3.2 asserts that a parked ACL rule logs once. TC-2.4 records the count |
| N6 | `IntfsOrch::addRouterIntfs()` throws for every status that is not success, also after `handleSaiFailure()` ([`intfsorch.cpp` L1534-1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1534-L1537)). With a status that is not a resource status, every pass calls `handleSaiFailure()` and asks `syncd` for one more dump | TC-1.5 | Q14. TC-1.5 records the count |
| N7 | A kept entry is tried again after the next select event, not after a fixed time (B8) | TC-2.3, TC-2.4, TC-3.2 | The tests use a forced event, not a sleep |
| N8 | The ACL release is per table: the constraint is the table name ([`aclorch.cpp` L6216](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6216)). A rule parked in table B is not tried again when a rule of table A is removed (B10) | TC-3.3 | Q4. TC-3.3 records table B and does not assert it |
| N9 | In a bulk with a duplicate route, every other route of the bulk is dropped with `SAI_STATUS_NOT_EXECUTED` (B11). This also hits BGP routes that orchagent puts into the same bulk: they stay in APPL_DB and are missing in ASIC_DB. The duplicate is kept and tried again on every pass until it is deleted | TC-1.2, TC-1.3, TC-1.4 | Q10. The fate of `192.0.2.0/24` is recorded, not asserted. The module ends with a reload |
| N10 | The event `sai-operation-failure` is not in `sonic-events-swss.yang` ([`src/sonic-yang-models/yang-models/sonic-events-swss.yang` L28-194](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/src/sonic-yang-models/yang-models/sonic-events-swss.yang#L28-L194)). `run_test()` of the gNMI event tests always validates the event against the YANG model ([`tests/gnmi/events/run_events_test.py` L70-79](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/events/run_events_test.py#L70-L79)) | TC-1.3 | Q11. TC-1.3 calls `listen_for_events()` and does not validate the YANG model |
| N11 | No CLI shows the health entry, and no other repository reads `PROCESS_HEALTH` (sonic-buildimage has it only in the cleanup of `swss.sh`, [`files/scripts/swss.sh` L438](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/files/scripts/swss.sh#L438)) | Group 1 | Q16. The tests read STATE_DB with `sonic-db-cli` |
| N12 | The loganalyzer ignores of `handleSaiGetStatus` and `handleSaiSetStatus` ([`ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt` L135](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt#L135), [`ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt` L138](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/ansible/roles/test/files/tools/loganalyzer/loganalyzer_common_ignore.txt#L138)) and of `handleSaiRemoveStatus` ([`tests/drop_packets/test_configurable_drop_counters.py` L77](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/drop_packets/test_configurable_drop_counters.py#L77)) do not match any more: the failure is logged by `handleSaiFailure` (B2), and a get failure is NOTICE (B1). The pytest loganalyzer reads its own ignore file ([`tests/common/plugins/loganalyzer/loganalyzer.py` L17](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/plugins/loganalyzer/loganalyzer.py#L17)), which has no orchagent SAI failure line | All | Q7. This plan does not change these files |
| N13 | `PortsOrch::setPortMtu()` and `PortsOrch::addVlan()` return `parseHandleSaiStatusFailure()`, which is `true` for `task_failed`, so the caller erases the entry as if it were done ([`portsorch.cpp` L2423-2432](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L2423-L2432), [`portsorch.cpp` L7633-7641](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L7633-L7641)). The failure is visible only in syslog and in the health entry | None | No trigger on KVM vs or on a `t0` or `t1` DUT. Listed for the reviewers |
| N14 | `config watermark telemetry interval <v>` passes `<v>` to `watermarkcfg`, which takes any integer (`type=int`) and writes it to CONFIG_DB ([`config/main.py` L10024-10029](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L10024-L10029), [`scripts/watermarkcfg` L49](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/watermarkcfg#L49), [`scripts/watermarkcfg` L20-24](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/scripts/watermarkcfg#L20-L24)). A value above 4294967295 reaches orchagent and throws there | TC-2.1, TC-2.2 | Current behavior. The plan uses it as the trigger |
| N15 | A failure of the ACL counter create does not park the rule. `AclRule::create()` creates the counter before the entry and returns when the counter fails, after ERR `Failed to create counter for the rule <rule> in table <table>` ([`aclorch.cpp` L1453-1456](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L1453-L1456), [`aclorch.cpp` L2141-2144](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L2141-L2144)). `m_lastSaiStatus` is set only by the entry create and starts as `SAI_STATUS_SUCCESS` ([`aclorch.cpp` L1538-1539](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L1538-L1539), [`aclorch.h` L401](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.h#L401)), so the rule takes the path of a failure that is not a resource status: `Pending creation`, kept in `m_toSync`, and tried again on every pass ([`aclorch.cpp` L6230-6234](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6230-L6234)) | TC-3.5 | Q17. TC-3.5 skips when the counter fails first. On KVM vs the limiter does not limit `SAI_OBJECT_TYPE_ACL_COUNTER` |

### Known bugs and marks

The plan finds no behavior that it files as a bug: N1 to N15 are current behavior or open questions. The marks below only skip the tests where the code is not present or the trigger does not exist. A key of `tests/common/plugins/conditional_mark/tests_mark_conditions.yaml` matches every test whose name starts with it, so each key below names one test file or one test function.

| Marked test (key) | Mark | Conditions (`conditions_logical_operator: or`) | Reason |
| ----------------- | ---- | ---------------------------------------------- | ------ |
| `orchagent/test_orchagent_sai_failure_health.py` | skip | `release in ['202405', '202411', '202505', '202511']`, `is_multi_asic==True`, `'dualtor' in topo_name` | `202405` and `202411` have none of the four changes. `202505` and `202511` (`177c7a00`) have only [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040) (as [sonic-swss PR 4047](https://github.com/sonic-net/sonic-swss/pull/4047) and [sonic-swss PR 4136](https://github.com/sonic-net/sonic-swss/pull/4136)): no health entry in STATE_DB, and without [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950) RouteOrch takes ownership of the duplicate route ([`routeorch.cpp` L2495-2499](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/orchagent/routeorch.cpp#L2495-L2499), [`routeorch.cpp` L2683](https://github.com/sonic-net/sonic-swss/blob/177c7a009f5e91a74665c9059773a0d6eff210d0/orchagent/routeorch.cpp#L2683)), so the DEL file of TC-1.2 would remove the IP2ME route. Single-DUT and single-ASIC only |
| `orchagent/test_orchagent_sai_failure_health.py::test_sai_failure_rif_hw` | skip | `asic_type not in ['mellanox']` | The trigger of TC-1.5 fails only on Mellanox ([`tests/common/plugins/conditional_mark/tests_mark_conditions.yaml` L5404-5410](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L5404-L5410)) |
| `gnmi/test_events_sai_operation_failure.py` | skip | `release in ['202405', '202411', '202505', '202511']`, `is_multi_asic==True`, `'dualtor' in topo_name` | Same as TC-1.2 |
| `orchagent/test_orchagent_exception_catch.py` | skip | `release in ['202405', '202411', '202505', '202511']`, `is_multi_asic==True`, `'dualtor' in topo_name` | The catch-all is not in these branches |
| `orchagent/test_orchagent_resource_limiter.py` | skip | `asic_type not in ['vs']`, `release in ['202405', '202411', '202505', '202511']`, `is_multi_asic==True`, `'dualtor' in topo_name` | The limiter is a vslib feature, and the older branches have no catch-all and no ACL parking |
| `orchagent/test_orchagent_acl_retry_hw.py` | skip | `asic_type in ['vs']`, `release in ['202405', '202411', '202505', '202511']`, `is_multi_asic==True`, `'dualtor' in topo_name` | Needs a real ACL table size |

The condition `'dualtor' in topo_name` is a substring match. It must skip the dual ToR topologies `dualtor`, `dualtor-56`, `dualtor-64`, `dualtor-120`, `dualtor-aa*`, `dualtor-mixed*`, and `dualtor-vpp` (`ansible/vars/topo_dualtor*.yml`), which have the topology type `t0`. It must not catch the single-DUT topologies `t0`, `t0-64`, `t0-116`, `t1`, `t1-lag`, and `t1-64-lag`; none of these names contains `dualtor`. It applies to the five modules in the table and to no other module.

### Differences between the HLD and the implementation

These are documentation differences. The tests follow the code.

| HLD text | Implementation |
| -------- | -------------- |
| 1a: `SAI_STATUS_OBJECT_IN_USE` and `SAI_STATUS_TABLE_FULL` return `task_need_retry`, and no error is logged ([HLD L99](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L99)) | `SAI_STATUS_OBJECT_IN_USE` retries only on remove; on create and set it is success with WARN. The resource statuses retry on create and set, and are success with WARN on remove (B1). The callers log ERR on each attempt (N5) |
| 1b: `handleSaiFailure()` logs an ERROR and sends an eventd alert ([HLD L101](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L101)) | It also writes the health entry, asks `syncd` for a SAI failure dump, and the main loop repeats the ERR line about once per second (B2 to B4) |
| 1c: `SAI_STATUS_ITEM_ALREADY_EXISTS` returns `task_success` with an INFO message ([HLD L103](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L103)) | NOTICE on create and set, WARN on remove (B1). `RouteOrch` keeps a duplicate route for retry instead (B11) |
| The resource statuses named in the HLD unit tests: `SAI_STATUS_TABLE_FULL`, `SAI_STATUS_INSUFFICIENT_RESOURCES`, `SAI_STATUS_NO_MEMORY` ([HLD L185-188](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L185-L188)) | `SAI_STATUS_NV_STORAGE_FULL` is a resource status too ([`saihelper.cpp` L675-679](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L675-L679)) |
| Unit test 12: `SAI_STATUS_NOT_EXECUTED` on create and remove ([HLD L196](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L196)) | The mock tests check `SAI_STATUS_NOT_EXECUTED` only for set ([`mock_saihelper.cpp` L390](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L390)). TC-1.2 checks it for create on a DUT |
| Sections 2 and 3: monit script for missed and out-of-sync entries ([HLD L109-147](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L109-L147)) | Not implemented (G2) |

## Testbed

| Testbed | Use |
| ------- | --- |
| KVM vs, `t0` and `t1` (`t1-lag`) | TC-1.1 to TC-1.4, TC-2.1 to TC-2.4, TC-3.1 to TC-3.4 |
| Hardware, single ASIC, `t0` and `t1` | TC-1.1 to TC-1.4, TC-2.1 to TC-2.3, TC-3.5. TC-1.5 on Mellanox only |
| PTF container and the `gnmi` container of the DUT | TC-1.3 only. The gNMI client runs in the PTF container ([`tests/gnmi/events/event_utils.py` L27-59](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/events/event_utils.py#L27-L59)) |

Each test module has `pytest.mark.topology('t0', 't1')`. Multi-ASIC, chassis, and dual ToR testbeds are skipped (see [Known bugs and marks](#known-bugs-and-marks)). No case needs traffic.

## Setup Configuration

### Restore rules

- **Snapshot.** Before a module: `sonic-cfggen -d --print-data > /home/admin/oeh_running_config.json`, `md5sum /etc/sonic/config_db.json`, and the orchagent PID.
- **Record before change.** Each case records every field that it changes, also when the field or the key is absent, and writes back the old value or deletes the key in a `finally` block.
- **Reload helper.** `config_reload()` loads only `/etc/sonic/config_db.json` ([`tests/common/config_reload.py` L448-457](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/config_reload.py#L448-L457)). The plan reloads the snapshot instead: `config reload -y -f /home/admin/oeh_running_config.json` (options at [`config/main.py` L2358-2368](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2358-L2368)), then the checks of the `safe_reload` and `wait_for_bgp` paths of `config_reload()`: the critical processes run and every BGP session is established ([`tests/common/config_reload.py` L478-535](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/config_reload.py#L478-L535)).
- **Reload after a SAI failure.** The health entry stays unhealthy (N1). A module that causes a SAI failure (TC-1.2 to TC-1.5) ends with the reload helper. TC-1.1 shows that this reload resets the entry.
- **No save.** No case runs `config save`. At the end of each module the md5 of `/etc/sonic/config_db.json` is the same as in the snapshot. One exception: the gNMI fixtures that TC-1.3 needs run `config save -y` in their own teardown, after a rollback to their checkpoint ([`tests/gnmi/conftest.py` L97-108](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/conftest.py#L97-L108)), and on hardware also around the NTP setup ([`tests/gnmi/conftest.py` L72-79](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/conftest.py#L72-L79)). For that module the check is that `/etc/sonic/config_db.json` has no scratch key. The TC-1.3 fixture depends on `setup_gnmi_server`, so its snapshot includes the gNMI certificate settings and its reload runs before the gNMI teardown.
- **No single daemon restart.** No case restarts orchagent or `syncd` alone.

### Scratch objects

| Object | Value | Used in | Why |
| ------ | ----- | ------- | --- |
| VLAN | `Vlan3001`, `Vlan3002`, `Vlan3003` | TC-2.4, forced event | VLAN IDs that the `t0` and `t1` topologies do not use |
| Route | `192.0.2.0/24`, next hop and interface of an existing BGP neighbor | TC-1.2 to TC-1.4 | Documentation prefix (RFC 5737). No traffic uses it |
| VLAN interface IP | `192.0.2.1/28` on `Vlan3001`, `192.0.2.17/28` on `Vlan3002` | TC-2.4 | Documentation addresses |
| ACL tables | `OEH_ACL_A`, `OEH_ACL_B`, type `L3`, stage `ingress`, bound to `<port>` (a PortChannel, or a front panel port with a BGP neighbor; see [group 3](#3-acl-rule-retry-on-resource-exhaustion)) | TC-3.1 to TC-3.5 | Names that no topology uses |
| ACL rules | TC-3.1 to TC-3.4: `RULE_<n>`, `PRIORITY` `10000` minus `<n>`, `PACKET_ACTION` `FORWARD`, `SRC_IP` `198.51.100.<n>/32`. TC-3.5: `RULE_<n>`, `PRIORITY` `100`, `PACKET_ACTION` `FORWARD`, `SRC_IP` `198.18.<n / 256>.<n % 256>/32` | TC-3.1 to TC-3.5 | Benchmark and documentation addresses (RFC 2544, RFC 5737). `FORWARD` does not change the forwarding of other traffic |
| PortChannel | `PortChannel1234` | TC-1.5 | The name of the same trigger in `test_sai_sdk_dump` |
| Files | `/home/admin/oeh_running_config.json`, `/home/admin/oeh_routes_set.json`, `/home/admin/oeh_routes_del.json`, `/home/admin/oeh_sai_call_fail_config.json` (TC-1.5), `/home/admin/oeh_acl_rules.json` (TC-3.5) | All | Deleted in teardown |

Setup fails with the name of the object when a scratch VLAN, prefix, ACL table, or PortChannel already exists. A leftover object of an earlier run is then seen and not hidden.

### Limiter fixture (KVM vs only)

One module fixture of `test_orchagent_resource_limiter.py` sets the limiter for TC-2.4 and TC-3.1 to TC-3.4:

1. Skip unless `duthost.facts['asic_type'] == 'vs'`. Set `P=/usr/share/sonic/device/<platform>/<hwsku>` from `duthost.facts` (on KVM `x86_64-kvm_x86_64-r0` and `Force10-S6000`). The file `P/sai.profile` is created from `sai.vs_profile` at build time ([`src/sonic-device-data/src/generate_vs_hwsku.py` L37-77](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/src/sonic-device-data/src/generate_vs_hwsku.py#L37-L77)).
2. Skip when `P/sai.profile` already has `SAI_VS_RESOURCE_LIMITER_FILE` (another test owns it). Copy it to `P/sai.profile.oeh_bak`, and record its md5.
3. Count the ASIC_DB keys `ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:*` (`B_rif`) and `ASIC_STATE:SAI_OBJECT_TYPE_ACL_ENTRY:*` (`B_acl`).
4. Write `P/oeh_resource_limits.ini`:

   ```text
   SAI_OBJECT_TYPE_ROUTER_INTERFACE=<B_rif + 1>
   SAI_OBJECT_TYPE_ACL_ENTRY=<B_acl + 1>
   ```

5. Append `SAI_VS_RESOURCE_LIMITER_FILE=/usr/share/sonic/hwsku/oeh_resource_limits.ini` to `P/sai.profile`.
6. Reload from the snapshot (the restore rules above). After the reload, syslog has the `syncd` NOTICE `loading resource limits from: /usr/share/sonic/hwsku/oeh_resource_limits.ini` and no `too many SAI_OBJECT_TYPE_` line, and the two counts are again `B_rif` and `B_acl`. Otherwise setup fails: a limit that hides an existing object would change the testbed.

Teardown (a finalizer, also when a case fails):

1. Delete the scratch objects of the cases.
2. Copy `P/sai.profile.oeh_bak` back to `P/sai.profile`, check that the md5 is the recorded one, and delete `P/sai.profile.oeh_bak` and `P/oeh_resource_limits.ini`.
3. Reload from the snapshot. Syslog after the reload has no `loading resource limits from` line, and the counts are `B_rif` and `B_acl`.

`P` is on the root file system of the DUT, so a change stays after a reboot. The teardown is required.

### Standard checks

- **PID check:** `pidof orchagent` is the same before and after the case, and `verify_orchagent_running_or_assert()` passes ([`tests/common/helpers/dut_utils.py` L464](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/helpers/dut_utils.py#L464)).
- **Syslog window:** the case writes a marker with `logger -t oeh_test OEH_MARK_<case>_<n>` and reads only the lines of `/var/log/syslog` after the marker. The loganalyzer of the module adds the exact expected ERR lines of the case to `ignore_regex`, and the case asserts them itself. It also adds the ERR lines that a case causes but does not assert:
  - `syncd`, for each failed SAI call: `sendApiResponse: api <api> failed in syncd mode: <status>` and one `processQuadEvent: attr: <attr>: <value>` per attribute ([`Syncd.cpp` L4074-4079](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L4074-L4079), [`Syncd.cpp` L4619-4647](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L4619-L4647)), in TC-1.5, TC-2.4, TC-3.1 to TC-3.3, and TC-3.5;
  - TC-1.5: `Failed to create router interface <port>, rv:<n>` and `drain: Exception caught: type=exception, table=INTF_TABLE, error=Failed to create router interface.`, which repeat on every pass ([`intfsorch.cpp` L1529-1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1529-L1537), N6);
  - TC-3.5: the two `Failed to create ACL rule` lines of B9 for each rule of `OEH_ACL_A`;
  - TC-1.5 and TC-3.5: the ERR lines of the vendor SDK in `syncd`, whose text is not in the code of this plan. On Mellanox this is `.*ERR syncd#SDK:.*`, as in [sonic-mgmt PR 29309](https://github.com/sonic-net/sonic-mgmt/pull/29309) ([`test_buffer.py` L3381-3385](https://github.com/sonic-net/sonic-mgmt/blob/540dc2d743ad28559e12bcebc906306944153bd3/tests/qos/test_buffer.py#L3381-L3385)); the first run on each platform records the pattern.
- **Health entry:** `sonic-db-cli STATE_DB HGETALL 'PROCESS_HEALTH|orchagent'`.
- **Health log count:** two markers 10 s apart, and the number of lines `ERR swss#orchagent: :- start: <error>` between them. By B4 the interval is at least 1000 ms, so the count is at most 11. The interval is at most about 2000 ms plus one `doTask()` pass, so the count is at least 3 when a pass takes less than about 1.3 s.
- **Forced event:** `config vlan add 3003`, then poll every 1 s until ASIC_DB has a `ASIC_STATE:SAI_OBJECT_TYPE_VLAN:*` key with `SAI_VLAN_ATTR_VLAN_ID` `3003`, then `config vlan del 3003` and poll until it is gone. orchagent handles the change in the next select pass (B8). The poll fails after 30 s; this is a fallback bound, not an expected delay.
- **Restore check:** `sonic-cfggen -d --print-data` equals the snapshot, the md5 of `/etc/sonic/config_db.json` is unchanged, and APPL_DB and STATE_DB have no scratch key.

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Health entry | `sonic-db-cli STATE_DB HGETALL 'PROCESS_HEALTH\|orchagent'` |
| orchagent PID | `pidof orchagent` |
| Apply or delete routes in APPL_DB | `docker exec -i swss swssconfig /dev/stdin < /home/admin/oeh_routes_set.json` (`duthost.docker_exec_swssconfig()`) |
| Watermark interval | `config watermark telemetry interval <v>`, `sonic-db-cli CONFIG_DB HGETALL 'WATERMARK_TABLE\|TELEMETRY_INTERVAL'` |
| Raw CONFIG_DB write | `sonic-db-cli CONFIG_DB HSET '<key>' <field> <value>`, `sonic-db-cli CONFIG_DB DEL '<key>'` |
| VLAN and VLAN interface | `config vlan add 3001`, `config interface ip add Vlan3001 192.0.2.1/28`, `config interface ip remove Vlan3001 192.0.2.1/28`, `config vlan del 3001` |
| ACL table | `config acl add table OEH_ACL_A L3 -p <port> -s ingress` ([`config/main.py` L9302-9324](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9302-L9324)), `config acl remove table OEH_ACL_A` ([`config/main.py` L9342-9353](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9342-L9353)) |
| ACL rule | `sonic-db-cli CONFIG_DB HSET 'ACL_RULE\|OEH_ACL_A\|RULE_1' PRIORITY 9999 PACKET_ACTION FORWARD SRC_IP 198.51.100.1/32` |
| ACL rule status | `sonic-db-cli STATE_DB HGETALL 'ACL_RULE_TABLE\|OEH_ACL_A\|RULE_1'` |
| ASIC_DB objects | `sonic-db-cli ASIC_DB KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_ACL_ENTRY:*'`, `... ROUTER_INTERFACE:*`, `... ROUTE_ENTRY:*` |
| CRM | `crm config polling interval 1`, `crm show resources acl table`, `sonic-db-cli COUNTERS_DB HGETALL 'CRM:ACL_TABLE_STATS:0x<oid>'` |
| Snapshot and reload | `sonic-cfggen -d --print-data > /home/admin/oeh_running_config.json`, `config reload -y -f /home/admin/oeh_running_config.json` |

## Test Cases

No case was run on a device. The expected results come from the code at the pinned SHAs (see [Pre-validation Status](#pre-validation-status)). Each case names its trigger (see [Fault triggers](#fault-triggers)) and where it runs. Every case uses the [Standard checks](#standard-checks): a syslog marker before each step that it checks, the PID check, and the restore check of its module.

### 1. SAI Failure Handling and the Health Entry

Module `tests/orchagent/test_orchagent_sai_failure_health.py`, except TC-1.3 (`tests/gnmi/test_events_sai_operation_failure.py`). The module ends with the reload helper, because the health entry stays unhealthy (N1).

#### TC-1.1 Cold start resets the health entry

Not pre-validated. Runs on KVM vs and hardware. Trigger: none; a stale entry is written by hand.

- **Steps:**
  1. Run `sonic-db-cli STATE_DB HSET 'PROCESS_HEALTH|orchagent' unhealthy true error oeh_stale`.
  2. Write marker M1, and run the reload helper.
  3. Read the health entry, and search the syslog after M1 for `handleSaiFailure: Encountered failure`.
  4. Write marker M2, wait 10 s, and count the lines `ERR swss#orchagent: :- start: ` after M2.
- **Expected:**
  - The `error` field is not `oeh_stale`. On a cold start `swss.sh` deletes `PROCESS_HEALTH*` ([`files/scripts/swss.sh` L428-438](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/files/scripts/swss.sh#L428-L438)), and `main()` writes `unhealthy` `false` and `error` `""` before it creates the switch ([`main.cpp` L616-619](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/main.cpp#L616-L619), [`saihelper.cpp` L1209-1212](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1209-L1212)).
  - When the syslog after M1 has no `handleSaiFailure:` line: `unhealthy` is `false`, `error` is empty, and there is no `start:` line after M2 (the health log is written only when `getSaiFailureStatus()` returns true: [`orchdaemon.cpp` L1147-1151](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1147-L1151), [`saihelper.cpp` L1225-1228](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1225-L1228)).
  - When it has one (a SAI failure of the platform while the configuration is applied): `unhealthy` is `true`, and `error` is the text of the last such line. The case passes and reports the line.

#### TC-1.2 A route create failure sets the health entry, logs, and requests a dump

Not pre-validated. Runs on KVM vs and hardware. Trigger: a duplicate route and a new route in one bulk (B11).

- **Steps:**
  1. Read `<lo>`, the IPv4 address of `Loopback0` without the mask, from `LOOPBACK_INTERFACE`. Pick the first IPv4 BGP neighbor `<nh>` for which APPL_DB has a key `NEIGH_TABLE:<ifname>:<nh>`, and take `<ifname>` from that key.
  2. Check that ASIC_DB has a `SAI_OBJECT_TYPE_ROUTE_ENTRY` key with `"dest":"<lo>/32"` (the IP2ME route), and that APPL_DB has no `ROUTE_TABLE:192.0.2.0/24`.
  3. Write `/home/admin/oeh_routes_set.json` with two entries in the format of [`tests/route/utils.py` L82-96](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/route/utils.py#L82-L96): `ROUTE_TABLE:<lo>` and `ROUTE_TABLE:192.0.2.0/24`, each with `nexthop` `<nh>`, `ifname` `<ifname>`, `protocol` `kernel`, and `OP` `SET`. Write `/home/admin/oeh_routes_del.json` with the same keys and `OP` `DEL`.
  4. Record the orchagent PID. Write marker M1, and run `docker exec -i swss swssconfig /dev/stdin < /home/admin/oeh_routes_set.json` (the call of [`tests/route/test_duplicate_route.py` L177-182](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/route/test_duplicate_route.py#L177-L182)). `swssconfig` writes both entries in one pipeline flush ([`swssconfig.cpp` L58](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/swssconfig/swssconfig.cpp#L58), [`swssconfig.cpp` L79](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/swssconfig/swssconfig.cpp#L79)), so RouteOrch handles them in one pass and one bulk.
  5. Poll the health entry every 1 s until `unhealthy` is `true` (fail after 30 s).
  6. Write marker M2, wait 10 s, and write marker M3. Count the health log lines between M2 and M3.
  7. Record whether ASIC_DB has a route entry with `"dest":"192.0.2.0/24"`, and the number of `object key ... already exists` lines between M2 and M3.
  8. Cancel: write marker M4, apply `/home/admin/oeh_routes_del.json` with `swssconfig`, run a forced event, write marker M5, and run a second forced event.
- **Expected:**
  - `swssconfig` exits with 0.
  - After M1, ERR `object key SAI_OBJECT_TYPE_ROUTE_ENTRY:{...} already exists` with `"dest":"<lo>/32"` ([`Meta.cpp` L2445-2453](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/meta/Meta.cpp#L2445-L2453)), and ERR `EntityBulker.flush create entries failed, number of entries to create: <n>, status: SAI_STATUS_ITEM_ALREADY_EXISTS` ([`bulker.h` L886-887](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/bulker.h#L886-L887)).
  - After M1, ERR `Failed to create route 192.0.2.0/24 with next hop(s) <nh>@<ifname>` ([`routeorch.cpp` L2962-2965](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2962-L2965)), and ERR `handleSaiFailure: Encountered failure in create operation, SAI API: SAI_API_ROUTE, status: SAI_STATUS_NOT_EXECUTED` ([`routeorch.cpp` L2973](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2973), [`saihelper.cpp` L675-684](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L675-L684), [`saihelper.cpp` L841-846](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L841-L846)). When the `handleSaiFailure` line is absent the case fails; it does not skip, because the trigger is in the orchagent process on every platform (B11).
  - The health entry has `unhealthy` `true` and `error` `Encountered failure in create operation, SAI API: SAI_API_ROUTE, status: SAI_STATUS_NOT_EXECUTED` ([`saihelper.cpp` L1209-1212](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1209-L1212)).
  - Between M2 and M3 there are 3 to 11 lines `ERR swss#orchagent: :- start: Encountered failure in create operation, SAI API: SAI_API_ROUTE, status: SAI_STATUS_NOT_EXECUTED` (B4, [`orchdaemon.cpp` L1138-1151](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1138-L1151)).
  - The PID is unchanged, and there is no `Aborting orchagent` line ([`saihelper.cpp` L864-868](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L864-L868)).
  - After M1, `syncd` logs NOTICE `Invoking SAI failure dump` ([`Syncd.cpp` L5506-5508](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L5506-L5508)). There is no ERR `Error in executing SAI failure dump` ([`Syncd.cpp` L5510-5515](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/Syncd.cpp#L5510-L5515)) and no ERR `Failed to take sai failure dump` ([`saihelper.cpp` L859-863](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L859-L863)). On KVM vs the dump directory is empty and the script exits with 0 ([`sai_failure_dump.sh` L16-18](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/syncd/scripts/sai_failure_dump.sh#L16-L18)).
  - After M5 there is no new `handleSaiFailure:` line and no new `already exists` line for `<lo>/32`: the DEL cancels the kept SET ([`routeorch.cpp` L2958-2960](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2958-L2960)). ASIC_DB still has the route entry of `<lo>/32`, because RouteOrch did not claim it ([`routeorch.cpp` L2918-2920](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L2918-L2920)). The health entry is still `unhealthy` `true` with the same `error` (N1).
  - Recorded, not asserted: the ASIC_DB state of `192.0.2.0/24` (absent by B11, Q10), and the count of step 7 (N9).
- **Restore:** The cancel step, and the reload helper at the end of the module. On Mellanox hardware, also delete the files of `/var/log/sai_failure_dump` that are newer than M1 (only that `syncd` container mounts the directory from the host, B12).

#### TC-1.3 The `sai-operation-failure` event

Not pre-validated. Runs on KVM vs and hardware, with the PTF container and the `gnmi` container. Trigger: the route trigger of TC-1.2, in its own module.

- **Steps:**
  1. Use the module fixtures of the gNMI event tests: `setup_gnmi_ntp_client_server`, `setup_gnmi_server`, `setup_gnmi_rotated_server`, `check_dut_timestamp` ([`tests/gnmi/test_events.py` L18-24](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/test_events.py#L18-L24)), and `gnxi_path` ([`tests/conftest.py` L3949](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/conftest.py#L3949)).
  2. Prepare the two route files of TC-1.2 steps 1 to 3.
  3. Start a thread that calls `listen_for_events(duthost, gnxi_path, ptfhost, "sonic-events-swss:sai-operation-failure", op_file, 30)` ([`tests/gnmi/events/event_utils.py` L27-59](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/events/event_utils.py#L27-L59)), wait 3 s, apply the SET file with `swssconfig`, and join the thread. This is the listen-first flow of [`tests/gnmi/events/run_events_test.py` L35-62](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/gnmi/events/run_events_test.py#L35-L62).
  4. Read `op_file`, and apply the DEL file.
- **Expected:**
  - The thread has no error, and `op_file` has at least one event.
  - The event has the key `sonic-events-swss:sai-operation-failure` with `operation` `create`, `api` `SAI_API_ROUTE`, and `status` `SAI_STATUS_NOT_EXECUTED` ([`saihelper.cpp` L848-853](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L848-L853), publisher [`orchdaemon.cpp` L208](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L208)).
  - The case does not call `validate_yang`, because the YANG model has no container for this event (N10).
- **Restore:** The DEL file, and the reload helper before the gNMI teardown (see [Restore rules](#restore-rules)).

#### TC-1.4 Operator reset and a deleted health entry

Not pre-validated. Runs on KVM vs and hardware. Trigger: the state after TC-1.2 step 8. The module fixture runs TC-1.2 steps 1 to 8 once, so this case also runs alone; no route is kept at its start.

- **Steps:**
  1. Run `sonic-db-cli STATE_DB DEL 'PROCESS_HEALTH|orchagent'`. Write marker M1, wait 10 s, check whether the key exists, and count the health log lines after M1.
  2. Run `sonic-db-cli STATE_DB HSET 'PROCESS_HEALTH|orchagent' unhealthy false error ''`. Wait 2 s (one health log interval may be in progress), write marker M2, wait 10 s, read the entry, and count the health log lines after M2.
  3. Run `sonic-db-cli STATE_DB HSET 'PROCESS_HEALTH|orchagent' unhealthy true error oeh_raw`. Write marker M3, wait 10 s, and count the lines `start: oeh_raw` after M3. Then write `unhealthy` `false` and `error` `''` again.
- **Expected:**
  - Step 1: 3 to 11 health log lines after M1, each with the error text of TC-1.2 (the last error is kept when the key is missing: [`saihelper.cpp` L1238-1244](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1238-L1244), [`saihelper.cpp` L1199-1202](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1199-L1202)). The key is still absent after 10 s: orchagent does not write it again. There is no `handleSaiFailure:` line after M1.
  - Step 2: no `start:` line after M2 ([`saihelper.cpp` L1261-1267](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1261-L1267)), and the entry is still `unhealthy` `false` with an empty `error`.
  - Step 3 is recorded, not asserted (Q8): by the fast path ([`saihelper.cpp` L1225-1228](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L1225-L1228)) no `start: oeh_raw` line is expected.
  - The PID is unchanged in all steps.
- **Restore:** The reload helper at the end of the module.

#### TC-1.5 A SAI failure on hardware (Mellanox)

Not pre-validated. Runs on Mellanox hardware only. Trigger: an IP address on a PortChannel member port ([`tests/show_techsupport/templates/sai_call_fail_config.j2` L1-6](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/templates/sai_call_fail_config.j2#L1-L6)).

- **Steps:**
  1. Do the setup of `test_sai_sdk_dump` ([`tests/show_techsupport/test_auto_techsupport.py` L530-549](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/test_auto_techsupport.py#L530-L549)): pick a port that is not a PortChannel member, render the template to `/home/admin/oeh_sai_call_fail_config.json`, run `config portchannel add PortChannel1234`, and add the port as a member.
  2. When the health entry has `unhealthy` `true` (for example after TC-1.2 in the same module), reset it as in TC-1.4 step 2 and wait 2 s, so that a stale text cannot pass the case. Record the PID, write marker M1, and list the files of `/var/log/sai_failure_dump`.
  3. Run `config load -y /home/admin/oeh_sai_call_fail_config.json` ([`tests/show_techsupport/test_auto_techsupport.py` L557-558](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/test_auto_techsupport.py#L557-L558)). Poll the health entry every 1 s until `unhealthy` is `true` (fail after 60 s).
  4. Write marker M2, wait 10 s, and write marker M3.
- **Expected:**
  - After M1, at least one ERR line that matches `handleSaiFailure: Encountered failure in (create|set|remove) operation, SAI API: SAI_API_\w+, status: SAI_STATUS_\w+`. The API and the status come from the SDK; the existing test checks only the dump archive.
  - The health entry has `unhealthy` `true`, and `error` is the text of the last such line before M2.
  - Between M2 and M3 there are 3 to 11 health log lines with that text, the PID is unchanged, and there is no `Aborting orchagent` line.
  - After M1, `syncd` logs NOTICE `Invoking SAI failure dump`.
  - Recorded, not asserted: the number of `handleSaiFailure:` lines and of new dump files between M2 and M3 (N6, Q14).
- **Restore:** Delete the dump files that are not in the list of step 2 and `/home/admin/oeh_sai_call_fail_config.json`, and run the reload helper (the snapshot has no `PortChannel1234`).

### 2. Catch-All Exception Handling

Module `tests/orchagent/test_orchagent_exception_catch.py` (TC-2.1 to TC-2.3) and `tests/orchagent/test_orchagent_resource_limiter.py` (TC-2.4). The module of TC-2.1 to TC-2.3 records `sonic-db-cli CONFIG_DB HGETALL 'WATERMARK_TABLE|TELEMETRY_INTERVAL'` before the first case and restores it in a finalizer with the steps of TC-2.3.

#### TC-2.1 `invalid_argument` from a CONFIG_DB value

Not pre-validated. Runs on KVM vs and hardware. Trigger: a watermark interval that is not a `uint32` ([`watermarkorch.cpp` L97-104](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/watermarkorch.cpp#L97-L104)).

- **Parametrize:**
  - `not_a_number`: `sonic-db-cli CONFIG_DB HSET 'WATERMARK_TABLE|TELEMETRY_INTERVAL' interval 5x` (the CLI refuses `5x`, so the case writes it directly). The error is `failed to convert 5x value to uint64_t type` ([`converter.h` L23-27](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L23-L27)).
  - `above_uint32`: `config watermark telemetry interval 99999999999` (N14). The error is `failed to convert 99999999999 value is not in range 0 - 4294967295` ([`converter.h` L29-32](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L29-L32)).
- **Steps:**
  1. Record the PID and the health entry. Write marker M1, and apply the input.
  2. Poll the syslog every 1 s until the line below appears (fail after 30 s).
  3. Run a forced event.
  4. Restore with the steps of TC-2.3.
- **Expected:**
  - After M1, ERR `drain: Exception caught: type=invalid_argument, table=WATERMARK_TABLE, error=<error>` ([`orch.cpp` L637-641](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L637-L641)).
  - The forced event passes: orchagent still processes other tables. The PID is unchanged.
  - The health entry is the same as before M1: the catch-all does not write it ([`orch.cpp` L629-658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L629-L658)).
  - Recorded, not asserted: the number of catch lines after M1 (N3, Q1).

#### TC-2.2 `logic_error` from a CONFIG_DB value

Not pre-validated. Runs on KVM vs and hardware. Trigger: a watermark interval above the range of `stoul()`.

- **Steps:** As TC-2.1, with the input `config watermark telemetry interval 99999999999999999999`.
- **Expected:**
  - After M1, ERR `drain: Exception caught: type=logic_error, table=WATERMARK_TABLE, error=stoul`. `stoul()` throws `std::out_of_range` ([`converter.h` L23](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/converter.h#L23)), a `std::logic_error` that the first `catch` does not take ([`orch.cpp` L642-646](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L642-L646)).
  - The other checks of TC-2.1 pass.

#### TC-2.3 Recovery after a valid value

Not pre-validated. Runs on KVM vs and hardware. Trigger: the `not_a_number` input of TC-2.1.

- **Steps:**
  1. Apply the `not_a_number` input, and wait for its catch line as in TC-2.1.
  2. Write the recorded `interval` with `config watermark telemetry interval <v>`, or `120` (the default, [`watermarkorch.cpp` L9](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/watermarkorch.cpp#L9)) when the key was absent.
  3. Write marker M1, and run two forced events.
  4. When the key was absent at the start, run `sonic-db-cli CONFIG_DB DEL 'WATERMARK_TABLE|TELEMETRY_INTERVAL'`, write marker M2, and run a forced event.
- **Expected:**
  - After M1, no `Exception caught` line for `WATERMARK_TABLE`. The new SET replaces the field of the kept entry ([`orch.cpp` L381-405](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L381-L405)), the handler succeeds, and the entry is erased ([`watermarkorch.cpp` L90](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/watermarkorch.cpp#L90)).
  - After step 4, WARN `Unsupported op DEL` once after M2 ([`watermarkorch.cpp` L81-84](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/watermarkorch.cpp#L81-L84)), and no `Exception caught` line.
  - The CONFIG_DB entry is the recorded one, and the PID is unchanged.

#### TC-2.4 `exception` from a resource failure, and recovery

Not pre-validated. Runs on KVM vs only, with the [limiter fixture](#limiter-fixture-kvm-vs-only). Trigger: limiter on `SAI_OBJECT_TYPE_ROUTER_INTERFACE` (`B_rif + 1`).

- **Steps:**
  1. Run `config vlan add 3001` and `config interface ip add Vlan3001 192.0.2.1/28`. Poll until ASIC_DB has `B_rif + 1` router interfaces (the last slot is used).
  2. Record the PID and the health entry. Write marker M1. Run `config vlan add 3002` and `config interface ip add Vlan3002 192.0.2.17/28`.
  3. Poll the syslog every 1 s until the catch line below appears (fail after 30 s). Run a forced event. Write marker M2, run a forced event, and write marker M3.
  4. Write marker M4. Run `config interface ip remove Vlan3001 192.0.2.1/28` (the last address removes the VLAN interface: [`config/main.py` L7033-7037](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L7033-L7037)) and `config vlan del 3001`. Run a forced event: `Vlan3002` sorts after the keys of `Vlan3001` in `m_toSync`, so the pass that removes the address can still end at the throw of `Vlan3002` (N4), and the key `Vlan3001` removes the router interface only when no address is left ([`intfsorch.cpp` L653-655](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L653-L655)), so it can wait for the next pass. Poll the syslog until the NOTICE below appears, with one more forced event after 10 s (fail after 30 s).
  5. Remove the address of `Vlan3002` and `Vlan3002`.
- **Expected:**
  - After M1, `syncd` ERR `too many SAI_OBJECT_TYPE_ROUTER_INTERFACE, created <B_rif + 1> is resource limit` ([`SwitchStateBase.cpp` L254-265](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBase.cpp#L254-L265)).
  - After M1, ERR `Failed to create router interface Vlan3002, rv:-4` (`SAI_STATUS_INSUFFICIENT_RESOURCES`: [`saistatus.h` L70](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L70), [`intfsorch.cpp` L1529-1533](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1529-L1533)).
  - After M1, ERR `drain: Exception caught: type=exception, table=INTF_TABLE, error=Failed to create router interface.` ([`intfsorch.cpp` L1534-1537](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1534-L1537), [`orch.cpp` L647-651](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L647-L651)).
  - After M1, no `handleSaiFailure:` line: a resource status on create returns `task_need_retry` ([`saihelper.cpp` L675-679](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L675-L679)).
  - The forced events pass, and the PID is unchanged.
  - After M4, NOTICE `Create router interface Vlan3002 MTU <mtu>` ([`intfsorch.cpp` L1545](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1545)), and ASIC_DB has `B_rif + 1` router interfaces. The kept entry is tried again at the next pass (B7, B8).
  - Recorded, not asserted: the health entry after M1 (Q3), and the number of catch lines between M2 and M3 (N3, Q1). The case does not check other entries of `INTF_TABLE` (N4, Q2).
- **Restore:** Step 5. The limiter fixture restores the profile.

### 3. ACL Rule Retry on Resource Exhaustion

Module `tests/orchagent/test_orchagent_resource_limiter.py` (TC-3.1 to TC-3.4, with TC-2.4) and `tests/orchagent/test_orchagent_acl_retry_hw.py` (TC-3.5). In this group a rule is written with `sonic-db-cli CONFIG_DB HSET 'ACL_RULE|<table>|RULE_<n>' PRIORITY <p> PACKET_ACTION FORWARD SRC_IP <addr>/32` with the values of [Scratch objects](#scratch-objects), so a rule does not drop traffic. `<port>` is the first PortChannel of the minigraph, or the first front panel port with a BGP neighbor on a topology without PortChannels; `config acl add table` accepts only these ([`config/main.py` L9279-9289](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L9279-L9289)). TC-3.1 to TC-3.4 run in order on one state, and a module finalizer deletes the rules and the tables.

#### TC-3.1 A rule is parked on a resource status

Not pre-validated. Runs on KVM vs only, with the limiter fixture. Trigger: limiter on `SAI_OBJECT_TYPE_ACL_ENTRY` (`B_acl + 1`).

- **Steps:**
  1. Run `config acl add table OEH_ACL_A L3 -p <port> -s ingress` and the same for `OEH_ACL_B`. Poll until STATE_DB `ACL_TABLE_TABLE|OEH_ACL_A` and `ACL_TABLE_TABLE|OEH_ACL_B` have `status` `Active` ([`schema.h` L534](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/schema.h#L534)).
  2. Write `OEH_ACL_A|RULE_1` (`PRIORITY` `9999`, `SRC_IP` `198.51.100.1/32`). Poll until STATE_DB `ACL_RULE_TABLE|OEH_ACL_A|RULE_1` has `status` `Active`.
  3. Record the PID and the health entry. Write marker M1. Write `OEH_ACL_A|RULE_2` (`PRIORITY` `9998`, `SRC_IP` `198.51.100.2/32`). Poll until its status is `Pending creation` (fail after 30 s).
- **Expected:**
  - After step 2, ASIC_DB has `B_acl + 1` ACL entries.
  - After M1, `syncd` ERR `too many SAI_OBJECT_TYPE_ACL_ENTRY, created <B_acl + 1> is resource limit`.
  - After M1, exactly one of each: ERR `Failed to create ACL rule RULE_2, rv:-4` ([`aclorch.cpp` L1538-1548](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L1538-L1548)), ERR `Failed to create ACL rule RULE_2 in table OEH_ACL_A` ([`aclorch.cpp` L3352-3361](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L3352-L3361)), and WARN `ACL rule RULE_2 in table OEH_ACL_A failed due to resource exhaustion, parking for retry` ([`aclorch.cpp` L6209-6215](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6209-L6215)). No ERR `Failed to park ACL rule`.
  - STATE_DB `ACL_RULE_TABLE|OEH_ACL_A|RULE_2` has `status` `Pending creation` ([`aclorch.cpp` L6216-6221](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6216-L6221), [`aclorch.cpp` L528-534](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L528-L534)).
  - No `handleSaiFailure:` line after M1 (B9), and the PID is unchanged. Recorded, not asserted: the health entry after M1 (Q3).

#### TC-3.2 A parked rule waits for a release

Not pre-validated. Runs on KVM vs only. Trigger: the parked rule of TC-3.1.

- **Steps:**
  1. Write marker M1, and run two forced events.
  2. Write marker M2. Write `OEH_ACL_A|RULE_2` again with the same three fields and values, and run a forced event.
  3. Write marker M3. Write `PRIORITY` `9997` to `OEH_ACL_A|RULE_2`. Poll the syslog until a new WARN `parking for retry` for `RULE_2` appears after M3 (fail after 30 s).
- **Expected:**
  - After M1: no new `Failed to create ACL rule RULE_2` line and no `too many SAI_OBJECT_TYPE_ACL_ENTRY` line. A parked entry goes back to `m_toSync` only after `notifyRetry()` marks its constraint resolved ([`orch.cpp` L199-236](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L199-L236)), not on every pass (B10).
  - After M2: no new line for `RULE_2`. An identical SET of a parked entry is skipped ([`orch.cpp` L278-286](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L278-L286)).
  - After M3: exactly one new WARN `parking for retry` and one new pair of the two ERR lines of TC-3.1 for `RULE_2`. A changed SET moves the parked SET back to `m_toSync`, where the two are merged ([`orch.cpp` L296-305](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L296-L305)). The status stays `Pending creation`.
  - The PID is unchanged.

#### TC-3.3 A delete in the same table releases a parked rule

Not pre-validated. Runs on KVM vs only. Trigger: the parked rule of TC-3.1, and a parked rule in a second table.

- **Steps:**
  1. Write `OEH_ACL_B|RULE_1` (`PRIORITY` `9999`, `SRC_IP` `198.51.100.1/32`). Poll until its status is `Pending creation`.
  2. Write marker M1. Run `sonic-db-cli CONFIG_DB DEL 'ACL_RULE|OEH_ACL_A|RULE_1'`.
  3. Poll until `ACL_RULE_TABLE|OEH_ACL_A|RULE_2` has `status` `Active` (fail after 30 s). Run a forced event.
- **Expected:**
  - STATE_DB has no `ACL_RULE_TABLE|OEH_ACL_A|RULE_1` ([`aclorch.cpp` L6015-6019](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6015-L6019)).
  - `OEH_ACL_A|RULE_2` is `Active`: the delete of a rule that existed calls `notifyRetry()` with the constraint of table `OEH_ACL_A` ([`aclorch.cpp` L6024-6027](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6024-L6027), [`orch.cpp` L225-236](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L225-L236)). ASIC_DB has `B_acl + 1` ACL entries.
  - No `handleSaiFailure:` line after M1, and the PID is unchanged.
  - Recorded, not asserted: the status of `OEH_ACL_B|RULE_1` (`Pending creation`), and whether a new WARN `parking for retry` for `RULE_1` in table `OEH_ACL_B` appears after M1. By N8 none is expected (Q4).

#### TC-3.4 Delete of a parked rule

Not pre-validated. Runs on KVM vs only. Trigger: the parked rule `OEH_ACL_B|RULE_1` of TC-3.3.

- **Steps:** Write marker M1. Run `sonic-db-cli CONFIG_DB DEL 'ACL_RULE|OEH_ACL_B|RULE_1'`. Poll until STATE_DB has no `ACL_RULE_TABLE|OEH_ACL_B|RULE_1` (fail after 30 s).
- **Expected:**
  - The DEL evicts the parked SET ([`orch.cpp` L288-295](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L288-L295)). After M1, NOTICE `ACL rule [RULE_1] in table [OEH_ACL_B] already deleted` ([`aclorch.cpp` L5356-5360](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L5356-L5360)), and the status key is deleted ([`aclorch.cpp` L6016-6019](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6016-L6019)).
  - After M1, no WARN `parking for retry` and no `Failed to create ACL rule` line. ASIC_DB still has `B_acl + 1` ACL entries. The PID is unchanged.
- **Restore:** The module finalizer deletes `OEH_ACL_A|RULE_2`, then the tables `OEH_ACL_A` and `OEH_ACL_B`, and checks that ASIC_DB has `B_acl` ACL entries.

#### TC-3.5 Rules beyond the CRM count on hardware

Not pre-validated. Runs on hardware only. Trigger: more rules in one ACL table than CRM reports as available.

- **Steps:**
  1. Record `sonic-db-cli CONFIG_DB HGET 'CRM|Config' polling_interval`, and run `crm config polling interval 1` ([`crm/main.py` L356-365](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/crm/main.py#L356-L365)). The default is 300 s ([`crmorch.cpp` L12](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L12)), too long to wait for in a device case.
  2. Record the number of ASIC_DB ACL entries. Run `config acl add table OEH_ACL_A L3 -p <port> -s ingress`, and take the OID of the new `SAI_OBJECT_TYPE_ACL_TABLE` key in ASIC_DB.
  3. Write `OEH_ACL_A|RULE_1`, and poll until its status is `Active`. CRM creates the counters of a table only when its first rule is created ([`aclorch.cpp` L1555](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L1555), [`crmorch.cpp` L626-640](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L626-L640)). Poll until COUNTERS_DB `CRM:ACL_TABLE_STATS:0x<oid>` ([`crmorch.cpp` L1233-1238](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L1233-L1238)) has `crm_stats_acl_entry_used` `1` and a `crm_stats_acl_entry_available` field ([`crmorch.cpp` L318](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L318), read from the SAI table attribute at [`crmorch.cpp` L991-1016](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/crmorch.cpp#L991-L1016)), and read the available count as `A`. Skip with `A` when `A + 2` is more than 65535, the number of addresses of the rule pattern (Q13).
  4. Write marker M1. Write `A + 1` rules `OEH_ACL_A|RULE_<n>`, `<n>` from 2 to `A + 2`, with one `config load -y /home/admin/oeh_acl_rules.json` (the TC-3.5 values of [Scratch objects](#scratch-objects)).
  5. Poll every 2 s until each rule has a status in STATE_DB and the counts of `Active` and `Pending creation` do not change for two polls. Fail when a poll shows no new status for 60 s.
  6. Skip with the values when one of these is true (Q13):
     - no rule is `Pending creation`: the ASIC took more rules than CRM reported;
     - syslog after M1 has `Failed to create counter for the rule`: the ACL counter ran out first, and that path is not parked (N15);
     - the `rv` of a `Failed to create ACL rule` line after M1 is not `-3`, `-4`, `-13`, or `-21`, the resource statuses ([`saihelper.cpp` L828-834](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L828-L834), [`saistatus.h` L65](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L65), [`saistatus.h` L70](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L70), [`saistatus.h` L117](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L117), [`saistatus.h` L164](https://github.com/opencomputeproject/SAI/blob/5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1/inc/saistatus.h#L164)).
  7. Record the counts as `Active_1` and `Pending_1`. Write marker M2. Delete one `Active` rule other than `RULE_1` with `sonic-db-cli CONFIG_DB DEL`, and run a forced event. Poll until the counts are stable as in step 5.
- **Expected:**
  - After step 5, each `Pending creation` rule has exactly one WARN `parking for retry` after M1 ([`aclorch.cpp` L6209-6221](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/aclorch.cpp#L6209-L6221)). No `handleSaiFailure:` line after M1, and the PID is unchanged.
  - After step 7, the count of `Active` rules is `Active_1` and the count of `Pending creation` rules is `Pending_1 - 1`. The delete releases the parked rules of the table (B10); the first one that is tried gets the freed entry, and the others are parked again.
  - Recorded, not asserted: the number of WARN `parking for retry` lines after M2. `Orch::doTask()` moves at most `gBatchSize` parked rules per pass ([`orch.cpp` L934-947](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L934-L947)), so the rest move in later passes.
- **Restore:** A script on the DUT deletes each `ACL_RULE|OEH_ACL_A|*` key of CONFIG_DB, then the case removes the table and writes the recorded polling interval back (or deletes the field when it was absent). Check that ASIC_DB has the ACL entry count of step 2, and that STATE_DB has no `ACL_RULE_TABLE|OEH_ACL_A|*` key.

## Requirements Traceability

| Requirement | Source | Test cases |
| ----------- | ------ | ---------- |
| R1 A SAI failure on create, set, or remove does not stop orchagent | [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040) | TC-1.2, TC-1.5 |
| R2 The error is logged about once per second while orchagent is unhealthy | [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040) | TC-1.2, TC-1.4, TC-1.5 |
| R3 STATE_DB `PROCESS_HEALTH\|orchagent` has `unhealthy` `true` and the error text | [sonic-swss PR 4622](https://github.com/sonic-net/sonic-swss/pull/4622) | TC-1.2, TC-1.5 |
| R4 The start of orchagent resets the entry | [sonic-swss PR 4622](https://github.com/sonic-net/sonic-swss/pull/4622) | TC-1.1 |
| R5 An operator reset clears the state; a deleted key keeps the last error | [sonic-swss PR 4622](https://github.com/sonic-net/sonic-swss/pull/4622) | TC-1.4 |
| R6 The event `sai-operation-failure` | [sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587) | TC-1.3 |
| R7 The SAI failure dump request | [sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587) | TC-1.2, TC-1.5 |
| R8 An exception of a table handler is caught and logged with its type | [sonic-swss PR 4469](https://github.com/sonic-net/sonic-swss/pull/4469) | TC-2.1, TC-2.2, TC-2.4 |
| R9 orchagent keeps processing, and the entry succeeds after the cause is gone | [sonic-swss PR 4469](https://github.com/sonic-net/sonic-swss/pull/4469) | TC-2.1 to TC-2.4 |
| R10 An ACL rule is parked on a resource status with `Pending creation` | [sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470) | TC-3.1, TC-3.5 |
| R11 A parked rule is not tried again without a release; identical and changed SET | [sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470) | TC-3.2 |
| R12 A delete in the same table releases the parked rules | [sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470) | TC-3.3, TC-3.5 |
| R13 A DEL of a parked rule cancels it | [sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470) | TC-3.4 |
| R14 A resource status on create returns `task_need_retry`, does not stop orchagent, and the entry is applied when the resource is free ([`saihelper.cpp` L675-679](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/saihelper.cpp#L675-L679)) | [sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587) | TC-2.4 (router interface), TC-3.1 and TC-3.3 (ACL entry). The HLD system tests of 1a (routes, neighbors, next hop groups, VRFs) are not covered (G4) |
| R15 HLD 1c and system test 7: a duplicate route (`SAI_STATUS_ITEM_ALREADY_EXISTS`) does not stop orchagent ([HLD L103](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L103), [HLD L211](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L211)) | [sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587), [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950) | TC-1.2. RouteOrch keeps the duplicate for retry instead of `task_success` (B11, HLD differences table) |

HLD system tests ([HLD L201-213](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L201-L213)):

| HLD test | Covered by |
| -------- | ---------- |
| 1 to 4 (VRF, route, neighbor, next hop group exhaustion) | Not covered (G4) |
| 5, 6 (dual ToR) | G3 |
| 7 (duplicate route of a loopback or VLAN IP) | TC-1.2, with [`tests/route/test_duplicate_route.py` L168-200](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/route/test_duplicate_route.py#L168-L200) |
| 8 (link flaps, priority group set) | G5 |
| 9 (warm upgrade) | G3 |

HLD unit tests ([HLD L183-199](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L183-L199)) and the swss mock tests ([`mock_saihelper.cpp` L293-594](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L293-L594)). They are unit tests; this plan lists them so that a reviewer sees which HLD unit tests have no mock test:

| HLD test | Mock test line | Not covered by a mock test |
| -------- | -------------- | -------------------------- |
| 1 `TABLE_FULL` create | [`mock_saihelper.cpp` L515](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L515) | |
| 2 `ITEM_ALREADY_EXISTS` create | [`mock_saihelper.cpp` L459](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L459) | |
| 3 `INSUFFICIENT_RESOURCES` create, set | [`mock_saihelper.cpp` L507](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L507), [`mock_saihelper.cpp` L511](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L511) | |
| 4 `NO_MEMORY` create, set | [`mock_saihelper.cpp` L523](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L523), [`mock_saihelper.cpp` L527](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L527) | |
| 5 to 8 attribute statuses create, set | [`mock_saihelper.cpp` L340-363](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L340-L363) (create), [`mock_saihelper.cpp` L410](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L410) (set, `ATTR_NOT_SUPPORTED_0`) | Set for tests 5, 6, and 8 |
| 9 `NOT_SUPPORTED` set | [`mock_saihelper.cpp` L315](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L315) (create) | Set |
| 10 `NOT_IMPLEMENTED` set | [`mock_saihelper.cpp` L400](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L400) | |
| 11 `INVALID_PARAMETER` set | [`mock_saihelper.cpp` L405](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L405) | |
| 12 `NOT_EXECUTED` create, remove | [`mock_saihelper.cpp` L390](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L390) (set) | Create (TC-1.2 on a DUT) and remove |
| 13 `ITEM_NOT_FOUND` remove | [`mock_saihelper.cpp` L479](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L479) | |
| 14 `OBJECT_IN_USE` remove | [`mock_saihelper.cpp` L543](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L543) | |
| 15 `FAILURE` create, set, remove | [`mock_saihelper.cpp` L305](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L305), [`mock_saihelper.cpp` L385](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/mock_saihelper.cpp#L385) | Remove |

## Topology Applicability Matrix

| Test cases | t0 KVM vs | t1 KVM vs | t0 hardware | t1 hardware | Multi-ASIC, dual ToR |
| ---------- | --------- | --------- | ----------- | ----------- | -------------------- |
| TC-1.1, TC-1.2, TC-1.4 | Y | Y | Y | Y | N |
| TC-1.3 | Y (PTF) | Y (PTF) | Y (PTF) | Y (PTF) | N |
| TC-1.5 | N | N | Mellanox | Mellanox | N |
| TC-2.1 to TC-2.3 | Y | Y | Y | Y | N |
| TC-2.4, TC-3.1 to TC-3.4 | Y (limiter) | Y (limiter) | N | N | N |
| TC-3.5 | N | N | Y | Y | N |

No case sends traffic. No case is skipped by release on master, `202605`, or `202611`; the marks of [Known bugs and marks](#known-bugs-and-marks) skip the older branches.

## Automation Notes

- **Files:** `tests/orchagent/test_orchagent_sai_failure_health.py` (TC-1.1, TC-1.2, TC-1.4, TC-1.5), `tests/gnmi/test_events_sai_operation_failure.py` (TC-1.3), `tests/orchagent/test_orchagent_exception_catch.py` (TC-2.1 to TC-2.3), `tests/orchagent/test_orchagent_resource_limiter.py` (TC-2.4, TC-3.1 to TC-3.4), `tests/orchagent/test_orchagent_acl_retry_hw.py` (TC-3.5), and `tests/orchagent/oeh_utils.py` with the helpers. Each module has `pytest.mark.topology('t0', 't1')` and the marks of [Known bugs and marks](#known-bugs-and-marks).
- **Test names:** TC-1.2 is `test_sai_failure_route_bulk`, TC-1.4 `test_sai_failure_route_operator_reset`, TC-1.5 `test_sai_failure_rif_hw`, so that the keys of the marks match.
- **Helpers:**
  - `syslog_marker(duthost, name)` runs `logger -t oeh_test OEH_MARK_<name>` and returns the marker; `lines_after(duthost, marker, regex)` returns the matching lines of `/var/log/syslog` after it.
  - `health(duthost)` returns `HGETALL 'PROCESS_HEALTH|orchagent'` as a dict.
  - `forced_event(duthost)` runs the forced event of [Standard checks](#standard-checks).
  - `reload_snapshot(duthost)` runs the reload helper of [Restore rules](#restore-rules).
  - `route_trigger(duthost)` runs TC-1.2 steps 1 to 4, and is used by TC-1.2, TC-1.3, and TC-1.4.
- **Redis access:** `duthost.run_sonic_db_cli_cmd()` ([`tests/common/devices/sonic.py` L1864-1868](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/common/devices/sonic.py#L1864-L1868)). Pass `authenticate=True` when the image runs Redis with a password; `swss.sh` of the image uses `sonic-db-cli --authenticate` for the same reason ([`files/scripts/swss.sh` L431](https://github.com/sonic-net/sonic-buildimage/blob/a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e/files/scripts/swss.sh#L431)).
- **Loganalyzer:** Each module adds the exact ERR lines that its cases cause to `ignore_regex` (the lines of the Expected bullets, with the values of the case, and the lines that the cases cause but do not assert, listed in [Standard checks](#standard-checks)), and asserts the Expected lines itself with the marker helpers. It does not disable the loganalyzer, unlike [`tests/show_techsupport/test_auto_techsupport.py` L515](https://github.com/sonic-net/sonic-mgmt/blob/7acc5c2f186345e3a0dea847c9e68776ed724212/tests/show_techsupport/test_auto_techsupport.py#L515). The existing ignores of N12 are not used.
- **Waiting:** Every wait for a change is a poll with a fallback bound (30 s, or 60 s for a hardware SDK path). The fixed waits of 10 s are observation windows for the health log count and for "no line" checks.
- **No save:** No helper calls `config save` (see [Restore rules](#restore-rules) for the gNMI exception).
- **Order:** TC-1.2 and TC-1.4 share a module fixture that runs the trigger once. TC-3.1 to TC-3.4 run in file order on one state; when one fails, the next ones are skipped with the name of the failed case.

## Pre-validation Status

Not run on a device. No KVM vs or hardware DUT was available for this plan. The expected results are derived from the code at the pinned SHAs in [References](#references), and each one has a permalink.

| Test case | Status | What a first run must confirm |
| --------- | ------ | ----------------------------- |
| TC-1.1 | Not validated | The entry after the reload |
| TC-1.2 | Not validated | The bulk with both routes; the count of the health log lines; the dump NOTICE on KVM vs |
| TC-1.3 | Not validated | The event name and fields in the gNMI output |
| TC-1.4 | Not validated | The health log after a deleted key and after the reset |
| TC-1.5 | Not validated | The API and status of the SDK failure (Q14) |
| TC-2.1, TC-2.2 | Not validated | The `what()` texts on the image |
| TC-2.3 | Not validated | No catch line after the valid value |
| TC-2.4 | Not validated | The limiter after the reload; the router interface count |
| TC-3.1 to TC-3.4 | Not validated | The ACL entry count `B_acl`; the order of the lines |
| TC-3.5 | Not validated | The status that the ASIC returns, and whether the ACL counter runs out first (Q13, N15) |

## Open Questions for Reviewers

1. **Q1 Repeated catch lines:** A throwing entry stays in `m_toSync`, so its `Exception caught` line repeats on every pass, with no rate limit (N3). Is this intended? The plan records the count.
2. **Q2 Entries behind a throwing entry:** The exception ends the pass of that table (N4). Should the other entries of the table be processed in the same pass?
3. **Q3 Resource retry and the health entry:** A resource status on create or set retries without the health entry, and the callers log ERR on each attempt (N5). Should a long retry be visible in the health entry? TC-2.4 and TC-3.1 record the entry.
4. **Q4 ACL release per table:** A delete releases only the parked rules of its own table (N8). On an ASIC where the tables share the entries, a rule of another table could fit. Is per-table release intended?
5. **Q5 `202605` route trigger:** Answered from the code: `202605` (`4adc1f71`) has [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950) as [sonic-swss PR 4976](https://github.com/sonic-net/sonic-swss/pull/4976), with the same path in `RouteOrch::addRoutePost()` ([`routeorch.cpp` L2547-2587](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/routeorch.cpp#L2547-L2587)), so TC-1.2 to TC-1.4 run on `202605` with the expectations of master. The first run on a `202605` image confirms it.
6. **Q6 `202605` and TC-2.4:** Answered from the code: the limiter of vslib ([`SwitchStateBase.cpp` L254-266](https://github.com/sonic-net/sonic-sairedis/blob/3a898d3115f4ab120dccb330d2b5b83c20022099/vslib/SwitchStateBase.cpp#L254-L266), sonic-sairedis `3a898d31` of `202605`) and the throw of `IntfsOrch::addRouterIntfs()` ([`intfsorch.cpp` L1305-1314](https://github.com/sonic-net/sonic-swss/blob/4adc1f713fdcc57a9241a6786ad13c895f06f661/orchagent/intfsorch.cpp#L1305-L1314)) are the same as on master, so the limiter module (TC-2.4, TC-3.1 to TC-3.4) runs on `202605`. The first run on a `202605` image confirms it.
7. **Q7 Old loganalyzer ignores:** The ignores of `handleSaiGetStatus`, `handleSaiSetStatus`, and `handleSaiRemoveStatus` no longer match (N12). Should they be changed to `handleSaiFailure`, or deleted, in a separate change?
8. **Q8 Raw `unhealthy` `true`:** While the cache is healthy, a raw write of `unhealthy` `true` is not read (N2, TC-1.4 step 3). Is the entry meant to be written only by orchagent?
9. **Q9 Edited error text:** The health log prints the `error` field of STATE_DB, so an edit changes the log (N2). Should the log print the text in memory?
10. **Q10 `SAI_STATUS_NOT_EXECUTED` in a bulk:** The routes of a bulk that sairedis does not run get `SAI_STATUS_NOT_EXECUTED`, which is handled as a failure and dropped (B11, N9). They were not tried. Should this status be retried?
11. **Q11 Event in the YANG model:** `sai-operation-failure` is not in `sonic-events-swss.yang` (N10). Should a container be added, so that TC-1.3 can validate the event?
12. **Q12 HLD system tests on hardware:** HLD system tests 1 to 4 need a resource exhaustion of the ASIC, 5 and 6 a dual ToR testbed, 8 a platform behavior, and 9 two images (G3 to G5). Who owns them, and on which platforms?
13. **Q13 ACL status on hardware:** Which status does each ASIC return when an ACL table is full, does it agree with the CRM `available` count, and does the ACL entry or the ACL counter run out first? TC-3.5 skips in each of these cases. On a SKU with a large count, TC-3.5 writes many rules; is a lower cap than 65535 needed?
14. **Q14 Repeated dumps:** `IntfsOrch` throws after `handleSaiFailure()`, so a failing router interface asks for a dump on every pass (N6). On Mellanox each request makes an SDK dump. Is this intended?
15. **Q15 Retry interval:** The HLD lists an exponential backoff as a future item ([HLD L217](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md#L217)). Retries are driven by events today (B8). Is a test of the interval wanted when it is added?
16. **Q16 Health in the CLI:** No CLI and no other daemon reads `PROCESS_HEALTH` (N11). Should `show` or system health report it?
17. **Q17 ACL counter exhaustion:** A resource status from the ACL counter create does not park the rule (N15). The rule is tried again on every pass with an ERR each time. Should the counter status also park the rule?

## References

- HLD: [`orchagent_error_handling.md`](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/error-handling/orchagent_error_handling.md) at SONiC `692b056b438c6a474e25fa32a5eff260ea7b7a85`.
- Changes: [sonic-swss PR 3587](https://github.com/sonic-net/sonic-swss/pull/3587), [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040), [sonic-swss PR 4469](https://github.com/sonic-net/sonic-swss/pull/4469), [sonic-swss PR 4470](https://github.com/sonic-net/sonic-swss/pull/4470), [sonic-swss PR 4622](https://github.com/sonic-net/sonic-swss/pull/4622), [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950) (related), [sonic-swss PR 4047](https://github.com/sonic-net/sonic-swss/pull/4047), [sonic-swss PR 4136](https://github.com/sonic-net/sonic-swss/pull/4136), [sonic-swss PR 4976](https://github.com/sonic-net/sonic-swss/pull/4976) (backports), [sonic-sairedis PR 1716](https://github.com/sonic-net/sonic-sairedis/pull/1716) (open, out of scope).
- Pinned source (the line numbers in this plan refer to these commits):
  - sonic-swss master `7bccf36f21bad27895f52c6872675f07a3640fb5`: `orchagent/saihelper.cpp`, `orchagent/orch.cpp`, `orchagent/orchdaemon.cpp`, `orchagent/main.cpp`, `orchagent/aclorch.cpp`, `orchagent/intfsorch.cpp`, `orchagent/routeorch.cpp`, `orchagent/watermarkorch.cpp`, `orchagent/crmorch.cpp`, `orchagent/bulker.h`, `tests/mock_tests/`.
  - sonic-sairedis master `72a1b69deb871b7cedbd4c450cf5a7c457787904`: `meta/Meta.cpp`, `syncd/Syncd.cpp`, `syncd/scripts/`, `vslib/`.
  - sonic-swss-common master `83af2430bab45108cf60c29165bacb2d580bccbc`: `common/converter.h`, `common/schema.h`.
  - sonic-buildimage master `a0a238cc538a1352c9a9f061ebdcea0b7fa2a91e`: `files/scripts/swss.sh`, `files/build_templates/docker_image_ctl.j2`, `dockers/docker-orchagent/orchagent.sh`, `src/sonic-device-data/src/`, `src/sonic-yang-models/yang-models/sonic-events-swss.yang`.
  - sonic-utilities master `52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8`: `config/main.py`, `scripts/watermarkcfg`, `crm/main.py`.
  - SAI `5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1`: `inc/saistatus.h`.
  - sonic-mgmt master `7acc5c2f186345e3a0dea847c9e68776ed724212`: the existing tests of [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis), and the helpers of [Automation Notes](#automation-notes).
- Release branches of sonic-swss: `202405` and `202411` (none of the four changes), `202505` `e9dcd50b` and `202511` `177c7a00` (only [sonic-swss PR 4040](https://github.com/sonic-net/sonic-swss/pull/4040), as [sonic-swss PR 4047](https://github.com/sonic-net/sonic-swss/pull/4047) and [sonic-swss PR 4136](https://github.com/sonic-net/sonic-swss/pull/4136)), `202605` `4adc1f71` (the four changes, and [sonic-swss PR 4950](https://github.com/sonic-net/sonic-swss/pull/4950) as [sonic-swss PR 4976](https://github.com/sonic-net/sonic-swss/pull/4976)), `202611` `77f2a9c6` (the same behavior as master on these paths).
