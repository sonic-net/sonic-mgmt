# Generic Config Updater Checkpoint, Replace and Rollback Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/17/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review comments      |
| 0.3 | 12/24/2026 | Khozema Miyaji | Review follow-up: multi-ASIC replace targets, TC-5.2 backup on the selected DUT, libyang v3.12.2 lines, N5 issue link |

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
- [Observed Command Output](#observed-command-output)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| GCU | Generic Config Updater. The `sonic-utilities` package `generic_config_updater`, which validates a change against the SONiC YANG models and applies it to CONFIG_DB |
| Checkpoint | A copy of the whole running CONFIG_DB, saved as a JSON file on the DUT by `config checkpoint` |
| Rollback | `config rollback`. Makes the running config equal to a checkpoint by applying only the difference |
| Replace | `config replace`. Makes the running config equal to a full target config file by applying only the difference |
| Target config | The full config that rollback or replace must reach. For rollback it is the checkpoint, for replace it is the user file |
| Dry run | The `-d` or `--dry-run` option. The command computes and prints the changes but does not write to CONFIG_DB |
| Minimum disruption | Only the CONFIG_DB keys that differ are written. Containers and services that use unchanged tables are not touched |
| Scope | The namespace key in a multi-ASIC config: `localhost` for the host and `asic<N>` for each ASIC |
| Probe entry | A CONFIG_DB entry that the test creates in a table that does not affect forwarding or BGP. It is the only thing the test changes |
| Unchanged check | The running config (`sonic-cfggen -d --print-data`, compared as JSON) equals the copy saved before the command |

## Introduction

### Objective

Operators run `config checkpoint` before a risky change and `config rollback` to undo it. They run `config replace` to push a full config without a reload. The HLD sets one goal for both: the DUT reaches the target config with minimum disruption, and an error leaves the config as it was.

This plan validates that:

1. The checkpoint commands create, list, and delete checkpoints, and report errors in a stable way.
2. Rollback and replace bring the running config to the target, write only the keys that differ, and do not restart containers or reset BGP sessions.
3. `--dry-run` shows the change and writes nothing.
4. A missing checkpoint, a YANG-invalid target, a corrupt file, or a bad option is rejected, and the config is unchanged.
5. The storage location of checkpoints, and the difference between the running config and the saved `config_db.json`, are as the code defines.
6. Multi-ASIC DUTs handle every namespace.

## Feature Overview

### Commands

The five commands are in `config/main.py` of `sonic-utilities`. Each one calls `GenericUpdater` in `generic_config_updater/generic_updater.py`. Line numbers in this plan are for `sonic-utilities` master at commit `3ddfcaf` (12/17/2026). Master at `02bbb60e` (12/19/2026) has no change in `generic_config_updater` since then. Lines in `gu_common.py`, `services_validator.py`, sonic-buildimage, and libyang are for the commits listed in References.

| Command | Options | Success message | Source |
| ------- | ------- | --------------- | ------ |
| `config checkpoint <name>` | `-v` | `Checkpoint created successfully.` | `main.py` L2281-2294 |
| `config list-checkpoints` | `-t`, `-v` | A JSON list. With `-t`, a list of `{"name", "time"}` | `main.py` L2313-2326 |
| `config delete-checkpoint <name>` | `-v` | `Checkpoint deleted successfully.` | `main.py` L2297-2310 |
| `config rollback <name>` | `-d`, `-v` | `Config rolled back successfully.` | `main.py` L2258-2278 |
| `config replace <file>` | `-f CONFIGDB\|SONICYANG` (default `CONFIGDB`), `-d`, `-v` | `Config replaced successfully.` | `main.py` L2201-2255 |

`rollback` and `replace` also have hidden options `-n` (ignore tables without YANG), `-i` (ignore paths), and, on master, `-t` (write the patch decision trace). This plan does not test the hidden options.

On a failure, each command prints a short header (`Failed to create a config checkpoint`, `Failed to delete config checkpoint`, `Failed to list config checkpoints`, `Failed to rollback config`, `Failed to replace config`) and calls `ctx.fail(ex)`. That prints a `Usage:` block and `Error: <exception text>`, and the exit code is 2.

### Data flow

```text
config checkpoint <name>
   sonic-cfggen -d --print-data  (every namespace on multi-ASIC)
   -> /etc/sonic/checkpoints/<name>.cp.json   (json.dumps, no validation, overwrites)

config rollback <name>                      config replace <file>
   load <name>.cp.json = target                load <file> = target
        \                                      /
         ConfigReplacer.replace(target)
            old = current CONFIG_DB
            patch = jsonpatch diff(old, target)
            PatchApplier.apply(patch)
               field operation check, empty table check
               StrictPatchSorter: YANG validation of the target, ordering
               ChangeApplier: for each change, write only the keys that differ, then sleep 1 s
               verify CONFIG_DB equals the target (backend tables excluded)
```

With `-d`, the factory uses `DryRunConfigWrapper` and `DryRunChangeApplier`. They simulate the writes in memory and print `** DryRun: Would apply [...]`.

### Behaviors from the source that the test cases depend on

| Behavior | Source |
| -------- | ------ |
| Checkpoints are files named `<name>.cp.json` in `/etc/sonic/checkpoints`. The directory is created on the first checkpoint. | `generic_updater.py` L19-20, `Util` L395-433 |
| The content is the output of `sonic-cfggen -d --print-data`, so it is the running CONFIG_DB, not `/etc/sonic/config_db.json`. On multi-ASIC it is `{"localhost": {...}, "asic0": {...}}`. | `get_config_json` L54-76 |
| `checkpoint` does not check whether the name exists, and does not validate the config against YANG. | `FileSystemConfigRollbacker.checkpoint` L250-266 |
| `list-checkpoints` lists names of files that end in `.cp.json`, in `os.listdir` order. With `-t` it adds the file modification time in UTC and sorts newest first. | `list_checkpoints` L268-307, `Util.get_checkpoint_names` |
| `rollback` and `delete-checkpoint` raise `ValueError("Checkpoint '<name>' does not exist")` when the file is missing. | L240, L315 |
| `rollback` calls `ConfigReplacer.replace`, so it is a replace whose target is the checkpoint. | L234-248 |
| `replace` generates a JSON patch from the current config to the target, applies it through `PatchApplier`, and compares the result with the target again. | `ConfigReplacer.replace` L196-216 |
| `PatchApplier.apply` fails before any write if the result would have an empty table. `config replace` and `config rollback` do not rewrite such patches. | L154 |
| After the patch, the result must equal the target. Otherwise: `after applying patch to config, there are still some parts not updated` or `After replacing config, there is still some parts not updated`. Tables `BUFFER_PG`, `BUFFER_PROFILE`, and `FLEX_COUNTER_TABLE` are excluded from this comparison. | L183, L216, `change_applier.py` L82-86 |
| `ChangeApplier` writes a key only when its value differs. Each change is followed by `time.sleep(1)`. | `change_applier.py` L127-139, L173 |
| Table-specific validators run only for `PORT`, `DHCP_RELAY`, `DHCP_SERVER`, `VLAN`, `ACL_RULE`, `VLAN_INTERFACE`, and `GNMI`. | `gcu_services_validator.conf.json` |
| `dhcp_validator` restarts the `dhcp_relay` container on each `DHCP_RELAY` or `DHCP_SERVER` change. | `services_validator.py` L113-114 |
| A failed validator does not fail the command. `_services_validate` returns the `False` of the validator, and `apply` checks `ret != 0`, which is false for `False`. The only sign is the ERR line `Change Applier: service invoked: <validator> failed with ret=False`. | `change_applier.py` L119-125, L149-152 |
| The YANG check of GCU calls `loadData(..., quiet=True)`. The exception text still starts with `Data Loading Failed`, but no `Data Loading Failed` line is written to syslog. | `gu_common.py` L173, sonic-yang-mgmt `sonic_yang_ext.py` L993-1002 |
| `ConfigLock.acquire_lock` and `release_lock` are `TODO` stubs that do nothing. | `generic_updater.py` L79-86 |
| Dry run builds no `ConfigLockDecorator`. | L567, L608, L637 |
| Every `config` subcommand, including `--help`, needs root. | `main.py` L1959-1960 |
| On multi-ASIC, `replace` and `rollback` walk the scope list `[localhost, asic0, ...]` and call a new `ConfigReplacer(scope=scope)` for each scope. | `MultiASICConfigReplacer` L323-344, `MultiASICConfigRollbacker` L359-376 |
| A multi-ASIC `replace` target must contain every scope: `To be replace config is missing scope: {...}`. | L338 |

## Existing Coverage and Gap Analysis

| Artifact | What it covers | Checkpoint, rollback, replace coverage |
| -------- | -------------- | -------------------------------------- |
| `tests/generic_config_updater/test_*.py` (34 modules in the directory, and 9 more in its subdirectories) | `config apply-patch` for one table or feature each | Use `create_checkpoint`, `rollback_or_reload`, and `delete_checkpoint` as setup and cleanup. They do not check the commands themselves. A failed rollback is a cleanup failure. |
| `tests/common/gu_utils.py` (60 importers), `tests/common/gcu_utils.py` (16), `tests/common/checkpoint.py` (0) | Three overlapping copies of the helpers `list_checkpoints`, `create_checkpoint`, `delete_checkpoint`, `rollback` | Helpers only. `checkpoint.py` has the only `list_checkpoints(with_date)` for `-t`, and nothing imports it. |
| SONiC HLD, section 10 (E2E tests) | A list of `apply-patch` tests | None for checkpoint, rollback, or replace |
| sonic-mgmt [PR #16904](https://github.com/sonic-net/sonic-mgmt/pull/16904) (closed, not merged) | Seven `config replace` tests in `test_config_replace.py` | Single table, multiple tables, invalid config, checkpoint, reload, partial failure, dry run. See below. |
| Open PRs [#28951](https://github.com/sonic-net/sonic-mgmt/pull/28951), [#28966](https://github.com/sonic-net/sonic-mgmt/pull/28966), [#29826](https://github.com/sonic-net/sonic-mgmt/pull/29826) | Wait for DHCP relay after the last rollback. Wait for CACL tables after rollback. Retry a transient YANG validation | They add waits around rollback. They add no test of the command. |
| Open PRs [#29807](https://github.com/sonic-net/sonic-mgmt/pull/29807), [#29808](https://github.com/sonic-net/sonic-mgmt/pull/29808), [#29288](https://github.com/sonic-net/sonic-mgmt/pull/29288), [#27491](https://github.com/sonic-net/sonic-mgmt/pull/27491), [#26274](https://github.com/sonic-net/sonic-mgmt/pull/26274) | Other GCU tests: multi-ASIC interface tests, BGP listener, and add-cluster | None |
| `docs/testplan/GCU-Dynamic-ACL-testplan.md`, `Add-cluster-with-GCU.md`, `snappi/GCU_Port_Speed_Upgrade_Test_Plan.md` | Other GCU features | None |

A search of open sonic-mgmt pull requests on 12/17/2026 for `checkpoint`, `rollback`, `config replace`, and `generic_config_updater` found no open PR that adds tests for the checkpoint, rollback, or replace commands.

### Why [PR #16904](https://github.com/sonic-net/sonic-mgmt/pull/16904) was closed and what this plan changes

[PR #16904](https://github.com/sonic-net/sonic-mgmt/pull/16904) (`dt-nexthop`, opened 02/11/2025) was closed by its author on 10/20/2026, with no merge and no closing comment. The last activity was on 04/25/2025. Two review threads by `qiluo-msft` were never resolved, and the three requested reviewers did not review. The review asked two things:

1. The test config was hard-coded but described as the "current config". What if the hard-coded value equals the running config? Does the test still prove anything?
2. The VLAN id must stay below 4096, or the patch fails YANG validation for a reason unrelated to the test.

Reading the diff, the following also limit that PR, and this plan handles each one:

| Issue in the PR | What this plan does |
| --------------- | ------------------- |
| The backup file was made with a host `tempfile.NamedTemporaryFile` and then used as a path on the DUT | The restore uses a checkpoint and a saved JSON on the DUT (see Automation Notes) |
| Every test ended with `config_reload`, which hides a failed replace and hides whether the replace was minimal | Tests check the CONFIG_DB key events and restore with the commands under test, and reload only when the restore check fails |
| The "partial failure" test combined a VLAN change with an invalid PortChannel name, and assumed that a failure rolls back. The code does not roll back. On the DUT, a YANG-invalid target fails before any write. | TC-3.4 checks that the config is unchanged, and says why |
| The dry-run test asserted a name from the patch in stdout | TC-3.2 asserts the `** DRY RUN EXECUTION **` banner and the `Would apply` lines that were observed |
| Only `replace` was covered. There was no test of list, delete, a missing checkpoint, a duplicate name, rollback dry run, minimum disruption, persistence, or multi-ASIC | Groups 1, 2, 4, 5, and 6 |
| The probe entries were a VLAN and a fixed PortChannel name, which are forwarding tables on a live DUT | The probe entries are in tables with no forwarding effect, with a precheck that the key is free (see Setup Configuration) |

### Gaps

| # | Gap |
| - | --- |
| G1 | No test of `config checkpoint`, `list-checkpoints` (with and without `-t`), or `delete-checkpoint`, including a duplicate name and a missing name. |
| G2 | No test of `config rollback` as the subject: single table, multiple tables, whole table, and dry run. |
| G3 | No test of `config replace`. |
| G4 | No test that rollback and replace write only the differing keys and leave BGP and containers alone. |
| G5 | No test of error handling: a YANG-invalid target or checkpoint, a corrupt file, a missing file, and a bad option. |
| G6 | No test of where checkpoints live, or whether rollback and replace change the saved config. |
| G7 | No multi-ASIC test of checkpoint, rollback, or replace. |

## Scope

### In scope

- `config checkpoint`, `config list-checkpoints`, `config delete-checkpoint`, `config rollback`, and `config replace`, with the options `-t`, `-d`, `-f`, and `-v`.
- Single-ASIC DUTs, and multi-ASIC DUTs (`localhost` and `asic<N>` scopes).
- Config changes made with `config apply-patch` as test input.
- Persistence: file location, `config save`, `config reload`, and reboot.

### Out of scope

- `config apply-patch` itself and the per-table behavior. The tests in `tests/generic_config_updater` cover them.
- The hidden options `-n`, `-i`, and `-t` of `replace` and `rollback`, and the `-p` option of `apply-patch`.
- Patch ordering and the content of the YANG models. The GCU unit tests in `sonic-utilities` cover them.
- Performance and scale of rollback.
- `show apply-patch log`, `show rollback log`, and `show replace log`. The HLD describes them, but the commands do not exist (see N1).

## Current Implementation Notes

The plan describes the behavior that the HLD and the code define. In nine places the implementation differs from the HLD, or has a risk that the tests must know about. N1, N3, N7, and N8 were observed on a 202511 DUT. N6 was observed for a name with a slash. N2, N4, N5, and N9 come from the `master` source. A reviewer reproduced N5, N7, and N9 offline with the `master` GCU code (N7 with the real sonic-yang-mgmt and libyang 3, N5 and N9 with a fake CONFIG_DB). They were not observed on a DUT.

| # | Topic | Current behavior | Affected test cases |
| - | ----- | ---------------- | ------------------- |
| N1 | HLD options and commands that do not exist | The HLD lists `--dry-run` for `checkpoint`. It has only `-v`, as do `delete-checkpoint` and `list-checkpoints`. The HLD says a non-root user may use dry run, but every `config` subcommand, even `--help`, prints `Root privileges are required for this operation` and exits with 1. `show apply-patch` and `show rollback` do not exist. | TC-1.8 |
| N2 | `checkpoint` does not validate the config | HLD 2.2.2 stage 2 says the current config is validated with YANG before it is saved. `FileSystemConfigRollbacker.checkpoint` does not do it. By the source, a checkpoint of an invalid running config is saved, and the later `rollback` to it fails (see TC-2.5). | TC-1.9, TC-2.5 |
| N3 | A duplicate name overwrites | `config checkpoint <name>` for an existing name succeeds with `Checkpoint created successfully.` and replaces the file. There is no prompt and no error. | TC-1.4 |
| N4 | No lock | HLD 1.1.1 says only one session at a time can change the config. `ConfigLock` does nothing. Two concurrent commands are not serialized. Each command works from its own copy of the config: `ConfigReplacer.replace` reads it once (`generic_updater.py` L202), and `ChangeApplier.apply` does not read Redis again (`change_applier.py` L141-147). Only the final checks see the writes of the other command (`generic_updater.py` L179-183, L212-216). So the end state is not defined, and the plan has no test until a lock exists. | None (Q5, closed) |
| N5 | Dry run on multi-ASIC | `MultiASICConfigReplacer.replace` and `MultiASICConfigRollbacker.rollback` do not use the dry-run objects of the factory. They create `ConfigReplacer(scope=scope)` for each scope (`generic_updater.py` L340-344, L370-374), and that object has the normal `ChangeApplier` (L106). So `-d` on a multi-ASIC DUT prints no `** DryRun` lines and writes the change. This is open sonic-utilities [issue #5217](https://github.com/sonic-net/sonic-utilities/issues/5217). This applies to every `-d` step of `replace` and `rollback`, not only TC-6.3. A reviewer confirmed it with the `master` code: with `is_multi_asic()` true, `rollback -d` and `replace -d` deleted the probe key. The single-ASIC path is correct and was observed. | TC-2.4, TC-3.2, TC-3.5, TC-3.7, TC-5.3, TC-5.4, TC-6.3 |
| N6 | Name is not validated | The name is joined to the directory with `os.path.join` (`generic_updater.py` L412-413). A name with `/` fails with a raw `Errno 2` (observed). A name with `..` is not rejected by the code. A name that starts with `/` also leaves the directory: `config checkpoint /tmp/x` writes `/tmp/x.cp.json`, and `config delete-checkpoint /tmp/x` deletes it (source, confirmed by a reviewer). These names were not tested on the DUT. | TC-1.7 |
| N7 | `-f SONICYANG` turns `"false"` into `"true"` | The reverse translation of sonic-yang-mgmt sets a boolean leaf with `'true' if value else 'false'` (sonic-buildimage `src/sonic-yang-mgmt/sonic_yang_ext.py` L666-667). The forward translation keeps the CONFIG_DB string `"false"` (`_yangConvert`, L260-269), and a non-empty string is true in Python. So each `"false"` becomes `"true"`. This is open sonic-buildimage [issue #31279](https://github.com/sonic-net/sonic-buildimage/issues/31279), with the open fix [PR #31355](https://github.com/sonic-net/sonic-buildimage/pull/31355). On the 202511 DUT, a target made from the GCU YANG view had five more `replace` operations that set `tsa_enabled`, `wcmp_enabled` (`BGP_DEVICE_GLOBAL`), `KDUMP` `enabled` and `remote`, and `RESTAPI` `allow_insecure` to `"true"`. `init_cfg.json.j2` sets `tsa_enabled` and `wcmp_enabled` to `"false"` by default (L79-80), so almost every DUT has such a leaf. A real run with such a target turns on TSA. Separately, on the 202511 DUT the `sonic-snmp` module of `ConfigWrapper.get_sonic_yang_as_json()` could not be converted back (`key vrf_name not found in entry`). | TC-3.7 |
| N8 | Help text | The `config replace --help` warning line `**WARNING** The target config file should be the whole config, not just the part intended to be updated.` is shown as `part intended to be updated.` only. | None |
| N9 | A failed service validator does not fail the command | `ChangeApplier._services_validate` returns the `False` of a failed validator, and `apply` checks `ret != 0`, which is false for `False` (`change_applier.py` L119-125, L149-152). The command completes with exit code 0. The only sign is the ERR line `Change Applier: service invoked: <validator> failed with ret=False`. | TC-4.3 |

The installed `sonic-utilities` on the 202511 DUT is older than `master` (for example, it has no `--redis-unix-socket` in `get_config_json`, no `port_mirror` check, and no `--path-trace`). The five commands behave as described here.

## Testbed

The test cases use a DUT from the standard `sonic-mgmt` testbed. They run the CLI on the DUT. They need no PTF, except TC-4.4.

| Topology | Use |
| -------- | --- |
| `t0`, `t0-64`, `t0-116`, `dualtor` | One DUT (`rand_one_dut_hostname`). BGP sessions to the T1 VMs are the "unrelated service" for TC-4.2. |
| `t1`, `t1-lag`, `t1-64-lag` | One DUT. BGP sessions to the T0 or T2 VMs. |
| `t2` (chassis) and multi-ASIC `t1` | One frontend DUT. Group 6 runs here. Each ASIC has its own CONFIG_DB. |
| `t0` and `t1` on KVM (`vs`) | All tests except TC-4.4. BGP sessions exist with the VMs. |

The test cases never change a table that carries forwarding, BGP, or interface config, except TC-4.3. The probe tables are `DNS_NAMESERVER`, `SYSLOG_SERVER`, and `DNS_OPTIONS`. They are consumed by host services (`resolv-config`, `rsyslog-config`), not by `swss` or `bgp`. TC-4.3 changes `VLAN`, `ACL_RULE`, and `DHCP_RELAY` with the patches of the existing per-table modules, and each `DHCP_RELAY` change restarts the `dhcp_relay` container (`dhcp_validator`).

## Setup Configuration

### Probe entries

| Table | Key | Value | Used for |
| ----- | --- | ----- | -------- |
| `DNS_NAMESERVER` | `192.0.2.53` (TEST-NET-1) | `{}` | The single-table change |
| `SYSLOG_SERVER` | `192.0.2.54` (TEST-NET-1) | `{"port": "514"}`, then `{"port": "5514"}` | The second table, and a field change |
| `DNS_OPTIONS` | `GLOBAL` | `{"ndots": "2"}` | A whole table that is not in the base config |

Prechecks, per module:

- The three keys must not exist in CONFIG_DB. If they do, the module is skipped.
- `sonic-dns.yang` limits `DNS_NAMESERVER_LIST` to 3 elements (`max-elements 3`). The DUT used for pre-validation had 2, so one probe entry fits. The test counts the existing entries and skips if there are 3.
- `DNS_OPTIONS` has a YANG `when` that needs at least one `DNS_NAMESERVER`. If there is none, TC-2.3 adds one as part of the patch.
- If the table does not exist at all, the patch adds the table: `"path": "/DNS_NAMESERVER", "value": {"192.0.2.53": {}}`.
- Checkpoint names use the prefix `gcu_cprr_`. The test deletes only names that it created.
- `/etc/sonic/checkpoints` can exist before the test and can hold other names. `delete-checkpoint` removes only the file, so the directory stays after the last delete (`generic_updater.py` L431-433). A DUT that ran any GCU test has the directory, and a failed test can leave names in it. The `gcu_orig` fixture also creates `gcu_cprr_orig` before each test case. So a test records the list before each step, and compares only the names that the step adds or deletes.

### Sample patch files

`p_dns.json` (single table):

```json
[
    {"op": "add", "path": "/DNS_NAMESERVER/192.0.2.53", "value": {}}
]
```

`p_two.json` (two tables):

```json
[
    {"op": "add", "path": "/DNS_NAMESERVER/192.0.2.53", "value": {}},
    {"op": "add", "path": "/SYSLOG_SERVER/192.0.2.54", "value": {"port": "514"}}
]
```

`p_field.json` (field change):

```json
[
    {"op": "replace", "path": "/SYSLOG_SERVER/192.0.2.54/port", "value": "5514"}
]
```

`p_table.json` (whole table):

```json
[
    {"op": "add", "path": "/DNS_OPTIONS", "value": {"GLOBAL": {"ndots": "2"}}}
]
```

### Target files for replace

The test builds each target from the running config at the time of the test, so the target is always a full config:

```text
sonic-cfggen -d --print-data > running.json        # then edit one table with a script
```

| File | Content |
| ---- | ------- |
| `t_add.json` | Running config plus `DNS_NAMESERVER` `192.0.2.53` |
| `t_now.json` | The running config, with no change |
| `t_bad_max.json` | Running config plus enough `DNS_NAMESERVER` entries to exceed 3 |
| `t_bad_ip.json` | Running config plus `DNS_NAMESERVER` `999.1.1.1` |
| `t_bad_field.json` | Running config plus `SYSLOG_SERVER` `192.0.2.54` with the unknown field `bogus` |
| `t_empty.json` | Running config with `DNS_NAMESERVER` set to `{}` (used only with `-d`) |
| `t_badjson.json` | The text `{not json` |

On `t2` and multi-ASIC `t1`, a `replace` target must have `localhost` and each `asic<N>` as top-level keys. `MultiASICConfigReplacer.replace()` rejects any other target with `To be replace config is missing scope: {...}`, before the first write (`generic_updater.py` L334-338 on master `02bbb60e`; `202511` has the same check). `sonic-cfggen -d --print-data` gives only the host config, with table names as keys. So on these topologies each target above, also the base target of TC-3.1 and `t_now.json`, is built in the checkpoint format of TC-6.1: `{"localhost": ..., "asic0": ..., ...}`, where each value is the output of `sonic-cfggen -d [-n asic<N>] --print-data` for that namespace. Only the `localhost` part is edited. This applies to TC-3.1, TC-3.3, TC-3.4, and the `replace` steps of TC-4.1, TC-4.2, TC-5.2, and TC-7.1. `localhost` is the first scope (L331), so a YANG-invalid `localhost` part (TC-3.4) fails before any scope is written. `t_badjson.json` fails when the file is parsed, before the scope check, and `t_empty.json` is used only by TC-3.5, which is skipped on multi-ASIC.

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Create, list, delete | `sudo config checkpoint <name>`, `sudo config list-checkpoints [-t]`, `sudo config delete-checkpoint <name>` |
| Rollback | `sudo config rollback <name> [-d] [-v]` |
| Replace | `sudo config replace <file> [-f CONFIGDB\|SONICYANG] [-d] [-v]` |
| Apply a test change | `sudo config apply-patch <file>` |
| Running config for the unchanged check | `sonic-cfggen -d --print-data`, compared as JSON (multi-ASIC: add `-n <asic>` for each ASIC) |
| Which keys were written | `sudo redis-cli -s /var/run/redis/redis.sock -n 4 psubscribe '__keyspace@4__:*'`. `notify-keyspace-events` is `AKE` on the DUT. Each written key gives one `hset` or `del` event. |
| BGP state | `docker exec bgp vtysh -c 'show bgp summary json'`. Use `state`, `connectionsEstablished`, and `peerUptimeEstablishedEpoch`. |
| Container start time | `docker inspect -f '{{.State.StartedAt}}' <container>` |
| Checkpoint files | `ls -la --time-style=full-iso /etc/sonic/checkpoints` |
| Saved config | `md5sum /etc/sonic/config_db.json` |
| Logs | `sudo grep GenericConfigUpdater /var/log/syslog` |

## Observed Command Output

These outputs were captured on a Broadcom-based, single-ASIC DUT that runs a 202511 image. Test cases refer to them. Names in the output are examples.

Create, duplicate, and delete (the same lines appear with and without `-v` for these commands):

```text
$ sudo config checkpoint gcu_pv_a
Config Rollbacker: Config checkpoint starting.
Config Rollbacker: Checkpoint name: gcu_pv_a.
Config Rollbacker: Getting current config db.
Config Rollbacker: Getting checkpoint full-path.
Config Rollbacker: Ensuring checkpoint directory exist.
Config Rollbacker: Saving config db content to /etc/sonic/checkpoints/gcu_pv_a.cp.json.
Config Rollbacker: Config checkpoint completed.
Checkpoint created successfully.
```

List:

```text
$ sudo config list-checkpoints
[]
$ sudo config list-checkpoints -t
[
    {
        "name": "gcu_pv_a",
        "time": "2026-12-17T16:20:27.268182+00:00"
    }
]
```

Missing checkpoint (exit code 2). With `rollback -d` the first line is `** DRY RUN EXECUTION **`:

```text
$ sudo config delete-checkpoint gcu_pv_nosuch
Failed to delete config checkpoint
Usage: config delete-checkpoint [OPTIONS] CHECKPOINT_NAME
Try 'config delete-checkpoint -h' for help.

Error: Checkpoint 'gcu_pv_nosuch' does not exist
```

Rollback to a missing checkpoint prints `Failed to rollback config` and the same `Error:` line.

Name with a slash, and a missing argument (exit code 2):

```text
Failed to create a config checkpoint
...
Error: [Errno 2] No such file or directory: '/etc/sonic/checkpoints/a/b.cp.json'

Error: Missing argument 'CHECKPOINT_NAME'.
```

Non-root (exit code 1, for every `config` subcommand, also `--help`):

```text
Root privileges are required for this operation
```

Dry-run rollback. The success line is the same as for a real run:

```text
$ sudo config rollback gcu_pv_a -d
** DRY RUN EXECUTION **
...
Patch Applier: localhost: Patch: [{"op": "remove", "path": "/DNS_NAMESERVER/192.0.2.53"}]
...
** DryRun: Would apply [{"op": "remove", "path": "/DNS_NAMESERVER/192.0.2.53"}]
...
Config rolled back successfully.
```

Verbose rollback shows the generated patch:

```text
Config Replacer: Generated patch: [{"op": "replace", "path": "/SYSLOG_SERVER/192.0.2.54/port", "value": "514"}].
Patch Sorter - Strict: Validating patch is not making changes to tables without YANG models.
Patch Sorter - Strict: Validating target config according to YANG models.
Patch Sorter - Strict: Sorting patch updates.
```

YANG-invalid target or checkpoint (exit code 2). The text after `Data Loading Failed` comes from `sonic_yang` and libyang, so it depends on the image. On the 202511 DUT (libyang 1):

```text
Failed to replace config
Usage: config replace [OPTIONS] TARGET_FILE_PATH
Try 'config replace -h' for help.

Error: Given patch will produce invalid config. Error: Data Loading Failed
Too many "DNS_NAMESERVER_LIST" elements.

Error: Given patch will produce invalid config. Error: Data Loading Failed
Invalid value "999.1.1.1" in "ip" element.

Error: Given patch will produce invalid config. Error: Data Loading Failed
All Keys are not parsed in SYSLOG_SERVER
dict_keys(['192.0.2.54'])
exceptionList:["'bogus'"]
```

On master and 202605, sonic-yang-mgmt uses libyang 3 ([sonic-buildimage PR #26584](https://github.com/sonic-net/sonic-buildimage/pull/26584)). A reviewer ran the master `StrictPatchSorter` with the real sonic-yang-mgmt, libyang 3.12, and the YANG models. The `Data Loading Failed` line is followed by:

```text
Too many "DNS_NAMESERVER_LIST" instances.
Invalid union value "999.1.1.1" - no matching subtype found: ...
```

These are the libyang 3 messages `LY_VCODE_NOMAX` (`src/ly_common.h` L318) and the union message of `src/plugins_types/union.c` L348, at libyang `v3.12.2`, the version that SONiC builds (sonic-buildimage `rules/libyang3.mk`). The `bogus` text is the same as above, because sonic-yang-mgmt raises it. So the tests check only `Given patch will produce invalid config`, `Data Loading Failed`, and one stable token per target: `DNS_NAMESERVER_LIST`, `999.1.1.1`, or `bogus`.

Target that empties a table (the text has runs of spaces from the source line continuation):

```text
Error: localhost: given patch is not valid because it will result in empty tables ... which is not allowed in ConfigDb. ... Table: DNS_NAMESERVER
```

Other `replace` errors (exit code 2):

```text
Error: [Errno 2] No such file or directory: '/tmp/nofile.json'
Error: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)
Error: Invalid value for '-f' / '--format': 'xml' is not one of 'CONFIGDB', 'SONICYANG'.
Error: Missing argument 'TARGET_FILE_PATH'.
```

Rollback to a corrupt checkpoint file prints the same `Expecting property name enclosed in double quotes` text.

Syslog (`/var/log/syslog`) on the 202511 DUT:

```text
NOTICE GenericConfigUpdater: Config Rollbacker: Deleting checkpoint completed.
ERR sonic_yang: Data Loading Failed:Invalid value "999.1.1.1" in "ip" element.
ERR sonic_yang: All Keys are not parsed in SYSLOG_SERVER
ERR sonic_yang: exceptionList:["'bogus'"]
```

The `Data Loading Failed` syslog line is from an image older than [sonic-utilities PR #4482](https://github.com/sonic-net/sonic-utilities/pull/4482) (master) and [PR #4484](https://github.com/sonic-net/sonic-utilities/pull/4484) (202511, April 2026). Since then the GCU YANG check calls `loadData(..., quiet=True)` (`gu_common.py` L173), and no `Data Loading Failed` line is logged. Only `t_bad_field` still logs `All Keys are not parsed in SYSLOG_SERVER` and `exceptionList:...` at ERR (sonic-yang-mgmt `sonic_yang_ext.py` L573-575).

Observed duration: `checkpoint` 0.7 s, `list-checkpoints` 0.4 s, a rollback or replace with one change 3.7 to 3.9 s, with two changes 6.6 s, with no change 2.7 s, in dry run 1.5 s.

## Test Cases

The plan has 37 test cases in 7 groups. **Pre-validated on 202511.** A test case is marked `Yes` if every step and expected result was run on the 202511 DUT and matched (23 cases). `Partly` means only the listed steps were run (3 cases: TC-1.4, TC-3.7, TC-5.2). `No` means the expected result comes from the source or the HLD only (11 cases). The pre-validation used only the probe entries of this plan, and restored the DUT (see Automation Notes).

Each test case starts from the saved original config (the `orig` checkpoint, see Automation Notes), and ends with the unchanged check against it.

The standard checks used below:

- **Unchanged check:** The running config equals the copy saved before the command. `/etc/sonic/config_db.json` is not compared, because GCU never writes it (TC-5.2).
- **Restored check:** The running config equals the content of the checkpoint, compared as JSON. The test does not compare file hashes. Two checkpoints of the same config have different bytes (the key order differs).
- **Keys written:** The CONFIG_DB keyspace events seen during the command, as a set of `<key> <event>` pairs.

### 1. Checkpoint, List and Delete

#### TC-1.1 Create a checkpoint

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Run `sudo config checkpoint cp_a`.
  2. List the files in `/etc/sonic/checkpoints`.
- **Expected:**
  - Exit code 0. The last line of the output is `Checkpoint created successfully.`
  - `/etc/sonic/checkpoints/cp_a.cp.json` exists.
  - The running config is unchanged.

#### TC-1.2 Checkpoint content

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a`.
  2. Load `/etc/sonic/checkpoints/cp_a.cp.json` as JSON, and the output of `sonic-cfggen -d --print-data` as JSON.
  3. Compare them, and compare the top-level table names with `/etc/sonic/config_db.json`.
- **Expected:**
  - The two JSON objects are equal (60 tables on the pre-validation DUT).
  - On a single-ASIC DUT the top-level keys are table names. On a multi-ASIC DUT see TC-6.1.
  - On the DUT, the table names are the same as in `/etc/sonic/config_db.json`. The checkpoint is a copy of the running DB, not of the file.

#### TC-1.3 List checkpoints

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Run `sudo config list-checkpoints` and `sudo config list-checkpoints -t`, and keep both results as the baseline.
  2. Create `cp_a` and `cp_b`, a few seconds apart.
  3. Run both list commands again.
  4. Put a file `note.txt` in `/etc/sonic/checkpoints`, and run the list again. Delete the file.
- **Expected:**
  - After step 1, both commands exit with 0 and print a JSON list. The baseline includes `gcu_cprr_orig` (from `gcu_orig`) and any names that other tests left.
  - After step 3, the plain list minus the baseline is `cp_a` and `cp_b`. The test compares it as a set, because the order is the `os.listdir` order and it was not sorted on the DUT.
  - With `-t`, each item is `{"name": ..., "time": ...}`, where `time` is an ISO 8601 UTC string, and `cp_b` comes before `cp_a`.
  - After step 4, `note.txt` is not listed.
  - Empty list: a separate test function without `gcu_orig` runs both list commands first and checks `[]`, only when `/etc/sonic/checkpoints` does not exist (the code then returns an empty list). Otherwise it skips this check.

#### TC-1.4 Create with an existing name

- **Pre-validated on 202511:** Partly (steps 1 and 3, with an unchanged config; steps 2 and 4 follow from the source)
- **Steps:**
  1. Create `cp_a`. Note the file mtime.
  2. Apply `p_dns.json`.
  3. Create `cp_a` again.
  4. Load the file.
- **Expected:**
  - Step 3 exits with 0 and prints `Checkpoint created successfully.` There is no error and no prompt (N3).
  - The mtime is newer.
  - The file now contains the probe `DNS_NAMESERVER` entry.
  - The list has one `cp_a`, and the other names are as before step 3.
- **Observed:** With an unchanged config, the second create succeeded and the mtime changed. The file bytes also changed, so the test compares JSON.

#### TC-1.5 Delete a checkpoint

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a` and `cp_b`. Record the list.
  2. Run `sudo config delete-checkpoint cp_b`.
  3. List.
- **Expected:**
  - The last line of step 2 is `Checkpoint deleted successfully.`
  - The file is gone. The list of step 3 equals the list of step 1 without `cp_b`, so `cp_a` and the other names are still listed. The running config is unchanged.

#### TC-1.6 Missing checkpoint

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Run `sudo config delete-checkpoint no_such_cp`.
  2. Run `sudo config rollback no_such_cp`.
  3. Run `sudo config rollback no_such_cp -d`.
- **Expected:**
  - Each command exits with 2.
  - The output has the header (`Failed to delete config checkpoint`, or `Failed to rollback config`), the `Usage:` block, and `Error: Checkpoint 'no_such_cp' does not exist`. In step 3 the first line is `** DRY RUN EXECUTION **`.
  - The running config is unchanged.

#### TC-1.7 Argument and name errors

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Run `sudo config checkpoint` and `sudo config rollback` with no name.
  2. Run `sudo config checkpoint a/b`.
- **Expected:**
  - Step 1: exit code 2, `Error: Missing argument 'CHECKPOINT_NAME'.`
  - Step 2: exit code 2, `Failed to create a config checkpoint`, and `Error: [Errno 2] No such file or directory: '/etc/sonic/checkpoints/a/b.cp.json'`. No file is created in the directory (N6).
  - Names with `..` or a leading `/` are not tested, because they write outside the directory (N6). A request to reject them with a clear message goes to sonic-utilities. When the check exists, this case adds them.

#### TC-1.8 Non-root user

- **Pre-validated on 202511:** Yes
- **Steps:** As the login user without `sudo`, run `config list-checkpoints`, `config rollback cp_a -d`, and `config checkpoint --help`.
- **Expected:**
  - Each command prints `Root privileges are required for this operation` and exits with 1.
  - Nothing is created or changed. The HLD says non-root users may run dry run. This is not the case (N1).

#### TC-1.9 Checkpoint of a YANG-invalid running config

- **Pre-validated on 202511:** No
- **Steps:**
  1. Write an invalid entry directly to CONFIG_DB (`sonic-db-cli CONFIG_DB HSET 'SYSLOG_SERVER|192.0.2.54' bogus x`). GCU does not allow this, so the write bypasses it.
  2. Run `sudo config checkpoint cp_bad`.
  3. Run `sudo config rollback cp_bad -d`.
  4. Delete the entry with `sonic-db-cli CONFIG_DB DEL 'SYSLOG_SERVER|192.0.2.54'`, and delete `cp_bad`.
- **Expected (target behavior, HLD 2.2.2):**
  - Step 2 fails and no file is created.
- **Current behavior (N2):**
  - Step 2 succeeds and creates the file. Step 3 fails with the `bogus` text of TC-3.4 (`t_bad_field`): `Data Loading Failed`, `All Keys are not parsed in SYSLOG_SERVER`, and `exceptionList:["'bogus'"]`.
  - The automation marks this case `xfail` with this reason.
- **Note:** While the invalid entry exists, every `config apply-patch` fails, because GCU validates the whole running config. Step 4 must run in a `finally` block.

### 2. Rollback

#### TC-2.1 Rollback after a single-table change

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a`. Save the running config.
  2. Apply `p_dns.json`. Check that the key exists.
  3. Run `sudo config rollback cp_a -v`, with the keyspace monitor running.
- **Expected:**
  - Exit code 0, and the last line is `Config rolled back successfully.`
  - The verbose output has `Generated patch: [{"op": "remove", "path": "/DNS_NAMESERVER/192.0.2.53"}].`
  - Keys written: `DNS_NAMESERVER|192.0.2.53 del`, and nothing else.
  - The restored check and the unchanged check against step 1 pass. The FRR running config is unchanged.
  - The command takes 3.7 s on the pre-validation DUT. The test uses the GCU timeout helper.

#### TC-2.2 Rollback after a multi-table change and a field change

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a`.
  2. Apply `p_two.json`. Create `cp_b`.
  3. Apply `p_field.json`.
  4. Run `sudo config rollback cp_b -v`. Check the keys written and the field value.
  5. Run `sudo config rollback cp_a -v`.
- **Expected:**
  - After step 4: the generated patch is one `replace` of `/SYSLOG_SERVER/192.0.2.54/port` with `"514"`. Keys written: `SYSLOG_SERVER|192.0.2.54 hset`. The `DNS_NAMESERVER` entry is still there.
  - After step 5: the generated patch has two `remove` operations. Keys written: `DNS_NAMESERVER|192.0.2.53 del` and `SYSLOG_SERVER|192.0.2.54 del`. The restored check passes, and so does the unchanged check against the original.
  - The two removals are applied as two changes. The command takes about 6.6 s.

#### TC-2.3 Rollback adds or removes a whole table

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a`.
  2. Apply `p_table.json`. Create `cp_t`.
  3. Run `sudo config rollback cp_a -v`.
  4. Run `sudo config rollback cp_t -v`.
  5. Run `sudo config rollback cp_a`.
- **Expected:**
  - After step 3: the table `DNS_OPTIONS` does not exist. Keys written: `DNS_OPTIONS|GLOBAL del`.
  - After step 4: `DNS_OPTIONS|GLOBAL` has `ndots` 2. Keys written: `DNS_OPTIONS|GLOBAL hset`.
  - After step 5: the unchanged check against the original passes. No other table is written in steps 3 and 4.
  - On the DUT, `/etc/resolv.conf` had the line `options ndots:2` after step 2, and was equal to the original again after step 3.

#### TC-2.4 Rollback dry run

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a`. Apply `p_dns.json`. Save the running config.
  2. Run `sudo config rollback cp_a -d`, with the keyspace monitor running.
- **Expected:**
  - Exit code 0. The first line is `** DRY RUN EXECUTION **`. The output has `** DryRun: Would apply [{"op": "remove", "path": "/DNS_NAMESERVER/192.0.2.53"}]`. The last line is `Config rolled back successfully.`, as for a real run.
  - No keyspace event is seen. The unchanged check passes: the probe key still exists.
  - The command takes about 1.5 s.
- **Multi-ASIC:** Skipped on `t2` and multi-ASIC `t1` until N5 is fixed, because `-d` writes there. TC-6.3 covers the multi-ASIC dry run with `xfail`.

#### TC-2.5 Rollback to a YANG-invalid checkpoint

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Create `cp_a`.
  2. Write `cp_bad.cp.json` into the checkpoint directory: the content of `cp_a` with `DNS_NAMESERVER` extended past 3 entries.
  3. Run `sudo config rollback cp_bad`.
  4. Delete `cp_bad`.
- **Expected:**
  - Exit code 2. `Failed to rollback config`, `Error: Given patch will produce invalid config. Error: Data Loading Failed`, and the token `DNS_NAMESERVER_LIST`. The full line is `Too many "DNS_NAMESERVER_LIST" elements.` with libyang 1 (202511) and `Too many "DNS_NAMESERVER_LIST" instances.` with libyang 3 (master, 202605). The test does not assert the full line.
  - The unchanged check passes. The command fails before it writes a key. GCU does not undo anything, because nothing was done.

#### TC-2.6 Rollback to a corrupt checkpoint file

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Write `cp_corrupt.cp.json` with the text `{not json`.
  2. Run `sudo config list-checkpoints`, then `sudo config rollback cp_corrupt`.
  3. Delete `cp_corrupt`.
- **Expected:**
  - The list includes `cp_corrupt`, because the list checks only the name.
  - The rollback exits with 2. `Failed to rollback config`, and `Error: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)`.
  - The unchanged check passes.

#### TC-2.7 Rollback with no difference

- **Pre-validated on 202511:** No (the same code path as TC-3.3 was validated)
- **Steps:**
  1. Create `cp_a`.
  2. Run `sudo config rollback cp_a -v` twice, with the keyspace monitor running.
- **Expected:**
  - Both runs exit with 0 and print `Config rolled back successfully.` The generated patch is `[]`, and the output says `converted into 0 changes`.
  - No keyspace event is seen. The unchanged check passes.

### 3. Replace

#### TC-3.1 Replace with a single-table difference

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Save the running config. Build `t_add.json` and the base target (the saved config) as full files.
  2. Run `sudo config replace t_add.json -v`, with the keyspace monitor running.
  3. Run `sudo config replace base.json`, with the keyspace monitor running.
- **Expected:**
  - After step 2: exit code 0 and `Config replaced successfully.` The generated patch is one `add` of `/DNS_NAMESERVER/192.0.2.53`. Keys written: `DNS_NAMESERVER|192.0.2.53 hset`.
  - After step 3: the patch is one `remove`. Keys written: `DNS_NAMESERVER|192.0.2.53 del`. The unchanged check passes.
  - Each command takes about 3.9 s.
- **Multi-ASIC:** On `t2` and multi-ASIC `t1`, `t_add.json` and the base target have every scope, and only their `localhost` part differs (see [Target files for replace](#target-files-for-replace)).

#### TC-3.2 Replace dry run

- **Pre-validated on 202511:** Yes
- **Steps:** Run `sudo config replace t_add.json -d`, with the keyspace monitor running.
- **Expected:**
  - Exit code 0. The output starts with `** DRY RUN EXECUTION **` and has `** DryRun: Would apply [{"op": "add", "path": "/DNS_NAMESERVER/192.0.2.53", "value": {}}]`. The last line is `Config replaced successfully.`
  - No keyspace event is seen. The unchanged check passes.
- **Multi-ASIC:** Skipped on `t2` and multi-ASIC `t1` until N5 is fixed (see TC-6.3).

#### TC-3.3 Replace with the current config

- **Pre-validated on 202511:** Yes
- **Steps:** Save the running config as `t_now.json`, and run `sudo config replace t_now.json -v`.
- **Expected:**
  - Exit code 0 and `Config replaced successfully.` The generated patch is `[]`, and the output has `converted into 0 changes`.
  - No keyspace event is seen.
  - The command takes about 2.7 s.
- **Multi-ASIC:** On `t2` and multi-ASIC `t1`, `t_now.json` has every scope (see [Target files for replace](#target-files-for-replace)).

#### TC-3.4 YANG-invalid target

- **Pre-validated on 202511:** Yes
- **Parametrize:** `target` takes `t_bad_max.json`, `t_bad_ip.json`, and `t_bad_field.json`.
- **Steps:** Run `sudo config replace <target>`.
- **Expected:**
  - Exit code 2. The output has `Failed to replace config`, `Error: Given patch will produce invalid config. Error: Data Loading Failed`, and one stable token of the matching `sonic_yang` text (see Observed Command Output for the full text per image):
    - `t_bad_max.json`: `DNS_NAMESERVER_LIST`
    - `t_bad_ip.json`: `999.1.1.1`
    - `t_bad_field.json`: `bogus`, with `All Keys are not parsed in SYSLOG_SERVER`
  - The unchanged check passes. The command fails before the first write, so there is nothing to roll back.
  - The test does not expect a `Data Loading Failed` syslog line. Images with [sonic-utilities PR #4482](https://github.com/sonic-net/sonic-utilities/pull/4482) or [PR #4484](https://github.com/sonic-net/sonic-utilities/pull/4484) do not log it. Only `t_bad_field` logs `ERR sonic_yang: All Keys are not parsed in SYSLOG_SERVER` and `exceptionList:...`. The `generic_config_updater` conftest already ignores `.*ERR sonic_yang.*`.
- **Multi-ASIC:** On `t2` and multi-ASIC `t1`, each target has every scope, and only its `localhost` part is invalid (see [Target files for replace](#target-files-for-replace)).

#### TC-3.5 Target that empties a table

- **Pre-validated on 202511:** Yes (dry run only)
- **Steps:** Run `sudo config replace t_empty.json -d`. The test uses only `-d`, because a real run would remove the existing nameservers if it were to pass.
- **Expected:**
  - Exit code 2. `Error: localhost: given patch is not valid because it will result in empty tables` and `Table: DNS_NAMESERVER` (the text between them has repeated spaces).
  - The unchanged check passes. `replace` and `rollback` do not rewrite such a patch, unlike `apply-patch`.
- **Multi-ASIC:** Skipped on `t2` and multi-ASIC `t1`. With N5, `-d` is not a safety step there.

#### TC-3.6 File and option errors

- **Pre-validated on 202511:** Yes
- **Steps:** Run `sudo config replace` with: a file that does not exist; `t_badjson.json`; a valid file with `-f xml`; no argument.
- **Expected:** Each exits with 2, the config is unchanged, and the last `Error:` line is:
  - `[Errno 2] No such file or directory: '<path>'` (header `Failed to replace config`)
  - `Expecting property name enclosed in double quotes: line 1 column 2 (char 1)` (header `Failed to replace config`)
  - `Invalid value for '-f' / '--format': 'xml' is not one of 'CONFIGDB', 'SONICYANG'.`
  - `Missing argument 'TARGET_FILE_PATH'.`

#### TC-3.7 Replace with `-f SONICYANG`

- **Pre-validated on 202511:** Partly (dry run only, with a target that changes other tables, see N7)
- **Steps:**
  1. Build a SONICYANG target: convert the running config plus the probe entry with `ConfigWrapper.convert_config_db_to_sonic_yang()`, the GCU YANG view.
  2. Run `sudo config replace <yang file> -f SONICYANG -d`. Read the `Would apply` lines.
  3. Only if the dry-run diff is exactly the one intended change, run it without `-d`. Keep this guard: a diff that sets `tsa_enabled` to `"true"` turns on TSA in a real run.
- **Expected (target behavior):**
  - The dry-run diff has only the intended change. The test fails with the printed diff if it has more.
  - The real run writes `DNS_NAMESERVER|192.0.2.53 hset` only, and the unchanged check passes after a rollback to the saved config.
- **Current behavior (N7):**
  - On almost every DUT the dry-run diff also sets each boolean leaf that is `"false"` to `"true"`, for example `tsa_enabled` and `wcmp_enabled`, so step 3 is not run.
  - The automation marks this case `xfail` with sonic-buildimage [issue #31279](https://github.com/sonic-net/sonic-buildimage/issues/31279) as the reason, until the fix ([PR #31355](https://github.com/sonic-net/sonic-buildimage/pull/31355)) is in the image. It is not counted as a pass.
- **Multi-ASIC:** Skipped on `t2` and multi-ASIC `t1`. With N5, the `-d` of step 2 writes there.
- **Observed:** On the 202511 DUT the target could be built only without the `sonic-snmp` module. The dry run then printed removals of the SNMP tables, the DNS add, and five unrelated `replace` operations to `"true"` (N7). No real run was done.

#### TC-3.8 Replace with a partial target file

- **Pre-validated on 202511:** No
- **Steps:**
  1. Write a file with only the probe `DNS_NAMESERVER` table. It is not a full config, which the `--help` text warns against.
  2. Run `sudo config replace <file> -d` on a KVM DUT.
- **Expected:**
  - The unchanged check passes, whatever the exit code is. The test does not assert the output, because it was not observed. The diff removes every table that the file leaves out.
  - The test is for dry run only and runs on KVM, with a long timeout. It is not run on a hardware DUT. A real run would delete the config.

### 4. Minimum Disruption

#### TC-4.1 Only the differing keys are written

- **Pre-validated on 202511:** Yes
- **Steps:** Run TC-2.1, TC-2.2, TC-2.3, TC-3.1, and TC-3.3 with the keyspace monitor on CONFIG_DB (`__keyspace@4__:*`).
- **Expected:**
  - The set of keyspace events equals the set of keys that differ between the old and the target config. No other key is written, not even with the same value.
  - Observed: `del` for one key, `hset` for one key, `del` for two keys, `hset` for one field change, and no event for a no-change run.

#### TC-4.2 BGP sessions and containers are not affected

- **Pre-validated on 202511:** Yes
- **Steps:**
  1. Record, for every BGP neighbor, `state`, `connectionsEstablished`, and `peerUptimeEstablishedEpoch`. Record `StartedAt` of every container.
  2. Run the TC-2.1 and TC-3.1 sequences (apply a probe entry, then roll back or replace).
  3. Record the values again.
- **Expected:**
  - Every neighbor is `Established`, and `connectionsEstablished` is the same.
  - `peerUptimeEstablishedEpoch` differs by at most 2 seconds. It is a calculated value and changed by 1 s between two reads on the DUT, with no session event.
  - `StartedAt` is the same for every container. `swss`, `syncd`, and `bgp` are not restarted.
  - On the DUT: 8 of 8 sessions (4 IPv4, 4 IPv6) stayed up.

#### TC-4.3 Services follow a rollback

- **Pre-validated on 202511:** No
- **Parametrize:** `table` takes `VLAN`, `ACL_RULE`, and `DHCP_RELAY`, the tables that have a service validator.
- **Steps:**
  1. Create a checkpoint. Apply a change to the table with the existing per-table patch.
  2. Roll back. Wait for the service (`wait_until`).
- **Expected:**
  - The rollback exits with 0. Exit code 0 does not show that the validator passed (N9). The test checks that syslog has no `Change Applier: service invoked: <validator> failed with ret=False` line for the command.
  - The service state is as before: the CACL tables, the `dhcp_relay` readiness, and the VLAN. PRs [#28951](https://github.com/sonic-net/sonic-mgmt/pull/28951) and [#28966](https://github.com/sonic-net/sonic-mgmt/pull/28966) show that these services need a wait after a rollback.
  - For `DHCP_RELAY`, `dhcp_validator` restarts the `dhcp_relay` container on the change and on the rollback (`services_validator.py` L113-114). So the `StartedAt` of `dhcp_relay` changes, and the test waits for relay readiness. Unlike the other cases, this case changes `VLAN`, `ACL_RULE`, and `DHCP_RELAY`, which are not probe tables.
  - The test reuses the check code of the existing per-table modules.

#### TC-4.4 Forwarding during a rollback

- **Pre-validated on 202511:** No
- **Steps:**
  1. Start PTF traffic between two ports that route through the DUT.
  2. Run the TC-2.2 sequence.
  3. Stop the traffic.
- **Expected:** No packet loss on the traffic flow. The probe tables are not in the forwarding path.

### 5. Persistence and Storage

#### TC-5.1 Where checkpoints are stored

- **Pre-validated on 202511:** Yes
- **Steps:** Create `cp_a`. List `/etc/sonic/checkpoints` and its parent.
- **Expected:**
  - `/etc/sonic/checkpoints` exists after the checkpoint (owner root, mode 0755). The test does not check whether it existed before, because other GCU tests leave it (see Setup Configuration).
  - The file is `/etc/sonic/checkpoints/cp_a.cp.json` (owner root, mode 0644).
  - On the DUT, `/etc/sonic` is on the root overlay. The upper directory is `/root/host/image-<version>/rw`. So the checkpoint files belong to the running image. An image upgrade does not keep them: `sonic-installer` runs `config-setup backup`, which copies all of `/etc/sonic` to `/host/old_config` (sonic-buildimage `files/image_config/config-setup/config-setup` L672-673). The new image moves it to `/etc/sonic/old_config` (`files/image_config/platform/rc.local` L325-326), and copies back only `copy_list` and the `config_db` files (`config-setup` L633-639). `checkpoints` is not in the list. The plan has no upgrade test case.

#### TC-5.2 Running config and saved config

- **Pre-validated on 202511:** Partly (steps 1 and 2)
- **Setup:** Before step 1, copy `/etc/sonic/config_db.json` (and each `/etc/sonic/config_db<N>.json` on multi-ASIC) to a backup file on `duthosts[selected_dut_hostname]`, and restore the files in a `finally` block. `gcu_orig` restores only the running config, and step 3 overwrites the saved files on a shared DUT. The `backup_and_restore_config_db` fixture (`tests/common/fixtures/duthost_utils.py` L68-72) is not used: it takes `rand_one_dut_hostname`, which on `t2` can be another card than `selected_dut_hostname`, and it backs up only `config_db.json`.
- **Steps:**
  1. Record `md5sum /etc/sonic/config_db.json`.
  2. Run TC-2.1 and TC-3.1. Record the md5 again.
  3. Roll back to `cp_a`. Run `sudo config save -y`.
  4. Run `sudo config reload -y`, and wait for the DUT to be ready (`config_reload` helper).
- **Expected:**
  - After step 2, the md5 is the same. Rollback and replace change only the running config.
  - After step 3, `config_db.json` has the rolled-back state. After step 4, the running config equals `cp_a`.
- **Note:** A change made with `apply-patch` or `replace` and not saved is lost by `config reload`. The test must show this once: apply `p_dns.json`, reload, and check that the key is gone.

#### TC-5.3 `config reload` keeps checkpoints

- **Pre-validated on 202511:** No
- **Steps:**
  1. Create `cp_a`.
  2. Run `sudo config reload -y`.
  3. List.
- **Expected:** `cp_a` is still listed. `config/main.py` has no reference to `/etc/sonic/checkpoints` outside the five commands. After a reload, `rollback cp_a -d` succeeds. On `t2` and multi-ASIC `t1`, the `-d` step is skipped (N5), and the test checks only the list and the file content.

#### TC-5.4 Reboot keeps checkpoints

- **Pre-validated on 202511:** No
- **Reboot type:** One cold reboot. In sonic-utilities, only `generic_config_updater` uses `/etc/sonic/checkpoints`, and a reboot of any type keeps the image overlay, so fast and warm reboot add no coverage. The same check can also be added to the existing reboot tests.
- **Steps:** Create `cp_a`. Reboot. List. Run `rollback cp_a -d`.
- **Expected:** `cp_a` is listed, and the dry run succeeds. The files are in the image overlay (TC-5.1), so they stay while the DUT keeps the same image. On `t2` and multi-ASIC `t1`, the `-d` step is skipped (N5).

### 6. Multi-ASIC

These test cases run on a multi-ASIC DUT. None was pre-validated, because the DUT had a single ASIC.

#### TC-6.1 Checkpoint structure

- **Pre-validated on 202511:** No
- **Steps:** Create `cp_a`. Load the file.
- **Expected:** The top-level keys are `localhost` and `asic0` to `asic<N-1>`. Each value equals `sonic-cfggen -d -n <ns> --print-data` of that namespace, and the host value equals the host CONFIG_DB. The list shows one name.

#### TC-6.2 Rollback of a change in one namespace

- **Pre-validated on 202511:** No
- **Steps:** Create `cp_a`. Apply a probe entry with the `asic0` prefix (for example `/asic0/<table>/<key>`, see `format_json_patch_for_multiasic`). The table for an ASIC namespace is chosen on the first multi-ASIC run (Q9). Run `sudo config rollback cp_a -v`.
- **Expected:**
  - The `asic0` probe entry is removed. The other ASICs and the host are written with no key.
  - The unchanged check passes for every namespace. The host scope is handled first, and then each ASIC.

#### TC-6.3 Dry run on multi-ASIC

- **Pre-validated on 202511:** No
- **Parametrize:** `command` takes `rollback` and `replace`.
- **Steps:** Apply a probe change in `asic0`. Run the command with `-d`.
- **Expected (target behavior):**
  - The output has the `** DryRun: Would apply` lines. The unchanged check passes for every namespace.
- **Current behavior (N5, by the source, and reproduced by a reviewer with the master code and a fake CONFIG_DB):**
  - The change is written, and the output has no `DryRun` line.
  - The automation marks this case `xfail` with sonic-utilities [issue #5217](https://github.com/sonic-net/sonic-utilities/issues/5217) as the reason.

#### TC-6.4 Replace with a missing scope

- **Pre-validated on 202511:** No
- **Steps:** Build a target from the running config of every namespace, and remove the `asic1` key. Run `sudo config replace <file>`.
- **Expected:** Exit code 2. The `Error:` line has `To be replace config is missing scope: {'asic1'}`. The unchanged check passes for every namespace, because the check runs before the first scope is replaced.

### 7. Logging

#### TC-7.1 Syslog lines

- **Pre-validated on 202511:** Yes
- **Steps:** Run TC-2.1, then TC-3.4.
- **Expected:**
  - Syslog has `NOTICE GenericConfigUpdater: Config Rollbacker: ...` lines for the checkpoint, rollback, and delete commands, and `Config Replacer` and `Patch Applier` lines for the replace.
  - The failure of TC-3.4 with `t_bad_field` gives `ERR sonic_yang: All Keys are not parsed in SYSLOG_SERVER`. The test does not expect a `Data Loading Failed` syslog line, because the GCU YANG check runs with `quiet=True` (see Observed Command Output).
  - The same log lines are printed on the console without `-v`. With `-v` the `Patch Sorter - Strict` lines are added.

## Requirements Traceability

The HLD has no numbered requirements. The IDs below number the bullets of HLD sections 1.1.1 and 1.1.2, and the sections for each command.

| ID | Requirement (HLD) | Test cases |
| -- | ----------------- | ---------- |
| R1 | A single command takes a checkpoint of the full current config (1.1.1, 2.2.2) | TC-1.1, TC-1.2, TC-1.9, TC-6.1 |
| R2 | Other commands list and delete checkpoints (1.1.1) | TC-1.3, TC-1.5, TC-1.6 |
| R3 | A single command rolls the config back to a checkpoint (1.1.1, 2.2.3) | TC-2.1 to TC-2.7, TC-6.2 |
| R4 | [Low priority] A single command replaces the config with a full config from the user (1.1.1, 2.2.4) | TC-3.1 to TC-3.8 |
| R5 | Rollback is with minimum disruption (1.1.1) | TC-4.1 to TC-4.4 |
| R6 | The user can preview the difference before the change (1.1.1, 1.1.2 dry-run) | TC-2.4, TC-3.2, TC-6.3 |
| R7 | On error the system reports the error and takes no action (1.1.1, 2.2.x fail-safe, 5) | TC-1.6, TC-1.7, TC-2.5, TC-2.6, TC-3.4 to TC-3.6, TC-6.4 |
| R8 | The result is verified against the target (2.2.3 stage 5, 2.2.4 stage 6) | TC-2.1, TC-3.1 |
| R9 | The target config is validated with YANG (2.2.4 stage 2) | TC-3.4, TC-3.7 |
| R10 | The current config is validated with YANG at checkpoint (2.2.2 stage 2) | TC-1.9 (N2) |
| R11 | Only one session changes the config at a time (1.1.1) | None (N4) |
| R12 | Only root runs the commands. Non-root may use dry run (1.1.2) | TC-1.8 (N1) |
| R13 | Each command has `dry-run` and `verbose` (1.1.2) | TC-2.4, TC-3.2, TC-7.1 (N1) |
| R14 | Operations are logged to the journal and syslog (2.2.x Logging, 6) | TC-7.1 |
| R15 | Checkpoint and rollback cover all ASICs and the host (3.2.3.5) | TC-6.1 to TC-6.4 |
| R16 | A checkpoint is saved at a dedicated location on the box (2.2.2 stage 3) | TC-5.1, TC-5.3, TC-5.4 |

## Topology Applicability Matrix

| Test case | t0 / dualtor | t1 / t1-lag | t2 (chassis) | Multi-ASIC t1 | KVM (`vs`) |
| --------- | ------------ | ----------- | ------------ | ------------- | ---------- |
| TC-1.1 to TC-1.9 | Y | Y | Y | Y | Y |
| TC-2.1 to TC-2.7 | Y | Y | Y | Y | Y |
| TC-3.1 to TC-3.7 | Y | Y | Y | Y | Y |
| TC-3.8 | N | N | N | N | Y |
| TC-4.1, TC-4.2 | Y | Y | Y | Y | Y |
| TC-4.3 | Y | Y | Y | Y | Y |
| TC-4.4 | Y | Y | N | N | N |
| TC-5.1, TC-5.2 | Y | Y | Y | Y | Y |
| TC-5.3 | Y | Y | Y | Y | Y |
| TC-5.4 | Y | Y | Y | Y | Y |
| TC-6.1 to TC-6.4 | N | N | Y | Y | N |
| TC-7.1 | Y | Y | Y | Y | Y |

TC-4.3 uses the tables of the existing per-table modules, so a case is skipped when its table is not present on the topology (for example `DHCP_RELAY` on `t1`). On `t2` and multi-ASIC `t1`, `-d` writes the change (N5). So TC-2.4, TC-3.2, TC-3.5, TC-3.7, and the `-d` steps of TC-5.3 and TC-5.4 are skipped there until N5 is fixed, and only TC-6.3 runs a multi-ASIC dry run, with `xfail`. On `t2` and multi-ASIC `t1`, each `replace` target of TC-3.1, TC-3.3, TC-3.4, and of the `replace` steps of TC-4.1, TC-4.2, TC-5.2, and TC-7.1 has every scope, and only its `localhost` part is edited (see [Target files for replace](#target-files-for-replace)). On a chassis, the tests run on a frontend DUT. A supervisor card has no CONFIG_DB for the front panel, and it is out of scope (Q9). On the 202511 DUT (4 BGP neighbors), groups 1 to 3, TC-4.1, TC-4.2, TC-5.1, and TC-7.1 were run.

## Automation Notes

- **Location:** A new module, `tests/generic_config_updater/test_checkpoint_rollback_replace.py`. The directory conftest gives these fixtures and behaviors without change: `selected_dut_hostname`, the `check_image_version` skip for releases up to 202111, and an autouse `ignore_expected_loganalyzer_exceptions` that already ignores `.*ERR sonic_yang.*`. `pytestmark = pytest.mark.topology('any')`.
- **Helpers:** Use `tests/common/gu_utils.py` (`create_checkpoint`, `delete_checkpoint`, `list_checkpoints`, `rollback`, `rollback_or_reload`, `apply_patch`, `generate_tmpfile`, `delete_tmpfile`, `expect_op_success`, `expect_op_failure`, `format_json_patch_for_multiasic`). Sixty modules import it, 44 of them in this directory. Do not add a fourth copy. The helpers `create_checkpoint` and `delete_checkpoint` assert on the output of the same commands, so a test of a failed command calls `duthost.shell(..., module_ignore_errors=True)` directly. See Q10.
- **Fixtures:**
  - `gcu_orig` (function scope): saves the running config as JSON (`sonic-cfggen -d --print-data`, per namespace on multi-ASIC), creates the checkpoint `gcu_cprr_orig`, and yields. In the `finally` block it restores with `rollback_or_reload`, as the existing GCU modules do, and then runs the unchanged check against the saved JSON. A failed rollback falls back to `config_reload` and fails the test. The restore never hides a failure of the command under test. The checkpoint `gcu_cprr_orig` is separate from the checkpoints that a test creates. Because it exists during each test case, list checks compare the names that a step adds or deletes, not the whole list (TC-1.3, TC-1.5). The fixture deletes `gcu_cprr_orig` at the end.
  - `keyspace_monitor`: starts `redis-cli ... psubscribe '__keyspace@4__:*'` on the DUT in the background with a `timeout`, and returns the set of events when stopped. On multi-ASIC it runs once per namespace, in the `database<N>` container. This was done on the single-ASIC DUT only.
  - `bgp_baseline`: the BGP and container baseline of TC-4.2. It compares `peerUptimeEstablishedEpoch` with a 2 s tolerance.
  - Backup of the saved config for TC-5.2, which runs `config save -y`: the test copies `config_db.json` (and the `config_db<N>.json` files on multi-ASIC) on `duthosts[selected_dut_hostname]` and restores them in a `finally` block. It does not use the fixtures of `tests/common/fixtures/duthost_utils.py`. `backup_and_restore_config_db` (L68-72) takes `rand_one_dut_hostname`, which on `t2` can be another card than `selected_dut_hostname`, and backs up only `config_db.json`. `backup_and_restore_config_db_on_duts` (L58-64) is module-scoped and also backs up only `config_db.json`.
- **Names and cleanup:** Use the prefix `gcu_cprr_`. Remove only the checkpoints that the test created, in `finally` blocks. A test that writes an invalid entry directly (TC-1.9) removes it in `finally`, because one invalid entry makes every later `apply-patch` fail. The first checkpoint creates `/etc/sonic/checkpoints`, and `delete-checkpoint` never removes it. The module does not depend on whether the directory exists, and must not remove it or checkpoints of other users.
- **Compare as JSON:** The unchanged and restored checks compare parsed JSON. Never compare checkpoint file hashes, and never rely on the list order.
- **Timeouts:** Observed times are 1.5 to 7 s. Use the `get_gcu_timeout` helper in `gu_utils.py` that `apply_patch` uses. Each patch change adds a one second sleep.
- **Loganalyzer:** On images with `quiet=True` in the GCU YANG check, only the `bogus` cases (TC-1.9, TC-3.4 with `t_bad_field`) log `ERR sonic_yang`. Older images also log `Data Loading Failed` for TC-2.5 and TC-3.4. The conftest ignores both. TC-4.3 checks for the `service invoked: ... failed` ERR line itself. TC-7.1 reads syslog with the `GenericConfigUpdater` tag.
- **Order:** TC-1.9 and all other cases that write CONFIG_DB directly run last. The reload and reboot cases (TC-5.2 to TC-5.4) run in a separate test function in the same module, so that a failed reload does not affect the earlier cases.
- **`xfail` and skip marks:** N2 (TC-1.9), N5 (TC-6.3, sonic-utilities [issue #5217](https://github.com/sonic-net/sonic-utilities/issues/5217)), and N7 (TC-3.7, sonic-buildimage [issue #31279](https://github.com/sonic-net/sonic-buildimage/issues/31279)) use `conditional_mark` with an image check, so that the marks can be removed when the code changes. The N5 skips of the `-d` steps on multi-ASIC use `conditional_mark` with `is_multi_asic`.
- **KVM:** The cases run on `vs`. TC-4.4 is skipped.
- **Pre-validation:** The cases marked `Yes` above were run by hand on a Broadcom-based, single-ASIC DUT with a 202511 image, 4 IPv4 and 4 IPv6 BGP sessions, and `yang_config_validation` disabled. The DUT was a shared CI box and the run was made while no test was active. The only changes were the probe entries of this plan, the checkpoints that the plan creates (and the directory that the first one created), and the `/tmp` scripts that the run used. At the end all checkpoints, the directory, and the scripts were deleted. The sorted running config and the FRR running config were byte-identical before and after (md5 compared), so were `/etc/resolv.conf` and the container start times, and `/etc/sonic/config_db.json` was never changed. `config save`, `config reload`, reboot, and anything that restarts a service were not run. The cases marked `Partly` and `No` were not run. The multi-ASIC, data plane, persistence, and `config save` cases need a testbed.

## Open Questions for Reviewers

- **Q1 Checkpoint validation and overwrite (N2, N3):** The HLD says `checkpoint` validates the config. The code does not, and it overwrites an existing name without a message. Should the plan assert the HLD behavior with `xfail` (as written for TC-1.9), or only the current behavior? Is an overwrite warning wanted?
- **Q2 Dry run and non-root (N1):** The HLD gives `--dry-run` to every command and allows a non-root user to use it. `checkpoint`, `delete-checkpoint`, and `list-checkpoints` have no `-d`, and every `config` command needs root. Is this a documentation fix in the HLD, or a CLI change?
- **Q3 Log commands:** The HLD has `show apply-patch log`, `show rollback log`, and `show replace log`. They do not exist. Is the syslog the intended interface? The plan tests only the syslog (TC-7.1).
- **Q9 Chassis and ASIC probe table:** Which table is safe for a probe entry in an ASIC namespace? `DNS_NAMESERVER` and `SYSLOG_SERVER` are host services. Should the plan test the supervisor card, which has its own CONFIG_DB, or only the linecards?
- **Q10 Helper consolidation:** `gu_utils.py`, `gcu_utils.py`, and `checkpoint.py` in `tests/common` have the same helpers. Only `checkpoint.py` has `-t`, and nothing imports it. Should one module remain? This plan uses `gu_utils.py`.

### Closed Questions

These questions were answered in the review of revision 0.1. The answers are in the plan.

- **Q4 Multi-ASIC dry run (N5):** Confirmed with the master code. Every `-d` step of `replace` and `rollback` writes on a multi-ASIC DUT. TC-6.3 is `xfail`, the other `-d` steps are skipped on multi-ASIC, and the gap is sonic-utilities [issue #5217](https://github.com/sonic-net/sonic-utilities/issues/5217).
- **Q5 Concurrency (N4):** No test until a lock exists. Without a lock the end state is not defined (N4).
- **Q6 Checkpoints and image upgrade:** No. `config-setup` migrates only `copy_list` and the `config_db` files, so the new image has no checkpoint (TC-5.1).
- **Q7 Checkpoint names (N6):** Yes, names with `/`, `..`, or a leading `/` should be rejected with a clear message. This is a sonic-utilities change. TC-1.7 adds these names when the check exists.
- **Q8 SONICYANG target (N7):** The round trip is not lossless, because of sonic-buildimage [issue #31279](https://github.com/sonic-net/sonic-buildimage/issues/31279). TC-3.7 builds the target with `ConfigWrapper.convert_config_db_to_sonic_yang()` and is `xfail` until the fix.
- **Q11 Placement of reboot cases:** One cold reboot in this module is enough (TC-5.4). A check in the existing reboot tests also works.

## References

- [SONiC Generic Config Update and Rollback HLD](https://github.com/sonic-net/SONiC/blob/master/doc/config-generic-update-rollback/SONiC_Generic_Config_Update_and_Rollback_Design.md)
- [sonic-utilities config/main.py](https://github.com/sonic-net/sonic-utilities/blob/3ddfcaf554709f60f6d0420199b919ab1dc7a3c4/config/main.py)
- [sonic-utilities generic_config_updater/generic_updater.py](https://github.com/sonic-net/sonic-utilities/blob/3ddfcaf554709f60f6d0420199b919ab1dc7a3c4/generic_config_updater/generic_updater.py)
- [sonic-utilities generic_config_updater/change_applier.py](https://github.com/sonic-net/sonic-utilities/blob/3ddfcaf554709f60f6d0420199b919ab1dc7a3c4/generic_config_updater/change_applier.py)
- [sonic-utilities generic_config_updater/gcu_services_validator.conf.json](https://github.com/sonic-net/sonic-utilities/blob/3ddfcaf554709f60f6d0420199b919ab1dc7a3c4/generic_config_updater/gcu_services_validator.conf.json)
- [sonic-mgmt tests/generic_config_updater](https://github.com/sonic-net/sonic-mgmt/tree/master/tests/generic_config_updater)
- [sonic-mgmt tests/common/gu_utils.py](https://github.com/sonic-net/sonic-mgmt/blob/master/tests/common/gu_utils.py)
- [sonic-mgmt PR #16904: Adding Config Replace Test Cases (closed)](https://github.com/sonic-net/sonic-mgmt/pull/16904)
- [sonic-mgmt PR #28951: Verify relay readiness after final checkpoint rollback](https://github.com/sonic-net/sonic-mgmt/pull/28951)
- [sonic-mgmt PR #28966: Wait for CACL tables after rollback](https://github.com/sonic-net/sonic-mgmt/pull/28966)
- [sonic-mgmt PR #29826: Retry transient YANG validation](https://github.com/sonic-net/sonic-mgmt/pull/29826)
- [sonic-utilities generic_config_updater/gu_common.py (master 02bbb60e)](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/gu_common.py)
- [sonic-utilities generic_config_updater/services_validator.py (master 02bbb60e)](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/services_validator.py)
- [sonic-utilities PR #4482: GCU: silence transient YANG leafref ERR during patch-sort search](https://github.com/sonic-net/sonic-utilities/pull/4482), and the 202511 change [PR #4484](https://github.com/sonic-net/sonic-utilities/pull/4484)
- [sonic-buildimage src/sonic-yang-mgmt/sonic_yang_ext.py (master 8b98c10c)](https://github.com/sonic-net/sonic-buildimage/blob/8b98c10c95d38ccf88222cb7d54717b18863d2a5/src/sonic-yang-mgmt/sonic_yang_ext.py)
- [sonic-buildimage files/image_config/config-setup/config-setup (master 8b98c10c)](https://github.com/sonic-net/sonic-buildimage/blob/8b98c10c95d38ccf88222cb7d54717b18863d2a5/files/image_config/config-setup/config-setup)
- [sonic-buildimage files/image_config/platform/rc.local (master 8b98c10c)](https://github.com/sonic-net/sonic-buildimage/blob/8b98c10c95d38ccf88222cb7d54717b18863d2a5/files/image_config/platform/rc.local)
- [sonic-buildimage files/build_templates/init_cfg.json.j2 (master 8b98c10c)](https://github.com/sonic-net/sonic-buildimage/blob/8b98c10c95d38ccf88222cb7d54717b18863d2a5/files/build_templates/init_cfg.json.j2)
- [sonic-buildimage PR #26584: Port sonic-yang-mgmt from libyang1 to libyang3 Python bindings](https://github.com/sonic-net/sonic-buildimage/pull/26584)
- [sonic-buildimage issue #31279: XlateYangToConfigDB turns boolean string "false" into "true"](https://github.com/sonic-net/sonic-buildimage/issues/31279), and the fix [PR #31355](https://github.com/sonic-net/sonic-buildimage/pull/31355)
- [sonic-utilities issue #5217: config replace -d and config rollback -d write to CONFIG_DB on multi-ASIC devices](https://github.com/sonic-net/sonic-utilities/issues/5217)
- [libyang v3.12.2 src/ly_common.h](https://github.com/CESNET/libyang/blob/v3.12.2/src/ly_common.h) and [src/plugins_types/union.c](https://github.com/CESNET/libyang/blob/v3.12.2/src/plugins_types/union.c), the version that SONiC builds: [sonic-buildimage rules/libyang3.mk (master 8b98c10c)](https://github.com/sonic-net/sonic-buildimage/blob/8b98c10c95d38ccf88222cb7d54717b18863d2a5/rules/libyang3.mk)
- [sonic-mgmt tests/common/fixtures/duthost_utils.py (master 41f26cdb)](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/common/fixtures/duthost_utils.py)
- RFC 6902 (JSON Patch)
