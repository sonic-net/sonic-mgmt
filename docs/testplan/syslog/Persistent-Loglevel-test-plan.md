# Persistent Per-Component Log Level (CONFIG_DB LOGGER Table) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/17/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review comments     |
| 0.3 | 12/21/2026 | Khozema Miyaji | Address review comments: TC-8.7 step 3 runs `config reload -y -f` with the file name, and the backup covers all files on multi-ASIC; TC-7.2 `flag_xcvrd` expects the PID in the `pmon#xcvrd[<pid>]` tag; full link for [sonic-net/sonic-utilities#4521](https://github.com/sonic-net/sonic-utilities/pull/4521) in TC-8.7 |
| 0.4 | 12/30/2026 | Khozema Miyaji | Address review comments: TC-8.7 gives the multi-ASIC result of step 3 (master stops at the file of the damaged namespace; 202511 validates no `config_db<N>.json`, so the reload runs) |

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
| Component | A process, or a SAI API, that registers a log level. It is the key of a `LOGGER` row, for example `orchagent`, `vlanmgrd`, or `SAI_API_BUFFER` |
| `LOGGER` table | CONFIG_DB table `LOGGER\|<component>` with the fields `LOGLEVEL` and `LOGOUTPUT`. It replaces the old LOGLEVEL DB (database 3) |
| `swssloglevel` | CLI that writes the `LOGGER` table. On the host it is a wrapper script that runs the binary in the `swss` container (`swss<N>` on multi-ASIC) |
| swss logger | `swss::Logger` in sonic-swss-common. Every C++ component has one. A listener thread (`settingThread`) applies changes of its row without a restart |
| SysLogger | The Python logger in `sonic-py-common`. It writes its own `LOGGER` row and applies a changed level only when the daemon calls `update_log_level()` |
| `require_manual_refresh` | Optional boolean field of a `LOGGER` row. `true` means that a level change needs a SIGHUP to take effect. See [TC-7.1](#tc-71-which-rows-carry-require_manual_refresh) |
| SAI row | A `LOGGER` row whose key starts with `SAI_API_`. It uses the SAI levels `SAI_LOG_LEVEL_*` |
| Default level | `NOTICE` for swss and SysLogger components, `SAI_LOG_LEVEL_NOTICE` for SAI rows |
| GCU | Generic Config Updater (`config apply-patch`), which validates the whole resulting CONFIG_DB against the SONiC YANG models |
| Scratch row | A `LOGGER` row that the test creates for a component that does not exist, for example `ll_test_comp`. It has no process, so it has no effect on the DUT |

## Introduction

### Objective

Operators raise the log level of a component to debug a problem. Before the feature, the level was stored in the LOGLEVEL DB and, according to the HLD, was lost on reboot. The feature stores the level in the CONFIG_DB `LOGGER` table, so `config save` makes it persistent, YANG validates it, and GCU can change it.

This test plan validates that the per-component log level:

1. is registered for every component, with the documented defaults, and is listed by `swssloglevel -p`;
2. is changed with `swssloglevel` (one component, all components, SAI components, defaults) and takes effect in the running process without a restart;
3. is rejected when the CLI input is invalid, and does not break the process when an invalid value is written directly to CONFIG_DB;
4. is validated by the YANG model through GCU, and through `config reload` of a saved file;
5. persists across `config save` with `config reload`, container restart, and cold, fast, and warm reboot. Without `config save`, it is lost on `config reload` and cold reboot, and kept on fast and warm reboot, because both restore CONFIG_DB from the Redis dump;
6. is migrated from the LOGLEVEL DB by `db_migrator` on a warm upgrade;
7. is handled per ASIC namespace on multi-ASIC platforms;
8. can be changed by tests without leaving a debug level (and the log flood that comes with it) on a shared DUT.

## Feature Overview

### Configuration schema

The `sonic-logger` YANG model defines the table:

```text
LOGGER|<component>
    "LOGLEVEL"               : swss level | SAI level      ; mandatory
    "LOGOUTPUT"              : "SYSLOG" | "STDOUT" | "STDERR"   ; default SYSLOG
    "require_manual_refresh" : "true" | "false" (also "True", "False")   ; optional
```

- swss levels: `EMERG`, `ALERT`, `CRIT`, `ERROR`, `WARN`, `NOTICE`, `INFO`, `DEBUG`.
- SAI levels: `SAI_LOG_LEVEL_CRITICAL`, `_ERROR`, `_WARN`, `_NOTICE`, `_INFO`, `_DEBUG`.
- `LOGLEVEL` is a union of both enumerations. The model does not tie a SAI level to a `SAI_API_*` key (see N4).
- `require_manual_refresh` is present in the 202511 and master models. The HLD does not have it.

Examples from the DUT (see [Current Implementation Notes](#current-implementation-notes)):

```text
LOGGER|vlanmgrd                {'LOGLEVEL': 'NOTICE', 'LOGOUTPUT': 'SYSLOG'}
LOGGER|SAI_API_DASH_ACL        {'LOGLEVEL': 'SAI_LOG_LEVEL_NOTICE', 'LOGOUTPUT': 'SYSLOG'}
LOGGER|xcvrd                   {'LOGLEVEL': 'NOTICE', 'require_manual_refresh': 'true'}
```

### Data path

```text
swssloglevel -l <level> -c <component>         config apply-patch / sonic-db-cli HSET
        |                                                |
        +----------------------> CONFIG_DB LOGGER|<component> <----------+
                                          |  (config save writes it to config_db.json)
                                          v
              swss::Logger::settingThread in the component process
              (SubscriberStateTable on LOGGER, 1000 ms select)
                                          |
                  LOGLEVEL changed        |        LOGOUTPUT changed
                          v               |               v
              swssPrioNotify: m_minPrio   |   swssOutputNotify: m_output
                                          v
              Logger::write(): drop if prio > m_minPrio,
              else syslog, stdout, or stderr
```

Behaviors from the source that the test cases depend on. File names are in sonic-swss-common unless stated, as of master commit `67cb26e`. The rows added in revision 0.2 were checked at the master commits sonic-swss-common `06fcf67` (the `common/logger.cpp` lines are the same as at `67cb26e`), sonic-swss `1b47784`, sonic-utilities `02bbb60`, sonic-buildimage `8b98c10`, sonic-sairedis `4e4db1f`, sonic-platform-daemons `01c973a`, and sonic-mgmt `41f26cd`. Every behavior that was run on the DUT matched this source.

| Behavior | Source |
| -------- | ------ |
| The table name is `LOGGER`. The field names are `LOGLEVEL` and `LOGOUTPUT`. | `common/schema.h` L405, `common/logger.h` L28-29 |
| On registration, the component reads its row. If `LOGLEVEL` or `LOGOUTPUT` is missing, it uses the default (`NOTICE`, `SYSLOG`) and writes both fields to CONFIG_DB. A stored value is kept and applied. | `Logger::linkToDbWithOutput`, `common/logger.cpp` L118-179 (CONFIG_DB read L131-148, defaults L138-158, apply L174-178) |
| If Redis denies the write, the component logs `Redis denied permission to save logger defaults. Using local settings.` once and uses the defaults locally. | `common/logger.cpp` L160-170 |
| The listener thread selects on the `LOGGER` table with a 1000 ms timeout. At DEBUG it logs `<function> select timeout` for every timeout, so every component at DEBUG logs at least one line per second. | `Logger::settingThread`, `common/logger.cpp` L215-285 (timeout L231, L241) |
| The listener applies only `SET` operations for registered keys. A `DEL` is ignored. A field is applied only when its value differs from the last applied value. | `common/logger.cpp` L261, L273, L278 |
| An unknown `LOGLEVEL` is logged as `Invalid loglevel. Setting to NOTICE. <value>` at ERROR level, and the level becomes `NOTICE`. An unknown `LOGOUTPUT` is logged as `Invalid logoutput. Setting to SYSLOG. <value>`, and the output becomes `SYSLOG`. | `Logger::swssPrioNotify` L79-94 (L86), `Logger::swssOutputNotify` L102-114 (L109) |
| A valid level change first logs `Changing logger minPrio to <level>` at DEBUG, and then applies the level. So the last line of a component that goes from DEBUG to another level is this DEBUG line. | `common/logger.cpp` L89-93 |
| `Logger::write` drops a message when its priority is lower than `m_minPrio`. With `SYSLOG` it calls `vsyslog`. With `STDOUT` or `STDERR` it prints the priority name (right-aligned, width 6) and the message to the process stdout or stderr. | `common/logger.cpp` L287-321 (L289, L298-316) |
| With `STDOUT`, `Logger::write` calls `vprintf()` without `fflush()`. Under `supervisord`, stdout is a pipe, so glibc keeps it in a 4 KB buffer, and the lines leave the process only in 4 KB blocks. stderr has no buffer, so each `STDERR` line leaves at once. | `common/logger.cpp` L310-316 |
| `supervisord` forwards the output of a program with `stdout_syslog=true` or `stderr_syslog=true` to syslog with `syslog.syslog()`, so at INFO, with the tag of `supervisord`, and with the program name first. On the DUT this gives `INFO swss#supervisord: vlanmgrd  DEBUG:> select: enter`. | supervisor 4.2.5 `supervisor/dispatchers.py` L123-141, `supervisor/loggers.py` L364-366 |
| `swssloglevel` options are `-h -l -c -a -s -p -d`. `-s` adds the prefix `SAI_API_` to the component. | `common/loglevel.cpp` L92-125 (getopt string `c:l:sapdh` L99) |
| Validation order when neither `-p` nor `-d` is used: SAI level with `-s`, swss level without `-s`, then `-a` with `-c`. Errors print the message and the usage on stdout and exit with 1. | `common/loglevel.cpp` L129-148, `usage()` L15-40 |
| `-p` prints every row, sorted by key, as the key padded to 30 characters and the level. A row without `LOGLEVEL` prints `Unknown log level` on stderr and makes the exit code 1. | `common/loglevel.cpp` L155-178 (sort L159, message L165) |
| `-d` sets `LOGLEVEL` of every row: `NOTICE` for keys without `SAI_API_`, `SAI_LOG_LEVEL_NOTICE` for keys with it. It ignores `-c`, `-l`, `-s`, and `-a`. It does not change `LOGOUTPUT`, and does not create or delete rows. | `common/loglevel.cpp` L180-187, `common/loglevel.h` L4-5 |
| `-a` sets `LOGLEVEL` of every key without `SAI_API_`, or with `-s` of every key with it. | `common/loglevel.cpp` L189-201 |
| Without `-a`, the component must exist as a row, or the CLI exits with `Component not present in DB`. | `common/loglevel.cpp` L204-209 |
| The host command `swssloglevel` runs `docker exec swss<N> swssloglevel "$@"`. On multi-ASIC platforms it needs `-n <asic>` and exits with 1 and a usage message without it. | sonic-buildimage `dockers/docker-orchagent/base_image_files/swssloglevel` |
| `config syslog level -i <component> -l <level>` writes `LOGLEVEL` (levels `DEBUG INFO NOTICE WARN ERROR`). It sends a SIGHUP only when the row has `require_manual_refresh` and `--container`, `--program`, or `--pid` is given. With `--container` and `--program`, it runs `docker exec -i <container> supervisorctl signal HUP <program>`. | sonic-utilities `config/syslog.py` L654-705 (L698) |
| Of the SysLogger daemons, only `xcvrd` refreshes on SIGHUP: it logs `Caught SIGHUP...` at NOTICE and calls `update_log_level()` for all its loggers and threads. Other `DaemonBase` daemons log `DaemonBase: Caught SIGHUP - ignoring...` at INFO. | sonic-platform-daemons `sonic-xcvrd/xcvrd/xcvrd.py` L929, L942-957, sonic-buildimage `src/sonic-py-common/sonic_py_common/daemon_base.py` L97-99 |
| `syncd` applies a `SAI_API_*` level with `sai_log_set()`. On success it logs `Setting SAI loglevel <level> on <api>` at NOTICE. On failure it logs only at INFO. A level that is not a SAI level (for example `DEBUG`) cannot be parsed: `syncd` logs `Failed to set loglevel to <level> on <api>: <error>` at ERROR and keeps the old level. The VS SAI (KVM) always returns success. | sonic-sairedis `syncd/Syncd.cpp` L6597-6629, `vslib/VirtualSwitchSaiInterface.cpp` L1343-1350 |
| The SysLogger, when created with `enable_runtime_config`, writes `LOGLEVEL` and `require_manual_refresh=true` if its row has no `LOGLEVEL`, and reads the level when `update_log_level()` is called. | sonic-buildimage `src/sonic-py-common/sonic_py_common/syslogger.py` L9, L43-67 |
| On a warm upgrade, `db_migrator` version 3_0_5 copies `LOGLEVEL` and `LOGOUTPUT` of every LOGLEVEL DB key (`<c>:<c>`) to `LOGGER\|<c>` and deletes every LOGLEVEL DB key. | sonic-utilities `scripts/db_migrator.py` L1197-1227 |
| `fast-reboot` saves all Redis databases to `/host/warmboot/dump.rdb`. It flushes only `ASIC_DB`, `COUNTERS_DB`, `FLEX_COUNTER_DB`, and `RESTAPI_DB`, and deletes most STATE_DB keys. CONFIG_DB stays. | sonic-utilities `scripts/fast-reboot` L536-584, L1385 |
| When `BOOT_TYPE` is `warm` or `fast` and the dump exists, the `database` service loads the dump and does not load `config_db.json`. So the `LOGGER` table of a fast or warm boot is the table before the reboot, saved or not. | sonic-buildimage `files/build_templates/docker_image_ctl.j2` L145-148, L356-367 (202511: L126, L302) |
| `config reload` with a file name validates that file against YANG before it stops any service, also with `-f`. Without a file name, it validates the saved `config_db.json` only without `-f`, and only on master. An invalid file stops the command with `<file> fails YANG validation! Error: <error>`. Without `-f`, the command first exits with 1 and `SwSS container is not ready` when `swss` has been active for less than 120 seconds. On a multi-ASIC DUT, master validates each given file on its own; `202511` validates a file only through its namespace keys (`localhost`, `asic<N>`), which a separate `config_db<N>.json` does not have, so it validates no file (TC-8.7). | sonic-utilities `config/main.py` L1923-1953, L2413-2462 (services stop at L2485), L1364-1379, L2372-2379; `202511` branch `61e324d` L1622-1627, L2087-2093 |
| When it is not a warm start, `vlanmgrd` deletes and creates the kernel `Bridge` at start. The kernel then deletes every `Vlan<id>` interface on `Bridge`, with its IP addresses. `vlanmgrd` adds the VLANs again, but only `intfmgrd` adds the IP addresses, when it reads the interface tables at its own start. So a restart of `vlanmgrd` alone leaves the VLAN interfaces without IP addresses. | sonic-swss `cfgmgr/vlanmgr.cpp` L41, L92-107, L123-135, `cfgmgr/intfmgrd.cpp` L31-39 |

## Existing Coverage and Gap Analysis

| Artifact | What it covers | Coverage of the feature |
| -------- | -------------- | ----------------------- |
| sonic-swss-common `tests/logger_ut.cpp` | `LOGGER.loglevel` and `LOGGER.CustomLogObserver`: a component registers its row with `NOTICE`, and an HSET to `DEBUG` shows in the row | Unit level, no `swssloglevel` options, no persistence |
| sonic-swss-common `tests/loglevel_ut.cpp` | `LOGLEVEL.loglevel`: `swssloglevel -d` returns three rows (one SAI) to the defaults | Only `-d` |
| sonic-swss-common `tests/test_logger.py` | `setMinPrio` and `getMinPrio` in the Python binding | None for the table |
| sonic-buildimage `src/sonic-yang-models/tests/yang_model_tests/tests/logger.json` | `LOGGER_CORRECT_LOGLEVEL_AND_LOGOUTPUT`, `LOGGER_WRONG_LOGLEVEL`, `LOGGER_WRONG_LOGOUTPUT`, `LOGGER_MANDATORY_LOGLEVEL` | YANG only, not through GCU |
| sonic-mgmt `tests/ecmp/test_ecmp_group_members_increment.py` (L25, L66-76, L205-300) | Raises `LOGGER\|SAI_API_NEXT_HOP_GROUP` to `SAI_LOG_LEVEL_DEBUG` with HSET and puts the old level back | Helper only |
| sonic-mgmt `tests/redfish/test_redfish_audit_log.py` (L78-79, L221-243) | Sets `LOGGER\|sonic-dbus-bridge` `LOGLEVEL` and restores the saved row | Helper only |
| sonic-mgmt `tests/pfcwd/test_pfcwd_timer_accuracy.py` (L68-74) | `swssloglevel -l INFO -c syncd`, with `-n <asic>` on multi-ASIC | Helper only, no restore |
| sonic-mgmt `tests/fdb/test_fdb_mac_move.py` (L604-623, L777, L1011) | Sets the orchagent level with `sonic-db-cli LOGLEVEL_DB HSET "orchagent" "LOGLEVEL"` | Uses the old LOGLEVEL DB, which the logger no longer reads (see N8) |
| sonic-mgmt `tests/conftest.py` (L3651-3662) | Ignores `LOGGER\|linkmgrd` in the dual-ToR configuration check | Helper only |
| sonic-mgmt [#28398](https://github.com/sonic-net/sonic-mgmt/pull/28398) (merged) | The configuration check waits for `LOGGER` rows with `require_manual_refresh=true` to come back after a disruptive test | Helper only |
| sonic-mgmt [#29411](https://github.com/sonic-net/sonic-mgmt/pull/29411) (open) | A helper `tests/common/helpers/logger_row.py` that restores a row the way the test found it, used by the ECMP test and `bgp_gr_helper.yml` | Helper cleanup only. This plan reuses it (see [Automation Notes](#automation-notes)) |
| sonic-mgmt `spytest/apis/system/logging.py` (L103), `threshold.py`, `ansible/roles/test/tasks/bgp_gr_helper.yml` | `swssloglevel -l <level> -a`, `-c thresholdmgr`, `-c orchagent` | Helper only |
| `docs/testplan/` | No test plan for the `LOGGER` table. `docs/testplan/syslog/` has plans for the syslog protocol filter and source IP | None |

A search of sonic-mgmt pull requests (open, and merged in the last 12 months) for `swssloglevel`, `LOGGER`, `loglevel`, and `sonic-logger` found only the helper uses above. No pull request tests the feature itself. So this plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No test of the default `LOGGER` rows of the registered components. |
| G2 | No test that a level change takes effect in the running process without a restart, and that restoring it stops the debug output. |
| G3 | No test of the `swssloglevel` options `-p`, `-a`, `-s`, and `-d`, or of its error messages. |
| G4 | No test of invalid values written directly to CONFIG_DB. |
| G5 | No test of YANG validation of the `LOGGER` table through GCU. |
| G6 | No test of persistence: `config save` and reload, restarts, cold, fast, and warm reboot. |
| G7 | No test of the `db_migrator` step from the LOGLEVEL DB, or of multi-ASIC namespaces. |
| G8 | No shared way for tests to raise a log level and restore every row (see [Automation Notes](#automation-notes)). |

## Scope

### In scope

- The CONFIG_DB `LOGGER` table, its three fields, and the components that register in it (swss, syncd, SAI API, and SysLogger components).
- `swssloglevel` (`-p`, `-l`, `-c`, `-a`, `-s`, `-d`, `-h`) and its host wrapper.
- Changes with `swssloglevel`, `config apply-patch`, `config syslog level`, and direct CONFIG_DB writes.
- Live effect in the process, through the syslog output of the component.
- `LOGOUTPUT` values `SYSLOG`, `STDOUT`, and `STDERR`.
- Persistence: `config save`, `config reload`, container restart, cold, fast, and warm reboot.
- The `db_migrator` step from the LOGLEVEL DB.
- Multi-ASIC namespaces.

### Out of scope

- The content of the log messages that components write at each level.
- The effect of a SAI log level inside the vendor SAI and SDK, which is vendor specific. TC-2.4 checks only the `syncd` line that reports the change.
- Syslog forwarding, rate limiting, and the syslog server configuration. `docs/testplan/syslog/` covers the syslog protocol filter and source IP.
- FRR log levels (`bgpd`, `zebra`) and `show logging` filters.
- Removal of the LOGLEVEL DB from `schema.h` (HLD phase 2).
- Downgrade scenarios of HLD section 7, which are manual (Q9).
- The behavior of the open pull requests that stop daemons from writing default rows. The affected test cases describe both variants (N7).

## Current Implementation Notes

N2 and N3 were seen on a Broadcom-based single-ASIC DUT running a 202511 image (`SONiC.202511I20261217004920`). The GCU part of N4, the rows in N6, and the empty LOGLEVEL DB in N8 were seen there too. N1, N5, the CLI part of N4, the `-a` part of N6, and N9 come from the master source and were not run. N7 comes from the open pull requests. The notes affect how the test cases are written.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | `swssloglevel -d` ignores every other option. `swssloglevel -d -c orchagent` resets every row, not only orchagent. The help text says "return all components to default loglevel", but the combination is not rejected. A test that needs to restore one component cannot use `-d`. | TC-2.6 | None. See Q2 |
| N2 | `-p` prints the key padded to 30 characters. A key of 30 or more characters has no space before the level. On the DUT: `SAI_API_DASH_OUTBOUND_CA_TO_PASAI_LOG_LEVEL_NOTICE`. A parser must not split on white space only. | TC-1.2 | None |
| N3 | CONFIG_DB accepts any string in `LOGLEVEL` and `LOGOUTPUT`. `-p` prints the stored string, not the level in use. The process falls back to `NOTICE` and `SYSLOG` and logs an ERROR line. | TC-4.1, TC-4.2 | None |
| N4 | Nothing ties a level type to a component type. `config apply-patch` accepts `SAI_API_DASH_ACL` with `LOGLEVEL` `DEBUG` and `vlanmgrd` with `SAI_LOG_LEVEL_DEBUG` (YANG union). `swssloglevel -c SAI_API_<X> -l DEBUG`, which names the row in full and omits `-s`, passes the CLI check (the component exists, and the swss level is valid). `syncd` cannot apply `DEBUG` to a SAI API: it logs `Failed to set loglevel to DEBUG on SAI_API_<X>: ...` at ERROR and keeps the old level. | TC-6.3 | None. This is a reason to reject the mix in YANG |
| N5 | A running component ignores the deletion of its row. It keeps its level, and `swssloglevel -c <component>` then fails with `Component not present in DB`. The row comes back when the process starts again. | TC-4.3, TC-8.4 | See Q4 |
| N6 | Rows of the SysLogger components (`xcvrd`, `CmisManagerTask`, `DomInfoUpdateTask`, `SfpStateUpdateTask` on the DUT) have `require_manual_refresh=true` and no `LOGOUTPUT`. `swssloglevel -a` and `-d` change their `LOGLEVEL`, because their keys have no `SAI_API_`. The Python process applies the value only when it refreshes. Only `xcvrd` refreshes on SIGHUP. | TC-2.5, TC-2.6, TC-7.1, TC-7.2 | None |
| N7 | Open pull requests stop daemons from writing their default row. They are sonic-swss-common [#1303](https://github.com/sonic-net/sonic-swss-common/pull/1303), sonic-utilities [#5088](https://github.com/sonic-net/sonic-utilities/pull/5088), [#5089](https://github.com/sonic-net/sonic-utilities/pull/5089), [#5090](https://github.com/sonic-net/sonic-utilities/pull/5090), sonic-buildimage [#30920](https://github.com/sonic-net/sonic-buildimage/pull/30920), and sonic-swss [#5153](https://github.com/sonic-net/sonic-swss/pull/5153). With them, an absent row means the default, the effective level is published in STATE_DB `LOGGER_TABLE\|<component>`, `swssloglevel -p` prints the configured level or else the effective one, `swssloglevel -r` deletes a row, and a deleted row reverts the process to its default. | TC-1.1, TC-4.3, TC-8.4 | Open. The test cases check `swssloglevel -p` first, and check the row only on images without these changes |
| N8 | `tests/fdb/test_fdb_mac_move.py` sets the orchagent level in the old LOGLEVEL DB (`sonic-db-cli LOGLEVEL_DB HSET "orchagent" "LOGLEVEL"`). The logger reads CONFIG_DB (`common/logger.cpp` L131-148), so the level that the test sets is not applied. On the DUT, the LOGLEVEL DB is empty. | None (see Q6) | None |
| N9 | `db_migrator` opens the LOGLEVEL DB connector without a namespace (`scripts/db_migrator.py` L92-94), and opens the CONFIG_DB connector with the namespace (L76-80). | TC-9.1, TC-9.2 | See Q5 |

Differences between the HLD and the implementation. These are documentation differences, not test failures:

| HLD text | Implementation |
| -------- | -------------- |
| Section 3.1.1: the key is `Logger:{componentName}` | The key is `LOGGER\|<component>`, for example `LOGGER\|orchagent` |
| Section 3.1.2: the default is `SWSS_NOTICE` | The default is `NOTICE` (`common/loglevel.h`) |
| Section 3.1.1: the SAI example has `INSAI_LOG_LEVEL_NOTICEFO` | A typo. The value is `SAI_LOG_LEVEL_NOTICE` |
| Section 9.2: "Verify the loglevel.json file was created" | `config save` writes `/etc/sonic/config_db.json`. There is no `loglevel.json` |
| Section 3.1.4: lists 20 components | The DUT has 22 swss rows. 19 are in the list (it has no `wjhd`), and `fabricmgrd`, `rebootbackend`, and `telemetry` are not in the list. It also has 71 SAI rows and 4 SysLogger rows |
| Section 8: the YANG model has no `require_manual_refresh` | The 202511 and master models have it |
| Section 5: without `config save`, the level is lost on cold and fast reboot | A fast reboot restores CONFIG_DB from the Redis dump, not from `config_db.json`, so an unsaved level is kept, as on a warm reboot. Only `config reload` and a cold reboot lose it (TC-8.5) |

## Testbed

The test cases need only the DUT. No PTF, no neighbors, and no traffic are needed, so they run on any topology.

| Topology | Use |
| -------- | --- |
| Any physical topology (`t0`, `t1`, `t1-lag`, `t2`, and similar) | All test cases |
| Multi-ASIC (`t1-multi-asic`) | All test cases, once per ASIC namespace, and TC-10.x |
| `t2` chassis | All test cases on each card (linecard and supervisor), because each card has its own CONFIG_DB |
| KVM (`vs`) | All test cases except the reboot test cases (TC-8.5, TC-8.6) |

What happens per ASIC namespace:

- On a single-ASIC DUT, there is one CONFIG_DB. `swssloglevel` is the host wrapper, which runs `docker exec swss swssloglevel`. So `swss` must be running to change a level.
- On a multi-ASIC DUT, each namespace has its own CONFIG_DB and its own `swss<N>`, `syncd<N>`, `teamd<N>`, and `bgp<N>` containers. The wrapper needs `-n <asic>` and runs `docker exec swss<N> swssloglevel`. So a level change with `-n 0` changes only the rows of `asic0`. Test cases that write rows use `asichost.sonic_db_cli`, as `tests/ecmp/test_ecmp_group_members_increment.py` does (L66-76).
- Containers that run once per DUT (for example `pmon`) register in the host CONFIG_DB. To be confirmed on a multi-ASIC DUT (TC-10.2).
- `config syslog level -n <namespace>` uses the CONFIG_DB of that namespace and the container name `<container><asic_id>` (`config/syslog.py` L682-685).

## Setup Configuration

### Test components

| Item | Value | Why |
| ---- | ----- | --- |
| Test component | `vlanmgrd` (container `swss`, tag `swss#vlanmgrd`) | Low impact. It exists on every topology. At DEBUG it logs about 5 lines per second on an idle DUT (TC-2.1). It logged no error text during the pre-validation |
| Test SAI row | `SAI_API_DASH_ACL` | A DASH API, which a DUT that is not a DPU does not use. The row exists on the DUT. A DEBUG level on a busy API such as `SWITCH` or `ROUTE` would flood `syncd` |
| Restart targets (TC-8.3) | `swss` with `vlanmgrd`, `syncd` with `SAI_API_DASH_ACL`, `bgp` with `fpmsyncd` | One component per container. `fpmsyncd` and `syncd` are checked only by row, not by log output, to avoid a flood during route resync. No test case restarts `vlanmgrd` alone, because that removes the IP addresses of the VLAN interfaces (see TC-8.3) |
| Scratch rows | `ll_test_comp`, `ll_test_py`, `ll_test_hup` | For the cases that must not touch a real component |

### Scratch rows

```json
{
    "LOGGER": {
        "ll_test_comp": {"LOGLEVEL": "INFO"},
        "ll_test_py":   {"LOGLEVEL": "NOTICE", "require_manual_refresh": "true"},
        "ll_test_hup":  {"LOGLEVEL": "NOTICE", "require_manual_refresh": "true"}
    }
}
```

The test creates a scratch row only for the test case that needs it, and always deletes it in a `finally` block. A scratch row without `LOGLEVEL` breaks YANG validation, so one row left behind makes every later `config apply-patch` fail. Such a row, or an invalid value, also makes a saved `config_db.json` fail YANG validation, and `config reload` then stops (TC-8.7). So no test case runs `config save` while a row without `LOGLEVEL` (TC-1.2 step 3) or an invalid value (TC-4.1, TC-4.2) exists, except TC-8.7, which restores the saved file.

### Standard checks

- **Row check:** `sonic-db-cli CONFIG_DB HGETALL 'LOGGER|<c>'` has the expected fields, and `swssloglevel -p` prints the same `LOGLEVEL` for `<c>`.
- **DEBUG check:** Within 5 seconds, syslog has DEBUG lines tagged `<container>#<c>:`. The check looks for the line `:- settingThread: void swss::Logger::settingThread() select timeout`, which every swss component writes once per second at DEBUG, with or without load. Observed format: `2026 Dec 17 16:20:19.251768 <dut> DEBUG swss#vlanmgrd: :> select: enter`.
- **Quiet check:** After the level goes back to `NOTICE`, syslog has no `<container>#<c>:` DEBUG lines during the next 5 seconds.
- **Unchanged check:** Every row that the test did not mean to change is the same as in the snapshot (see the `logger_rows` fixture in [Automation Notes](#automation-notes)).
- **Marker:** The test writes `logger -t LOGLEVEL_TEST <marker>` before the action and reads syslog after the marker, as `tests/ecmp/test_ecmp_group_members_increment.py` does (L42). `/var/log/syslog` is readable only by root, so the helper uses `sudo`.

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| List components and levels | `swssloglevel -p` (no root needed) |
| Set one component | `swssloglevel -l <level> -c <component>` |
| Set one SAI API | `swssloglevel -l SAI_LOG_LEVEL_<L> -s -c <API>` (sets `SAI_API_<API>`) |
| Set all swss components, or all SAI rows | `swssloglevel -l <level> -a`, `swssloglevel -l SAI_LOG_LEVEL_<L> -s -a` |
| Defaults | `swssloglevel -d` |
| Multi-ASIC | `swssloglevel -n <asic> ...` |
| Row | `sonic-db-cli CONFIG_DB HGETALL 'LOGGER\|<c>'`, `HSET`, `HDEL`, `DEL`, `KEYS 'LOGGER\|*'` |
| GCU | `sudo config apply-patch [-d] <file>` (`-d` is a dry run) |
| CLI with signal | `sudo config syslog level -i <component> -l <level> [--container <c> --program <p>] [--pid <n>] [-n <ns>]` (`config` needs root: `Root privileges are required for this operation`) |
| Persist | `config save -y`, `config reload -y` |
| Saved level | `python3 -c "import json; print(json.load(open('/etc/sonic/config_db.json'))['LOGGER']['<c>'])"` |
| Log | `sudo grep '#<c>:' /var/log/syslog`. Do not use `sudo wc -l < /var/log/syslog`: the redirect runs as the login user and fails with `Permission denied` |
| Old and new state DBs | `sonic-db-cli LOGLEVEL_DB KEYS '*'`, `sonic-db-cli STATE_DB KEYS 'LOGGER_TABLE*'` |
| Process | `docker exec swss pgrep -x vlanmgrd`. Do not run `supervisorctl restart vlanmgrd`: a restart of `vlanmgrd` alone removes the IP addresses of the VLAN interfaces (TC-8.3). Use `sudo systemctl restart swss` |

## Test Cases

Each test case starts with the `logger_rows` snapshot and ends with the exact restore and the unchanged check. A test case that sets a level to DEBUG keeps it there for at most 15 seconds.

Test cases marked **Pre-validated on 202511** were run on the DUT with the commands in the test case. The DUT is a shared CI/CD device, so the pre-validation changed only `vlanmgrd` (to DEBUG and back, and to invalid values and back). It also wrote the current value to one SAI row, and `swssloglevel -d` rewrote every row with the value it already had. All 97 `LOGGER` rows were byte-identical before and after.

### 1. Registration and Listing

#### TC-1.1 Default rows of the registered components

**Pre-validated on 202511** (read-only).

- **Parametrize:** `kind` takes `swss`, `sai`, and `syslogger`.
- **Steps:**
  1. On a DUT with the default configuration, read every `LOGGER|*` row.
  2. Sort the rows: a key that starts with `SAI_API_` is a SAI row, a row with `require_manual_refresh` is a SysLogger row, and the others are swss rows.
- **Expected:**
  - Every swss row has `LOGLEVEL` `NOTICE` and `LOGOUTPUT` `SYSLOG`.
  - Every SAI row has `LOGLEVEL` `SAI_LOG_LEVEL_NOTICE` and `LOGOUTPUT` `SYSLOG`.
  - Every SysLogger row has `LOGLEVEL` `NOTICE`, `require_manual_refresh` `true`, and no `LOGOUTPUT`.
  - Each component in the HLD list (section 3.1.4) whose process runs on the platform has a row.
  - The old LOGLEVEL DB has no key, and STATE_DB has no `LOGGER_TABLE` key.
- **Observed on a 202511 DUT:**
  - 97 rows: 71 SAI rows, 22 swss rows, and 4 SysLogger rows. The swss rows are `buffermgrd`, `coppmgrd`, `fabricmgrd`, `fdbsyncd`, `fpmsyncd`, `gearsyncd`, `intfmgrd`, `nbrmgrd`, `neighsyncd`, `orchagent`, `portmgrd`, `portsyncd`, `rebootbackend`, `syncd`, `teammgrd`, `teamsyncd`, `telemetry`, `tlm_teamd`, `tunnelmgrd`, `vlanmgrd`, `vrfmgrd`, and `vxlanmgrd`. The SysLogger rows are `CmisManagerTask`, `DomInfoUpdateTask`, `SfpStateUpdateTask`, and `xcvrd`.
  - All swss and SAI rows have `LOGOUTPUT` `SYSLOG` (93 of 97 rows). No row has more than two fields.
  - `LOGLEVEL_DB` has no key. STATE_DB has no `LOGGER_TABLE` key.
  - `/etc/sonic/config_db.json` has the same 97 rows.
- **Current behavior (N7):** On an image with the open default-row changes, the rows are absent until a level is set. The test then checks `swssloglevel -p` (it prints the effective level) and skips the row check.

#### TC-1.2 `swssloglevel -p`

**Pre-validated on 202511.**

- **Steps:**
  1. Run `swssloglevel -p` as the login user.
  2. Parse the output with the 30-character key field (N2), or read the rows from CONFIG_DB for the comparison.
  3. Create the scratch row `ll_test_nolevel` with only `LOGOUTPUT` (HSET), run `swssloglevel -p` again, and delete the row.
- **Expected:**
  - After step 1, the exit code is 0 and the output has one line per row, sorted by key. On the DUT: 97 lines, no root needed, and `vlanmgrd                      NOTICE`.
  - The level of each line is the `LOGLEVEL` of the row. Two keys on the DUT (`SAI_API_DASH_OUTBOUND_CA_TO_PA` and `SAI_API_DASH_OUTBOUND_PORT_MAP`) are 30 characters long, so the level follows the key without a space.
  - After step 3, the exit code is 1, and `ll_test_nolevel               Unknown log level` is on stderr (L163-166). The other rows are still printed. Not run on the DUT, because it creates a row.

### 2. Live Change of the Level

#### TC-2.1 Change one component to DEBUG and back

**Pre-validated on 202511** (`vlanmgrd`).

- **Steps:**
  1. Record the PID of `vlanmgrd`.
  2. Write the marker. Run `swssloglevel -l DEBUG -c vlanmgrd`.
  3. Wait up to 5 seconds for the DEBUG check, and then collect the `swss#vlanmgrd:` lines for 10 seconds.
  4. Write the marker. Run `swssloglevel -l NOTICE -c vlanmgrd`.
  5. Wait 3 seconds, and then collect the lines for 6 seconds.
- **Expected:**
  - After step 2, the exit code is 0, the row is `{'LOGLEVEL': 'DEBUG', 'LOGOUTPUT': 'SYSLOG'}`, and `swssloglevel -p` prints `vlanmgrd                      DEBUG`.
  - After step 3, the DEBUG check passes and the PID is the same. On the DUT, the first DEBUG line was written 0.2 seconds after the command. In 10 seconds there were 53 DEBUG lines: 22 `:> select: enter`, 21 `:< select: exit`, and 10 `:- settingThread: void swss::Logger::settingThread() select timeout`.
  - After step 4, the last line is the DEBUG line `:- swssPrioNotify: Changing logger minPrio to NOTICE`. The row is `NOTICE`.
  - After step 5, the quiet check passes. On the DUT, there were 0 lines in 6 seconds.
  - The PID did not change at any step.

#### TC-2.2 All swss levels

**Pre-validated on 202511** (`DEBUG` and `NOTICE` only).

- **Parametrize:** `level` takes `EMERG`, `ALERT`, `CRIT`, `ERROR`, `WARN`, `NOTICE`, `INFO`, and `DEBUG`.
- **Steps:** For each level, run `swssloglevel -l <level> -c vlanmgrd`, and then restore `NOTICE`.
- **Expected:** The exit code is 0, the row check passes, and the DEBUG check passes only for `DEBUG`. For the other levels, the quiet check passes.

#### TC-2.3 Writing the current value does nothing

**Pre-validated on 202511** (exit code and row).

- **Steps:** Run `swssloglevel -l NOTICE -c vlanmgrd` while the row is `NOTICE`.
- **Expected:** The exit code is 0 and the row is unchanged. The process logs nothing, because the listener applies a field only when its value differs from the applied value (`common/logger.cpp` L273). The DUT check covered the exit code and the row, not the log.

#### TC-2.4 SAI row with `-s`

**Pre-validated on 202511** (same-value write only).

- **Parametrize:** `level` takes `SAI_LOG_LEVEL_CRITICAL`, `_ERROR`, `_WARN`, `_NOTICE`, `_INFO`, and `_DEBUG`.
- **Steps:** For each level, write the marker, run `swssloglevel -l <level> -s -c DASH_ACL`, wait 3 seconds, check the row and the `syncd` line, and restore `SAI_LOG_LEVEL_NOTICE`.
- **Expected:**
  - The exit code is 0. `LOGGER|SAI_API_DASH_ACL` has the level, and `LOGOUTPUT` is `SYSLOG`.
  - `swssloglevel -p` prints `SAI_API_DASH_ACL`, and the unchanged check passes for all other rows.
  - The effect inside the vendor SAI is not checked. For each level other than `SAI_LOG_LEVEL_NOTICE`, `syncd` logs the NOTICE line `Setting SAI loglevel <level> on SAI_API_DASH_ACL` after the marker (sonic-sairedis `syncd/Syncd.cpp` L6611-6615). For `SAI_LOG_LEVEL_NOTICE`, the value does not change, so there is no line. On KVM, the VS SAI always returns success, so the line is always there. On a vendor SAI that returns an error, `syncd` logs only at INFO, which is not written at the default level. The test then reports the missing line as a skip with a message, not as a failure.
- **Observed on a 202511 DUT:** `swssloglevel -l SAI_LOG_LEVEL_NOTICE -s -c DASH_ACL` returned 0 and left the row as `{'LOGLEVEL': 'SAI_LOG_LEVEL_NOTICE', 'LOGOUTPUT': 'SYSLOG'}`. Other levels were not written.

#### TC-2.5 All components with `-a`

- **Parametrize:** `scope` takes `swss` (`swssloglevel -l WARN -a`) and `sai` (`swssloglevel -l SAI_LOG_LEVEL_WARN -s -a`). The levels are quieter than the default, so there is no flood.
- **Steps:** Run the command, check every row, and restore the snapshot.
- **Expected:**
  - `swss`: every row without `SAI_API_` has `LOGLEVEL` `WARN`. This includes the SysLogger rows (N6). `LOGOUTPUT` and `require_manual_refresh` are unchanged. No SAI row changes.
  - `sai`: every `SAI_API_` row has `SAI_LOG_LEVEL_WARN`. No other row changes.
  - No row is created or deleted.
  - The restore does not use `-d`, so the rows return to the exact values of the snapshot.
- **Not pre-validated.** The command writes every row, and the pre-validation was limited to one component.

#### TC-2.6 `swssloglevel -d`

**Pre-validated on 202511** (all rows at the default, `vlanmgrd` at DEBUG).

- **Steps:**
  1. Set `vlanmgrd` to DEBUG and `SAI_API_DASH_ACL` to `SAI_LOG_LEVEL_DEBUG`. Create the scratch rows `ll_test_py` and `ll_test_comp`. Set `ll_test_py` to `DEBUG`, and set `LOGOUTPUT` of `ll_test_comp` to `STDERR`.
  2. Run `swssloglevel -d`.
  3. Run `swssloglevel -d -c orchagent -l DEBUG`.
- **Expected:**
  - After step 2, every row without `SAI_API_` has `LOGLEVEL` `NOTICE`, and every `SAI_API_` row has `SAI_LOG_LEVEL_NOTICE`. This includes the scratch rows. `LOGOUTPUT` of `ll_test_comp` is still `STDERR`. No row is created or deleted. The DEBUG lines of `vlanmgrd` stop (the quiet check).
  - After step 3, the result is the same as after step 2, and the level of `orchagent` is not `DEBUG` (N1).
- **Observed on a 202511 DUT:** With `vlanmgrd` at DEBUG and all other rows at the default, `swssloglevel -d` returned 0. The row was `NOTICE`, the DEBUG line `Changing logger minPrio to NOTICE` was written 0.15 seconds after the command, and 0 lines followed in 5 seconds. `swssloglevel -p` had no row other than `NOTICE` rows. Steps 1 and 3 with scratch rows were not run.

### 3. Invalid CLI Input

#### TC-3.1 Invalid arguments

**Pre-validated on 202511.**

- **Parametrize:** `args` takes the values in the table. The exit code is 1 for all of them, and the first line of stdout is the message. After the message, stdout has an empty line and the usage text.

  | Arguments | Message |
  | --------- | ------- |
  | `-l BOGUS -c vlanmgrd` | `Invalid loglevel value` |
  | `-l debug -c vlanmgrd` (lower case) | `Invalid loglevel value` |
  | `-l SAI_LOG_LEVEL_DEBUG -c vlanmgrd` (SAI level without `-s`) | `Invalid loglevel value` |
  | `-l DEBUG -s -c DASH_ACL` (swss level with `-s`) | `Invalid SAI loglevel value` |
  | `-l DEBUG -a -c vlanmgrd` | `Invalid options provided with -a` |
  | `-l SAI_LOG_LEVEL_DEBUG -s -a -c ACL` | `Invalid options provided with -a` |
  | `-l DEBUG -c nosuchcomp` | `Component not present in DB` |
  | `-l SAI_LOG_LEVEL_DEBUG -s -c NOSUCH` | `Component not present in DB` |
  | `-l SAI_LOG_LEVEL_DEBUG -s -c vlanmgrd` (`-s` on a non-SAI name) | `Component not present in DB` |
  | `-l DEBUG` (no `-c`, no `-a`) | `Component not present in DB` |
  | `-c vlanmgrd` (no `-l`) | `Invalid loglevel value` |
  | no arguments | `Invalid loglevel value` |
  | `-p -c vlanmgrd` | `-p option does not accept other options` |
  | `-x` | `Invalid option`, preceded by the getopt line `swssloglevel: invalid option -- 'x'` on stderr |

- **Steps:** Run each command, and run the unchanged check.
- **Expected:** Each command gives the exit code and the message in the table, and no row changes. `swssloglevel -h` exits with 0 and prints the usage with the `-d` option (also observed).
- **Observed on a 202511 DUT:** All 14 commands gave the listed exit code and message.

### 4. Invalid Data in CONFIG_DB

#### TC-4.1 Invalid `LOGLEVEL`

**Pre-validated on 202511** (`BOGUS`).

- **Parametrize:** `value` takes `BOGUS`, `debug`, and `SAI_LOG_LEVEL_DEBUG` (a SAI level on an swss component).
- **Steps:**
  1. Write the marker. Run `sonic-db-cli CONFIG_DB HSET 'LOGGER|vlanmgrd' LOGLEVEL <value>`.
  2. Wait 3 seconds. Run `swssloglevel -p`.
  3. Write the marker. Restore `LOGLEVEL` `NOTICE` with HSET.
  4. For `BOGUS`, repeat step 1 after setting the level to `DEBUG`.
- **Expected:**
  - After step 1, syslog has one ERROR line `:- swssPrioNotify: Invalid loglevel. Setting to NOTICE. <value>` from `swss#vlanmgrd`. The process keeps running with the same PID.
  - After step 2, `swssloglevel -p` prints `<value>`, not `NOTICE` (N3). The component is at `NOTICE`, so the quiet check passes.
  - After step 3, syslog has no new line from `vlanmgrd`, and the row is `NOTICE`.
  - After step 4, the DEBUG lines stop, because the component falls back to `NOTICE` (derived from L86-87, not run).
- **Observed on a 202511 DUT** (`BOGUS`, from `NOTICE`): `2026 Dec 17 16:20:54.277852 <dut> ERR swss#vlanmgrd: :- swssPrioNotify: Invalid loglevel. Setting to NOTICE. BOGUS`. `swssloglevel -p` printed `vlanmgrd                      BOGUS`. The restore wrote no line.
- **Loganalyzer:** The ERROR line matches the `" ERR "` pattern of `loganalyzer_common_match.txt`. The test adds `.*swssPrioNotify: Invalid loglevel\. Setting to NOTICE\..*` to the ignore list for this test case only.

#### TC-4.2 Invalid `LOGOUTPUT`

**Pre-validated on 202511.**

- **Steps:** Write the marker. Run `sonic-db-cli CONFIG_DB HSET 'LOGGER|vlanmgrd' LOGOUTPUT BOGUS`, wait 3 seconds, restore `SYSLOG` with HSET.
- **Expected:**
  - One ERROR line `:- swssOutputNotify: Invalid logoutput. Setting to SYSLOG. BOGUS` from `swss#vlanmgrd`. The row is `{'LOGLEVEL': 'NOTICE', 'LOGOUTPUT': 'BOGUS'}` until it is restored. The process keeps running.
  - The restore writes no line. After it, the row is `{'LOGLEVEL': 'NOTICE', 'LOGOUTPUT': 'SYSLOG'}`.
- **Observed on a 202511 DUT:** `2026 Dec 17 16:21:00.672817 <dut> ERR swss#vlanmgrd: :- swssOutputNotify: Invalid logoutput. Setting to SYSLOG. BOGUS`.
- **Loganalyzer:** The test adds `.*swssOutputNotify: Invalid logoutput\. Setting to SYSLOG\..*` to the ignore list.

#### TC-4.3 Deleting a row while the component runs

- **Steps:**
  1. Set `vlanmgrd` to DEBUG. Save the row. Run `sonic-db-cli CONFIG_DB DEL 'LOGGER|vlanmgrd'`.
  2. Run `swssloglevel -p` and `swssloglevel -l NOTICE -c vlanmgrd`.
  3. Write the saved fields back with one HSET (`LOGLEVEL`, then `LOGOUTPUT`, as saved), and restore `NOTICE`.
- **Expected:**
  - After step 1, the DEBUG lines continue (N5). The process keeps its level.
  - After step 2, `swssloglevel -p` has no `vlanmgrd` line, and the second command prints `Component not present in DB` and exits with 1.
  - After step 3, the row is the same as in the snapshot.
- **Current behavior (N7):** On an image with the open pull requests, the deleted row reverts the component to `NOTICE` at once, and `swssloglevel -p` prints the effective level from STATE_DB.
- **Not pre-validated.** It deletes a row of a running component.

### 5. Log Output

#### TC-5.1 `STDOUT` and `STDERR`

- **Parametrize:** `output` takes `STDOUT` and `STDERR`.
- **Steps:**
  1. Write the marker. Write `LOGLEVEL` `DEBUG` and `LOGOUTPUT` `<output>` to `LOGGER|vlanmgrd` with one HSET.
  2. Collect syslog for 10 seconds.
  3. Write `LOGOUTPUT` `SYSLOG` and `LOGLEVEL` `NOTICE`, in this order.
- **Expected:**
  - After step 1, the component stops writing `swss#vlanmgrd:` lines through `vsyslog` (`common/logger.cpp` L298-300). It writes each message to its stdout (or stderr) as the priority name right-aligned in 6 characters, followed by the message (L303-316).
  - The `swss` supervisor forwards the program output to syslog: the entry of `vlanmgrd` in the `swss` `supervisord.conf` has `stdout_logfile=NONE`, `stdout_syslog=true`, `stderr_logfile=NONE`, and `stderr_syslog=true` (read on the DUT). `supervisord` writes each line at INFO, with its own tag and the program name first: `INFO swss#supervisord: vlanmgrd  DEBUG:> select: enter`.
  - `STDERR`: within 5 seconds of step 1, syslog has `swss#supervisord: vlanmgrd  DEBUG:` lines, including the `settingThread` `select timeout` line about once per second. stderr has no buffer, so each line arrives at once.
  - `STDOUT`: the test checks only that the `swss#vlanmgrd:` lines stop. It does not look for forwarded lines. stdout is a pipe and `Logger::write` does not flush it (L310-313), so glibc sends the lines only in 4 KB blocks. At about 5 lines per second, 10 seconds of lines do not fill one block, so usually no line reaches syslog in step 2.
  - After step 3, `swss#vlanmgrd:` DEBUG lines stop (the quiet check), and the row is the same as in the snapshot.
  - For `STDOUT`, up to 4 KB of lines stay in the buffer after step 3, because nothing flushes stdout. They can reach syslog during a later test case, as INFO `swss#supervisord: vlanmgrd` lines, old lines first. So no other test case counts `swss#supervisord:` lines. The lines have no `ERR` text, so loganalyzer does not match them.
- **Not pre-validated on the DUT.** Only the supervisor entry was read. In the review of revision 0.1, the timing was checked in a container with the real `swss::Logger`, Redis, supervisor 4.2.5, and the `vlanmgrd` program settings: with `STDERR`, 48 lines in 10 seconds, the first after 10 ms. With `STDOUT`, 0 lines in 10 seconds and in the 25 seconds after the restore. In the next `STDOUT` period, the first lines came after 15 seconds, as one block of 127 lines, old lines first.

### 6. GCU and YANG

#### TC-6.1 A valid change through GCU

**Pre-validated on 202511** (dry run only).

- **Parametrize:** `patch` takes:
  - `replace /LOGGER/vlanmgrd/LOGLEVEL` with `DEBUG`
  - `add /LOGGER/ll_test_comp` with `{"LOGLEVEL": "INFO"}`, and then `remove` of the same path
- **Steps:**
  1. Run `config apply-patch -d <file>` (dry run).
  2. Run `config apply-patch <file>`, run the row check and, for `vlanmgrd`, the DEBUG check.
  3. Apply the reverse patch (`replace` with `NOTICE`, or `remove`).
- **Expected:**
  - After step 1, the exit code is 0 and the output ends with `Patch applied successfully.`. The row is unchanged.
  - After step 2, the output ends with `Patch applied successfully.`. The row, or the DEBUG lines, match the change.
  - After step 3, the rows are the same as in the snapshot.
- **Observed on a 202511 DUT** (dry run of the `replace`): the exit code was 0. The output started with `** DRY RUN EXECUTION **` and had `** DryRun: Would apply [{"op": "replace", "path": "/LOGGER/vlanmgrd/LOGLEVEL", "value": "DEBUG"}]`, `Patch Applier: localhost patch application completed.`, and `Patch applied successfully.`. The row stayed `NOTICE`.

#### TC-6.2 An invalid change is rejected

**Pre-validated on 202511** (dry run).

- **Parametrize:** `patch` takes:
  - `replace /LOGGER/vlanmgrd/LOGLEVEL` with `VERBOSE`
  - `replace /LOGGER/vlanmgrd/LOGOUTPUT` with `FILE`
  - `add /LOGGER/llnewcomp` with `{"LOGOUTPUT": "SYSLOG"}` (no `LOGLEVEL`)
- **Steps:** Run `config apply-patch <file>`, and then the unchanged check. The DUT check used `config apply-patch -d <file>`.
- **Expected:** The exit code is 2, and CONFIG_DB is unchanged. The output has these lines (on the DUT, with `-d`):

  ```text
  libyang[0]: Invalid value "VERBOSE" in "LOGLEVEL" element. (path: /sonic-logger:sonic-logger/LOGGER/LOGGER_LIST[name='vlanmgrd']/LOGLEVEL)
  Failed to apply patch due to: Validate json patch: [{'op': 'replace', 'path': '/LOGGER/vlanmgrd/LOGLEVEL', 'value': 'VERBOSE'}] failed due to:Data Loading Failed
  ```

  For `FILE`, the first line has `Invalid value "FILE" in "LOGOUTPUT" element.`. For the row without `LOGLEVEL`, it has `Missing required element "LOGLEVEL" in "LOGGER_LIST".` with the path `LOGGER_LIST[name='llnewcomp']`.

#### TC-6.3 A level of the wrong type is accepted

**Pre-validated on 202511** (dry run).

- **Parametrize:** `patch` takes `replace /LOGGER/SAI_API_DASH_ACL/LOGLEVEL` with `DEBUG`, and `replace /LOGGER/vlanmgrd/LOGLEVEL` with `SAI_LOG_LEVEL_DEBUG`.
- **Steps:** Run `config apply-patch -d <file>`. The test never applies these patches.
- **Expected (current behavior, N4):** The exit code is 0 and the output ends in the dry-run lines of TC-6.1. YANG accepts both, because `LOGLEVEL` is a union. The test records the result. `syncd` cannot apply `DEBUG` to a SAI API and logs an ERROR line (N4), so the first patch would leave a row that has no effect. This is a reason to reject the mix in YANG. The test never applies these patches.

### 7. `require_manual_refresh`

#### TC-7.1 Which rows carry `require_manual_refresh`

**Pre-validated on 202511** (read-only).

- **Steps:**
  1. List the rows that have `require_manual_refresh`.
  2. Create the scratch row `ll_test_py` (see [Scratch rows](#scratch-rows)). Run `swssloglevel -l DEBUG -c ll_test_py`, and then `swssloglevel -l NOTICE -c ll_test_py`.
  3. Delete the scratch row.
- **Expected:**
  - After step 1, the rows with the field are SysLogger rows. Each has the value `true` and no `LOGOUTPUT`. No swss row and no SAI row has the field. On the DUT: `CmisManagerTask`, `DomInfoUpdateTask`, `SfpStateUpdateTask`, and `xcvrd` have it, and the other 93 rows do not.
  - After step 2, only `LOGLEVEL` changes (`setLoglevel` writes only `LOGLEVEL`, `common/loglevel.cpp` L42-45). `require_manual_refresh` is still `true`, and no `LOGOUTPUT` is added. `swssloglevel` sends no signal. A Python process applies the new value only when it refreshes (N6). Of the SysLogger daemons, only `xcvrd` refreshes on SIGHUP (TC-7.2 `flag_xcvrd`).
  - An swss component never reads the field: `Logger::settingThread` applies `LOGLEVEL` and `LOGOUTPUT` only (L273-278).

#### TC-7.2 When `config syslog level` sends a SIGHUP

- **Parametrize:** `case` takes:
  - `no_target`: `config syslog level -i vlanmgrd -l DEBUG`, and then `-l NOTICE`
  - `target_no_flag`: `config syslog level -i vlanmgrd -l DEBUG --container swss --program vlanmgrd` on a row without `require_manual_refresh`
  - `flag_pid`: start `sleep 600` on the host, create `ll_test_hup`, and run `config syslog level -i ll_test_hup -l DEBUG --pid <pid>`
  - `flag_bad_pid`: the same with a PID that does not exist
  - `flag_xcvrd`: on a DUT where `xcvrd` runs in `pmon`, `config syslog level -i xcvrd -l INFO --container pmon --program xcvrd`, and then the same with `-l NOTICE`
  - `bad_level`: `-l EMERG`
- **Expected:**
  - `no_target`: the row changes and the DEBUG check passes, as in TC-2.1. No signal is sent (`config/syslog.py` L688-689). The PID is the same.
  - `target_no_flag`: the row changes. No signal is sent, because the row has no `require_manual_refresh` (L692-694). `vlanmgrd` keeps running with the same PID. (A SIGHUP would end it, which is why this case never uses a row with the field.)
  - `flag_pid`: the row changes, and `kill -s SIGHUP <pid>` runs (L702). The `sleep` process ends.
  - `flag_bad_pid`: the command exits with 1 and prints `Error: Failed: <output of kill>` (L704-705). The row has the new level.
  - `flag_xcvrd`: the row has `LOGLEVEL` `INFO`, and `require_manual_refresh` is still `true`. The command runs `docker exec -i pmon supervisorctl signal HUP xcvrd` (L698). After the marker, syslog has the NOTICE line `pmon#xcvrd[<pid>]: Caught SIGHUP...`, with the PID in the tag, because SysLogger formats each message as `%(name)s[%(process)d]: %(message)s` (sonic-buildimage `src/sonic-py-common/sonic_py_common/syslogger.py` L37, also on 202511). The test matches `pmon#xcvrd\[\d+\]: Caught SIGHUP`, and `xcvrd` keeps running with the same PID. `xcvrd` then calls `update_log_level()` for all its loggers and threads (`sonic-xcvrd/xcvrd/xcvrd.py` L942-957), so this is the only case that checks the real effect of a SysLogger level. The restore with `-l NOTICE` writes a second `Caught SIGHUP...` line. The case is skipped when `xcvrd` does not run (for example on KVM). Other `DaemonBase` daemons ignore SIGHUP (`daemon_base.py` L97-99), so they are not used.
  - `bad_level`: click rejects the value, because the choices are `DEBUG`, `INFO`, `NOTICE`, `WARN`, and `ERROR` (L661). The exit code is 2, and the row is unchanged.
- **Not pre-validated.** The command exists on the 202511 DUT (`config syslog level --help` was read), but it was not run.

### 8. Persistence

#### TC-8.1 `config save` and `config reload`

- **Steps:**
  1. Back up `/etc/sonic/config_db.json`.
  2. Set `vlanmgrd` to DEBUG. Run `config save -y`.
  3. Read the saved file.
  4. Run `config reload -y` and wait until all critical processes are up.
- **Expected:**
  - After step 3, `LOGGER.vlanmgrd.LOGLEVEL` is `DEBUG`. All other saved rows are the same as before. The saved file had the 97 default rows before the test, so `config save` writes the default rows too (read-only check on the DUT).
  - After step 4, the row is `DEBUG`, `swssloglevel -p` prints `DEBUG`, and the DEBUG check passes. The component reads its stored row when it starts and applies it (`common/logger.cpp` L139-147, L174-178).
  - The test restores the backup file and runs `config reload` in a `finally` block.
- **Not pre-validated.** `config reload` was not allowed on the shared DUT.

#### TC-8.2 `config reload` without `config save`

- **Steps:** Set `vlanmgrd` to DEBUG. Do not save. Run `config reload -y`.
- **Expected:** After the reload, the row is the value in `config_db.json` (`NOTICE`), and the quiet check passes. This is the case that HLD section 9.2 calls "not persistent without `config save`".
- **Not pre-validated.**

#### TC-8.3 Restart of a container

- **Parametrize:** `target` takes:
  - `swss`: `systemctl restart swss` (component `vlanmgrd`)
  - `syncd`: `systemctl restart syncd` (row `SAI_API_DASH_ACL` with `SAI_LOG_LEVEL_INFO`)
  - `bgp`: `systemctl restart bgp` (component `fpmsyncd` with `INFO`)
- **Why no restart of one process:** Revision 0.1 had a `process` target, `docker exec swss supervisorctl restart vlanmgrd`. That is not safe on a topology with a VLAN, for example `t0`. When it is not a warm start, `vlanmgrd` deletes and creates the kernel `Bridge`, and the kernel deletes each `Vlan<id>` interface with its IP addresses and neighbors. `vlanmgrd` adds the VLANs again, but not the IP addresses, and `intfmgrd`, which adds them, does not restart (see [the source table](#data-path)). So `Vlan1000` has no IP address until `config reload` or a restart of `swss`, and the `logger_rows` restore does not fix this. No other `swss` process was shown to be safe to restart alone, so the plan uses a restart of the whole `swss` service. It restarts `vlanmgrd` too (a new PID), and the other `swss` daemons replay the whole configuration, including the VLAN IP addresses.
- **Steps:**
  1. Set the row of the target: `vlanmgrd` to `DEBUG`, `SAI_API_DASH_ACL` to `SAI_LOG_LEVEL_INFO`, or `fpmsyncd` to `INFO`. Save the row.
  2. Restart, and wait until all critical processes are up.
  3. Read the row.
- **Expected:**
  - After step 3, the row is the same as in step 1, byte for byte. The registration finds both fields, so it writes nothing (L139-147).
  - For `swss`, `vlanmgrd` has a new PID, and the DEBUG check passes within 10 seconds. For `syncd` and `bgp`, only the row check is used, to avoid a debug flood during route resync.
  - `systemctl restart swss` also restarts the services that depend on `swss` (for example `syncd` and `teamd`), so the test waits for all critical processes, as the other restart tests do. On a topology with a VLAN, the IP addresses of the `Vlan<id>` interfaces are the same as before the restart.
  - `fpmsyncd` runs in the `bgp` container (observed with `ps` in the container). It is the only row of the TC-1.1 list that belongs to that container.
  - `systemctl reset-failed <service>` runs before each restart, to avoid `start-limit-hit` (the same limit as in the other restart test plans).
  - The test restores the level after each restart. If the critical processes or the VLAN IP addresses are not back, the teardown runs `config_reload`.
- **Not pre-validated.** Restarts were not allowed on the shared DUT.

#### TC-8.4 Missing field or missing row at start

- **Parametrize:** `damage` takes `no_logoutput` (`HDEL 'LOGGER|vlanmgrd' LOGOUTPUT`) and `no_row` (`DEL 'LOGGER|vlanmgrd'`).
- **Steps:** Apply the damage, with `LOGLEVEL` set to `INFO` for `no_logoutput`. Run `systemctl restart swss` (not a restart of `vlanmgrd` alone, see TC-8.3), and wait until all critical processes are up. Read the row.
- **Expected:**
  - `no_logoutput`: the row has `LOGLEVEL` `INFO` (kept) and `LOGOUTPUT` `SYSLOG` (written, `common/logger.cpp` L139-158).
  - `no_row`: the row is created with `NOTICE` and `SYSLOG`.
  - The test restores the snapshot.
- **Current behavior (N7):** On an image with the open pull requests, nothing is written, and `no_row` leaves the row absent. The test then checks only that `swssloglevel -p` prints `NOTICE` for `vlanmgrd`.
- **Not pre-validated.**

#### TC-8.5 Cold and fast reboot

- **Parametrize:** `reboot_type` takes `cold` and `fast`, and `saved` takes `True` and `False`.
- **Steps:**
  1. Back up `config_db.json`. Set `vlanmgrd` to DEBUG. If `saved`, run `config save -y`.
  2. Reboot.
  3. Read the row and run the DEBUG check.
- **Expected:**
  - `saved` is `True`: the row is `DEBUG`, and the DEBUG check passes (HLD sections 5 and 9.2).
  - `cold`, `saved` is `False`: the row is the value in `config_db.json` (`NOTICE`), and the quiet check passes.
  - `fast`, `saved` is `False`: the row is `DEBUG`, and the DEBUG check passes, as after a warm reboot. `fast-reboot` saves all Redis databases, with CONFIG_DB, to `/host/warmboot/dump.rdb`, and on a fast boot the `database` service loads the dump and does not load `config_db.json` (see [the source table](#data-path)). HLD section 5 says that the level is lost on fast reboot. This is out of date (see the HLD differences in [Current Implementation Notes](#current-implementation-notes)).
  - `cold`: the other rows are the same as in `config_db.json`. `fast`: the other rows are the same as before the reboot.
  - The test restores the backup and runs `config reload`. This also removes the unsaved `DEBUG` level that a fast reboot keeps.
- **Not pre-validated.**

#### TC-8.6 Warm reboot

- **Steps:**
  1. Set `vlanmgrd` to DEBUG. Do not run `config save`. Record all rows.
  2. Run `warm-reboot`.
  3. Compare the rows, and run the DEBUG check.
- **Expected:**
  - CONFIG_DB is not flushed on a warm reboot (HLD section 6), so the row is `DEBUG` and all other rows are byte-identical to step 1. No default row is rewritten.
  - The DEBUG check passes. The traffic checks of the existing warm-reboot tests are not changed by the test (Automation Notes).
  - The test restores `NOTICE` at the end.
- **Not pre-validated.**

#### TC-8.7 Invalid value in the saved `config_db.json`

- **Parametrize:** `damage` takes:
  - `bad_level`: `sonic-db-cli CONFIG_DB HSET 'LOGGER|vlanmgrd' LOGLEVEL BOGUS`
  - `no_loglevel`: the scratch row `ll_test_nolevel` with only `LOGOUTPUT` `SYSLOG`, as in TC-1.2 step 3
- **Steps:**
  1. Back up `/etc/sonic/config_db.json` (on multi-ASIC also `config_db<N>.json`). Record the PIDs of `vlanmgrd` and `orchagent`.
  2. Apply the damage. Run `config save -y`.
  3. Run `config reload -y -f /etc/sonic/config_db.json`. On a multi-ASIC DUT, give all files, comma-separated (`/etc/sonic/config_db.json,/etc/sonic/config_db0.json,...`).
  4. Restore the rows (`logger_rows`) and copy the backup files back.
- **Expected:**
  - After step 2, CONFIG_DB has the value (N3), and `config save` writes it: the saved `LOGGER.vlanmgrd.LOGLEVEL` is `BOGUS`, or the saved `LOGGER.ll_test_nolevel` has no `LOGLEVEL`. For `bad_level`, `vlanmgrd` logs the ERROR line of TC-4.1 and stays at `NOTICE`.
  - After step 3, the command stops before it stops any service. With a file name, `config reload` validates that file against YANG first, also with `-f` (sonic-utilities master `config/main.py` L2456-2462, services stop at L2485; `202511` branch `61e324d` L2087-2093, services stop at L2098). The output has `/etc/sonic/config_db.json fails YANG validation! Error: <error>` (L1945-1947) and `Aborted!`, and the exit code is 1, on master and on 202511 (for a multi-ASIC DUT, see the next item). The error comes from libyang, as in TC-6.2, so the test checks only the fixed part of the message.
  - On a multi-ASIC DUT, step 2 damages one namespace (`asichost.sonic_db_cli`), so `config save` writes the damage to the `config_db<N>.json` of that namespace. Master validates each file of the list on its own (master `02bbb60` L1936-1939, since [sonic-net/sonic-utilities#4521](https://github.com/sonic-net/sonic-utilities/pull/4521)). The command stops at the file of the damaged namespace, and the message names that file, for example `/etc/sonic/config_db0.json fails YANG validation! Error: <error>`. On 202511, `config_file_yang_validation()` reads only `config.get(<namespace>)` of each file on multi-ASIC (`61e324d` L1622-1627, the host namespace is `localhost`). A separate file such as `config_db0.json` has no namespace key, so no file is validated, and step 3 does not stop: the services stop (L2098) and the invalid file is loaded. So on a 202511 multi-ASIC DUT, the test expects that the reload ran: the PIDs of `vlanmgrd` and `orchagent` in the damaged namespace change.
  - Why `-f` and a file name: without `-f`, the command first checks that the system is up and that `swss` has been active for more than 120 seconds, and otherwise exits with 1 and `SwSS container is not ready. Retry later or use -f to avoid system checks` (master L1364-1379, L2372-2379). TC-8.3 and TC-8.4 restart `swss`, so step 3 could stop there and never reach the YANG check. Without a file name, the saved file is validated only on master and only without `-f` (L2413-2455, since [sonic-net/sonic-utilities#4521](https://github.com/sonic-net/sonic-utilities/pull/4521)). On a 202511 image, `config reload -y` without a file name stops the services and loads the invalid file.
  - Where step 3 stops, the PIDs of `vlanmgrd` and `orchagent` are the same, and CONFIG_DB is unchanged: the reload did not run.
  - After step 4, the saved files are byte-identical to the backup, and the rows are the same as in the snapshot. No `config reload` is needed, because the stopped reload changed nothing. If step 3 does not stop (an image without the validation, or 202511 on a multi-ASIC DUT), the teardown restores the backup and runs `config_reload`.
  - The test does not use the sonic-mgmt `config_reload()` for step 3. It runs `config reload -y -f` without a file name when the image supports it, which skips the validation (`tests/common/config_reload.py` L447-452), and then its own YANG check fails (`yang_validate=True` by default, L364, L538-542). The test runs the command with `duthost.shell(..., module_ignore_errors=True)`.
- **Loganalyzer:** `bad_level` adds the TC-4.1 pattern to the ignore list.
- **Not pre-validated.** It writes `config_db.json` on the DUT. The validation of a given file is on master and on 202511 (`config/main.py` L1613, L1632, L2087-2093 on the 202511 branch); on a multi-ASIC DUT, 202511 validates no separate `config_db<N>.json` (see step 3).

### 9. Upgrade

#### TC-9.1 `db_migrator` moves the LOGLEVEL DB rows

- **Steps (lab DUT only):**
  1. Write to the LOGLEVEL DB (database 3): `orchagent:orchagent` with `LOGLEVEL` `DEBUG` and `LOGOUTPUT` `SYSLOG`, `SAI_API_BUFFER:SAI_API_BUFFER` with `SAI_LOG_LEVEL_ERROR` and `SYSLOG`, and a `JINJA2_CACHE` key.
  2. Set STATE_DB `WARM_RESTART_ENABLE_TABLE|system` `enable` to `true`. Record `VERSIONS|DATABASE`.
  3. Load `db_migrator.py` as a module and call `DBMigrator(None).version_3_0_5()`.
  4. Restore `VERSIONS|DATABASE` and STATE_DB, and delete the test rows.
- **Expected:**
  - After step 3, `LOGGER|orchagent` is `{LOGLEVEL: DEBUG, LOGOUTPUT: SYSLOG}` and `LOGGER|SAI_API_BUFFER` is `{LOGLEVEL: SAI_LOG_LEVEL_ERROR, LOGOUTPUT: SYSLOG}` (L1206-1219). The key is split at `:` and the second part is the component.
  - The LOGLEVEL DB has no key left, including `JINJA2_CACHE`, because the `finally` block deletes every key (L1224-1225).
  - `VERSIONS|DATABASE` is `version_3_0_6` (L1226-1227).
- **Not pre-validated.** It changes the database version and the LOGLEVEL DB on the DUT. A real warm upgrade from an image older than version 3_0_5 is the better test, if such an image is available (Q9).
- **HLD manual test:** After a warm upgrade, the LOGLEVEL DB has no `LOGGER` keys, and CONFIG_DB has them (HLD section 9.2).

#### TC-9.2 `db_migrator` edge cases

- **Parametrize:** `case` takes:
  - `no_warm`: `WARM_RESTART_ENABLE_TABLE|system` `enable` is not `true`
  - `no_logoutput`: a key with only `LOGLEVEL`
  - `existing_row`: `LOGGER|orchagent` already exists with `INFO`
- **Expected:**
  - `no_warm`: no row is migrated and no LOGLEVEL DB key is deleted (L1204-1206).
  - `no_logoutput`: `fvs[logoutput_field]` raises a `KeyError`, so no field of the row is written. `db_migrator` logs a warning `Error occurred during LOGLEVEL_DB migration for <error>. Ignoring key <key>` (the format puts the error where the text says component, L1221-1223), and still deletes the key.
  - `existing_row`: the CONFIG_DB row gets the LOGLEVEL DB values (`set` overwrites). This is the HLD downgrade scenario 3 (section 7).
- **Not pre-validated.**

### 10. Multi-ASIC and Chassis

#### TC-10.1 The wrapper needs `-n`

- **Parametrize:** `args` takes `-p` and `-n 0 -p` on every DUT, and `-n <NUM_ASIC> -p` on a multi-ASIC DUT.
- **Expected:**
  - Multi-ASIC, `-p` without `-n`: the wrapper prints `Usage: <command> -n [0 to N-1] [OPTION]...` on stderr, and exits with 1.
  - Multi-ASIC, `-n 0 -p`: the output is the rows of `asic0` and the exit code is 0.
  - Multi-ASIC, `-n <NUM_ASIC> -p`: the usage message and the exit code 1.
  - Single-ASIC, `-n 0 -p`: the binary gets `-n` and prints `invalid option -- 'n'`, `Invalid option`, and exits with 1 (the same path as `-x` in TC-3.1).
- **Not pre-validated.** The DUT is single-ASIC. The expected results come from the wrapper script.

#### TC-10.2 Per ASIC namespace

- **Parametrize:** `asic` takes every ASIC of the DUT.
- **Steps:**
  1. Read `LOGGER|*` in each namespace with `sonic-db-cli -n asic<N> CONFIG_DB`, and in the host CONFIG_DB.
  2. Run `swssloglevel -n <asic> -l DEBUG -c vlanmgrd`, run the DEBUG check, and restore.
- **Expected:**
  - Each namespace has its own rows for its swss, syncd, teamd, and bgp components. The host CONFIG_DB has the rows of host-level components (to be confirmed).
  - The DEBUG level changes only the row of `<asic>`, and only the lines tagged with the container of that ASIC (for example `swss<N>#vlanmgrd:`). The other namespaces and the host are unchanged.
  - On a `t2` chassis, the test runs on each card, and a change on one card does not change another.
- **Not pre-validated.**

### 11. Test Safety

#### TC-11.1 The fixture restores after a failure

- **Steps:** A test that uses the `logger_rows` fixture sets `vlanmgrd` to DEBUG, creates the scratch row `ll_test_comp`, and then fails (raises). Run it in a nested pytest run.
- **Expected:** After the nested run, every snapshot row is byte-identical to the snapshot (compare `HGETALL` output with the field order), the scratch row is deleted, and `swssloglevel -p` shows no row that is not at the snapshot level. If a row cannot be restored, the fixture raises an error that names the row and shows the diff.

#### TC-11.2 The DEBUG window is short

- **Steps:** Set `vlanmgrd` to DEBUG, run the DEBUG check, and count the `swss#vlanmgrd:` lines for 10 seconds.
- **Expected:** The DEBUG window is at most 15 seconds. The rate is about 5 lines per second on an idle DUT (53 lines in 10 seconds on the DUT), and the lines contain no `ERR` text, so loganalyzer does not match them. The test fails if the rate is more than 100 lines per second, which is a sign that another component is at DEBUG.

## Requirements Traceability

R1 to R9 are from the HLD (sections 2, 3, 5, 6, 8, and 9). R10 to R13 come from the implementation and from the need to keep a shared DUT safe.

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | The `LOGGER` table in CONFIG_DB holds `LOGLEVEL` and `LOGOUTPUT` of every component, with the default `NOTICE` (HLD 3.1.1, 3.1.2). | TC-1.1, TC-1.2, TC-8.4 |
| R2 | `swssloglevel` writes the CONFIG_DB table, with `-p`, `-c`, `-a`, `-s`, and `-d` (HLD 3.1.2). | TC-1.2, TC-2.2 to TC-2.6, TC-3.1 |
| R3 | A change takes effect in the running component without a restart (HLD 3.1.4, 3.2). | TC-2.1, TC-2.2, TC-2.4, TC-6.1 |
| R4 | `LOGOUTPUT` is stored and persistent, and selects syslog, stdout, or stderr (HLD 3.1.1, 3.2). | TC-4.2, TC-5.1, TC-8.1 |
| R5 | The user makes the level persistent with `config save` (HLD 3.1.3, 9.2). | TC-8.1, TC-8.5 |
| R6 | Without `config save`, the level is not persistent across `config reload` and cold reboot (HLD 5, 9.2). A fast reboot keeps it, because CONFIG_DB comes from the Redis dump (the HLD says it is lost). | TC-8.2, TC-8.5 |
| R7 | Warm and fast reboot are not impacted, and the level persists across warm and fast reboot, with or without `config save` (HLD 2, 6). | TC-8.5, TC-8.6 |
| R8 | The YANG model validates the table, through GCU and when `config reload` loads a saved file (HLD 8, 9.1). | TC-6.1 to TC-6.3, TC-8.7 |
| R9 | A warm upgrade moves the LOGLEVEL DB rows to CONFIG_DB (HLD 6.1, 9.2). | TC-9.1, TC-9.2 |
| R10 | Invalid CLI input and invalid CONFIG_DB data are rejected or handled without breaking the component. | TC-3.1, TC-4.1 to TC-4.3 |
| R11 | `require_manual_refresh` and `config syslog level` are consistent with the logger that owns the row. | TC-7.1, TC-7.2 |
| R12 | The level is handled per ASIC namespace. | TC-10.1, TC-10.2 |
| R13 | Tests that change a level leave the rows as they found them. | TC-11.1, TC-11.2 |

## Topology Applicability Matrix

| Test case | Any physical | Multi-ASIC | t2 chassis | KVM |
| --------- | ------------ | ---------- | ---------- | --- |
| TC-1.1, TC-1.2 | Y | Y (per namespace) | Y (per card) | Y |
| TC-2.1 to TC-2.6 | Y | Y (with `-n`) | Y | Y |
| TC-3.1 | Y | Y (with `-n`) | Y | Y |
| TC-4.1 to TC-4.3 | Y | Y | Y | Y |
| TC-5.1 | Y | Y | Y | Y |
| TC-6.1 to TC-6.3 | Y | Y | Y | Y |
| TC-7.1, TC-7.2 | Y | Y | Y | Y |
| TC-8.1 to TC-8.4, TC-8.7 | Y | Y | Y | Y |
| TC-8.5, TC-8.6 | Y | Y | Y | N |
| TC-9.1, TC-9.2 | Y (lab) | Y (lab) | Y (lab) | Y (lab) |
| TC-10.1 | Y (single-ASIC case) | Y | N | Y (single-ASIC case) |
| TC-10.2 | N | Y | Y | N |
| TC-11.1, TC-11.2 | Y | Y | Y | Y |

## Automation Notes

- **Location:** A new module `tests/syslog/test_persistent_loglevel.py` and a helper module `tests/syslog/loglevel_utils.py`, next to `syslog_utils.py`. Reboot test cases (TC-8.5, TC-8.6) call the existing reboot helpers, or add a before and after check to the existing reboot and warm-reboot tests, instead of adding new reboots.
- **Shared fixture:** The module reuses `tests/common/helpers/logger_row.py` from [sonic-mgmt#29411](https://github.com/sonic-net/sonic-mgmt/pull/29411) (`save_logger_row`, `set_log_level`, `restore_logger_row`, `logger_row_exists`) as soon as it merges. Until then, `loglevel_utils.py` has a copy with the same names and signatures, so that the switch is one import. The helper writes with `sonic-db-cli`, so it works on images with and without the STATE_DB `LOGGER_TABLE`.
- **`logger_rows` fixture:** A function-scoped fixture that:
  - reads every `LOGGER|*` row (`HGETALL`, and the field order) in every namespace before `yield`;
  - in a `finally` block, writes back every saved row with one HSET (and `HDEL` for extra fields), deletes the rows that the test created (names start with `ll_test_`), and compares the final rows to the snapshot;
  - does not delete rows that a daemon created while the test ran, and does not use `swssloglevel -d` to restore, because `-d` rewrites every row (N1).
- **Teardown order:** The persistence test cases request a `config_db_backup` fixture before `logger_rows`, so that pytest tears down `logger_rows` first and the backup restore (`config_reload` from the saved file) runs last. TC-8.5 and TC-8.6 restore the backup even when the reboot fails.
- **DEBUG limit:** Every helper that sets a DEBUG level takes a maximum duration (15 seconds) and restores in `finally`. A module fixture at the end of the module checks that no row has `DEBUG` or `SAI_LOG_LEVEL_DEBUG`.
- **Log check:** The helper writes a `logger -t LOGLEVEL_TEST <marker>` line, reads syslog after the marker with `sudo`, and counts the lines with the tag of the container (`swss#vlanmgrd:`, or `swss<N>#vlanmgrd:` on multi-ASIC). It does not use `sudo wc -l < /var/log/syslog`.
- **`-p` parser:** The helper reads the levels from CONFIG_DB. It parses `-p` with the 30-character key field (N2).
- **Multi-ASIC:** The helper uses `duthost.asics`, `asichost.sonic_db_cli`, and `swssloglevel -n <asic_index>`, as the ECMP and PFC watchdog tests do.
- **Loganalyzer:** TC-4.1 and TC-4.2 add the two ERROR patterns to the ignore list for their test only, because `loganalyzer_common_match.txt` matches `" ERR "`. The DEBUG lines of `vlanmgrd` (`:> select: enter`, `:< select: exit`, `select timeout`) do not match the common patterns.
- **Image variants:** The row checks that depend on N7 use one helper, `rows_are_written_by_daemons(duthost)`, that returns false when STATE_DB has `LOGGER_TABLE` keys. The marks are removed when the open pull requests merge.
- **Syslog rate limit:** With the defaults, the rate limit does not drop the DEBUG lines. A container allows 20000 messages in 300 seconds for each process (sonic-buildimage `files/build_templates/init_cfg.json.j2` L182-188, `files/image_config/rsyslog/rsyslog-container.conf.j2` L27), and `vlanmgrd` at DEBUG writes about 1500 lines in 300 seconds. The DEBUG check is skipped, with a message, only when `config syslog rate-limit-container` sets a lower limit for `swss`.
- **Restarts:** No test case restarts one `swss` process alone (TC-8.3). After a `swss` restart, the test checks the critical processes and the VLAN IP addresses, and runs `config_reload` in teardown if they are not back.
- **Saved file:** Only TC-8.1, TC-8.5, and TC-8.7 run `config save`, each with the `config_db_backup` fixture. No test case runs `config save` while a scratch row without `LOGLEVEL` or an invalid value exists, except TC-8.7.
- **Follow-up:** `tests/fdb/test_fdb_mac_move.py` (N8, Q6), `tests/pfcwd/test_pfcwd_timer_accuracy.py`, and the redfish test can move to the shared fixture in a separate pull request.
- **Pre-validation:** On a Broadcom-based single-ASIC DUT running `SONiC.202511I20261217004920`, using only `vlanmgrd` (and a same-value write to `SAI_API_DASH_ACL`), the following were run with ad hoc commands:
  - TC-1.1 and TC-1.2 (read-only), and the `swssloglevel -h` check
  - TC-2.1, TC-2.2 (`DEBUG` and `NOTICE`), TC-2.3 (exit code and row), TC-2.4 (same-value write), and TC-2.6 (`-d` with `vlanmgrd` at DEBUG)
  - TC-3.1 (14 inputs)
  - TC-4.1 and TC-4.2 (`BOGUS`)
  - TC-6.1 (dry run), TC-6.2 and TC-6.3 (dry run)
  - TC-7.1 (read-only), and the `config syslog level --help` check
  - The saved `config_db.json` had the same 97 rows as CONFIG_DB. All 97 `LOGGER` rows were byte-identical before and after.

  The other test cases need `config reload`, a restart, a reboot, a write to all rows, a row deletion, a multi-ASIC DUT, or an old image, and were not pre-validated.

## Open Questions for Reviewers

Q3, Q7, Q8, Q10, and Q11 were answered in the review of revision 0.1. The answers are now in the plan: Q3 in N4 and TC-6.3, Q7 in TC-5.1, Q8 in TC-2.4, Q10 in [Automation Notes](#automation-notes), and Q11 in TC-7.2. The open questions keep their numbers.

- **Q1 Default rows (N7):** The open pull requests ([sonic-swss-common#1303](https://github.com/sonic-net/sonic-swss-common/pull/1303) and the related ones in N7) stop daemons from writing default rows. The plan tests the effective level with `swssloglevel -p`, and tests the row only on images without them. Is that the right order, and will the tests be written for both images?
- **Q2 `-d` with other options (N1):** Should `swssloglevel -d -c <component>` reset only that component, or be rejected? Today it resets every row. The pull request that adds `-r` (delete a row) rejects the combination `-d -r`.
- **Q4 Row deletion (N5):** Is it intended that a running component ignores the deletion of its row (`common/logger.cpp` L261)? The open pull request changes this.
- **Q5 Multi-ASIC migration (N9):** `db_migrator` reads the LOGLEVEL DB of the host and writes to the CONFIG_DB of the namespace. For a multi-ASIC warm upgrade, are the rows of each namespace migrated? TC-9.1 needs a multi-ASIC image to answer this.
- **Q6 Old LOGLEVEL DB in tests (N8):** `tests/fdb/test_fdb_mac_move.py` writes the orchagent level to the LOGLEVEL DB, and the logger no longer reads it. Should the test move to CONFIG_DB (and to the shared fixture)?
- **Q9 Upgrade images:** Is there an image older than `db_migrator` version 3_0_5 for the warm-upgrade test? If not, TC-9.1 stays an isolated call of `version_3_0_5()`. Are the downgrade scenarios of HLD section 7 still supported, and is there a downgrade test infrastructure?

## References

- [Persistent log level HLD](https://github.com/sonic-net/SONiC/blob/master/doc/logging/persistent_logger/persistent_loglevel.md)
- [sonic-swss-common common/loglevel.cpp](https://github.com/sonic-net/sonic-swss-common/blob/master/common/loglevel.cpp), [common/logger.cpp](https://github.com/sonic-net/sonic-swss-common/blob/master/common/logger.cpp), [common/logger.h](https://github.com/sonic-net/sonic-swss-common/blob/master/common/logger.h), [common/loglevel.h](https://github.com/sonic-net/sonic-swss-common/blob/master/common/loglevel.h)
- [sonic-swss-common tests/logger_ut.cpp](https://github.com/sonic-net/sonic-swss-common/blob/master/tests/logger_ut.cpp) and [tests/loglevel_ut.cpp](https://github.com/sonic-net/sonic-swss-common/blob/master/tests/loglevel_ut.cpp)
- [sonic-logger.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-logger.yang) and the [YANG model test](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/tests/yang_model_tests/tests/logger.json)
- [swssloglevel host wrapper](https://github.com/sonic-net/sonic-buildimage/blob/master/dockers/docker-orchagent/base_image_files/swssloglevel)
- [sonic-py-common syslogger.py](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-py-common/sonic_py_common/syslogger.py)
- [sonic-utilities config/syslog.py](https://github.com/sonic-net/sonic-utilities/blob/master/config/syslog.py) (`config syslog level`) and [scripts/db_migrator.py](https://github.com/sonic-net/sonic-utilities/blob/master/scripts/db_migrator.py) (`version_3_0_5`)
- [Python logger enhancement HLD](https://github.com/sonic-net/SONiC/blob/master/doc/syslog/python-logger-enhancement.md) (`require_manual_refresh`)
- [sonic-swss-common#1303](https://github.com/sonic-net/sonic-swss-common/pull/1303): Do not write a daemon's default LOGGER row into CONFIG_DB (open)
- [sonic-mgmt#29411](https://github.com/sonic-net/sonic-mgmt/pull/29411): Restore LOGGER rows the way the test found them (open)
- [sonic-mgmt#28398](https://github.com/sonic-net/sonic-mgmt/pull/28398): Wait for runtime LOGGER readiness (merged)
- [Generic Config Updater HLD](https://github.com/sonic-net/SONiC/blob/master/doc/config-generic-update-rollback/Json_Patch_Ordering_using_YANG_Models_Design.md)
