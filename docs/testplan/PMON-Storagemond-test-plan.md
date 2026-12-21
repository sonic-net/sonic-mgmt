# Storage Monitoring Daemon (stormond) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/18/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review: branch differences for 202511, 202605, 202611, and master (TC-3.4, TC-2.6, N5); STORAGE_INFO kept on fast and warm reboot (N7, TC-6.3, TC-6.4); N6 reset for a disk without a class; KVM and Rust file writes (TC-7.4, TC-8.3); Python to Rust switch (TC-7.3); eMMC temperature; full links; answers to Q2, Q3, Q5 to Q8, Q11 |
| 0.3 | 12/21/2026 | Khozema Miyaji | Address review: N7 also covers each later fast, warm, or express reboot while the restored `FSSTATS_SYNC` row stays; new N14 and TC-2.6 case for an idle disk after a cold boot (`202611` and master), which section 6 leaves out of its file-baseline formula; TC-7.3 step 1 saves the Rust selection with a `config_db.json` backup and checks that Rust runs after the reboot; the Python known issues use `pytest.xfail()` in the test after the other checks, not a conditional mark (Automation Notes, TC-3.4, TC-5.6, TC-6.3); link [sonic-platform-daemons#909](https://github.com/sonic-net/sonic-platform-daemons/pull/909) from N4 and Q2 |
| 0.4 | 12/22/2026 | Khozema Miyaji | Link the filed issues: [sonic-platform-daemons#1046](https://github.com/sonic-net/sonic-platform-daemons/issues/1046) (N14, TC-2.6) and [sonic-platform-daemons#1047](https://github.com/sonic-net/sonic-platform-daemons/issues/1047) (N4, Q2, TC-3.4) |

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
| stormond | The Storage Monitoring Daemon in the `pmon` container. The HLD calls it `storagemond`. The program, the syslog tag, and the supervisord program name are `stormond` |
| Python stormond | `/usr/local/bin/stormond` from `sonic-stormond` in sonic-platform-daemons. It is the default |
| Rust stormond | `/usr/bin/stormond` from the `sonic-stormond-rs` package (crate `crates/stormond`), merged with [sonic-platform-daemons#919](https://github.com/sonic-net/sonic-platform-daemons/pull/919). It runs only when the image selects it |
| Disk | A block device in `/sys/block` that stormond tracks. Its name is the key of a `STORAGE_INFO` row, for example `sda`, `nvme0n1`, or `mmcblk0` |
| `STORAGE_INFO` | STATE_DB table. One row `STORAGE_INFO\|<disk>` per disk, and one row `STORAGE_INFO\|FSSTATS_SYNC` |
| `STORMOND_CONFIG` | CONFIG_DB table with one row `STORMOND_CONFIG\|INTERVALS` and the fields `daemon_polling_interval` and `fsstats_sync_interval` |
| Polling interval | Time between two updates of the dynamic fields. Default 3600 seconds |
| Sync interval | Time between two writes of the fsstats file. Default 86400 seconds |
| fsstats file | `/usr/share/stormond/fsio-rw-stats.json` in `pmon`. It is a bind mount of `/host/pmon/stormond/fsio-rw-stats.json` on the host, so it survives a reboot |
| Latest counters | `latest_fsio_reads` and `latest_fsio_writes`: the file system I/O counters of the disk from `/proc/diskstats`. The kernel resets them at boot |
| Total counters | `total_fsio_reads` and `total_fsio_writes`: the lifetime counters that stormond keeps across restarts and reboots |
| Baseline | The saved values that stormond adds to the latest counters to compute the total counters: the STATE_DB row (after a daemon restart), the fsstats file (after a reboot), or none (first start) |
| Skip flag | `skip_stormond` in the platform file `pmon_daemon_control.json`. When it is `true`, the pmon supervisord configuration has no `stormond` program |
| GCU | Generic Config Updater (`config apply-patch`), which validates the resulting CONFIG_DB against the SONiC YANG models |

## Introduction

### Objective

Most SONiC switches boot from a flash disk (SATA SSD, NVMe, eMMC, or USB). A worn or failing disk makes the switch fail in ways that are hard to debug. stormond reads the health of each disk and its I/O counters, and publishes them to STATE_DB, so that operators and telemetry can see a disk wear out before it fails.

This test plan validates that stormond:

1. runs in `pmon` on every platform that does not set the skip flag, and does not run where the flag is set;
2. publishes one `STORAGE_INFO` row per supported disk, with the documented fields and values that agree with the platform utilities (`ssdutil`, `/proc/diskstats`);
3. uses the polling and sync intervals from CONFIG_DB `STORMOND_CONFIG|INTERVALS`, uses the defaults when the row is missing, and survives invalid values;
4. keeps the total counters correct (no loss, no double counting, never decreasing) across a daemon stop, SIGTERM, SIGKILL, `pmon` restart, `config reload`, and cold, soft, fast, and warm reboot;
5. writes the fsstats file on the sync interval and on SIGTERM, and handles a missing or corrupt file;
6. behaves the same in the Python and Rust implementations, apart from the documented differences;
7. handles each disk type (SATA, NVMe, eMMC, USB) and a platform without a supported disk (KVM).

## Feature Overview

### Data model

STATE_DB, one row per disk (field names from the code; the HLD schema says `temperature_celsius`, see N1):

```text
STORAGE_INFO|<disk>
    device_model        static, read once at start
    serial              static, read once at start
    firmware            dynamic, every polling interval
    health              dynamic, percent
    temperature         dynamic, Celsius
    latest_fsio_reads   dynamic, /proc/diskstats since boot
    latest_fsio_writes  dynamic, /proc/diskstats since boot
    total_fsio_reads    dynamic, lifetime
    total_fsio_writes   dynamic, lifetime
    disk_io_reads       dynamic, from S.M.A.R.T.
    disk_io_writes      dynamic, from S.M.A.R.T.
    reserved_blocks     dynamic, from S.M.A.R.T.
    last_sync_time      dynamic, "%Y-%m-%d %H:%M:%S"

STORAGE_INFO|FSSTATS_SYNC
    successful_sync_time  time of the last write of the fsstats file
    boot_id               Rust only: /proc/sys/kernel/random/boot_id of that write
```

CONFIG_DB (YANG model `sonic-stormond-config`):

```text
STORMOND_CONFIG|INTERVALS
    daemon_polling_interval   uint32, range 1..4294967295, default 3600
    fsstats_sync_interval     uint32, range 1..4294967295, default 86400
```

fsstats file (one object per disk, plus the time of the write):

```text
{"<disk>": {"latest_fsio_reads": "..", "latest_fsio_writes": "..",
            "total_fsio_reads": "..", "total_fsio_writes": ".."},
 "successful_sync_time": "YYYY-MM-DD HH:MM:SS"}
```

### Data path

```text
 /sys/block/<disk>  -> StorageDevices (sonic_platform_base.sonic_storage)
                         sd* or nvme* on an ata/nvme path -> SsdUtil
                         sd* on a usb path                -> UsbUtil
                         mmcblk*                          -> EmmcUtil
                         anything else                    -> no object, no row
        |
        v
 stormond start: read STATE_DB baseline, read fsstats file, choose baseline
        |         publish static fields (device_model, serial)
        v
 loop: read CONFIG_DB intervals -> publish dynamic fields -> wait polling interval
        |                                     -> sync fsstats file when due
        v
 SIGTERM/SIGINT: write fsstats file + FSSTATS_SYNC, exit 128+signal
```

### Behaviors from the source

The source references are pinned: sonic-platform-daemons `01c973a2`, sonic-platform-common `e314079d`, sonic-buildimage `5ac5cce5`, SONiC `e7a41e21`. Full links are in [References](#references).

| Behavior | Source |
| -------- | ------ |
| Defaults: polling 3600 seconds, sync 86400 seconds. The fsstats file is `/usr/share/stormond/fsio-rw-stats.json`. | `sonic-stormond/scripts/stormond` L32-35 |
| The intervals are read from `STORMOND_CONFIG\|INTERVALS` at the start of every loop, so a change applies after the current wait ends, without a restart. A missing row or field means the default. A value that `int()` cannot parse logs `Failed to retrieve CONFIG_DB intervals: <error>` (ERR) and `Intervals in use: ...`, and keeps the previous values. Every successful read logs `Polling Interval set to <n> seconds` and `FSIO JSON file Interval set to <n> seconds` (NOTICE). | `get_configdb_intervals`, `stormond` L126-147; called from `run` L422-426 |
| Python does not check the range. `0` or a negative polling interval makes `stop_event.wait()` return at once, so the loop runs without a pause (N4). | `stormond` L431 |
| Disks: every entry of `/sys/block` whose name does not contain `loop` or `boot`. A disk that no utility class handles gets no object, and stormond logs `... does not have an instantiated object ...` (NOTICE) and writes no row. | `storage_devices.py` `_get_storage_devices`, `_storage_device_object_factory`; `stormond` L311-319, L338-342 |
| STATE_DB baseline check: the number of `STORAGE_INFO\|*` keys must be the number of disks plus one (`FSSTATS_SYNC`), and the four FSIO fields must be set. Otherwise stormond does not use the STATE_DB baseline. | `_load_fsio_rw_statedb`, `stormond` L205-231 |
| Baseline choice: STATE_DB if valid; else the fsstats file if valid; else none. With STATE_DB: `total = saved_total + (latest - saved_latest)`. With the file: `total = file_total + latest`. With none: `total = latest`. | `_determine_sot` L234-260, `_reconcile_fsio_rw_values` L265-298 |
| When both latest counters of a disk are 0, stormond logs `FSIO counters unavailable for <disk>. Retaining last known-good FSIO values.` (WARNING) and publishes the saved values. | `stormond` L370-375 |
| The fsstats file is written when the time since the last write is more than the sync interval, or less than one polling interval from it. A write updates `STORAGE_INFO\|FSSTATS_SYNC` `successful_sync_time`. | `run` L440-445, `sync_fsio_rw_json` L176-199 |
| SIGTERM and SIGINT: log `Caught signal '<SIG>'`, write the fsstats file and `FSSTATS_SYNC`, log `Exiting with <SIG>`, and exit with 128 + signal (143 for SIGTERM). SIGHUP is logged as `Caught signal 'SIGHUP' - ignoring...`. SIGKILL writes nothing. The rows stay in STATE_DB. | `signal_handler`, `stormond` L397-418 |
| `last_sync_time` and `successful_sync_time` use `datetime.fromtimestamp()`, which is local time. The HLD says UTC (N2). | `get_formatted_time`, `stormond` L120-121 |
| supervisord: `command=/usr/local/bin/stormond`, `autorestart=unexpected`, `startsecs=10`, default `startretries` (3), no `delay` dependency. The program exists only when `skip_stormond` is not set. | `docker-pmon.supervisord.conf.j2` L301-314 |
| YANG: both intervals are `uint32` with range `1..4294967295`. | `sonic-stormond-config.yang` |
| Rust: same STATE_DB fields and log messages. It refuses a polling interval of 0 (`daemon_polling_interval must be greater than zero`) and negative values, logs the intervals now in use after a partial failure, adds `boot_id` to `FSSTATS_SYNC` and to the fsstats file, uses the file instead of STATE_DB when the STATE_DB baseline is from another boot or has no `boot_id`, and exits with 127 when the storage utility cannot load. It writes the file only when `/sys/block` has an entry after the filter. An entry without a class (for example KVM `vda`) is reported with `available=False` and is still added to the disks to sync, so the periodic and the exit syncs write it with `null` counters. | `crates/stormond/src/main.rs` L71, L124-176, L341-346, L367, L394; `fsio.rs` L43, L149, L332; `sonic_platform_api/_escape_hatch.py` L714; crate `README.md` L6-8, L33-37 |

### Branch differences

The behaviors above are from master. The release branches build older sonic-platform-daemons commits (the submodule pointer of each sonic-buildimage branch on 12/19/2026). The test cases expect the result of the branch of the image under test.

| Behavior | `202511` (`9456e469`) | `202605` (`80cc6c3d`) | `202611` (`6224bc86`) | master (`01c973a2`) |
| -------- | --------------------- | --------------------- | --------------------- | ------------------- |
| Interval that `int()` cannot parse (`abc`, `60.5`, empty) | No `try`: `int()` raises `ValueError` out of `run()` ([`stormond` L112-118](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-stormond/scripts/stormond#L112-L118), called from [`run` L369-394](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-stormond/scripts/stormond#L369-L394)), and stormond exits with 1 at the next loop and then at each start. No `Failed to retrieve` or `Intervals in use` line, so N5 does not apply | `Failed to retrieve CONFIG_DB intervals` (ERR), previous intervals kept ([sonic-platform-daemons#730](https://github.com/sonic-net/sonic-platform-daemons/pull/730)) | as `202605` | as `202605` |
| Both latest counters of a disk are 0 | No WARNING; the latest counters are published as 0 and the totals are computed from the baseline with them. For an idle disk this keeps the totals; after a counter read failure (FSRO) the totals go down | as `202511` | `FSIO counters unavailable ...` (WARNING), last values kept ([sonic-platform-daemons#886](https://github.com/sonic-net/sonic-platform-daemons/pull/886)); after a cold boot, an idle disk gets totals 0 (N14) | as `202611` |
| Polling interval `0` or negative (N4) | Accepted, loop without a pause | as `202511` | as `202511` | as `202511` |

On `202511`, after the `ValueError` supervisord starts stormond again (`autorestart=unexpected`). When the time from the spawn to the first loop is less than `startsecs=10` seconds, each start counts as a failed start, and after 3 retries the program is `FATAL` and stays stopped until `supervisorctl start stormond`. The reviewer ran the `9456e469` script offline with `abc`: it ended after 0.5 seconds with `ValueError: invalid literal for int() with base 10: 'abc'` and exit code 1.

## Existing Coverage and Gap Analysis

| Item | State | What it covers | Gap that this plan fills |
| ---- | ----- | -------------- | ------------------------ |
| sonic-mgmt `master` (`d656d3d7`) | - | No stormond test and no stormond plan. `tests/common/db_comparison.py` L152-159 ignores the volatile `STORAGE_INFO` fields. `loganalyzer_common_ignore.txt` L190 ignores `Exec format error: 'iSmart'` ([sonic-mgmt#16301](https://github.com/sonic-net/sonic-mgmt/pull/16301)). `docs/testplan/PMON-Services-Daemons-test-plan.md` does not list stormond. | Everything below |
| [sonic-mgmt#14191](https://github.com/sonic-net/sonic-mgmt/pull/14191) | Open, not merged. Last change by the author 2024-08-23. One approval, dismissed | Plan by the HLD author: start with default and custom intervals, bind mount, cold, soft, and warm reboot, crash before and after a reboot | No check of the field values or of the counter arithmetic (only "values are logged"), no invalid configuration, no YANG or GCU, no SIGTERM, SIGHUP, or `pmon` restart without a reboot, no skip flag or platform applicability, no disk types, no Rust. It says that a restart is needed for an interval change, but the code reads the intervals every loop (N3) |
| [sonic-mgmt#15681](https://github.com/sonic-net/sonic-mgmt/pull/15681) | Open, not merged. Last commit 2024-11-22. The pre-commit check failed, and there is no review | `tests/platform_tests/daemon/test_stormond.py` for [sonic-mgmt#14191](https://github.com/sonic-net/sonic-mgmt/pull/14191): 9 tests (`test_init_state_default_intervals`, `test_init_state_custom_intervals`, `test_running_state`, `test_fsstats_sync`, `test_crash_before_planned_reboot`, and after cold, soft, fast, and warm reboot). It passed on SN3800 and 7260CX3 | Deletes the fsstats file without a backup (L83-84), so a DUT that reboots before the next sync loses its lifetime totals. Calls `test_reboot.test_*_reboot` test functions directly. Checks only `is not None` and `>=`, so it does not find a double count (N6) or a wrong delta. `pkill -f /usr/local/bin/stormond` does not match Rust stormond. Uses `redis-cli -n 4` and `-n 6`. No check of the skip flag (`check_pmon_daemon_enable_status`), no negative test |
| [sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607) | Open, active (2026-12) | `PMON_DAEMON` choice of the Python or Rust implementation for several daemons, stormond among them | Does not check what stormond publishes. This plan reuses its selection helpers for section 7 and does not repeat its checks |

This plan is meant to replace [sonic-mgmt#14191](https://github.com/sonic-net/sonic-mgmt/pull/14191) as the reviewed plan. The tests of [sonic-mgmt#15681](https://github.com/sonic-net/sonic-mgmt/pull/15681) are the starting point for the automation: section 4 of [Automation Notes](#automation-notes) lists the changes they need. Credit for the first plan and tests goes to their author.

## Scope

### In scope

- The `stormond` program in `pmon`: start, skip flag, supervisord restart policy, signals.
- STATE_DB `STORAGE_INFO|<disk>` and `STORAGE_INFO|FSSTATS_SYNC`: keys, fields, values, update period.
- CONFIG_DB `STORMOND_CONFIG|INTERVALS`: defaults, live change, invalid values, YANG through GCU, `config save` and `config reload`.
- The fsstats file: bind mount, content, periodic and SIGTERM write, missing and corrupt file.
- The total counters across daemon restart, `pmon` restart, `config reload`, and cold, soft, fast, and warm reboot.
- Python and Rust implementations, and the switch between them.
- SATA SSD, NVMe, eMMC, and USB disks, and a platform without a supported disk (KVM).

### Out of scope

- The selection mechanics of `PMON_DAEMON` and `show pmon-daemon` (covered by [sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607)).
- The `ssdutil` and `show platform ssdhealth` CLI, except as a reference value in TC-2.3.
- Correctness of the vendor S.M.A.R.T. values (health and temperature are compared with `ssdutil`, not with the disk datasheet).
- Disk failure injection (read-only file system, removed disk). TC-2.6 covers only the code path that a test can reach without breaking the disk.
- The unit and parity tests of sonic-platform-daemons.

## Current Implementation Notes

Notes found by reading the source and by read-only probes on a DUT (see [Automation Notes](#automation-notes) for the DUT). They are referenced from the test cases as N1 to N14.

- **N1 HLD and code differ.** The HLD schema has `temperature_celsius`, the code writes `temperature`. The HLD says that USB disks are not supported, but `StorageDevices` creates a `UsbUtil` for them and the DUT has a USB row. The HLD log examples are INFO, the code logs at NOTICE.
- **N2 Time zone.** `last_sync_time` and `successful_sync_time` are local time (`datetime.fromtimestamp`). The HLD says UTC. They are the same only when the DUT time zone is UTC (as on the DUT).
- **N3 Live interval change.** The intervals are read at the start of each loop, after the wait of the previous polling interval. A change from 3600 to 60 seconds applies after up to 3600 seconds, unless the daemon is restarted. The HLD says this ("applied in the subsequent cycle").
- **N4 No range check in Python.** `daemon_polling_interval` `0` or a negative number is accepted, and `stop_event.wait()` returns at once, so stormond reads every disk in a loop without a pause. YANG refuses these values, but `sonic-db-cli` and a `config_db.json` load do not use YANG. Rust refuses them. This is the same on `202511`, `202605`, `202611`, and master. Not run on the shared DUT; the reviewer ran the master script offline with `0` (fake disks, without `smartctl`), and it polled 1734 times in 2 seconds. Python should refuse a value lower than 1 (Q2); [sonic-platform-daemons#909](https://github.com/sonic-net/sonic-platform-daemons/pull/909) (open) adds this check (an invalid value falls back to the default with a warning). Issue: [sonic-platform-daemons#1047](https://github.com/sonic-net/sonic-platform-daemons/issues/1047), linked from TC-3.4.
- **N5 Log after a partial failure.** With a valid polling interval and an invalid sync interval, Python applies the new polling interval but logs `Intervals in use: polling=<previous value>`. Rust logs the value in use. This applies from `202605` on; on `202511` stormond exits instead (see [Branch differences](#branch-differences)).
- **N6 Double count or reset in Python.** Two cases:
  - **Same-boot double count.** When the STATE_DB baseline is not valid because the `FSSTATS_SYNC` row or a FSIO field is missing, and the fsstats file was written in the current boot, `total = file_total + latest` counts the latest value of the file a second time. Rust stores `boot_id` and uses a same-boot file correctly. TC-5.6 reproduces it.
  - **Reset with an entry without a class.** When `/sys/block` has an entry that no class handles (for example `sr0`, `dm-0`, `md0`, `zram0`, or `vda`), `sync_fsio_rw_json()` writes that entry with four `null` counters, because it writes every entry of `self.storage.devices` ([`stormond` L180-184](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L180-L184)). At the next start, `_load_fsio_rw_json()` refuses the whole file ([L160-165](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L160-L165), WARNING `<entry>:latest_fsio_reads value = None in JSON file`), and the key count refuses STATE_DB, because the entry counts as a disk but has no row ([L214](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L214)). So Python uses no baseline, and `total = latest` at each start, after a daemon restart and after a reboot: the lifetime totals are lost. The reviewer ran the master script offline with `sda` and an entry `sdb` without a class: a file with `sda` total 100000 and `sdb` `null` gave `sda` total 1000 after a cold boot. Rust selects the baseline per disk (crate `README.md` L1-3).

  Not run on the shared DUT.
- **N7 Fast, warm, and express reboot keep `STORAGE_INFO`.** `scripts/fast-reboot` keeps the `STORAGE_INFO|*` keys in the STATE_DB dump for warm, express, and fast reboot ([sonic-utilities master L579](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/fast-reboot#L579), [`202511` L289](https://github.com/sonic-net/sonic-utilities/blob/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa/scripts/fast-reboot#L289), since [sonic-utilities#3171](https://github.com/sonic-net/sonic-utilities/pull/3171)), and the `database` service loads the dump for these boot types ([`docker_image_ctl.j2` L145-147](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/files/build_templates/docker_image_ctl.j2#L145-L147)). The dump has `FSSTATS_SYNC` when a file write happened in the boot before the dump:
  - on Mellanox, warm and express reboot stop `pmon` before `swss` ([`docker-platform-monitor.mk` L43-45](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/rules/docker-platform-monitor.mk#L43-L45)), so the SIGTERM write of stormond is always before the dump;
  - on other platforms, and on fast reboot, `pmon` is not in the shutdown order file (a service without a shutdown dependency is not listed, [sonic-utilities `creator.py` L478-484](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/sonic_package_manager/service_creator/creator.py#L478-L484)), so it stops with `docker.service` after the dump ([`fast-reboot` L1372-1393](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/fast-reboot#L1372-L1393)). `FSSTATS_SYNC` is then in the dump only after a periodic write (82800 seconds of uptime with the defaults) or an earlier restart of stormond or `pmon` in the boot.

  With `FSSTATS_SYNC` in the dump, the STATE_DB check of Python passes after the boot, and `total = saved_total + (latest - saved_latest)` lowers the totals by the latest counters of the previous boot, on each such reboot. Python never deletes `FSSTATS_SYNC` (it only writes it, [`stormond` L200-201](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L200-L201)). So after a fast, warm, or express boot that restored the row, the row stays in STATE_DB, and each later fast, warm, or express reboot also lowers the totals, whatever the uptime, until a cold boot clears STATE_DB. Without it, Python uses the file, and the totals are correct. Rust uses the STATE_DB baseline only with the `boot_id` of the current boot, so it uses the file in both cases (crate `README.md` L33-37). The reviewer ran the master script offline: 101000/202000 before, 100050/200070 after with `FSSTATS_SYNC` in the dump, and 101050/202070 without it. This answers Q3. TC-6.3 and TC-6.4 write `FSSTATS_SYNC` before the reboot, so that the result does not depend on the uptime.
- **N8 Formats of the S.M.A.R.T. fields.** The HLD says that `disk_io_reads` and `disk_io_writes` are LBA counts. On NVMe they are the `smartctl` text, for example `9,800,060 [5.01 TB]` (data units). `reserved_blocks` on NVMe is `100.0` (available spare, percent). USB and some eMMC fields are `N/A`. A consumer cannot parse them as numbers (Q4).
- **N9 Extra field.** The image on the DUT (`SONiC.202511I20261217004920`) also writes `disk_usage` (for example `{'size_bytes': 480103981056, 'used_bytes': 7881621504, 'used_percent': 1.64}`). No upstream stormond writes it: the field is not in sonic-platform-daemons on master, `202511`, `202605`, or `202611`, nor in sonic-platform-common (Q11). It comes from the build of the DUT image, not from `202511`. The tests check the required fields as a subset.
- **N10 USB disk.** `serial` is the empty string, and `firmware`, `health`, `temperature`, `disk_io_*`, and `reserved_blocks` are `N/A`. The log prints `health: N/A%, Temp: N/AC`.
- **N11 Default disk of `ssdhealth`.** On the DUT, `show platform ssdhealth` without `-d` reports 43.0C, the temperature of `nvme1n1`, while the root file system is on `nvme0n1` (40.0C). TC-2.3 uses `ssdutil -d /dev/<disk>` for each disk.
- **N12 KVM.** `platform_tests/daemon` is skipped on `vs` (`tests_mark_conditions_platform_tests.yaml` L1172-1176). The KVM disk is `vda` (virtio, [`sonic.xml.j2` L91](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/ansible/roles/vm_set/templates/sonic.xml.j2#L91)). It does not match a class, so stormond runs without a disk row ([sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607) reports stormond running on KVM). Python and Rust both write the fsstats file with `vda` and four `null` counters (N6, and the Rust row of [Behaviors from the source](#behaviors-from-the-source)).
- **N13 Rust selection.** The master supervisord template still starts `/usr/local/bin/stormond`. Rust stormond needs the image changes tracked in [sonic-buildimage#29860](https://github.com/sonic-net/sonic-buildimage/pull/29860) and [sonic-buildimage#31194](https://github.com/sonic-net/sonic-buildimage/pull/31194). The 202511 DUT has no `/usr/bin/stormond`.
- **N14 Idle disk after a cold boot (`202611` and master).** After a cold boot, the disk row has no FSIO fields yet. When both latest counters of a disk are 0 at the first poll (no I/O on the disk since the boot), the zero-counter path of [sonic-platform-daemons#886](https://github.com/sonic-net/sonic-platform-daemons/pull/886) takes the last values from STATE_DB, and `_get_last_fsio_statedb_value()` returns `0` for a missing field ([`stormond` L260-262](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L260-L262), [L370-375](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L370-L375)). So the row gets totals 0 and the file baseline is not used. If a file write (periodic or SIGTERM) comes before the disk has I/O, the file keeps 0, and the lifetime totals of the disk are lost. Rust on master does the same ([`publish.rs` L92-125](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/publish.rs#L92-L125): `"0"` where the row has no value). `202511` and `202605` use the file baseline (`total = file_total + 0`) and keep the totals. Not run on the shared DUT; the reviewer ran the master script offline with an idle disk and a file total of 500/600: after the cold boot the row had 0/0 and the WARNING, and the SIGTERM file had 0/0; the `202605` script kept 500/600. Issue: [sonic-platform-daemons#1046](https://github.com/sonic-net/sonic-platform-daemons/issues/1046), linked from TC-2.6.

## Testbed

- Any topology (`pytest.mark.topology('any')`). stormond does not use the data plane.
- One DUT. The disk test cases need a physical DUT (`device_type('physical')`). Section 8.3 runs on KVM.
- The reboot test cases (section 6) need a testbed where reboots are allowed. TC-6.5 needs a PDU.
- Multi-ASIC and chassis: stormond runs once per host in the host `pmon`, and the rows are in the host STATE_DB. TC-8.2 checks this.

## Setup Configuration

### Snapshot and restore

Every test case that writes runs under one function fixture, `stormond_snapshot`, that:

1. saves the `STORMOND_CONFIG|INTERVALS` row (or its absence), a copy of `/host/pmon/stormond/fsio-rw-stats.json` (to `/host/pmon/stormond/fsio-rw-stats.json.test_bak`), and all `STORAGE_INFO|*` rows;
2. after the test, in a `finally` block: restores the row (or deletes it), recreates the `FSSTATS_SYNC` row if the test deleted it, starts stormond if it is not `RUNNING`, and restarts it once (`supervisorctl restart`, a SIGTERM write) if the test changed the intervals or the file. The restart writes the current totals to the file. The backup copy is put back only if that write fails, because an old copy would lose the counts since the backup at the next reboot;
3. checks the end state: stormond `RUNNING`, every disk row present, the file valid, and for every disk `total_fsio_reads` and `total_fsio_writes` not lower than in the snapshot.

The fixture never deletes the fsstats file without the backup, and never leaves a damaged file behind.

### Standard checks

- **Running:** `docker exec pmon supervisorctl status stormond` is `RUNNING` with a pid.
- **Rows:** the set of `STORAGE_INFO|<disk>` keys is the set of disks that a class handles (TC-2.1).
- **Accounting:** for every disk, between two readings A and B in the same boot: `total_B - total_A == latest_B - latest_A` for reads and for writes.
- **Monotonic:** a total counter never goes down.
- **Implementation:** the process command line is `/usr/bin/python3 /usr/local/bin/stormond` (Python) or `/usr/bin/stormond` (Rust).

## Related DUT CLI Commands

| Command | Purpose |
| ------- | ------- |
| `docker exec pmon supervisorctl status stormond` | State and pid |
| `docker exec pmon supervisorctl stop stormond` / `start stormond` | Stop and start (SIGTERM) |
| `docker exec pmon pkill -<SIG> -x stormond` or `kill -<SIG> <pid>` | Send a signal. Match the process name, not the path, so that it works for both implementations |
| `sonic-db-cli STATE_DB keys 'STORAGE_INFO*'` | Rows |
| `sonic-db-cli STATE_DB hgetall 'STORAGE_INFO\|<disk>'` | Fields of a disk |
| `sonic-db-cli STATE_DB hgetall 'STORAGE_INFO\|FSSTATS_SYNC'` | Time of the last file write |
| `sonic-db-cli CONFIG_DB hset 'STORMOND_CONFIG\|INTERVALS' daemon_polling_interval 60 fsstats_sync_interval 300` | Set the intervals |
| `sonic-db-cli CONFIG_DB del 'STORMOND_CONFIG\|INTERVALS'` | Back to the defaults |
| `sudo cat /host/pmon/stormond/fsio-rw-stats.json` | fsstats file on the host |
| `docker exec pmon ls -il /usr/share/stormond/` | fsstats file in the container |
| `cat /usr/share/sonic/device/<platform>/pmon_daemon_control.json` | Skip flag |
| `sudo ssdutil -d /dev/<disk>` | Reference values of a disk |
| `cat /proc/diskstats`, `ls /sys/block`, `readlink -f /sys/block/<disk>/device` | Kernel counters and disk type |
| `cat /proc/sys/kernel/random/boot_id` | Boot id (Rust baseline) |
## Test Cases

Each test case states whether it was pre-validated. "Pre-validated" means that the checks were run by hand, read-only, on the DUT described in [Automation Notes](#automation-notes). "Observed" values are from that DUT. Nothing was restarted or rebooted on it, so the test cases that need a restart, a write, or a reboot are not pre-validated, except where the syslog of earlier `pmon` restarts on the DUT already shows the behavior (marked "from syslog history").

Unless stated, every test case runs for the implementation that the image runs, and section 7 runs them again for the other one when it is installed.

### 1. Daemon Presence

#### TC-1.1 stormond runs when the skip flag is not set

**Pre-validated on 202511** (read-only).

- **Steps:**
  1. Read `pmon_daemon_control.json` of the platform. Skip the module if `skip_stormond` is `true` (TC-1.2 covers that case).
  2. Read `supervisorctl status stormond`, the process command line, and the syslog since the last start of stormond.
- **Expected:**
  - `stormond` is `RUNNING` with a pid other than -1.
  - The command line is `/usr/bin/python3 /usr/local/bin/stormond` or `/usr/bin/stormond`.
  - The syslog has `Starting Storage Monitoring Daemon` and, within 10 seconds, the static line `Storage Device: <disk>, Device Model: <model>, Serial: <serial>` for each disk, and the supervisord line `success: stormond entered RUNNING state`.
- **Observed:** `pmon_daemon_control.json` has only `skip_fancontrol` and `include_sensormond`. `stormond RUNNING pid 35, uptime 20:14:26`, command `/usr/bin/python3 /usr/local/bin/stormond`. `NOTICE pmon#stormond[35]: Starting Storage Monitoring Daemon`.

#### TC-1.2 stormond does not run when the skip flag is set

**Partly pre-validated** (the flag is not set on the DUT; the template check was read-only).

- **Steps:**
  1. On a platform with `"skip_stormond": true`, read `supervisorctl status` and `/etc/supervisor/conf.d/supervisord.conf` in `pmon`.
  2. Read `STORAGE_INFO*` keys after a cold boot.
- **Expected:**
  - No `stormond` program in the status, and no `[program:stormond]` section.
  - No `STORAGE_INFO` key.
  - On a platform without the flag, the section is `command=/usr/local/bin/stormond`, `autorestart=unexpected`, `startsecs=10`, `dependent_startup_wait_for=rsyslogd:running` (or the Rust command, N13).
- **Observed:** the section on the DUT is exactly as above. The test module uses `check_pmon_daemon_enable_status(duthost, "stormond")` to skip, as `test_pcied.py` does.

#### TC-1.3 stormond is not a critical process

**Pre-validated on 202511** (read-only part).

- **Steps:** read `/etc/supervisor/critical_processes` in `pmon`. The exit checks run as part of TC-5.2 and TC-5.3.
- **Expected:** stormond is not listed. When stormond exits, `pmon` keeps running (the container start time does not change), and `supervisor-proc-exit-listener` does not log a critical process alert for it.
- **Observed:** the file is empty on the DUT.

### 2. STATE_DB Content

#### TC-2.1 One row per supported disk

**Pre-validated on 202511** (read-only).

- **Steps:**
  1. List `/sys/block`. Drop names that contain `loop` or `boot`. For each other name, classify it with `readlink -f /sys/block/<name>/device`: `sd*` or `nvme*` with `ata` or `nvme` in the path is SSD, `sd*` with `usb` is USB, `mmcblk*` is eMMC, else unsupported.
  2. Read the `STORAGE_INFO*` keys.
- **Expected:**
  - One `STORAGE_INFO|<disk>` key for each SSD, NVMe, USB, and eMMC disk, and none for an unsupported entry.
  - `STORAGE_INFO|FSSTATS_SYNC` exists after the first write of the fsstats file in this boot (periodic, or SIGTERM) and not before.
  - If there is an unsupported entry, the syslog has `<name> does not have an instantiated object. Static Information cannot be gathered.` and the reset of N6 applies to the platform: Python restarts the totals from the latest counters at each start, so the restart and reboot test cases fail on Python there (see [Topology and Platform Applicability](#topology-and-platform-applicability)). The test logs a warning.
- **Observed:** `/sys/block` has `loop0`-`loop7`, `nvme0n1`, `nvme1n1` (path `.../nvme/nvme0`, `.../nvme/nvme1`), and `sda` (path `.../usb2/2-1/...`). Keys: `STORAGE_INFO|nvme0n1`, `STORAGE_INFO|nvme1n1`, `STORAGE_INFO|sda`, `STORAGE_INFO|FSSTATS_SYNC` (4 keys).

#### TC-2.2 Fields and value formats

**Pre-validated on 202511** (read-only).

- **Steps:** read each disk row.
- **Expected:**
  - The 13 fields of [Data model](#data-model) are present. Other fields are allowed (N9).
  - `device_model` is not empty. `serial` is not empty for SSD, NVMe, and eMMC (USB may be empty, N10).
  - `health` is a number from 0 to 100, or `N/A` for USB. `temperature` is a number from 0 to 100, or `N/A` for USB and eMMC (`EmmcUtil.get_temperature()` always returns `N/A`, sonic-platform-common `emmc.py` L39-40).
  - The four FSIO fields are integers >= 0, never `N/A`, and `total_fsio_reads >= latest_fsio_reads`, `total_fsio_writes >= latest_fsio_writes`.
  - `disk_io_reads`, `disk_io_writes`, and `reserved_blocks` are an integer, a decimal, `N/A`, or the `smartctl` text `<n,nnn> [<size>]` (N8).
  - `last_sync_time` matches `^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$` and is not older than one polling interval plus 30 seconds, in the DUT local time (N2).
- **Observed:** `nvme0n1`: `device_model` `EPM3750-M8480GB5ACT-E184C`, `serial` (18 digits), `firmware` `EIEM51.A`, `health` `100.0`, `temperature` `40.0`, `latest_fsio_reads` `17770`, `latest_fsio_writes` `145927`, `total_fsio_reads` `248212`, `total_fsio_writes` `1407832`, `disk_io_reads` `1,811,631 [927 GB]`, `disk_io_writes` `9,673,505 [4.95 TB]`, `reserved_blocks` `100.0`, `last_sync_time` `2026-12-18 11:39:05`, and `disk_usage`. `sda`: `device_model` `USB SanDisk 3.2Gen1`, `serial` empty, the S.M.A.R.T. fields `N/A`, FSIO fields `107`, `2`, `1692`, `24`.

#### TC-2.3 Values agree with the platform utilities

**Pre-validated on 202511** for `nvme0n1` (read-only).

- **Steps:**
  1. For each SSD, NVMe, and eMMC disk, run `sudo ssdutil -d /dev/<disk>`.
  2. Read `/proc/diskstats` and the row of the disk at the same time.
- **Expected:**
  - `Device Model` is `device_model`. `Health` is `health` with `%`. `Temperature` is within 3 C of `temperature` (they are read at different times); for eMMC both are `N/A`.
  - `latest_fsio_reads` and `latest_fsio_writes` are the reads completed and writes completed of the disk (columns 4 and 8 of `/proc/diskstats`, request counts, not sectors), read through `psutil.disk_io_counters(perdisk=True, nowrap=True)` (sonic-platform-common `storage_common.py` L43, L63). They are not higher than these columns now, and not lower than them minus the I/O of one polling interval.
- **Observed:** `ssdutil -d /dev/nvme0n1`: `EPM3750-M8480GB5ACT-E184C`, `100.0%`, `40.0C`, the same as the row. `show platform ssdhealth` without `-d` showed another disk (N11).

#### TC-2.4 Update period with the default interval

**Pre-validated on 202511** (read-only, from the syslog).

- **Steps:** without a `STORMOND_CONFIG` row, read `last_sync_time` twice, one polling interval apart, or read the syslog of the last 3 hours.
- **Expected:** a dynamic update (`Storage Device: <disk>, Firmware: ...`, `Latest FSIO Reads: ...`, `Disk IO Reads: ...`, `Last successful sync time to STATE_DB: ...`) for every disk every 3600 seconds, within 5 seconds.
- **Observed:** updates at `09:39:05`, `10:39:05`, and `11:39:05` (UTC) for all three disks.

#### TC-2.5 Counter accounting within a boot

**Pre-validated on 202511** (read-only, across a `pmon` restart from syslog history).

- **Steps:** take readings A and B of every disk row one polling interval apart (60 seconds with TC-3.2 settings), or across a daemon restart.
- **Expected:** the accounting check: `total_B - total_A == latest_B - latest_A` for reads and for writes, and both differences are >= 0.
- **Observed:** the fsstats file (written by the SIGTERM at `15:38:02` during a `pmon` restart) has `nvme0n1` latest `17612`/`41074`, total `248054`/`1302979`. The row now has latest `17770`/`145927`, total `248212`/`1407832`. Differences: reads 158 and 158, writes 104853 and 104853.

#### TC-2.6 A disk whose two latest counters are 0

**Not pre-validated** (no such disk on the DUT; opportunistic).

- **Steps:** if a disk row has `latest_fsio_reads` and `latest_fsio_writes` both 0 in `/proc/diskstats` (an idle second disk), read the row and the syslog after a poll. Otherwise skip.
- **Expected (`202611` and master):** the syslog has `FSIO counters unavailable for <disk>. Retaining last known-good FSIO values.` (WARNING), and the four FSIO fields keep their values from before the poll. Loganalyzer ignores this WARNING for the test.
- **Expected (`202511` and `202605`, without [sonic-platform-daemons#886](https://github.com/sonic-net/sonic-platform-daemons/pull/886)):** no WARNING. The latest fields are 0, and the total fields are unchanged (for an idle disk the baseline formula adds 0). The decrease of the totals that this pull request fixes needs a counter read failure on a used disk, which is out of scope.
- **Idle disk after a cold boot (N14):** in the reboot module, after the cold reboot of TC-6.1, for each disk whose two latest counters are still 0 at the first poll, read the row. Right after the reboot, before any file write, the test copies the file (written at the shutdown) to the backup name. Then it restarts stormond (a SIGTERM write) and reads the file. Skip when no disk is idle. Expected on every branch: `total == file_total` (the totals of the file from the shutdown) in the row and in the new file. **Current behavior (N14), on `202611` and master:** the totals are 0 in the row and in the file. This is the separate test `test_idle_disk_after_cold_boot`, marked as a known issue with [sonic-platform-daemons#1046](https://github.com/sonic-net/sonic-platform-daemons/issues/1046) and `release not in ['202511', '202605']` (see [Automation Notes](#automation-notes)). Repair in the teardown of the test (it runs also when the check fails), as in TC-5.6: stop stormond, set the four FSIO fields of the row of the idle disk to the values of the copy (latest 0, totals `file_total`), start stormond, and restart it once more so that the file has the repaired totals. The zero-counter path keeps these row values (N14), so the file baseline alone cannot repair them.

### 3. Polling and Sync Intervals

#### TC-3.1 Defaults without a CONFIG_DB row

**Pre-validated on 202511** (read-only).

- **Steps:** check that `STORMOND_CONFIG|INTERVALS` does not exist. Read the syslog of the last poll.
- **Expected:** every poll logs `Polling Interval set to 3600 seconds` and `FSIO JSON file Interval set to 86400 seconds`. The fsstats file is written every 82800 seconds after the start (one polling interval before the sync interval, see TC-3.2).
- **Observed:** no `STORMOND_CONFIG` key. Both lines at every poll. The last file write is from the SIGTERM at `2026-12-17 15:38:02`. The daemon started at `15:39:01`, so the next periodic write is due at about `2026-12-18 14:39`.

#### TC-3.2 Custom intervals after a restart

**Not pre-validated.**

- **Steps:**
  1. `hset STORMOND_CONFIG|INTERVALS daemon_polling_interval 60 fsstats_sync_interval 300`.
  2. Restart stormond. Record the start time t0.
  3. Wait 330 seconds. Read `last_sync_time` every 10 seconds, the syslog, `FSSTATS_SYNC`, and the modification time of the fsstats file.
- **Expected:**
  - At t0 and at every poll: `Polling Interval set to 60 seconds` and `FSIO JSON file Interval set to 300 seconds`.
  - `last_sync_time` changes every 60 seconds, within 5 seconds.
  - The file and `successful_sync_time` change at about t0 + 240 seconds (within 10 seconds): the file is written when the time since the last write plus one polling interval passes the sync interval. They do not change before.
  - The file content equals the four FSIO fields of each disk row at that time, and `successful_sync_time` in the file equals the one in STATE_DB.
  - The accounting check holds between the polls.

#### TC-3.3 Live change without a restart

**Not pre-validated.**

- **Steps:**
  1. With the TC-3.2 settings, set `daemon_polling_interval` to 120 without a restart.
  2. Then delete the row, wait one poll, and read the syslog.
- **Expected:**
  - The next poll (within 60 seconds) logs `Polling Interval set to 120 seconds`, and the poll after it is 120 seconds later (N3).
  - After the delete, the next poll logs `Polling Interval set to 3600 seconds` and `FSIO JSON file Interval set to 86400 seconds`.

#### TC-3.4 Invalid values written to CONFIG_DB

**Not pre-validated.**

- **Parametrize:** the value of one field: `abc`, `60.5`, empty, `-1`, and `0` (polling), with the other field valid. Start from 60 and 300.
- **Steps:** write the value with `sonic-db-cli` (no YANG), wait one poll, read the syslog and the status. For `0` and `-1` on Python, watch for at most 10 seconds and then restore. On `202511`, for `abc`, `60.5`, and empty, also read `supervisorctl status stormond` and the supervisord lines for 60 seconds.
- **Expected:**
  - `abc`, `60.5`, and empty, from `202605` on ([sonic-platform-daemons#730](https://github.com/sonic-net/sonic-platform-daemons/pull/730)): `Failed to retrieve CONFIG_DB intervals: invalid literal for int() with base 10: '<value>'` (ERR) and `Intervals in use: polling=60, fsstats_sync=300`. stormond keeps running with the previous intervals.
  - Invalid sync interval with a valid new polling interval, from `202605` on: the new polling interval applies. Python logs the old polling value in `Intervals in use` (N5); Rust logs the new one.
  - `0` or `-1` for the polling interval: refused like an invalid literal, and no more than one poll per 60 seconds. Rust logs `daemon_polling_interval must be greater than zero` for `0`. **Current Python behavior (N4), on every branch:** the value is accepted and the loop runs without a pause (many `Polling Interval set to 0 seconds` lines per second). The test checks the restore first, and then calls `pytest.xfail()` with [sonic-platform-daemons#1047](https://github.com/sonic-net/sonic-platform-daemons/issues/1047) (Q2) only when the implementation is Python and this result is seen (see [Automation Notes](#automation-notes)).
  - Loganalyzer ignores the expected ERR line for the test.
- **Branch `202511` (no `try`, see [Branch differences](#branch-differences)):** for `abc`, `60.5`, and empty, the test expects the `202511` result: supervisord logs `exited: stormond (exit status 1; not expected)` at each start, and stormond ends `FATAL` after 3 retries, or keeps restarting with a new pid when a start takes 10 seconds or more. stormond is not `RUNNING` with a stable pid while the value is in CONFIG_DB. An invalid sync interval with a valid polling interval ends the same way, so N5 does not apply. These parameters are selected with a `release in ['202511']` condition, not an xfail: the gap is fixed on master by a merged pull request, so there is no open issue to tie a mark to. After the case, the fixture restores the row and runs `supervisorctl start stormond`, because supervisord does not start a `FATAL` program again. Loganalyzer ignores the supervisord exit lines and, if it reaches the syslog, the `ValueError` traceback for these parameters.

#### TC-3.5 YANG validation through GCU

**Not pre-validated.**

- **Steps:**
  1. `config apply-patch` with `[{"op": "add", "path": "/STORMOND_CONFIG", "value": {"INTERVALS": {"daemon_polling_interval": "60", "fsstats_sync_interval": "300"}}}]`.
  2. Patches with `0`, `4294967296`, `abc`, and an unknown field `foo` for either field.
  3. `[{"op": "remove", "path": "/STORMOND_CONFIG"}]`.
- **Expected:**
  - Step 1 succeeds, the row is written, and stormond uses it from the next poll.
  - Each patch of step 2 fails, and the row does not change.
  - Step 3 succeeds, and the next poll uses the defaults.
  - The `sonic-stormond-config` model came with [sonic-buildimage#18657](https://github.com/sonic-net/sonic-buildimage/pull/18657) and is installed on `202511` (`src/sonic-yang-models/setup.py` L190) and later, so the test does not skip on these branches (Q7).

#### TC-3.6 `config save` and `config reload`

**Not pre-validated.**

- **Steps:** set 60 and 300, `config save -y`, `config reload -y`, wait for `pmon`, read the row and the syslog. Restore the saved `config_db.json` at the end.
- **Expected:** the row is in `/etc/sonic/config_db.json` and in CONFIG_DB after the reload, and the first poll after the reload logs 60 and 300.

### 4. fsstats File

#### TC-4.1 Bind mount

**Pre-validated on 202511** (read-only).

- **Steps:** `ls -il` of `/host/pmon/stormond/` on the host and of `/usr/share/stormond/` in `pmon`.
- **Expected:** `fsio-rw-stats.json` has the same inode, size, and time in both, owner `root`, mode `-rw-r--r--`.
- **Observed:** inode `27787267`, 429 bytes, `Dec 17 15:38` in both.

#### TC-4.2 Content of the file

**Pre-validated on 202511** (read-only).

- **Steps:** parse the file and read `STORAGE_INFO|FSSTATS_SYNC`.
- **Expected:**
  - One object per disk row, each with the four FSIO fields as decimal strings, and `successful_sync_time`. Rust also has `boot_id`.
  - `successful_sync_time` in the file equals the one in STATE_DB.
  - For each disk, the file totals are not higher than the row totals.
- **Observed:** objects for `nvme0n1`, `nvme1n1`, and `sda`, and `"successful_sync_time": "2026-12-17 15:38:02"`, the same as `FSSTATS_SYNC`. Totals in the file are not higher than in the rows.

#### TC-4.3 The file is written on SIGTERM

**Pre-validated from syslog history** (the DUT logged two `pmon` restarts).

- **Steps:** record the file time and `successful_sync_time`. `supervisorctl stop stormond`. Read the file, `FSSTATS_SYNC`, and the syslog. Start stormond.
- **Expected:** the syslog has `Caught signal 'SIGTERM'`, `Syncing total and latest procfs reads and writes from STATE_DB to JSON file` (Python), `Exiting with SIGTERM`, and `Shutting down Storage Monitoring Daemon`. The file and `successful_sync_time` have the stop time. The file has the FSIO fields of the rows at the stop.
- **Observed:** `2026 Dec 17 15:38:02.937706 ... Caught signal 'SIGTERM'`, `15:38:02.939186 ... Exiting with SIGTERM`; the file and `FSSTATS_SYNC` have `2026-12-17 15:38:02`.

#### TC-4.4 Corrupt file at start

**Not pre-validated.**

- **Parametrize:** the file is not JSON; the file has no object for one disk; one FSIO field is `null`.
- **Steps:** back up the file. Replace it. Restart stormond with SIGKILL (no write, so the damaged file stays). Wait one poll. Read the rows and the syslog. The fixture then restarts stormond, which writes a valid file.
- **Expected:**
  - stormond starts and stays `RUNNING`.
  - The syslog has `JSON file could not be loaded: <error>` (ERR) for the first two cases, and `<disk>:<field> value = None in JSON file` (WARNING) for the third.
  - STATE_DB is still a valid baseline, so the accounting check holds against the rows from before the kill.
  - After the fixture restart, the file is valid JSON with every disk.
  - Loganalyzer ignores the expected ERR and WARNING lines for the test.
- **Not tested on purpose:** a damaged file together with a missing STATE_DB baseline. The totals would restart from the latest values (`total == latest`), and the lifetime counts of the DUT would be lost.

#### TC-4.5 Missing file with a valid STATE_DB baseline

**Not pre-validated.**

- **Steps:** move the file to the backup name. Restart stormond with SIGKILL. Wait one poll. Read the rows. The fixture restart writes a new file.
- **Expected:** the syslog has `/usr/share/stormond/fsio-rw-stats.json not present.` (NOTICE). STATE_DB is the baseline, so the accounting check holds against the rows from before the restart. After the fixture restart, the file exists again with the current totals.

### 5. Daemon Restart and Signals

These test cases follow `tests/platform_tests/daemon/test_pcied.py`. One difference: stormond does not clear its rows when it stops.

#### TC-5.1 Stop and start

**Not pre-validated.**

- **Steps:** record the rows. `supervisorctl stop stormond`, read the status and the rows. `supervisorctl start stormond`, wait for `RUNNING`, wait one poll (60 seconds with the TC-3.2 settings).
- **Expected:**
  - After the stop: `STOPPED`, pid -1. The rows are still there and unchanged. TC-4.3 expectations for the file.
  - After the start: `RUNNING`, a new pid. `device_model` and `serial` do not change. The accounting check holds between the rows before the stop and after the first poll.

#### TC-5.2 SIGTERM

**Not pre-validated** (the log lines are in the syslog history, see TC-4.3).

- **Steps:** `kill -15 <pid>` in `pmon`. Wait for `RUNNING`.
- **Expected:** TC-4.3 log lines and file write. supervisord logs `exited: stormond (exit status 143; not expected)` and spawns stormond again within 5 seconds, `RUNNING` within 20 seconds. The accounting check holds. TC-1.3 expectations for `pmon`.

#### TC-5.3 SIGKILL

**Not pre-validated.**

- **Steps:** record `successful_sync_time` and the file time. `kill -9 <pid>`. Wait for `RUNNING` and one poll.
- **Expected:** supervisord logs `exited: stormond (terminated by SIGKILL; not expected)` and spawns stormond again. The file and `successful_sync_time` do not change. STATE_DB is the baseline, so the accounting check holds against the rows from before the kill. TC-1.3 expectations for `pmon`.

#### TC-5.4 SIGHUP and SIGINT

**Not pre-validated.**

- **Steps:** `kill -1 <pid>`, wait 5 seconds. Then `kill -2 <pid>`.
- **Expected:**
  - SIGHUP: `Caught signal 'SIGHUP' - ignoring...`, the pid does not change.
  - SIGINT: `Caught signal 'SIGINT'`, the file is written, `Exiting with SIGINT`, exit status 130, and supervisord restarts stormond.

#### TC-5.5 `pmon` restart

**Pre-validated from syslog history.**

- **Steps:** `sudo systemctl restart pmon`. Wait for `pmon` and stormond.
- **Expected:** TC-4.3 log lines before the stop. After the start, STATE_DB is the baseline, and the accounting check holds.
- **Observed:** see TC-2.5. The restart at `15:38` was followed by correct totals.

#### TC-5.6 Crash with a same-boot file and no valid STATE_DB baseline

**Not pre-validated** (needs writes to STATE_DB on the shared DUT). Checks N6.

- **Steps:**
  1. With the TC-3.2 settings, wait for a periodic file write (so the file is from this boot), and wait two more polls so that the latest counters grow.
  2. Record the rows (R1) and the file (F).
  3. Delete `STORAGE_INFO|FSSTATS_SYNC`. Restart stormond with SIGKILL. Wait one poll. Record the rows (R2).
  4. Repair, in the test: stop stormond, set the total fields of each row to `total_R1 + (latest - latest_R1)` with the latest values of the row, start stormond (the `FSSTATS_SYNC` row now exists again from the stop), and restart it once more so that the file has the repaired totals.
- **Expected:** for every disk, `total_R2 - total_R1 == latest_R2 - latest_R1` (no double count).
- **Current behavior (N6), expected on Python:** `total_R2 == total_F + latest_R2`, which is higher than the correct value by `latest_F`. On Python, after the repair of step 4 and its checks, the test calls `pytest.xfail()` with the issue URL when this result is seen. Rust must pass.

### 6. Reboots

All reboot test cases record the rows and the file right before the reboot command, use `tests.common.reboot.reboot()` with the matching type, wait for `pmon` and one poll, and check the syslog of the previous boot (`/var/log/syslog.1` or the saved logs).

After a cold boot, soft boot, or power cycle (TC-6.1, TC-6.2, TC-6.5, and TC-7.3 step 1), a disk whose two latest counters are 0 at the first poll is checked by the N14 case of TC-2.6, not by the file-baseline formula, so that N14 does not fail these test cases.

#### TC-6.1 Cold reboot

**Not pre-validated.**

- **Expected:**
  - Before the reboot, the syslog has the TC-4.3 lines, and the file time is between the reboot command and the end of the previous boot.
  - After the reboot: the rows are rebuilt. `FSSTATS_SYNC` does not exist until the next write. For every disk, `total_after == file_total + latest_after` (file baseline), `file_total >= total_before`, and `device_model` and `serial` are unchanged.

#### TC-6.2 Soft reboot

**Not pre-validated.** Same as TC-6.1, on platforms that support `soft-reboot`.

#### TC-6.3 Fast reboot

**Not pre-validated.** Checks N7, on platforms that support `fast-reboot`.

- **Steps:**
  1. Without a `STORMOND_CONFIG` row (default polling interval, so that no poll runs between step 2 and the dump), restart stormond (`supervisorctl restart stormond`, a SIGTERM write), so that `FSSTATS_SYNC` is in STATE_DB whatever the uptime, and wait for its first poll.
  2. Record the rows (S) and the file right before the reboot command.
  3. Reboot. Read the `STORAGE_INFO` keys as soon as STATE_DB is available after the reboot, before the first poll of stormond. Then wait for `pmon` and one poll.
- **Expected:**
  - The `STORAGE_INFO|<disk>` rows and `STORAGE_INFO|FSSTATS_SYNC` are in STATE_DB after the reboot, restored from the dump (N7).
  - Rust: for every disk, `total_after == file_total + latest_after`, and `total_after >= total_S`.
  - **Current behavior (N7), on Python, a known issue:** the STATE_DB baseline of the previous boot is used, so `total_after == total_S + (latest_after - latest_S)`, which is lower than the correct value by `latest_S`. On Python, the test first checks the restore of the rows, the syslog of the previous boot, and that the reboot and `pmon` succeeded, and then calls `pytest.xfail()` with the issue URL when this result is seen, and reports both values.
  - Without step 1, the Python result depends on the uptime (N7): the test does not rely on that.

#### TC-6.4 Warm reboot

**Not pre-validated.** Checks N7. Same steps and expected results as TC-6.3, with `warm-reboot`. On Mellanox, `pmon` stops before the dump, so `FSSTATS_SYNC` is in the dump even without step 1.

#### TC-6.5 Power cycle

**Not pre-validated.** Needs a PDU.

- **Steps:** record the file and the rows. Power cycle the DUT. Wait for one poll.
- **Expected:** no SIGTERM line. `total_after == file_total + latest_after`. The counts between the last write and the power loss are lost; the HLD accepts this (section 2.4.4.1). `total_after >= file_total`.

#### TC-6.6 `config reload`

**Not pre-validated.**

- **Steps:** `config reload -y`. Wait for `pmon` and one poll.
- **Expected:** TC-4.3 lines before the stop. The accounting check holds against the rows before the reload, whether the baseline is STATE_DB or the file (if `config reload` clears STATE_DB, the same-boot double count of N6 applies on Python).

### 7. Rust Implementation

#### TC-7.1 Which implementation runs

**Pre-validated on 202511** (Rust is not installed, so the section skips).

- **Steps:** read the stormond command line, `ls -l /usr/bin/stormond /usr/local/bin/stormond` in `pmon`, and the `PMON_DAEMON_TABLE` row of stormond in STATE_DB if it exists ([sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607)).
- **Expected:** the command line, the installed binaries, and the STATE_DB row agree. If `/usr/bin/stormond` does not exist, the rest of section 7 skips.
- **Observed:** `/usr/local/bin/stormond` exists, `/usr/bin/stormond` does not. No `PMON_DAEMON` key in CONFIG_DB or STATE_DB.

#### TC-7.2 Parity

**Not pre-validated.**

- **Steps:** select Rust (with the helpers of [sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607) or the platform file), then run sections 1 to 6.
- **Expected:** the same keys, fields, formats, log lines, and counter values as Python, except:
  - `FSSTATS_SYNC` and the file have `boot_id`, equal to `/proc/sys/kernel/random/boot_id` of the boot that wrote them;
  - TC-3.4 `0` and `-1` are refused, and TC-3.4 partial failure logs the new polling value;
  - TC-5.6, TC-6.3, and TC-6.4 pass;
  - the four FSIO fields are never `N/A`.

#### TC-7.3 Switch between Python and Rust

**Not pre-validated.** Rust takes a `FSSTATS_SYNC` row without `boot_id` as not usable, and a file without `boot_id` as a file of an earlier boot ("Legacy files retain their reboot interpretation", `fsio.rs` L332, L352; crate `README.md` L11-17, L33-37). This answers Q5.

- **Steps:**
  1. Python to Rust with a cold reboot: with Python running, copy `/etc/sonic/config_db.json` to a backup, select Rust with the helpers of [sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607), and run `config save -y`, because a cold reboot loads `config_db.json` and an unsaved `PMON_DAEMON` row is lost (or select Rust in the platform file `pmon_daemon_control.json`, which stays on disk). Cold reboot. Check with TC-7.1 that Rust runs, then wait one poll. The teardown restores the backup of `config_db.json` and the selection as it was before the test.
  2. Rust to Python in the same boot: select Python and restart `pmon`. Wait one poll.
  3. Python to Rust in the same boot, after a cold boot with Python (so that no Rust ran in this boot and `FSSTATS_SYNC` has no `boot_id`): restart stormond once (a SIGTERM write of the file), record the rows and the file (F), select Rust, and restart `pmon`. Wait one poll.
- **Expected:**
  - Step 1: Rust runs after the reboot (TC-7.1); if Python runs, the step fails, because Python also uses the file baseline after a cold reboot and the totals alone do not show a switch. For every disk, `total_after == file_total + latest_after` (file baseline of the previous boot).
  - Step 2: Python ignores `boot_id`, and the STATE_DB check passes, so the accounting check holds. On a platform with an entry without a class, the N6 reset applies instead.
  - Step 3, documented in the crate README: Rust adds the latest counters of the file a second time, so `total_after == total_F + latest_after`, higher than the correct value by `latest_F`. The test expects this result and reports the difference. A provider switch that must keep the totals uses a cold reboot (step 1).

#### TC-7.4 Rust with a disk without a class

**Not pre-validated.** Runs on KVM (TC-8.3).

- **Expected:** Rust stormond runs and writes no disk row. The facade reports `vda` with `available=False` (sonic-platform-common `sonic_platform_api/_escape_hatch.py` L714), and `run()` adds it to the disks to sync (`main.rs` L341-346). So the periodic and the exit syncs write the file with `vda` and four `null` counters (`main.rs` L367, L394; crate `README.md` L6-8), and `FSSTATS_SYNC` with `successful_sync_time` and `boot_id`. No ERR. Rust writes no file only when `/sys/block` has no entry after the filter.

### 8. Platforms and Disk Types

#### TC-8.1 Disk types

**Pre-validated on 202511** for NVMe and USB (read-only).

- **Steps:** run TC-2.1 to TC-2.3 on each disk type that the testbed has.
- **Expected:**

  | Type | Class | `serial` | `health`, `temperature` | `disk_io_*`, `reserved_blocks` |
  | ---- | ----- | -------- | ----------------------- | ------------------------------ |
  | SATA SSD | `SsdUtil` | not empty | numbers | numbers (vendor dependent, may be `N/A`) |
  | NVMe | `SsdUtil` | not empty | numbers | `smartctl` text and percent (N8) |
  | eMMC | `EmmcUtil` | not empty | `health` a number; `temperature` always `N/A` (`emmc.py` L39-40) | `N/A` (HLD: not supported for eMMC) |
  | USB | `UsbUtil` | may be empty | `N/A` | `N/A` |

- **Observed:** NVMe and USB as in TC-2.2.

#### TC-8.2 Multi-ASIC and chassis

**Not pre-validated.**

- **Expected:** one stormond in the host `pmon` (none in an ASIC namespace), and the rows in the host STATE_DB. On a chassis, each supervisor and line card has its own stormond and rows for its own disks.

#### TC-8.3 KVM

**Not pre-validated.**

- **Steps:** run TC-1.1, TC-3.1, TC-5.2, and TC-5.3 on a KVM DUT, with the conditional mark lifted for these test cases only.
- **Expected:** stormond runs. No disk row (`vda` has no class, N12). The syslog has the `does not have an instantiated object` NOTICE, and no ERR. Python: a SIGTERM writes the file with `vda` and four `null` counters (`stormond` L180-184) and `successful_sync_time`, and updates `FSSTATS_SYNC`; the next start logs `vda:latest_fsio_reads value = None in JSON file` (WARNING) and uses no baseline (N6), which has no effect without a disk row. Rust: TC-7.4.

### 9. Logs

#### TC-9.1 No error in normal operation

**Pre-validated on 202511** (read-only, 20 hours of syslog).

- **Steps:** with the TC-3.2 settings, run loganalyzer for 3 polls.
- **Expected:** no ERR line from `pmon#stormond`, except `Exec format error: 'iSmart'`, which the common ignore list already has.
- **Observed:** no ERR or WARNING line from `pmon#stormond` in the syslog since the last start.

### 10. Test Safety

#### TC-10.1 The fixture restores after a failure

**Not pre-validated.**

- **Steps:** make a test fail on purpose after it changed the intervals, damaged the file, and stopped stormond.
- **Expected:** after the teardown: the `STORMOND_CONFIG` row is as before, the file is restored, stormond is `RUNNING`, and the monotonic check holds for every disk.
## Requirements Traceability

| Requirement | Source | Test cases |
| ----------- | ------ | ---------- |
| stormond runs in `pmon` unless `skip_stormond` is set; restart policy | supervisord template | TC-1.1, TC-1.2, TC-1.3 |
| Static and dynamic attributes per disk | HLD 2.1, 2.2, 3.1 | TC-2.2, TC-2.3, TC-8.1 |
| Several disks, one class per disk type | HLD 2.4.2, `storage_devices.py` | TC-2.1, TC-8.1, TC-8.3 |
| Polling and sync intervals, defaults, CONFIG_DB | HLD 2.3, 3.3 | TC-2.4, TC-3.1, TC-3.2, TC-3.3, TC-3.6 |
| YANG range of the intervals | `sonic-stormond-config.yang` | TC-3.4, TC-3.5 |
| `FSSTATS_SYNC` row and fsstats file | HLD 2.4.4, 3.2 | TC-4.1, TC-4.2, TC-4.3, TC-4.4, TC-4.5 |
| Total counters across a daemon crash | HLD 2.4.4.1 "Unplanned daemon crash" | TC-2.5, TC-5.1 to TC-5.6 |
| Total counters across cold, soft, and warm reboot | HLD 2.4.4.1, section 4 table | TC-6.1, TC-6.2, TC-6.3, TC-6.4, TC-6.6 |
| Accepted loss on an unplanned power loss | HLD 2.4.4.1 "Unplanned system crash" | TC-6.5 |
| Zero counters keep the last values | `stormond` L370-375 | TC-2.6 |
| Signals | `signal_handler` | TC-4.3, TC-5.2, TC-5.3, TC-5.4 |
| Rust port with the same contract | [sonic-platform-daemons#919](https://github.com/sonic-net/sonic-platform-daemons/pull/919) | TC-7.1, TC-7.2, TC-7.3, TC-7.4 |

## Topology and Platform Applicability

As of sonic-buildimage `5ac5cce5`, no platform file sets `skip_stormond` (the only match of the name is the supervisord template), so stormond runs on every platform that has `pmon`, including KVM.

| Platform | Test cases | Notes |
| -------- | ---------- | ----- |
| Physical, single ASIC | All | Section 6 only where the reboot type is supported (`tests/platform_tests/test_reboot.py` conditions) |
| Physical, multi-ASIC | All, and TC-8.2 | One stormond in the host `pmon` |
| Chassis (supervisor, line card) | All, and TC-8.2 | Each card runs its own stormond |
| Platform with `skip_stormond: true` | TC-1.2 only | The module skips the other test cases |
| KVM (`vs`) | TC-8.3, TC-7.4 | No disk row; Python and Rust write the file with `vda` and `null` counters (N12). The rest of the module stays skipped on `vs` |
| Image without Rust stormond | Section 7 skips | Detected by TC-7.1 |
| Platform with an unsupported `/sys/block` entry | All; TC-2.1 warns | Python resets the totals to the latest counters at each start (N6 reset), so the restart and reboot test cases (TC-2.5 across a restart, TC-4.4, TC-4.5, TC-5.1 to TC-5.6, TC-6.1 to TC-6.6) fail on Python. Rust selects the baseline per disk |

## Automation Notes

- **Location:** `tests/platform_tests/daemon/test_stormond.py` for sections 1 to 5 and 7 to 10, and `tests/platform_tests/daemon/test_stormond_reboot.py` for section 6 and the N14 case of TC-2.6, so that the daemon module does not reboot. The first module starts from the tests of [sonic-mgmt#15681](https://github.com/sonic-net/sonic-mgmt/pull/15681).
- **Pattern:** the module follows `test_pcied.py`: `pytestmark` with `topology('any')`, a setup fixture that skips with `check_pmon_daemon_enable_status(duthost, "stormond")`, `duthost.get_pmon_daemon_status`, `stop_pmon_daemon`, and `start_pmon_daemon` with `SIG_TERM` and `SIG_KILL`, and a teardown that starts the daemon if needed and runs `check_critical_processes`.
- **Changes needed in the tests of [sonic-mgmt#15681](https://github.com/sonic-net/sonic-mgmt/pull/15681):**
  1. Do not delete the fsstats file (L83-84). Use the `stormond_snapshot` fixture of [Setup Configuration](#setup-configuration).
  2. Do not leave a `STORMOND_CONFIG` row with the defaults; restore the row as it was.
  3. Call `tests.common.reboot.reboot()` and wait for the critical processes, instead of calling the `test_reboot.test_*_reboot` test functions.
  4. Replace the `is not None` and `>=` checks with the accounting check and the exact values of [Test Cases](#test-cases).
  5. Use `sonic-db-cli` instead of `redis-cli -n 4` and `-n 6`.
  6. Send signals by process name (`pkill -x stormond`) or by the supervisord pid, so that they reach Rust stormond.
  7. Fix the pre-commit findings (trailing white space, end of file, flake8).
- **Time:** with the TC-3.2 intervals (60 and 300 seconds), the daemon module needs about 30 minutes. It must not wait for the default 3600 seconds. Section 6 needs one reboot per test case.
- **Implementation parameter:** a module fixture reads the implementation (TC-7.1). Section 7 runs the module again with the other implementation only when `/usr/bin/stormond` is installed, using the selection helpers of [sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607) when that pull request merges.
- **Known issues:** a conditional mark applies to a full test, and its conditions can use only the basic facts of the DUT ([`conditional_mark/__init__.py` L403-477](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/common/plugins/conditional_mark/__init__.py#L403-L477) and [L599-637](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/common/plugins/conditional_mark/__init__.py#L599-L637)). No fact tells Python from Rust stormond, and a name that is not a fact makes the evaluation fail. So the Python known issues of TC-3.4 (`0`, `-1`, N4), TC-5.6 (N6), TC-6.3, and TC-6.4 (N7) have no conditional mark. Each of these tests first checks its other results (the restore, the syslog lines, the reboot and `pmon`, the rows), and then, only when the implementation fixture (TC-7.1) reports Python and the known wrong result is seen, calls `pytest.xfail()` with the issue URL (the TC-3.4 issue is the one for Q2). Otherwise it asserts the correct result, so the test passes on Rust and when a fix merges. The N14 case of TC-2.6 does not depend on the implementation: it is the separate test `test_idle_disk_after_cold_boot` with a conditional mark on its issue URL and `release not in ['202511', '202605']`. Only issue URLs are used, because a mark tied to a pull request URL never clears.
- **Branch conditions:** TC-3.4 `abc`, `60.5`, empty, and the partial failure expect the `202511` result with a `release in ['202511']` condition, and TC-2.6 expects no WARNING with `release in ['202511', '202605']` (see [Branch differences](#branch-differences)). These are fixed by merged pull requests, so there is no open issue to tie an xfail to.
- **Loganalyzer:** TC-3.4 and TC-4.4 add their expected ERR and WARNING lines to the ignore list for the test only.
- **Conditional marks:** `platform_tests/daemon` stays skipped on `vs`. A new entry runs TC-8.3 and TC-7.4 on `vs` (Q10).
- **DB comparison:** the fields in `tests/common/db_comparison.py` L152-159 already cover the changing `STORAGE_INFO` fields. Rust adds `boot_id` to `FSSTATS_SYNC`, which does not change during a boot and needs no entry.

### Pre-validation

On a Broadcom-based single-ASIC DUT with two NVMe disks and one USB disk, running `SONiC.202511I20261217004920`, with Python stormond (pid 35, up 20 hours), the following were run as read-only commands (`supervisorctl status`, `sonic-db-cli ... keys` and `hgetall`, `cat` and `ls -il` of the fsstats file, `ls /sys/block`, `readlink`, `ssdutil -d`, syslog grep). Nothing was restarted, written, or rebooted.

| Test case | Result |
| --------- | ------ |
| TC-1.1, TC-1.3, TC-2.1, TC-2.2, TC-2.4, TC-3.1, TC-4.1, TC-4.2, TC-7.1, TC-9.1 | Pre-validated, as expected |
| TC-2.3 | Pre-validated for `nvme0n1`; found N11 |
| TC-2.5 | Pre-validated with the file of an earlier `pmon` restart and the current rows |
| TC-8.1 | Pre-validated for NVMe and USB; found N8, N9, N10 |
| TC-1.2 | Partly: the flag is not set; the supervisord section was checked |
| TC-4.3, TC-5.5 | From syslog history of two `pmon` restarts on the DUT, not run |
| All other test cases (25) | Not pre-validated: they need a write, a restart, a reboot, another platform, or Rust stormond |

N4, N6, N7, and N14 come from reading the source and were not reproduced on the DUT, because they need writes to STATE_DB or CONFIG_DB, a restart, or a reboot on a shared DUT. The reviewer ran the stormond scripts offline for N4, the N6 reset, N7, N14, and the `202511` TC-3.4 result (review of [sonic-mgmt#30061](https://github.com/sonic-net/sonic-mgmt/pull/30061)).

## Open Questions for Reviewers

- **Q1** [sonic-mgmt#14191](https://github.com/sonic-net/sonic-mgmt/pull/14191) and [sonic-mgmt#15681](https://github.com/sonic-net/sonic-mgmt/pull/15681) have had no activity from the author since 2024. Should this plan replace the first one, with the tests of the second one updated as in [Automation Notes](#automation-notes)? The author is credited in both.
- **Q2** Resolved: yes, Python should refuse a polling interval lower than 1, as YANG and Rust do. [sonic-platform-daemons#909](https://github.com/sonic-net/sonic-platform-daemons/pull/909) (open) proposes it. Issue: [sonic-platform-daemons#1047](https://github.com/sonic-net/sonic-platform-daemons/issues/1047), linked from the TC-3.4 known issue (N4).
- **Q3** Resolved: yes, the `STORAGE_INFO` rows are kept on fast, warm, and express reboot, and Python lowers the totals when `FSSTATS_SYNC` is in the dump (N7, TC-6.3, TC-6.4).
- **Q4** `disk_io_reads`, `disk_io_writes`, and `reserved_blocks` have a different meaning and format per disk type (N8). Should STATE_DB have plain numbers with a documented unit, as the HLD says?
- **Q5** Resolved: Rust does not use a `FSSTATS_SYNC` row without `boot_id`, and it takes a file without `boot_id` as a file of an earlier boot. A Python to Rust switch in the same boot counts the latest counters of the file twice; a cold reboot keeps the totals (TC-7.3).
- **Q6** Resolved: columns 4 and 8 of `/proc/diskstats` (reads completed and writes completed, request counts) through `psutil.disk_io_counters(perdisk=True, nowrap=True)` (TC-2.3).
- **Q7** Resolved: yes, the model came with [sonic-buildimage#18657](https://github.com/sonic-net/sonic-buildimage/pull/18657), and `202511` installs it, so TC-3.5 does not skip on `202511` and later.
- **Q8** Resolved: both are needed. If the STATE_DB check and the file use only the disks with a class, the N6 reset stops; only a boot identity fixes the same-boot double count of TC-5.6.
- **Q9** Should `last_sync_time` and `successful_sync_time` be UTC, as the HLD says, or local time, as the code does (N2)?
- **Q10** Should the KVM test cases (TC-8.3, TC-7.4) run in PR testing on `vs`?
- **Q11** Resolved: no upstream branch writes `disk_usage`; it comes from the DUT image (N9). TC-2.2 keeps it optional.

## References

- HLD: [doc/storagemond/storagemond-hld.md](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/storagemond/storagemond-hld.md) (SONiC `e7a41e21`): [2.3 Daemon flow](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/storagemond/storagemond-hld.md#L61-L75), [2.4.4.1 Restart and reboot behavior](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/storagemond/storagemond-hld.md#L296-L358), [3.1 Schema](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/storagemond/storagemond-hld.md#L366-L388), [3.3 CONFIG_DB and YANG](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/storagemond/storagemond-hld.md#L443-L501), [4 Test plan table](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/storagemond/storagemond-hld.md#L503-L515)
- Python stormond: [sonic-stormond/scripts/stormond](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond) (sonic-platform-daemons `01c973a2`): [intervals L126-147](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L126-L147), [STATE_DB check L205-231](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L205-L231), [baseline L234-298](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L234-L298), [signals L397-418](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L397-L418), [loop L422-447](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/sonic-stormond/scripts/stormond#L422-L447)
- Rust stormond: [crates/stormond/src/main.rs](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/main.rs) ([intervals L124-176](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/main.rs#L124-L176)), [fsio.rs](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/fsio.rs), [publish.rs](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/publish.rs)
- Python stormond on the release branches: [`202511` (`9456e469`)](https://github.com/sonic-net/sonic-platform-daemons/blob/9456e469bb16a1bb1101c8f3eaaa414b25dd859c/sonic-stormond/scripts/stormond), [`202605` (`80cc6c3d`)](https://github.com/sonic-net/sonic-platform-daemons/blob/80cc6c3d45f92741a8343512fe57c43ff3797cbe/sonic-stormond/scripts/stormond), [`202611` (`6224bc86`)](https://github.com/sonic-net/sonic-platform-daemons/blob/6224bc863064557d55db7a82e28ac0e47d71813d/sonic-stormond/scripts/stormond)
- Rust stormond notes: [crates/stormond/README.md](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/README.md), [`main.rs` L341-346](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/main.rs#L341-L346), [`main.rs` L367-395](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/main.rs#L367-L395), [`fsio.rs` L326-352](https://github.com/sonic-net/sonic-platform-daemons/blob/01c973a24a9f604a5e914638bbfa5f8b43c174c0/crates/stormond/src/fsio.rs#L326-L352)
- Disk classes: [sonic_platform_base/sonic_storage/storage_devices.py](https://github.com/sonic-net/sonic-platform-common/blob/e314079dc0d8d5d572cd9bc5646088b00af450f7/sonic_platform_base/sonic_storage/storage_devices.py) (sonic-platform-common `e314079d`), [`emmc.py` L39-40](https://github.com/sonic-net/sonic-platform-common/blob/e314079dc0d8d5d572cd9bc5646088b00af450f7/sonic_platform_base/sonic_storage/emmc.py#L39-L40), [`storage_common.py` L43, L63](https://github.com/sonic-net/sonic-platform-common/blob/e314079dc0d8d5d572cd9bc5646088b00af450f7/sonic_platform_base/sonic_storage/storage_common.py#L30-L66), [`_escape_hatch.py` L714](https://github.com/sonic-net/sonic-platform-common/blob/e314079dc0d8d5d572cd9bc5646088b00af450f7/sonic_platform_api/_escape_hatch.py#L714)
- Fast, warm, and express reboot: sonic-utilities `02bbb60e` [`scripts/fast-reboot` L579](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/fast-reboot#L579) and [L1372-1393](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/fast-reboot#L1372-L1393), [`creator.py` L478-484](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/sonic_package_manager/service_creator/creator.py#L478-L484); sonic-buildimage [`docker_image_ctl.j2` L145-147](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/files/build_templates/docker_image_ctl.j2#L145-L147), [`docker-platform-monitor.mk` L43-45](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/rules/docker-platform-monitor.mk#L43-L45)
- supervisord: [docker-pmon.supervisord.conf.j2 L301-314](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/dockers/docker-platform-monitor/docker-pmon.supervisord.conf.j2#L301-L314) (sonic-buildimage `5ac5cce5`)
- YANG: [sonic-stormond-config.yang](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/yang-models/sonic-stormond-config.yang)
- sonic-mgmt (`d656d3d7`): [test_pcied.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/platform_tests/daemon/test_pcied.py), [daemon_utils.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/common/platform/daemon_utils.py), [db_comparison.py L152-159](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/common/db_comparison.py#L152-L159), [conditional mark L1172-1176](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/common/plugins/conditional_mark/tests_mark_conditions_platform_tests.yaml#L1172-L1176)
- Pull requests: [sonic-platform-daemons#433](https://github.com/sonic-net/sonic-platform-daemons/pull/433) (stormond), [sonic-platform-daemons#919](https://github.com/sonic-net/sonic-platform-daemons/pull/919) (Rust port), [sonic-mgmt#14191](https://github.com/sonic-net/sonic-mgmt/pull/14191) (first plan), [sonic-mgmt#15681](https://github.com/sonic-net/sonic-mgmt/pull/15681) (first tests), [sonic-mgmt#29607](https://github.com/sonic-net/sonic-mgmt/pull/29607) (`PMON_DAEMON` tests), [sonic-mgmt#16301](https://github.com/sonic-net/sonic-mgmt/pull/16301) (iSmart log ignore), [sonic-buildimage#29860](https://github.com/sonic-net/sonic-buildimage/pull/29860) and [sonic-buildimage#31194](https://github.com/sonic-net/sonic-buildimage/pull/31194) (Rust daemons in the image), [sonic-platform-daemons#730](https://github.com/sonic-net/sonic-platform-daemons/pull/730) (interval `try`, `202605` and later), [sonic-platform-daemons#886](https://github.com/sonic-net/sonic-platform-daemons/pull/886) (zero counters, `202611` and later), [sonic-platform-daemons#909](https://github.com/sonic-net/sonic-platform-daemons/pull/909) (positive intervals in Python, open), [sonic-utilities#3171](https://github.com/sonic-net/sonic-utilities/pull/3171) (`STORAGE_INFO` in the fast-reboot dump), [sonic-buildimage#18657](https://github.com/sonic-net/sonic-buildimage/pull/18657) (YANG model)
