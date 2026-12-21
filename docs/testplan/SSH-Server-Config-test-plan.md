# SSH Server Configuration (CONFIG_DB SSH_SERVER Table) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/18/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Address review comments: safe restore order (`max_sessions 0` before `DEL`, wait for hostcfgd), dead-man timer for every write and for `config_db.json`; `pam_limits` counts logind sessions (TC-3.5, N11); master `PerSourcePenalties authfail:0`; control-plane ACL check for the test port; root key login in TC-3.6; libyang 3 texts and [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) in TC-4.2 to TC-5.2; `ports abc` stops hostcfgd at its next start (TC-4.4, N5); file restore before the reboot of TC-6.3 (cold only); answers to Q2, Q3, Q5, Q6, Q7; new Q10; full links |
| 0.3 | 12/21/2026 | Khozema Miyaji | Address review comments: Safety rule 10 keeps `duthost` out only of the TC-3.5 window, and the TC-3.5 dead-man timer runs after 120 seconds; `pam_limits` ignores a limit of 1 (new bug B6 in N11, S19, TC-3.5, new Q11); each check with a known bug is its own test or parametrized case for its conditional mark (Automation Notes, TC-2.7, TC-4.4, TC-5.2, TC-5.3) |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed](#testbed)
- [Safety Rules](#safety-rules)
- [Setup Configuration](#setup-configuration)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Pre-validation Summary](#pre-validation-summary)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| `SSH_SERVER` table | CONFIG_DB table with one row, `SSH_SERVER\|POLICIES`. Its fields configure the OpenSSH server (`sshd`) of the host |
| hostcfgd | Host daemon in sonic-host-services. Its `SshServer` class rewrites `/etc/ssh/sshd_config` and restarts `ssh.service`. Its `PamLimitsCfg` class renders `/etc/security/limits.conf` for `max_sessions` |
| Render | The rewrite of `/etc/ssh/sshd_config` by hostcfgd: copy to `sshd_config.tmp`, edit with `sed -i`, check with `sshd -T -f sshd_config.tmp`, rename, `systemctl restart ssh` |
| `sshd -T` | Prints the effective server configuration. The test cases read the effective value from it, not from the file, because the file can hold the same keyword twice |
| Image default | The value in `/etc/ssh/sshd_config` of a new image, before any `SSH_SERVER` write. It is set by `build_debian.sh`, not by `init_cfg.json` |
| YANG default | The `default` statement in `sonic-ssh-server.yang`. It is not written to CONFIG_DB and is not applied to `sshd_config` |
| Sticky value | A value that stays in `sshd_config` after its CONFIG_DB field is deleted (see N4) |
| Test user | A local user created for the test (`tacacs_creds['local_user']`), used for every login that is expected to fail or to be limited, so that `admin` is never locked out |
| Guard session | A paramiko SSH session as `admin` to the management IP, opened before any change and kept open until the teardown is done |
| Dead-man timer | A transient systemd timer on the DUT that runs the restore script (saved row, `sshd_config`, `limits.conf`, and `config_db.json` when the test saved it) after a fixed time, unless the test cancels it |
| GCU | Generic Config Updater (`config apply-patch`), which validates the result against the SONiC YANG models |

## Introduction

### Objective

An operator needs to harden the SSH server of a switch: fewer authentication attempts, a shorter login grace time, an idle timeout, a limit on concurrent logins, another port, and a restricted algorithm set. The SSH server configuration feature stores these settings in the CONFIG_DB `SSH_SERVER|POLICIES` row, validates them with YANG, and hostcfgd applies them to `sshd` and PAM.

The only system test of the table in sonic-mgmt today is `tests/ssh/test_ssh_listen_addresses.py`, which covers the `listen_addresses` field. This test plan covers the other fields. It validates that:

1. the image defaults and the read-only CLI (`show ssh`) are what the documentation says;
2. each field is rendered to the right `sshd_config` keyword (or `limits.conf` line) with the right unit;
3. `sshd` enforces each value: authentication retries, login grace time, idle timeout, ports, concurrent logins, root login, password authentication, ciphers, key exchange, and MAC algorithms;
4. invalid values are rejected by the CLI and by YANG (GCU), and values written directly to CONFIG_DB do not break `sshd` or hostcfgd;
5. the deletion of a field or of the row has a defined result;
6. the configuration persists across `config reload`, hostcfgd restart, and reboot;
7. every test case leaves the DUT reachable through the management network, with the original SSH configuration.

## Feature Overview

### Configuration schema

```
SSH_SERVER|POLICIES
    authentication_retries   uint32 1..100      default 6     -> MaxAuthTries
    login_timeout            uint32 1..600 (s)  default 120   -> LoginGraceTime
    ports                    "p1[,p2...]"       default "22"  -> Port (one line per port)
    inactivity_timeout       uint32 0..35000 (min) default 15 -> ClientAliveInterval (min * 60)
    max_sessions             uint32 0..100      default 0     -> limits.conf "* - maxsyslogins N" (0 = no line)
    permit_root_login        yes | prohibit-password | forced-commands-only | no -> PermitRootLogin
    password_authentication  boolean            default true  -> PasswordAuthentication yes|no
    ciphers@                 leaf-list (enum)                 -> Ciphers a,b,c
    kex_algorithms@          leaf-list (enum)                 -> KexAlgorithms a,b,c
    macs@                    leaf-list (enum)                 -> MACs a,b,c
    listen_addresses@        leaf-list (IP)                   -> ListenAddress (covered by test_ssh_listen_addresses.py)
```

`config ssh inactivity-timeout <0..35000>` and `config ssh max-sessions <0..100>` write two of the fields. The other fields have no `config` command: they are written with `config apply-patch` or `sonic-db-cli`.

### Data path

1. A write to `SSH_SERVER|POLICIES` reaches `HostConfigDaemon.ssh_handler`, which calls `SshServer.policies_update` and then `PamLimitsCfg.update_config_file`.
2. `SshServer.policies_update` replaces its cache with the whole row (or with `{}` when the row is deleted; on `202511` it keeps the old row, S17) and calls `set_policies` only when the row is not empty (or when `listen_addresses` was applied before).
3. `set_policies` copies `sshd_config` to `sshd_config.tmp` and, for each field of the row:
   - `ports`: checks every port against 1..65535. One bad port stops the whole update.
   - an integer field out of the hostcfgd range: logs `Ssh <key> <value> out of range` and skips that field only.
   - a known field: replaces every line that starts with `<Keyword>` or `#<Keyword>` with `<Keyword> <value>`, or appends the line at the end of the file when there is none.
   - `max_sessions`: skipped (handled by `PamLimitsCfg`).
4. `sshd -T -f sshd_config.tmp` checks the result. On success the file is renamed to `sshd_config` and `systemctl restart ssh` runs. On failure the error is logged and the file is deleted.
5. `PamLimitsCfg` renders `/etc/security/limits.conf` from `/usr/share/sonic/templates/limits.conf.j2`, which writes `* - maxsyslogins <max_sessions>` when the value is more than 0. `pam_limits.so` is in the session stack of `/etc/pam.d/sshd` (after `pam_systemd`). On Debian trixie images (master and `202511`), `pam_limits` 1.7.0 counts logind sessions for `maxsyslogins`, not `utmp` entries (S19, N11).
6. At hostcfgd start, `SshServer.load` applies the row the same way, and `PamLimitsCfg.update_config_file` renders `limits.conf`.
7. hostcfgd logs `SSH Update: key: POLICIES, op: ..., data: ...` after both steps 2 and 5 are done (S7 L2595-L2599). The test waits for this line after a marker before the next step.

### Sources

All links are pinned to the master commits of 2026-12-17/18 used for this plan.

| # | Source | What it shows |
| - | ------ | ------------- |
| S1 | HLD [doc/ssh_config/ssh_config.md](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/ssh_config/ssh_config.md) L87-97, L99-110, L116-127, L237-245 | Policies, ranges (retries 3-100), defaults in `init_cfg.json`, the field name `max_syslogins`, the test list |
| S2 | sonic-host-services [scripts/hostcfgd](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd#L62-L79) L62-79 | Ranges (`authentication_retries` 3..100, `login_timeout` 1..600, `ports` 1..65535, `inactivity_timeout` 0..35000, `max_sessions` 0..100) and the keyword map |
| S3 | [hostcfgd L1199-1229](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd#L1199-L1229) | `load`, `modify_conf_file` (no render when the row is empty), `policies_update` (`ports` split on `,`, empty row -> `{}`) |
| S4 | [hostcfgd L1270-1287](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd#L1270-L1287) | `handle_ports_set`: range check with `int()`, delete of `Port`/`#Port` lines, insert at the first `Port` line |
| S5 | [hostcfgd L1345-1431](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd#L1345-L1431) | `set_policies`: bad port returns without deleting the `.tmp` file (L1350-1354), out of range skips (L1375-1378), minutes to seconds (L1382-1384), `sed` replace-or-append (L1394-1396), `sshd -T` and restart (L1410-1431) |
| S6 | [hostcfgd L1695-1766](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd#L1695-L1766) | `PamLimitsCfg`: reads `max_sessions`, keeps the old value when the row is absent (L1725-1729), renders `limits.conf` |
| S7 | [hostcfgd L2543-2575, L2595-2599, L2779](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd#L2595-L2599) | Start-up load, `ssh_handler`, subscription to `SSH_SERVER` |
| S8 | sonic-host-services [#32](https://github.com/sonic-net/sonic-host-services/pull/32) (merged 2023-06-27) and [#238](https://github.com/sonic-net/sonic-host-services/pull/238) (merged 2025-10-24) | First five fields, then `permit_root_login`, `password_authentication`, `ciphers`, `kex_algorithms`, `macs` |
| S9 | sonic-buildimage [sonic-ssh-server.yang](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/yang-models/sonic-ssh-server.yang#L34-L145) L34-145 | Types, ranges (`authentication_retries` 1..100), the `ports` pattern (L52), enums |
| S10 | sonic-buildimage [YANG model tests](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/tests/yang_model_tests/tests/ssh-server.json) | 25 YANG cases (valid row, one invalid value per field, `listen_addresses`) |
| S11 | sonic-buildimage [build_debian.sh L564-583](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/build_debian.sh#L564-L583) | Image defaults: `ClientAliveInterval 300`, `ClientAliveCountMax 0`, `MaxAuthTries 3` |
| S12 | sonic-buildimage [init_cfg.json.j2](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/files/build_templates/init_cfg.json.j2) | Has no `SSH_SERVER` entry |
| S13 | sonic-buildimage [Configuration.md L3518-3553](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/doc/Configuration.md#L3518-L3553) | Field list and example |
| S14 | sonic-buildimage [openssh patch 0002](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/openssh/patch/0002-Revert-commit-69334996-make-sshd_config-ClientAliveC.patch) | Keeps the old meaning of `ClientAliveCountMax 0`: disconnect after `ClientAliveInterval` of inactivity |
| S15 | sonic-utilities [config/main.py L11296-11326](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L11296-L11326) | `config ssh inactivity-timeout` (`IntRange(0, 35000)`) and `config ssh max-sessions` (`IntRange(0, 100)`) |
| S16 | sonic-utilities [show/main.py L3062-3076](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/main.py#L3062-L3076) | `show ssh`: prints `inactivity_timeout` (default text `900 <default>`) and reads the field `max_session` |
| S17 | sonic-host-services `202511` [hostcfgd L1057-1074](https://github.com/sonic-net/sonic-host-services/blob/8bece5ce2f9c4878b0e6f3e6c398f8c896b70a25/scripts/hostcfgd#L1057-L1074) | On `202511`, `policies_update` keeps the cached row when the row is deleted, and `modify_conf_file` renders it again and restarts `ssh` |
| S18 | sonic-swss-common [common/configdb.h L117-144](https://github.com/sonic-net/sonic-swss-common/blob/29ab589786574d7971b99138d6e2864bd7899ac7/common/configdb.h#L117-L144) | `listen()`: the start-up `init_data_handler` call (L117-118) is outside the `try`; a `ValueError` of a table handler is ignored (`except ValueError: pass`, L143-144) |
| S19 | Linux-PAM `v1.7.0` [pam_limits.c L278-344](https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_limits/pam_limits.c#L278-L344), [L389-397](https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_limits/pam_limits.c#L389-L397), [L1202-1217](https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_limits/pam_limits.c#L1202-L1217) | With logind, `maxsyslogins` counts all logind sessions (`sd_get_sessions`); a limit of 1 is ignored: `check_logins()` logs `Maxlogin limit needs to be 2 or higher with systemd-logind` and returns `LIMIT_ERR` (L289-292), and `setup_limits()` refuses the login only on `LOGIN_ERR` (L1205-1213), so the login is allowed (B6); the log `Too many logins (max N) for <user>`; root (uid 0) is not checked |
| S20 | sonic-buildimage [build_debian.sh L596-599, L607-608](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/build_debian.sh#L596-L608) | Master sets `PerSourcePenalties authfail:0` ([sonic-buildimage#29318](https://github.com/sonic-net/sonic-buildimage/pull/29318), merged 2026-09-22, backported to `202605`, not to `202511`) and installs `libpam-systemd` for the login limit |
| S21 | sonic-host-services [caclmgrd L106-110, L753, L987-991](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/caclmgrd#L106-L110) | The `SSH` ACL service has the fixed port 22; `ESTABLISHED,RELATED` is accepted ([L753](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/caclmgrd#L753)); with any control-plane ACL rule, a final `-A INPUT -j DROP` is added ([L987-991](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/caclmgrd#L987-L991)) |
| S22 | OpenSSH `V_10_0_P2` [auth-passwd.c L90](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/auth-passwd.c#L90), [auth2.c L385](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/auth2.c#L385), [auth.c L351-369](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/auth.c#L351-L369) | A root password fails unless `PermitRootLogin yes` (only `Failed password for root` is logged); `ROOT LOGIN REFUSED FROM` is logged only after a successful authentication, for example with a key |
| S23 | sonic-host-services [hostcfgd.service](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/data/debian/sonic-host-services-data.hostcfgd.service) | No `Restart=`: when hostcfgd exits, systemd does not start it again |
| S24 | libyang `v3.12.2` [ly_common.h L314](https://github.com/CESNET/libyang/blob/v3.12.2/src/ly_common.h#L314) | Master range error text: `Unsatisfied range - value "<v>" is out of the allowed range.` (`202511` uses libyang 1: `Value "<v>" does not satisfy the constraint "<range>"`) |

Related open items: [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open PR: rebuilds `sshd_config` from a copy of the image file on each change, and lowers the hostcfgd minimum of `authentication_retries` to 1; affects B1, N4, TC-4.2, TC-4.3, TC-5.1, TC-5.2), [sonic-buildimage#31819](https://github.com/sonic-net/sonic-buildimage/issues/31819) with its fix [sonic-buildimage#31820](https://github.com/sonic-net/sonic-buildimage/pull/31820) (B2, open), and [sonic-host-services#569](https://github.com/sonic-net/sonic-host-services/issues/569) (B5, open).

### Behavior taken from the code

| Behavior | Source |
| -------- | ------ |
| A new image has no `SSH_SERVER` row, so hostcfgd does not touch `sshd_config`. The image defaults apply: `MaxAuthTries 3`, `LoginGraceTime` 120 (OpenSSH built-in), `ClientAliveInterval 300`, `ClientAliveCountMax 0`, `Port 22`. | S11, S12, S3 |
| `authentication_retries` 1 and 2 pass YANG but are below the hostcfgd minimum 3. hostcfgd logs `Ssh authentication_retries <v> out of range` and leaves `MaxAuthTries` as it was. | S2, S5, S9 |
| `inactivity_timeout` is in minutes. hostcfgd writes `ClientAliveInterval <min * 60>`. 0 writes `ClientAliveInterval 0`, which disables the timeout. | S5 L1382-1384 |
| `max_sessions` is not written to `sshd_config`. It becomes `* - maxsyslogins N` in `/etc/security/limits.conf` when N > 0. On trixie images `maxsyslogins` counts all logind sessions of all users (also SSH sessions without a terminal and systemd manager sessions). pam_limits does not apply it to root, and it ignores a limit of 1 (B6). | S6, S19, limits.conf.j2 on the DUT |
| One port out of 1..65535 stops the whole update: no field of the row is applied, and `sshd_config.tmp` is left on disk. A port that is not an integer (or an integer field that is not an integer) raises `ValueError`, which `listen()` ignores without a log; at the next hostcfgd start the same row makes hostcfgd exit (N5). | S5 L1350-1354, S4, S18, S23 |
| `sshd -T` failure (for example an unknown algorithm written directly to CONFIG_DB) logs `Failed to update sshd config file - sshd -T returned <rc> with error <stderr>`, deletes the `.tmp` file, and keeps the running `sshd`. | S5 L1410-1431 |
| A deleted field, or a deleted row, does not restore anything: on master `set_policies` is not called for an empty row, and for a smaller row it writes only the remaining fields. On `202511` a deleted row renders the cached old row again and restarts `ssh`. [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) changes this. | S3, S5, S17 |
| `ssh.service` has `KillMode=process`, so `systemctl restart ssh` keeps the existing sessions. | DUT (`systemctl show ssh`) |

## Existing Coverage and Gap Analysis

sonic-mgmt links are pinned to master `d656d3d77560385d5630aa0bc54c15d8f2809b03`.

| Artifact | What it covers | Coverage of the feature |
| -------- | -------------- | ----------------------- |
| [tests/ssh/test_ssh_listen_addresses.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/ssh/test_ssh_listen_addresses.py) (L48-109, L145-170, L173-243) | `SSH_SERVER\|POLICIES` `listen_addresses`: bind to the configured addresses, removal restores `0.0.0.0` and `::`, restore in `finally` | `listen_addresses` only. This plan reuses its HSET/HDEL helpers, `ss -lntp` parser, and restore pattern |
| [tests/ssh/test_ssh_limit.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/ssh/test_ssh_limit.py) (L55-112, L114-146, L149-163, L166-201) | Replaces `limits.conf.j2` with a per-user `maxlogins` line and restarts hostcfgd; the second login of the test user gets `There were too many logins for`. The limit is 1, or 2 on images with `sonic_os_version` 13 or later (trixie), because pam_limits 1.7.0 counts the systemd manager session (L85-95) | The PAM limit path only. It does not write `max_sessions` and does not test `maxsyslogins`. This plan reuses `setup_local_user`, the AAA switch, and `get_login_result` |
| [tests/ssh/test_ssh_ciphers.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/ssh/test_ssh_ciphers.py) (L16-56) and [conftest.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/ssh/conftest.py) (L15-32, L45-96) | Logs in with each algorithm of `ssh -Q`; algorithms outside `PERMITTED_*` are `xfail` | Image defaults only. It does not write `ciphers`, `kex_algorithms`, or `macs`. This plan reuses `connect_with_specified_ciphers` and the `PERMITTED_*` lists |
| [tests/ssh/test_ssh_default_password.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/ssh/test_ssh_default_password.py) (L16-50) | Default password login, with TACACS+ switched off | None. The `disable_tacacs_for_test` pattern is reused |
| [tests/ssh/test_ssh_stress.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/ssh/test_ssh_stress.py) | Many parallel sessions and commands | None |
| [tests/dut_console/test_idle_timeout.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/dut_console/test_idle_timeout.py) | `TMOUT` of the serial console | None (serial console, not `sshd`) |
| [tests/tacacs/test_authorization.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/tacacs/test_authorization.py) (L141-168), [tests/platform_tests/broadcom/test_ser.py](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/tests/platform_tests/broadcom/test_ser.py) (L25-38) | Edit `sshd_config` directly and copy it back | Helper only. The backup and restore of the file is the same idea as the `sshd_config_guard` fixture |
| [ansible/config_sonic_basedon_testbed.yml](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/ansible/config_sonic_basedon_testbed.yml#L1646) L1646, [ansible/upgrade_sonic.yml](https://github.com/sonic-net/sonic-mgmt/blob/d656d3d77560385d5630aa0bc54c15d8f2809b03/ansible/upgrade_sonic.yml#L103) L103 | `sed` sets `ClientAliveInterval 900` at deploy and upgrade | Not a test. A testbed can start with 900, not the image default 300 (see TC-1.1) |
| sonic-host-services `tests/hostcfgd/hostcfgd_ssh_server_test.py`, `test_ssh_server_vectors.py` | Unit tests of `SshServer` with mocked files and commands | Unit level. No real `sshd`, PAM, or login |
| sonic-buildimage YANG model tests (S10) | One invalid value per field, enums, `listen_addresses` | YANG only. No case for `authentication_retries` 1 or 2 or for port 65536 |
| `docs/testplan/SSH-ciphers-test-plan.md`, `SSH-stress-test-plan.md` | Image algorithms and stress | No `SSH_SERVER` field |

A search of open sonic-mgmt pull requests (2026-12-18) for `ssh` test plans, `SSH_SERVER`, `sshd`, `ssh config`, and `ssh server` found no test plan or test for this table. So this plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No test of the image defaults against the YANG and HLD defaults, or of `show ssh`. |
| G2 | No test that `authentication_retries`, `login_timeout`, `ports`, `inactivity_timeout`, `permit_root_login`, `password_authentication`, `ciphers`, `kex_algorithms`, and `macs` are rendered to `sshd_config` with the right keyword and unit. |
| G3 | No test that `sshd` enforces these values on a real login. |
| G4 | No test of `max_sessions` through CONFIG_DB (`maxsyslogins` in `limits.conf`). |
| G5 | No test of `config ssh` input checks, of YANG through GCU, or of invalid values written directly to CONFIG_DB. |
| G6 | No test of field and row deletion, `config reload`, hostcfgd restart, or reboot. |
| G7 | No shared fixture that changes the SSH server safely on a shared DUT (guard session, file backup, dead-man timer). |

## Scope

### In scope

- The `SSH_SERVER|POLICIES` fields `authentication_retries`, `login_timeout`, `ports`, `inactivity_timeout`, `max_sessions`, `permit_root_login`, `password_authentication`, `ciphers`, `kex_algorithms`, and `macs`.
- The hostcfgd render of `/etc/ssh/sshd_config` and `/etc/security/limits.conf`, and the restart of `ssh.service`.
- The effect on `sshd`: the effective value in `sshd -T`, and the behavior of a real login.
- `config ssh inactivity-timeout`, `config ssh max-sessions`, `show ssh`, `config apply-patch`, and direct CONFIG_DB writes.
- Field and row deletion, `config reload`, hostcfgd restart, and cold reboot.

### Out of scope

- `listen_addresses`, which `tests/ssh/test_ssh_listen_addresses.py` covers. TC-2.8 only checks that a write of another field keeps it.
- The algorithm list of the image, which `tests/ssh/test_ssh_ciphers.py` covers.
- The serial console (`SERIAL_CONSOLE` table, `TMOUT`), which `tests/dut_console/` covers.
- TACACS+, RADIUS, and LDAP authentication. The test uses local users.
- SSH client configuration (`/etc/ssh/ssh_config`) and the SSH clients that run in containers.
- Image upgrade with `db_migrator`. The table has no migration step.
- sonic-host-services unit tests.

## Current Implementation Notes

N1, N2 and N3 (GCU dry run), N9 and N10 (render simulation), the default text of `show ssh` in N6, and N12 were seen on the DUT with read-only commands, GCU dry runs, and the render simulation (see [Pre-validation Summary](#pre-validation-summary)). B4 in N6 comes from the sonic-utilities source (the DUT image has a local fix). N4, N5, N7, and N8 come from the master source, and N11 from the Linux-PAM `v1.7.0` source (S19). They were not run, because they need a change of the SSH server on a shared DUT.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | The image defaults are not the YANG defaults: `MaxAuthTries 3` (YANG 6), `ClientAliveInterval 300` = 5 minutes (YANG 15 minutes), `ClientAliveCountMax 0`. `init_cfg.json.j2` has no `SSH_SERVER` row, although HLD section 1.8 says the defaults are added there. So `show ssh` and the YANG defaults do not describe the running `sshd`. | TC-1.1, TC-1.2 | Q1 |
| N2 | **Bug B1:** YANG accepts `authentication_retries` 1 and 2 (range 1..100), and GCU applies them (`Patch applied successfully.` in a dry run). hostcfgd has the minimum 3, logs `Ssh authentication_retries 2 out of range`, and does not change `MaxAuthTries`. The user gets no error. `sshd` itself accepts `MaxAuthTries 1` and `2`. The HLD says 3-100. [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) fixes B1 in hostcfgd (minimum 1), not in YANG. | TC-4.2, TC-4.3 | Q2, [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) |
| N3 | **Bug B2:** the YANG `ports` pattern ends with `6553[0-6]`, so it accepts 65536. GCU applies `ports` `65536` in a dry run. hostcfgd rejects the port and drops the whole update (no field is applied). `sshd -T` rejects `Port 65536` with `Badly formatted port number.` | TC-4.2, TC-4.4 | Q2, [sonic-buildimage#31819](https://github.com/sonic-net/sonic-buildimage/issues/31819) (fix [sonic-buildimage#31820](https://github.com/sonic-net/sonic-buildimage/pull/31820), open) |
| N4 | **Sticky values:** deleting a field, or the whole row, does not restore the image default. The old value stays in `sshd_config` until another write or a new image. The HLD does not define this. On `202511`, deleting the row even renders the cached old row again and restarts `ssh` (S17). [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) rebuilds `sshd_config` from a copy of the image file, so a deleted field gets the image value back. | TC-5.1, TC-5.2 | Q3, [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) |
| N5 | **Bug B3:** a bad port (out of range, or not an integer) returns from `set_policies` without deleting `/etc/ssh/sshd_config.tmp`. A port that is not an integer (for example `abc`), or an integer field that is not an integer, raises `ValueError` in the hostcfgd callback. `ConfigDBConnector.listen()` ignores it (S18 L143-144): hostcfgd stays active and logs nothing. But at start, `listen()` calls the init handler outside the `try` (S18 L117-118), so with such a row in CONFIG_DB hostcfgd exits at its next start (restart, `config reload`, reboot), and `hostcfgd.service` has no `Restart=` (S23). Until the row is fixed and hostcfgd is started again, no change of AAA, NTP, syslog, or other hostcfgd tables is applied. YANG blocks both values, so only a direct CONFIG_DB write reaches them. | TC-4.4 | Q4 |
| N6 | **Bug B4:** `show ssh` in sonic-utilities master, 202511, and 202505 reads the field `max_session`, not `max_sessions` (S16 L3073). So it always prints `0 <default>`. Its default text for `inactivity-timeout` is `900 <default>`, but the unit of the field is minutes and the image default is 300 seconds. The DUT image used for pre-validation reads `max_sessions` (a local fix), so B4 is not seen there. | TC-1.2, TC-2.7 | None |
| N7 | **Bug B5:** when the `SSH_SERVER\|POLICIES` row is deleted, `PamLimitsCfg.read_max_sessions_config(None)` keeps the old value, so `* - maxsyslogins N` stays in `limits.conf` until hostcfgd restarts. Deleting only the field removes the line. This also hits a restore by `DEL`: hostcfgd writes the line again, maybe after the test copied the saved file back, so the restore writes `max_sessions 0` first (Safety rule 6). | TC-5.3, restore | [sonic-host-services#569](https://github.com/sonic-net/sonic-host-services/issues/569) |
| N8 | `max_sessions` out of range (for example 101, written directly) is logged as out of range by `SshServer`, but `PamLimitsCfg` has no range check and writes `* - maxsyslogins 101`. | TC-4.3 | None |
| N9 | Two ports are written in the reverse order (`ports` `22,2222` gives `Port 2222` and then `Port 22`), and `MaxAuthTries` and `ClientAliveInterval` are written on two lines (the commented Debian line and the SONiC line). `sshd -T` is correct. The test reads `sshd -T`, not the file. | TC-2.1, TC-2.3, TC-2.4 | None |
| N10 | A field that is absent from `sshd_config` (for example `Ciphers`) is appended at the end of the file. If the file ends in an active `Match` block, the line applies only inside the block. The image file has no active `Match` block today. | TC-2.6 | None |
| N11 | On trixie images (master and `202511`), `pam_limits` 1.7.0 counts logind sessions, not `utmp` entries: for `maxsyslogins` the count is every logind session of every user (S19 L278-344), also SSH sessions without a terminal (Ansible, `scp`) and the systemd manager sessions. `who` does not show all of them; `loginctl list-sessions` does. Only root is exempt (S19 L1202). `/etc/pam.d/sshd` runs `pam_limits` for every SSH session, so a low `max_sessions` on a shared DUT rejects the logins of other users and of the test framework (`duthost`). **Bug B6:** `pam_limits` ignores a limit of 1: it logs `Maxlogin limit needs to be 2 or higher with systemd-logind` and allows the login (S19 L289-292, L1205-1213). CLI, YANG and hostcfgd accept `max_sessions 1` and write `* - maxsyslogins 1`, so `config ssh max-sessions 1` has no effect on master and `202511` images, and the user gets no error. | TC-2.7, TC-3.5 | Q5 (answered), Q11 |
| N12 | OpenSSH 10 has per-source penalties on by default (see [Safety Rules](#safety-rules), rule 9). On `202511` the DUT has `authfail:5`. Master sets `PerSourcePenalties authfail:0` (S20), so wrong passwords add no penalty there, but failed negotiations (`noauth:1`, TC-3.7) and login grace timeouts (`grace-exceeded:10`, TC-3.2) still do on both branches. A test that fails many logins or negotiations from one address blocks that address for 15 to 600 seconds. This also applies to the `xfail` algorithms of `tests/ssh/test_ssh_ciphers.py`, which fail negotiation from the test server. | TC-3.1, TC-3.2, TC-3.6 to TC-3.8 | Q6 |

Differences between the HLD and the implementation. These are documentation differences, not test failures:

| HLD text | Implementation |
| -------- | -------------- |
| Field `max_syslogins` (sections 1.10.1, 1.10.2, 1.10.4) | `max_sessions` (YANG, hostcfgd, CLI) |
| `authentication_retries` 3-100 (section 1.7.2) | YANG 1..100, hostcfgd 3..100 (N2) |
| Defaults are added to `init_cfg.json.j2` (section 1.8) | Not added (N1) |
| `ports` 1-65535 | YANG accepts 65536 (N3) |
| Only five policies | Five more fields since [sonic-host-services#238](https://github.com/sonic-net/sonic-host-services/pull/238), and `listen_addresses` |
| `Configuration.md` example `"permit_root_login": "false"` (S13) | Not a valid enum value. YANG rejects it |

## Testbed

The test cases need only the DUT and the sonic-mgmt test server, which reaches the DUT management IP. No PTF, no neighbors, and no traffic are needed.

| Topology | Use |
| -------- | --- |
| Any physical topology (`t0`, `t1`, `t1-lag`, `t2`, and similar) | All test cases |
| KVM (`vs`) | All test cases except TC-6.3 (reboot), which is optional on KVM |
| Multi-ASIC | All test cases once. `SSH_SERVER` is a host table, and `sshd` runs only on the host |
| `t2` chassis | All test cases on the supervisor and on one linecard (each card has its own `sshd` and CONFIG_DB) |
| DUT with management VRF | All test cases. Logins go to the management IP in the management VRF |

The test server must be able to open TCP connections to the management IP on port 22 and on the test port (2222 by default, see [Setup Configuration](#setup-configuration)). A firewall between them must allow the test port, or the test case is skipped. On the DUT itself, caclmgrd allows SSH only on the fixed port 22, and with any control-plane ACL rule it adds a final `-A INPUT -j DROP` (S21). The setup reads `sudo iptables -S INPUT` and `sudo ip6tables -S INPUT`; when this `DROP` is there, the steps that connect to the test port (TC-3.4) are skipped.

## Safety Rules

The DUT can be a shared CI/CD device, and a wrong SSH setting can lock every user out. These rules apply to every test case that writes the table:

1. **Guard session:** Before the first change, the test opens a paramiko session as `admin` to the management IP and keeps it open until the teardown is done. `systemctl restart ssh` keeps existing sessions (`KillMode=process`), so the guard session survives every render.
2. **File backup:** Before the first change, the fixture copies `/etc/ssh/sshd_config` and `/etc/security/limits.conf` to `/etc/ssh/sshd_config.sshcfg_test` and `/etc/security/limits.conf.sshcfg_test`, and saves the `SSH_SERVER|POLICIES` row (`HGETALL`, or "absent") to `/etc/ssh/sshcfg_test_row.json`. Before a `config save` (TC-6.1, TC-6.3) it also copies `/etc/sonic/config_db.json` to `/etc/sonic/config_db.json.sshcfg_test`. Before TC-3.6 it copies `/root/.ssh/authorized_keys` to `/root/.ssh/authorized_keys.sshcfg_test` (or records that it is absent).
3. **Dead-man timer:** Before the first write of every test case that writes the table, the fixture writes the restore script `/etc/ssh/sshcfg_test_restore.sh` (the steps of rule 6), stops and resets an old unit (`systemctl stop sshcfg-test-restore.timer sshcfg-test-restore.service; systemctl reset-failed sshcfg-test-restore.timer sshcfg-test-restore.service`, because `systemd-run` fails while a failed unit with this name is loaded), and starts it with `systemd-run --on-active=600 --unit=sshcfg-test-restore /bin/sh /etc/ssh/sshcfg_test_restore.sh`. TC-3.5 uses `--on-active=120`: its limit blocks every non-root login when the count reaches it, and its window is at most 30 seconds, so a stopped test process blocks other users for at most 2 minutes. The teardown runs the same script through the guard session and then stops the timer. If the test process dies, the DUT restores itself after 10 minutes. After a reboot (TC-6.3) the transient timer is gone, so the fixture starts it again first.
4. **Port 22 stays:** every `ports` value has 22 in it, except in TC-3.4 step 3, which runs only through the guard session with the dead-man timer.
5. **Test user:** logins that are expected to fail or to be limited use the test user, never `admin`. `authentication_retries` and `login_timeout` tests do not use `admin`.
6. **Restore (teardown and timer script):** hostcfgd renders `sshd_config` and `limits.conf` in parallel with the restore (N4, N7, S17), so each row write waits until hostcfgd has handled it: the script writes `logger -t SSHCFG_TEST <marker>`, writes the row, and waits (up to 30 seconds; after a timeout it goes on, and the teardown reports it) for the hostcfgd line `SSH Update: key: POLICIES` after the marker. The steps:
   1. `HSET 'SSH_SERVER|POLICIES' max_sessions 0`, wait for hostcfgd, and wait until `limits.conf` has no `maxsyslogins` line. This clears the cached value of `PamLimitsCfg` (B5), so the `DEL` does not write the test limit again.
   2. `DEL 'SSH_SERVER|POLICIES'` and wait for hostcfgd. If the saved row is not empty, one `HSET` of the saved fields and wait for hostcfgd.
   3. Copy back `sshd_config` and `limits.conf`, delete `/etc/ssh/sshd_config.tmp`, and run `systemctl restart ssh`.
   4. If the test saved `config_db.json`, copy back `/etc/sonic/config_db.json.sshcfg_test`. If the test changed `authorized_keys` of root, copy back the saved file (or delete it when it was absent) and delete the temporary key.
   5. The teardown then checks that the row, the full `sshd -T` output, and the `sshd_config` and `limits.conf` checksums are the same as before, and that `systemctl is-active hostcfgd ssh` prints `active` twice.

   It restores the files because of N4: deleting the fields does not restore `sshd_config`. It restores the row too, so that a later hostcfgd restart does not apply the test value again.
7. **Check:** after the teardown, a new paramiko login as `admin` and a `duthost.shell("true")` must succeed. If they fail, the fixture logs the guard session output and raises.
8. **No `config save`** except in TC-6.1 and TC-6.3, which use the `backup_and_restore_config_db` fixture and the `config_db.json` copy of rule 2.
9. **Failed logins from the DUT itself (N12):** OpenSSH 10 on the `202511` DUT has `PerSourcePenalties crash:90 authfail:5 noauth:1 grace-exceeded:10 refuseconnection:10 max:600 min:15` and `PerSourcePenaltyExemptList none`. On master, `authfail` is 0 (S20); the other penalties are the same. Failed authentications (on `202511`), connections closed before authentication (for example a failed algorithm negotiation), and login grace timeouts add a penalty to the source address. When the penalty reaches 15 seconds, `sshd` refuses every new connection from that address for up to 600 seconds. If the failed logins come from the sonic-mgmt test server, Ansible is locked out with them. So every login that is expected to fail (TC-3.1, TC-3.2, TC-3.6, TC-3.7 negative part, TC-3.8) runs on the DUT, through the guard session, to `127.0.0.1` (the DUT has `sshpass`, `pexpect` 4.9.0, and `paramiko` 3.5.1). Only logins that are expected to succeed come from the test server.
10. **Login limit (N11):** before any write of `max_sessions` more than 0, the test reads `loginctl list-sessions --no-legend | wc -l`. A value of 20 (TC-2.7, TC-4.3, TC-5.3, TC-6.x, TC-7.x) is written only when the count is 10 or less; otherwise the step is skipped. With 20 and a count of 10 or less, `duthost` (also `config reload`, the reboot helper and the wait for the critical services in TC-6.1 and TC-6.3) stays below the limit. Only while the limit of TC-3.5 (the count plus 2) is set, the test does not use `duthost`.
11. **hostcfgd start (N5):** while CONFIG_DB has a value that makes hostcfgd exit at start (TC-4.4 step 3), the test does not restart hostcfgd, run `config reload`, or reboot, and the dead-man timer stays until the row is fixed.

## Setup Configuration

| Item | Value | Why |
| ---- | ----- | --- |
| Test user | `tacacs_creds['local_user']`, created with `setup_local_user` (tests/common/helpers/tacacs/tacacs_helper.py L28) | A local user with a known password. Failed logins and limits hit only this user |
| AAA | `config aaa authentication login default` when the DUT has `tacacs+`, and back in teardown (as in `test_ssh_limit.py`) | Local password login of the test user. The pre-validation DUT has `AAA authentication login tacacs+` |
| Test port | 2222. Parameter `--ssh_test_port` | A port that no other service uses. The test checks with `ss -lnt` that it is free |
| Timeouts | `HOSTCFGD_APPLY_TIMEOUT` 30 s, interval 2 s (as in `test_ssh_listen_addresses.py` L49-50) | hostcfgd renders and restarts `ssh` in a few seconds |
| Algorithm lists | `PERMITTED_ENC_CIPHERS`, `PERMITTED_MACS`, `PERMITTED_KEXS` from `tests/ssh/conftest.py` L15-32 | The lists that the existing cipher test already expects. They must keep a cipher, MAC, and key exchange that paramiko and Ansible can use (checked in TC-3.7 step 1) |

### Standard checks

- **Effective value:** `sudo sshd -T | grep -i '^<keyword> '`. For a keyword that `sshd -T` prints in lower case and in seconds (`logingracetime`, `clientaliveinterval`), the value is in seconds.
- **Render done:** `wait_until(30, 2, 0, ...)` until `sshd -T` shows the value, and `systemctl show ssh -p ActiveEnterTimestamp` is later than the write (one restart).
- **hostcfgd handled the write:** a `SSH Update: key: POLICIES` line in `/var/log/syslog` after the `logger -t SSHCFG_TEST <marker>` line written just before the write.
- **Applied with error:** a hostcfgd log line in `/var/log/syslog` after a `logger -t SSHCFG_TEST <marker>` line, read with `sudo`.
- **No leftover:** `/etc/ssh/sshd_config.tmp` does not exist, and `systemctl is-active ssh hostcfgd` prints `active` twice.
- **Reachable:** a new paramiko login as `admin` to the management IP succeeds.

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Row | `sonic-db-cli CONFIG_DB HGETALL 'SSH_SERVER\|POLICIES'`, `HSET`, `HDEL`, `DEL` |
| CLI | `sudo config ssh inactivity-timeout <0..35000>`, `sudo config ssh max-sessions <0..100>` |
| Show | `show ssh` (headers `inactivity-timeout`, `max-sessions`) |
| GCU | `sudo config apply-patch [-d] <file>` (`-d` is a dry run) |
| Effective `sshd` value | `sudo sshd -T`, and for one user `sudo sshd -T -C user=<u>,host=<h>,addr=<ip>` |
| Rendered files | `grep -nE '^#?(Port\|MaxAuthTries\|LoginGraceTime\|ClientAlive\|PermitRootLogin\|PasswordAuthentication\|Ciphers\|KexAlgorithms\|MACs) ' /etc/ssh/sshd_config`, `grep -v '^#' /etc/security/limits.conf` |
| Listening ports | `sudo ss -lntp \| grep sshd` |
| Sessions | `loginctl list-sessions --no-legend \| wc -l` (the `maxsyslogins` count on trixie images, N11), `who` (terminal sessions only) |
| Control-plane ACL | `sudo iptables -S INPUT`, `sudo ip6tables -S INPUT` (a final `-A INPUT -j DROP` means that only port 22 is open for SSH) |
| Logs | `sudo grep -E 'hostcfgd.*(Ssh\|sshd config\|SSH Update)' /var/log/syslog`, `sudo grep sshd /var/log/auth.log` |

## Test Cases

Each test case that writes the table uses the `sshd_config_guard` fixture (guard session, file backup, saved row, dead-man timer, restore, and reachability check; see [Safety Rules](#safety-rules) and [Automation Notes](#automation-notes)). The dead-man timer runs for every test case that writes; "Uses the dead-man timer" below marks the cases that can block logins without it.

Labels:

- **Pre-validated (read-only)**: run on the DUT with the commands of the test case. Nothing was written.
- **Pre-validated (dry run)**: run on the DUT with `config apply-patch -d` or with a CLI input that the CLI rejects. CONFIG_DB was checked before and after: no `SSH_SERVER` key.
- **Render simulated**: the hostcfgd `sed` commands were run on the DUT in a pipe, `sed ... /etc/ssh/sshd_config | sshd -T -f /dev/stdin`, so `sshd` checked the result without a file being written. hostcfgd, the restart, and the login were not run.
- **Not pre-validated**: needs a change of the SSH server, which is not allowed on the shared DUT.

The DUT for the pre-validation is a Broadcom-based single-ASIC switch running `SONiC.202511I20261217004920` with OpenSSH `10.0p2 Debian-7+fips` (FIPS off). Its hostcfgd is older than master (no `listen_addresses`), but the code of the fields in this plan is the same.

### 1. Defaults and Read-only CLI

#### TC-1.1 Image defaults without an `SSH_SERVER` row

**Pre-validated (read-only).**

- **Steps:**
  1. Read `sonic-db-cli CONFIG_DB HGETALL 'SSH_SERVER|POLICIES'`.
  2. Read `sudo sshd -T`, `/etc/security/limits.conf`, and `ls /etc/ssh/`.
- **Expected:**
  - When the row is absent (the default of a new image): `port 22`, `maxauthtries 3`, `logingracetime 120`, `clientaliveinterval 300`, `clientalivecountmax 0`, `maxsessions 10`, `permitrootlogin without-password`, `passwordauthentication yes`, `listenaddress 0.0.0.0:22` and `listenaddress [::]:22`.
  - `persourcepenalties` has `authfail:0` on master images (S20) and `authfail:5` on `202511` images (N12). The test records the value.
  - `limits.conf` has no `maxsyslogins` line. `/etc/ssh/` has no `sshd_config.tmp`.
  - On a testbed deployed by sonic-mgmt, `clientaliveinterval` can be 900 (set by `config_sonic_basedon_testbed.yml` L1646). The test records the value and uses it as the baseline.
  - When the row exists, each field in it is effective in `sshd -T` (as in TC-2.1 to TC-2.7). The test records the row as the baseline.
- **Observed:** no `SSH_SERVER` key. `sshd -T` printed exactly the values above, with `clientaliveinterval 300`. `limits.conf` had no line that is not a comment. No `.tmp` file.
- **Known difference (N1):** the YANG defaults (6 retries, 15 minutes) are not in effect. The test does not fail on it; it reports it.

#### TC-1.2 `show ssh` and `config ssh` help

**Pre-validated (read-only).**

- **Steps:** Run `show ssh`, `show ssh --help`, and `config ssh --help`.
- **Expected:**
  - `show ssh` prints the headers `inactivity-timeout` and `max-sessions`. With no row it prints `900 <default>` and `0 <default>`.
  - `config ssh --help` prints `Configuring system ssh behavior` and the commands `inactivity-timeout` and `max-sessions`.
- **Observed:** as expected.
- **Known issues:** `900 <default>` is not the effective value (300 seconds) and is not in the unit of the field (minutes) (N1, N6). On images with B4, `max-sessions` is always `0 <default>` (checked in TC-2.7).

### 2. Render of Each Field

Common steps of TC-2.1 to TC-2.7: write the field, wait for the render (standard check), read `sshd -T` and the file, run the "no leftover" check, and check that the guard session still runs a command. The teardown restores the files and the row.

#### TC-2.1 `authentication_retries` -> `MaxAuthTries`

**Render simulated** (value 5).

- **Parametrize:** 3, 6, 100.
- **Steps:** `sonic-db-cli CONFIG_DB HSET 'SSH_SERVER|POLICIES' authentication_retries <v>`.
- **Expected:** `sshd -T` prints `maxauthtries <v>`. The file has `MaxAuthTries <v>` on two lines (the commented Debian line and the SONiC line, N9) and no other `MaxAuthTries` value. `ssh.service` restarted once.
- **Observed (simulation):** `MaxAuthTries 5` on lines 36 and 133, `maxauthtries 5`.

#### TC-2.2 `login_timeout` -> `LoginGraceTime`

**Render simulated** (value 60, and 600).

- **Parametrize:** 1, 60, 600.
- **Steps:** HSET `login_timeout <v>`.
- **Expected:** `sshd -T` prints `logingracetime <v>`, and the file has `LoginGraceTime <v>` (in place of `#LoginGraceTime 2m`).

#### TC-2.3 `inactivity_timeout` -> `ClientAliveInterval`, with `config ssh inactivity-timeout`

**Render simulated** (10 minutes -> 600; 0 and 2100000 checked by `sshd -T`).

- **Parametrize:** 0, 1, 15, 35000 (minutes).
- **Steps:** `sudo config ssh inactivity-timeout <v>`, then `show ssh`.
- **Expected:**
  - The row has `inactivity_timeout` `<v>`.
  - `sshd -T` prints `clientaliveinterval <v * 60>` (0, 60, 900, 2100000) and still `clientalivecountmax 0`.
  - `show ssh` prints `<v>` under `inactivity-timeout`.
- **Observed (simulation):** `clientaliveinterval 600`, `clientalivecountmax 0`. `ClientAliveInterval 0` and `ClientAliveInterval 2100000` pass `sshd -T`.

#### TC-2.4 `ports` -> `Port`

**Render simulated** (`22,2222`). Uses the dead-man timer.

- **Steps:**
  1. HSET `ports 22,<test port>`.
  2. HSET `ports 22`.
- **Expected:**
  - After step 1, `sshd -T` prints `port 22` and `port 2222` (in any order, N9), and `sudo ss -lntp | grep sshd` shows `sshd` on `:22` and `:2222` for `0.0.0.0` and `[::]`. The file has two `Port` lines and no `#Port 22`.
  - After step 2, `sshd -T` prints only `port 22`, and nothing listens on `:2222`.
- **Observed (simulation):** lines `14:Port 2222` and `15:Port 22`, `sshd -T` printed `port 2222` and `port 22`.

#### TC-2.5 `permit_root_login` and `password_authentication`

**Render simulated** (`permit_root_login no`). `permit_root_login` uses the dead-man timer.

- **Parametrize:** `permit_root_login` in `yes`, `prohibit-password`, `forced-commands-only`, `no`. `password_authentication` `true` (the value `false` is in TC-3.8).
- **Steps:** HSET the field.
- **Expected:** `sshd -T` prints `permitrootlogin yes`, `without-password` (the name `sshd -T` uses for `prohibit-password`), `forced-commands-only`, or `no`. For `password_authentication` `true`, `passwordauthentication yes`. The file has `PermitRootLogin <v>` in place of `#PermitRootLogin prohibit-password`.

#### TC-2.6 `ciphers`, `kex_algorithms`, and `macs`

**Render simulated** (the `PERMITTED_*` lists).

- **Steps:** One HSET of the three leaf-lists: `ciphers@` `aes256-gcm@openssh.com,aes256-ctr,aes192-ctr`, `kex_algorithms@` `ecdh-sha2-nistp384,ecdh-sha2-nistp521`, `macs@` `hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`.
- **Expected:** `sshd -T` prints `ciphers`, `kexalgorithms`, and `macs` with these lists in this order. The image file has no `Ciphers`, `KexAlgorithms`, or `MACs` line, so the three lines are appended at the end of the file (N10).
- **Observed (simulation):** the three lines were appended after `LogLevel VERBOSE`. `sshd -T` printed the lists. Each enum of the YANG model (10 ciphers, 14 key exchange, 16 MAC algorithms) passed `sshd -T -o <Keyword>=<value>` on the DUT, so a YANG-valid list does not fail `sshd -T` on this image.

#### TC-2.7 `max_sessions` -> `limits.conf`, with `config ssh max-sessions`

**Not pre-validated.** Uses the dead-man timer.

- **Steps:**
  1. Save `sha256sum /etc/ssh/sshd_config`.
  2. `sudo config ssh max-sessions 20`, then `show ssh`.
  3. `sudo config ssh max-sessions 0`.
- **Expected:**
  - After step 2, `/etc/security/limits.conf` has the line `* - maxsyslogins 20`, `show ssh` prints `20` under `max-sessions`, and `sshd_config` has the same checksum. Today hostcfgd still restarts `ssh` once, because the row is not empty (Q7); [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) skips this restart. The test does not assert the restart.
  - After step 3, `limits.conf` has no `maxsyslogins` line.
- **Known issue (B4):** with sonic-utilities master, `show ssh` prints `0 <default>` in step 2. This check is the separate test `test_show_ssh_max_sessions`, marked `xfail` with B4 until it is fixed; the `limits.conf` and checksum checks are in a test without a mark (see [Automation Notes](#automation-notes)).

#### TC-2.8 Several fields in one write

**Not pre-validated.**

- **Steps:** One `HSET 'SSH_SERVER|POLICIES' authentication_retries 5 login_timeout 60 inactivity_timeout 10` (one notification). If the row has `listen_addresses` from the testbed, keep it.
- **Expected:** `sshd -T` prints `maxauthtries 5`, `logingracetime 60`, `clientaliveinterval 600`. The `listenaddress` lines are the same as before. The guard session is still open. hostcfgd logs one `SSH Update: key: POLICIES` line.

### 3. Effect on the SSH Server

Every login that is expected to fail runs on the DUT to `127.0.0.1` (Safety rule 9), as the test user.

#### TC-3.1 `authentication_retries` limits the attempts of one connection

**Not pre-validated.**

- **Parametrize:** 3, 5.
- **Steps:**
  1. HSET `authentication_retries <v>`.
  2. On the DUT: `ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=<v + 2> -o StrictHostKeyChecking=no <test user>@127.0.0.1` with `pexpect`, and send a wrong password at each prompt. Count the prompts.
  3. On the DUT, log in once with the right password with `sshpass`.
- **Expected:**
  - In step 2, the client gets exactly `<v>` password prompts, then the connection closes with `Received disconnect ... Too many authentication failures`. `/var/log/auth.log` has `maximum authentication attempts exceeded for <test user> from 127.0.0.1`.
  - In step 3, the login succeeds (no account lock).

#### TC-3.2 `login_timeout` closes a connection that does not authenticate

**Not pre-validated.**

- **Steps:**
  1. HSET `login_timeout 10`.
  2. On the DUT, open a TCP connection to `127.0.0.1:22` with Python, read the server banner (`SSH-2.0-OpenSSH_10.0...`), send `SSH-2.0-test`, and then send nothing. Measure the time until the server closes.
  3. HSET `login_timeout 120` and repeat step 2 for 30 seconds.
- **Expected:**
  - In step 2, the server closes the connection after 10 to 13 seconds. The log has a line that starts with `Timeout before authentication for` (the address format depends on the OpenSSH version).
  - In step 3, the connection is still open after 30 seconds.

#### TC-3.3 `inactivity_timeout` closes an idle session

**Not pre-validated.**

- **Steps:**
  1. `sudo config ssh inactivity-timeout 1`.
  2. From the test server, open two paramiko shell sessions as the test user: A sends nothing, B runs `date` every 20 seconds.
  3. Wait up to 150 seconds.
  4. `sudo config ssh inactivity-timeout 0`, open session C, and leave it idle for 150 seconds.
- **Expected:**
  - Session A is closed by the server between 60 and 75 seconds. The log has `Timeout, client not responding from <test server IP>`. With `ClientAliveCountMax 0`, the SONiC OpenSSH patch (S14) disconnects at the first interval without client traffic.
  - Session B is still open after 150 seconds.
  - Session C is still open after 150 seconds.
- **Note:** The guard session uses paramiko keepalive every 20 seconds. Idle Ansible connections of the framework can be closed during step 3; Ansible opens a new one.

#### TC-3.4 `ports` changes the listening ports

**Not pre-validated.** Uses the dead-man timer.

- **Precondition:** `sudo iptables -S INPUT` and `sudo ip6tables -S INPUT` have no final `-A INPUT -j DROP`. When they have it (the DUT has a control-plane ACL rule), caclmgrd drops the test port (S21): step 1 would fail and step 3 would block all new SSH logins until the timer runs. The test case is then skipped.
- **Steps:**
  1. HSET `ports 22,<test port>`. From the test server, log in as `admin` with paramiko on port 22 and on the test port.
  2. HSET `ports 22`. From the test server, connect to the test port.
  3. (Optional, `--ssh_test_port_only`, lab only) Through the guard session: HSET `ports <test port>`. Connect to port 22 and to the test port from the test server. Then, through the guard session, HSET `ports 22`.
- **Expected:**
  - In step 1, both logins succeed.
  - In step 2, the connection is refused (`ConnectionRefusedError`) within 30 seconds.
  - In step 3, port 22 refuses new connections, the test port accepts them, and the guard session is still open. After `ports 22`, a new login on port 22 succeeds.

#### TC-3.5 `max_sessions` limits the logins on the system

**Not pre-validated.** Uses the dead-man timer.

- **Steps:**
  1. Through the guard session, read `L = $(loginctl list-sessions --no-legend | wc -l)` just before the write, and set `N = L + 2`: the first session of the test user also starts its systemd manager session, which logind counts (as in `test_ssh_limit.py` L85-95). `N` is at least 2, because `pam_limits` with logind ignores a limit of 1 (B6, S19 L289-292).
  2. Start the dead-man timer with `--on-active=120` (Safety rule 3). `sudo config ssh max-sessions <N>` through the guard session, and wait until `limits.conf` has `* - maxsyslogins <N>`.
  3. From the test server, open shell sessions of the test user one by one with paramiko, and read the login output with `get_login_result` (from `test_ssh_limit.py`). Before each session, read the count `C` with `loginctl list-sessions --no-legend | wc -l` through the guard session. Stop at the first rejected session, or after 4 sessions.
  4. Close all sessions of the test user, then `sudo config ssh max-sessions 0` through the guard session, and wait until `limits.conf` has no `maxsyslogins` line.
- **Expected:**
  - A session opened when `C` is `N - 2` or less succeeds.
  - A session opened when `C` is `N` or more gets `There were too many logins for '<test user>'.` and is closed. The log has `Too many logins (max <N>) for <test user>` (S19 L389-392). When `C` is `N - 1`, the result depends on whether a manager session is also started, so the test does not assert it and opens the next session.
  - At least one session is rejected within the 4 sessions.
  - After step 4, a new session of the test user succeeds.
- **Safety (N11, Safety rule 10):** while `C` is at `N`, every non-root login on the DUT is rejected, also `duthost` and other users. The window between step 2 and step 4 is at most 30 seconds, and the test does not use `duthost` in it. If the test process stops in the window, the dead-man timer restores the DUT after 120 seconds.

#### TC-3.6 `permit_root_login` refuses root

**Not pre-validated.** Uses the dead-man timer.

A password login cannot show this: with a password, `PermitRootLogin no` and the default `prohibit-password` both refuse root, and `sshd` logs only `Failed password for root`. `ROOT LOGIN REFUSED` is logged only after a successful authentication (S22). So the test uses a temporary key of root.

- **Steps:**
  1. Through the guard session: save `/root/.ssh/authorized_keys` (Safety rule 2), create a key pair with `sudo ssh-keygen -q -t ed25519 -N '' -C sshcfg_test -f /root/.ssh/sshcfg_test_key`, and append `/root/.ssh/sshcfg_test_key.pub` to `/root/.ssh/authorized_keys`.
  2. HSET `permit_root_login no`.
  3. On the DUT, `sudo ssh -i /root/.ssh/sshcfg_test_key -o BatchMode=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=no root@127.0.0.1 true`.
  4. HSET `permit_root_login prohibit-password`, and repeat step 3.
  5. Restore `/root/.ssh/authorized_keys` and delete the key pair (also done by the restore script).
- **Expected:**
  - After step 2, `sudo sshd -T -C user=root,host=localhost,addr=127.0.0.1` prints `permitrootlogin no`.
  - Step 3 fails with `Permission denied`, and the log has `ROOT LOGIN REFUSED FROM 127.0.0.1`.
  - After step 4, `sshd -T -C ...` prints `permitrootlogin without-password`, the login succeeds, and the log has `Accepted publickey for root from 127.0.0.1`.
  - After step 5, `authorized_keys` has the saved checksum (or is absent, as before).

#### TC-3.7 `ciphers`, `kex_algorithms`, and `macs` limit the negotiation

**Not pre-validated.**

- **Steps:**
  1. From the guard session transport, read the cipher, MAC, and key exchange that paramiko negotiated. If one of them is not in the `PERMITTED_*` lists, skip (the change would lock out the framework).
  2. HSET the three lists of TC-2.6.
  3. From the test server, run `connect_with_specified_ciphers` (from `test_ssh_ciphers.py`) for each permitted algorithm.
  4. On the DUT, run `ssh -c aes128-ctr`, `ssh -o KexAlgorithms=curve25519-sha256`, and `ssh -m hmac-sha2-256` to `127.0.0.1`.
- **Expected:**
  - In step 3, every login succeeds.
  - In step 4, each command fails before authentication with `Unable to negotiate with 127.0.0.1 port 22: no matching cipher found` (`key exchange method`, `MAC` for the other two).

#### TC-3.8 `password_authentication false`

**Not pre-validated.** Lab only (`--ssh_destructive`). Uses the dead-man timer.

- **Steps:**
  1. Through the guard session: HSET `password_authentication false`.
  2. On the DUT, `sshpass -p <test user password> ssh -o PreferredAuthentications=password <test user>@127.0.0.1 true`.
  3. Through the guard session: HSET `password_authentication true`, and repeat step 2.
- **Expected:**
  - After step 1, `sshd -T` prints `passwordauthentication no`, and the guard session is still open.
  - Step 2 fails with `Permission denied (publickey)`.
  - Step 3 succeeds.
- **Note:** Ansible logs in with a password. Between step 1 and step 3 the test does not use `duthost`.

### 4. Invalid Values

#### TC-4.1 `config ssh` rejects values out of range

**Pre-validated (dry run).**

- **Parametrize:** `max-sessions 101`, `inactivity-timeout 35001`, `max-sessions abc`.
- **Steps:** `sudo config ssh <command> <value>`, then read the row.
- **Expected:** Exit code 2 and the click message, and the row is unchanged:
  - `Error: Invalid value for '<max-sessions>': 101 is not in the range 0<=x<=100.`
  - `Error: Invalid value for '<timeout>': 35001 is not in the range 0<=x<=35000.`
  - `Error: Invalid value for '<max-sessions>': 'abc' is not a valid integer range.`
- **Observed:** the three messages above. No `SSH_SERVER` key after the commands.

#### TC-4.2 YANG through GCU

**Pre-validated (dry run)** for the values marked *; the others were checked with `sonic_yang` in memory on the DUT, or are not pre-validated.

- **Steps:** For each patch, `sudo config apply-patch <file>` with `[{"op": "add", "path": "/SSH_SERVER", "value": {"POLICIES": {<field>: <value>}}}]` (or `replace` when the row exists).
- **Error text:** the YANG range error differs per branch: `202511` (libyang 1) prints `Value "101" does not satisfy the constraint "1..100"`, master (libyang 3) prints `Unsatisfied range - value "101" is out of the allowed range.` (S24). The test matches only the field name and `range`, as in [sonic-mgmt#30032](https://github.com/sonic-net/sonic-mgmt/pull/30032). The `ports` pattern has its own `error-message` (`Invalid port numbers value`) on both branches.
- **Expected:**

  | Field and value | Expected | Observed on the DUT |
  | --------------- | -------- | ------------------- |
  | `authentication_retries` `101` * | Rejected: the field name and `range` | Rejected (GCU dry run, libyang 1 text) |
  | `login_timeout` `0`, `601` | Rejected | `0` rejected (`sonic_yang`) |
  | `inactivity_timeout` `35001` | Rejected | Rejected (`sonic_yang`) |
  | `max_sessions` `101` | Rejected | Rejected (`sonic_yang`) |
  | `ports` `0`, `22, 2222` | Rejected: `Invalid port numbers value` | Rejected (`sonic_yang`) |
  | `permit_root_login` `false` | Rejected | Not run |
  | `authentication_retries` `2` * | No silent drop: either GCU rejects it, or it is applied and `sshd -T` prints `maxauthtries 2`. [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) applies it in hostcfgd. Today: accepted and dropped, `xfail` with B1 | Accepted: `Patch applied successfully.` (dry run). With a real apply, hostcfgd logs `Ssh authentication_retries 2 out of range` and `MaxAuthTries` does not change |
  | `ports` `65536` * | Rejected: `Invalid port numbers value`. `xfail` with B2 ([sonic-buildimage#31819](https://github.com/sonic-net/sonic-buildimage/issues/31819)) | Accepted: `Patch applied successfully.` (dry run). With a real apply, see TC-4.4 |
  | `authentication_retries` `5`, `login_timeout` `60` | Applied. `sshd -T` prints `maxauthtries 5` and `logingracetime 60` | Not run (real apply) |

#### TC-4.3 Integer out of range written directly to CONFIG_DB

**Not pre-validated.**

- **Parametrize:** `authentication_retries 2`, `login_timeout 601`, `inactivity_timeout 35001`, `max_sessions 101`.
- **Steps:** One HSET of the field out of range and an in-range field: `login_timeout 60`, or `authentication_retries 5` when the bad field is `login_timeout`.
- **Expected:**
  - For `login_timeout 601`, `inactivity_timeout 35001`, and `max_sessions 101`: hostcfgd logs `Ssh <field> <value> out of range`. The field out of range does not change `sshd -T`, and the in-range field is applied (only the bad field is skipped).
  - For `authentication_retries 2`: the in-range field is applied, and `sshd -T` prints `maxauthtries 2` (the behavior with [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492)). Today hostcfgd logs `Ssh authentication_retries 2 out of range` and keeps `MaxAuthTries`: `xfail` with B1.
  - For `max_sessions 101`, `limits.conf` has `* - maxsyslogins 101` (N8). Expected after a fix: no line.
  - hostcfgd and `ssh` are active.

#### TC-4.4 Bad port written directly to CONFIG_DB

**Not pre-validated.** Uses the dead-man timer.

- **Steps:**
  1. One HSET of `ports 65536` and `login_timeout 60`.
  2. HSET `ports 22`. Delete `/etc/ssh/sshd_config.tmp` if it exists.
  3. (Lab only, last test case of the module) HSET `ports abc`, wait 30 seconds, then HSET `ports 22`, and delete `/etc/ssh/sshd_config.tmp`. The dead-man timer stays until `ports 22` is written (Safety rule 11).
- **Expected:**
  - After step 1, hostcfgd logs `Ssh port 65536 out of range` and `Failed to update sshd config files - wrong port configuration`. `sshd -T` still prints `port 22` and the old `logingracetime` (the whole update is dropped). `ssh` was not restarted.
  - After step 1, `/etc/ssh/sshd_config.tmp` exists (B3). Expected after a fix: no file. This check is the separate test `test_bad_port_tmp_file` with the B3 mark; the other checks have no mark.
  - In step 3, hostcfgd logs no line for `ports abc`: `int('abc')` raises `ValueError`, which `listen()` ignores (N5, S18). hostcfgd stays active (`systemctl is-active hostcfgd`), `sshd -T` still prints `port 22`, `ssh` was not restarted, and `/etc/ssh/sshd_config.tmp` exists. After `ports 22`, hostcfgd applies the row again.
  - The teardown checks `systemctl is-active hostcfgd`. The test does not restart hostcfgd with `ports abc` in CONFIG_DB: per the code, hostcfgd would exit at start (N5) and is not restarted by systemd (S23).

#### TC-4.5 `sshd -T` rejects the result

**Not pre-validated.**

- **Steps:** HSET `ciphers@` `aes256-ctr,bogus-cipher` (bypasses YANG).
- **Expected:** hostcfgd logs `Failed to update sshd config file - sshd -T returned 255 with error` and the `sshd` message. `sshd_config` has the same checksum as before, `/etc/ssh/sshd_config.tmp` does not exist, and `ssh.service` was not restarted (same `ActiveEnterTimestamp`). The guard session and a new login work.

### 5. Deletion

#### TC-5.1 Delete one field

**Not pre-validated.**

- **Steps:**
  1. One HSET of `authentication_retries 5` and `login_timeout 60`.
  2. `HDEL 'SSH_SERVER|POLICIES' login_timeout`.
- **Expected:** `sshd -T` still prints `maxauthtries 5`, and hostcfgd re-renders the remaining field.
  - With [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open), the deleted field gets the image value back: `logingracetime 120`. The test asserts this.
  - Today (N4) `sshd -T` still prints `logingracetime 60`: `xfail` with N4 until the fix merges (Q3).

#### TC-5.2 Delete the row

**Not pre-validated.**

- **Steps:**
  1. One HSET of `authentication_retries 5` and `login_timeout 60`.
  2. `DEL 'SSH_SERVER|POLICIES'`.
  3. HSET `inactivity_timeout 10`.
- **Expected:** the test asserts the effective values in `sshd -T`, not the number of `ssh` restarts, because the restart differs per branch.
  - With [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open): after step 2, `sshd -T` prints the baseline values of TC-1.1 (`maxauthtries 3`, `logingracetime 120`). After step 3, `clientaliveinterval 600` and still the baseline `maxauthtries` and `logingracetime`.
  - Today (N4), `xfail` with N4: after step 2, `sshd -T` still prints `maxauthtries 5` and `logingracetime 60`. On master, `sshd_config` has the same checksum as after step 1 and `ssh` is not restarted. On `202511`, hostcfgd renders the cached row again and restarts `ssh` (S17). After step 3, `sshd -T` prints `clientaliveinterval 600`, and still `maxauthtries 5` and `logingracetime 60`.
  - The step 3 check of `clientaliveinterval 600` is the separate test `test_write_after_row_delete` without a mark, so that the N4 mark does not hide it.

#### TC-5.3 Delete `max_sessions`, or the row with it

**Not pre-validated.** Uses the dead-man timer.

- **Steps:**
  1. One HSET of `max_sessions 20` and `inactivity_timeout 15`. Then `HDEL ... max_sessions`.
  2. HSET `max_sessions 20` again. Then `DEL 'SSH_SERVER|POLICIES'`.
  3. `sudo systemctl restart hostcfgd`.
- **Expected:**
  - After step 1, `limits.conf` has no `maxsyslogins` line.
  - After step 2, `limits.conf` still has `* - maxsyslogins 20` (B5, [sonic-host-services#569](https://github.com/sonic-net/sonic-host-services/issues/569)). Expected after a fix: no line.
  - After step 3, `limits.conf` has no `maxsyslogins` line.
  - Step 1, step 2, and steps 2 and 3 are three tests (`test_max_sessions_field_delete`, `test_max_sessions_row_delete`, `test_max_sessions_hostcfgd_restart`); only the step 2 check has the B5 mark.

### 6. Persistence

#### TC-6.1 `config save` and `config reload`

**Not pre-validated.** Uses `backup_and_restore_config_db`.

- **Steps:**
  1. One HSET of `authentication_retries 5`, `login_timeout 60`, `inactivity_timeout 10`, and `max_sessions 20`. `sudo config save -y`.
  2. Restore the saved `sshd_config` and `limits.conf` (to remove the rendered values from the files), restart `ssh`, and check that `sshd -T` is back to the baseline.
  3. `sudo config reload -y`, and wait for the critical services.
- **Expected:** After step 3, the row has the four fields, `sshd -T` prints `maxauthtries 5`, `logingracetime 60`, `clientaliveinterval 600`, `limits.conf` has `* - maxsyslogins 20`, and a new `admin` login works. This shows that hostcfgd applied the row at start (S7), not that the file stayed.

#### TC-6.2 hostcfgd restart

**Not pre-validated.**

- **Steps:** Apply the row of TC-6.1 step 1 (without `config save`), restore the files as in TC-6.1 step 2, then `sudo systemctl restart hostcfgd`.
- **Expected:** Within 60 seconds, `sshd -T` and `limits.conf` show the four values again. The guard session is still open.

#### TC-6.3 Reboot

**Not pre-validated.** Uses `backup_and_restore_config_db` and the `config_db.json` copy of Safety rule 2. Cold reboot only: hostcfgd starts in the same way after a `cold`, `warm`, and `fast` reboot, so `warm` and `fast` add no coverage of this feature.

- **Steps:**
  1. Apply and save the row of TC-6.1 step 1 (`max_sessions` 20).
  2. Restore the saved `sshd_config` and `limits.conf`, restart `ssh`, and check that `sshd -T` and `limits.conf` are back to the baseline (as in TC-6.1 step 2). `/etc/ssh/sshd_config` is on the rw overlay of the image and stays across a reboot, so without this step the case passes also when hostcfgd does not apply the row at boot.
  3. Cold reboot with the sonic-mgmt reboot helper, and wait for the critical services.
  4. The guard session and the transient timer are gone after the reboot: the fixture opens a new guard session and starts the dead-man timer again before any other step.
- **Expected:** After the reboot, `sshd -T` and `limits.conf` show the four values, the management login of `admin` works, and syslog has no `Failed to update sshd config` line.

### 7. Test Safety

#### TC-7.1 The fixture restores after a failure

**Not pre-validated.**

- **Steps:** In a nested pytest run, a test that uses `sshd_config_guard` writes `ports 22,<test port>`, `authentication_retries 5`, and `max_sessions 20`, and then raises.
- **Expected:** After the nested run, the row is the same as before (absent on a new image), the full `sshd -T` output and `limits.conf` are the same as before, the dead-man timer is stopped, no `.tmp` file exists, and a new `admin` login and `duthost.shell("true")` succeed.

#### TC-7.2 The dead-man timer restores the DUT

**Not pre-validated.**

- **Steps:** Start the timer with `--on-active=30` (after a `stop` and `reset-failed` of an old `sshcfg-test-restore` unit), write `login_timeout 60` and `max_sessions 20` (the saved row is absent), and do not stop the timer. Wait 120 seconds (the script waits for hostcfgd after each row write).
- **Expected:** The row is the saved row, `limits.conf` has no `maxsyslogins` line, `sshd_config` and `limits.conf` have the saved checksums, and `ssh` was restarted. A second `systemd-run` with the same unit name succeeds. The fixture teardown then finds nothing to restore.

## Requirements Traceability

R1 to R8 are from the HLD (sections 1.7, 1.8, 1.13.1) and [sonic-host-services#238](https://github.com/sonic-net/sonic-host-services/pull/238). R9 to R14 come from the implementation and from the need to keep a shared DUT safe.

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | The defaults and `show ssh` describe the running SSH server (HLD 1.7.2, 1.8). | TC-1.1, TC-1.2 |
| R2 | Each field is written to `sshd_config` with the right keyword and unit, and `sshd` is restarted (HLD 1.7.1). | TC-2.1 to TC-2.6, TC-2.8 |
| R3 | `max_sessions` limits the concurrent logins (HLD 1.7.1, 1.13.1). | TC-2.7, TC-3.5, TC-5.3 |
| R4 | `authentication_retries` X: the connection closes after X wrong passwords (HLD 1.13.1). | TC-3.1 |
| R5 | `login_timeout` X: a connection that does not log in is closed after X seconds (HLD 1.13.1). | TC-3.2 |
| R6 | `ports`: `sshd` listens on the configured ports only (HLD 1.13.1). | TC-2.4, TC-3.4 |
| R7 | `inactivity_timeout` X: an idle session is closed after X minutes (HLD 1.13.1). | TC-2.3, TC-3.3 |
| R8 | `permit_root_login`, `password_authentication`, `ciphers`, `kex_algorithms`, `macs` are applied ([sonic-host-services#238](https://github.com/sonic-net/sonic-host-services/pull/238)). | TC-2.5, TC-2.6, TC-3.6 to TC-3.8 |
| R9 | The CLI rejects values out of range. | TC-4.1 |
| R10 | YANG (GCU) rejects values that hostcfgd cannot apply. | TC-4.2 |
| R11 | Invalid data written directly to CONFIG_DB does not break `sshd` or hostcfgd. | TC-4.3 to TC-4.5 |
| R12 | Deleting a field or the row has a defined result. | TC-5.1 to TC-5.3 |
| R13 | The configuration persists across `config reload`, hostcfgd restart, and reboot. | TC-6.1 to TC-6.3 |
| R14 | Tests never lock out the management session and leave the SSH server as they found it. | TC-7.1, TC-7.2 (and the fixture in every test case) |

## Topology Applicability Matrix

| Test case | Any physical | Multi-ASIC | t2 chassis | KVM |
| --------- | ------------ | ---------- | ---------- | --- |
| TC-1.1, TC-1.2 | Y | Y (host) | Y (per card) | Y |
| TC-2.1 to TC-2.8 | Y | Y (host) | Y (per card) | Y |
| TC-3.1 to TC-3.7 | Y | Y (host) | Y (per card) | Y |
| TC-3.8 | Lab only | Lab only | Lab only | Y |
| TC-4.1 to TC-4.5 | Y (TC-4.4 step 3 lab only) | Y (host) | Y (per card) | Y |
| TC-5.1 to TC-5.3 | Y | Y (host) | Y (per card) | Y |
| TC-6.1, TC-6.2 | Y | Y (host) | Y (per card) | Y |
| TC-6.3 | Y (`cold`) | Y (`cold`) | Y (`cold`) | Optional |
| TC-7.1, TC-7.2 | Y | Y | Y | Y |

## Automation Notes

- **Location:** A new module `tests/ssh/test_ssh_server_config.py`, and a helper module `tests/ssh/ssh_server_config_utils.py`. Markers: `pytest.mark.topology('any')`, `pytest.mark.device_type('vs')` and `('vpp')` as in the other SSH tests. TC-6.3 goes into a second module, `tests/ssh/test_ssh_server_config_reboot.py`, so that the reboot can be skipped as a whole.
- **Reuse:**
  - `tests/common/utilities.py`: `paramiko_ssh` (L1448) and `wait_until` (L128).
  - `tests/common/helpers/tacacs/tacacs_helper.py`: `setup_local_user` (L28). `tests/common/fixtures/tacacs.py`: `tacacs_creds` (L22) and `get_aaa_sub_options_value` (L87).
  - `tests/ssh/test_ssh_limit.py`: `get_login_result` (L149-163), and the AAA switch of `setup_limit` (L114-146). The `setup_limit` fixture itself is not reused, because it replaces the templates.
  - `tests/ssh/test_ssh_ciphers.py`: `connect_with_specified_ciphers` (L16-56). `tests/ssh/conftest.py`: `PERMITTED_*` (L15-32).
  - `tests/ssh/test_ssh_listen_addresses.py`: the HGET/HSET/HDEL helpers (L54-77) and the `ss -lntp` parser (L79-109). They move to `ssh_server_config_utils.py`, and `test_ssh_listen_addresses.py` imports them in a follow-up.
  - `tests/common/fixtures/duthost_utils.py`: `backup_and_restore_config_db` (L68) for TC-6.1 and TC-6.3.
- **`sshd_config_guard` fixture** (function scope):
  - before `yield`: saves the row, copies the files (Safety rule 2), saves `sha256sum` and the full `sshd -T` output, opens the guard session (paramiko, keepalive 20 seconds), and starts the dead-man timer (Safety rule 3);
  - in `finally`: runs the restore script through the guard session (Safety rule 6: `max_sessions 0`, `DEL`, saved row, each with a wait for hostcfgd, then the files, `ssh` restart, `config_db.json` and root `authorized_keys` when saved), stops the timer, compares the row, `sshd -T`, and the checksums with the saved ones, checks `systemctl is-active hostcfgd ssh`, a new `admin` login, and `duthost.shell("true")`, and closes the guard session last;
  - if the reachability check fails, it logs the output of `systemctl status ssh` and `sshd -T` from the guard session and raises.
- **`ssh_test_user` fixture** (module scope): creates the local user with `setup_local_user`, switches `AAA authentication login` to `default` when it is `tacacs+`, and restores both in teardown.
- **DUT-local client:** a helper that runs `sshpass`, `ssh`, or a small Python `pexpect`/`socket` script on the DUT through the guard session, for every login that is expected to fail (Safety rule 9). It returns the output, the exit code, and the time.
- **Render wait:** `wait_until(30, 2, 0, ...)` on the `sshd -T` value, and `systemctl show ssh -p ActiveEnterTimestampMonotonic` to count the restarts.
- **Options:** `--ssh_test_port` (default 2222), `--ssh_destructive` (enables TC-3.8, TC-3.4 step 3, and TC-4.4 step 3).
- **Loganalyzer:** each test case adds its expected lines to the ignore list: `hostcfgd.*Ssh .* out of range`, `hostcfgd.*Failed to update sshd config`, `sshd.*maximum authentication attempts exceeded`, `sshd.*Timeout before authentication`, `sshd.*ROOT LOGIN REFUSED`, `pam_limits.*Too many logins`. Loganalyzer is not disabled for the module.
- **Known bugs:** a conditional mark applies to a full test: the first-level keys of a conditions file are test names (`tests/common/plugins/conditional_mark/README.md` L40, parametrized names are supported). So each check with a known bug is its own test function or parametrized case, and only that name is the key of the `xfail(strict=False)` mark with the issue link. The other checks of the same test case are in tests without a mark, so that the mark does not hide their failures. The test passes when a fix merges, and the mark can then be removed. The expected values are the fixed behavior: for B1 and N4 the behavior of [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492), for B2 [sonic-buildimage#31819](https://github.com/sonic-net/sonic-buildimage/issues/31819), for B5 [sonic-host-services#569](https://github.com/sonic-net/sonic-host-services/issues/569). Conditional marks link issues, not pull requests; B1, B3, B4, and N4 need an issue before the test is merged. Planned names (module `ssh/test_ssh_server_config.py`):

  | Bug | Marked test (key) | Check | Tests of the same case without a mark |
  | --- | ----------------- | ----- | ------------------------------------- |
  | B1 | `test_gcu_yang[authentication_retries-2]`, `test_direct_out_of_range[authentication_retries-2]` | TC-4.2 row `authentication_retries` `2`; TC-4.3 case `authentication_retries 2` | The other `test_gcu_yang` and `test_direct_out_of_range` cases |
  | B2 | `test_gcu_yang[ports-65536]` | TC-4.2 row `ports` `65536` | The other `test_gcu_yang` cases |
  | B3 | `test_bad_port_tmp_file` | TC-4.4: no `sshd_config.tmp` after step 1 | `test_bad_port` (TC-4.4 log, `sshd -T`, no restart, step 2 and step 3) |
  | B4 | `test_show_ssh_max_sessions` | TC-2.7: `show ssh` prints `20` after step 2 | `test_max_sessions_render` (TC-2.7 `limits.conf` and checksum checks) |
  | B5 | `test_max_sessions_row_delete` | TC-5.3: no `maxsyslogins` line after the `DEL` of step 2 | `test_max_sessions_field_delete` (TC-5.3 step 1), `test_max_sessions_hostcfgd_restart` (TC-5.3 steps 2 and 3, checks only after step 3) |
  | N4 | `test_delete_field`, `test_delete_row` | TC-5.1; TC-5.2 after step 2 | `test_write_after_row_delete` (TC-5.2 step 3: `clientaliveinterval 600`) |
- **Run time:** about 25 minutes without TC-6.3. TC-3.3 needs about 5 minutes, and TC-3.5 holds the limit for at most 30 seconds.

## Pre-validation Summary

On a Broadcom-based single-ASIC DUT running `SONiC.202511I20261217004920` (OpenSSH `10.0p2`), the following were run. The DUT is a shared CI/CD device, so nothing was written to CONFIG_DB or to `/etc`. Before and after each probe, `SSH_SERVER` was absent and no `sshd_config.tmp` existed. One probe wrote a one-line stderr file to `/tmp` and deleted it.

| Test case | Status | What was run |
| --------- | ------ | ------------ |
| TC-1.1 | Pre-validated (read-only) | `HGETALL`, `sshd -T`, `limits.conf`, `ls /etc/ssh` |
| TC-1.2 | Pre-validated (read-only) | `show ssh`, `show ssh --help`, `config ssh --help` |
| TC-2.1 to TC-2.6 | Render simulated | The hostcfgd `sed` commands in a pipe to `sshd -T -f /dev/stdin`, and `sshd -T -o <Keyword>=<value>` for every YANG enum and for the boundary values |
| TC-2.7, TC-2.8 | Not pre-validated | Needs a write |
| TC-3.1 to TC-3.8 | Not pre-validated | Needs a change of `sshd`. The log strings were read from the `sshd`, `sshd-session`, `sshd-auth`, and `pam_limits.so` binaries |
| TC-4.1 | Pre-validated (dry run) | Three rejected `config ssh` commands |
| TC-4.2 | Partly pre-validated | Three GCU dry runs (`authentication_retries` 2 and 101, `ports` 65536), and `sonic_yang` in memory for 11 values |
| TC-4.3 to TC-4.5 | Not pre-validated | Needs a write. B3 and N5 come from the code |
| TC-5.1 to TC-5.3 | Not pre-validated | Needs a write. N4 and B5 come from the code |
| TC-6.1 to TC-6.3 | Not pre-validated | Needs `config reload`, a restart, or a reboot |
| TC-7.1, TC-7.2 | Not pre-validated | Needs a write |

Also read on the DUT: the hostcfgd ranges (`authentication_retries` minimum 3), the installed YANG model (same `ports` pattern), `ssh.service` `KillMode=process`, `PerSourcePenalties`, `AAA authentication login tacacs+`, and the `show ssh` code of the image (it reads `max_sessions`, unlike upstream).

## Open Questions for Reviewers

1. **Q1 Defaults (N1):** HLD section 1.8 says the defaults are added to `init_cfg.json.j2`. They are not, and the image defaults (`MaxAuthTries 3`, `ClientAliveInterval 300`) differ from the YANG defaults (6, 15 minutes). Which values are the intended defaults? Should `show ssh` print the effective value instead of `900 <default>`?
2. **Q2 YANG ranges (B1, B2):** Should YANG change to `authentication_retries` 3..100 and a `ports` pattern that stops at 65535, or should hostcfgd accept 1 and 2 (which `sshd` accepts)?
   **Answered (review):** [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) lowers the hostcfgd minimum to 1, so B1 is fixed in hostcfgd and YANG keeps 1..100. For `ports`, [sonic-buildimage#31820](https://github.com/sonic-net/sonic-buildimage/pull/31820) (open, issue [sonic-buildimage#31819](https://github.com/sonic-net/sonic-buildimage/issues/31819)) stops the YANG pattern at 65535. TC-4.2 and TC-4.3 follow the fixes.
3. **Q3 Deletion (N4):** Should deleting a field (or the row) restore the image default in `sshd_config`?
   **Answered (review):** [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) proposes it: hostcfgd rebuilds `sshd_config` from a copy of the image file, so a delete gives the image value back. TC-5.1 and TC-5.2 expect this, with an `xfail` on today's behavior. It does not change `PamLimitsCfg` (B5, [sonic-host-services#569](https://github.com/sonic-net/sonic-host-services/issues/569)).
4. **Q4 Bad data (B3, N5):** Should `set_policies` delete `sshd_config.tmp` on a bad port, and catch `ValueError` for values that are not integers? Today a value that is not an integer gives no log while hostcfgd runs, and makes hostcfgd exit at its next start, with no `Restart=` (N5).
5. **Q5 `max_sessions` (N11):** Are SSH sessions without a terminal (Ansible, `scp`) counted, and are they rejected when the limit is reached?
   **Answered (review):** Yes, on trixie images. `pam_limits` 1.7.0 counts all logind sessions (S19) and runs for every SSH session, so they are counted and rejected at the limit. Only root is exempt. TC-3.5 now uses the `loginctl` count.
6. **Q6 Per-source penalties (N12):** Should SONiC set `PerSourcePenaltyExemptList` (for example for the management network), or add a field for it? Does `tests/ssh/test_ssh_ciphers.py` already trigger penalties with its `xfail` algorithms?
   **Answered in part (review):** master already sets `PerSourcePenalties authfail:0` ([sonic-buildimage#29318](https://github.com/sonic-net/sonic-buildimage/pull/29318), S20), so wrong passwords add no penalty; `202511` does not have it. Failed negotiations (`noauth`) and login grace timeouts (`grace-exceeded`) still add a penalty on both branches. Open: an exempt list or a field for it.
7. **Q7 Restart:** hostcfgd runs `systemctl restart ssh` on every write, also when only `max_sessions` changes and `sshd_config` is the same. Is a reload (`SIGHUP`), or no action, preferred?
   **Answered (review):** Yes, it restarts once (a run of `set_policies` with only `max_sessions 20` did not change `sshd_config` and restarted `ssh` once). [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492) (open) skips the restart when the file does not change. TC-2.7 accepts both.
8. **Q8 Idle timeout:** `inactivity_timeout` works because of `ClientAliveCountMax 0` and the SONiC OpenSSH patch (S14). If the patch is dropped, idle sessions are not closed. Should hostcfgd use `ChannelTimeout` or `UnusedConnectionTimeout` (OpenSSH 9.2 and later) instead?
9. **Q9 CLI:** Should `config ssh` get commands for the other fields, so that operators do not need `sonic-db-cli` or GCU?
10. **Q10 `ports` and caclmgrd:** caclmgrd allows SSH only on the fixed port 22 (S21), and `ports` does not change its rules. On a DUT with a control-plane ACL, an operator who moves SSH only to another port loses SSH access. Should caclmgrd follow `SSH_SERVER|POLICIES` `ports`, or should YANG or the CLI warn?
11. **Q11 `max_sessions 1` (B6):** `pam_limits` with logind ignores a limit of 1 (S19), but the CLI, YANG and hostcfgd accept it. Should the minimum of `max_sessions` (other than 0) be 2, or should hostcfgd write 2 for 1 and log it?

## References

- [SSH server global config HLD](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/ssh_config/ssh_config.md)
- [sonic-host-services scripts/hostcfgd](https://github.com/sonic-net/sonic-host-services/blob/0906e8a11fbd9745f43c5ab65487f09734abadc5/scripts/hostcfgd) (`SshServer`, `PamLimitsCfg`)
- [sonic-host-services#32](https://github.com/sonic-net/sonic-host-services/pull/32): Implemented ssh configurations (merged)
- [sonic-host-services#238](https://github.com/sonic-net/sonic-host-services/pull/238): SSH hardening configuration options (merged)
- [sonic-host-services#492](https://github.com/sonic-net/sonic-host-services/pull/492): Restore image sshd values on removal and allow `authentication_retries` down to 1 (open)
- [sonic-host-services#569](https://github.com/sonic-net/sonic-host-services/issues/569): Deleting `SSH_SERVER|POLICIES` leaves `maxsyslogins` in `limits.conf` (B5, open)
- [sonic-buildimage#31819](https://github.com/sonic-net/sonic-buildimage/issues/31819) and [sonic-buildimage#31820](https://github.com/sonic-net/sonic-buildimage/pull/31820): YANG `ports` accepts 65536 (B2), and its fix (open)
- [sonic-buildimage#29318](https://github.com/sonic-net/sonic-buildimage/pull/29318): Disable the authfail part of `PerSourcePenalties` (merged)
- [Linux-PAM pam_limits.c v1.7.0](https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_limits/pam_limits.c) (logind session count)
- [sonic-ssh-server.yang](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/yang-models/sonic-ssh-server.yang) and the [YANG model test](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/tests/yang_model_tests/tests/ssh-server.json)
- [build_debian.sh](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/build_debian.sh#L564-L583) (image `sshd_config`)
- [sonic-utilities config/main.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L11296-L11326) (`config ssh`) and [show/main.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/main.py#L3062-L3076) (`show ssh`)
- [Configuration.md, SSH_SERVER](https://github.com/sonic-net/sonic-buildimage/blob/5ac5cce51f025c2dce21c01dd4061c419c5daf68/src/sonic-yang-models/doc/Configuration.md#L3518-L3553)
- `docs/testplan/SSH-ciphers-test-plan.md` and `docs/testplan/SSH-stress-test-plan.md`
