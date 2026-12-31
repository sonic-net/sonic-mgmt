# Dynamic SAI Profile through CONFIG_DB (SAI_PROFILE table) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/17/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Review: restore the saved config, golden config and `syncd` profile after each case; TC-5.3 applies M1 before the reboot; multi-ASIC restart and golden config format; remove `/SAI_PROFILE` for the last row on 202611; N7 details; answers to Q3, Q5, Q6, Q8, Q12 moved into the plan |
| 0.3 | 12/21/2026 | Khozema Miyaji | Review: TC-5.4 describes what `reload_minigraph_with_golden_config()` really does; the TC-5.4 cleanup and "Restore after a case" restore the golden config file from B6 (or remove it) and delete `golden_config_db.json_backup` |

> **Status of this plan.** This plan was derived from the source code of sonic-net master and from the merged HLD. **No test case was executed** on a device or on KVM. Read-only probes on one 202511 Broadcom DUT confirmed only the skip conditions (see [Pre-validation](#pre-validation)). Every expected result is taken from the source files listed in [Feature Overview](#feature-overview). Behavior that the source does not show is listed in [Open Questions for Reviewers](#open-questions-for-reviewers), not assumed.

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
| SAI profile | A flat `KEY=VALUE` file that `syncd` reads at startup (`-p <file>`) and passes to the vendor SAI/SDK as its initialization profile |
| `SAI_PROFILE` | CONFIG_DB table. One row is one `KEY=VALUE` line. The row key is the profile key and the single field `value` is the profile value |
| Base profile | The profile that the platform provides without `SAI_PROFILE`: the hwsku `sai.profile` (or the file rendered from `sai.profile.j2`) |
| Override | A line that comes from a `SAI_PROFILE` row and is appended after the base content |
| Runtime profile | Broadcom only: `/etc/sai.d/sai-runtime.profile` inside the `syncd` container. It is a copy of the base profile plus the overrides, and exists only when overrides are present |
| Helper | `apply_sai_profile_configdb()` in `syncd_init_common.sh`. It renders the template with `sonic-cfggen -d` and appends the result |
| Template | `sai_profile_dynamic.j2`, installed from `sonic-config-engine` into `/usr/share/sonic/templates` |
| Integration | A call to the helper from a vendor function `config_syncd_<vendor>()`. Only Broadcom and Mellanox/NVIDIA have it |
| Application | The moment the overrides enter the profile that `syncd` reads. It happens only when the `syncd` container starts |
| Marker key | A key invented by this plan (`SAI_MGMT_TEST_MARKER...`). The plan assumes that no SAI/SDK reads it (Q1) |
| GCU | Generic Config Updater (`config apply-patch`), which validates the whole resulting CONFIG_DB against the SONiC YANG models |
| Direct write | A CONFIG_DB write with `sonic-db-cli`, which bypasses YANG validation |

## Introduction

### Objective

A SAI/SDK tunable is a `KEY=VALUE` line in `sai.profile`. Before this feature, changing one meant changing the hwsku file and building a new image. The `SAI_PROFILE` table lets an operator or a deployment tool supply any key and value as CONFIG_DB data. The table is generic: the YANG model checks only the form of the key and the value, and the vendor SAI decides what a key means.

This test plan validates that a `SAI_PROFILE` row:

1. is accepted or rejected by YANG through GCU as the model describes;
2. is rendered by the template into exactly one `KEY=VALUE` line, with the guards for direct writes;
3. enters the profile that `syncd` reads only when `syncd` starts, and nowhere else;
4. overrides the base profile for the same key, never replaces `SAI_INIT_CONFIG_FILE`, and leaves the base profile unchanged;
5. is removed from the profile again when the row is deleted, and the original profile is back;
6. survives `config reload` and reboot when it is saved, and is not applied when it is not saved;
7. has no effect, and causes no failure, on platforms that do not call the helper.

## Feature Overview

### Table and YANG model

The model is `sonic-sai-profile.yang` (`sonic-buildimage`, `src/sonic-yang-models/yang-models/`).

| Item | Definition | Source |
| ---- | ---------- | ------ |
| Table and list | Container `SAI_PROFILE`, list `SAI_PROFILE_LIST`, key `name` | yang:20-25 |
| `name` length and pattern | `length 1..255`, `pattern "[A-Z][A-Z0-9_]*"` | yang:31-32 |
| `name` reserved key | `must "current() != 'SAI_INIT_CONFIG_FILE'"`, error message `SAI_INIT_CONFIG_FILE is a reserved, structural SAI profile key and cannot be set via SAI_PROFILE.` | yang:34-36 |
| `value` length and pattern | `length 1..255`, `pattern '[^\r\n]*'` (no CR or LF) | yang:42-43 |
| `value` mandatory | `mandatory true` | yang:45 |

CONFIG_DB form:

```json
"SAI_PROFILE": {
    "SAI_NUM_ECMP_MEMBERS": {"value": "128"},
    "SAI_NHG_HIERARCHICAL_NEXTHOP": {"value": "false"}
}
```

In Redis the row is the hash `SAI_PROFILE|<KEY>` with the field `value`.

### How a row reaches the SAI profile

1. A row is written by `config apply-patch`, `config load`, `config reload`, or `sonic-db-cli`. `SAI_PROFILE` is not in `gcu_services_validator.conf.json`, so GCU does not restart any service for it (sonic-utilities, `generic_config_updater/gcu_services_validator.conf.json`, `tables`).
2. The running `syncd` is not changed.
3. When the `syncd` container starts, `syncd_start.sh` sources `syncd_init_common.sh` (`syncd_start.sh:7`), calls `config_syncd` (`:9`), and then runs `exec ${CMD} ${CMD_ARGS}` (`:11`). `config_syncd` calls one vendor function by `asic_type` (`syncd_init_common.sh:793-842`).
4. `config_syncd_bcm()` and `config_syncd_mlnx()` call the helper as their last profile step. The helper runs `sonic-cfggen -d -t /usr/share/sonic/templates/sai_profile_dynamic.j2` and appends the output (`syncd_init_common.sh:315-354`).
5. `syncd` reads the final file in `Syncd::loadProfileMap()`. It splits each line at the first `=`, skips lines that start with `#` or `;`, and assigns `m_profileMap[key] = value`, so the last occurrence of a key wins (`syncd/Syncd.cpp:4996-5017`). It exits if the file cannot be opened (`Syncd.cpp:4977-4984`).

### Behavior by vendor

| | Broadcom | Mellanox/NVIDIA | Other vendors and KVM |
| - | -------- | --------------- | --------------------- |
| Function | `config_syncd_bcm()` (`syncd_init_common.sh:356`) | `config_syncd_mlnx()` (`syncd_init_common.sh:458`) | Not integrated. For example `config_syncd_vs()` sets `-p $HWSKU_DIR/sai.profile` (`syncd_init_common.sh:608-618`) |
| Base profile | First existing of `/tmp/sai.profile`, `/etc/sai.d/sai.profile`, `$HWSKU_DIR/sai.profile` (`:423-430`) | Built from the hwsku profile, the ASIC profile, `/etc/mlnx/sai-common.profile`, and derived lines, with first occurrence wins (`:476-502`) | Hwsku `sai.profile` |
| With overrides | Copy of the base to `/etc/sai.d/sai-runtime.profile`, overrides appended, `-p` points to it (`:324-346`, `:436-438`) | Overrides appended to the final profile, then one value per key, last occurrence wins (`:550-558`) | No change |
| Without overrides | `-p` is the base. The runtime file is not created or selected (`:324-333`, `:350-353`) | Profile has only the base content | No change |
| Profile path in the `syncd` container | `/etc/sai.d/sai-runtime.profile` | `/run/nv-syncd-shared/sai.profile` on master (`:460`). `/tmp/sai.profile` on 202611 | `$HWSKU_DIR/sai.profile` |
| Render failure | `exit 1`, `syncd` does not start (`:436`) | `exit 1` (`:550`) | Not applicable |

The line numbers above are in `syncd/scripts/syncd_init_common.sh` of `sonic-sairedis` at the revision in [Sources and revisions](#sources-and-revisions).

### Template behavior

`sai_profile_dynamic.j2` (`sonic-config-engine/data/`) renders one line `KEY=VALUE` for each row when `SAI_PROFILE` is defined (`:29-35`). It applies these guards, because a direct write bypasses YANG:

| Input | Result | Source |
| ----- | ------ | ------ |
| Key exactly `SAI_INIT_CONFIG_FILE` | Row is dropped | j2:31 |
| Key that contains `=`, CR, or LF | Row is dropped | j2:31-32 |
| Value with CR | CR is removed | j2:33 |
| Value with LF | LF is replaced by a space | j2:33 |
| Key that is lowercase, or a value that is empty or longer than 255 | Not checked. Rendered as is | j2:29-35 (no check) |

### Image availability

| Branch | YANG model | Template | Helper in the pinned `sonic-sairedis` | Applicable |
| ------ | ---------- | -------- | ------------------------------------- | ---------- |
| master | Present | Present | Yes (`5a8b7c7`) | Yes |
| 202611 | Present | Present | Yes (`18d5724`), Mellanox path is `/tmp/sai.profile` | Yes |
| 202605 | Absent | Absent | No (`3a898d3`) | No. All test cases skip |
| 202511 | Absent | Absent | No (`a1451b4`) | No. All test cases skip |

A DUT that runs 202511 has no `SAI_PROFILE` table and no model for it. This plan cannot run there. No backport PR was found (see [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)).

### Sources and revisions

| Repository | Revision used for lines | Files |
| ---------- | ----------------------- | ----- |
| `sonic-net/SONiC` | blob `5efae65` (merged PR [#2571](https://github.com/sonic-net/SONiC/pull/2571)) | `doc/sai-profile/sai-profile-hld.md` |
| `sonic-net/sonic-buildimage` | master `c61e075` (PR [#29813](https://github.com/sonic-net/sonic-buildimage/pull/29813)) | `src/sonic-yang-models/yang-models/sonic-sai-profile.yang`, `src/sonic-config-engine/data/sai_profile_dynamic.j2`, `src/sonic-config-engine/setup.py`, `src/sonic-yang-models/doc/Configuration.md` |
| `sonic-net/sonic-sairedis` | master `6ab224b` (PRs [#2098](https://github.com/sonic-net/sonic-sairedis/pull/2098), [#2238](https://github.com/sonic-net/sonic-sairedis/pull/2238)) | `syncd/scripts/syncd_init_common.sh`, `syncd/scripts/syncd_start.sh`, `syncd/Syncd.cpp`, `unittest/test_syncd_init_common.py` |
| `sonic-net/sonic-buildimage` | master `e8d452f` | `files/build_templates/docker_image_ctl.j2`, `files/image_config/rsyslog/rsyslog-container.conf.j2`, `platform/broadcom/docker-syncd-brcm/supervisord.conf`, `platform/mellanox/docker-syncd-mlnx/supervisord.conf.j2` |
| `sonic-net/sonic-utilities` | master `02bbb60`, 202611 `e01741e` | `scripts/generate_dump`, `config/main.py`, `generic_config_updater/generic_updater.py` |
| `sonic-net/sonic-mgmt` | master `d2c6508` | `tests/common/config_reload.py`, `tests/common/constants.py`, `tests/common/utilities.py`, `tests/common/devices/sonic_asic.py`, `tests/common/devices/multi_asic.py`, `ansible/config_sonic_basedon_testbed.yml` |

The submodule `src/sonic-sairedis` of `sonic-buildimage` master points to `5a8b7c7`. At that revision `syncd_init_common.sh` still has `config_syncd_barefoot()` (`:603`), which `6ab224b` no longer has. The file is 916 lines there and 877 lines at `6ab224b`, and the functions after `config_syncd_mlnx()` are 37 lines later: `config_syncd_vs()` is at `645` and `config_syncd()` is at `830`. The helper, `config_syncd_bcm()`, and `config_syncd_mlnx()` are on the same lines as at `6ab224b`. Line numbers after `:603` in this plan are for `6ab224b`. The local copy of the HLD is byte-identical to the merged file (same git blob hash).

### Source reference summary

| ID | Item | Source |
| -- | ---- | ------ |
| S1 | YANG list, key, and leaf constraints | `sonic-sai-profile.yang:20-46` |
| S2 | YANG file is packaged | `sonic-yang-models/setup.py:188` |
| S3 | `SAI_PROFILE` is documented | `sonic-yang-models/doc/Configuration.md:4070-4142` |
| S4 | Template loop and guards | `sai_profile_dynamic.j2:29-35` |
| S5 | Template is installed into `/usr/share/sonic/templates` | `sonic-config-engine/setup.py:91-92` |
| S6 | Helper: template path, render, runtime copy, newline, append, syslog, return | `syncd_init_common.sh:315-354` |
| S7 | Broadcom: base selection, helper call, `-p` | `syncd_init_common.sh:423-438` |
| S8 | Broadcom: `show tech` copies are made before the overrides | `syncd_init_common.sh:391-393`, `:418-420` |
| S9 | Mellanox: profile path, first-wins dedupe, helper call, last-wins dedupe, dump path read | `syncd_init_common.sh:460`, `:502`, `:550`, `:553-563` |
| S10 | Only three occurrences of the helper name in the file: the definition and two calls | `syncd_init_common.sh:315`, `:436`, `:550` |
| S11 | `syncd` start runs `config_syncd` every time | `syncd_start.sh:7-11`, `syncd_init_common.sh:793-842` |
| S12 | `loadProfileMap`: last occurrence wins, exit on open failure | `Syncd.cpp:4961-5017` |
| S13 | Upstream unit tests | `sonic-config-engine/tests/test_j2files.py:2726`, `sonic-yang-models/tests/yang_model_tests/tests/sai_profile.json`, `sonic-sairedis/unittest/test_syncd_init_common.py` |

## Existing Coverage and Gap Analysis

| Artifact | What it covers | Gap |
| -------- | -------------- | --- |
| `sonic-buildimage` YANG model tests (`sai_profile.json`) | Valid entry, lowercase name, missing `value`, reserved name, newline in value | Offline. Not through GCU on a DUT |
| `sonic-buildimage` `test_j2files.py` `test_sai_profile_dynamic_template_render` | Template output for populated, empty, and malicious tables | Offline. Not on the DUT with its CONFIG_DB |
| `sonic-sairedis` `unittest/test_syncd_init_common.py` (11 cases) | The real helper and vendor functions with stubs: no overrides, restart, update, removal, missing base, missing template, render failure, newline handling, Mellanox dump path | Stubbed `sonic-cfggen`, no `syncd`, no hardware |
| PR [#2098](https://github.com/sonic-net/sonic-sairedis/pull/2098) description | Manual lifecycle on one Broadcom and one Mellanox/NVIDIA platform: no overrides, add, repeat, update, delete, each with `config reload` | One-time and manual. No GCU, no reboot, no multi-ASIC. The description says restart-based attempts are not counted |
| SONiC HLD section 6 | Lists the above, plus a live Broadcom check | Same |
| sonic-mgmt | No test and no test plan. `git grep` of master for `SAI_PROFILE`, `sai_profile_dynamic`, `sonic-sai-profile`, and `sai-runtime` finds nothing relevant. A search of PRs and issues in `sonic-net/sonic-mgmt` finds nothing for the feature (see References) | All gaps below |
| `tests/ip/link_local/test_link_local_ip.py:76-99` | Reads the hwsku `sai.profile` (or renders `.j2`) for `SAI_NOT_DROP_SIP_DIP_LINK_LOCAL` | Reads the base file. It does not see overrides |
| `tests/common/fixtures/duthost_utils.py:1288-1307` | Reads `/tmp/sai.profile` in `syncd` for `SAI_ACL_MULTI_BINDING_ENABLED` | Path is not the Mellanox path on master (`syncd_init_common.sh:460`) |

This plan covers these gaps:

| # | Gap |
| - | --- |
| G1 | No test on a DUT that GCU applies the model constraints. |
| G2 | No test that the template, run on the DUT with its CONFIG_DB, gives the expected lines and drops unsafe rows. |
| G3 | No test that a row enters the profile that `syncd` really starts with, and only when `syncd` starts. |
| G4 | No test of precedence over the base profile, of the base profile staying unchanged, and of deletion restoring it. |
| G5 | No test of persistence across `config reload`, reboot, and golden config. |
| G6 | No test that platforms without the helper ignore the table. |
| G7 | No test of multi-ASIC namespaces. |

## Scope

### In scope

- The `SAI_PROFILE` table, the YANG model, the template, and the helper, on Broadcom and Mellanox/NVIDIA.
- Configuration through GCU, `config reload`, golden config, and direct writes.
- The profile file that `syncd` is started with, the `syncd` command line, and the syslog line of the helper.
- Platforms and images where the table has no effect (KVM, other vendors).

### Out of scope

- The meaning of any real SAI/SDK key. The plan does not change a real tunable, except the opt-in case in TC-4.2.
- Malformed values for real keys, which can stop SAI initialization (HLD section 4.5). This is not safe to test.
- Data plane traffic. No SAI key under test changes forwarding.
- Downgrade to an image without the feature (HLD section 7). It needs two images.
- A `config` or `show` CLI. HLD section 5 says there is none, and a search of `sonic-net/sonic-utilities` PRs finds no such PR.
- Vendors without the helper call, other than checking that the table is ignored (TC-6.1).
- Failure injection into `sonic-cfggen`, a missing template, or a failing `cp`. The sairedis unit tests cover these.

## Current Implementation Notes

The following were read in the source. The test cases describe the expected behavior from the source. N3 differs from the HLD. N5, N6, and N7 are behaviors that reviewers may not expect.

| # | Behavior | Affected test cases |
| - | -------- | ------------------- |
| N1 | The helper is called only for Broadcom and Mellanox/NVIDIA (S10). On KVM (`config_syncd_vs`) and on all other vendors, `SAI_PROFILE` has no effect. | TC-6.1, all application test cases |
| N2 | Overrides are applied only at `syncd` start. A GCU patch writes CONFIG_DB and does not restart `syncd`. | TC-3.2 |
| N3 | The HLD (sections 4.3 and 4.5) says the helper appends to the profile file. The merged code differs for Broadcom: it copies the base to `/etc/sai.d/sai-runtime.profile` and appends there, and only when overrides exist ([sonic-sairedis#2098](https://github.com/sonic-net/sonic-sairedis/pull/2098)). For Mellanox it also reduces the final profile to one value per key. The plan follows the code. | TC-3.3, TC-4.1, TC-4.4, TC-4.5 |
| N4 | The Mellanox profile path changed to `/run/nv-syncd-shared/sai.profile` on master ([sonic-sairedis#2238](https://github.com/sonic-net/sonic-sairedis/pull/2238)). On 202611 it is `/tmp/sai.profile`. The automation reads the path from the `syncd` command line. | TC-3.x, TC-4.x |
| N5 | The template does not check what YANG checks: lowercase keys, empty values, and long values are rendered. Only the reserved key and keys with `=`, CR, or LF are dropped. | TC-2.5 |
| N6 | Only `SAI_INIT_CONFIG_FILE` is protected. A row can override any other key, including keys that `config_syncd_mlnx()` derives and appends (`DEVICE_MAC_ADDRESS`, `SAI_WARM_BOOT_WRITE_FILE`, `SAI_WARM_BOOT_READ_FILE`, `SAI_KEY_MULTI_ASIC_DEVICE_ID`), because the overrides come last (`:506`, `:523-526`, `:538-540`, `:550`). This is by design: the code applies the table last "so its entries take precedence over all of the static/derived settings above" (`:548-549`). `SAI_DUMP_STORE_PATH` is not derived. `config_syncd_mlnx()` only reads its final value from the profile after the overrides and creates that directory (`:560-563`), so a row can redirect it. | Safety rules in [Setup Configuration](#setup-configuration) |
| N7 | On Broadcom, the copies for `show tech` (`/var/run/sswsyncd/sai.profile`) are made before the overrides (S8), and only on platforms with `common_config_support` (`:391-393` and `:418-420` are in those branches). `show techsupport` saves this copy (sonic-utilities `scripts/generate_dump:1958-1960`), so the Broadcom dump does not show the overrides. On Mellanox/NVIDIA, `show techsupport` saves the final `/run/nv-syncd-shared/sai.profile`, which has the overrides (`generate_dump:1632-1654`). | TC-3.3 (check inside the container only) |
| N8 | If `sonic-cfggen` fails, the helper returns an error and `syncd` does not start (S6, S7). | Recovery in [Automation Notes](#automation-notes) |
| N9 | `Configuration.md` still has the PR scope note (`:4081-4090`), and names `/etc/sai.d/sai.profile` for Broadcom and `/tmp/sai.profile` for Mellanox (`:4074-4076`). Both are outdated by the merged sairedis change (N3, N4). | Q4 |

## Testbed

### Topology

No test case needs a peer, a PTF port, or traffic. The test cases need a DUT that runs an image with the feature.

| Item | Requirement |
| ---- | ----------- |
| Image | master or 202611 (see [Image availability](#image-availability)). The tests skip on 202511 and 202605 |
| Platform | Broadcom and Mellanox/NVIDIA for the application test cases. Any platform, including KVM (`vs`), for TC-1.x, TC-2.x, and TC-6.1 |
| Multi-ASIC | Optional. TC-7.1 only |
| Topology | Any. Use `pytest.mark.topology('any')` |
| DUT state | Healthy: critical processes up, ports and BGP at their normal state. The tests compare against this state after each restart |

### Platform applicability

| Platform | Groups |
| -------- | ------ |
| Broadcom | 1 to 5, 7 |
| Mellanox/NVIDIA | 1 to 5, 7 |
| Other hardware vendors | 1, 2, 5.1, 5.2, 5.4 (CONFIG_DB checks), 6 |
| KVM (`vs`) | 1, 2, 5.1, 5.2, 5.4 (CONFIG_DB checks), 6 |

## Setup Configuration

### Marker entries

| Name | Key | Value | Used by |
| ---- | --- | ----- | ------- |
| M1 | `SAI_MGMT_TEST_MARKER` | `1` | Most test cases |
| M2 | `SAI_MGMT_TEST_MARKER_B` | `b b=c` | Value forms |
| M3 | `SAI_MGMT_TEST_MARKER_C` | `0` | Multiple entries |
| M4 | `SAI_MGMT_TEST_MARKER_HOST` | `1` | TC-7.1 |

These keys match the YANG pattern. The plan assumes that Broadcom and Mellanox/NVIDIA SAI/SDK ignore keys that they do not query (Q1). On a platform family that has not run this plan before, TC-3.3 runs first, and the run stops if `syncd` does not come up.

Sample GCU patch for M1:

```json
[{"op": "add", "path": "/SAI_PROFILE", "value": {"SAI_MGMT_TEST_MARKER": {"value": "1"}}}]
```

When the table already exists, the path is `/SAI_PROFILE/SAI_MGMT_TEST_MARKER` and the value is `{"value": "1"}`. On multi-ASIC, `format_json_patch_for_multiasic` adds the namespace prefix.

To remove the last row, the patch removes the whole table (`[{"op": "remove", "path": "/SAI_PROFILE"}]`). On 202611, a `remove` of the last row fails with `EmptyTableError` (`... Table: SAI_PROFILE`), because GCU rejects a patch that leaves an empty table (sonic-utilities 202611 `generic_config_updater/generic_updater.py:126-131`). Master rewrites such a patch into a table remove since [sonic-utilities#4856](https://github.com/sonic-net/sonic-utilities/pull/4856) (master `generic_updater.py:130-146`), and the 202611 submodule (`e01741e`) does not have this change.

### Safety rules

- The test cases write only marker keys. TC-4.1 writes an existing key with its own value, which does not change the effective value. TC-4.2 runs only when a key and a value are supplied for the platform (Q1).
- No test case writes `DEVICE_MAC_ADDRESS`, `SAI_WARM_BOOT_*`, `SAI_DUMP_STORE_*`, `SAI_KEY_MULTI_ASIC_DEVICE_ID`, or `SAI_INIT_CONFIG_FILE` with a different value (N6).
- Rows that YANG rejects (TC-2.4, TC-2.5, TC-4.3) are written directly. One such row makes every later GCU patch fail. The test deletes them in a `finally` block.
- The tests expect the table to be empty at the start. If the DUT has rows from hwsku defaults, the fixture records them and compares relative to them. It never removes them.

### Baseline snapshot

A module fixture records this before the first test and compares against it after each one:

| Item | Content |
| ---- | ------- |
| B1 | `asic_type`, branch, namespaces |
| B2 | The `-p` path P0 of the `syncd` command line, the SHA-256 of P0, and the set of non-empty lines L0 of P0 |
| B3 | The base profile files that exist (`/tmp/sai.profile`, `/etc/sai.d/sai.profile` in the container, and the hwsku `sai.profile`), with their SHA-256 |
| B4 | The rows of `SAI_PROFILE` in each namespace |
| B5 | Critical processes, `show interfaces status`, and `show ip bgp summary` |
| B6 | `/etc/sonic/config_db.json` (on multi-ASIC also each `/etc/sonic/config_db<N>.json`) saved as backup files, the presence and content of `/etc/sonic/golden_config_db.json`, and a GCU checkpoint |

### Meaning of the checks

Unless a test case says otherwise:

- **CONFIG_DB check:** `SAI_PROFILE|<KEY>` has the field `value` with the expected string, and no other `SAI_PROFILE` keys exist.
- **Render check:** The non-empty lines of the template output equal the expected set of `KEY=VALUE` lines. The order of the rows is not checked, because the loop follows the dictionary order of CONFIG_DB.
- **Profile check:** The `-p` path of the running `syncd` is read from its command line, and the file is read inside the container.
  - *Broadcom with overrides:* `-p` is `/etc/sai.d/sai-runtime.profile`. The file is the selected base profile, followed by the override lines. The last non-empty lines are the override lines. The base file has the same SHA-256 as in B3.
  - *Broadcom without overrides:* `-p` is the selected base profile, with the same SHA-256 as in B3.
  - *Mellanox/NVIDIA:* Each override key appears exactly once with the CONFIG_DB value, and the other lines equal L0 without the override keys.
- **Syslog check:** `/var/log/syslog` after the restart has a line from tag `syncd_init_common`: `SAI_PROFILE CONFIG_DB entries applied to <file>: <KEY>=<VALUE> ...` (`syncd_init_common.sh:346`). The `<file>` is the profile in use. When no override exists, the line is absent. The line reaches the host: the `syncd` container starts `rsyslogd` before `syncd_start.sh` (`supervisord.conf` of `docker-syncd-brcm` and `docker-syncd-mlnx`), and `rsyslogd` forwards each line with the container name, so the host line has `<container>#syncd_init_common:`, for example `syncd#syncd_init_common:` (`rsyslog-container.conf.j2:45`, `:73-75`).
- **Health check:** B5 is restored: critical processes are up, the ports that were up are up, and the BGP sessions that were established are established.
- Each test case removes the rows it added and restores the baseline, including the saved config, the golden config file, and the running `syncd` profile (see [Automation Notes](#automation-notes)).

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Write with YANG validation | `config apply-patch <file>` |
| Validate only | `config apply-patch -d <file>` |
| Write without validation | `sonic-db-cli CONFIG_DB HSET "SAI_PROFILE\|<KEY>" value "<VALUE>"` |
| Delete a row | `sonic-db-cli CONFIG_DB DEL "SAI_PROFILE\|<KEY>"` |
| Read rows | `sonic-db-cli CONFIG_DB KEYS "SAI_PROFILE\|*"`, `sonic-db-cli CONFIG_DB HGETALL "SAI_PROFILE\|<KEY>"` (add `-n asicN` on multi-ASIC) |
| Render | `docker exec syncd sonic-cfggen -d -t /usr/share/sonic/templates/sai_profile_dynamic.j2`, the command that the helper runs (`syncd_init_common.sh:323`). The container is `syncd` or `syncd<N>` |
| `syncd` arguments | `docker exec syncd sh -c 'tr "\0" " " < /proc/$(pgrep -o -x syncd)/cmdline'`, then read the value after `-p` |
| Profile content | `docker exec syncd cat <path>`, `docker exec syncd sha256sum <path>` |
| Base profile on the host | `/usr/share/sonic/device/<platform>/<hwsku>/sai.profile` (and `sai.profile.j2` where it exists) |
| Helper log | `grep syncd_init_common /var/log/syslog` |
| Restart `syncd` | `systemctl reset-failed swss; systemctl restart swss`. Restarting `swss` starts `syncd` again, as `tests/common/dualtor/dual_tor_mock.py:363-367` does to regenerate `config.bcm`. On multi-ASIC, `swss` and `syncd` run per ASIC as `swss@<N>` and `syncd<N>` (`tests/common/devices/sonic_asic.py:24-25`, `:223-250`), and `systemctl restart swss` does not restart `syncd<N>`. Use `duthost.restart_service("swss")`, which restarts `swss@<N>` on each ASIC (`tests/common/devices/multi_asic.py:461-466`), or `config reload -y` |
| Save and reload | `config save -y`, `config reload -y`, `config load_minigraph -o -y` |
| Reboot | `reboot`, `fast-reboot`, `warm-reboot` |

## Test Cases

Unless a test case says otherwise, the test case starts from the baseline snapshot with no test rows, and removes its rows and restores the baseline at the end.

Restart means `systemctl reset-failed swss; systemctl restart swss` (on multi-ASIC, `duthost.reset_service("swss")` and `duthost.restart_service("swss")`, which act on `swss@<N>` of each ASIC, see [Related DUT CLI Commands](#related-dut-cli-commands)), followed by a wait for the critical processes and the Health check.

### 1. YANG Validation through GCU

These test cases write only CONFIG_DB. They run on every platform, including KVM.

#### TC-1.1 Add valid entries

- **Parametrize:** `entry` takes these values:

  | Entry | Reason |
  | ----- | ------ |
  | M1 | Typical |
  | Name `A`, value `1` | Shortest name |
  | Name of 255 `A` characters, value `1` | Longest name |
  | M1 with a value of 255 characters | Longest value |
  | M2 | Value with a space and `=` |
  | `SAI_INIT_CONFIG_FILE_X`, value `1` | The reserved check is an equality, not a prefix match |

- **Steps:** Create a GCU checkpoint. Apply the patch.
- **Expected:**
  - The patch succeeds ("Patch applied successfully").
  - The CONFIG_DB check passes.
  - The running `syncd` container has the same start time as before. GCU does not restart it (N2).
- **Cleanup:** Roll back to the checkpoint.

#### TC-1.2 Invalid names

- **Parametrize:** `name` takes `sai_mgmt_test` (lowercase), `Sai_Mgmt` (mixed case), `1SAI` (leading digit), `_SAI` (leading underscore), `SAI-MGMT` (hyphen), `SAI MGMT` (space), `SAI=X` (equals sign), and a name of 256 characters. Each has the value `1`.
- **Steps:** Run `config apply-patch -d`, then `config apply-patch`.
- **Expected:**
  - Both fail with a non-zero return code.
  - The error message names the pattern or the length. The YANG unit test expects `Pattern` for a lowercase name.
  - CONFIG_DB has no `SAI_PROFILE` key.

#### TC-1.3 Reserved key

- **Steps:** Apply a patch with the name `SAI_INIT_CONFIG_FILE` and the value `/usr/share/sonic/hwsku/override.config.bcm`.
- **Expected:** The patch fails with a non-zero return code, and the error message contains `SAI_INIT_CONFIG_FILE is a reserved, structural SAI profile key and cannot be set via SAI_PROFILE.` CONFIG_DB has no `SAI_PROFILE` key.

#### TC-1.4 Invalid values

- **Parametrize:** `value` takes a missing `value` field, an empty string, a string of 256 characters, a string with LF (`"1\nX=2"`), and a string with CR (`"1\rX=2"`). The key is M1.
- **Expected:** Each patch fails with a non-zero return code, and CONFIG_DB has no `SAI_PROFILE` key. The YANG unit tests expect `Mandatory` for the missing field and `Pattern` for LF.

#### TC-1.5 Modify, delete, and dry run

- **Steps:**
  1. Add M1 and M3.
  2. Replace the value of M1 with `2`.
  3. Remove M3.
  4. Run `config apply-patch -d` for adding M2, and check CONFIG_DB.
  5. Remove the whole `/SAI_PROFILE` path.
- **Expected:**
  - After step 2, M1 has the value `2`.
  - After step 3, only M1 exists.
  - After step 4, CONFIG_DB is unchanged (dry run).
  - After step 5, no `SAI_PROFILE` key exists.

### 2. Rendering

These test cases run the template in the `syncd` container against the DUT CONFIG_DB. They do not restart anything and do not change the profile. They run on every platform, including KVM.

#### TC-2.1 Populated table

- **Steps:** Add M1, M2, and M3 with GCU. Run the render command.
- **Expected:** The render check passes with the lines `SAI_MGMT_TEST_MARKER=1`, `SAI_MGMT_TEST_MARKER_B=b b=c`, and `SAI_MGMT_TEST_MARKER_C=0`. No other non-empty line exists.

#### TC-2.2 Absent table

- **Steps:** Delete all test rows. Run the render command.
- **Expected:** The output has no non-empty line (or only the lines of the pre-existing rows). The command exits with status 0.

#### TC-2.3 Value forms are rendered as written

- **Parametrize:** `value` takes `a b`, `a=b=c`, a string of 255 characters, `$HOME`, `"q"`, and `'q'`. The key is M1.
- **Steps:** Write each value with GCU. Run the render command.
- **Expected:** The output is `SAI_MGMT_TEST_MARKER=<value>` with the value unchanged. `$HOME` is not expanded and the quotes are not removed.

#### TC-2.4 Guards for direct writes

- **Steps:** Write these rows with `sonic-db-cli`, and run the render command:

  | Row | Expected |
  | --- | -------- |
  | `SAI_INIT_CONFIG_FILE` = `/tmp/evil.bcm` | Not rendered |
  | `SAI_INIT_CONFIG_FILE=/tmp/evil` = `x` | Not rendered |
  | A key with an LF (`BAD` LF `KEY`) = `y` | Not rendered |
  | M1 = `128` CR LF `SAI_INIT_CONFIG_FILE=/tmp/evil` | One line: `SAI_MGMT_TEST_MARKER=128 SAI_INIT_CONFIG_FILE=/tmp/evil` |

- **Expected:** The rendered lines are exactly the M1 line. No line starts with `SAI_INIT_CONFIG_FILE`, and no output line comes from the dropped rows. This is the upstream "malicious" template test, run on the DUT.
- **Cleanup:** Delete all four rows (the first one fails YANG and blocks later GCU patches).

#### TC-2.5 Rows that YANG rejects are still rendered

- **Parametrize:** `row` takes a lowercase key `sai_mgmt_test_lower` with the value `1`, M1 with a value of 256 characters, M1 with the field `value` set to the empty string, and M1 with only the field `foo` set to `bar` (no `value` field).
- **Steps:** Write the row with `sonic-db-cli`, and run the render command.
- **Expected (current behavior, N5):**
  - The lowercase key is rendered as `sai_mgmt_test_lower=1`.
  - The long value is rendered in full.
  - The empty value is rendered as `SAI_MGMT_TEST_MARKER=`.
  - The row with no `value` field is rendered as `SAI_MGMT_TEST_MARKER=`. The reviewer ran the real `sonic-cfggen` with `sai_profile_dynamic.j2` on master: the fields `{"foo": "bar"}` and `{"NULL": "NULL"}` both give this line.
- **Note:** The test records these results and asserts them as the current behavior. If the maintainers decide that the template must drop such rows (Q5), the expected results change.

### 3. Application at syncd Start

These test cases run on Broadcom and Mellanox/NVIDIA only.

#### TC-3.1 Baseline without rows

- **Steps:** With no test rows, restart. Read the `syncd` command line and the profile.
- **Expected:**
  - Broadcom: `-p` is the selected base profile with the same SHA-256 as in B3, and is not `/etc/sai.d/sai-runtime.profile`.
  - Mellanox/NVIDIA: the profile lines equal L0.
  - The Syslog check shows no `SAI_PROFILE CONFIG_DB entries applied` line after the restart.
  - The Health check passes.
- **Purpose:** This is the "no regression when the table is absent" requirement, and it fixes P0 and L0 for the later test cases.

#### TC-3.2 A row is not applied until syncd starts

- **Steps:** Add M1 with GCU. Wait 30 seconds. Read the `syncd` start time, the command line, and the profile.
- **Expected:**
  - The container start time, the `-p` path, and the profile SHA-256 are the same as before.
  - The profile does not contain M1.
  - No `applied` line is in syslog.

#### TC-3.3 Applied after a restart

- **Steps:** Add M1. Restart. Run the Profile check, the Syslog check, and the Health check.
- **Expected:**
  - Broadcom: `-p` is `/etc/sai.d/sai-runtime.profile`. The file is the selected base profile followed by `SAI_MGMT_TEST_MARKER=1`. The base files have the same SHA-256 as in B3.
  - Mellanox/NVIDIA: the profile has `SAI_MGMT_TEST_MARKER=1` exactly once, as the last non-empty line. The other lines equal L0.
  - The syslog line names the profile in use and contains `SAI_MGMT_TEST_MARKER=1`.
  - The host copy `/var/run/sswsyncd/sai.profile` is not checked for the override (N7).
  - The Health check passes.

#### TC-3.4 Applied after config reload

- **Steps:** Add M1. Run `config save -y`, because `config reload` reads `/etc/sonic/config_db.json`. Run `config reload -y`. Run the checks of TC-3.3.
- **Expected:** The same as TC-3.3.
- **Cleanup:** Restore the saved config from B6 and reload (see "Restore after a case" in [Automation Notes](#automation-notes)).

#### TC-3.5 Several entries, update, and value forms

- **Steps:**
  1. Add M1, M2, and M3. Restart.
  2. Change the value of M1 to `2`, remove M3, and restart.
- **Expected:**
  - After step 1, the profile has the three lines `SAI_MGMT_TEST_MARKER=1`, `SAI_MGMT_TEST_MARKER_B=b b=c`, and `SAI_MGMT_TEST_MARKER_C=0`. The value of M2 is written as is.
  - After step 2, the profile has `SAI_MGMT_TEST_MARKER=2` and the M2 line. It has no M3 line and no line with the old value of M1.
  - Broadcom: the runtime profile is rebuilt from the base, so it does not keep the earlier overrides.

### 4. Precedence and Deletion

These test cases run on Broadcom and Mellanox/NVIDIA only.

#### TC-4.1 Override with the same value

- **Steps:**
  1. Select a key K and its value V from L0. K must match the YANG pattern, and must not be `SAI_INIT_CONFIG_FILE`, `DEVICE_MAC_ADDRESS`, a `SAI_WARM_BOOT_*` key, a `SAI_DUMP_STORE_*` key, or `SAI_KEY_MULTI_ASIC_DEVICE_ID`. Skip the test case when none exists.
  2. Add K with the value V (with GCU). Restart.
- **Expected:**
  - Broadcom: the runtime profile has the base lines unchanged and a final line `K=V`. K appears twice. The last occurrence is V. The base files are unchanged.
  - Mellanox/NVIDIA: K appears once with the value V, and the other lines equal L0.
  - The effective value is the same as before, and the Health check passes.

#### TC-4.2 Override with a different value (opt-in)

- **Condition:** The run supplies a key K and a value V2 that the platform owners consider harmless (Q1). Otherwise the test case is skipped.
- **Steps:** Add K with the value V2 and restart. Then remove the whole `/SAI_PROFILE` table (the row is the last one, see [Marker entries](#marker-entries)) and restart.
- **Expected:**
  - After the first restart, the last occurrence of K in the profile is V2. On Broadcom, the base line with the old value is still earlier in the file. On Mellanox/NVIDIA, only one line for K exists.
  - After the second restart, the profile is as in TC-3.1.
- **Note:** The test checks the file that `syncd` reads. Whether the vendor SAI changes its behavior is not checked.

#### TC-4.3 The structural key is protected

- **Steps:** Write `SAI_INIT_CONFIG_FILE` directly, with the value that the profile already has in L0, together with M1. Restart.
- **Expected:**
  - The profile has exactly one `SAI_INIT_CONFIG_FILE` line, with the baseline value.
  - The syslog line lists only M1.
  - M1 is applied as in TC-3.3.
- **Note:** The value is the same as in the baseline, so the test is harmless even if the guard failed. A failed guard shows as a second `SAI_INIT_CONFIG_FILE` line on Broadcom and in the syslog line.
- **Cleanup:** Delete both rows (the reserved row fails YANG).

#### TC-4.4 Deletion restores the original profile

- **Steps:**
  1. Add M1 and M3. Restart.
  2. Remove M3. Restart.
  3. Remove M1, the last row, by removing the whole `/SAI_PROFILE` table (see [Marker entries](#marker-entries)). Restart.
- **Expected:**
  - After step 2, the profile has M1 only.
  - After step 3, the profile has no marker.
  - Broadcom after step 3: `-p` is the selected base profile (not `/etc/sai.d/sai-runtime.profile`), with the same SHA-256 as in B3. A runtime file left from step 2 may exist. It is not selected.
  - Mellanox/NVIDIA after step 3: the profile lines equal L0.
  - No `applied` syslog line follows the restart of step 3.

#### TC-4.5 Repeated restarts do not accumulate

- **Steps:** Add M1 and M2. Restart three times. Record the profile after each restart.
- **Expected:**
  - Broadcom: the runtime profile has the same SHA-256 after each restart, and each marker line appears once.
  - Mellanox/NVIDIA: each marker appears once, and the set of lines is the same after each restart.
  - The base files are unchanged.

### 5. Persistence

#### TC-5.1 config save and config reload

- **Steps:** Add M1. Run `config save -y` and `config reload -y`.
- **Expected:**
  - `/etc/sonic/config_db.json` has `SAI_PROFILE` with M1, and CONFIG_DB has it after the reload.
  - On Broadcom and Mellanox/NVIDIA, the checks of TC-3.3 pass.
  - On other platforms, only the CONFIG_DB checks apply.
- **Cleanup:** Restore the saved config from B6 and reload.

#### TC-5.2 An unsaved row is lost

- **Steps:** Make sure that the saved config has no `SAI_PROFILE`. Add M1 without `config save`. Run `config reload -y`.
- **Expected:** After the reload, CONFIG_DB has no `SAI_PROFILE` key. On Broadcom and Mellanox/NVIDIA, the profile is as in TC-3.1.
- **Note:** Only `config reload` and a `cold` reboot load `/etc/sonic/config_db.json`. On `fast` and `warm` reboot, CONFIG_DB comes from the Redis dump (sonic-buildimage `files/build_templates/docker_image_ctl.j2:145-147`, `:356-367`), so an unsaved row survives them. This test case therefore does not use a reboot.

#### TC-5.3 Reboot

- **Parametrize:** `reboot_type` takes `cold`, `fast`, and `warm`. A type that the platform does not support is skipped.
- **Steps:**
  1. Add M1 and restart, as in TC-3.3, so that the `syncd` before the reboot already runs with M1. GCU does not restart `syncd` (N2), and the scripts build the profile again at each `syncd` start, also on a warm start (`syncd_start.sh:7-11`). Without this step, a `warm` reboot would change the profile across the reboot, which this test case does not test (Q7).
  2. Record the `-p` path and the SHA-256 of the profile.
  3. Run `config save -y`, reboot, and wait for the DUT.
- **Expected:**
  - CONFIG_DB has M1, and the checks of TC-3.3 pass.
  - The `-p` path and the SHA-256 of the profile are the same as in step 2.
  - The Health check passes.
  - For `warm`, the warm boot completes and the Health check passes.
- **Note:** Only `cold` checks the saved row. On `fast` and `warm`, CONFIG_DB comes from the Redis dump, not from `config_db.json` (see TC-5.2).
- **Cleanup:** Restore the saved config from B6 and reload.

#### TC-5.4 Golden config

- **Steps:**
  1. Read the current golden config (`/etc/sonic/golden_config_db.json`, or an empty object if the file does not exist) and add `"SAI_PROFILE": {"SAI_MGMT_TEST_MARKER": {"value": "1"}}` to it. On multi-ASIC, the file needs the multi-ASIC format: without a `localhost` key, `config override-config-table` stops with `Wrong config format! 'localhost' not found in host config!` (sonic-utilities `config/main.py:2924-2931`). Put the rows under `asic<N>`. When the file has no `localhost` content yet, put M4 under `localhost`: the value must not be empty, because an empty value makes the host namespace use the whole file (`config/main.py:2938-2941`), and a host row has no effect on the ASIC profiles (TC-7.1).
  2. Call `reload_minigraph_with_golden_config()` with this content (`tests/common/utilities.py:1570-1585`). It writes the file, runs `config load_minigraph -o -y` through the `config_reload` helper (`tests/common/config_reload.py:419-427`), and then moves the test file to `/etc/sonic/golden_config_db.json_backup`, so that file keeps M1 (`tests/common/utilities.py:1583`). It copies `/etc/sonic/golden_config_db.json.origin.backup` (`tests/common/constants.py:20-21`) back only when that file exists (`tests/common/utilities.py:1584-1585`), and that file can differ from the golden config before the test case. For example, the breakout step of the deploy writes only `golden_config_db.json` (`ansible/config_sonic_basedon_testbed.yml:1298-1300`). So the helper does not restore B6, and the cleanup does.
- **Expected:** CONFIG_DB has M1 after the load. On Broadcom and Mellanox/NVIDIA, the checks of TC-3.3 pass. The HLD describes this path as verified on a Broadcom device.
- **Cleanup:** Restore `/etc/sonic/golden_config_db.json` from B6, or remove it when B6 has none, and delete `/etc/sonic/golden_config_db.json_backup`. The `config_reload` helper also runs `config save -y` (`tests/common/config_reload.py:444`), so restore the saved config from B6 and reload.

### 6. Platforms Without the Helper

#### TC-6.1 The table is accepted and ignored

- **Condition:** `asic_type` is not `broadcom` or `mellanox` (KVM `vs`, or another hardware vendor).
- **Steps:** Add M1 with GCU. Restart. Read the `syncd` command line and the profile.
- **Expected:**
  - The patch succeeds, and CONFIG_DB keeps M1 (`SAI_PROFILE` is a valid table on every image with the model).
  - The `-p` path is the platform profile (`$HWSKU_DIR/sai.profile` for `vs`), and the file has no marker line and the same SHA-256 as before.
  - No `applied` syslog line exists.
  - `syncd` starts and the Health check passes.

### 7. Multi-ASIC

#### TC-7.1 Per-namespace rows

- **Condition:** `duthost.is_multi_asic`.
- **Steps:**
  1. With GCU, add M1 with the value `0` to `asic0`, M1 with the value `1` to `asic1`, and M4 to `localhost`.
  2. Restart.
  3. For each ASIC, run the Profile check inside `syncd<N>`.
- **Expected:**
  - The profile of `syncd0` has `SAI_MGMT_TEST_MARKER=0` and the profile of `syncd1` has `SAI_MGMT_TEST_MARKER=1`.
  - No ASIC profile has `SAI_MGMT_TEST_MARKER_HOST`.
  - Each `docker exec syncd<N> sonic-cfggen -d ...` renders only the rows of its own namespace. `syncd<N>` mounts `/var/run/redis<N>` as `/var/run/redis` (sonic-buildimage `files/build_templates/docker_image_ctl.j2:747`), so `sonic-cfggen -d` in it reads only the CONFIG_DB of `asic<N>`, as it does for `swss_vars.j2` (`syncd_init_common.sh:20`).
  - On Mellanox/NVIDIA, each profile also has its own `SAI_KEY_MULTI_ASIC_DEVICE_ID` (`:538-540`), unchanged.
  - The Health check passes on every ASIC.

## Requirements Traceability

The requirements come from the HLD ([sai-profile-hld.md](https://github.com/sonic-net/SONiC/blob/master/doc/sai-profile/sai-profile-hld.md)), section 3 and sections 4.1 to 4.5. R11 to R13 are not stated in the HLD.

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | A table holds any number of key and value strings, and one row is one `KEY=VALUE` line (HLD 3, 4.1) | TC-1.1, TC-2.1, TC-3.3, TC-3.5 |
| R2 | A shared template renders every row as one `KEY=VALUE` line (HLD 3, 4.3) | TC-2.1, TC-2.3, TC-3.3 |
| R3 | No change when the table is absent or empty (HLD 3, 4.5) | TC-2.2, TC-3.1, TC-4.4, TC-5.2 |
| R4 | `SAI_INIT_CONFIG_FILE` is not replaced or overridden (HLD 3, 4.2, 4.5) | TC-1.3, TC-2.4, TC-4.3 |
| R5 | Values are opaque strings with no vendor validation (HLD 3) | TC-1.1, TC-2.3, TC-3.5 |
| R6 | A row overrides a static key with the same key, and the last line wins (HLD 4.5) | TC-4.1, TC-4.2 |
| R7 | YANG checks the name pattern, the reserved name, the value pattern, and the mandatory value (HLD 4.2) | TC-1.1 to TC-1.5 |
| R8 | The template re-applies the guards for direct writes (HLD 4.3) | TC-2.4, TC-2.5 |
| R9 | Broadcom and Mellanox/NVIDIA apply the table, and other vendors are not wired (HLD 4.4) | TC-3.3, TC-3.4, TC-6.1 |
| R10 | Rows come from defaults or runtime changes, and applied entries are logged (HLD 4.1, 4.3) | TC-3.3, TC-5.4 |
| R11 | Application happens at `syncd` start only, and re-initialization does not accumulate lines | TC-3.2, TC-4.4, TC-4.5 |
| R12 | Rows persist across `config reload` and reboot when saved. Only `config reload` and a `cold` reboot read the saved file; `fast` and `warm` keep CONFIG_DB from the Redis dump, so an unsaved row also survives them (TC-5.2 note) | TC-5.1 to TC-5.4 |
| R13 | Rows are per ASIC namespace | TC-7.1 |

The HLD downgrade statement (section 7) and malformed values for real SAI keys (section 4.5) are not tested (see [Scope](#scope)).

## Topology Applicability Matrix

| Test case | Broadcom | Mellanox/NVIDIA | Other hardware | KVM | Multi-ASIC |
| --------- | -------- | --------------- | -------------- | --- | ---------- |
| TC-1.x | Y | Y | Y | Y | Y |
| TC-2.x | Y | Y | Y | Y | Y |
| TC-3.x | Y | Y | N | N | Y |
| TC-4.x | Y | Y | N | N | Y |
| TC-5.1, TC-5.2, TC-5.4 | Y | Y | Y (CONFIG_DB only) | Y (CONFIG_DB only) | Y |
| TC-5.3 | Y | Y | N | N | Y |
| TC-6.1 | N | N | Y | Y | N |
| TC-7.1 | N | N | N | N | Y |

All rows apply to any topology (`t0`, `t1`, `t2`, and others), because no test case uses a peer or traffic. On 202511 and 202605, all test cases skip.

## Automation Notes

- **Location:** A new directory `tests/sai_profile/` (Q9) with:
  - `conftest.py`: feature detection, baseline fixture, cleanup fixture, and the helpers below
  - `test_sai_profile_yang.py`: TC-1.x
  - `test_sai_profile_render.py`: TC-2.x
  - `test_sai_profile_apply.py`: TC-3.x, TC-4.x
  - `test_sai_profile_persistence.py`: TC-5.x
  - `test_sai_profile_platform.py`: TC-6.1, TC-7.1
- **Feature detection and skip:** A module fixture skips with a reason when any of these fails:
  - `docker exec syncd test -f /usr/share/sonic/templates/sai_profile_dynamic.j2` (`syncd_init_common.sh:319`)
  - `docker exec syncd grep -q apply_sai_profile_configdb /usr/bin/syncd_init_common.sh` (the script is sourced at `syncd_start.sh:7`)
  - `config apply-patch -d` of a valid M1 patch succeeds. An image without the model rejects the table.

  The application groups also skip when `duthost.facts["asic_type"]` is not `broadcom` or `mellanox`. TC-6.1 skips when it is.
- **Fixtures and helpers:**
  - `tests/common/gu_utils.py`: `apply_patch`, `expect_op_success`, `expect_op_failure`, `create_checkpoint`, `rollback`, `delete_checkpoint`, `format_json_patch_for_multiasic`, `reset_start_limit_hit`
  - `tests/common/config_reload.py`: `config_reload` with `safe_reload=True` and `check_intf_up_ports=True`
  - `tests/common/reboot.py`: `reboot` with `REBOOT_TYPE_COLD`, `REBOOT_TYPE_FAST`, `REBOOT_TYPE_WARM`
  - `tests/common/platform/processes_utils.py`: `wait_critical_processes`
  - `tests/common/devices/sonic_asic.py`: `get_docker_name("syncd")` for the container name on each ASIC
  - A new helper `get_syncd_profile(asic)` that reads the `-p` path from the `syncd` command line and returns the path and the content. The path is not hard-coded, because it differs by vendor and branch (N4). The existing helper `is_sai_profile_multi_binding_enabled` hard-codes `/tmp/sai.profile` and is not reused.
- **Restart:** `systemctl reset-failed swss; systemctl restart swss`, then `wait_critical_processes` and the Health check. On multi-ASIC, `duthost.reset_service("swss")` and `duthost.restart_service("swss")` (see [Related DUT CLI Commands](#related-dut-cli-commands)); this applies to the multi-ASIC rows of TC-3.x and TC-4.x and to TC-7.1. The existing `test_restart_syncd` is skipped for all platforms in `tests_mark_conditions_platform_tests.yaml:1729-1731` ("Restarting syncd is not supported yet"), so the plan does not restart `syncd` alone (Q10). Each test case restarts at most as often as the steps say. Group the steps of TC-3.x and TC-4.x into few restarts where the results can be checked together.
- **Cleanup fixture (function scope, autouse):** Before and after each test case, delete the test keys in every namespace with `sonic-db-cli DEL`, in a `finally` block, so that a failed assertion does not leave a row that blocks GCU.
- **Restore after a case:** Deleting the rows does not change the running `syncd`. After a case that applied a row (TC-3.3 and later), `syncd` keeps the test profile until the next restart (on Broadcom, `-p /etc/sai.d/sai-runtime.profile`). The saved files also keep the row after a case that saves. So, in this order, after each case:
  1. After a case that saved (TC-3.4, TC-5.1, TC-5.3, and TC-5.4, whose `config_reload` helper runs `config save -y`, `tests/common/config_reload.py:444`): copy the B6 backups back to `/etc/sonic/config_db.json` (and each `/etc/sonic/config_db<N>.json` on multi-ASIC), and run `config reload -y`.
  2. After TC-5.4: restore `/etc/sonic/golden_config_db.json` from B6, or remove it when B6 has none, and delete `/etc/sonic/golden_config_db.json_backup`. `reload_minigraph_with_golden_config()` does not restore B6: it moves the test file to `golden_config_db.json_backup` and copies `golden_config_db.json.origin.backup` back only when that file exists (`tests/common/utilities.py:1583-1585`, see TC-5.4).
  3. After any other case that applied a row: delete the rows and restart.
  4. Then compare B2 with the baseline. At module end, if B2, the saved files, or the golden config file differ from the baseline, copy the B6 backups back (also the golden config file, or remove it when B6 has none) and run `config reload -y`.
- **Recovery if `syncd` fails to start:** The teardown runs these steps in order and stops at the first that restores the Health check:
  1. Delete the test rows. On Broadcom this returns `-p` to the base profile.
  2. `systemctl reset-failed swss syncd; systemctl restart swss`.
  3. Copy the backups (B6) to `/etc/sonic/config_db.json` (and `/etc/sonic/config_db<N>.json` on multi-ASIC) and run `config reload -y`.
  4. Cold reboot.

  A failed start can also show as `start-limit-hit`, which `reset_start_limit_hit` clears.
- **Options:** `--sai_profile_override_key` and `--sai_profile_override_value` enable TC-4.2. Without them, it skips.
- **Loganalyzer:** The restart test cases produce the usual `swss` and `syncd` restart messages. The ignore list for these test cases is collected on the first run on a device. No list is assumed here.

### Pre-validation

No test case was run on a DUT, on KVM, or in a simulator. The only DUT available runs 202511, which has no part of the feature. Read-only commands were run there on 12/18/2026 to check the skip path. Nothing was written.

| Item | Command | Result | Status |
| ---- | ------- | ------ | ------ |
| Image and ASIC | `grep -E "build_version\|asic_type" /etc/sonic/sonic_version.yml` | `202511I20261217004920__devpublish`, `broadcom`, hwsku `Juniper-QFX5241-64-OD` | Checked |
| YANG model absent | `ls /usr/local/yang-models \| grep -c sai-profile` | `0` | Checked. Matches [Image availability](#image-availability) |
| Template absent | `docker exec syncd ls /usr/share/sonic/templates/` | No `sai_profile_dynamic.j2` | Checked. The first feature-detection check skips |
| Helper absent | `docker exec syncd grep -c apply_sai_profile_configdb /usr/bin/syncd_init_common.sh` | `0` | Checked. The second feature-detection check skips |
| `syncd -p` without the feature | `ps -eo args \| grep "^/usr/bin/syncd "` | `-p /etc/sai.d/sai.profile` | Checked. A base profile, as TC-3.1 expects for Broadcom |
| No rows | `sonic-db-cli CONFIG_DB KEYS "SAI_PROFILE\|*"`, `grep -c '"SAI_PROFILE"' /etc/sonic/config_db.json` | No key, `0` | Checked |
| TC-1.1 to TC-7.1 | | | Not run. They need master or 202611 |
| `/etc/sai.d/sai-runtime.profile`, `/run/nv-syncd-shared/sai.profile`, the syslog line, multi-ASIC (TC-7.1) | | | Not checked on a device. Source only |

The expected results of all test cases come from the source files in [Feature Overview](#feature-overview).

## Open Questions for Reviewers

1. **Q1 Harmless keys:** Do the Broadcom and Mellanox/NVIDIA SAI/SDK ignore a key that they do not query, such as `SAI_MGMT_TEST_MARKER`? The HLD says a malformed value surfaces as an initialization failure, and does not say what happens to an unknown key. Vendor owners: please confirm, or name one real key and a harmless value for each platform family, which enables TC-4.2.
2. **Q2 KVM:** `config_syncd_vs()` does not call the helper (N1), so the feature cannot be tested end to end on KVM. Is this intended? If the helper is added to `config_syncd_vs()`, TC-3.x and TC-4.x can run in the KVM job with `sai.profile` as the file.
3. **Q3 Multi-ASIC (resolved):** `sonic-cfggen -d` in `syncd<N>` reads the CONFIG_DB of its own namespace, and a `localhost` row has no effect on the ASIC profiles. See TC-7.1.
4. **Q4 HLD and docs:** The merged code differs from HLD sections 4.3 and 4.5 (separate Broadcom runtime profile, last-wins reduction on Mellanox, `exit 1` on render failure). `Configuration.md:4074-4090` still has the old paths and the PR scope note (N9). The HLD YANG revision is `2025-09-29` and the model has `2026-09-29`. Should the HLD and `Configuration.md` be updated? The plan follows the code.
5. **Q5 Template and YANG:** Should the template drop rows that YANG rejects (lowercase key, empty value, value longer than 255)? TC-2.5 records the current behavior (N5). A row with no `value` field renders as `KEY=` (TC-2.5).
6. **Q6 Overriding derived keys (resolved):** By design, a row can override any key except `SAI_INIT_CONFIG_FILE`, including the derived keys on Mellanox/NVIDIA. See N6.
7. **Q7 Warm reboot:** Is adding or removing a profile line between two warm boots allowed on Broadcom and Mellanox/NVIDIA? TC-5.3 keeps the row the same before and after the warm reboot, and does not test a change across it.
8. **Q8 Logging (resolved):** The line reaches the host `/var/log/syslog` as `syncd#syncd_init_common:`. See the Syslog check in [Meaning of the checks](#meaning-of-the-checks).
9. **Q9 Location:** Is `tests/sai_profile/` the right place, or should the GCU-based test cases go under `tests/generic_config_updater/`?
10. **Q10 Restart method:** `test_restart_syncd` is skipped because restarting `syncd` is "not supported yet". Is restarting `swss` (which starts `syncd` again) acceptable in the nightly runs, as `dual_tor_mock.py` does?
11. **Q11 Show tech:** On Broadcom platforms with `common_config_support`, the copy for `show tech` is made before the overrides, so the Broadcom techsupport dump does not show the overrides. The Mellanox/NVIDIA dump saves the final profile with the overrides (N7). Is this intended for Broadcom, and should a later change add them?
12. **Q12 Pre-existing rows (resolved):** None found. In sonic-buildimage master, only test files have `SAI_PROFILE` rows, and no hwsku `sai.profile.j2` includes `sai_profile_dynamic.j2` (reviewer search). The fixture still runs relative to such rows (see [Safety rules](#safety-rules)).

## References

- [SONiC HLD: Dynamic SAI Profile Configuration via CONFIG_DB](https://github.com/sonic-net/SONiC/blob/master/doc/sai-profile/sai-profile-hld.md) ([SONiC#2571](https://github.com/sonic-net/SONiC/pull/2571), merged)
- [sonic-buildimage#29813](https://github.com/sonic-net/sonic-buildimage/pull/29813): `SAI_PROFILE` YANG model and `sai_profile_dynamic.j2` (merged)
- [sonic-sairedis#2098](https://github.com/sonic-net/sonic-sairedis/pull/2098): `apply_sai_profile_configdb()` for Broadcom and Mellanox (merged)
- [sonic-sairedis#2238](https://github.com/sonic-net/sonic-sairedis/pull/2238): Mellanox generated SAI profile moved to `/run` (merged)
- [sonic-sai-profile.yang](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-sai-profile.yang)
- [sai_profile_dynamic.j2](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-config-engine/data/sai_profile_dynamic.j2)
- [syncd_init_common.sh](https://github.com/sonic-net/sonic-sairedis/blob/master/syncd/scripts/syncd_init_common.sh), [syncd_start.sh](https://github.com/sonic-net/sonic-sairedis/blob/master/syncd/scripts/syncd_start.sh), [test_syncd_init_common.py](https://github.com/sonic-net/sonic-sairedis/blob/master/unittest/test_syncd_init_common.py)
- [gcu_services_validator.conf.json](https://github.com/sonic-net/sonic-utilities/blob/master/generic_config_updater/gcu_services_validator.conf.json)
- sonic-mgmt searches done for this plan, on master and on all PRs and issues of `sonic-net/sonic-mgmt`: `SAI_PROFILE`, `sai profile`, `sai.profile`, `dynamic SAI profile CONFIG_DB`. The only matches are unrelated link-local, QoS, and platform tests that read the hwsku `sai.profile`.
