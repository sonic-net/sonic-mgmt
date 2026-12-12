# DOM Test Plan For Transceivers

## Overview

The DOM Test Plan for transceivers outlines a comprehensive testing strategy for the Digital Optical Monitoring (DOM) functionality within the transceiver module. This document will cover the objectives, scope, test cases, and resources required for effective testing.

## Scope

The scope of this test plan includes the following:

- Validation of DOM data integrity and consistency for transceiver basic DOM content
- Testing of DOM access times and performance

## Optics Scope

All the optics covered in the parent [Transceiver Onboarding Test Infrastructure and Framework](test_plan.md#scope)

## Testbed Topology

Please refer to the [Testbed Topology](test_plan.md#testbed-topology)

## Pre-requisites

Before executing the DOM tests, ensure the following pre-requisites are met:

### Setup Requirements

- The testbed is set up according to the [Testbed Topology](test_plan.md#testbed-topology)
- All the pre-requisites mentioned in [Transceiver Onboarding Test Infrastructure and Framework](test_plan.md#test-prerequisites-and-configuration-files) must be met
- `dom.json` is properly formatted and accessible; required attributes are defined for the transceivers under test (see [Attributes](#attributes) for the shard layout)
- DOM monitoring is enabled in CONFIG_DB for all relevant ports under test (verified once at session start — see [Common Test Setup and Teardown](#common-test-setup-and-teardown))

System health (running daemons, fresh logs) and transceiver baseline (presence, link-up) are covered by the parent's [Common Session-Level Prerequisites](test_plan.md#common-session-level-prerequisites) and [Common Per-Test Health Checks](test_plan.md#common-per-test-health-checks); see the prerequisite matrix for which gates DOM consumes.

## Attributes

A `dom.json` file is used to define the attributes for the DOM tests for the various types of transceivers the system supports. The category is sharded across all five shard scopes (category, platform, HWSKU, vendor, per-PN) under `attributes/dom/`; see [File Organization](test_plan.md#file-organization) for the shard contract and [Loader Validation](test_plan.md#loader-validation) for how it is enforced.

**Note on Operational vs. Threshold Ranges:** The DOM test framework uses dual-range validation to provide more nuanced testing. Realistic operational ranges represent the expected values during normal, healthy operation in typical data center environments. These ranges are tighter than the absolute EEPROM threshold ranges and help distinguish between normal operation and edge cases that, while within specification, may indicate environmental stress, aging components, or suboptimal conditions. This approach enables early detection of potential issues before they trigger formal alarms, providing better system health monitoring and preventive maintenance capabilities.

**Note on configuring operational ranges (per-PN):** Operational ranges have no universal defaults — they depend on each transceiver's normal-operation envelope. Derive them per part number from the module datasheet (or observed steady-state DOM readings), and keep them inside the module's warning thresholds: `lowwarning < operational_min` and `operational_max < highwarning`. Do not copy a one-size-fits-all range; for example, a module whose Tx/Rx power operates at ~+3 dBm would incorrectly fail a generic `{"min": -8, "max": 2}`.

**Note on unsupported parameters:** If a module does not support a DOM parameter — indicated by an absent sensor field, or a sensor/threshold set pinned to `0.0` (e.g., `laser_temperature` with all-zero `lasertemp*` thresholds) — omit both its `_operational_range` and `_threshold_range` attributes for that PN, so availability and range checks do not run against meaningless data.

The following table summarizes the key attributes used in DOM testing. This table serves as the authoritative reference for all attributes and must be updated whenever new attributes are introduced:

**Legend:** M = Mandatory, O = Optional

| Attribute Name | Type | Default Value | Mandatory | Override Levels | Description |
|----------------|------|---------------|-----------|-----------------|-------------|
| temperature_operational_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Realistic operational temperature range in Celsius during normal operation (typical: room temp to moderate heat) |
| temperature_threshold_range | dict `{"lowalarm": <float>, "lowwarning": <float>, "highwarning": <float>, "highalarm": <float>}` | - | O | transceivers | Absolute threshold temperature range in Celsius (must define all four keys; no implicit defaults) |
| voltage_operational_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Realistic operational voltage range in volts during normal operation (typical: 3.3V ±3%) |
| voltage_threshold_range | dict `{"lowalarm": <float>, "lowwarning": <float>, "highwarning": <float>, "highalarm": <float>}` | - | O | transceivers | Absolute threshold voltage range in volts (provide EEPROM alarm/warn limits; skip to disable voltage threshold validation) |
| laser_temperature_operational_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Realistic operational laser temperature range in Celsius during normal operation |
| laser_temperature_threshold_range | dict `{"lowalarm": <float>, "lowwarning": <float>, "highwarning": <float>, "highalarm": <float>}` | - | O | transceivers | Absolute threshold laser temperature range in Celsius (specify all four; omit to skip laser temperature threshold checks) |
| txLANE_NUMbias_operational_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Realistic operational TX bias current range in mA for lane LANE_NUM during normal operation |
| tx_bias_threshold_range | dict `{"lowalarm": <float>, "lowwarning": <float>, "highwarning": <float>, "highalarm": <float>}` | - | O | transceivers | Absolute threshold TX bias current range in mA (EEPROM limits; skip attribute to disable bias threshold validation) |
| txLANE_NUMpower_operational_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Realistic operational TX power range in dBm for lane LANE_NUM during normal operation |
| tx_power_threshold_range | dict `{"lowalarm": <float>, "lowwarning": <float>, "highwarning": <float>, "highalarm": <float>}` | - | O | transceivers | Absolute threshold TX power range in dBm (define all four for TX power threshold validation) |
| rxLANE_NUMpower_operational_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Realistic operational RX power range in dBm for lane LANE_NUM during normal operation |
| rx_power_threshold_range | dict `{"lowalarm": <float>, "lowwarning": <float>, "highwarning": <float>, "highalarm": <float>}` | - | O | transceivers | Absolute threshold RX power range in dBm (omit attribute to skip RX power threshold validation) |
| max_update_time_sec | integer | 60 | O | platform | Maximum expected time in seconds between DOM data updates for continuous monitoring validation. xcvrd schedules each sweep at `loop_start + dom_update_interval`, so the effective period is `max(dom_update_interval, sweep_duration)` - on platforms where one sweep exceeds the configured interval, this attribute must be raised to the observed period rather than left at the nominal default. Sweep duration scales with the number of physical cages (the DOM loop iterates physical ports and publishes on the primary subport of each breakout group) and with the per-module feature set (VDM/PM reads add per-cage cost), so calibrate it per platform against a measured period. |
| consistency_check_poll_count | integer | 3 | O | transceivers or platform | Number of polling cycles to perform when validating DOM data consistency and variation patterns. When part numbers on the same DUT resolve different values, the test collects the highest configured count once and validates each port against its own count; surplus samples for lower-count ports are ignored. |
| tx_power_consistency_variation_threshold | float | - | O | transceivers or platform | Maximum allowed absolute delta between two consecutive per-lane Tx power samples during DOM data consistency verification (`abs(curr_dBm - prev_dBm)`; threshold effectively in dB) |
| rx_power_consistency_variation_threshold | float | - | O | transceivers or platform | Maximum allowed absolute delta between two consecutive per-lane Rx power samples during DOM data consistency verification (`abs(curr_dBm - prev_dBm)`; threshold effectively in dB) |
| tx_bias_consistency_variation_threshold | float | - | O | transceivers or platform | Maximum allowed per-lane Tx bias variation between two consecutive samples during DOM data consistency verification, expressed as percent change versus the previous sample |
| laser_temperature_consistency_variation_threshold | float | - | O | transceivers or platform | Maximum allowed absolute delta between two consecutive laser temperature samples during DOM data consistency verification, in Celsius |
| temperature_consistency_variation_threshold | float | - | O | transceivers or platform | Maximum allowed absolute delta between two consecutive module temperature samples during DOM data consistency verification, in Celsius |
| voltage_consistency_variation_threshold | float | - | O | transceivers or platform | Maximum allowed absolute delta between two consecutive module voltage samples during DOM data consistency verification, in volts |
| shutdown_tx_bias_threshold | float | 0.0 | O | transceivers | Maximum TX bias current in mA expected when interface is shutdown |
| shutdown_tx_power_threshold | float | -30.0 | O | transceivers | Maximum TX power in dBm expected when interface is shutdown |
| shutdown_rx_power_threshold | float | -30.0 | O | transceivers | Maximum RX power in dBm expected on remote side when interface is shutdown |
| data_max_age_min | integer | 5 | O | platform | Maximum age in minutes for DOM data to be considered fresh (last_update_time validation) |
| dom_info_recover_sec | integer | 300 | O | platform | Extra time (added on top of a disruptive operation's settle timer) for `DomInfoUpdateTask`-owned STATE_DB tables (e.g. `TRANSCEIVER_FIRMWARE_INFO`) to be republished after an xcvrd restart. The task clears these tables on restart and its first republish pass is deferred a full `dom_update_interval` then walks every port. |
| voltage_deviation_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Acceptable post-test deviation from baseline for `voltage` in volts. The difference `post-test value − baseline value` must satisfy `min <= difference <= max`. Omit to skip this post-test check. |
| laser_temperature_deviation_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Acceptable post-test deviation from baseline for `laser_temperature` in Celsius. `min <= (post-test − baseline) <= max`. Omit to skip this post-test check. |
| txLANE_NUMbias_deviation_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Acceptable post-test deviation from baseline for `tx{lane}bias` in mA, validated per lane. `min <= (post-test − baseline) <= max`. Omit to skip this per-lane post-test check. |
| txLANE_NUMpower_deviation_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Acceptable post-test deviation from baseline for `tx{lane}power` in dB, validated per lane. Each reading is in dBm, while their difference `post-test − baseline` is in dB. `min <= difference <= max`. Omit to skip this per-lane post-test check. |
| rxLANE_NUMpower_deviation_range | dict `{"min": <float>, "max": <float>}` | - | O | transceivers | Acceptable post-test deviation from baseline for `rx{lane}power` in dB, validated per lane. Each reading is in dBm, while their difference `post-test − baseline` is in dB. `min <= difference <= max`. Omit to skip this per-lane post-test check. |
| telemetry_profile_poll_interval_sec | integer | 10 | O | transceivers or platform | Polling interval in seconds for the telemetry update profiling test |
| telemetry_profile_duration_min | integer | 10 | O | transceivers or platform | Duration in minutes to run the telemetry update profiling test |

**Post-test deviation rule:** For tests that restore a port to steady-state operation, the test captures a baseline DOM reading before the disruptive operation and a post-test reading after recovery. For each configured `_deviation_range` attribute, compute `difference = post-test value − baseline value` and verify `min <= difference <= max`. The baseline is the first reading recorded at the start of the test (or the average of multiple pre-test readings if the test collects them). The check applies only to attributes that are present in the configuration. Lane-based entries such as TX bias and TX/RX power use the `LANE_NUM` expansion and are validated per lane. The test fails if any enabled field's deviation falls outside its configured range.

**Consistency variation threshold rule:** Consistency variation threshold attributes are optional and enable parameter-specific checks during DOM data consistency verification. They deliberately have **no default values**: the acceptable steady-state variation is module-specific, so a single generic threshold would either fail healthy modules or be too loose to detect anything. Derive them per part number from observed steady-state readings, and omit any parameter the module does not support (see the note on unsupported parameters above). If a threshold attribute is absent from the resolved `DOM_ATTRIBUTES` for a port, skip that parameter's consistency check for that port. Tx bias uses percentage-based variation because the normal bias current magnitude can vary widely across module classes, so a single absolute mA delta does not generalize well. Compute Tx bias percent change as `abs(curr_mA - prev_mA) / abs(prev_mA) * 100` only when both Tx bias samples are numeric and within the normal warning range defined by `tx_bias_threshold_range` (`lowwarning <= tx{lane}bias <= highwarning`). If the warning range cannot be evaluated, either sample is non-numeric, or either sample is outside the normal warning range, skip that lane/sample-pair's Tx bias percentage check and log the skip.

> **Data Path State naming:** `DataPathActivated` is the value published in the STATE_DB `TRANSCEIVER_STATUS` table. The CMIS specification names the same state `DPActivated`; the STATE_DB spelling is authoritative for this test plan.

**Lane domain (Tx bias percentage check):** `tx{lane}bias` is indexed by **media** lane. All lane-expanded consistency checks therefore operate purely in the media lane domain, and no host-lane data is consulted.

**Fully skipped checks:** A configured Tx bias consistency check whose every lane/sample pair is skipped by the gating above is reported as a warning identifying the port, the attribute, and the skip reasons - not as a failure. A configured-but-never-executed check does not by itself fail the test case, but it does indicate reduced coverage for that port.

## Example `dom` Category Shards

The following example demonstrates `temperature_threshold_range` for different transceivers across the sharded `dom` category. Each PN lives in its own file under its vendor directory.

**`attributes/dom/transceivers/vendors/FINISAR/part_numbers/FTLX8571D3BCL-10GSFP/dom.json`:**

```json
{
  "temperature_threshold_range": {"lowalarm": -40.0, "lowwarning": -5.0, "highwarning": 75.0, "highalarm": 85.0}
}
```

**`attributes/dom/transceivers/vendors/MELLANOX/part_numbers/MCP1600-C003-100G/dom.json`:**

```json
{
  "temperature_threshold_range": {"lowalarm": -40.0, "lowwarning": -10.0, "highwarning": 75.0, "highalarm": 85.0}
}
```

**`attributes/dom/transceivers/vendors/MELLANOX/part_numbers/MMA1T00-VS-400G/dom.json`:**

```json
{
  "temperature_threshold_range": {"lowalarm": -30.0, "lowwarning": -10.0, "highwarning": 75.0, "highalarm": 85.0},
  "voltage_deviation_range": {"min": -0.10, "max": 0.10},
  "laser_temperature_deviation_range": {"min": -5.0, "max": 5.0},
  "txLANE_NUMbias_deviation_range": {"min": -10.0, "max": 10.0},
  "txLANE_NUMpower_deviation_range": {"min": -1.0, "max": 1.0},
  "rxLANE_NUMpower_deviation_range": {"min": -2.0, "max": 2.0}
}
```

**`attributes/dom/transceivers/vendors/MARVELL/part_numbers/88X7120-800G/dom.json`:**

```json
{
  "temperature_threshold_range": {"lowalarm": -30.0, "lowwarning": -10.0, "highwarning": 75.0, "highalarm": 80.0}
}
```

## Dynamic Field Mapping Algorithm

The DOM test framework uses an attribute-driven approach to dynamically determine which fields to validate based on the configuration present in `dom.json`. This eliminates the need for hardcoded field lists and provides flexible, maintainable test execution.

### Algorithm Steps

1. **Attribute Discovery**: Scan `dom.json` for all attributes ending with `_operational_range` or `_threshold_range`

2. **Base Field Extraction**: Remove the suffix (`_operational_range` or `_threshold_range`) to get the base field name

3. **Lane Expansion Logic**:
   - If the attribute name contains the `LANE_NUM` placeholder: expand across the module's **active media lanes** — the union of `media_lane_mask` across the breakout group (equivalently, the per-type channel count: SFP 1, QSFP 4, CMIS 8). Use the *module's* lanes, not a subport's `media_lane_count` (which is 1 on breakout): DOM data is published only on the primary subport but covers all module lanes.
   - If no `LANE_NUM` placeholder is present: Expect a single field with the base name

4. **Special Field Mappings**: Apply any platform-specific field name mappings as needed

5. **Field Validation**: Validate presence and values of all dynamically determined fields in STATE_DB

### Example Mappings

| Attribute Name | Base Field | Lane Expansion | Expected STATE_DB Fields |
|----------------|------------|----------------|-------------------------|
| `temperature_operational_range` | `temperature` | No | `temperature` |
| `txLANE_NUMbias_operational_range` | `txLANE_NUMbias` | Yes | `tx1bias`..`txNbias` for the module's N active media lanes (e.g. 8 for CMIS) |
| `rxLANE_NUMpower_operational_range` | `rxLANE_NUMpower` | Yes | `rx1power`..`rxNpower` for the module's N active media lanes |
| `voltage_threshold_range` | `voltage` | No | `vcchighalarm`, `vcclowalarm`, `vcchighwarning`, `vcclowwarning` |
| `tx_power_threshold_range` | `tx_power` | No | `txpowerhighalarm`, `txpowerlowalarm`, `txpowerhighwarning`, `txpowerlowwarning` |

**Lane value rule:** active media lanes must report a numeric value; unused lanes (no configured subport, or a single-lane module's padded lanes) may be `N/A`/`-inf` and are excluded from the expected set.

This algorithm ensures that test validation is automatically aligned with the configured attributes, providing comprehensive coverage while maintaining flexibility for different transceiver types and platform configurations.

## CLI Commands Reference

For detailed CLI commands used in the test cases below, please refer to the [CLI Commands section](test_plan.md#cli-commands) in the Transceiver Onboarding Test Infrastructure and Framework. This section provides comprehensive examples of all relevant commands

## Test Cases

**Assumptions for the Below Tests:**

- All the below tests will be executed for all the transceivers connected to the DUT (the port list is derived from the `port_attributes_dict`) unless specified otherwise.

### Common Test Setup and Teardown

Inherits the [Common Session-Level Prerequisites](test_plan.md#common-session-level-prerequisites) and [Common Per-Test Health Checks](test_plan.md#common-per-test-health-checks) from the parent framework. DOM tests add the following category-specific checks:

#### Session-Level Setup (once per test run)

1. **DOM polling state**: Confirm DOM polling is enabled for all ports under test. This is a one-time check at the start of the run; individual tests that disable polling (Advanced TC 2) are responsible for restoring it as part of their own teardown. If no DOM-capable primary ports are selected, skip the DOM suite because there is nothing to validate. If DOM polling is disabled, or a selected DOM port is missing or malformed in the CONFIG_DB `PORT` table, fail the suite because that indicates a misconfiguration or DUT regression on a DOM-capable port.

#### Per-Test Setup (before each test case)

1. **Interface liveness**: Verify all ports under test are operationally up with no recent link flaps. Checked per test because Advanced tests are disruptive and may affect link state.
2. **Data freshness**: Query `TRANSCEIVER_DOM_SENSOR` in STATE_DB and verify `last_update_time` is within `data_max_age_min` minutes of current time.

#### Per-Test Teardown (after each test case)

1. **Data freshness**: Re-verify `last_update_time` in `TRANSCEIVER_DOM_SENSOR` is within `data_max_age_min` minutes of current time for all ports under test.

### Basic DOM Functionality Tests

| TC No. | Test | Steps | Expected Results |
|------|------|------|------------------|
| 1 | DOM data availability verification | 1. Access DOM data from `TRANSCEIVER_DOM_SENSOR` table in STATE_DB for each port.<br>2. Verify `last_update_time` is within `data_max_age_min` minutes of current time to ensure data freshness.<br>3. Dynamically determine expected DOM fields based on attributes present in `dom.json` using the [Dynamic Field Mapping Algorithm](#dynamic-field-mapping-algorithm).<br>4. Validate presence of all dynamically determined expected fields in STATE_DB.<br>5. Skip validation for fields whose corresponding attributes are absent from `dom.json`. | All DOM fields corresponding to configured attributes are present and accessible from STATE_DB. DOM data is successfully retrieved without errors for all attribute-driven fields. Lane-specific fields are automatically expanded for all available lanes (1 to N) based on the `LANE_NUM` placeholder. Field expectations are dynamically derived using the mapping algorithm. Data freshness is confirmed with recent `last_update_time` timestamp. |
| 2 | DOM sensor operational range validation | 1. Retrieve DOM sensor data from STATE_DB.<br>2. Verify `last_update_time` is within `data_max_age_min` minutes of current time to ensure data freshness.<br>3. For each attribute ending with `_operational_range` present in `dom.json`, validate the corresponding field(s) in STATE_DB using the [Dynamic Field Mapping Algorithm](#dynamic-field-mapping-algorithm).<br>4. Check that sensor values fall within the configured operational range.<br>5. Fail the test case if any values fall outside their respective operational ranges.<br>6. Log detailed information about any out-of-range values including actual vs expected ranges.<br>7. Only validate fields derived from attributes present in `dom.json`. | All DOM sensor values fall within their respective operational ranges during normal operation (only for parameters with configured operational range attributes). Test case fails if any sensor values fall outside their configured operational ranges. Data freshness is confirmed before validation. Lane-specific validation automatically performed for all available lanes using the `LANE_NUM` placeholder expansion. Parameter validation is dynamically determined from attribute table. Detailed logging provided for any out-of-range conditions. |
| 3 | DOM threshold validation | 1. Retrieve threshold data from `TRANSCEIVER_DOM_THRESHOLD` table in STATE_DB.<br>2. Dynamically determine expected threshold fields based on attributes ending with `_threshold_range` present in `dom.json` using the [Dynamic Field Mapping Algorithm](#dynamic-field-mapping-algorithm).<br>3. For each determined threshold field, validate threshold data completeness by checking for corresponding alarm and warning thresholds (highalarm, lowalarm, highwarning, lowwarning).<br>4. Compare configured threshold ranges via attributes with thresholds values from DB and validate logical hierarchy (lowalarm < lowwarning < highwarning < highalarm).<br>5. For parameters that have both operational and threshold range attributes, validate that operational ranges fall within warning thresholds (lowwarning < operational_min and operational_max < highwarning).<br>6. Only validate threshold fields derived from attributes present in `dom.json`. | All threshold values are present and follow logical hierarchy. EEPROM thresholds align with configured threshold ranges when present. Operational ranges are properly positioned within warning threshold boundaries to ensure appropriate alarm behavior. Threshold data integrity is maintained in STATE_DB. Threshold validation is performed at transceiver level (no lane-specific expansion). Threshold validation is dynamically determined from attribute table. |
| 4 | DOM data consistency verification | 1. Read DOM data `consistency_check_poll_count` times, waiting `max_update_time_sec` plus a small fixed margin between readings. The margin is required because sampling at exactly the maximum expected update interval leaves no room for `last_update_time` to advance.<br>2. Check that the `last_update_time` field advances on each polling cycle.<br>3. Validate that sensor readings show expected behavior using configured consistency variation thresholds: `tx_power_consistency_variation_threshold`, `rx_power_consistency_variation_threshold`, `tx_bias_consistency_variation_threshold`, `laser_temperature_consistency_variation_threshold`, `temperature_consistency_variation_threshold`, and `voltage_consistency_variation_threshold`. Skip a parameter's consistency check when its corresponding threshold attribute is absent from `dom.json`. For Tx/Rx power and Tx bias, apply the variation checks per lane on the expanded `tx{lane}power`, `rx{lane}power`, and `tx{lane}bias` fields. For Tx bias, apply percentage-based variation against the previous sample only when both Tx bias samples are numeric and within the normal warning range defined by `tx_bias_threshold_range`; otherwise skip that lane/sample-pair check and log the skip. For Tx/Rx power, laser temperature, module temperature, and voltage, apply absolute delta thresholds using their native units. | DOM data shows consistent and reasonable variations between polling intervals over `consistency_check_poll_count` polling cycles. The `last_update_time` field advances on every polling cycle. No erratic sample-to-sample variation is observed during the monitoring period; values outside the module's physical or operational envelope are covered by the operational range and threshold test cases rather than by this one. Variation checks are driven by the configured consistency variation threshold attributes, and a configured check whose sample pairs are all skipped is reported as a warning rather than a failure. |

### Advanced DOM Testing

> **Note:** Each test case's steps include the TC-specific baselines it needs (e.g., remote-side DOM values, link flap counts). Failure-path recovery (restoring shutdown interfaces, re-enabling DOM polling) is handled by the session-level [Cleanup](#cleanup-and-post-test-verification).

Advanced TC 1 resolves all local/remote operation contexts first and groups them into peer-safe batches. Logical ports that share a physical module are toggled together, while same-DUT local endpoints whose remote observation endpoint would be toggled by another context are placed in different batches. Each batch uses one bulk shutdown/startup and waits once per participating DUT for all primary-port DOM timestamps to advance; validation and failure reporting remain per local port. Cross-DUT remote plans, lane masks, thresholds, and breakout-primary mappings are always sourced from the remote DUT's own resolved attributes.

> **Advanced TC 1 applicability:** The local and resolved remote modules must both be CMIS because
> `tx{lane}los_hostlane` and the RX power alarm/warning lifecycle fields are CMIS-only. Non-CMIS
> contexts are skipped with a reason. The optional `rxLANE_NUMpower_operational_range` is checked
> before any interface disruption; a context that does not configure it is also skipped with a
> reason. Remote validation is limited to the media lanes mapped to the resolved remote logical
> subport, rather than every lane in its physical breakout module.

> For each shutdown/startup phase, the test records time separately on every participating DUT
> after the interface operation completes and accepts only DOM samples whose `last_update_time` is
> strictly later than that per-DUT timestamp. Times captured before the command remain the lower
> bound for flag set/clear metadata and APPL_DB `last_down_time` correlation.

| TC No. | Test | Steps | Expected Results |
|------|------|------|------------------|
| 1 | DOM data during interface state changes | 1. Record baseline DOM values with interface in operational state and verify `last_update_time` is within `data_max_age_min` minutes of current time.<br>2. Identify the remote side port using the shared [Remote-Side Port Resolution](test_plan.md#remote-side-port-resolution) for end-to-end validation.<br>3. Record remote side baseline DOM values including RX power for only the media lane(s) mapped to the resolved remote logical subport and alarm/warning flag states.<br>4. Issue `config interface shutdown <port>` and wait for shutdown completion.<br>5. Validate local DOM data changes for shutdown state:<br>   a. From `TRANSCEIVER_DOM_SENSOR` table:<br>      i. For each available media lane: `tx{lane}bias` should be at or below `shutdown_tx_bias_threshold`<br>      ii. For each available media lane: `tx{lane}power` should be at or below `shutdown_tx_power_threshold`<br>      iii. `temperature` and `voltage` should remain within normal ranges<br>   b. From `TRANSCEIVER_STATUS_FLAG` table:<br>      i. For each available host lane: verify `tx{lane}los_hostlane` flag is set (indicating host lane loss of signal)<br>   c. From corresponding flag metadata tables for `tx{lane}los_hostlane`:<br>      i. For each available host lane: verify flag change count increments<br>      ii. For each available host lane: verify last set time is updated to reflect shutdown event timing<br>      iii. For each available host lane: verify last clear time remains unchanged from baseline<br>   d. From `PORT_TABLE` of APPL_DB: verify `last_down_time` changes and correlates with the shutdown operation window for every toggled logical subport<br>6. Validate remote side DOM reflects link down condition:<br>   a. From `TRANSCEIVER_DOM_SENSOR` table: for each media lane mapped to the resolved remote logical subport verify `rx{lane}power` is at or below `shutdown_rx_power_threshold`<br>   b. From `TRANSCEIVER_DOM_FLAG` table: verify `rxLANE_NUMpowerLAlarm` and `rxLANE_NUMpowerLWarn` flags are set<br>   c. From corresponding flag metadata tables:<br>      i. Verify flag change count increments for low alarm and warning flags<br>      ii. Verify last set time is updated to reflect link down event timing<br>7. Issue `config interface startup <port>` and wait for startup completion.<br>8. Validate local DOM data returns to operational ranges:<br>   a. From `TRANSCEIVER_DOM_SENSOR` table: verify all sensor values return to operational ranges and `last_update_time` is fresh<br>   b. If any of `voltage_deviation_range`, `laser_temperature_deviation_range`, `txLANE_NUMbias_deviation_range`, or `txLANE_NUMpower_deviation_range` are defined, compute the deviation of each post-startup DOM value from the baseline recorded in step 1 and verify `min <= deviation <= max`<br>   c. From `TRANSCEIVER_STATUS_FLAG` table: for each available host lane verify `tx{lane}los_hostlane` flag is cleared<br>   d. From corresponding flag metadata tables:<br>      i. For each available host lane: verify flag change count increments for `tx{lane}los_hostlane`<br>      ii. For each available host lane: verify last clear time is updated to reflect startup event<br>9. Validate remote side DOM reflects link up condition:<br>   a. From `TRANSCEIVER_DOM_SENSOR` table: verify RX power returns to operational range on the media lane(s) mapped to the resolved remote logical subport<br>   b. If `rxLANE_NUMpower_deviation_range` is defined, compute the deviation of remote-side post-startup RX power from the baseline recorded in step 3 and verify `min <= deviation <= max`<br>   c. From `TRANSCEIVER_DOM_FLAG` table: verify `rxLANE_NUMpowerLAlarm` and `rxLANE_NUMpowerLWarn` flags are cleared<br>   d. From corresponding flag metadata tables:<br>      i. Verify flag change count increments for low alarm and warning flags<br>      ii. Verify last clear time is updated to reflect link up event<br> | DOM values accurately reflect interface operational state on both local and remote sides with proper timing correlation. Shutdown state shows expected TX parameter changes locally (including `tx{lane}los_hostlane` flag set with proper change count and timing) while remote side shows corresponding RX power drop to or below `shutdown_rx_power_threshold` with appropriate flag management. Startup properly restores all DOM parameters to operational ranges on both sides with flag clearing (local `tx{lane}los_hostlane` cleared with updated change count and clear time). When any deviation range attribute is configured, the deviation of post-test values from their baselines stays within the configured min/max range for all enabled DOM fields. Each post-transition sensor timestamp is strictly later than the per-host timestamp captured after the operation completed. End-to-end link health is validated through comprehensive DOM correlation including flag lifecycle management with complete change tracking. Complete bidirectional validation ensures robust link health monitoring. |
| 2 | DOM polling and data freshness validation | 1. Verify DOM polling is currently enabled.<br>2. Record baseline interface operational state, link flap count, and DOM sensor values for all fields with a configured `_deviation_range` attribute.<br>3. Disable DOM polling: `config interface transceiver dom <port> disable`.<br>4. Record `last_update_time` from `TRANSCEIVER_DOM_SENSOR` table immediately after disabling to establish baseline.<br>5. Wait for 2x `max_update_time_sec`.<br>6. Record `last_update_time` from `TRANSCEIVER_DOM_SENSOR` table after the wait period.<br>7. Verify interface remains operationally up and link flap count unchanged.<br>8. Verify that `last_update_time` has not been updated during disabled period (matches baseline value from step 4).<br>9. Validate that DOM sensor values remain static (no new readings) during disabled period.<br>10. Enable DOM polling: `config interface transceiver dom <port> enable`.<br>11. Verify interface remains operationally up and link flap count unchanged during enable operation.<br>12. Wait for `max_update_time_sec` and verify `last_update_time` is updated and within `data_max_age_min` minutes of current time.<br>13. Validate that all DOM sensor values are refreshed and within expected operational ranges.<br>14. If any deviation range attributes are defined, compute the deviation of each refreshed DOM sensor value from the baseline recorded in step 2 and verify `min <= deviation <= max`.<br>15. Perform consistency check by reading DOM data `consistency_check_poll_count` times to ensure stable polling operation.<br>16. Verify continuous data freshness by monitoring `last_update_time` updates over multiple polling cycles.<br>17. Confirm link flap count remains unchanged from baseline throughout the entire DOM polling control test sequence. | DOM polling control works correctly with precise enable/disable functionality without causing interface instability. Disabled polling completely prevents data updates while maintaining data integrity and link stability. Enabled polling resumes data collection within expected intervals with immediate data refresh and no link disruption. Data freshness is properly maintained through the `last_update_time` field with consistent update patterns. All sensor values return to expected ranges after re-enabling with stable polling behavior. When any deviation range attribute is configured, the deviation of post-test values from their baselines remains within the configured min/max range for all enabled DOM fields. Interface remains operationally stable throughout the test with link flap count remaining constant, confirming no flaps occurred during DOM polling state transitions. |
| 3 | Telemetry update interval profiling | 1. Verify DOM polling is enabled and port is operationally up.<br>2. Record initial `last_update_time` from `TRANSCEIVER_DOM_SENSOR` table.<br>3. Poll `last_update_time` every `telemetry_profile_poll_interval_sec` seconds for `telemetry_profile_duration_min` minutes.<br>4. On each poll, record the current `last_update_time` value and calculate the delta from the previous distinct `last_update_time` (skip consecutive polls where the timestamp has not changed).<br>5. After the profiling period, compute statistics from the collected update interval deltas: minimum, maximum, mean and median.<br>6. Verify every observed `last_update_time` remained within `data_max_age_min`.<br>7. Log the full statistics profile and per-port summary for cross-release comparison. | All `last_update_time` values remain within `data_max_age_min` throughout the profiling window. The logged statistics (min, max, mean, median) provide a quantitative baseline for detecting polling regressions between image releases. No update gaps exceed `data_max_age_min`. |

### Scenario Coverage Test Cases

These validate that DOM data recovers correctly across disruptive operations, following the shared
[Scenario Coverage Test-Case Template](scenario_test_template.md). The reusable verifier
`verify_dom_recovered(duthost, ports=None, baseline=None)` — for every port under test — confirms DOM
data is present in `TRANSCEIVER_DOM_SENSOR`, that `last_update_time` is fresh (within
`data_max_age_min`), that all configured sensor fields are within their operational ranges (per the
[Dynamic Field Mapping Algorithm](#dynamic-field-mapping-algorithm)), and — where `*_deviation_range`
attributes are configured — that each field's deviation from the pre-operation baseline
(`capture_dom_baseline(duthost)`) is within range.

DOM is **link-dependent**, so each recovery scenario runs the
[Standard Port Recovery and Verification Procedure](system_test_plan.md#standard-port-recovery-and-verification-procedure)
(link up) before verifying. Shut/no-shut is already covered by
[Advanced TC 1 (DOM data during interface state changes)](#advanced-dom-testing). Settle timers reuse
the System plan's `*_settle_sec`/`port_*_wait_sec` attributes.

> **STATE_DB reflects an operation only after the next periodic DOM poll.** `DomInfoUpdateTask`
> refreshes `TRANSCEIVER_DOM_SENSOR`/`TRANSCEIVER_STATUS` on its polling cycle, which can lag the
> operation by several minutes. Two consequences for every scenario
> below: (a) recovery poll timeouts must comfortably exceed the DOM poll interval; and (b) freshness
> must be checked as `last_update_time` advancing **past the operation timestamp** — a stale
> pre-operation reading can still fall within `data_max_age_min` and must not be
> accepted as recovered.

> **Flag-metadata tables reset on `xcvrd` restart / reboot / module re-seat.** The
> `*_FLAG_CHANGE_COUNT`, `*_FLAG_SET_TIME`, and `*_FLAG_CLEAR_TIME` tables (DOM, VDM, and
> `TRANSCEIVER_STATUS_FLAG_*`) are deleted by `xcvrd` on stop and recreated from the *current* flag
> status on restart (counts reset to `0`, times to `never`) — likewise across cold/warm/fast reboot
> and transceiver removal/insertion. Therefore `verify_dom_recovered` intentionally does **not**
> assert these metadata values persist across a scenario (S1–S7); asserting persistence would be a
> guaranteed false failure. Their increment/set/clear lifecycle is instead exercised by
> [Advanced TC 1](#advanced-dom-testing) (shut/no-shut), where no such table reset occurs.

**Applicability:**

| Scenario | Applicable? | Scenario TC | Notes |
|----------|:-----------:|:-----------:|-------|
| Shut / no-shut | ✅ | Advanced TC 1 | existing — DOM data during interface state changes |
| Cold reboot | ✅ | S1 | |
| Warm reboot | ✅ | S2 | gate on `warm_reboot_supported` |
| Fast reboot | ✅ | S3 | gate on `fast_reboot_supported` |
| Config reload | ✅ | S4 | |
| Daemon/docker restart | ✅ | S5 | xcvrd / pmon / swss / syncd |
| sfputil reset | ✅ | S6 | bulk shut (all subports) → `sfputil reset` (one per module) → startup |
| LPM toggle | ✅ | S7 | `perform_lpm_toggle(duthost, <port>, low_power=True)` (no shut) → `module_state`=ModuleLowPwr / `DP{lane}State`=DataPathDeactivated, oper-down, Tx power/bias drop (laser off); restored via `perform_lpm_toggle(duthost, <port>, low_power=False)` |

| TC No. | Test | Steps | Expected Results |
|--------|------|-------|------------------|
| S1 | DOM recovery after cold reboot | 1. **Pre-check**: capture the baseline via `capture_dom_baseline(duthost)` with all ports up, then confirm a clean state with `verify_dom_recovered(duthost)`.<br>2. **Operate**: `perform_cold_reboot(duthost)` (shared helper — not inlined).<br>3. **Recover**: poll (via `wait_until`) up to `cold_reboot_settle_sec` for the DUT to return, then run the [Standard Port Recovery and Verification Procedure](system_test_plan.md#standard-port-recovery-and-verification-procedure) (DOM needs the link up).<br>4. **Verify**: `verify_dom_recovered(duthost, baseline=baseline)` — DOM data present and fresh, all configured fields within operational range, and (where configured) deviation from baseline within `*_deviation_range`. Aggregate failures and report at the end. | After cold reboot DOM data is re-published and fresh, all configured sensors are within operational range, and any configured deviation-from-baseline checks pass. |
| S2 | DOM recovery after warm reboot | Same as S1 using `perform_warm_reboot(duthost)` and `warm_reboot_settle_sec`. Skip if `warm_reboot_supported` is false. | Same expectations as S1, following a warm reboot. |
| S3 | DOM recovery after fast reboot | Same as S1 using `perform_fast_reboot(duthost)` and `fast_reboot_settle_sec`. Skip if `fast_reboot_supported` is false. | Same expectations as S1, following a fast reboot. |
| S4 | DOM recovery after config reload | Same as S1 using `perform_config_reload(duthost)` and `config_reload_settle_sec`. | Same expectations as S1, following a config reload. |
| S5 | DOM recovery after daemon/docker restart | Same as S1, iterating the shared `perform_daemon_restart(duthost, <daemon>, <settle_sec>)` over xcvrd / pmon / swss / syncd with the matching `*_restart_settle_sec`. | DOM data remains fresh and within operational range after each restart; deviation-from-baseline checks pass. |
| S6 | DOM recovery after sfputil reset | Same as S1, but **Operate** = `perform_sfputil_reset(duthost, reset_ports, toggle_ports, shutdown_wait_sec, startup_wait_sec)` (runs `config interface shutdown` on every `toggle_ports` entry → `sfputil reset` on each `reset_ports` entry → `config interface startup` on `toggle_ports`, since a bare reset leaves the port oper-down on some modules; `reset_ports` is one port per physical module, `toggle_ports` every subport of those modules), and **Recover** polls for **oper up** (the shut→startup wrap uses `port_shutdown_wait_sec`/`port_startup_wait_sec`, plus `transceiver_reset_i2c_recover_sec` for I2C recovery after the reset), then allows for the DOM poll lag (per the note above) before asserting DOM freshness. The reset-induced transient `ModuleLowPwr`/`DPDeactivated` state is validated by [System TC 1 (Transceiver reset validation)](system_test_plan.md#transceiver-event-handling-test-cases), not re-checked here. | After the reset the port returns to oper up and DOM data recovers fresh/in-range; deviation-from-baseline checks pass. |
| S7 | DOM behavior in low-power mode | Real low power is induced via **`perform_lpm_toggle(duthost, <port>, low_power=True)`** (shared helper wrapping `sfputil lpmode on <port>` — not inlined). <br>1. **Baseline**: `capture_dom_baseline(duthost)` with the port up (confirm `module_state`=`ModuleReady`, link up).<br>2. **Enter low power**: `perform_lpm_toggle(duthost, <port>, low_power=True)`; confirm `sfputil show lpmode -p <port>` = `On`.<br>3. **Verify low power** (poll until the periodic DOM poll reflects the change — STATE_DB lags the operation by the poll interval): from `TRANSCEIVER_STATUS` confirm `module_state` = `ModuleLowPwr` and every `DP{lane}State` = `DataPathDeactivated` (authoritative CMIS low-power/datapath signal), with the port oper-down while `admin_status` stays `up`; from `TRANSCEIVER_DOM_SENSOR` confirm per-lane `tx{lane}power`/`tx{lane}bias` drop to/below `shutdown_tx_power_threshold`/`shutdown_tx_bias_threshold` (laser off) while `temperature`/`voltage` stay readable. DOM polling continues in low power, so `last_update_time` keeps advancing. <br>4. **Exit + recover**: `perform_lpm_toggle(duthost, <port>, low_power=False)` (wraps `sfputil lpmode off <port>`; the module returns to `ModuleReady`/`DataPathActivated` and the link comes back up on its own — no `startup` needed); poll for oper up and run the Standard Port Recovery and Verification Procedure (allow for the same poll lag before asserting recovery).<br>5. **Verify recovery**: `verify_dom_recovered(duthost, baseline=baseline)`. **Mandatory teardown:** ensure `perform_lpm_toggle(duthost, <port>, low_power=False)` runs even on failure — the low-power request **latches** and would otherwise leave the port oper-down for all later tests. | Verify: `lpmode on` (admin-up, no shut) drives `module_state`=`ModuleLowPwr`, every `DP{lane}State`=`DataPathDeactivated`, oper-down with `admin_status` still `up`, `tx{lane}power`≈-40 dBm and `tx{lane}bias`≈0 (at/below the shutdown thresholds), temperature drops while voltage stays readable, and `last_update_time` keeps advancing; `lpmode off` restores DOM fresh/in-range with the link back up, and deviation-from-baseline checks pass. |

## Cleanup and Post-Test Verification

The following steps are performed once after **all test cases** in this plan have completed. The [Common Per-Test Health Checks](test_plan.md#common-per-test-health-checks) already cover ongoing health monitoring throughout the run.

### State Restoration

1. **Interface state**: Confirm all ports under test are operationally up. If any port remains in a shutdown state (e.g., due to test failure in Advanced TC 1), issue `config interface startup <port>`.
2. **DOM polling**: Confirm DOM polling is re-enabled for all ports. If any port has DOM polling disabled (e.g., due to test failure in Advanced TC 2), issue `config interface transceiver dom <port> enable`.
3. **Restoration verification**: Verify `last_update_time` in `TRANSCEIVER_DOM_SENSOR` is within `data_max_age_min` minutes of current time for all ports (confirms polling resumed), and LLDP neighbors are discovered (if LLDP is enabled) to confirm end-to-end connectivity.

### Post-Test Report Generation

1. **Test Summary**: Generate comprehensive test results including pass/fail status for each test case and DOM parameter.
2. **Sensor Analysis**: Document any sensor values that approached range limits or showed unusual behavior during the test run.
3. **Range Validation**: Summary of all DOM parameters with their actual vs. expected operational and threshold ranges.
4. **Telemetry Profile**: If Advanced TC 3 was executed, include the logged update interval statistics (min, max, mean, median) as a quantitative baseline for cross-release comparison.
