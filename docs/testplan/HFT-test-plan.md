# Test Plan for High Frequency Telemetry

- [Overview](#overview)
  - [Scope](#scope)
  - [Testbed](#testbed)
  - [Supported Counters](#supported-counters)
- [Setup Configuration](#setup-configuration)
  - [Prerequisites](#prerequisites)
  - [Platform Support](#platform-support)
- [Test Cases](#test-cases)
  - [Basic Functionality Tests](#basic-functionality-tests)
    - [Test HFT Full Queue Counters](#test-case-test-hft-full-queue-counters)
    - [Test HFT Full Counters](#test-case-test-hft-full-counters)
    - [Test HFT Full Ingress Priority Group Counters](#test-case-test-hft-full-ingress-priority-group-counters)
    - [Test HFT Full Buffer Pool Counters](#test-case-test-hft-full-buffer-pool-counters)
    - [Test HFT Full Port Counters](#test-case-test-hft-full-port-counters)
  - [State Transition Tests](#state-transition-tests)
    - [Test HFT Disabled Stream](#test-case-test-hft-disabled-stream)
    - [Test HFT Config Deletion Stream](#test-case-test-hft-config-deletion-stream)
    - [Test HFT Poll Interval Validation](#test-case-test-hft-poll-interval-validation)
    - [Test HFT Port Shutdown Stream](#test-case-test-hft-port-shutdown-stream)
  - [End-to-End Tests](#end-to-end-tests)
    - [Test HFT End-to-End InfluxDB](#test-case-test-hft-end-to-end-influxdb)
  - [ClickHouse Export Tests](#clickhouse-export-tests)
- [Open/Action Items](#openaction-items)

---

## Overview

This test plan outlines the approach for validating the [High Frequency Telemetry (HFT)](https://github.com/sonic-net/SONiC/blob/master/doc/high-frequency-telemetry/high-frequency-telemetry-hld.md) feature in SONiC.

HFT enables microsecond-level polling and streaming of network statistics (port counters, queue counters, ingress priority group counters, buffer pool counters) via the `countersyncd` daemon running inside the `hft` container. The tests verify that the system can accurately collect and report real-time telemetry data, respond correctly to dynamic configuration changes, and handle port state transitions gracefully.

### Scope

The test suite covers:
- **Counter data collection**: Verifying that HFT correctly polls and reports PORT, QUEUE, INGRESS_PRIORITY_GROUP, and BUFFER_POOL counters.
- **Platform-aware counter support**: Ensuring tests cover the full supported counter set per platform using the `counter_profiles` module.
- **Stream state management**: Testing dynamic enable/disable of HFT streams and verifying InfluxDB write watermarks stop and resume.
- **Configuration lifecycle**: Validating create → delete → recreate of HFT profiles/groups while `countersyncd` runs continuously.
- **Poll interval accuracy**: Verifying the measured message rate matches expected rate based on configured poll interval.
- **Port state interaction**: Confirming counter behavior (increasing vs. stable) when monitored ports are shut down/started up under traffic.
- **Export to ClickHouse**: Verifying that `countersyncd` stores every sample in ClickHouse, with both ways to deploy its container, and also after new settings, restarts and failures.
- **Test infrastructure**: Validation of fixtures (`ensure_swss_ready`, `hft_influxdb`) and utility functions for HFT config management.

### Testbed

The test will run on the following testbeds:
- `any` topology (marked with `pytest.mark.topology('any')`)

Supported testbed topologies verified on:
- t0-isolated-d32u32s2
- t1-isolated-d56u2

### Supported Counters

HFT Phase 1 supports key AI data center statistics across four object types:

| Object Type | Counters |
|---|---|
| **PORT** | `SAI_PORT_STAT_IF_IN_OCTETS`, `SAI_PORT_STAT_IF_IN_UCAST_PKTS`, `SAI_PORT_STAT_IF_IN_DISCARDS`, `SAI_PORT_STAT_IF_IN_ERRORS`, `SAI_PORT_STAT_IN_CURR_OCCUPANCY_BYTES`, `SAI_PORT_STAT_IF_OUT_OCTETS`, `SAI_PORT_STAT_IF_OUT_DISCARDS`, `SAI_PORT_STAT_IF_OUT_ERRORS`, `SAI_PORT_STAT_IF_OUT_UCAST_PKTS`, `SAI_PORT_STAT_OUT_CURR_OCCUPANCY_BYTES`, `SAI_PORT_STAT_TRIM_PACKETS` |
| **QUEUE** | `SAI_QUEUE_STAT_PACKETS`, `SAI_QUEUE_STAT_BYTES`, `SAI_QUEUE_STAT_DROPPED_PACKETS`, `SAI_QUEUE_STAT_CURR_OCCUPANCY_BYTES`, `SAI_QUEUE_STAT_WATERMARK_BYTES`, `SAI_QUEUE_STAT_WRED_ECN_MARKED_PACKETS`, `SAI_QUEUE_STAT_TRIM_PACKETS` |
| **BUFFER_POOL** | `SAI_BUFFER_POOL_STAT_DROPPED_PACKETS`, `SAI_BUFFER_POOL_STAT_CURR_OCCUPANCY_BYTES`, `SAI_BUFFER_POOL_STAT_WATERMARK_BYTES`, `SAI_BUFFER_POOL_STAT_XOFF_ROOM_WATERMARK_BYTES` |
| **INGRESS_PRIORITY_GROUP** | `SAI_INGRESS_PRIORITY_GROUP_STAT_PACKETS`, `SAI_INGRESS_PRIORITY_GROUP_STAT_BYTES`, `SAI_INGRESS_PRIORITY_GROUP_STAT_CURR_OCCUPANCY_BYTES`, `SAI_INGRESS_PRIORITY_GROUP_STAT_WATERMARK_BYTES`, `SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_CURR_OCCUPANCY_BYTES`, `SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES`, `SAI_INGRESS_PRIORITY_GROUP_STAT_DROPPED_PACKETS` |

> **Note**: Not all counters are supported on all platforms. The `counter_profiles.py` module defines the full supported counter set for each platform. Tests skip when no counters are available.
>
> `SAI_PORT_STAT_TRIM_PACKETS` and `SAI_QUEUE_STAT_TRIM_PACKETS` have limited platform availability and are not currently enabled in `counter_profiles.py` for any tested platform.

---

## Setup Configuration

### Prerequisites
- DUT must have the `swss` container running and stable (uptime ≥ 10 seconds).
- The DUT must provide the locally managed standalone `hft` feature on a single ASIC.
- Reserve the DUT and PTF host exclusively for HFT; all `influxdb3 serve` processes on that PTF host
  are disposable. Setup starts a healthy PTF InfluxDB server
  and saves the original settings before clearing DUT profiles, groups and `docker-hft:latest` containers.
  It stops `hft.service` and runs `docker-hft:latest` directly with `--enable-otel` and
  `--otel-endpoint=http://localhost:4317` as Docker `Cmd` arguments. Teardown removes the test
  container; an initially enabled feature gets a fresh stock container. The image and `hft.env` are kept.
  Tests keep `countersyncd` running except for one explicit restart after the exhaustive
  Queue case, once that case's configuration and STATE_DB session are gone.
- The DUT must provide the `otel` container image.
- InfluxDB 3 Core (`influxdb3`) must be installed on the PTF host.
- HFT CLI commands (`config hft add/del/enable/disable`) must be available on the DUT.
- CONFIG_DB (database 4) must be accessible for HFT table management.
- COUNTERS_DB (database 2) must be accessible for queue/buffer object discovery.
- For port shutdown tests: PTF adapter must be available for traffic injection.

After an interruption, rerun on the same reserved DUT/PTF pair. Before checking case capabilities,
the module looks for `/var/lib/sonic-mgmt-hft-otel.json` and finishes any outstanding cleanup.
If only sink startup was reached, recovery stops the sink and leaves DUT services alone. Once DUT
setup has started, recovery stops the test exporter and sink, clears the HFT profiles and waits for
the operational sessions to disappear before restoring OTEL and starting stock HFT. A failure retains
the backup for retry. Other CONFIG_DB tables and non-InfluxDB listeners are left alone.

### Platform Support

HFT tests are conditionally skipped via `tests_mark_conditions.yaml` on unsupported platforms:

| Platform | Status |
|---|---|
| `x86_64-nvidia_sn5600-r0` | Supported |
| `x86_64-nvidia_sn5640-r0` | Supported (partial counter support) |
| `x86_64-arista_7060x6_64pe_b` | Supported (limited) |
| All other platforms | Skipped |

The [ClickHouse export tests](#clickhouse-export-tests) also run on virtual switches, where a generator sends the samples.

Per-platform supported counters are defined in `tests/high_frequency_telemetry/counter_profiles.py`. Spectrum-4 platforms cover six port counters, five queue counters, four ingress priority group counters, and two buffer pool counters. Spectrum-6 additionally covers the queue `DROPPED_PACKETS` counter. Tests skip if no counters are available for the platform and object type.

---

## Test Cases

Each HFT test module starts one test-owned in-memory InfluxDB process. Every
case creates a uniquely named database, proves it is empty, installs an OTEL
configuration targeting it, restarts the systemd-managed OTEL service, proves
the database is still empty after startup, and hard-deletes the database during
teardown. Unique databases detect delayed
high-fanout exporter data from leaking across hardware sessions without paying
the process startup cost for every case. The fixture stops only the InfluxDB PID
it owns at module teardown. Multi-phase cases retain data between phases and
isolate phases with database watermarks. Standard DUT memory-utilization
monitoring remains enabled for all HFT cases.

Each case declares its counter, object, and port prerequisites with the
`hft_requirements` marker. Before that case can request HFT infrastructure, the
`skip_unsupported_hft_test` fixture checks those prerequisites and returns the
validated objects and counters. On a clean testbed, a capability skip does not change the DUT,
start InfluxDB, or initialize the PTF dataplane adapter. On an interrupted testbed, module recovery
runs before a case-specific skip. Services started by a supported case remain available until module teardown.

For counter coverage tests, the expected set is generated independently from
the configured object and counter lists. Validation requires every expected
`(SAI object type, SAI stat, object name)` series, exact SAI tags, nonnegative
values, and enough samples at a shared cutoff equal to the earliest latest
timestamp across all expected series. The wait condition uses that same cutoff
as final validation, so staggered series cannot be truncated below the sample
minimum. Full Queue requires at least 100 samples for every series and enforces
average source interval and CPS within 10%. Ingress-PG requires at least 20
samples for every series but does not enforce cadence. Port, poll-interval, and
end-to-end cadence checks use at least 100 samples and a 5% tolerance.

Session cleanup first disables the profile and waits for `STATE_DB` to report
the stream as disabled. It then deletes the group, waits for the session entry
to disappear, and deletes the profile. On older images, `countersyncd` can keep
an in-flight OTLP request across collector reconfiguration after the exhaustive
Queue export. The Queue fixture therefore restarts only the supervisor-owned
`countersyncd` process after session removal; SWSS, orchagent, syncd, and ports
remain running. The Queue case runs before the other active cases so the full
directory verifies that a non-Queue session can start after this isolation
boundary.

### Basic Functionality Tests

#### Test Case: Test HFT Full Queue Counters

| Item | Description |
|---|---|
| **Test Name** | `test_hft_full_queue_counters` |
| **Objective** | Verify HFT for all configured queue objects with platform-supported queue counters. |
| **Fixtures** | `hft_influxdb` |
| **Topology** | `any` |

**Test Steps**
1. Query all queue objects from `COUNTERS_QUEUE_NAME_MAP` in COUNTERS_DB. Skip if none found.
2. Get supported queue counters for the current platform. Skip if none supported.
3. Atomically create an HFT profile (`queue_profile`) and QUEUE group with poll interval 10ms, stream state `enabled`, all discovered queue objects, and supported counters.
4. Wait for at least 100 points in every configured queue/counter series.
5. Validate complete series/tag coverage, nonnegative values, and average source interval and CPS within 10%.
6. Disable the profile and wait for the session to stop, then delete the group
   and profile.
7. Restart only `countersyncd` in the test HFT container and require a new running PID,
   and leave the SWSS container and forwarding state intact.

**Expected Results**
- Every configured queue/counter combination is present with nonnegative values.
- Every series reports an average interval and CPS within 10% of the configured 10ms cadence; counter values are not required to increase.

---

#### Test Case: Test HFT Full Counters

| Item | Description |
|---|---|
| **Test Name** | `test_hft_full_counters` |
| **Objective** | Verify that one HFT profile streams the counters of several object types at the same time. |
| **Fixtures** | `skip_unsupported_hft_test`, `hft_influxdb` |
| **Topology** | `any` |

**Test Steps**
1. Select up to four objects with supported counters per type (port, queue, ingress priority group, buffer pool).
   Skip if fewer than two types remain.
2. Create a disabled `full_hft_profile` with the PORT group and a 10 ms poll interval.
3. Add the remaining groups to the profile in one config patch. Wait for each group to have a `STATE_DB` session,
   then enable the stream.
4. Verify that each expected object/counter series has at least 20 samples in InfluxDB within 90 seconds.
5. Clean up the HFT configuration.

**Expected Results**
- Every configured object/counter combination of every object type is present with exact SAI tags.
- Counter values ≥ 0 are reported.

---

#### Test Case: Test HFT Full Ingress Priority Group Counters

| Item | Description |
|---|---|
| **Test Name** | `test_hft_full_ingress_priority_group_counters` |
| **Objective** | Verify HFT for all configured ingress priority groups (buffer queues) with platform-supported counters. |
| **Fixtures** | `hft_influxdb` |
| **Topology** | `any` |

**Test Steps**
1. Query all buffer queue objects from `COUNTERS_PG_NAME_MAP` in COUNTERS_DB. Skip if none found.
2. Get supported ingress priority group counters for the current platform. Skip if none supported.
3. Atomically create an HFT profile (`ingress_pg_profile`) and INGRESS_PRIORITY_GROUP group with poll interval 10ms, stream state `enabled`, all discovered objects, and supported counters.
5. Wait for and validate every configured PG/counter series in InfluxDB.
6. Validate complete series/tag coverage and nonnegative values. Log cadence
   diagnostics without applying a tolerance to this exhaustive fanout case.
7. Clean up HFT configuration.

**Expected Results**
- Counter values ≥ 0 are reported for ingress priority group objects.
- Every configured PG/counter combination is present.

---

#### Test Case: Test HFT Full Buffer Pool Counters

| Item | Description |
|---|---|
| **Test Name** | `test_hft_full_buffer_pool_counters` |
| **Objective** | Verify HFT for all configured buffer pools with platform-supported counters. |
| **Fixtures** | `skip_unsupported_hft_test`, `hft_influxdb` |
| **Topology** | `any` |

**Test Steps**
1. Query buffer pool names from `COUNTERS_BUFFER_POOL_NAME_MAP` in COUNTERS_DB. Skip if none found.
2. Get supported buffer pool counters for the current platform. Skip if none supported.
3. Atomically create an HFT profile (`buffer_pool_profile`) and BUFFER_POOL group with poll interval 10ms, stream state `enabled`, all discovered pools, and supported counters.
5. Wait for and validate every configured pool/counter series in InfluxDB.
6. Validate values, interval, and CPS per series.
7. Clean up HFT configuration.

**Expected Results**
- Counter values ≥ 0 are reported for buffer pool objects.
- Every configured pool/counter combination is present.

---

#### Test Case: Test HFT Full Port Counters

| Item | Description |
|---|---|
| **Test Name** | `test_hft_full_port_counters` |
| **Objective** | Verify HFT when monitoring all available ports with all supported port counters simultaneously. |
| **Fixtures** | `hft_influxdb`, `tbinfo` |
| **Topology** | `any` |

**Test Steps**
1. Get all available ports from topology (minimum 1 required).
2. Get all supported port counters for the current platform. Skip if none supported.
3. Create an HFT profile (`full_port_counter_profile`) with poll interval 10ms and stream state `enabled`.
4. Create a PORT group with all available ports and all supported counters.
5. Wait for every expected port/counter series in InfluxDB.
6. Require complete port/counter coverage and validate each series.
7. Log per-series point count, values, interval, and CPS.
8. Clean up HFT configuration.

**Expected Results**
- Every configured port/counter combination is reported and validated.

---

### State Transition Tests

#### Test Case: Test HFT Disabled Stream

| Item | Description |
|---|---|
| **Test Name** | `test_hft_disabled_stream` |
| **Objective** | Verify that dynamically enabling/disabling an HFT stream correctly starts/stops telemetry output. |
| **Fixtures** | `hft_influxdb`, `tbinfo` |
| **Topology** | `any` |

**Test Steps**
1. Get available ports from topology (desired: 2, minimum: 1).
2. Create an HFT profile (`state_transition_profile`) with poll interval 10ms and stream state `disabled`.
3. Create a PORT group monitoring `IF_IN_OCTETS`.
4. Enable the stream and require all expected InfluxDB series.
5. Disable it, drain the exporter, and require series point counts to remain unchanged.
6. Re-enable it and require every point-count watermark to advance.
7. Clean up HFT configuration.

**Expected Results**
- Phase 1: Expected series are active.
- Phase 2: No new points are written.
- Phase 3: Every expected series resumes writing.

---

#### Test Case: Test HFT Config Deletion Stream

| Item | Description |
|---|---|
| **Test Name** | `test_hft_config_deletion_stream` |
| **Objective** | Verify that `countersyncd` correctly responds to dynamic HFT configuration lifecycle changes (create → delete → recreate) without requiring process restart. |
| **Fixtures** | `hft_influxdb`, `tbinfo` |
| **Topology** | `any` |

**Test Steps**
1. Get available ports from topology (desired: 2, minimum: 1).
2. Create the profile/group and require all expected InfluxDB series.
3. Delete the configuration, drain the exporter, and require point counts to remain unchanged.
4. Recreate the configuration and require every point-count watermark to advance.
5. Clean up any remaining HFT configuration.

**Expected Results**
- Phase 1: Expected series are active.
- Phase 2: No new points are written.
- Phase 3: Every expected series resumes writing.

---

#### Test Case: Test HFT Poll Interval Validation

| Item | Description |
|---|---|
| **Test Name** | `test_hft_poll_interval_validation` |
| **Objective** | Verify source timestamp interval and per-series CPS for each configured poll interval. |
| **Fixtures** | `hft_influxdb`, `tbinfo` |
| **Topology** | `any` |
| **Status** | Active on supported platforms. |

**Covered Inputs**

| Poll Interval (μs) | Expected CPS | Coverage |
|---|---|---|
| 1,000 (1ms) | 1000 | `test_hft_poll_interval_validation` |
| 10,000 (10ms) | 100 | `test_hft_end_to_end_influxdb` |

The 1ms and 10ms values are supported across the target images and avoid
branch- or release-specific poll-range assumptions. The 10ms case is not
duplicated here because the end-to-end test applies the same 100-point, 5%
cadence validation to two port series.

**Test Steps**
1. Get available ports from topology (desired: 2, minimum: 1).
2. Create an HFT profile with the parametrized poll interval and stream state `enabled`.
3. Create a PORT group monitoring `IF_IN_OCTETS`.
4. Wait for an interval-specific minimum number of points in every expected series.
5. Calculate average source interval and CPS from the first and last samples.
6. Compare interval and CPS against a ±5% tolerance.
7. Clean up HFT configuration.

**Expected Results**
- Average source interval and per-series CPS fall within the acceptable range.

---

#### Test Case: Test HFT Port Shutdown Stream

| Item | Description |
|---|---|
| **Test Name** | `test_hft_port_shutdown_stream` |
| **Objective** | Verify correct HFT counter behavior when a monitored port is shut down and restarted while PTF test traffic is continuously injected. |
| **Fixtures** | `hft_influxdb`, `tbinfo`, `ptfadapter` |
| **Topology** | `any` |

**Test Steps**
1. Get one available port from topology.
2. Resolve PTF port index and router MAC for traffic injection.
3. Create an HFT profile (`port_shutdown_profile`) with poll interval 10ms and stream state `enabled`.
4. Create a PORT group monitoring `IF_IN_OCTETS` on the test port.
5. Start PTF traffic injection (100 packets/s); use the existing daemon for telemetry.
6. Execute three bounded, condition-driven phases:
   - **Phase 1 (port up)**: Port up + traffic → expect counters **increasing**.
   - **Phase 2 (port down)**: Shut down port via `config interface shutdown` + traffic continues → expect the last counter value to remain stable and the InfluxDB point watermark to stop.
   - **Phase 3 (port up)**: Start up port via `config interface startup` + traffic continues → expect counters **increasing** again.
7. Query InfluxDB values and point counts in each phase.
8. Ensure port is brought back up before cleanup.
9. Clean up HFT configuration.

**Expected Results**
- Phase 1: Counter trend is `increasing` (port up, receiving traffic).
- Phase 2: Counter value is stable and no new points are exported (port down).
- Phase 3: Counter trend is `increasing` (port back up, receiving traffic again).

---

### End-to-End Tests

#### Test Case: Test HFT End-to-End InfluxDB

| Item | Description |
|---|---|
| **Test Name** | `test_hft_end_to_end_influxdb` |
| **Test File** | `tests/high_frequency_telemetry/test_hft_end_to_end.py` |
| **Objective** | Validate the full HFT telemetry pipeline end-to-end: `countersyncd` → OpenTelemetry collector → InfluxDB. Confirms that HFT metrics actually flow through the otel collector and arrive in an external time-series database. |
| **Fixtures** | `hft_influxdb`, `tbinfo` |
| **Topology** | `any` |
| **Dependencies** | Requires InfluxDB 3 Core (`influxdb3`) installed in PTF container ([sonic-buildimage PR #26755](https://github.com/sonic-net/sonic-buildimage/pull/26755)). Requires `otel` container support on DUT. |

**Test Steps**
1. **Start isolated infrastructure**: Reuse the module's test-owned in-memory InfluxDB process on port 8181.
2. **Isolate the case**: Create a unique empty database, then install the OTEL configuration targeting it.
3. **Restart OTEL safely**: Restart the systemd-managed `otel.service` and require its critical collector process to become healthy.
4. **Verify countersyncd**: Check that supervisor reports the daemon running in the test's OTEL-enabled `hft` container.
5. **Configure HFT**: Get available ports (desired: 2, minimum: 1). Atomically create HFT profile `e2e_port_profile` (poll interval 10ms, stream `enabled`) and its PORT group monitoring `IF_IN_OCTETS`.
6. **Poll InfluxDB for metrics**: Query the exact expected measurements and object tags.
7. **Verify data arrived**: Require complete series coverage, values, interval, and CPS within 5%.
8. **Cleanup**: Remove HFT config, stop the collector, hard-delete the case database, stop the owned InfluxDB PID at module teardown, and restore OTEL state.

**Otel Collector Config** (`otel_collector_influxdb.yaml.j2`)
```
Receivers:  otlp (gRPC :4317, HTTP :4318)
Processors: batch (timeout 1s, batch size 10)
Exporters:  influxdb (PTF host :8181, retry and queue disabled)
Pipeline:   metrics → [otlp] → [batch] → [influxdb]
```

**Expected Results**
- InfluxDB 3 health endpoint returns `OK` (HTTP 200) after startup.
- Otel container starts successfully on DUT.
- Every expected series contains at least 100 points within 45 seconds,
  confirming metrics flowed through the full pipeline.

---

### ClickHouse Export Tests

`countersyncd` can also send its samples straight to ClickHouse. The cases are in
`tests/high_frequency_telemetry/test_hft_clickhouse.py`. They run on `any` topology, and with both ways to deploy
`countersyncd`:

| Deployment | Who starts the container | Settings |
|---|---|---|
| `local` | SONiC. The `hft` feature is enabled. | `/etc/sonic/hft/hft.env` |
| `kubernetes` | A DaemonSet. The `hft` feature stays disabled. | A ConfigMap and a Secret |

```text
DUT                                              PTF container
+----------------------------------------+       +------------+
| ASIC or generator ---> countersyncd ---|-HTTPS-> ClickHouse |
+----------------------------^-----------+       +------------+
                             | only with "kubernetes"
                       +-----+----+
                       | minikube |
                       +----------+
                       Test server
```

- **Samples** come from the ASIC every 10 ms, for two ports and all their counters in `counter_profiles.py`. If this file
  has no port counters for the platform, `hft_generator.py` runs on the DUT and takes the place of the ASIC, its driver
  and orchagent. It writes the IPFIX template to STATE_DB, and sends the samples over generic netlink.
- **ClickHouse** is the program of the PTF image if there is one. Otherwise, the test server downloads it, and copies it
  into the PTF container. The tables come from the image of the DUT, which has the ones that match its `countersyncd` in
  `/usr/share/swss/clickhouse`.
- **minikube** is the same as in the `kubesonic` tests.

The test server needs a connection to the internet for these downloads, either directly or through the proxy in
`ansible/group_vars/all/env.yml`.

The cases are skipped if `countersyncd` does not have the option `--enable-clickhouse`. With `kubernetes`, they are also
skipped if the image does not have `kubeadm`.

| Case | Steps | Expected results |
|---|---|---|
| `test_values` | Export for 10 seconds. Read all samples from the view `series`, and a row per second from the view `overview`. | No sample is missing, wrong or stored twice. The rows of `overview` match. |
| `test_change_options` | Give the switch the default host name `sonic` in the tables, then undo this. | Both changes take effect. The MAC address is added to this name. The view `switches` has both names. |
| `test_change_password` | Let the server accept a new password as well. Give it to `countersyncd`. Remove the old one. | The export goes on. The server refuses the old password. The account can neither read nor delete. |
| `test_password_is_hidden` | Search for the password in the process list, the environment of all processes, `docker inspect`, the logs of the container and the system, and the objects and events of Kubernetes. | It is in none of them, also not in base64. The search finds the address of the server, so it works. |
| `test_crash` | Kill `countersyncd`. | It starts again and exports. |
| `test_stop` | Stop the container, then start it again. | `countersyncd` sends all samples before it ends: ClickHouse has as many values as its log says. After the start, the export goes on. |
| `test_slow_server` | Pause the server for 5 seconds. | No sample is missing. |
| `test_server_restart` | Stop the server for 15 seconds. | The export goes on without a restart of `countersyncd`. The samples from the interruption may be missing. |
| `test_untrusted_server` | Give the server a certificate from another CA for 20 seconds. | The server gets no samples during this time. Afterwards, the export goes on. |
| `test_unreachable_master` (only `kubernetes`) | Block the connection to the master until the node is `NotReady`. Kill `countersyncd`. Unblock the connection. | The export goes on without the master, also after the crash. The node becomes `Ready` again. |
| `test_config_reload` | Run `config reload`. | The export goes on. |
| `test_reboot` | Reboot the DUT. | The export comes back by itself. With `kubernetes`, SONiC first waits for 5 minutes before it joins the cluster again. |

The generator makes it possible to check every value: sample *n* has the timestamp *n* × 10 ms, and its counter *i* has the
value *n* × *i*. With an ASIC, the cases check that each counter has as many samples as expected (±5%), none of them twice,
and that it never decreases.

---

## Open/Action Items

| Item | Notes |
|---|---|
| Arista 7060X6 support | Platform is listed in conditional marks but has empty counter definitions — HFT tests not yet functional. |
