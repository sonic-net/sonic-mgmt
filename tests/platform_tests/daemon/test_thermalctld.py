"""
Integration tests for thermalctld daemon with liquid cooling

Tests cover:
- Leak sensor monitoring and state tracking
- Leak severity escalation (a lingering single MINOR leak escalates to MAJOR)
- STATE_DB synchronization
- Integration with bmcctld for critical events
- Performance and reliability
"""

import logging
import pytest
import random
import re
import time
from tests.common.helpers.liquid_leakage_control_test_helper import get_liquid_cooling_update_interval
from tests.common.helpers.sensor_control_test_helper import mocker_factory  # noqa: F401
from tests.common.platform.bmc_utils import recover_switch_host_after_power_off
from tests.common.platform.device_utils import (  # noqa: F401
    platform_api_conn,
    start_platform_api_service,
    stop_platform_api_service,
)
from tests.common.helpers.bmc_liquid_leakage_control_test_helper import LeakTestApiInjector

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import (
    STATE_DB,
    redis_del,
    redis_hget,
    redis_hgetall,
    redis_hset,
    redis_keys,
)
from tests.common.platform.bmc_utils import (
    BMC_EVENT_LOG,
    action_is_syslog_only,
    bmc_log_zgrep,
    get_major_leak_min_sensors,
    is_major_leak_supported,
    require_liquid_cooling_publisher,
    get_switch_host_or_skip_test,
    get_system_leak_status,
    is_real_leak_present,
    inject_leak_sensor,
    make_bmc_loganalyzer,
)
from tests.common.platform.daemon_utils import check_pmon_daemon_enable_status
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('bmc'),
    pytest.mark.disable_loganalyzer
]

SYSTEM_LEAK_STATUS_TABLE = 'SYSTEM_LEAK_STATUS'
LIQUID_COOLING_INFO_TABLE = 'LIQUID_COOLING_INFO'
LEAK_PROFILE_TABLE = 'LEAK_PROFILE'

LEAK_SEVERITY_AGGREGATION_PARAMS = [
    # Severity precedence (evaluated top-down): CRITICAL > MAJOR > MINOR.
    pytest.param(['CRITICAL'], 'CRITICAL', None, id='rule1_one_critical'),
    # MIN-N or more concurrent Minor leaks aggregate to MAJOR (the actual number of
    # Minor sensors injected is resolved from the platform MIN-N inside the test).
    pytest.param(['MINOR', 'MINOR'], 'MAJOR', None, id='rule_major_multiple_minor'),
    # Any single CRITICAL present wins over concurrent Minor leaks (precedence).
    pytest.param(['MINOR', 'CRITICAL'], 'CRITICAL', None, id='rule_minor_and_critical'),
    pytest.param(['CRITICAL', 'CRITICAL'], 'CRITICAL', None, id='rule_two_critical'),
    # 1 Minor leak staying for MAX-T secs escalates the system to MAJOR.
    pytest.param(['MINOR'], 'MINOR', True, id='rule_minor_escalation'),
    # 1 Minor leak below both MIN-N and MAX-T stays MINOR.
    pytest.param(['MINOR'], 'MINOR', False, id='rule_minor_no_escalation')
]
# the time window to observe the escalation from MINOR to MAJOR
MIN_ESCALATION_TIMEOUT_SEC = 5  # 5 seconds is the minimum time window to observe the MINOR state
MAX_ESCALATION_TIMEOUT_SEC = 120  # 120 seconds is the maximum time window to observe the MAJOR state
# Sensors used by tests that must stay MINOR for their whole duration need a threshold well beyond it
MIN_NO_ESCALATION_TIMEOUT_SEC = 60


# https://github.com/sonic-net/sonic-platform-daemons/blob/master/sonic-thermalctld/scripts/thermalctld#L1438
DEFAULT_LIQUID_COOLING_POLL_INTERVAL_SEC = 0.5


def _is_eligible_leak_sensor_duration(max_minor_duration_sec, max_minor_duration_sec_lb, max_minor_duration_sec_ub):
    """Return True if the sensor won't escalate MINOR during the test window."""
    # No limits, always match
    if max_minor_duration_sec_lb is None and max_minor_duration_sec_ub is None:
        return True
    # No max_minor_duration_sec only matches if no upper limit is specified
    if max_minor_duration_sec is None or max_minor_duration_sec == 0:
        return max_minor_duration_sec_ub is None

    # Lower bound violation
    if max_minor_duration_sec_lb is not None and max_minor_duration_sec_lb > max_minor_duration_sec:
        return False

    # Upper bound violation
    if max_minor_duration_sec_ub is not None and max_minor_duration_sec_ub < max_minor_duration_sec:
        return False

    return True


def _select_leak_sensor_indices(leak_mocker, severities, max_minor_duration_sec_lb, max_minor_duration_sec_ub):
    """Randomly pick one sensor per requested severity that won't escalate during the test window.

    `severities` may be a sequence of severity names (e.g. ['MINOR', 'CRITICAL']) or a positive
    integer count (checked before allocating a MIN-N-sized list). Sensors that cannot be set to
    the requested severity (e.g. fixed per-sensor severity) are not selected.
    """
    candidates = [
        index for index, name in enumerate(leak_mocker.sensor_names)
        if _is_eligible_leak_sensor_duration(
            leak_mocker.sensors[name]['max_minor_duration_sec'], max_minor_duration_sec_lb, max_minor_duration_sec_ub)
    ]

    if isinstance(severities, int):
        if len(candidates) < severities:
            pytest.skip(
                "Not enough eligible leak sensors with max_minor_duration_sec in bounds [{}, {}] "
                "for count {} ({} candidate(s))".format(
                    max_minor_duration_sec_lb, max_minor_duration_sec_ub, severities, len(candidates)))
        severities = ['MINOR'] * severities
    elif len(candidates) < len(severities):
        pytest.skip(
            "No assignment of distinct leak sensors with max_minor_duration_sec in bounds [{}, {}] "
            "supports severities {} ({} candidate(s))".format(
                max_minor_duration_sec_lb, max_minor_duration_sec_ub, list(severities), len(candidates)))

    # Backtracking assignment so a flexible sensor is not used up by an earlier severity
    random.shuffle(candidates)

    def _assign(position, used):
        if position == len(severities):
            return []
        for index in candidates:
            if index in used or not leak_mocker.supports_sensor_state(index, severities[position]):
                continue
            rest = _assign(position + 1, used | {index})
            if rest is not None:
                return [index] + rest
        return None

    # Probing injects test leaks; never leave one behind if a probe fails
    try:
        selected_indices = _assign(0, frozenset())
    except BaseException:
        leak_mocker.restore_all_sensors()
        raise
    if selected_indices is None:
        pytest.skip(
            "No assignment of distinct leak sensors with max_minor_duration_sec in bounds [{}, {}] "
            "supports severities {} ({} candidate(s))".format(
                max_minor_duration_sec_lb, max_minor_duration_sec_ub, list(severities), len(candidates)))

    selected_sensors = []
    for index in selected_indices:
        name = leak_mocker.get_sensor_name(index)
        selected_sensors.append({
            'index': index,
            'name': name,
            'max_minor_duration_sec': leak_mocker.sensors[name]['max_minor_duration_sec'],
        })
    logger.info("Selected %d leak sensor(s): %s", len(selected_indices), selected_sensors)
    return selected_indices


def _leak_reported_syslog_regex(sensor_name):
    """Regex for thermalctld leak syslog: 'Liquid cooling leakage sensor <name> reported leaking'."""
    return r".*Liquid cooling leakage sensor {} reported leaking.*".format(
        re.escape(sensor_name))


def _leak_recovered_syslog_regex(sensor_name, is_critical):
    """Regex for thermalctld recovery syslog after clearing a mocked leak."""
    if is_critical:
        recovery_message = "recovered from CRITICAL leak"
    else:
        recovery_message = "recovered from leaking"
    return r".*Liquid cooling leakage sensor {} {}.*".format(
        re.escape(sensor_name), recovery_message)


def _wait_for_system_leak_status(leak_mocker, expected_status, timeout_sec, poll_interval_sec):
    """Wait until SYSTEM_LEAK_STATUS matches the expected aggregated severity."""
    def status_matches():
        return leak_mocker.get_device_leak_status() == expected_status

    return wait_until(timeout_sec, poll_interval_sec, 0, status_matches)


def _skip_if_real_leak_present(duthost):
    """Skip the test: a real leak is active, so test leak injection cannot be verified."""
    if is_real_leak_present(duthost):
        pytest.skip("A real leak is already present (device_leak_status={}); "
                    "cannot test with test leak injection".format(get_system_leak_status(duthost)))


def _create_platform_api_leak_mocker(duthost, platform_api_conn):  # noqa: F811
    """Return a leak mocker backed by the leak test platform API, skipping if unsupported."""
    if not LeakTestApiInjector.is_supported(platform_api_conn):
        pytest.skip("Platform does not support the leak test platform API")
    leak_mocker = LeakTestApiInjector(duthost, platform_api_conn)
    if not leak_mocker.sensor_names:
        pytest.skip("No leak sensors found on device")
    _skip_if_real_leak_present(duthost)
    return leak_mocker


class TestThermalctldDaemon:
    """
    Integration tests for thermalctld daemon leak detection
    """

    @pytest.fixture(scope='function', autouse=True)
    def setup(self, duthosts, enum_rand_one_per_hwsku_hostname):
        """Get duthost reference"""
        self.duthost = duthosts[enum_rand_one_per_hwsku_hostname]

        # Skip if thermalctld not enabled or not running
        if not check_pmon_daemon_enable_status(self.duthost, "thermalctld"):
            pytest.skip("thermalctld is not enabled on {}".format(self.duthost.facts['platform']))
        daemon_status, _ = self.duthost.get_pmon_daemon_status("thermalctld")
        if daemon_status != "RUNNING":
            pytest.skip("thermalctld daemon not running")

        yield

    def test_thermalctld_leak_status(self, platform_api_conn):  # noqa: F811
        """
        Verify leak status tracking and reporting with an injected leak

        Injects a MINOR test leak through the leak test platform API and validates:
        - The leak is reported by the platform API (is_leak, is_test_leak)
        - SYSTEM_LEAK_STATUS:system device_leak_status is valid (MINOR|MAJOR|CRITICAL|None)
          and reflects the injected leak
        - LIQUID_COOLING_INFO sensors have leaking (Yes|No|N/A) and leak_sensor_status (Good|Fault)
        - Severity levels are valid (per-sensor MINOR|CRITICAL; MAJOR is system aggregate only)
        - Escalation timeout is configured in LEAK_PROFILE
        """
        leak_mocker = _create_platform_api_leak_mocker(self.duthost, platform_api_conn)
        poll_interval = get_liquid_cooling_update_interval(self.duthost) or DEFAULT_LIQUID_COOLING_POLL_INTERVAL_SEC

        # MINOR leak on a sensor that will not escalate during the test
        sensor_index = _select_leak_sensor_indices(leak_mocker, ['MINOR'], MIN_NO_ESCALATION_TIMEOUT_SEC, None)[0]
        sensor_name = leak_mocker.get_sensor_name(sensor_index)
        try:
            leak_mocker.set_sensor_state(sensor_index, 'MINOR')

            pytest_assert(wait_until(2 * poll_interval + 10, poll_interval, 0,
                                     lambda: leak_mocker.get_sensor_status(sensor_index)[0]),
                          f"LIQUID_COOLING_INFO|{sensor_name} did not report leaking=Yes")
            leak, severity, sensor_status = leak_mocker.get_sensor_status(sensor_index)
            pytest_assert(severity == 'MINOR' and sensor_status == 'Good',
                          f"Sensor {sensor_name} expected severity MINOR and status Good, "
                          f"got severity {severity} status {sensor_status}")
            pytest_assert(_wait_for_system_leak_status(
                leak_mocker, 'MINOR', 2 * poll_interval + 10, poll_interval),
                f"Expected SYSTEM_LEAK_STATUS=MINOR, got {leak_mocker.get_device_leak_status()}")

            # Get system leak status
            status = get_system_leak_status(self.duthost)
            if status:
                # LeakSeverity.value = "MINOR"|"CRITICAL"; "None" when no active leak
                valid = ['MINOR', 'MAJOR', 'CRITICAL', 'None']
                pytest_assert(status in valid, f"device_leak_status '{status}' not in {valid}")
                logger.info(f"System leak status: {status}")

            # Check per-sensor fields and types
            sensors = redis_keys(self.duthost, STATE_DB, f'{LIQUID_COOLING_INFO_TABLE}|*')[:3]

            sensor_types = set()
            for sensor in sensors:
                fields = redis_hgetall(self.duthost, STATE_DB, sensor)

                leaking = fields.get('leaking', '').strip()
                if leaking:
                    pytest_assert(leaking in ['Yes', 'No', 'N/A'],
                                  f"leaking '{leaking}' not in ['Yes', 'No', 'N/A']")

                sensor_status = fields.get('leak_sensor_status', '').strip()
                if sensor_status:
                    pytest_assert(sensor_status in ['Good', 'Fault'],
                                  f"leak_sensor_status '{sensor_status}' "
                                  f"not in ['Good', 'Fault']")

                leak_severity = fields.get('leak_severity', 'None').strip()
                if leak_severity != "None":
                    pytest_assert(leak_severity in ['MINOR', 'CRITICAL'],
                                  f"leak_severity '{leak_severity}' not in ['MINOR', 'CRITICAL']")

                sensor_type = fields.get('type', '').strip()
                if sensor_type:
                    sensor_types.add(sensor_type)

            if sensor_types:
                logger.info(f"Sensor types supported: {sensor_types}")

            # Check escalation timeout configuration
            profiles = redis_keys(self.duthost, STATE_DB, f'{LEAK_PROFILE_TABLE}|*')
            if profiles:
                timeout_str = redis_hget(self.duthost, STATE_DB, profiles[0],
                                         'max_minor_duration_sec')
                if timeout_str:
                    try:
                        timeout = float(timeout_str)
                        # Design: 0 means the platform does not support
                        # minor-leak escalation over time.
                        pytest_assert(timeout >= 0,
                                      "Timeout should be non-negative (0 means unsupported)")
                        logger.info(f"Escalation timeout: {timeout}s")
                    except ValueError:
                        logger.warning("Could not parse timeout")
        finally:
            leak_mocker.restore_all_sensors()
            _wait_for_system_leak_status(leak_mocker, 'None', 2 * poll_interval + 10, poll_interval)

    def test_thermalctld_event_trigger(self, platform_api_conn):  # noqa: F811
        """
        Inject a leak through the leak test platform API and verify the thermalctld
        STATE_DB entry and syslog messages for both the leak and its recovery.

        LIQUID_COOLING_INFO schema (from LiquidCoolingUpdater._refresh_leak_status):
          leaking           = "Yes" | "No" | "N/A"
          leak_sensor_status = "Good" | "Fault"
          name, type, location, leak_severity

        Syslog message thermalctld emits on hardware state transition:
          is_leak()=True          -> log_error('...sensor {} reported leaking')
          is_leak()=False         -> log_notice('...sensor {} recovered from leaking')

        The faulty-sensor path (leak_sensor_status=Fault) is covered by
        test_thermalctld_faulty_sensor.

        The injected leak is withdrawn in a finally block.
        """
        leak_mocker = _create_platform_api_leak_mocker(self.duthost, platform_api_conn)
        poll_interval = get_liquid_cooling_update_interval(self.duthost) or DEFAULT_LIQUID_COOLING_POLL_INTERVAL_SEC

        # MINOR leak on a sensor that will not escalate during the test
        sensor_index = _select_leak_sensor_indices(leak_mocker, ['MINOR'], MIN_NO_ESCALATION_TIMEOUT_SEC, None)[0]
        sensor_name = leak_mocker.get_sensor_name(sensor_index)

        # Bracket the trigger with BmcLogAnalyzer scanning syslog (live, no reboot).
        la = None
        marker = None
        try:
            la = make_bmc_loganalyzer(self.duthost, "thermalctld_event_trigger_leak")
            marker = la.init(log_target='syslog')
            leak_mocker.set_sensor_state(sensor_index, 'MINOR')
            pytest_assert(wait_until(2 * poll_interval + 10, poll_interval, 0,
                                     lambda: leak_mocker.get_sensor_status(sensor_index)[0]),
                          f"LIQUID_COOLING_INFO|{sensor_name} did not report leaking=Yes")
            leak, severity, sensor_status = leak_mocker.get_sensor_status(sensor_index)
            pytest_assert(severity == 'MINOR' and sensor_status == 'Good',
                          f"Sensor {sensor_name} expected severity MINOR and status Good, "
                          f"got severity {severity} status {sensor_status}")
            # Give thermalctld a hardware-poll cycle to log the event.
            time.sleep(2 * poll_interval)

            syslog_la = la._get_syslog_analyzer()
            syslog_la.expect_regex = [_leak_reported_syslog_regex(sensor_name)]
            la.analyze(marker, fail=True, log_target='syslog')
        finally:
            # Take the recovery marker before withdrawing, but never let a marker
            # failure leave the leak injected
            recovery_marker = None
            try:
                if la is not None:
                    recovery_marker = la.init(log_target='syslog')
            finally:
                leak_mocker.restore_all_sensors()

        pytest_assert(_wait_for_system_leak_status(leak_mocker, 'None', 2 * poll_interval + 10, poll_interval),
                      f"SYSTEM_LEAK_STATUS did not return to None, got {leak_mocker.get_device_leak_status()}")
        recovery_la = la._get_syslog_analyzer()
        recovery_la.expect_regex = [_leak_recovered_syslog_regex(sensor_name, False)]
        la.analyze(recovery_marker, fail=True, log_target='syslog')

        # Historical informational scan (rotation-safe via zgrep).
        existing = bmc_log_zgrep(
            self.duthost,
            r"Liquid cooling leak(age|ing) sensor .* (reported leaking|recovered from (CRITICAL leak|leaking))",
            tail=10,
        )
        if existing:
            logger.info("Existing thermalctld leaking-sensor events:\n%s", existing)

    def test_thermalctld_faulty_sensor(self):
        """
        Verify thermalctld behavior for a faulty/unreadable leak sensor

        A faulty sensor is one where is_leak_sensor_ok() returns False (hardware fault,
        disconnected cable, etc.).  thermalctld:
          1. Writes leaking=N/A and leak_sensor_status=Fault to LIQUID_COOLING_INFO
          2. Logs log_error('Liquid cooling leakage sensor <name> reported faulty')
          3. Logs log_notice('Liquid cooling leaking sensor <name> recovered from fault')
             when the sensor becomes readable again

        This test:
          - Injects a LIQUID_COOLING_INFO entry representing a faulty sensor
          - Verifies the correct fields (leaking=N/A, leak_sensor_status=Fault) are present
          - Checks syslog for any existing 'reported faulty' entries from real hardware
          - Verifies SYSTEM_LEAK_STATUS:system timestamp is present (thermalctld still
            updates the system table even when sensors are faulty)

        """
        # Need a way to induce real faulty leak sensor or mock the faulty leak sensor.
        pytest.skip("SKIP as we cannot induce a faulty leak sensor now")

        FAULTY_KEY = f"{LIQUID_COOLING_INFO_TABLE}|test_faulty_sensor_check"

        def sensor_field_equals(key, field, value):
            return redis_hget(self.duthost, STATE_DB, key, field) == value

        try:
            # Inject a faulty sensor entry using the exact schema thermalctld writes
            inject_leak_sensor(self.duthost, 'test_faulty_sensor_check',
                               leaking='N/A', leak_sensor_status='Fault',
                               leak_severity='CRITICAL', sensor_type='liquid', location='rack')
            logger.info(f"Injected faulty sensor entry: {FAULTY_KEY}")

            # Verify leaking=N/A (sensor unreadable)
            in_db = wait_until(15, 2, 0, sensor_field_equals, FAULTY_KEY, 'leaking', 'N/A')
            pytest_assert(in_db, "Faulty sensor entry with leaking=N/A not found in STATE_DB")
            logger.info("STATE_DB confirmed: leaking=N/A (sensor unreadable)")

            # Verify leak_sensor_status=Fault
            is_fault = wait_until(10, 2, 0, sensor_field_equals, FAULTY_KEY, 'leak_sensor_status', 'Fault')
            pytest_assert(is_fault, "Faulty sensor entry with leak_sensor_status=Fault not found in STATE_DB")
            logger.info("STATE_DB confirmed: leak_sensor_status=Fault")

        finally:
            redis_del(self.duthost, STATE_DB, FAULTY_KEY)

        # Historical informational scan (rotation-safe via zgrep).
        existing = bmc_log_zgrep(
            self.duthost,
            r"Liquid cooling leak(age|ing) sensor .* (reported faulty|recovered from fault)",
            tail=10,
        )
        if existing:
            logger.info("Real faulty sensor events in syslog:\n%s", existing)
        else:
            logger.info("No faulty sensor syslog events found - liquid cooling hardware not present or all sensors ok")

        # Verify SYSTEM_LEAK_STATUS:system is still updated (thermalctld updates it even with faulty sensors)
        ts = redis_hget(self.duthost, STATE_DB,
                        f'{SYSTEM_LEAK_STATUS_TABLE}|system', 'timestamp')
        if ts:
            logger.info(f"SYSTEM_LEAK_STATUS timestamp present: {ts}")
        else:
            logger.info("SYSTEM_LEAK_STATUS not populated - liquid cooling not active on this platform")

    @pytest.mark.parametrize(
        'leak_severities,expected_system_leak_status,escalation',
        LEAK_SEVERITY_AGGREGATION_PARAMS,
    )
    def test_thermalctld_leak_severity_aggregation(
            self, mocker_factory, platform_api_conn, leak_severities,  # noqa: F811
            expected_system_leak_status, escalation):
        """Verify is_leak() → LIQUID_COOLING_INFO → SYSTEM_LEAK_STATUS aggregation."""
        baseline = require_liquid_cooling_publisher(self.duthost)
        if baseline in ('MINOR', 'MAJOR', 'CRITICAL') and is_real_leak_present(self.duthost):
            pytest.skip("Real system leak status is {}; refusing sensor injection".format(baseline))

        # MAJOR_SYSTEM_LEAK is triggered either by MIN-N or more concurrent Minor leaks,
        # or by a single Minor leak persisting beyond max_minor_duration_sec (escalation).
        # MIN-N is platform-defined (get_major_leak_num_min_sensors), user-overridable via
        # LEAK_CONTROL_POLICY|system_major_leak_num_min_sensors. MIN-N 0 turns off only the
        # count rule; the escalation rule is independent of MIN-N.
        major_supported = is_major_leak_supported(self.duthost, 'thermalctld')
        escalation_status = 'MAJOR' if major_supported else 'CRITICAL'
        peak_system_leak_status = escalation_status if escalation is True else expected_system_leak_status
        if expected_system_leak_status == 'MAJOR' and not major_supported:
            pytest.skip("MAJOR_SYSTEM_LEAK is not supported on this image")
        min_n = get_major_leak_min_sensors(self.duthost) if major_supported else None
        required_sensors = len(leak_severities)
        if expected_system_leak_status == 'MAJOR' and escalation is not True:
            if min_n is None:
                pytest.skip("MIN-N is not available (platform API not implemented)")
            if min_n < 2:
                pytest.skip("Count-based MAJOR_SYSTEM_LEAK is off on this platform (MIN-N < 2)")
            required_sensors = min_n

        # Prefer the vendor-independent leak test platform API; fall back to the vendor mocker
        if LeakTestApiInjector.is_supported(platform_api_conn):
            leak_mocker = LeakTestApiInjector(self.duthost, platform_api_conn)
        else:
            leak_mocker = mocker_factory(self.duthost, 'LiquidLeakageMockerBMC')
        if leak_mocker is None:
            pytest.skip("No leak injection mechanism available on this platform")

        host = self.duthost.get_bmc_host()
        poll_interval = get_liquid_cooling_update_interval(self.duthost) or DEFAULT_LIQUID_COOLING_POLL_INTERVAL_SEC

        if escalation is None:
            # aggregation cases: MINOR leaks must not escalate by timeout, CRITICAL-only cases have no limit
            no_escalation_lb = MIN_NO_ESCALATION_TIMEOUT_SEC if 'MINOR' in leak_severities else None
            selection_spec = (
                required_sensors if expected_system_leak_status == 'MAJOR' else leak_severities)
            sensor_indices = _select_leak_sensor_indices(
                leak_mocker, selection_spec, no_escalation_lb, None)
        elif escalation is True:
            # A single MINOR sensor persisting > max_minor_duration_sec escalates the
            # system to MAJOR on current daemons, CRITICAL on the legacy contract.
            sensor_indices = _select_leak_sensor_indices(
                leak_mocker, leak_severities, MIN_ESCALATION_TIMEOUT_SEC, MAX_ESCALATION_TIMEOUT_SEC)
        else:
            # MINOR sensor will not escalate (stays MINOR)
            sensor_indices = _select_leak_sensor_indices(
                leak_mocker, leak_severities, MIN_NO_ESCALATION_TIMEOUT_SEC, None)

        # Capacity/eligibility was checked before constructing a MIN-N-sized list.
        if expected_system_leak_status == 'MAJOR' and escalation is not True:
            leak_severities = ['MINOR'] * len(sensor_indices)

        selected_sensor_names = [leak_mocker.get_sensor_name(index) for index in sensor_indices]
        la = make_bmc_loganalyzer(self.duthost, "thermalctld_leak_severity_aggregation")
        marker = la.init(log_target='syslog')

        try:
            for sensor_index, leak_severity in zip(sensor_indices, leak_severities):
                leak_mocker.set_sensor_state(sensor_index, leak_severity)
                expected_sensor_status = (True, leak_severity, 'Good')
                sensor_reached = wait_until(
                    2 * poll_interval + 10, poll_interval, 0,
                    lambda i=sensor_index: leak_mocker.get_sensor_status(i) == expected_sensor_status)
                pytest_assert(
                    sensor_reached,
                    "Sensor {} expected leak=True, severity {}, leak_sensor_status=Good; "
                    "got {}".format(
                        leak_mocker.get_sensor_name(sensor_index),
                        leak_severity, leak_mocker.get_sensor_status(sensor_index)))

            time.sleep(2 * poll_interval)

            status_reached = _wait_for_system_leak_status(
                leak_mocker, expected_system_leak_status, 2 * poll_interval + 10, poll_interval)
            pytest_assert(
                status_reached,
                "Expected SYSTEM_LEAK_STATUS={}, got {}".format(
                    expected_system_leak_status, leak_mocker.get_device_leak_status()))

            for sensor_index, leak_severity in zip(sensor_indices, leak_severities):
                leak, sensor_severity, leak_sensor_status = leak_mocker.get_sensor_status(sensor_index)
                pytest_assert(
                    leak and sensor_severity == leak_severity and leak_sensor_status == 'Good',
                    "Sensor {} expected leak=True, severity {}, leak_sensor_status=Good; "
                    "got leak={} severity {} leak_sensor_status={}".format(
                        leak_mocker.get_sensor_name(sensor_index),
                        leak_severity, leak, sensor_severity, leak_sensor_status))

            # if escalation is True, wait for the single lingering MINOR leak to
            # escalate the system to MAJOR_SYSTEM_LEAK.
            if escalation is True:
                time.sleep(leak_mocker.sensors[selected_sensor_names[0]]["max_minor_duration_sec"])
                escalated = _wait_for_system_leak_status(
                    leak_mocker, escalation_status, 2 * poll_interval + 10, poll_interval)
                pytest_assert(
                    escalated,
                    "Expected SYSTEM_LEAK_STATUS={} after escalation, got {}".format(
                        escalation_status, leak_mocker.get_device_leak_status()))

            syslog_la = la._get_syslog_analyzer()
            syslog_la.expect_regex = [
                _leak_reported_syslog_regex(name) for name in selected_sensor_names]
            la.analyze(marker, fail=True, log_target='syslog')
        finally:
            # Take the recovery marker before withdrawing, but never let a marker
            # failure leave the leak injected
            recovery_marker = None
            try:
                recovery_marker = la.init(log_target='syslog')
            finally:
                try:
                    for sensor_index in sensor_indices:
                        leak_mocker.set_sensor_state(sensor_index, 'None')
                finally:
                    leak_mocker.restore_all_sensors()
            status_cleared = _wait_for_system_leak_status(
                leak_mocker, 'None', 2 * poll_interval + 10, poll_interval)
            # Only a vendor mocker injecting a real leak can power the switch-host off: CRITICAL,
            # or MAJOR when system_major_leak_action is not syslog_only
            if (not isinstance(leak_mocker, LeakTestApiInjector)
                    and (peak_system_leak_status == 'CRITICAL'
                         or (peak_system_leak_status == 'MAJOR'
                             and not action_is_syslog_only(self.duthost, 'system_major_leak_action')))):
                recover_switch_host_after_power_off(self.duthost, host)

            pytest_assert(status_cleared,
                          f"SYSTEM_LEAK_STATUS did not return to None, got {leak_mocker.get_device_leak_status()}")
            recovery_syslog_la = la._get_syslog_analyzer()
            recovery_syslog_la.expect_regex = [
                _leak_recovered_syslog_regex(
                    name, leak_severity == 'CRITICAL' or (escalation is True and not major_supported))
                for name, leak_severity in zip(selected_sensor_names, leak_severities)]
            la.analyze(recovery_marker, fail=True, log_target='syslog')

    def test_thermalctld_chassis_thermal_monitoring(self):
        """
        Verify end-to-end BMC chassis-thermal monitoring:
          1. Switch-Host thermalctld mirrors TEMPERATURE_INFO into the BMC's STATE_DB.
          2. BMC thermalctld reads those entries and logs CRITICAL breaches.

        Test Steps:
        1. Login to the paired Switch-Host; assert syslog contains
           "Mirroring TEMPERATURE_INFO to BMC STATE_DB" (push initiated).
        2. Assert TEMPERATURE_INFO|* entries exist in BMC STATE_DB (push landed).
        3. Assert BMC syslog contains "Monitoring chassis thermals" (daemon activated).
        4. Inject a synthetic sensor with temperature 120C > critical_high_threshold 80C.
        5. Assert syslog contains "CRITICAL chassis thermal" for the injected sensor.
        6. Clean up injected entry in a finally block.
        """
        # Step 1: Login to the paired Switch-Host (via duthosts) and confirm it
        # initiated the BMC mirror push.
        # "Mirroring TEMPERATURE_INFO to BMC STATE_DB" is logged by
        # TemperatureUpdater._init_bmc_temperature_table() on the Switch-Host (log_info → syslog).
        # If absent: feature not active on this platform or log has rotated — skip.
        switch_host = get_switch_host_or_skip_test(self.duthost)
        mirror_init_log = bmc_log_zgrep(
            switch_host,
            r"Mirroring TEMPERATURE_INFO to BMC STATE_DB",
            tail=5,
        )
        if not mirror_init_log:
            pytest.skip(f"Switch-Host {switch_host.hostname} syslog has no "
                        "'Mirroring TEMPERATURE_INFO to BMC STATE_DB' entry — "
                        "BMC mirror not active on this platform or log has rotated")
        logger.info("Switch-Host mirror push confirmed:\n%s", mirror_init_log)

        # Step 2: Push was initiated — data MUST have landed in the BMC STATE_DB.
        # If absent here it is a real failure (push initiated but data missing).
        count = len(redis_keys(self.duthost, STATE_DB, 'TEMPERATURE_INFO|*'))
        pytest_assert(count > 0,
                      "Switch-Host initiated TEMPERATURE_INFO mirror push but "
                      "no TEMPERATURE_INFO|* entries found in BMC STATE_DB — "
                      "data was pushed but never landed (check BMC redis / network link)")
        logger.info(f"Found {count} TEMPERATURE_INFO entries mirrored to BMC STATE_DB")

        # Step 3: BMC syslog must confirm thermalctld activated chassis-thermal monitoring.
        # Logged by _init_switch_host_thermal_monitor() on startup (log_info → syslog only).
        init_log = bmc_log_zgrep(
            self.duthost,
            r"Monitoring chassis thermals.*TEMPERATURE_INFO.*CRITICAL",
            tail=5,
        )
        pytest_assert(init_log,
                      "BMC syslog missing 'Monitoring chassis thermals' — "
                      "thermalctld may not have initialized chassis-thermal monitoring "
                      "(check switch_bmc=1 in platform_env.conf)")
        logger.info("Chassis-thermal monitoring init confirmed:\n%s", init_log)

        # Informational: any pre-existing CRITICAL events in event.log.
        existing = bmc_log_zgrep(
            self.duthost, r"CRITICAL chassis thermal", tail=5, files=BMC_EVENT_LOG,
        )
        if existing:
            logger.info("Pre-existing CRITICAL chassis thermal events:\n%s", existing)

        # Steps 4-6: inject a breach and verify the CRITICAL log.
        # Key uses | separator: TEMPERATURE_INFO|<sensor_name> (sonic TABLE_NAME_SEPARATOR).
        # _check_switch_host_thermals() calls getKeys() which returns just 'test_critical_thermal_monitor'.
        # Log format: "CRITICAL chassis thermal: test_critical_thermal_monitor temperature 120.0C ..."
        TEST_SENSOR = "TEMPERATURE_INFO|test_critical_thermal_monitor"
        la = make_bmc_loganalyzer(self.duthost, "thermalctld_chassis_thermal_breach")
        marker = la.init(log_target='syslog')
        try:
            redis_hset(self.duthost, STATE_DB, TEST_SENSOR,
                       temperature='120.0',
                       critical_high_threshold='80.0',
                       high_threshold='70.0',
                       low_threshold='-10.0',
                       warning='False',
                       timestamp='2099-01-01T00:00:00')
            # Wait for thermalctld to poll and log the breach (up to 2 update cycles).
            time.sleep(90)
        finally:
            redis_del(self.duthost, STATE_DB, TEST_SENSOR)

        la.match_regex = [r".*CRITICAL chassis thermal.*test_critical.*"]
        breach_result = la.analyze(marker, fail=False, log_target='syslog')
        match_count = breach_result.get("total", {}).get("match", 0)
        pytest_assert(match_count > 0,
                      "Expected 'CRITICAL chassis thermal' log for injected sensor "
                      f"{TEST_SENSOR} "
                      "(120C > 80C threshold) not found in syslog within 90s")


# ---------------------------------------------------------------------------
# Lifecycle tests: running / stop-start / term-start / kill-start
# ---------------------------------------------------------------------------

THERMALCTLD_DAEMON_NAME = "thermalctld"
THERMALCTLD_DB_KEY_PATTERN = "TEMPERATURE_INFO|*"

daemon_name = THERMALCTLD_DAEMON_NAME
daemon_dut_hostname_fixture = "enum_rand_one_per_hwsku_hostname"

SIG_STOP_SERVICE = None
SIG_TERM = "-15"
SIG_KILL = "-9"

expected_running_status = "RUNNING"
expected_stopped_status = "STOPPED"
expected_exited_status = "EXITED"


@pytest.fixture(scope="module", autouse=False)
def thermalctld_teardown_module(duthosts, enum_rand_one_per_hwsku_hostname):
    """Ensure thermalctld is left running after lifecycle tests."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    yield
    daemon_status, _ = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    if daemon_status != expected_running_status:
        duthost.start_pmon_daemon(THERMALCTLD_DAEMON_NAME)
        time.sleep(10)


def _thermalctld_collect_data(duthost):
    keys = duthost.shell(
        'sonic-db-cli -s STATE_DB KEYS "{}"'.format(THERMALCTLD_DB_KEY_PATTERN)
    )['stdout_lines']
    dev_data = {}
    for k in keys:
        data = duthost.shell('sonic-db-cli -s STATE_DB HGETALL "{}"'.format(k))['stdout']
        dev_data[k] = data
    return {'keys': sorted(keys), 'data': dev_data}


def _thermalctld_check_expected_status(duthost, expected_status):
    daemon_status, _ = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    return daemon_status == expected_status


def _thermalctld_check_restarted(duthost, pre_pid):
    _, pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    return pid != -1 and pid != pre_pid


@pytest.fixture(scope="module")
def thermalctld_data_before_restart(duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if not check_pmon_daemon_enable_status(duthost, THERMALCTLD_DAEMON_NAME):
        pytest.skip("{} is not enabled on {}".format(THERMALCTLD_DAEMON_NAME, duthost.facts['platform']))
    return _thermalctld_collect_data(duthost)


def test_pmon_thermalctld_running_status(duthosts, enum_rand_one_per_hwsku_hostname,
                                         thermalctld_data_before_restart,
                                         thermalctld_teardown_module):
    """Verify thermalctld is RUNNING with a valid pid."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(THERMALCTLD_DAEMON_NAME, daemon_status, daemon_pid))
    pytest_assert(daemon_status == expected_running_status,
                  "{} expected {} but is {}".format(THERMALCTLD_DAEMON_NAME, expected_running_status, daemon_status))
    pytest_assert(daemon_pid != -1,
                  "{} expected valid pid but got {}".format(THERMALCTLD_DAEMON_NAME, daemon_pid))


def test_pmon_thermalctld_stop_and_start_status(check_daemon_status, duthosts,
                                                enum_rand_one_per_hwsku_hostname,
                                                thermalctld_data_before_restart,
                                                thermalctld_teardown_module):
    """Verify thermalctld stops cleanly and recovers after supervisorctl start."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pre_status, pre_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(THERMALCTLD_DAEMON_NAME, pre_status, pre_pid))

    duthost.stop_pmon_daemon(THERMALCTLD_DAEMON_NAME, SIG_STOP_SERVICE)
    time.sleep(2)

    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    pytest_assert(daemon_status == expected_stopped_status,
                  "{} expected {} but is {}".format(THERMALCTLD_DAEMON_NAME, expected_stopped_status, daemon_status))
    pytest_assert(daemon_pid == -1,
                  "{} expected pid -1 but got {}".format(THERMALCTLD_DAEMON_NAME, daemon_pid))

    duthost.start_pmon_daemon(THERMALCTLD_DAEMON_NAME)
    wait_until(120, 10, 0, _thermalctld_check_restarted, duthost, pre_pid)
    wait_until(60, 10, 0, _thermalctld_check_expected_status, duthost, expected_running_status)

    post_status, post_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    pytest_assert(post_status == expected_running_status,
                  "{} expected {} after restart but is {}".format(
                      THERMALCTLD_DAEMON_NAME, expected_running_status, post_status))
    pytest_assert(post_pid != pre_pid,
                  "Restarted {} pid {} should differ from pre-stop pid {}".format(
                      THERMALCTLD_DAEMON_NAME, post_pid, pre_pid))


def test_pmon_thermalctld_term_and_start_status(check_daemon_status, duthosts,
                                                enum_rand_one_per_hwsku_hostname,
                                                thermalctld_data_before_restart,
                                                thermalctld_teardown_module):
    """Verify thermalctld auto-restarts after SIGTERM."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pre_status, pre_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(THERMALCTLD_DAEMON_NAME, pre_status, pre_pid))

    duthost.stop_pmon_daemon(THERMALCTLD_DAEMON_NAME, SIG_TERM, pre_pid)
    wait_until(120, 10, 0, _thermalctld_check_restarted, duthost, pre_pid)
    wait_until(60, 10, 0, _thermalctld_check_expected_status, duthost, expected_running_status)

    post_status, post_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    pytest_assert(post_status == expected_running_status,
                  "{} expected {} after SIGTERM but is {}".format(
                      THERMALCTLD_DAEMON_NAME, expected_running_status, post_status))
    pytest_assert(post_pid != pre_pid,
                  "Restarted {} pid {} should differ from pre-term pid {}".format(
                      THERMALCTLD_DAEMON_NAME, post_pid, pre_pid))


def test_pmon_thermalctld_kill_and_start_status(check_daemon_status, duthosts,
                                                enum_rand_one_per_hwsku_hostname,
                                                thermalctld_data_before_restart,
                                                thermalctld_teardown_module):
    """Verify thermalctld auto-restarts after SIGKILL."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pre_status, pre_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(THERMALCTLD_DAEMON_NAME, pre_status, pre_pid))

    duthost.stop_pmon_daemon(THERMALCTLD_DAEMON_NAME, SIG_KILL, pre_pid)
    wait_until(120, 10, 0, _thermalctld_check_restarted, duthost, pre_pid)
    wait_until(120, 10, 0, _thermalctld_check_expected_status, duthost, expected_running_status)

    post_status, post_pid = duthost.get_pmon_daemon_status(THERMALCTLD_DAEMON_NAME)
    pytest_assert(post_status == expected_running_status,
                  "{} expected {} after SIGKILL but is {}".format(
                      THERMALCTLD_DAEMON_NAME, expected_running_status, post_status))
    pytest_assert(post_pid != pre_pid,
                  "Restarted {} pid {} should differ from pre-kill pid {}".format(
                      THERMALCTLD_DAEMON_NAME, post_pid, pre_pid))
