"""Platform API tests for LeakageSensorBase."""

import logging
import pytest

from tests.common.helpers.platform_api import leak_sensor, leak_sensor_test, liquid_cooling
from tests.common.platform.device_utils import (  # noqa: F401
    platform_api_conn,
    start_platform_api_service
)
from tests.common.utilities import wait_until

from .platform_api_test_base import PlatformApiTestBase

logger = logging.getLogger(__name__)

# This polls direct sensor readback, not the thermalctld state DB update.
LEAK_STATE_TIMEOUT_SEC = 30
LEAK_STATE_POLL_INTERVAL_SEC = 1

pytestmark = [
    pytest.mark.topology('bmc')
]


@pytest.fixture(scope="module", autouse=True)
def skip_if_not_liquid_cooled(duthosts, enum_rand_one_per_hwsku_hostname):
    """Skip the module if Chassis.is_liquid_cooled() is False."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    out = duthost.shell(
        "python3 -c 'from sonic_platform.chassis import Chassis; "
        "print(Chassis().is_liquid_cooled())'",
        module_ignore_errors=True)
    if out.get('stdout', '').strip() != 'True':
        pytest.skip("Chassis is not liquid-cooled")


class TestLeakSensorApi(PlatformApiTestBase):
    """Tests for LeakageSensorBase platform API."""

    num_leak_sensors = 0

    @pytest.fixture(scope="function", autouse=True)
    def assert_test_expectations(self):
        """Ensure accumulated self.expect() checks are asserted per test."""
        del self.failed_expectations[:]
        yield
        self.assert_expectations()

    @pytest.fixture(scope="function", autouse=True)
    def resolve_num_leak_sensors(self, platform_api_conn):  # noqa: F811
        try:
            self.num_leak_sensors = int(liquid_cooling.get_num_leak_sensors(platform_api_conn))
        except Exception as e:
            pytest.skip(f"Platform API get_num_leak_sensors not available: {e}")
        if self.num_leak_sensors == 0:
            pytest.skip("No leak sensors found on device")

    def test_leak_sensor_identity_attributes(self, duthosts, enum_rand_one_per_hwsku_hostname,
                                             platform_api_conn):  # noqa: F811
        """Verify get_name(), get_leak_sensor_type(), get_leak_sensor_location()."""
        for sensor_index in range(self.num_leak_sensors):
            # get_name()
            name = leak_sensor.get_name(platform_api_conn, sensor_index)
            self.expect(isinstance(name, str), f"Sensor {sensor_index} get_name() should return string")
            self.expect(len(name) > 0, f"Sensor {sensor_index} get_name() should not be empty")

            # get_leak_sensor_type()
            sensor_type = leak_sensor.get_leak_sensor_type(platform_api_conn, sensor_index)
            self.expect(sensor_type is None or isinstance(sensor_type, str),
                        f"Sensor {sensor_index} get_leak_sensor_type() should return str or None")
            if sensor_type is not None:
                self.expect(len(sensor_type) > 0,
                            f"Sensor {sensor_index} get_leak_sensor_type() should not be empty")

            # get_leak_sensor_location()
            location = leak_sensor.get_leak_sensor_location(platform_api_conn, sensor_index)
            self.expect(location is None or isinstance(location, str),
                        f"Sensor {sensor_index} get_leak_sensor_location() should return str or None")
            if location is not None:
                self.expect(len(location) > 0,
                            f"Sensor {sensor_index} get_leak_sensor_location() should not be empty")

    def test_leak_sensor_status_attributes(self, duthosts, enum_rand_one_per_hwsku_hostname,
                                           platform_api_conn):  # noqa: F811
        """Verify is_leak(), is_leak_sensor_ok(), get_leak_severity()."""

        for sensor_index in range(self.num_leak_sensors):
            # is_leak()
            is_leaking = leak_sensor.is_leak(platform_api_conn, sensor_index)
            self.expect(isinstance(is_leaking, bool),
                        f"Sensor {sensor_index} is_leak() should return bool")

            # is_leak_sensor_ok()
            sensor_ok = leak_sensor.is_leak_sensor_ok(platform_api_conn, sensor_index)
            self.expect(isinstance(sensor_ok, bool),
                        f"Sensor {sensor_index} is_leak_sensor_ok() should return bool")

            # get_leak_severity() — None is allowed (e.g. when not currently leaking)
            severity = leak_sensor.get_leak_severity(platform_api_conn, sensor_index)
            # On the DUT this returns a LeakSeverity enum (liquid_cooling_base.py). The
            # platform API RPC cannot JSON-serialize a plain Enum, so obj_serialize turns
            # it into a dict {'__class__': 'LeakSeverity', ...} — the MINOR/CRITICAL value
            # is not preserved across the wire. A non-leaking sensor returns None. Accept
            # None, the serialized-enum dict, or a plain string (if a vendor returns one).
            if severity is None:
                pass
            elif isinstance(severity, dict):
                self.expect(severity.get('__class__') == 'LeakSeverity',
                            f"Sensor {sensor_index} get_leak_severity() returned unexpected "
                            f"object {severity!r}, expected a serialized LeakSeverity")
            elif isinstance(severity, str):
                self.expect(severity in ('MINOR', 'CRITICAL'),
                            f"Sensor {sensor_index} get_leak_severity()={severity!r} is not a "
                            f"MINOR/CRITICAL severity")
            else:
                self.expect(False,
                            f"Sensor {sensor_index} get_leak_severity() returned unexpected "
                            f"type {type(severity).__name__}: {severity!r}")

    def test_leak_sensor_profile(self, duthosts, enum_rand_one_per_hwsku_hostname, platform_api_conn):  # noqa: F811
        """Verify per-sensor profile (get_type, get_leak_max_minor_duration_sec) and get_all_profiles()."""
        if self.num_leak_sensors == 0:
            pytest.skip("No leak sensors available")

        for sensor_index in range(self.num_leak_sensors):
            # get_type() on the profile associated with this sensor
            profile_type = leak_sensor.get_profile_type(platform_api_conn, sensor_index)
            self.expect(profile_type is not None,
                        f"Sensor {sensor_index} profile get_type() should not return None")
            if profile_type is not None:
                self.expect(isinstance(profile_type, str) and len(profile_type) > 0,
                            f"Sensor {sensor_index} profile type should be non-empty string, got {profile_type!r}")

            # get_leak_max_minor_duration_sec() on the profile
            max_dur = leak_sensor.get_leak_max_minor_duration_sec(platform_api_conn, sensor_index)
            if max_dur is None or max_dur == 0:
                logger.info(f"Sensor {sensor_index} get_leak_max_minor_duration_sec() returned None or 0"
                            f"- platform does not support this attribute")
            else:
                self.expect(isinstance(max_dur, (int, float)) and max_dur > 0,
                            f"Sensor {sensor_index} max_minor_duration_sec={max_dur} should be non-negative")

        # get_all_profiles() on LiquidCoolingBase
        all_profiles = liquid_cooling.get_all_profiles(platform_api_conn)
        if all_profiles is not None:
            self.expect(isinstance(all_profiles, list),
                        "liquid_cooling.get_all_profiles() should return list")
            logger.info(f"Platform exposes {len(all_profiles)} leak sensor profile type(s)")

    @pytest.fixture(scope="function")
    def leak_test_injection(self, platform_api_conn):  # noqa: F811
        """Skip if leak test injection is unsupported; withdraw all injections afterwards."""
        supported = False
        try:
            supported = leak_sensor_test.is_leak_test_supported(platform_api_conn)
        except Exception as e:
            pytest.skip(f"Leak test platform API not available: {e}")
        if not supported:
            pytest.skip("Platform does not support leak test injection")
        if leak_sensor_test.is_real_leak_present(platform_api_conn):
            pytest.skip("A real leak is already present; cannot test with test leak injection")
        yield
        sensor_names = [leak_sensor.get_name(platform_api_conn, i) for i in range(self.num_leak_sensors)]
        leak_sensor_test.withdraw_all_test_leaks(platform_api_conn, sensor_names)

    def _expect_leak_state(self, conn, sensor_index, name, test_leak_enabled):
        last_state = None

        def leak_state_matches():
            nonlocal last_state
            # The other accessors report the state from the last is_leak() poll.
            last_state = (
                leak_sensor.is_leak(conn, sensor_index),
                leak_sensor.is_test_leak(conn, sensor_index),
                leak_sensor.get_leak_severity(conn, sensor_index),
            )
            is_leak, is_test_leak, severity = last_state
            return (is_leak is test_leak_enabled and is_test_leak is test_leak_enabled
                    and (severity is not None) == test_leak_enabled)

        matched = wait_until(LEAK_STATE_TIMEOUT_SEC, LEAK_STATE_POLL_INTERVAL_SEC, 0, leak_state_matches)
        expected_severity = "non-None" if test_leak_enabled else "None"
        self.expect(matched,
                    f"Sensor {name} did not reach (is_leak, is_test_leak, severity)="
                    f"({test_leak_enabled}, {test_leak_enabled}, {expected_severity}) "
                    f"within {LEAK_STATE_TIMEOUT_SEC}s; last complete readback: {last_state!r}")

    @pytest.mark.disable_loganalyzer
    @pytest.mark.parametrize("severity", [None, "MINOR", "CRITICAL"])
    def test_leak_sensor_test_leak(self, platform_api_conn, leak_test_injection, severity):  # noqa: F811
        """Inject and withdraw a test leak on every sensor; verify it is reported and flagged as a test leak."""
        tested = 0
        for sensor_index in range(self.num_leak_sensors):
            name = leak_sensor.get_name(platform_api_conn, sensor_index)

            # Some platforms support only a fixed severity per sensor
            if not leak_sensor_test.supports_test_leak_severity(platform_api_conn, name, severity):
                logger.info(f"Sensor {name} does not support test leak severity {severity!r}; skipping")
                continue
            ret = leak_sensor_test.set_test_leak(platform_api_conn, name, True, severity=severity)
            tested += 1
            self.expect(ret is True, f"set_test_leak({name}, True) should return True, got {ret!r}")
            self.expect(leak_sensor_test.is_test_leak_enabled(platform_api_conn, name) is True,
                        f"is_test_leak_enabled({name}) should be True after injection")
            self._expect_leak_state(platform_api_conn, sensor_index, name, True)

            # Idempotent injection
            ret = leak_sensor_test.set_test_leak(platform_api_conn, name, True, severity=severity)
            self.expect(ret is True, f"Repeated set_test_leak({name}, True) should return True, got {ret!r}")

            ret = leak_sensor_test.set_test_leak(platform_api_conn, name, False)
            self.expect(ret is True, f"set_test_leak({name}, False) should return True, got {ret!r}")
            self.expect(leak_sensor_test.is_test_leak_enabled(platform_api_conn, name) is False,
                        f"is_test_leak_enabled({name}) should be False after withdrawal")
            self._expect_leak_state(platform_api_conn, sensor_index, name, False)

            # Idempotent withdrawal
            ret = leak_sensor_test.set_test_leak(platform_api_conn, name, False)
            self.expect(ret is True, f"Repeated set_test_leak({name}, False) should return True, got {ret!r}")

        self.expect(tested > 0, f"No leak sensor accepted a test leak with severity {severity!r}")

    def test_liquid_cooling_major_leak_threshold(self, duthosts, enum_rand_one_per_hwsku_hostname,
                                                 platform_api_conn):  # noqa: F811
        """Verify LiquidCoolingBase.get_major_leak_num_min_sensors() (MIN-N).

        MIN-N is a system-wide value (not per sensor) - the minimum number of
        concurrent Minor leaks at or above which the system is classified as
        MAJOR_SYSTEM_LEAK. A return value of 0 means the platform provides no default, so
        the count-based MAJOR rule is off (the MAX-T escalation rule still applies). Any
        non-zero threshold must be an integer >= 2.
        """
        min_n = None
        try:
            min_n = liquid_cooling.get_major_leak_num_min_sensors(platform_api_conn)
        except Exception as e:
            pytest.skip(f"Platform API get_major_leak_num_min_sensors not available: {e}")
        # The platform API server returns {"res": null} for an unimplemented method.
        if min_n is None:
            pytest.skip("Platform API get_major_leak_num_min_sensors not implemented")

        self.expect(isinstance(min_n, int) and not isinstance(min_n, bool),
                    f"get_major_leak_num_min_sensors() should return int, got {min_n!r}")
        if isinstance(min_n, int):
            if min_n == 0:
                logger.info("Platform returns MIN-N=0 - count-based MAJOR rule is disabled by default")
            else:
                self.expect(min_n >= 2,
                            f"get_major_leak_num_min_sensors()={min_n} must be 0 (rule off) "
                            f"or an integer >= 2")
