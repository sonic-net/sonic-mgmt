"""Platform API tests for the Liquid Cooling Leakage class."""
import logging
import pytest


from tests.common.helpers.platform_api import liquid_cooling, leak_sensor, leak_sensor_test
from tests.common.helpers.liquid_leakage_control_test_helper import is_liquid_cooling_system_supported
from .platform_api_test_base import PlatformApiTestBase
from tests.common.platform.device_utils import platform_api_conn    # noqa: F401
from tests.common.platform.device_utils import start_platform_api_service    # noqa: F401

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.device_type('physical')
]


@pytest.fixture(scope="module", autouse=True)
def skip_if_not_liquid_cooled(duthosts, enum_rand_one_per_hwsku_hostname):
    """Skip the module if the DUT does not support liquid cooling."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if not is_liquid_cooling_system_supported(duthost):
        out = duthost.shell(
            "python3 -c 'from sonic_platform.chassis import Chassis; "
            "print(Chassis().is_liquid_cooled())'",
            module_ignore_errors=True)
        if out.get('stdout', '').strip() != 'True':
            pytest.skip("Chassis is not liquid-cooled")


class TestLiquidCoolingLeakage(PlatformApiTestBase):
    ''' Platform API test cases for the Liquid Cooling Leakage class'''

    num_leak_sensors = None

    @pytest.fixture(scope="function", autouse=True)
    def setup(self, platform_api_conn):  # noqa: F811
        """Resolve number of leak sensors from the platform API; skip if unavailable or 0."""
        try:
            self.num_leak_sensors = liquid_cooling.get_num_leak_sensors(platform_api_conn)
        except Exception as e:
            pytest.skip(f"Platform API get_num_leak_sensors not available: {e}")
        if not self.num_leak_sensors:
            pytest.skip("No leak sensors reported by platform API")

    def test_get_name(self, platform_api_conn):    # noqa: F811
        for leak_sensor_id in range(self.num_leak_sensors):
            name = leak_sensor.get_name(platform_api_conn, leak_sensor_id)
            if self.expect(name is not None, f"Unable to retrieve leak sensor {leak_sensor_id} name"):
                self.expect(isinstance(name, str) and len(name) > 0,
                            f"leakage{leak_sensor_id} name must be a non-empty string, got {name!r}")
        self.assert_expectations()

    def test_is_leak(self, platform_api_conn):    # noqa: F811
        for leak_sensor_id in range(self.num_leak_sensors):
            is_leak = leak_sensor.is_leak(platform_api_conn, leak_sensor_id)
            if self.expect(is_leak is not None, f"Unable to retrieve leak sensor {leak_sensor_id} is_leak"):
                self.expect(isinstance(is_leak, bool),
                            f"The value type of leakage{leak_sensor_id} is not bool")
                self.expect(is_leak is False,
                            f"leakage{leak_sensor_id} reports a leak (is_leak=True)")
        self.assert_expectations()

    def test_get_leak_sensor_status(self, platform_api_conn):    # noqa: F811
        leak_sensor_status_list = liquid_cooling.get_leak_sensor_status(platform_api_conn)
        if leak_sensor_status_list:
            details = []
            for idx, sensor in enumerate(leak_sensor_status_list):
                sensor_name = getattr(sensor, 'name', None) or getattr(sensor, 'sensor_name', None)
                sensor_status = getattr(sensor, 'status', None) or getattr(sensor, 'leak_sensor_status', None)
                sensor_is_leak = getattr(sensor, 'is_leak', None)
                details.append(
                    f"[{idx}] type={type(sensor).__name__} "
                    f"name={sensor_name!r} status={sensor_status!r} "
                    f"is_leak={sensor_is_leak!r} repr={sensor!r}"
                )
            self.expect(
                False,
                "There is a leak sensor with active status:\n{}".format("\n".join(details))
            )
        self.assert_expectations()

    def test_get_all_leak_sensors(self, platform_api_conn):    # noqa: F811
        api_leak_sensor_list = liquid_cooling.get_all_leak_sensors(platform_api_conn)
        logger.info(f"Leak sensor list: {api_leak_sensor_list}")
        assert len(api_leak_sensor_list) == self.num_leak_sensors, \
            f"Leak sensor list length mismatch, expected: {self.num_leak_sensors}, actual: {len(api_leak_sensor_list)}"

    @pytest.fixture(scope="function")
    def leak_test_injection(self, platform_api_conn):    # noqa: F811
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

    def test_is_leak_test_supported(self, platform_api_conn, leak_test_injection):    # noqa: F811
        # The fixture skips unsupported platforms, so the API must report support here
        self.expect(leak_sensor_test.is_leak_test_supported(platform_api_conn) is True,
                    "is_leak_test_supported() should return True on a platform that passed the fixture")
        self.assert_expectations()

    @pytest.mark.disable_loganalyzer
    def test_set_test_leak_unknown_sensor(self, platform_api_conn, leak_test_injection):    # noqa: F811
        """An unknown sensor name must return False rather than raise."""
        unknown = "no_such_leak_sensor"
        self.expect(leak_sensor_test.set_test_leak(platform_api_conn, unknown, True) is False,
                    "set_test_leak() on an unknown sensor should return False")
        self.expect(leak_sensor_test.is_test_leak_enabled(platform_api_conn, unknown) is False,
                    "is_test_leak_enabled() on an unknown sensor should return False")
        self.assert_expectations()

    @pytest.mark.disable_loganalyzer
    def test_clear_test_leaks(self, platform_api_conn, leak_test_injection):    # noqa: F811
        """clear_test_leaks() withdraws every injection, and is a no-op when none is injected."""
        self.expect(leak_sensor_test.clear_test_leaks(platform_api_conn) is True,
                    "clear_test_leaks() should return True when nothing is injected")

        names = [leak_sensor.get_name(platform_api_conn, i) for i in range(self.num_leak_sensors)]
        # Some platforms fix the severity per sensor, so inject with one the sensor accepts
        injected = []
        for name in names:
            severities = leak_sensor_test.get_supported_test_leak_severities(platform_api_conn, name)
            if severities and leak_sensor_test.set_test_leak(
                    platform_api_conn, name, True, severity=severities[0]) is True:
                injected.append(name)
        if not injected:
            pytest.skip("No leak sensor accepted a test leak injection")
        for name in injected:
            self.expect(leak_sensor_test.is_test_leak_enabled(platform_api_conn, name) is True,
                        f"is_test_leak_enabled({name}) should be True before clear_test_leaks()")
        self.expect(leak_sensor_test.clear_test_leaks(platform_api_conn) is True,
                    "clear_test_leaks() should return True")
        for name in injected:
            self.expect(leak_sensor_test.is_test_leak_enabled(platform_api_conn, name) is False,
                        f"is_test_leak_enabled({name}) should be False after clear_test_leaks()")
        self.assert_expectations()
