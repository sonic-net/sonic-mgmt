import base64
import json
import logging
import os
import pytest
import random
import time
import re
from pkg_resources import parse_version
from tests.common import config_reload
from tests.common.utilities import wait_until
from tests.common.mellanox_data import SWITCH_MODELS, is_mellanox_device
from tests.common.helpers.assertions import pytest_require
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
from tests.common.helpers.thermal_control_test_helper import disable_thermal_policy     # noqa F401
from .device_mocker import device_mocker_factory        # noqa F401
from tests.common.helpers.assertions import pytest_assert
from tests.common.fixtures.duthost_utils import check_pdb_support
from tests.common.helpers.sonic_db import redis_cli_command

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.device_type('physical')
]

logger = logging.getLogger(__name__)

HEALTH_TABLE_NAME = 'SYSTEM_HEALTH_INFO'

BASE_DIR = os.path.dirname(os.path.realpath(__file__))
FILES_DIR = os.path.join(BASE_DIR, 'files')
DUT_CONFIG_FILE = '/usr/share/sonic/device/{}/system_health_monitoring_config.json'
DUT_CONFIG_BACKUP_FILE = '/usr/share/sonic/device/{}/system_health_monitoring_config.json.bak'
DEVICE_CHECK_CONFIG_FILE = 'device_check.json'
EXTERNAL_CHECK_CONFIG_FILE = 'external_check.json'
IGNORE_ASIC_CHECK_CONFIG_FILE = 'ignore_asic_check.json'
IGNORE_FAN_CHECK_CONFIG_FILE = 'ignore_fan_check.json'
IGNORE_PSU_CHECK_CONFIG_FILE = 'ignore_psu_check.json'
IGNORE_DEVICE_CHECK_CONFIG_FILE = 'ignore_device_check.json'
IGNORE_DEVICE_CHECK_CFG_PL = 'ignore_device_check_{}.json'
EXTERNAL_CHECKER_MOCK_FILE = 'mock_valid_external_checker.txt'

DEFAULT_BOOT_TIMEOUT = 300
DEFAULT_INTERVAL = 62
FAST_INTERVAL = 10
THERMAL_CHECK_INTERVAL = 70
PSU_CHECK_INTERVAL = FAST_INTERVAL + 5
LED_CHECK_INTERVAL = 5
LED_WAIT_TIMEOUT = 60
WAIT_TIMEOUT = 180
# Default polling_interval on BMC is 300s; healthd reloads config only on the next loop.
BMC_EXTERNAL_CHECKER_WAIT_TIMEOUT = 300
STATE_DB = 6

SERVICE_EXPECT_STATUS_DICT = {
    'System': 'Running',
    'Process': 'Running',
    'Filesystem': 'Accessible',
    'Program': 'Status ok'
}
SUMMARY_OK = 'OK'
SUMMARY_NOT_OK = 'Not OK'

EXPECT_FAN_MISSING = '{} is missing'
EXPECT_FAN_BROKEN = '{} is broken'
EXPECT_FAN_INVALID_SPEED = '{} speed is out of range'
EXPECT_FAN_INVALID_DIRECTION = '{} direction'
EXPECT_ASIC_HOT = 'ASIC temperature is too hot'
EXPECT_PSU_MISSING = '{} is missing or not available'
EXPECT_PSU_NO_POWER = '{} is out of power'
EXPECT_PSU_HOT = '{} temperature is too hot'
EXPECT_PSU_INVALID_VOLTAGE = '{} voltage is out of range'
EXPECT_PDB_MISSING = '{} is missing or not available'
EXPECT_PDB_NO_POWER = '{} is out of power'

DEFAULT_LED_CONFIG = {
    'fault': 'red',
    'normal': 'green',
    'booting': 'red'
}


@pytest.fixture(autouse=True, scope="module")
def check_image_version(duthosts, enum_rand_one_per_hwsku_hostname):
    """Skip the test for unsupported images."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pytest_require(parse_version(duthost.kernel_version) > parse_version('4.9.0'),
                   "Test not supported for 201911 images. Skipping the test")
    yield


@pytest.fixture(autouse=True, scope='module')
def config_reload_after_tests(duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    yield
    config_reload(duthost)


@pytest.fixture(autouse=True, scope="module")
def fast_system_health_polling(duthosts, enum_rand_one_per_hwsku_hostname,
                               check_image_version, config_reload_after_tests):
    """Use fast polling for the module, then restore the original health policy.

    ConfigFileContext reloads policy on the next healthd cycle. Restart once
    here so an existing platform interval (300s on BMC) cannot outlast a test's
    timeout. Per-test contexts then restore this fast module-level baseline.
    Depend on config_reload_after_tests so policy restoration precedes reload.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    config_path = DUT_CONFIG_FILE.format(duthost.facts['platform'])
    original = base64.b64decode(duthost.slurp(src=config_path)['content']).decode('utf-8')
    config = json.loads(original)
    config['polling_interval'] = FAST_INTERVAL

    try:
        duthost.copy(content=json.dumps(config, indent=4), dest=config_path)
        duthost.command('systemctl restart system-health.service')
        wait_system_health_boot_up(duthost)
        yield
    finally:
        # Also restore if setup fails after changing the config. Keep this
        # backup separate from the .bak used by per-test ConfigFileContext.
        duthost.copy(content=original, dest=config_path)
        duthost.command('systemctl restart system-health.service')
        wait_system_health_boot_up(duthost)


@pytest.fixture(scope="function")
def ignore_log_analyzer_by_vendor(request, duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    asic_type = duthost.facts["asic_type"]
    ignore_asic_list = request.param
    if asic_type not in ignore_asic_list:
        loganalyzer = LogAnalyzer(
            ansible_host=duthost, marker_prefix=request.node.name)
        loganalyzer.load_common_config()
        marker = loganalyzer.init()
        yield
        loganalyzer.analyze(marker)
    else:
        yield


def test_service_checker(duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    wait_system_health_boot_up(duthost)
    check_system_health_led_info(duthost)
    with ConfigFileContext(duthost, os.path.join(FILES_DIR, IGNORE_DEVICE_CHECK_CONFIG_FILE)):
        processes_status = duthost.all_critical_process_status()
        expect_error_dict = {}
        for container_name, processes in list(processes_status.items()):
            if processes["status"] is False or len(processes["exited_critical_process"]) > 0:
                for process_name in processes["exited_critical_process"]:
                    expect_error_dict[process_name] = '{}:{} is not running'.format(
                        container_name, process_name)

        if expect_error_dict:
            logger.info('Verify data in redis')
            for name, error in list(expect_error_dict.items()):
                result = wait_until(
                    WAIT_TIMEOUT, 10, 2, check_system_health_info, duthost, name, error)
                value = redis_get_field_value(
                    duthost, STATE_DB, HEALTH_TABLE_NAME, name)
                assert result is True, 'Expect error {}, got {}'.format(
                    error, value)

        expect_summary = SUMMARY_OK if not expect_error_dict else SUMMARY_NOT_OK
        polling_interval = get_system_health_config(
            duthost, 'polling_interval', FAST_INTERVAL)
        result = wait_until(
            WAIT_TIMEOUT, min(polling_interval, 10), polling_interval,
            check_system_health_info, duthost, 'summary', expect_summary)
        # Output the content of whole SYSTEM_HEALTH_INFO table for easy debug when test case failed.
        table_output = redis_get_system_health_info(
            duthost, STATE_DB, HEALTH_TABLE_NAME)
        assert result is True, 'Expect summary {}, got {}'.format(
            expect_summary, table_output)
        check_system_health_led_info(duthost)


@pytest.mark.disable_loganalyzer
def test_service_checker_with_process_exit(duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    wait_system_health_boot_up(duthost)

    platform = duthost.facts["platform"]
    platform_cfg_name = IGNORE_DEVICE_CHECK_CFG_PL.format(platform)
    platform_cfg_local_path = os.path.join(FILES_DIR, platform_cfg_name)
    default_cfg_local_path = os.path.join(FILES_DIR, IGNORE_DEVICE_CHECK_CONFIG_FILE)

    if os.path.isfile(platform_cfg_local_path):
        use_local_cfg_path = platform_cfg_local_path
        logging.info(f"Found platform specific ignore config: {platform_cfg_name}, use it.")
    else:
        use_local_cfg_path = default_cfg_local_path
        logging.info(f"No {platform_cfg_name}, fallback to {IGNORE_DEVICE_CHECK_CONFIG_FILE}")

    # On BMC platforms healthd polls every 300s, so derive a longer wait from the configured
    # polling_interval to cross a poll loop boundary. Other platforms keep the original WAIT_TIMEOUT.
    polling_interval = get_system_health_config(duthost, 'polling_interval', FAST_INTERVAL)
    wait_timeout = (
        max(WAIT_TIMEOUT, polling_interval * 2)
        if duthost.is_bmc()
        else WAIT_TIMEOUT
    )
    with ConfigFileContext(duthost, use_local_cfg_path):
        processes_status = duthost.all_critical_process_status()
        containers = [x for x in list(processes_status.keys()) if "syncd" not in x and "database" not in x and
                      "bgp" not in x and "swss" not in x]
        logging.info('Test containers: {}'.format(containers))
        random.shuffle(containers)
        for container in containers:
            running_critical_process = processes_status[container]['running_critical_process']
            if not running_critical_process:
                continue

            critical_process = random.sample(running_critical_process, 1)[0]
            with ProcessExitContext(duthost, container, critical_process):
                # use wait_until to check if SYSTEM_HEALTH_INFO has expected content
                # avoid waiting for too long or DEFAULT_INTERVAL is not long enough to refresh db
                category = '{}:{}'.format(container, critical_process)
                expected_values = ["Process '{}' in container '{}' is not running".format(critical_process, container),
                                   "'{}' is not running".format(critical_process)]
                result = wait_until(wait_timeout, 10, 2, check_system_health_info_any_of, duthost, category,
                                    expected_values)

                assert result is True, '{} is not recorded'.format(
                    critical_process)
                summary_result = wait_until(
                    WAIT_TIMEOUT, 10, 2, check_system_health_info, duthost, 'summary', SUMMARY_NOT_OK)
                summary = redis_get_field_value(
                    duthost, STATE_DB, HEALTH_TABLE_NAME, 'summary')
                assert summary_result is True, 'Expect summary {}, got {}'.format(
                    SUMMARY_NOT_OK, summary)
                led_result = wait_until(
                    LED_WAIT_TIMEOUT, LED_CHECK_INTERVAL, 0,
                    check_system_health_led_info, duthost
                )
                if not led_result:
                    system_health_summary = duthost.shell(
                        'show system-health summary'
                    )['stdout']
                    pytest.fail(
                        'System status LED did not converge to expected fault '
                        'color in {} seconds. Latest summary:\n{}'.format(
                            LED_WAIT_TIMEOUT, system_health_summary
                        )
                    )
            break


def _get_device_mock_capabilities(duthost):
    """Return (support_mock_asic, support_psu, support_fan) for the given DUT."""
    if duthost.facts['asic_type'] != 'mellanox':
        return True, True, True
    platform_data = SWITCH_MODELS[duthost.facts['platform']]
    return False, platform_data['psus']['number'] > 0, platform_data['fans']['number'] > 0


@pytest.mark.disable_loganalyzer
def test_device_checker(duthosts, enum_rand_one_per_hwsku_hostname,
                        device_mocker_factory, request):  # noqa F811
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    support_mock_asic, support_psu, support_fan = _get_device_mock_capabilities(duthost)
    if not any([support_mock_asic, support_psu, support_fan]):
        pytest.skip("Device does not support mock asic, psu, or fan")

    device_mocker = device_mocker_factory(duthost)
    request.getfixturevalue("disable_thermal_policy")
    wait_system_health_boot_up(duthost)
    with ConfigFileContext(duthost, os.path.join(FILES_DIR, DEVICE_CHECK_CONFIG_FILE)):
        time.sleep(DEFAULT_INTERVAL)

        asic_mock_result = 'not support asic mock'
        if support_mock_asic:
            asic_mock_result = device_mocker.mock_asic_temperature(False)
        asic_expect_value = EXPECT_ASIC_HOT

        psu_mock_result, psu_name = device_mocker.mock_psu_presence(False)
        psu_expect_value = EXPECT_PSU_MISSING.format(psu_name)

        if asic_mock_result and psu_mock_result:
            logger.info('Mocked ASIC overheated')
            logger.info('Mocked PSU absence for {}'.format(psu_name))
            logger.info('Waiting for mock ASIC/PSU state to appear in STATE_DB')
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_system_health_info, duthost, psu_name, psu_expect_value), \
                'Mock PSU absence, expect {}, but got {}'.format(
                    psu_expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, psu_name))
            if support_mock_asic:
                value = redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, 'ASIC')
                assert value and asic_expect_value in value, \
                    'Mock ASIC temperature overheated, expect {}, but got {}'.format(asic_expect_value, value)

        if support_mock_asic:
            asic_mock_result = device_mocker.mock_asic_temperature(True)
        psu_mock_result, psu_name = device_mocker.mock_psu_presence(True)
        if asic_mock_result and psu_mock_result:
            logger.info('Mocked ASIC normal temperatue')
            logger.info('Mocked PSU presence for {}'.format(psu_name))
            logger.info('Waiting for mock ASIC/PSU state to clear in STATE_DB')
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_equal, duthost, psu_name, psu_expect_value), \
                'Mock PSU presence, but it is still absence'
            if support_mock_asic:
                value = redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, 'ASIC')
                assert not value or asic_expect_value not in value, \
                    'Mock ASIC normal temperature, but it is still overheated'

        fan_mock_result, fan_name = device_mocker.mock_fan_presence(False)
        fan_expect_value = EXPECT_FAN_MISSING.format(fan_name)
        psu_mock_result, psu_name = device_mocker.mock_psu_status(False)
        psu_expect_value = EXPECT_PSU_NO_POWER.format(psu_name)
        if fan_mock_result and psu_mock_result:
            logger.info('Mocked fan absence {}'.format(fan_name))
            logger.info('Mocked PSU no power for {}'.format(psu_name))
            logger.info('Waiting for mock fan/PSU state to appear in STATE_DB')
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_system_health_info, duthost, fan_name, fan_expect_value), \
                'Mock fan absence, expect {}, but got {}'.format(
                    fan_expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, fan_name))
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_system_health_info, duthost, psu_name, psu_expect_value), \
                'Mock PSU no power, expect {}, but got {}'.format(
                    psu_expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, psu_name))

        fan_mock_result, fan_name = device_mocker.mock_fan_presence(True)
        psu_mock_result, psu_name = device_mocker.mock_psu_status(True)
        if fan_mock_result and psu_mock_result:
            logger.info('Mocked fan presence for {}'.format(fan_name))
            logger.info('Mocked PSU good power for {}'.format(psu_name))
            logger.info('Waiting for mock fan/PSU state to clear in STATE_DB')
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_equal, duthost, fan_name, fan_expect_value), \
                'Mock fan presence, but it still report absence'
            assert wait_until(THERMAL_CHECK_INTERVAL + PSU_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_equal, duthost, psu_name, psu_expect_value), \
                'Mock PSU power good, but it is still out of power'

        fan_mock_result, fan_name = device_mocker.mock_fan_status(False)
        fan_expect_value = EXPECT_FAN_BROKEN.format(fan_name)
        psu_mock_result, psu_name = device_mocker.mock_psu_temperature(False)
        psu_expect_value = EXPECT_PSU_HOT.format(psu_name)
        if fan_mock_result and psu_mock_result:
            logger.info('Mocked fan broken for {}'.format(fan_name))
            logger.info('Mocked PSU overheated for {}'.format(psu_name))
            logger.info('Waiting for mock fan/PSU state to appear in STATE_DB')
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_system_health_info, duthost, fan_name, fan_expect_value), \
                'Mock fan broken, expect {}, but got {}'.format(
                    fan_expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, fan_name))
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_contains, duthost, psu_name, psu_expect_value), \
                'Mock PSU overheated, expect {}, but got {}'.format(
                    psu_expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, psu_name))

        fan_mock_result, fan_name = device_mocker.mock_fan_status(True)
        psu_mock_result, psu_name = device_mocker.mock_psu_temperature(True)
        if fan_mock_result and psu_mock_result:
            logger.info('Mocked fan good for {}'.format(fan_name))
            logger.info(
                'Mocked PSU normal temperature for {}'.format(psu_name))
            logger.info('Waiting for mock fan/PSU state to clear in STATE_DB')
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_equal, duthost, fan_name, fan_expect_value), \
                'Mock fan normal, but it still report broken'
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_contains, duthost, psu_name, psu_expect_value), \
                'Mock PSU normal temperature, but it is still overheated'

        fan_mock_result, fan_name = device_mocker.mock_fan_direction(False)
        expect_value = EXPECT_FAN_INVALID_DIRECTION.format(fan_name)
        if fan_mock_result:
            logger.info('Mocked fan invalid direction for {}'.format(fan_name))
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_contains, duthost, fan_name, expect_value), \
                'Mock fan invalid direction, expect {}, but got {}'.format(
                    expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, fan_name))

        fan_mock_result, fan_name = device_mocker.mock_fan_direction(True)
        if fan_mock_result:
            logger.info('Mocked fan valid direction for {}'.format(fan_name))
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_contains, duthost, fan_name, expect_value), \
                'Mock fan valid direction, but it is still invalid'

        mock_result, psu_name = device_mocker.mock_psu_voltage(False)
        expect_value = EXPECT_PSU_INVALID_VOLTAGE.format(psu_name)
        if mock_result:
            logger.info('Mocked PSU bad voltage for {}'.format(psu_name))
            assert wait_until(PSU_CHECK_INTERVAL, 5, 2,
                              check_health_field_contains, duthost, psu_name, expect_value), \
                'Mock PSU invalid voltage, expect {}, but got {}'.format(
                    expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, psu_name))

        mock_result, psu_name = device_mocker.mock_psu_voltage(True)
        if mock_result:
            logger.info('Mocked PSU good voltage for {}'.format(psu_name))
            assert wait_until(FAST_INTERVAL, 5, 2,
                              check_health_field_not_contains, duthost, psu_name, expect_value), \
                'Mock PSU good voltage, but it is still invalid'


@pytest.mark.disable_loganalyzer
def test_pdb_device_checker(duthosts, enum_rand_one_per_hwsku_hostname,
                            device_mocker_factory, disable_thermal_policy):        # noqa F811
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if not check_pdb_support(duthost):
        pytest.skip("Device does not support PDB")
    device_mocker = device_mocker_factory(duthost)
    wait_system_health_boot_up(duthost)
    with ConfigFileContext(duthost, os.path.join(FILES_DIR, DEVICE_CHECK_CONFIG_FILE)):
        time.sleep(DEFAULT_INTERVAL)

        pdb_mock_result, pdb_name = device_mocker.mock_pdb_presence(False)
        pdb_expect_value = f'{pdb_name} is missing or not available'
        if pdb_mock_result:
            logger.info(f'Mocked PDB absence for {pdb_name}')
            logger.info(f'Waiting {THERMAL_CHECK_INTERVAL} seconds for it to take effect')
            time.sleep(THERMAL_CHECK_INTERVAL)
            value = redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, pdb_name)
            assert value and pdb_expect_value == value, \
                f'Mock PDB absence, expect {pdb_expect_value}, but got {value}'
        else:
            logger.warning("Skipping PDB absence validation because presence mocking is unsupported for %s",
                           pdb_name or "the detected PDB")

        pdb_mock_result, pdb_name = device_mocker.mock_pdb_presence(True)
        if pdb_mock_result:
            logger.info(f'Mocked PDB presence for {pdb_name}')
            logger.info(f'Waiting {THERMAL_CHECK_INTERVAL} seconds for it to take effect')
            time.sleep(THERMAL_CHECK_INTERVAL)
            value = redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, pdb_name)
            assert not value or pdb_expect_value != value, \
                'Mock PDB presence, but it is still absence'
        else:
            logger.warning("Skipping PDB presence recovery validation because presence mocking is unsupported for %s",
                           pdb_name or "the detected PDB")

        pdb_mock_result, pdb_name = device_mocker.mock_pdb_status(False)
        pdb_expect_value = f'{pdb_name} is out of power'
        if pdb_mock_result:
            logger.info(f'Mocked PDB no power for {pdb_name}')
            logger.info(f'Waiting {THERMAL_CHECK_INTERVAL} seconds for it to take effect')
            time.sleep(THERMAL_CHECK_INTERVAL)
            value = redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, pdb_name)
            assert value and pdb_expect_value == value, \
                f'Mock PDB no power, expect {pdb_expect_value}, but got {value}'

        pdb_mock_result, pdb_name = device_mocker.mock_pdb_status(True)
        if pdb_mock_result:
            logger.info(f'Mocked PDB good power for {pdb_name}')
            logger.info(f'Waiting {THERMAL_CHECK_INTERVAL} seconds for it to take effect')
            time.sleep(THERMAL_CHECK_INTERVAL)
            value = redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, pdb_name)
            assert not value or pdb_expect_value != value, \
                'Mock PDB power good, but it is still out of power'

        health_detail = duthost.shell('show system-health detail')['stdout']
        pdb_type_pattern = re.compile(r'PDB\s+\d+.*\bPDB\b', re.IGNORECASE)
        pdb_type_lines = [line for line in health_detail.splitlines()
                          if pdb_type_pattern.search(line)]
        logger.info(f'PDB entries in system-health detail: {pdb_type_lines}')
        assert len(pdb_type_lines) > 0, \
            "Expected PDB entries with Type=PDB in 'show system-health detail' but found none"


def test_external_checker(duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    wait_system_health_boot_up(duthost)
    with ConfigFileContext(duthost, os.path.join(FILES_DIR, EXTERNAL_CHECK_CONFIG_FILE)):
        duthost.copy(src=os.path.join(FILES_DIR, EXTERNAL_CHECKER_MOCK_FILE),
                     dest=os.path.join('/tmp', EXTERNAL_CHECKER_MOCK_FILE))
        # use wait_until to check if SYSTEM_HEALTH_INFO has expected content
        # avoid waiting for too long or DEFAULT_INTERVAL is not long enough to refresh db
        external_checker_timeout = (
            BMC_EXTERNAL_CHECKER_WAIT_TIMEOUT
            if duthost.is_bmc()
            else WAIT_TIMEOUT
        )
        result = wait_until(external_checker_timeout, 10, 2, check_system_health_info,
                            duthost, 'ExternalService', 'Service is not working')
        assert result is True, 'External checker does not work'
        value = redis_get_field_value(
            duthost, STATE_DB, HEALTH_TABLE_NAME, 'ExternalDevice')
        assert value == 'Device is broken', 'External checker does not work, value={}'.format(
            value)


@pytest.mark.disable_loganalyzer
@pytest.mark.parametrize('ignore_log_analyzer_by_vendor', [['mellanox']], indirect=True)
def test_system_health_config(duthosts, enum_rand_one_per_hwsku_hostname,
                              device_mocker_factory, ignore_log_analyzer_by_vendor):  # noqa F811
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    support_mock_asic, support_psu, support_fan = _get_device_mock_capabilities(duthost)
    if not any([support_mock_asic, support_psu, support_fan]):
        pytest.skip("Device does not support mock asic, psu, or fan")

    device_mocker = device_mocker_factory(duthost)
    wait_system_health_boot_up(duthost)
    if support_fan:
        logger.info(
            'Ignore fan check, verify there is no error information about fan')
        with ConfigFileContext(duthost, os.path.join(FILES_DIR, IGNORE_FAN_CHECK_CONFIG_FILE)):
            time.sleep(DEFAULT_INTERVAL)
            mock_result, fan_name = device_mocker.mock_fan_presence(False)
            expect_value = EXPECT_FAN_MISSING.format(fan_name)
            if mock_result:
                assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                                  check_health_field_not_equal, duthost, fan_name, expect_value), \
                    'Fan check is still performed after it is configured to be ignored'

    if support_mock_asic:
        logger.info(
            'Ignore ASIC check, verify there is no error information about ASIC')
        with ConfigFileContext(duthost, os.path.join(FILES_DIR, IGNORE_ASIC_CHECK_CONFIG_FILE)):
            time.sleep(FAST_INTERVAL)
            mock_result = device_mocker.mock_asic_temperature(False)
            expect_value = EXPECT_ASIC_HOT
            if mock_result:
                def _check_asic_is_ignored(duthost):
                    value = redis_get_field_value(
                        duthost, STATE_DB, HEALTH_TABLE_NAME, 'ASIC')
                    return not value or expect_value not in value
                assert wait_until(DEFAULT_INTERVAL, FAST_INTERVAL, 0, _check_asic_is_ignored, duthost), \
                    'ASIC check is still performed after it is configured to be ignored'

    if support_psu:
        logger.info(
            'Ignore PSU check, verify there is no error information about psu')
        with ConfigFileContext(duthost, os.path.join(FILES_DIR, IGNORE_PSU_CHECK_CONFIG_FILE)):
            time.sleep(FAST_INTERVAL)
            mock_result, psu_name = device_mocker.mock_psu_presence(False)
            expect_value = EXPECT_PSU_MISSING.format(psu_name)
            if mock_result:
                def _check_psu_is_ignored(duthost, psu_name):
                    value = redis_get_field_value(
                        duthost, STATE_DB, HEALTH_TABLE_NAME, psu_name)
                    return not value or expect_value != value

                assert wait_until(DEFAULT_INTERVAL, FAST_INTERVAL, 0, _check_psu_is_ignored, duthost, psu_name), \
                    'PSU check is still performed after it is configured to be ignored'


@pytest.mark.disable_loganalyzer
def test_device_fan_speed_checker(duthosts, enum_rand_one_per_hwsku_hostname,
                                  device_mocker_factory, request):  # noqa F811
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    _, _, support_fan = _get_device_mock_capabilities(duthost)
    if not support_fan:
        pytest.skip("Fan is not supported on this device")

    device_mocker = device_mocker_factory(duthost)
    request.getfixturevalue("disable_thermal_policy")
    wait_system_health_boot_up(duthost)
    with ConfigFileContext(duthost, os.path.join(FILES_DIR, DEVICE_CHECK_CONFIG_FILE)):
        time.sleep(DEFAULT_INTERVAL)

        fan_mock_result, fan_name = device_mocker.mock_fan_speed(False)
        fan_expect_value = EXPECT_FAN_INVALID_SPEED.format(fan_name)

        if fan_mock_result:
            logger.info('Mocked invalid fan speed for {}'.format(fan_name))
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_contains, duthost, fan_name, fan_expect_value), \
                'Mock fan invalid speed, expect {}, but got {}'.format(
                    fan_expect_value,
                    redis_get_field_value(duthost, STATE_DB, HEALTH_TABLE_NAME, fan_name))

        fan_mock_result, fan_name = device_mocker.mock_fan_speed(True)
        if fan_mock_result:
            logger.info('Mocked valid fan speed for {}'.format(fan_name))
            assert wait_until(THERMAL_CHECK_INTERVAL, 10, 2,
                              check_health_field_not_contains, duthost, fan_name, fan_expect_value), \
                'Mock fan valid speed, expect {}, but it still report invalid speed'.format(fan_expect_value)


def wait_system_health_boot_up(duthost):
    boot_timeout = get_system_health_config(
        duthost, 'boot_timeout', DEFAULT_BOOT_TIMEOUT)
    assert wait_until(boot_timeout, 10, 0, redis_table_exists, duthost, STATE_DB, HEALTH_TABLE_NAME), \
        'System health service is not working'


def get_system_health_config(duthost, key, default):
    try:
        platform_str = duthost.facts['platform']
        config_file = DUT_CONFIG_FILE.format(platform_str)
        cmd = 'cat {}'.format(config_file)
        output = duthost.shell(cmd)
        content = output['stdout'].strip()

        # For mellanox devices, both amber and red are displayed as red in the show system-health summary output
        if is_mellanox_device(duthost):
            content = content.replace('amber', 'red')

        json_obj = json.loads(content)
        return json_obj[key]
    except Exception:
        return default


def redis_table_exists(duthost, db_id, key):
    cmd = redis_cli_command(duthost, db_id, use_tcp=False) + ' --raw EXISTS \"{}\"'.format(key)
    logger.info('Checking if table exists in redis with cmd: {}'.format(cmd))
    output = duthost.shell(cmd)
    content = output['stdout'].strip()
    return content != '0'


def redis_get_field_value(duthost, db_id, key, field_name):
    cmd = redis_cli_command(duthost, db_id, use_tcp=False) + ' --raw HGET \"{}\" \"{}\"'.format(
        key, field_name)
    logger.info('Getting field value from redis with cmd: {}'.format(cmd))
    output = duthost.shell(cmd)
    content = output['stdout'].strip()
    return content


def redis_get_system_health_info(duthost, db_id, key):
    cmd = redis_cli_command(duthost, db_id, use_tcp=False) + ' --raw HGETALL \"{}\"'.format(key)
    output = duthost.shell(cmd)['stdout'].strip()
    return output


def check_system_health_info_any_of(duthost, category, expected_values):
    value = redis_get_field_value(
        duthost, STATE_DB, HEALTH_TABLE_NAME, category)
    for expected_value in expected_values:
        if value == expected_value:
            return True

    return False


def check_system_health_info(duthost, category, expected_value):
    value = redis_get_field_value(
        duthost, STATE_DB, HEALTH_TABLE_NAME, category)
    return value == expected_value


def check_health_field_contains(duthost, field, expected):
    """Check that STATE_DB HEALTH_TABLE field contains expected substring."""
    value = redis_get_field_value(
        duthost, STATE_DB, HEALTH_TABLE_NAME, field)
    return bool(value) and expected in value


def check_health_field_not_contains(duthost, field, unexpected):
    """Check that STATE_DB HEALTH_TABLE field does NOT contain substring."""
    value = redis_get_field_value(
        duthost, STATE_DB, HEALTH_TABLE_NAME, field)
    return not value or unexpected not in value


def check_health_field_not_equal(duthost, field, unexpected):
    """Check that STATE_DB HEALTH_TABLE field is absent or != unexpected."""
    value = redis_get_field_value(
        duthost, STATE_DB, HEALTH_TABLE_NAME, field)
    return not value or value != unexpected


def _fetch_led_and_status(duthost):
    """Fetch system health summary and return (led_color_lower, status_dict)."""
    summary = duthost.shell('show system-health summary')['stdout']
    # Use [\w ]+ to capture multi-word colors like "blinking green"
    led_res = re.findall(r"System status LED\s+([\w ]+)", summary)
    led_status = led_res[0].strip().lower() if led_res else ""
    status_data = re.findall(r"(\w+):\s+Status:\s+(\w+)", summary)
    status_dict = {name: status for name, status in status_data}
    return led_status, status_dict


def check_system_health_led_info(duthost):
    # BMC platforms do not implement the system status LED chassis APIs, so
    # 'show system-health summary' fails on them. Skip the LED check there.
    if duthost.is_bmc():
        logger.warning(
            "Skipping system status LED check: BMC platform '%s' does not implement "
            "the system status LED APIs.", duthost.facts.get('platform'))
        return True

    led_cfg = get_system_health_config(duthost, "led_color", DEFAULT_LED_CONFIG)
    expected_normal = led_cfg["normal"].lower()
    not_normal = {color.lower() for key, color in led_cfg.items() if key != "normal"}

    # Cache the consistent snapshot captured inside the closure to avoid a
    # re-fetch that could observe a different value on a flapping LED.
    # last_observed is always updated so assertion messages show real state on timeout.
    consistent_snapshot = {}
    last_observed = {}

    def _led_consistent():
        led, status_dict = _fetch_led_and_status(duthost)
        last_observed['led'] = led
        last_observed['status_dict'] = status_dict
        all_ok = all(status == "OK" for status in status_dict.values())
        if led == expected_normal if all_ok else led in not_normal:
            consistent_snapshot['led'] = led
            consistent_snapshot['status_dict'] = status_dict
            return True
        return False

    # LED update by system-health daemon is asynchronous; wait for it to reflect current status
    result = wait_until(WAIT_TIMEOUT, 10, 0, _led_consistent)

    system_led_status = consistent_snapshot.get('led', last_observed.get('led', ''))
    status_dict = consistent_snapshot.get('status_dict', last_observed.get('status_dict', {}))
    logger.info(f"System status LED is {system_led_status}")
    logger.info(f"Status dict is {status_dict}")

    if all(status == "OK" for status in status_dict.values()):
        assert result and system_led_status == expected_normal, \
            f"System status LED is not the configured 'normal' color ({expected_normal}), but it is {system_led_status}"
    else:
        assert result and system_led_status in not_normal, \
            f"System status LED '{system_led_status}' does not match any colors defined in config: {not_normal}"

    return True


class ConfigFileContext:
    """
    Context class to help replace system health policy file and restore it automatically.
    """

    def __init__(self, dut, src):
        """
        Constructor of ConfigFileContext.
        :param dut: DUT object representing a SONiC switch under test.
        :param src: Local config file path.
        """
        self.dut = dut
        self.src = src
        platform_str = dut.facts['platform']
        self.origin_config = DUT_CONFIG_FILE.format(platform_str)
        self.backup_config = DUT_CONFIG_BACKUP_FILE.format(platform_str)

    def __enter__(self):
        """
        Back up original system health config and merge updates from source file.
        This should preserve platform-specific settings like led_color.
        :return:
        """
        self.dut.command(
            'mv -f {} {}'.format(self.origin_config, self.backup_config))

        output = self.dut.command('cat {}'.format(self.backup_config))
        origin = json.loads(output['stdout'])

        with open(self.src, 'r') as f:
            updates = json.load(f)

        # Preserve platform-specific settings if it exists in the original config
        if 'led_color' in origin:
            updates.pop('led_color', None)

        origin.update(updates)

        self.dut.copy(content=json.dumps(origin, indent=4), dest=self.origin_config)

    def __exit__(self, exc_type, exc_val, exc_tb):
        """
        Restore original system health config file.
        :param exc_type: Not used.
        :param exc_val: Not used.
        :param exc_tb: Not used.
        :return:
        """
        self.dut.command(
            'mv -f {} {}'.format(self.backup_config, self.origin_config))


class ProcessExitContext:
    def __init__(self, dut, container_name, process_name):
        self.dut = dut
        self.container_name = container_name
        self.process_name = process_name

    def __enter__(self):
        logging.info('Stopping {}:{}'.format(
            self.container_name, self.process_name))
        self.dut.command('docker exec -t {} bash -c "supervisorctl stop {}"'.format(
            self.container_name, self.process_name))

    def __exit__(self, exc_type, exc_val, exc_tb):
        logging.info('Starting {}:{}'.format(
            self.container_name, self.process_name))
        self.dut.command('docker exec -t {} bash -c "supervisorctl start {}"'.format(
            self.container_name, self.process_name))
        # check with delay in which the dockers can be restarted
        pytest_assert(wait_until(300, 20, 8, self.dut.critical_services_fully_started),
                      "Not all critical services are fully started")
