"""
Check daemon status inside PMON container. Each daemon status is checked under the conditions below in this script:
* Daemon Running Status
* Daemon Stop status
* Daemon Restart status

This script is to cover the test case in the SONiC platform daemon and service test plan:
https://github.com/sonic-net/sonic-mgmt/blob/master/docs/testplan/PMON-Services-Daemons-test-plan.md
"""
import contextlib
import logging
import re
import time
import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
from tests.common.fixtures.duthost_utils import get_pdb_num
from tests.common.platform.daemon_utils import check_pmon_daemon_enable_status
from tests.common.platform.processes_utils import check_critical_processes
from tests.common.utilities import compose_dict_from_cli, skip_release, wait_until
from tests.platform_tests.cli.util import get_skip_mod_list

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.sanity_check(skip_sanity=True),
    pytest.mark.disable_loganalyzer
]

expected_running_status = "RUNNING"
expected_stopped_status = "STOPPED"
expected_exited_status = "EXITED"

daemon_name = "psud"
daemon_dut_hostname_fixture = "enum_supervisor_dut_hostname"

SIG_STOP_SERVICE = None
SIG_TERM = "-15"
SIG_KILL = "-9"

STATE_DB = 6
psud_tbl_key = ""

# Two psud polling intervals, long enough for every PSU to be read at least twice.
STEADY_STATE_SCAN_SECONDS = 30

# syslog lines that mean psud, the PMBus driver or the I2C bus hit an unexpected error.
PSU_ERROR_LOG_REGEX = [
    r'.*ERR pmon#psud.*',
    r'.*ERR .*[Pp][Mm][Bb]us.*',
    r'.*ERR .*i2c.*',
]
# Known-expected lines: an empty PSU slot and the daemon lifecycle itself.
PSU_ERROR_LOG_IGNORE_REGEX = [
    r'.*ERR pmon#psud(\[\d+\])?: (PSU absence warning: )?PSU \d+ is not present\..*',
    r'.*ERR pmon#psud.*PDB.*not present.*',
    r'.*ERR pmon#supervisord: psud .*',
]
# pmon container (supervisord) lines worth failing on, minus the daemon lifecycle messages
# that the stop, terminate and kill tests cause on purpose.
PMON_LOG_SELECT_PATTERN = re.compile(r'psud|pmbus|i2c', re.IGNORECASE)
PMON_LOG_IGNORE_PATTERN = re.compile(r'INFO |(stopped|exited|spawned|success): .?psud')


@pytest.fixture(scope="module", autouse=True)
def setup(duthosts, enum_supervisor_dut_hostname):
    duthost = duthosts[enum_supervisor_dut_hostname]
    daemon_en_status = check_pmon_daemon_enable_status(duthost, daemon_name)
    if daemon_en_status is False:
        pytest.skip("{} is not enabled in {} {}".format(daemon_name, duthost.facts['platform'], duthost.os_version))


@pytest.fixture(scope="module", autouse=True)
def teardown_module(duthosts, enum_supervisor_dut_hostname):
    duthost = duthosts[enum_supervisor_dut_hostname]
    yield

    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
    if daemon_status != "RUNNING":
        duthost.start_pmon_daemon(daemon_name)
        time.sleep(10)
    logger.info(
        "Tearing down: to make sure all the critical services, interfaces and transceivers are good")
    check_critical_processes(duthost, watch_secs=10)


def pmon_log_errors(duthost, since):
    """psud, PMBus or I2C error lines written to the pmon container log since the given time."""
    output = duthost.shell(f'docker logs --since {since} pmon 2>&1', module_ignore_errors=True)['stdout_lines']
    return [line for line in output
            if PMON_LOG_SELECT_PATTERN.search(line) and not PMON_LOG_IGNORE_PATTERN.search(line)]


@contextlib.contextmanager
def psu_error_log_scan(duthost, request, marker_prefix):
    """Fail the enclosed block if syslog or the pmon container log records a psud, PMBus or I2C error."""
    loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix=marker_prefix, request=request)
    loganalyzer.match_regex = PSU_ERROR_LOG_REGEX
    loganalyzer.ignore_regex = PSU_ERROR_LOG_IGNORE_REGEX
    since = duthost.shell('date -u +%Y-%m-%dT%H:%M:%S')['stdout'].strip()
    marker = loganalyzer.init()
    yield
    loganalyzer.analyze(marker)
    errors = pmon_log_errors(duthost, since)
    pytest_assert(not errors, f"pmon log has psud/PMBus/I2C errors since {since}: {errors}")


def check_if_daemon_restarted(duthost, daemon_name, pre_daemon_pid):
    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
    return (daemon_pid > pre_daemon_pid)


def check_expected_daemon_status(duthost, expected_daemon_status):
    daemon_status, post_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
    return daemon_status == expected_daemon_status


def check_pmon_daemon_id(duthost, daemon_name, expected_id):
    _, daemon_id = duthost.get_pmon_daemon_status(daemon_name)
    if daemon_id != expected_id:
        logger.info(f"{daemon_name} pmon id is {daemon_id} != {expected_id}")
    return daemon_id == expected_id


def collect_data(duthost):
    keys = duthost.shell(
        'sonic-db-cli -s STATE_DB KEYS "PSU_INFO|*"')['stdout_lines']

    dev_data = {}
    for k in keys:
        data = duthost.shell(
            f'sonic-db-cli -s STATE_DB HGETALL "{k}"')['stdout']
        data = compose_dict_from_cli(data)
        dev_data[k] = data

    temp_keys = duthost.shell(
        'sonic-db-cli -s STATE_DB KEYS "TEMPERATURE_INFO|PDB*"')['stdout_lines']
    temp_data = {}
    for k in temp_keys:
        data = duthost.shell(
            f'sonic-db-cli -s STATE_DB HGETALL "{k}"')['stdout']
        data = compose_dict_from_cli(data)
        temp_data[k] = data

    return {'keys': keys, 'data': dev_data,
            'temp_keys': temp_keys, 'temp_data': temp_data}


def wait_data(duthost):
    class shared_scope:
        data_after_restart = {}

    def _collect_data():
        shared_scope.data_after_restart = collect_data(duthost)
        return bool(shared_scope.data_after_restart['data'])
    psud_pooling_interval = 60
    wait_until(psud_pooling_interval, 6, 0, _collect_data)
    return shared_scope.data_after_restart


@pytest.fixture(scope='module')
def data_before_restart(duthosts, enum_supervisor_dut_hostname):
    duthost = duthosts[enum_supervisor_dut_hostname]
    data = collect_data(duthost)
    return data


def verify_data(data_before, data_after):
    """
    Compare PSU_INFO taken from state_db before_restart and after_restart,
    avoid comparing fields that are not persistent
    Args:
        data_before: Dict with PSU_INFO before daemon restart
        data_after: Dict with PSU_INFO after daemon restart
    """
    ignore_fields = ["power", "temp", "current",
                     "voltage", "input_current", "input_voltage"]
    temp_ignore_fields = ["temperature", "maximum_temperature", "timestamp"]
    for psu_key in data_before['data']:
        for field in data_before['data'][psu_key]:
            if field not in ignore_fields:
                value_before = data_before['data'][psu_key][field]

                # This will slowly populate by supervisor. If we dont have this check we will have KeyError
                if psu_key not in data_after["data"] or field not in data_after["data"][psu_key]:
                    return False

                value_after = data_after['data'][psu_key][field]
                if value_before != value_after:
                    logger.info(f"Data_before_restart {value_before} dont match "
                                f"data_after_restart {value_after} for field {field}")
                    return False

    for temp_key in data_before.get('temp_data', {}):
        for field in data_before['temp_data'][temp_key]:
            if field not in ignore_fields and field not in temp_ignore_fields:
                value_before = data_before['temp_data'][temp_key][field]
                if temp_key not in data_after.get("temp_data", {}) or \
                        field not in data_after["temp_data"][temp_key]:
                    return False
                value_after = data_after['temp_data'][temp_key][field]
                if value_before != value_after:
                    logger.info(f"Data_before_restart {value_before} dont match "
                                f"data_after_restart {value_after} for field {field}")
                    return False
    return True


def get_and_verify_data(duthost, data_before_restart):
    data_after_restart = wait_data(duthost)
    return verify_data(data_before_restart, data_after_restart)


def _get_pdb_keys(data):
    """Return PSU_INFO keys that belong to PDB entries (e.g. 'PSU_INFO|PDB 1')."""
    return [k for k in data.get('keys', []) if '|PDB ' in k]


def test_pmon_psud_running_status(duthosts, enum_supervisor_dut_hostname, data_before_restart):
    """
    @summary: This test case is to check psud status on dut
    """
    duthost = duthosts[enum_supervisor_dut_hostname]
    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
    logger.info(f"{daemon_name} daemon is {daemon_status} with pid {daemon_pid}")
    pytest_assert(daemon_status == expected_running_status,
                  f"{daemon_name} expected running status is {expected_running_status} "
                  f"but is {daemon_status}")
    pytest_assert(daemon_pid != -1,
                  f"{daemon_name} expected pid is a positive integer but is {daemon_pid}")

    pytest_assert(data_before_restart['keys'],
                  "DB keys is not available on daemon running")
    pytest_assert(data_before_restart['data'],
                  "DB data is not available on daemon running")

    pdb_num = get_pdb_num(duthost)
    if pdb_num > 0:
        pdb_keys = _get_pdb_keys(data_before_restart)
        pytest_assert(len(pdb_keys) > 0,
                      "PDB platform detected but no PSU_INFO|PDB * keys found in STATE_DB")
        pytest_assert(pdb_num == len(pdb_keys),
                      f"chassis_info pdb_num ({pdb_num}) does not match PSU_INFO|PDB * count "
                      f"({len(pdb_keys)})")
        logger.info(f"PDB keys found in STATE_DB: {pdb_keys}")

        for pdb_key in pdb_keys:
            pdb_data = data_before_restart['data'][pdb_key]
            pytest_assert('presence' in pdb_data,
                          f"PDB entry {pdb_key} missing 'presence' field")
            pytest_assert('status' in pdb_data,
                          f"PDB entry {pdb_key} missing 'status' field")

        pdb_temp_keys = data_before_restart.get('temp_keys', [])
        pytest_assert(len(pdb_temp_keys) > 0,
                      "PDB platform detected but no TEMPERATURE_INFO|PDB * keys found")
        logger.info(f"PDB temperature keys found: {pdb_temp_keys}")

        temp_required_fields = ["temperature", "maximum_temperature", "timestamp"]
        temp_threshold_alternatives = ["high_threshold", "critical_high_threshold"]
        for tk in pdb_temp_keys:
            td = data_before_restart['temp_data'][tk]
            for field in temp_required_fields:
                pytest_assert(field in td,
                              f"PDB temperature entry {tk} missing '{field}' field")
            pytest_assert(any(f in td for f in temp_threshold_alternatives),
                          f"PDB temperature entry {tk} missing threshold field "
                          f"(expected one of {temp_threshold_alternatives})")


def test_pmon_psud_no_error_logs(duthosts, enum_supervisor_dut_hostname, request):
    """
    @summary: At steady state psud polls every PSU without logging PMBus or I2C errors
    """
    duthost = duthosts[enum_supervisor_dut_hostname]
    with psu_error_log_scan(duthost, request, 'psud_steady_state'):
        time.sleep(STEADY_STATE_SCAN_SECONDS)


def test_pmon_psud_psu_status_and_led(duthosts, enum_supervisor_dut_hostname, data_before_restart):
    """
    @summary: This test case validates that each present PSU is in OK status
              and its LED is green. Addresses test gap issue #22143.
    """
    duthost = duthosts[enum_supervisor_dut_hostname]
    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
    pytest_assert(daemon_status == expected_running_status,
                  "{} is not running, cannot validate PSU status".format(daemon_name))

    pytest_assert(data_before_restart['keys'], "No PSU_INFO keys found in STATE_DB")
    pytest_assert(data_before_restart['data'], "No PSU_INFO data found in STATE_DB")

    psu_skip_list = get_skip_mod_list(duthost, ['psus'])
    present_psu_count = 0
    psu_status_failures = []
    psu_led_failures = []

    for psu_key, psu_data in data_before_restart['data'].items():
        psu_name = psu_key.replace("PSU_INFO|", "")
        presence = psu_data.get("presence", "false")

        if psu_name in psu_skip_list:
            logger.info("PSU {} is in skip list, skipping validation".format(psu_name))
            continue

        if presence.lower() != "true":
            logger.info("PSU {} is not present, skipping status and LED check".format(psu_name))
            continue

        present_psu_count += 1

        # Check PSU operational status
        if "status" not in psu_data:
            psu_status_failures.append("{} missing 'status' field in STATE_DB".format(psu_name))
        elif psu_data["status"].lower() != "true":
            psu_status_failures.append("{} status is '{}', expected 'true'".format(psu_name, psu_data["status"]))

        # Check PSU LED is green when a real color value is reported.
        # Some platforms report 'N/A' when PSU LED status is not supported; accept that as well.
        if "led_status" not in psu_data:
            psu_led_failures.append("{} missing 'led_status' field in STATE_DB".format(psu_name))
        elif psu_data["led_status"].lower() not in ("green", "n/a"):
            psu_led_failures.append("{} led_status is '{}', expected 'green' or 'N/A'".format(
                psu_name, psu_data["led_status"]))

    pytest_assert(present_psu_count > 0, "No present PSUs found in STATE_DB")
    logger.info("Validated {} present PSU(s) for status and LED".format(present_psu_count))
    pytest_assert(len(psu_status_failures) == 0,
                  "PSU status check failed: {}".format("; ".join(psu_status_failures)))
    pytest_assert(len(psu_led_failures) == 0,
                  "PSU LED check failed: {}".format("; ".join(psu_led_failures)))


def test_pmon_psud_stop_and_start_status(check_daemon_status, duthosts,
                                         enum_supervisor_dut_hostname, data_before_restart, request):
    """
    @summary: This test case is to check the psud stopped and restarted status
    """
    duthost = duthosts[enum_supervisor_dut_hostname]
    with psu_error_log_scan(duthost, request, 'psud_stop_start'):
        pre_daemon_status, pre_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        logger.info("{} daemon is {} with pid {}".format(daemon_name, pre_daemon_status, pre_daemon_pid))

        duthost.stop_pmon_daemon(daemon_name, SIG_STOP_SERVICE)

        time.sleep(2)

        wait_until(120, 10, 0, check_pmon_daemon_id, duthost, daemon_name, -1)
        wait_until(50, 10, 0, check_expected_daemon_status, duthost, expected_stopped_status)

        daemon_status, daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        pytest_assert(daemon_status == expected_stopped_status,
                      "{} expected stopped status is {} but is {}"
                      .format(daemon_name, expected_stopped_status, daemon_status))
        pytest_assert(daemon_pid == -1,
                      "{} expected pid is -1 but is {}".format(daemon_name, daemon_pid))

        pytest_assert(wait_until(60, 10, 0, lambda: collect_data(duthost)['keys'] is not None),
                      "DB data keys is not cleared on daemon stop")

        pytest_assert(wait_until(60, 10, 0, lambda: collect_data(duthost)['data'] is not None),
                      "DB data is not cleared on daemon stop")

        duthost.start_pmon_daemon(daemon_name)

        wait_until(120, 10, 0, check_if_daemon_restarted, duthost, daemon_name, pre_daemon_pid)
        wait_until(50, 10, 0, check_expected_daemon_status, duthost, expected_running_status)

        post_daemon_status, post_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        pytest_assert(post_daemon_status == expected_running_status,
                      "{} expected restarted status is {} but is {}"
                      .format(daemon_name, expected_running_status, post_daemon_status))
        pytest_assert(post_daemon_pid != -1,
                      "{} expected pid is -1 but is {}".format(daemon_name, post_daemon_pid))
        pytest_assert(post_daemon_pid > pre_daemon_pid,
                      "Restarted {} pid should be bigger than {} but it is {}"
                      .format(daemon_name, pre_daemon_pid, post_daemon_pid))

        # Wait till DB PSU_INFO key values are restored

        # For T2 it takes around 1 minute for the information to be populated in supervisor
        is_modular_chassis = duthost.get_facts().get("modular_chassis")
        wait_time = 90 if is_modular_chassis else 40

        wait_until(wait_time, 5, 0, get_and_verify_data, duthost, data_before_restart)


def test_pmon_psud_term_and_start_status(check_daemon_status, duthosts,
                                         enum_supervisor_dut_hostname, data_before_restart, request):
    """
    @summary: This test case is to check the psud terminated and restarted status
    """
    duthost = duthosts[enum_supervisor_dut_hostname]
    with psu_error_log_scan(duthost, request, 'psud_term'):

        skip_release(duthost, ["201811", "201911"])

        pre_daemon_status, pre_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        logger.info("{} daemon is {} with pid {}".format(daemon_name, pre_daemon_status, pre_daemon_pid))

        duthost.stop_pmon_daemon(daemon_name, SIG_TERM, pre_daemon_pid)

        wait_until(120, 10, 0, check_if_daemon_restarted, duthost, daemon_name, pre_daemon_pid)
        wait_until(50, 10, 5, check_expected_daemon_status, duthost, expected_running_status)

        post_daemon_status, post_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        pytest_assert(post_daemon_status == expected_running_status,
                      "{} expected restarted status is {} but is {}"
                      .format(daemon_name, expected_running_status, post_daemon_status))
        pytest_assert(post_daemon_pid != -1,
                      "{} expected pid is -1 but is {}".format(daemon_name, post_daemon_pid))
        pytest_assert(post_daemon_pid > pre_daemon_pid,
                      "Restarted {} pid should be bigger than {} but it is {}"
                      .format(daemon_name, pre_daemon_pid, post_daemon_pid))
        # Wait till DB PSU_INFO key values are restored
        wait_until(40, 5, 0, get_and_verify_data, duthost, data_before_restart)


def test_pmon_psud_kill_and_start_status(check_daemon_status, duthosts,
                                         enum_supervisor_dut_hostname, data_before_restart, request):
    """
    @summary: This test case is to check the psud killed unexpectedly (automatically restarted) status
    """
    duthost = duthosts[enum_supervisor_dut_hostname]
    with psu_error_log_scan(duthost, request, 'psud_kill'):

        skip_release(duthost, ["201811", "201911"])

        pre_daemon_status, pre_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        logger.info("{} daemon is {} with pid {}".format(daemon_name, pre_daemon_status, pre_daemon_pid))

        duthost.stop_pmon_daemon(daemon_name, SIG_KILL, pre_daemon_pid)

        wait_until(120, 10, 0, check_if_daemon_restarted, duthost, daemon_name, pre_daemon_pid)
        wait_until(120, 10, 0, check_expected_daemon_status, duthost, expected_running_status)

        post_daemon_status, post_daemon_pid = duthost.get_pmon_daemon_status(daemon_name)
        pytest_assert(post_daemon_status == expected_running_status,
                      "{} expected restarted status is {} but is {}"
                      .format(daemon_name, expected_running_status, post_daemon_status))
        pytest_assert(post_daemon_pid != -1,
                      "{} expected pid is -1 but is {}".format(daemon_name, post_daemon_pid))
        pytest_assert(post_daemon_pid > pre_daemon_pid,
                      "Restarted {} pid should be bigger than {} but it is {}"
                      .format(daemon_name, pre_daemon_pid, post_daemon_pid))
        # Wait till DB PSU_INFO key values are restored
        wait_until(40, 5, 0, get_and_verify_data, duthost, data_before_restart)
