import json
import os
import pytest
import logging
import time

from tests.common.helpers.assertions import pytest_assert
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
from tests.common.config_reload import config_reload
from tests.common.utilities import update_pfcwd_default_state
from tests.common.helpers.pfcwd_helper import is_pfcwd_hw_recovery_enabled, get_pfcwd_hw_timer_limits

logger = logging.getLogger(__name__)

DUT_RUN_DIR = "/home/admin/pfc_wd_tests"
TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "templates")
TMP_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "testrun")
CONFIG_TEST_EXPECT_INVALID_ACTION_RE = ".* Invalid PFC Watchdog action .*"
CONFIG_TEST_EXPECT_INVALID_DETECT_TIME_RE = ".* Failed to parse PFC Watchdog .* detection_time .*"
CONFIG_TEST_EXPECT_INVALID_RESTORE_TIME_RE = ".* Failed to parse PFC Watchdog .* restoration_time .*"
CONFIG_TEST_EXPECT_HW_DETECT_TIME_RANGE_RE = ".* Detection time .* is outside the supported range .*"
CONFIG_TEST_EXPECT_HW_RESTORE_TIME_RANGE_RE = ".* Restoration time .* is outside the supported range .*"
# How long an invalid PFC_WD entry stays in CONFIG_DB so that orchagent can consume it and log the error
INVALID_CFG_HOLD_SEC = 5

pytestmark = [
    pytest.mark.disable_loganalyzer,    # disable automatic fixture and invoke within each test
    pytest.mark.topology('any')
]


def timer_range_error_re(duthost, field):
    """Expected syslog for an out-of-range 'detect' or 'restore' timer in the DUT's PFCWD mode"""
    if is_pfcwd_hw_recovery_enabled(duthost):
        return CONFIG_TEST_EXPECT_HW_DETECT_TIME_RANGE_RE if field == 'detect' \
            else CONFIG_TEST_EXPECT_HW_RESTORE_TIME_RANGE_RE
    return CONFIG_TEST_EXPECT_INVALID_DETECT_TIME_RE if field == 'detect' \
        else CONFIG_TEST_EXPECT_INVALID_RESTORE_TIME_RE


def create_run_dir():
    """
    Creates a temp run dir 'testrun' within the pfcwd folder
    """
    try:
        os.mkdir(TMP_DIR)
    except OSError as err:
        pytest.fail("Failed to create a temp run dir: {}".format(str(err)))


def generate_cfg_templates(test_port, hw_limits=None):
    """
    Build all the config templates that will be used for the config validation test

    Args:
        test_port (string): a random port selected from the test port list
        hw_limits (dict): HW timer ranges, if in HW mode

    Returns:
        cfg_params (dict): all config templates
    """
    create_run_dir()
    with open(os.path.join(TEMPLATES_DIR, "pfc_config_params.json"), "r") as read_file:
        cfg_params = json.load(read_file)

    if hw_limits:
        # HW mode range-checks both timers: keep them in range, push only the field under test out
        bounds = {'pfc_wd_detection_time': (hw_limits['detection_min'], hw_limits['detection_max']),
                  'pfc_wd_restoration_time': (hw_limits['restoration_min'], hw_limits['restoration_max'])}
        for params in cfg_params.values():
            for field, (low, high) in bounds.items():
                if isinstance(params.get(field), int):
                    params[field] = min(max(params[field], low), high)
        cfg_params['pfc_wd_low_detect_time']['pfc_wd_detection_time'] = hw_limits['detection_min'] - 1
        cfg_params['pfc_wd_high_detect_time']['pfc_wd_detection_time'] = hw_limits['detection_max'] + 1
        cfg_params['pfc_wd_low_restore_time']['pfc_wd_restoration_time'] = hw_limits['restoration_min'] - 1
        cfg_params['pfc_wd_high_restore_time']['pfc_wd_restoration_time'] = hw_limits['restoration_max'] + 1

    for key in cfg_params:
        write_file = key
        write_params = dict()
        write_params["PFC_WD"] = {test_port: {"action": cfg_params[key]["pfc_wd_action"],
                                              "detection_time": cfg_params[key]["pfc_wd_detection_time"],
                                              "restoration_time": cfg_params[key]["pfc_wd_restoration_time"]
                                              }
                                  }
        # create individual template files for each test
        with open(os.path.join(TMP_DIR, "{}.json".format(write_file)), "w") as wfile:
            json.dump(write_params, wfile)

    return cfg_params


def copy_templates_to_dut(duthost, cfg_params):
    """
    Copy all the templates created to the DUT

    Args:
        duthost (AnsibleHost): instance
        cfg_params (dict): all config templates

    Returns:
        None
    """
    duthost.shell("mkdir -p {}".format(DUT_RUN_DIR))
    for key in cfg_params:
        src_file = os.path.join(TMP_DIR, "{}.json".format(key))
        duthost.copy(src=src_file, dest="{}/{}.json".format(DUT_RUN_DIR, key))


def cfg_teardown(duthost):
    """
    Cleans up the DUT temp dir and temp dir on the host after the module run

    Args:
        duthost (AnsibleHost): instance

    Returns:
        None
    """
    if os.path.exists(TMP_DIR):
        os.system("rm -rf {}".format(TMP_DIR))
    duthost.shell("rm -rf {}".format(DUT_RUN_DIR))


@pytest.fixture(scope='class')
def cfg_setup(request, setup_pfc_test, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Class level automatic fixture. Prior to the test run, create all the templates
    needed for each individual test and copy them on the DUT.
    After the all the test cases are done, clean up temp dir on DUT and host

    Args:
        setup_pfc_test: module fixture defined in module conftest.py
        duthost: instance of AnsibleHost class
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    setup_info = setup_pfc_test
    pfc_wd_test_port = list(setup_info['test_ports'].keys())[0]
    request.cls.pfc_wd_test_port = pfc_wd_test_port
    hw_limits = get_pfcwd_hw_timer_limits(duthost, pfc_wd_test_port)
    logger.info("Creating json templates for all config tests")
    cfg_params = generate_cfg_templates(pfc_wd_test_port, hw_limits)
    logger.info("Copying templates over to the DUT")
    copy_templates_to_dut(duthost, cfg_params)

    yield
    logger.info("--- Start running config tests ---")

    logger.info("--- Clean up config dir from DUT ---")
    cfg_teardown(duthost)


@pytest.fixture(scope='class')
def mg_cfg_setup(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Class level automatic fixture. Prior to the test run, enable default pfcwd configuration
    before load_minigraph.
    After the test case is done, recover the configuration

    Args:
        duthost: instance of AnsibleHost class
        enum_rand_one_per_hwsku_frontend_hostname(string) : randomly pick a dut in multi DUT setup
    Returns:
        None
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    logger.info("Enable pfcwd in configuration file")
    original_pfcwd_value = update_pfcwd_default_state(duthost, "/etc/sonic/init_cfg.json", "enable")

    yield

    logger.info("--- Recover configuration ---")
    if original_pfcwd_value == 'disable':
        update_pfcwd_default_state(duthost, '/etc/sonic/init_cfg.json', 'disable')
        config_reload(duthost, config_source='minigraph')


@pytest.fixture(scope='function', autouse=True)
def stop_pfcwd(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Fixture that stops PFC Watchdog before each test run

    Args:
        duthost: instance of AnsibleHost class

    Returns:
        None
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    logger.info("--- Stop Pfcwd --")
    duthost.command("pfcwd stop")

    yield

    # Clear any leftover per-port action before starting the default configuration.
    logger.info("--- Start Pfcwd--")
    duthost.command("pfcwd stop")
    duthost.command("pfcwd start_default")


@pytest.mark.usefixtures('cfg_setup')
class TestPfcConfig(object):
    """
    Test case definition and helper function class
    """
    def execute_test(self, duthost, syslog_marker, ignore_regex=None, expect_regex=None, expect_errors=False):
        """
        Helper function that loads each template on the DUT and verifies the expected behavior

        Args:
            duthost (AnsibleHost): instance
            syslog_marker (string): marker prefix name to be inserted in the syslog
            ignore_regex (string): file containing regexs to be ignored by loganalyzer
            expect_regex (string): regex pattern that is expected to be present in the syslog
            expect_erros (bool): if the test expects an error msg in the syslog or not. Default: False

        Returns:
            None
        """
        loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix=syslog_marker)

        if ignore_regex:
            ignore_file = os.path.join(TEMPLATES_DIR, ignore_regex)
            reg_exp = loganalyzer.parse_regexp_file(src=ignore_file)
            loganalyzer.ignore_regex.extend(reg_exp)

        if expect_regex:
            loganalyzer.expect_regex = []
            loganalyzer.expect_regex.extend(expect_regex)

        loganalyzer.match_regex = []
        with loganalyzer(fail=not expect_errors):
            cmd = "sonic-cfggen -j {}/{}.json --write-to-db".format(DUT_RUN_DIR, syslog_marker)
            if expect_errors:
                # An invalid PFC_WD entry fails the YANG validation done before every later test, so
                # remove it in the same DUT-side command: it must not survive pytest being killed
                # mid-test. The sleep lets orchagent consume the SET (and log the error) before the DEL.
                # A failed write keeps its exit status; otherwise a failed cleanup fails the command.
                cmd = ("{}; rc=$?; sleep {}; sonic-db-cli CONFIG_DB DEL 'PFC_WD|{}' >/dev/null; del_rc=$?; "
                       "[ $rc -eq 0 ] && rc=$del_rc; exit $rc"
                       .format(cmd, INVALID_CFG_HOLD_SEC, self.pfc_wd_test_port))
            out = duthost.shell(cmd, module_ignore_errors=True)
            pytest_assert(out["rc"] == 0, "Failed to execute cmd {}: Error: {}".format(cmd, out["stderr"]))

    def test_forward_action_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests if the config gets loaded properly for a valid cfg template

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_fwd_action", "config_test_ignore_messages")

    def test_invalid_action_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when invalid action is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_invalid_action", None, [CONFIG_TEST_EXPECT_INVALID_ACTION_RE], True)

    def test_invalid_detect_time_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when invalid detect time is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_invalid_detect_time", None,
                          [CONFIG_TEST_EXPECT_INVALID_DETECT_TIME_RE], True)

    def test_low_detect_time_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when detect time < lower bound is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_low_detect_time", None, [timer_range_error_re(duthost, 'detect')], True)

    def test_high_detect_time_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when detect time > higher bound is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_high_detect_time", None, [timer_range_error_re(duthost, 'detect')], True)

    def test_invalid_restore_time_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when invalid restore time is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_invalid_restore_time", None,
                          [CONFIG_TEST_EXPECT_INVALID_RESTORE_TIME_RE], True)

    def test_low_restore_time_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when restore time < lower bound is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_low_restore_time", None, [timer_range_error_re(duthost, 'restore')], True)

    def test_high_restore_time_cfg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for syslog error when restore time > higher bound is configured

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        self.execute_test(duthost, "pfc_wd_high_restore_time", None, [timer_range_error_re(duthost, 'restore')], True)


@pytest.mark.usefixtures('mg_cfg_setup')
@pytest.mark.disable_memory_utilization
class TestDefaultPfcConfig(object):
    def test_default_cfg_after_load_mg(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        """
        Tests for checking if pfcwd gets started after load_minigraph

        Args:
            duthost(AnsibleHost): instance

        Returns:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        # For smartswitch, dhcp_server and dhcp_relay are disabled after the reload.
        # We can safely ignore them as they are not critical to the test.
        safe_reload_ignored_dockers = ['dhcp_server', 'dhcp_relay']
        config_reload(duthost, config_source='minigraph', safe_reload=True,
                      safe_reload_ignored_dockers=safe_reload_ignored_dockers)
        # sleep 20 seconds to make sure configuration is loaded
        time.sleep(20)
        res = duthost.command('pfcwd show config')
        for port_config in res['stdout_lines']:
            if "ethernet" in port_config.lower():
                # HW mode must publish its timer ranges
                if is_pfcwd_hw_recovery_enabled(duthost):
                    hw_limits = get_pfcwd_hw_timer_limits(duthost)
                    pytest_assert(hw_limits is not None,
                                  "HW PFCWD timer ranges missing from STATE_DB PFC_WD_STATE_TABLE|PFC_WD")
                    pytest_assert(0 < hw_limits['detection_min'] < hw_limits['detection_max'],
                                  "Invalid HW detection time range: {}".format(hw_limits))
                    pytest_assert(0 < hw_limits['restoration_min'] < hw_limits['restoration_max'],
                                  "Invalid HW restoration time range: {}".format(hw_limits))
                return
        # If no ethernet port existing in stdout, failed this case.
        pytest.fail("Failed to start pfcwd after load_minigraph")
