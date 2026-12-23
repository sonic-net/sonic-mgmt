"""
Helper script for DPU  operations
"""
import ast
import logging
import pytest
import re
from datetime import datetime
import time
from tests.common.platform.device_utils import (  # noqa: F401,F403
    platform_api_conn, start_platform_api_service, get_configured_dpu_names
)
from tests.common.helpers.platform_api import chassis, module
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert
from tests.common.platform.interface_utils \
     import check_interface_status_of_up_ports
from tests.common.reboot import wait_for_startup
from tests.common.platform.processes_utils import wait_critical_processes
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor

# Timeouts, Delays and Time Intervals in secs
DPU_TIMEOUT = 210
DPU_TIME_INT = 30
PING_MAX_TIMEOUT = 180
PING_MAX_TIME_INT = 60
SWITCH_MAX_DELAY = 100
SWITCH_MAX_TIMEOUT = 400
INTF_MAX_TIMEOUT = 300
INTF_TIME_INT = 5
DPU_MAX_ONLINE_TIMEOUT = 360
DPU_READY_TIMEOUT = 760
DPU_MAX_TIME_INT = 30
REBOOT_CAUSE_TIMEOUT = 30
REBOOT_CAUSE_INT = 10
PING_TIMEOUT = 30
PING_TIME_INT = 10
# Max time to wait for a DPU to return to ready after recovery/power-cycle.
DPU_READY_AFTER_RECOVERY_TIMEOUT = 1200
# Max time to wait for chassisd to populate the CHASSIS_STATE_DB DPU_STATE schema.
DPU_DB_STATE_PROBE_TIMEOUT = 120

# chassisd reads DPU auto-recovery from CONFIG_DB DEVICE_METADATA|localhost
# field 'dpu_auto_recovery'; recovery is enabled only when it equals 'enable'
# (any other value, or an absent field, is treated as disabled).
DPU_AUTO_RECOVERY_TABLE = "DEVICE_METADATA"
DPU_AUTO_RECOVERY_KEY = "localhost"
DPU_AUTO_RECOVERY_FIELD = "dpu_auto_recovery"
DPU_AUTO_RECOVERY_ENABLE = "enable"
DPU_AUTO_RECOVERY_DISABLE = "disable"

# DPU-specific syslog error patterns to add to loganalyzer's ignore list.
#
# These are kept here (rather than in the common loganalyzer ignore file
# tests/common/plugins/loganalyzer/loganalyzer_common_ignore.txt) because
# they are expected ONLY on DPUs (not on the NPU).  Adding them to the
# common file would suppress real errors if the same messages ever appeared
# on the NPU.  They are wired into the per-DPU loganalyzer instance via the
# `dpu_loganalyzer_ignore_patterns` fixture in tests/smartswitch/conftest.py.
#
# Reason for each pattern:
#   * transceiver: DPUs do not have front-panel transceivers, so xcvrd/pmon
#     consistently logs ERR-level messages while probing absent SFPs during
#     bring-up.  These are benign on a SmartSwitch DPU.
#   * syncd SAI_STATUS_ITEM_NOT_FOUND: during DPU boot, syncd transiently
#     queries SAI objects that have not yet been created by orchagent; the
#     resulting "item not found" errors clear once initialization completes
#     and are not indicative of a real failure.
DPU_SYSLOG_ERROR_IGNORE_PATTERNS = [
    # DPUs have no front-panel transceivers; xcvrd/pmon errors are expected.
    r".*ERR.*transceiver.*",
    # Transient during DPU boot before SAI objects are fully populated.
    r".*ERR.*syncd.*SAI_STATUS_ITEM_NOT_FOUND.*",
]


@pytest.fixture(scope='function')
def num_dpu_modules(platform_api_conn):   # noqa F811
    """
    Returns the number of DPU modules
    """

    num_modules = int(chassis.get_num_modules(platform_api_conn))
    logging.info("Num of modules: '{}'".format(num_modules))

    return num_modules


@pytest.fixture(scope='session', autouse=True)
def skip_for_non_smartswitch(duthost):
    """
    Skip test if not running on a smartswitch testbed
    """
    if not duthost.facts.get('is_smartswitch'):
        pytest.skip("Test is supported only on smartswitch testbeds. "
                    "is_smartswitch: {}".format(duthost.facts.get('is_smartswitch')))


@pytest.fixture(scope='function')
def dpu_setup(duthosts, enum_rand_one_per_hwsku_hostname,
              platform_api_conn, num_dpu_modules):  # noqa F811
    """
    Performs pre_test_check() before the test and
    guarantees that any DPUs that were UP prior to the test
    are set back to UP afterward, even if the test fails.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]

    logging.info("Executing pre-test check")
    ip_address_list, dpu_on_list, dpu_off_list = pre_test_check(
        duthost, platform_api_conn, num_dpu_modules
    )

    yield duthost, ip_address_list, dpu_on_list, dpu_off_list

    for dpu in dpu_on_list:
        iface = dpu.lower()
        logging.info(f"Forcing UP {dpu} ({iface})")
        duthost.shell(f"sudo ip link set {iface} up")


@pytest.fixture(scope='function', autouse=True)
def check_smartswitch_and_dark_mode(duthosts, enum_rand_one_per_hwsku_hostname,
                                    platform_api_conn, num_dpu_modules,  # noqa F811
                                    skip_for_non_smartswitch):
    """
    Checks whether given testbed is running
    202405 image or below versions
    If True, then skip the script
    else checks if dpus are in darkmode
    If dpus are in dark mode, then power up the DPUs
    else, proceeds to run all test cases
    """

    duthost = duthosts[enum_rand_one_per_hwsku_hostname]

    darkmode = is_dark_mode_enabled(duthost, platform_api_conn, num_dpu_modules) # noqa F811

    if darkmode:
        dpu_power_on(duthost, platform_api_conn, num_dpu_modules)


def is_dark_mode_enabled(duthost, platform_api_conn, num_dpu_modules):   # noqa F811
    """
    Checks the liveliness of DPU
    Returns:
        True if all DPUs admin status are DOWN
        else False
    """

    count_admin_down = 0

    for index in range(num_dpu_modules):
        dpu = module.get_name(platform_api_conn, index)
        output_config_db = duthost.command(
                           'sonic-db-cli -s CONFIG_DB hgetall "CHASSIS_MODULE|{}"'.format(dpu))
        if output_config_db['stdout'] is None:
            logging.warning("redis cli output for chassis module state is empty")
            break
        if 'down' in output_config_db['stdout']:
            count_admin_down += 1

    if count_admin_down == num_dpu_modules:
        logging.info("Smartswitch is in dark mode")
        return True

    logging.info("Smartswitch is in non-dark mode")
    return False


def dpu_power_on(duthost, platform_api_conn, num_dpu_modules):    # noqa F811
    """
    Executes power on all DPUs
    Returns:
        Returns True or False based on all DPUs powered on or not
    """

    ip_address_list = []

    for index in range(num_dpu_modules):
        dpu = module.get_name(platform_api_conn, index)
        ip_address_list.append(
                module.get_midplane_ip(platform_api_conn, index))
        duthost.shell("sudo config chassis modules startup %s" % (dpu))

    pytest_assert(wait_until(PING_MAX_TIMEOUT, PING_MAX_TIME_INT, 0,
                  check_dpu_ping_status,
                  duthost, ip_address_list),
                  "Not all DPUs are operationally UP")


def check_dpu_ping_status(duthost, ip_address_list):
    """
    Executes ping to all DPUs
    Args:
        duthost : Host handle
        ip_address_list (list): List of all DPU ip addresses
    Returns:
        Returns True or False based on Ping is successfull or not to all DPUs
    """

    ping_count = 0
    for ip_address in ip_address_list:
        output_ping = duthost.command("ping -c 3 %s" % (ip_address))
        logging.info("Ping output: '{}'".format(output_ping))
        if "0% packet loss" in output_ping["stdout"]:
            ping_count += 1
        else:
            logging.error("Ping failed for '{}'".format(ip_address))

    return ping_count == len(ip_address_list)


def check_dpus_are_not_pingable(duthost, ip_address_list):
    """
    Executes ping to all DPUs
    Args:
        duthost : Host handle
        ip_address_list (list): List of all DPU ip addresses
    Returns:
        Raise an error if any DPU ping is still working
    """
    def _check_dpus_are_not_pingable(duthost, ip_address_list):
        ping_count = 0
        for ip_address in ip_address_list:
            output_ping = duthost.command("ping -c 3 %s" % (ip_address), module_ignore_errors=True)
            logging.info("Ping output: '{}'".format(output_ping))
            if "100% packet loss" in output_ping["stdout"]:
                logging.info("Ping is not working for '{}'".format(ip_address))
                ping_count += 1
            else:
                logging.error("Ping still work for '{}'".format(ip_address))
        logging.info("Ping count: '{}'".format(ping_count))
        return ping_count == len(ip_address_list)
    pytest_assert(wait_until(PING_MAX_TIMEOUT, 0, 0,
                  _check_dpus_are_not_pingable,
                  duthost, ip_address_list),
                  "Not all DPUs are not pingable")


def check_dpu_module_status(duthost, power_status, dpu_name):
    """
    Check status of given DPU module against given option ON/OFF
    Args:
        duthost : Host handle
        power_status: ON/OFF status of dpu
        dpu_name: name of the dpu module
    Returns:
        Returns True or False based on status of given DPU module
    """
    # checking state_transition still  in progress for DPU, before checking DPU state
    cmd = f'sonic-db-cli -s STATE_DB HGET \"CHASSIS_MODULE_TABLE|{dpu_name}\" transition_in_progress'
    output_dpu_state = duthost.shell(cmd, module_ignore_errors=True)
    logging.info("Chassis state for %s: %s", dpu_name, output_dpu_state['stdout'])

    if output_dpu_state['stdout'].strip().lower() == "true":
        logging.info("{} state transition still in progress".format(dpu_name))
        return False

    output_dpu_status = duthost.shell(
            'show chassis module status | grep %s' % (dpu_name), module_ignore_errors=True)

    if "offline" in output_dpu_status["stdout"].lower():
        logging.info("'{}' state is offline".format(dpu_name))
        if power_status == "off":
            return True
        else:
            return False
    else:
        logging.info("'{}' state is online".format(dpu_name))
        if power_status == "on":
            return True
        else:
            return False


def _wait_for_dpu_status(duthost, dpu_name, expected_status, action):
    """
    Poll until the DPU module reaches *expected_status* ('on' or 'off').
    """
    pytest_assert(
        wait_until(DPU_MAX_ONLINE_TIMEOUT, DPU_TIME_INT, 0,
                   check_dpu_module_status, duthost, expected_status, dpu_name),
        f"DPU {dpu_name} is not {expected_status} after '{action}'"
    )


def check_dpus_module_status(duthost, dpu_list, power_status, wait_timeout=30):
    """
    Check module status of given DPU list
    Args:
        duthost : Host handle
        dpu_list: List of DPUs to be checked
        power_status: status to be checked (on/off)
        wait_timeout: timeout for the check
    """
    logging.info("Check module status of DPUs")
    wait_interval = 10 if wait_timeout > 20 else wait_timeout // 3
    for dpu_name in dpu_list:
        pytest_assert(wait_until(wait_timeout, wait_interval, 0,
                                 check_dpu_module_status, duthost,
                                 power_status, dpu_name),
                      f"DPU {dpu_name} is not {power_status}")


def check_dpu_reboot_cause(duthost, dpu_name, reason):
    """
    Check reboot cause of all DPU modules
    Args:
        duthost : Host handle
        dpu_name: name of the dpu module
        reason: check against the reason for reboot
    Returns:
        Returns True or False based on reboot cause of all DPU modules
    """

    output_reboot_cause = duthost.shell(
            'show reboot-cause all | grep %s' % (dpu_name))

    output_str = output_reboot_cause["stdout"].strip()
    if (isinstance(reason, re.Pattern) and reason.search(output_str)) or reason in output_str:
        logging.info("'{}' - reboot cause is {} as expected".format(dpu_name,
                                                                    reason))
        return True

    logging.error("'{}' - reboot cause is not {}".format(dpu_name,
                                                         reason))
    return False


def check_pmon_status(duthost):
    """
    Check the status of PMON Container
    Args:
        duthost : Host handle
    Returns:
        Returns True or False based on pmon status
    """
    output_pmon_status = duthost.shell('docker ps | grep pmon')
    if "up" in output_pmon_status['stdout'].lower():
        logging.info("pmon container is UP")
        return True

    logging.error("pmon container is not UP")
    return False


def parse_dpu_memory_usage(dpu_memory):
    """
    Parse the DPU memory output and returns memory usuage value
    Args:
        dpu_memory : output of show system-memory on DPU
    Returns:
        Returns the memory used as percentage value
    """

    # Regular expression pattern to extract the total and used values
    pattern = r"Mem:\s+(\d+)\s+(\d+)\s+"

    # Search for the pattern in the data
    match = re.search(pattern, dpu_memory)

    if match:
        total_mem = int(match.group(1))
        used_mem = int(match.group(2))
    else:
        print("Memory information not found.")
        return 0

    return int(used_mem/total_mem * 100)


def parse_system_health_summary(output_health_summary):
    """
    Parse the show system health summary cli output
    Checks for HW, Service and SW status are OK
    and returns True/False
    Args:
        output_health_summary : output of show system-health summary
                                on Switch and DPU
    Returns:
        Returns True or False
    """
    # Regex to find all status names and values
    status_data = re.findall(r"(\w+):\s+Status:\s+(\w+)",
                             output_health_summary)

    status_dict = {name: status for name, status in status_data}

    # Check if all statuses are "OK"
    result = all(status == "OK" for status in status_dict.values())

    return result


def check_dpu_system_health_summary(dpuhosts, dpu_id, dpu_name):
    """
    Check dpu system health summary
    Args:
        dpuhosts: Host handle
        dpu_id  : DPU ID (numeric)
        dpu_name: DPU name
    Return:
       True : Health summary is ok
       False: Health summary is not ok
    """
    logging.info(f"Check DPU {dpu_name} system health summary")
    dpuhost = get_dpuhost_for_dpu(dpuhosts, dpu_id)
    if dpuhost is None:
        logging.warning("DPU%d not in dpuhosts (len=%d); skipping health summary check", dpu_id, len(dpuhosts))
        return True
    output_health_summary = dpuhost.command(
                                "sudo show system-health summary")['stdout']

    logging.info(output_health_summary)

    result = parse_system_health_summary(output_health_summary)
    return result


def check_dpu_link_and_status(duthost, dpu_on_list,
                              dpu_off_list, ip_address_list):
    """
    Checks whether the intended DPUs are ON/OFF
    and their connectivity
    Args:
        duthost: Host handle
        dpu_on_list: List of dpu names that are On
        dpu_off_list: List of dpu names that are Off
        ip_address_list: List of dpu ip address which
                         are on
    """

    for index in range(len(dpu_on_list)):
        pytest_assert(wait_until(DPU_TIMEOUT, DPU_TIME_INT, 0,
                      check_dpu_module_status,
                      duthost, "on", dpu_on_list[index]),
                      "DPU is not operationally UP")

    for index in range(len(dpu_off_list)):
        pytest_assert(wait_until(DPU_TIMEOUT, DPU_TIME_INT, 0,
                      check_dpu_module_status,
                      duthost, "off", dpu_off_list[index]),
                      "DPU is not operationally DOWN")

    ping_status = check_dpu_ping_status(duthost, ip_address_list)
    pytest_assert(ping_status == 1, "Ping to DPU has failed")


def get_dpu_link_status(duthost, num_dpu_modules,
                        platform_api_conn):  # noqa F811
    """
    Checks whether DPU status is ON/OFF and store it.
    Args:
       duthost: Host handle
       num_dpu_modules: Gets number of DPU modules
    Returns:
       Returns ip_address_list, dpu_on_list and dpu_off_list
    """

    ip_address_list = []
    dpu_on_list = []
    dpu_off_list = []

    configured_dpus = {name.lower() for name in get_configured_dpu_names(duthost)}
    if configured_dpus:
        logging.info("Configured DPUs from running config: %s", sorted(configured_dpus))
    else:
        logging.warning("No configured DPUs found in running config; falling back to platform API module list")

    for index in range(num_dpu_modules):
        dpu_name = module.get_name(platform_api_conn, index)
        if configured_dpus and not any(dpu.endswith(dpu_name.lower()) for dpu in configured_dpus):
            logging.info("Skipping unconfigured module %s (index=%d)", dpu_name, index)
            continue
        ip_address = module.get_midplane_ip(platform_api_conn, index)
        rc = check_dpu_module_status(duthost, "on", dpu_name)
        if rc:
            dpu_on_list.append(dpu_name)
            ip_address_list.append(ip_address)
        else:
            dpu_off_list.append(dpu_name)
            continue

    return ip_address_list, dpu_on_list, dpu_off_list


def check_dpu_health_status(duthost, dpu_name,
                            expected_oper_status,
                            expected_state_value):
    """
    Wait for the DPU to report the expected system-health state.
    Args:
       duthost: Host handle
       dpu_name: Name of the DPU
       expected_oper_status: (Online/Offline)
       expected_state_value: (up/down)
    Returns:
       Returns: None
    """
    logging.info(f"Checking system-health status of {dpu_name}")
    required_states = {"dpu_midplane_link_state"}
    if expected_oper_status.lower() == "online":
        required_states.update({"dpu_control_plane_state", "dpu_data_plane_state"})
    last_rows = []

    def health_matches():
        nonlocal last_rows
        last_rows = duthost.show_and_parse(f"show system-health dpu {dpu_name}")
        current_dpu = None
        seen = set()
        for row in last_rows:
            # The CLI leaves the name and oper-status blank on continuation rows.
            if row['name']:
                current_dpu = row['name']
                if current_dpu == dpu_name and row['oper-status'].lower() != expected_oper_status.lower():
                    return False
            if current_dpu != dpu_name:
                continue
            detail = row['state-detail']
            if detail in required_states:
                if row['state-value'].lower() != expected_state_value:
                    return False
                seen.add(detail)
        return seen == required_states

    pytest_assert(
        wait_until(DPU_TIMEOUT, DPU_TIME_INT, 0, health_matches),
        f"{dpu_name}: expected system-health status {expected_oper_status} with "
        f"{sorted(required_states)} {expected_state_value}. Last output: {last_rows}"
    )


def get_dpu_id_from_hostname(hostname):
    """Return the integer DPU id encoded in a DPU host's name (`*-dpu-<id>`),
    or None if the hostname doesn't follow that convention."""
    match = re.search(r"-dpu-(\d+)$", hostname or "")
    return int(match.group(1)) if match else None


def get_dpuhost_for_dpu(dpuhosts, dpu_id):
    """
    Get the dpuhost that corresponds to the given dpu_id.

    Match by the DPU id encoded in the hostname (`*-dpu-<id>`) first, so a
    subset or out-of-order dpuhosts still maps each dpu_id to the correct host.
    Fall back to positional index only when hostnames don't follow that convention.
    """
    hostnames_encode_dpu_id = False
    for node in dpuhosts:
        node_dpu_id = get_dpu_id_from_hostname(getattr(node, 'hostname', ''))
        if node_dpu_id is not None:
            hostnames_encode_dpu_id = True
            if node_dpu_id == dpu_id:
                return node
    # Positional index only for non-standard hostnames; otherwise absence means absent.
    if not hostnames_encode_dpu_id and dpu_id < len(dpuhosts):
        return dpuhosts[dpu_id]
    return None


# Track DPUs we've already warned about being absent from `dpuhosts`, so the
# wait_until retry loop doesn't repeat the same warning every interval.
_WARNED_MISSING_DPUHOSTS = set()


def check_dpu_critical_processes(dpuhosts, dpu_id):
    """
    Checks all critical processes are UP on DPU.

    Designed to be called repeatedly from `wait_until`. Transient "not OK"
    entries are logged at DEBUG level so they don't produce intermittent
    ERROR/WARNING noise while waiting for the DPU to settle. Only the final
    failure (when wait_until gives up) needs to be visible to the caller via
    the returned False.

    Args:
       dpuhosts: DPU Host handle
       dpu_id: DPU ID
    Returns:
       True if check passes (or DPU not in dpuhosts, skipped),
       False if a critical process is not OK.
    """
    dpuhost = get_dpuhost_for_dpu(dpuhosts, dpu_id)
    if dpuhost is None:
        if dpu_id not in _WARNED_MISSING_DPUHOSTS:
            _WARNED_MISSING_DPUHOSTS.add(dpu_id)
            logging.info(
                "DPU%d not in dpuhosts (len=%d); skipping critical process check. "
                "Testbed may not have SSH access to this DPU.",
                dpu_id, len(dpuhosts)
            )
        return True

    cmd = "sudo show system-health detail"
    try:
        output_dpu_process = dpuhost.show_and_parse(cmd)
    except Exception as e:
        # SSH/transport hiccups while DPU is still coming up are expected; let
        # wait_until retry without escalating to ERROR.
        logging.debug("DPU%d: '%s' failed transiently: %s", dpu_id, cmd, e)
        return False

    failing = []
    for parse_output in output_dpu_process:
        status = (parse_output.get('status') or '').lower()
        if status == 'ok':
            continue
        name = (parse_output.get('name') or '').strip()
        failing.append((
            name,
            parse_output.get('status'),
            parse_output.get('state-detail'),
            parse_output.get('state-value'),
        ))

    if failing:
        # Use DEBUG so retries don't spam the log; the caller's wait_until
        # will surface a single assertion if this never converges.
        logging.debug(
            "DPU%d critical process check pending (%d not OK): %s",
            dpu_id, len(failing), failing,
        )
        return False
    return True


def pre_test_check(duthost,
                   platform_api_conn,  # noqa F811
                   num_dpu_modules):
    """
    Collects and checks DPU status on Pre Test
    Args:
       duthost: Host handle
       num_dpu_modules: Gets number of DPU modules
    Returns:
       dpu_on_list: List of DPUs that are ON
       dpu_off_list: List of DPUs that are OFF
       ip_address_list: List of DPU IP address that are ON
    """

    logging.info("Getting DPU On/Off list and IP address list")
    ip_address_list, dpu_on_list, dpu_off_list = get_dpu_link_status(
                                                 duthost, num_dpu_modules,
                                                 platform_api_conn)
    pytest_assert(dpu_on_list and ip_address_list, "No DPUs are ON or IP address list is empty")

    logging.info("Checking DPU connectivity before the operation")
    pytest_assert(wait_until(PING_TIMEOUT, PING_TIME_INT, 0,
                  check_dpu_ping_status, duthost, ip_address_list),
                  "Error: Not all DPUs are pingable on Pre Check")

    logging.info("Checking DPU DB state (CHASSIS_STATE_DB) before the operation")
    for dpu_name in dpu_on_list:
        if is_dpu_db_state_supported(duthost, dpu_name):
            assert_dpu_db_state_ready(duthost, dpu_name)
        else:
            logging.info("%s: DPU_STATE not present in CHASSIS_STATE_DB; skipping DB-state check", dpu_name)

    return ip_address_list, dpu_on_list, dpu_off_list


def post_test_switch_check(duthost, localhost,
                           dpu_on_list, dpu_off_list,
                           ip_address_list):
    """
    Checks Switch, Interface and DPU status Post Test
    Fails the test based if it is not same as Pre test
    Args:
       duthost: Host handle
       dpu_on_list: List of DPUs that are ON
       dpu_off_list: List of DPUs that are OFF
       ip_address_list: List of DPU IP address that are ON
    Returns:
       Returns Nothing
    """

    logging.info("Waiting for ssh connection to switch")
    wait_for_startup(duthost, localhost, SWITCH_MAX_DELAY, SWITCH_MAX_TIMEOUT)

    logging.info("Wait until all critical services are fully started")
    wait_critical_processes(duthost)

    logging.info("Checking for Interface status")
    pytest_assert(wait_until(INTF_MAX_TIMEOUT, INTF_TIME_INT, 0,
                  check_interface_status_of_up_ports, duthost),
                  "Not all ports that are admin up, are operationally UP")
    logging.info("Interfaces are UP")

    logging.info("Checking DPU link status and connectivity")
    pytest_assert(wait_until(PING_MAX_TIMEOUT, PING_MAX_TIME_INT, 0,
                  check_dpu_ping_status,
                  duthost, ip_address_list),
                  "Not all DPUs are pingable")

    return


def get_dpu_uptime(dpuhosts, dpu_id):
    """
    Retrieve the boot time of a DPU as a datetime object using 'uptime -s'.
    Args:
        dpuhosts: DPU host handles
        dpu_id: Integer DPU index
    Returns:
        datetime of last boot, or None if unreachable
    """
    dpuhost = get_dpuhost_for_dpu(dpuhosts, dpu_id)
    if dpuhost is None:
        logging.warning("DPU%d not in dpuhosts; cannot retrieve uptime", dpu_id)
        return None
    try:
        result = dpuhost.command("uptime -s")
        boot_time_str = result["stdout"].strip()
        return datetime.strptime(boot_time_str, "%Y-%m-%d %H:%M:%S")
    except Exception as e:
        # Any of these cases (SSH error, command failure, parse error)
        # indicate the DPU did not come back up properly.
        logging.warning("Failed to get uptime for DPU%d: %s", dpu_id, e)
        return None


def get_all_dpu_uptimes(dpuhosts, dpu_on_list):
    """
    Collect boot times for all online DPUs before a reboot operation.

    The pre-reboot boot time is the anchor used by verify_dpu_rebooted() to
    confirm a DPU actually rebooted.  If we cannot record it here for one or
    more DPUs, there is no reliable way to verify a reboot later, so we fail
    fast at recording time rather than producing ambiguous failures during
    post-test verification.

    Args:
        dpuhosts: DPU host handles
        dpu_on_list: List of DPU names currently online (e.g. ['DPU0', 'DPU1'])
    Returns:
        dict mapping dpu_name -> datetime (last boot time)
    """
    uptimes = {}
    failed = []
    for dpu_name in dpu_on_list:
        dpu_id = int(re.search(r'\d+', dpu_name).group())
        uptimes[dpu_name] = get_dpu_uptime(dpuhosts, dpu_id)
        if uptimes[dpu_name]:
            logging.info("DPU %s last boot time before test: %s", dpu_name, uptimes[dpu_name])
        else:
            logging.error("Could not record pre-test boot time for %s", dpu_name)
            failed.append(dpu_name)
    pytest_assert(
        not failed,
        "Failed to record pre-reboot boot time for DPU(s) {}; "
        "cannot reliably verify reboot afterwards".format(failed)
    )
    return uptimes


def verify_dpu_rebooted(dpuhosts, dpu_name, pre_boot_time):
    """
    Verify that a DPU rebooted by comparing current boot time to pre-reboot boot time.
    Args:
        dpuhosts: DPU host handles
        dpu_name: Name of the DPU (e.g. 'DPU0')
        pre_boot_time: datetime of boot time before reboot
    Returns:
        True if rebooted (boot time changed), False otherwise
    """
    dpu_id = int(re.search(r'\d+', dpu_name).group())
    post_boot_time = get_dpu_uptime(dpuhosts, dpu_id)
    if post_boot_time is None:
        logging.error("Cannot get post-reboot uptime for %s: DPU likely did not come back up", dpu_name)
        return False
    # pre_boot_time presence is guaranteed by get_all_dpu_uptimes() at
    # recording time, so we don't re-check it here.
    rebooted = post_boot_time > pre_boot_time
    if rebooted:
        logging.info("%s confirmed rebooted: boot time changed from %s to %s",
                     dpu_name, pre_boot_time, post_boot_time)
    else:
        logging.error("%s did NOT reboot: boot time unchanged (%s)", dpu_name, pre_boot_time)
    return rebooted


def post_test_dpu_check(duthost, dpuhosts, dpu_name,
                        reboot_cause, extra_dpu_online_timeout=0,
                        pre_boot_times=None):
    """
    Runs all required checks for a given DPU
    Args:
       duthost: Host handle
       dpuhosts: DPU Host handle
       dpu_name: Name of the DPU
    Returns:
       Returns Nothing

    """

    logging.info(f"Checking {dpu_name} is UP post test")
    dpu_online_timeout = DPU_MAX_ONLINE_TIMEOUT + extra_dpu_online_timeout
    check_start_time = time.time()
    pytest_assert(
        wait_until(dpu_online_timeout, DPU_MAX_TIME_INT, 0,
                   check_dpu_module_status, duthost, "on", dpu_name),
        f"DPU {dpu_name} is not operationally UP post the operation"
    )
    dpu_online_time = time.time() - check_start_time
    dpu_proccess_up_timeout = DPU_READY_TIMEOUT - dpu_online_time

    dpu_id = int(re.search(r'\d+', dpu_name).group())
    logging.info(f"Checking critical processes on {dpu_name}")
    pytest_assert(
        wait_until(
            dpu_proccess_up_timeout, DPU_MAX_TIME_INT, 0,
            check_dpu_critical_processes, dpuhosts, dpu_id),
        f"Critical process check for {dpu_name} has been failed"
    )

    if reboot_cause:
        logging.info(f"Checking reboot cause of {dpu_name}")
        pytest_assert(
            wait_until(REBOOT_CAUSE_TIMEOUT, REBOOT_CAUSE_INT, 0,
                       check_dpu_reboot_cause, duthost,
                       dpu_name, reboot_cause),
            f"Reboot cause for DPU {dpu_name} is incorrect"
        )

    # Verify DPU actually rebooted via uptime comparison
    if pre_boot_times and dpu_name in pre_boot_times:
        logging.info(f"Verifying {dpu_name} actually rebooted via uptime comparison")
        pytest_assert(
            verify_dpu_rebooted(dpuhosts, dpu_name, pre_boot_times[dpu_name]),
            f"DPU {dpu_name} did not reboot: boot time is unchanged"
        )

    if is_dpu_db_state_supported(duthost, dpu_name):
        logging.info(f"Checking {dpu_name} DB state (CHASSIS_STATE_DB) is ready post test")
        assert_dpu_db_state_ready(duthost, dpu_name, timeout=dpu_online_timeout)
    else:
        logging.info("%s: DPU_STATE not present in CHASSIS_STATE_DB; skipping DB-state check", dpu_name)


def post_test_dpus_check(duthost, dpuhosts, dpu_on_list, ip_address_list,
                         num_dpu_modules, reboot_cause, extra_dpu_online_timeout=0,
                         pre_boot_times=None):
    """
    Checks DPU OFF/ON and reboot cause status Post Test
    Args:
       duthost: Host handle
       dpuhosts: DPU Host handle
       dpu_on_list: List of DPUs that are ON
       dpu_off_list: List of DPUs that are OFF
       ip_address_list: List of DPU IP address that are ON
       num_dpu_modules: number of dpu modules
    Returns:
       Returns Nothing
    """
    with SafeThreadPoolExecutor(max_workers=num_dpu_modules) as executor:
        logging.info("Post test DPUs check in parallel")
        for dpu in dpu_on_list:
            executor.submit(post_test_dpu_check, duthost,
                            dpuhosts, dpu, reboot_cause,
                            extra_dpu_online_timeout, pre_boot_times)

    logging.info("Checking all powered on DPUs connectivity")
    ping_status = check_dpu_ping_status(duthost, ip_address_list)
    pytest_assert(ping_status == 1, "Ping to one or more DPUs has failed")

    return


def dpus_shutdown_and_check(duthost, dpu_list, num_dpu_modules):
    """
    Parallely Execute DPU shutdown for given DPU list
    Waits and checks parallely whether DPU is actually down
    Args:
       duthost: Host handle
       dpu_list: List of DPUs to be shutdown
       num_dpu_modules: number of dpu modules
    Returns:
       Returns Nothing
    """
    with SafeThreadPoolExecutor(max_workers=num_dpu_modules) as executor:
        logging.info("Check shutdown of DPUs in parallel")
        for dpu_name in dpu_list:
            executor.submit(
                duthost.shell,
                f"sudo config chassis modules shutdown {dpu_name}"
            )
            executor.submit(_wait_for_dpu_status, duthost, dpu_name, "off", "shutdown")


def dpus_startup_and_check(duthost, dpu_list, num_dpu_modules):
    """
    Serialize DPU startup for given DPU list
    Waits and checks parallely whether DPU is actually UP
    Args:
       duthost: Host handle
       dpu_list: List of DPUs to be startup
       num_dpu_modules: number of dpu modules
    Returns:
       Returns Nothing
    """
    logging.info("Dispatching startup commands for DPUs serially")
    for dpu_name in dpu_list:
        duthost.shell(f"sudo config chassis modules startup {dpu_name}")

    with SafeThreadPoolExecutor(max_workers=num_dpu_modules) as executor:
        logging.info("Check startup of DPUs in parallel")
        for dpu_name in dpu_list:
            executor.submit(_wait_for_dpu_status, duthost, dpu_name, "on", "startup")


def check_midplane_status(duthost, dpu_ip, expected_status):
    """
    Check midplane reachability for a given DPU IP
    Args:
        duthost: DUT host handle
        dpu_ip: IP address of the DPU to check
        expected_status: "True" or "False" (string)
    Returns:
        True if the reachability matches expected_status, else False
    """
    output = duthost.show_and_parse("show chassis modules midplane-status")
    for entry in output:
        if entry.get('ip-address') == dpu_ip:
            reachability = entry.get('reachability')
            if reachability is not None:
                return str(reachability).strip().lower() == expected_status.lower()
    return False


def check_dpus_reboot_cause(duthost, dpu_list, num_dpu_modules, reason):
    """
    Waits and checks in parallel the reboot cause of DPUs.
    Args:
       duthost: Host handle
       dpu_list: List of DPUs
       num_dpu_modules: Number of DPU modules
       reason: Expected reboot cause to check for

    Returns:
       Returns Nothing
    """
    results = []

    def collect_result(dpu_name):
        result = wait_until(DPU_MAX_ONLINE_TIMEOUT, DPU_TIME_INT, 0,
                            check_dpu_reboot_cause, duthost, dpu_name, reason)
        results.append((dpu_name, result))

    with SafeThreadPoolExecutor(max_workers=num_dpu_modules) as executor:
        for dpu_name in dpu_list:
            executor.submit(collect_result, dpu_name)

    # Wait for all threads to finish
    executor.shutdown(wait=True)

    # Assert all DPUs passed
    failed = [dpu for dpu, res in results if not res]
    if failed:
        pytest.fail(f"DPUs {failed} did not reboot due to '{reason}'")
    else:
        logging.info(f"All DPUs rebooted due to '{reason}' as expected")


def get_dpu_auto_recovery(duthost):
    """Return DPU auto-recovery from CONFIG_DB DEVICE_METADATA|localhost ('' if unset)."""
    result = duthost.shell(
        f"sonic-db-cli -s CONFIG_DB hget '{DPU_AUTO_RECOVERY_TABLE}|{DPU_AUTO_RECOVERY_KEY}' "
        f"'{DPU_AUTO_RECOVERY_FIELD}'",
        module_ignore_errors=True)
    return result.get("stdout", "").strip()


def set_dpu_auto_recovery(duthost, state):
    """Set DPU auto-recovery in CONFIG_DB DEVICE_METADATA|localhost (runtime only)."""
    duthost.shell(
        f"sonic-db-cli -s --authenticate CONFIG_DB hset '{DPU_AUTO_RECOVERY_TABLE}|{DPU_AUTO_RECOVERY_KEY}' "
        f"'{DPU_AUTO_RECOVERY_FIELD}' '{state}'")
    logging.info("Set %s|%s %s to '%s'",
                 DPU_AUTO_RECOVERY_TABLE, DPU_AUTO_RECOVERY_KEY,
                 DPU_AUTO_RECOVERY_FIELD, state)


def unset_dpu_auto_recovery(duthost):
    """Delete the auto-recovery field from CONFIG_DB DEVICE_METADATA|localhost."""
    duthost.shell(
        f"sonic-db-cli -s --authenticate CONFIG_DB hdel '{DPU_AUTO_RECOVERY_TABLE}|{DPU_AUTO_RECOVERY_KEY}' "
        f"'{DPU_AUTO_RECOVERY_FIELD}'", module_ignore_errors=True)
    logging.info("Deleted %s|%s %s",
                 DPU_AUTO_RECOVERY_TABLE, DPU_AUTO_RECOVERY_KEY,
                 DPU_AUTO_RECOVERY_FIELD)


def sonic_db_hgetall(duthost, db_name, key):
    """Run `sonic-db-cli -s <db_name> hgetall '<key>'` and parse into a dict ({} if absent/failed);
    handles both the dict-repr and line-by-line output formats."""
    result = duthost.shell(
        f"sonic-db-cli -s {db_name} hgetall '{key}'", module_ignore_errors=True)
    stdout = result.get("stdout", "").strip()
    if not stdout or result.get("rc", 1) != 0:
        return {}

    if stdout.startswith("{"):
        try:
            parsed = ast.literal_eval(stdout)
            if isinstance(parsed, dict):
                return {str(k).strip(): str(v).strip() for k, v in parsed.items()}
        except (ValueError, SyntaxError):
            # Not a dict literal; fall back to line-by-line parsing below.
            pass

    lines = stdout.splitlines()
    parsed = {}
    for i in range(0, len(lines) - (len(lines) % 2), 2):
        parsed[lines[i].strip()] = lines[i + 1].strip()
    return parsed


def get_dpu_state_from_chassis_state_db(duthost, dpu_name):
    """
    Read DPU_STATE fields from CHASSIS_STATE_DB for a given DPU.
    Args:
        duthost: Host handle
        dpu_name: Name of the DPU (e.g. 'DPU0')
    Returns:
        dict with all fields from DPU_STATE|<dpu_name>, or empty dict if key
        does not exist.
    """
    return sonic_db_hgetall(duthost, "CHASSIS_STATE_DB", f"DPU_STATE|{dpu_name}")


def is_dpu_db_state_supported(duthost, dpu_name):
    """Return True if CHASSIS_STATE_DB exposes DPU_STATE 'ready_status' for this DPU,
    i.e. the image has the DPU robustness enhancement (guards backward compatibility)."""
    return "ready_status" in get_dpu_state_from_chassis_state_db(duthost, dpu_name)


def get_dpu_reset_count(duthost, dpu_name):
    """Return the DPU_STATE 'reset_count' from CHASSIS_STATE_DB as an int
    (0 when the field is absent or non-numeric). chassisd increments this each
    time it resets/power-cycles a DPU, so a stable value across a window proves
    no reset/reboot was issued."""
    raw = get_dpu_state_from_chassis_state_db(duthost, dpu_name).get("reset_count", "")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def check_dpu_ready_state(duthost, dpu_name):
    """
    Verify DPU is in the fully-ready state in CHASSIS_STATE_DB:
      - dpu_control_plane_state: up
      - dpu_data_plane_state: up
      - dpu_midplane_link_state: up
      - ready_status: true
      - recovery_status: recoverable

    Args:
        duthost: Host handle
        dpu_name: Name of the DPU (e.g. 'DPU0')
    Returns:
        True if DPU is in ready state, False otherwise
    """
    state = get_dpu_state_from_chassis_state_db(duthost, dpu_name)
    if not state:
        logging.debug("No DPU_STATE entry in CHASSIS_STATE_DB for %s", dpu_name)
        return False

    checks = {
        "dpu_control_plane_state": "up",
        "dpu_data_plane_state": "up",
        "dpu_midplane_link_state": "up",
        "ready_status": "true",
        "recovery_status": "recoverable",
    }

    all_ok = True
    for field, expected in checks.items():
        actual = state.get(field, "").lower()
        if actual != expected:
            logging.debug("%s: %s = '%s' (expected '%s')",
                          dpu_name, field, actual, expected)
            all_ok = False

    return all_ok


def check_dpu_not_ready_state(duthost, dpu_name):
    """
    Verify DPU is in a not-ready state in CHASSIS_STATE_DB:
      - ready_status: false

    Args:
        duthost: Host handle
        dpu_name: Name of the DPU (e.g. 'DPU0')
    Returns:
        True if DPU ready_status is false, False otherwise
    """
    state = get_dpu_state_from_chassis_state_db(duthost, dpu_name)
    if not state:
        # Empty state (read failed or key absent) is treated as "unknown"
        # (False) so a transient read error can't end wait_until early.
        logging.debug("No DPU_STATE entry in CHASSIS_STATE_DB for %s", dpu_name)
        return False

    return state.get("ready_status", "").lower() == "false"


def assert_dpu_db_state_ready(duthost, dpu_name, timeout=DPU_MAX_ONLINE_TIMEOUT):
    """
    Wait for and assert that a DPU reaches the ready state in CHASSIS_STATE_DB.
    Args:
        duthost: Host handle
        dpu_name: Name of the DPU (e.g. 'DPU0')
        timeout: Max time to wait for the DPU to become ready
    """
    pytest_assert(
        wait_until(timeout, DPU_TIME_INT, 0,
                   check_dpu_ready_state, duthost, dpu_name),
        f"{dpu_name}: CHASSIS_STATE_DB state not ready "
        f"(expected ready_status=true, recovery_status=recoverable, all planes up). "
        f"Current state: {get_dpu_state_from_chassis_state_db(duthost, dpu_name)}"
    )


def get_testable_dpu(dpu_on_list, ip_address_list, dpuhosts):
    """
    Return the first online DPU that is also present in dpuhosts (has SSH access).
    Args:
        dpu_on_list: List of online DPU names
        ip_address_list: Corresponding list of DPU IP addresses
        dpuhosts: DPU host handles from pytest
    Returns:
        (dpu_name, dpu_ip, dpuhost) or (None, None, None) if none found.
    """
    for idx, dpu_name in enumerate(dpu_on_list):
        dpu_id = int(re.search(r'\d+', dpu_name).group())
        dpuhost = get_dpuhost_for_dpu(dpuhosts, dpu_id)
        if dpuhost is not None:
            return dpu_name, ip_address_list[idx], dpuhost
    return None, None, None


def filter_dpus_in_dpuhosts(dpu_on_list, ip_address_list, dpuhosts):
    """
    Filter dpu_on_list and ip_address_list to only include DPUs present in dpuhosts.
    Args:
        dpu_on_list: List of online DPU names
        ip_address_list: Corresponding list of DPU IP addresses
        dpuhosts: DPU host handles from pytest
    Returns:
        (filtered_dpu_list, filtered_ip_list)
    """
    filtered_dpus = []
    filtered_ips = []
    for idx, dpu_name in enumerate(dpu_on_list):
        dpu_id = int(re.search(r'\d+', dpu_name).group())
        if get_dpuhost_for_dpu(dpuhosts, dpu_id) is not None:
            filtered_dpus.append(dpu_name)
            filtered_ips.append(ip_address_list[idx])
    return filtered_dpus, filtered_ips


def get_dpu_module_index(platform_api_conn, num_dpu_modules, dpu_name):  # noqa: F811
    """
    Resolve the platform-API module index whose name matches dpu_name.

    Args:
        platform_api_conn: platform API connection
        num_dpu_modules: number of DPU modules
        dpu_name: DPU name, e.g. 'DPU0'
    Returns:
        The matching module index, or None if no module reports that name.
    """
    for index in range(num_dpu_modules):
        try:
            name = module.get_name(platform_api_conn, index)
        except Exception as e:
            logging.warning("get_name failed for module index %s: %s", index, e)
            continue
        if name and str(name).strip().upper() == dpu_name.upper():
            return index
    return None


def get_dpu_pci_bus_info(platform_api_conn, num_dpu_modules, dpu_name):  # noqa: F811
    """
    Discover a DPU's PCIe bus address(es) via the platform API
    (ModuleBase.get_pci_bus_info) rather than from the transient
    PCIE_DETACH_INFO STATE_DB table (which only exists after a detach and is
    keyed by PCI address, not DPU name).

    Args:
        platform_api_conn: platform API connection
        num_dpu_modules: number of DPU modules
        dpu_name: DPU name, e.g. 'DPU0'
    Returns:
        A list of PCI bus address strings (e.g. ['0000:03:00.0']), or an empty
        list when the platform does not implement get_pci_bus_info or has no
        mapping for the DPU (caller should skip the test in that case).
    """
    index = get_dpu_module_index(platform_api_conn, num_dpu_modules, dpu_name)
    if index is None:
        logging.warning("Could not resolve platform-API module index for %s", dpu_name)
        return []
    try:
        bus_info = module.get_pci_bus_info(platform_api_conn, index)
    except Exception as e:
        logging.warning("get_pci_bus_info failed for %s (module %s): %s",
                        dpu_name, index, e)
        return []
    if not bus_info:
        return []
    if isinstance(bus_info, str):
        bus_info = [bus_info]
    return [str(bus).strip() for bus in bus_info if str(bus).strip()]
