import pytest
import logging
import random
import shlex

from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert

logger = logging.getLogger(__name__)


pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any')
]


def get_pid(duthost, process_name):
    return duthost.shell("pgrep {}".format(process_name), module_ignore_errors=True)["stdout"]


def save_reload_config(duthost):

    def _check_process_ready(duthost, process_name, old_pid):
        new_pid = get_pid(duthost, process_name)
        logger.debug("_check_orchagent_ready: {} PID {}".format(process_name, new_pid))
        return new_pid != "" and new_pid != old_pid

    orchagent_pid = get_pid(duthost, "orchagent")
    telemetry_pid = get_pid(duthost, "telemetry")

    result = duthost.shell("sudo config save -y")
    logger.debug("Save config: {}".format(result))
    result = duthost.shell("sudo config reload -y -f")
    logger.debug("Reload config: {}".format(result))

    pytest_assert(wait_until(360, 2, 0, _check_process_ready, duthost, "orchagent", orchagent_pid),
                  "The orchagent not start after change subtype")

    pytest_assert(wait_until(360, 2, 0, _check_process_ready, duthost, "telemetry", telemetry_pid),
                  "The telemetry not start after change subtype")


@pytest.fixture
def enable_zmq(duthost):
    metadata = 'sonic-db-cli CONFIG_DB {} "DEVICE_METADATA|localhost" subtype'
    subtype = duthost.command(metadata.format("hget"))["stdout"].strip()
    logger.debug("subtype: {}".format(subtype))

    # the device already enable SmartSwitch
    if subtype == "SmartSwitch":
        yield
        return

    relay_processes = set()
    if "dhcp_relay" in duthost.critical_services:
        status = dhcp_relay_status(duthost)
        relay_processes.update(status["running_critical_process"] + status["exited_critical_process"])
        pytest_assert(
            any(name in relay_processes for name in ("dhcp-relay:dhcprelayd", "dhcprelayd")),
            f"DHCP relay coordinator not reported before enabling ZMQ: {status}",
        )

    try:
        duthost.command(metadata.format("hset") + " SmartSwitch")
        save_reload_config(duthost)
        pytest_assert(
            wait_until(360, 10, 120, duthost.critical_services_fully_started),
            "Not all critical services are fully started"
        )

        config_facts = duthost.config_facts(
            host=duthost.hostname, source="running"
        )["ansible_facts"]
        bgp_neighbors = config_facts.get('BGP_NEIGHBOR', {})
        pytest_assert(
            wait_until(360, 10, 0, duthost.check_bgp_session_state,
                       bgp_neighbors),
            "bgp sessions {} are not up".format(bgp_neighbors)
        )
        yield
    finally:
        if subtype:
            duthost.command(
                f'{metadata.format("hset")} {shlex.quote(subtype)}'
            )
        else:
            duthost.command(metadata.format("hdel"))
        save_reload_config(duthost)

        if relay_processes:
            wait_for_dhcp_relay(duthost, relay_processes)


def dhcp_relay_status(duthost):
    status = duthost.critical_process_status("dhcp_relay")
    if status["status"] and not status["running_critical_process"]:
        # Without a relay group, supervisord exposes the coordinator by its bare name.
        coordinator = duthost.command(
            "docker exec dhcp_relay supervisorctl status dhcprelayd", module_ignore_errors=True
        )
        if coordinator["rc"] == 0 and coordinator["stdout"].split()[:2] == ["dhcprelayd", "RUNNING"]:
            return {**status, "running_critical_process": ["dhcprelayd"]}
    return status


def wait_for_dhcp_relay(duthost, expected_processes):
    # The relay container can run before its workers finish waiting for ports.
    service = "dhcp_relay"
    status = None

    def relay_ready():
        nonlocal status
        status = dhcp_relay_status(duthost)
        return status["status"] and expected_processes.issubset(status["running_critical_process"])

    if wait_until(180, 5, 0, relay_ready) or relay_ready():
        return

    unit = duthost.get_service_props(service, props=["ActiveState", "Result"])
    pytest.fail(
        "DHCP relay did not recover after restoring the subtype: "
        f"expected {sorted(expected_processes)}, status {status}, systemd {unit}"
    )


def gnmi_set(duthost, ptfhost, delete_list, update_list, replace_list):
    ip = duthost.mgmt_ip
    port = 8080
    cmd = ('timeout --kill-after=5s 60s /root/env-python3/bin/python '
           '/root/gnxi/gnmi_cli_py/py_gnmicli.py ')
    cmd += '--timeout 30 -g -o example.com '
    cmd += '-t %s -p %u ' % (ip, port)
    cmd += '-xo sonic-db '
    cmd += '-m set-update '
    xpath = ''
    xvalue = ''
    for path in delete_list:
        path = path.replace('sonic-db:', '')
        xpath += ' ' + path
        xvalue += ' ""'
    for update in update_list:
        update = update.replace('sonic-db:', '')
        result = update.rsplit(':', 1)
        xpath += ' ' + result[0]
        xvalue += ' ' + result[1]
    for replace in replace_list:
        replace = replace.replace('sonic-db:', '')
        result = replace.rsplit(':', 1)
        xpath += ' ' + result[0]
        if '#' in result[1]:
            xvalue += ' ""'
        else:
            xvalue += ' ' + result[1]
    cmd += '--xpath ' + xpath
    cmd += ' '
    cmd += '--value ' + xvalue
    output = ptfhost.shell(cmd, module_ignore_errors=True)
    pytest_assert(output.get('rc') == 0,
                  "gNMI command failed: {}".format(output))
    error = "GRPC error\n"
    if error in output['stdout']:
        result = output['stdout'].split(error, 1)
        raise Exception("GRPC error:" + result[1])
    return


def test_gnmi_zmq(duthosts,
                  rand_one_dut_hostname,
                  ptfhost,
                  setup_gnmi_tls,
                  enable_zmq):
    duthost = duthosts[rand_one_dut_hostname]

    command = 'ps -auxww | grep "/usr/sbin/telemetry.*--port 8080"'
    gnmi_process = duthost.shell(command, module_ignore_errors=True)["stdout"]
    logger.debug("gnmi_process: {}".format(gnmi_process))

    file_name = "vnet.txt"
    vnet_key = "Vnet{}".format(random.randint(0, 1000))
    text = "{\"" + vnet_key + "\": {\"vni\": \"1000\", \"guid\": \"559c6ce8-26ab-4193-b946-ccc6e8f930b2\"}}"
    with open(file_name, 'w') as file:
        file.write(text)
    ptfhost.copy(src=file_name, dest='/root')
    # Add DASH_VNET_TABLE
    update_list = ["/sonic-db:APPL_DB/localhost/DASH_VNET_TABLE:@/root/%s" % (file_name)]
    gnmi_set(duthost, ptfhost, [], update_list, [])

    command = 'sonic-db-cli APPL_DB keys "*" | grep "DASH_VNET_TABLE:{}"'.format(vnet_key)
    appl_db_key = duthost.shell(command, module_ignore_errors=True)["stdout"]
    logger.debug("appl_db_key: {}".format(appl_db_key))
    assert appl_db_key == "DASH_VNET_TABLE:{}".format(vnet_key)
