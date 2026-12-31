import pytest
import logging
import time

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.frr_generic,
    pytest.mark.topology('any')
]

FRR_USER_UID = '300'
RESTRICTED_ACCESS_PORTS = ['2601', '2605', '2616']
UID_RESTRICTED_PORTS = ['2620']


def generate_iptables_rule():
    # Keep Zebra's TCP/2601 ACL rules as defense in depth without a listener.
    iptables_rules = []
    iptables_rules.append("-o lo -p tcp -m tcp --dport 2601 -j DROP")
    iptables_rules.append("-o lo -p tcp -m tcp --dport 2620 -j DROP")
    iptables_rules.append("-o lo -p tcp -m tcp --dport 2601 -m owner --uid-owner 300 -j ACCEPT")
    iptables_rules.append("-o lo -p tcp -m tcp --dport 2620 -m owner --uid-owner 300 -j ACCEPT")
    return iptables_rules


def restart_caclmgrd(duthost, asic=None):
    expected_rules = generate_iptables_rule()
    ns_prefix = asic.ns_arg.strip() if asic and asic.ns_arg else "sudo"
    stable_checks = [0]

    def _check_caclmgrd_ready():
        # Wait until caclmgrd is running with no active child processes and the
        # expected rules are present on two consecutive checks, covering both the
        # startup and initial ConfigDB ACL update passes across namespaces.
        cmd = (
            'pid=$(systemctl show -p MainPID --value caclmgrd); '
            '[ -n "$pid" ] && [ "$pid" -gt 0 ] && [ -z "$(pgrep -P "$pid")" ]'
        )
        if duthost.shell(cmd, module_ignore_errors=True)['rc'] != 0:
            stable_checks[0] = 0
            return False

        res = duthost.command("{} iptables -S".format(ns_prefix), module_ignore_errors=True)
        iptables_output = res.get("stdout_lines", []) if res.get("rc") == 0 else []
        if all("-A OUTPUT {}".format(rule) in iptables_output for rule in expected_rules):
            stable_checks[0] += 1
            return stable_checks[0] >= 2
        stable_checks[0] = 0
        return False

    duthost.shell('sudo systemctl restart caclmgrd')
    pytest_assert(wait_until(120, 3, 5, _check_caclmgrd_ready), "caclmgrd not ready")


def setup_iptables_rule(duthost, action="add", asic=None):
    if action == "add":
        restart_caclmgrd(duthost, asic=asic)
    else:
        iptables_rules = generate_iptables_rule()
        ns_prefix = asic.ns_arg.strip() if asic and asic.ns_arg else "sudo"

        # Dynamically construct and execute iptables deletion commands
        for rule in iptables_rules:
            command = "{} iptables -D OUTPUT {}".format(ns_prefix, rule)
            duthost.shell(command)


def verify_daemon_tcp_ports(duthost, asic=None):
    # Capture local address/port to verify restrictions
    ns_prefix = asic.ns_arg.strip() if asic and asic.ns_arg else "sudo"
    netstat_outputs = duthost.shell(
        "{} netstat -tlnp | awk '{{print $4}}'".format(ns_prefix), module_ignore_errors=True
    )["stdout"]
    listening_ports = set()
    for address in netstat_outputs.splitlines():
        # Split at the last colon to separate the port from an IPv4 or IPv6 address.
        address_parts = address.rsplit(":", 1)
        port = address_parts[-1]
        listening_ports.add(port)

    # Set membership compares complete port strings, so 26010 does not match 2601.
    for port in RESTRICTED_ACCESS_PORTS:
        pytest_assert(port not in listening_ports, "port {} is accessable".format(port))

    for port in UID_RESTRICTED_PORTS:
        pytest_assert(port in listening_ports, "port {} is not accessable".format(port))


def verify_iptables_rules_exist(duthost, asic=None):
    expected_rules = generate_iptables_rule()
    ns_prefix = asic.ns_arg.strip() if asic and asic.ns_arg else "sudo"
    iptables_output = duthost.command("{} iptables -S".format(ns_prefix))["stdout_lines"]

    logger.info('iptables_output = {}'.format(iptables_output))

    for rule in expected_rules:
        command = "-A OUTPUT {}".format(rule)
        pytest_assert(command in iptables_output, "'{}' is missing".format(rule))


def verify_port_accessibility_for_other_users(duthost, port, restrict=True, asic=None):
    command = ('timeout 5s bash -c "until </dev/tcp/localhost/{}; do sleep 0.1; done" '
               '&& echo "success" || echo "fail"'.format(port))
    if asic and asic.ns_arg:
        command = '{} {}'.format(asic.ns_arg.strip(), command)
    output = duthost.shell(command)["stdout"]
    if restrict:
        pytest_assert("fail" in output, "Port {} is accessible by users other than FRR_USER_UID".format(port))
    else:
        pytest_assert("success" in output, "Port {} is not accessible".format(port))


def verify_port_accessibility_fpmsyncd(duthost, asic=None):
    container = asic.get_docker_name("bgp") if asic else "bgp"
    cmd = "docker exec {} supervisorctl restart fpmsyncd".format(container)

    duthost.command(cmd, module_ignore_errors=True)
    time.sleep(5)

    # verify the connection between fpmsyncd and zebra
    ns_prefix = asic.ns_arg.strip() if asic and asic.ns_arg else "sudo"
    cmd = '{} ss -tupn | grep 2620'.format(ns_prefix)
    output = duthost.shell(cmd, module_ignore_errors=True)['stdout']
    logger.info("cmd = {}, output = {}".format(cmd, output))
    pytest_assert("fpmsyncd" in output and "zebra" in output, "Connection issue detected")


def test_zebra_uid(frr_config_mode, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    uid_command = "ps -ef | grep /usr/lib/frr/zebra | grep -v grep | awk '{print $1}'"
    uid_output = duthost.shell(uid_command)["stdout"].strip()
    if not uid_output:
        pytest.fail("Failed to get zebra uid")
    uids = uid_output.splitlines()
    pytest_assert(all(uid == FRR_USER_UID for uid in uids),
                  "uid output = {} are not equal to expected zebra uid = {}".format(uids, FRR_USER_UID))


def test_daemon_tcp_port_access_restrictions(
    frr_config_mode, duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_rand_one_frontend_asic_index
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance(enum_rand_one_frontend_asic_index)
    verify_daemon_tcp_ports(duthost, asic)
    verify_iptables_rules_exist(duthost, asic)
    for port in UID_RESTRICTED_PORTS:
        verify_port_accessibility_for_other_users(duthost, port, asic=asic)
    verify_port_accessibility_fpmsyncd(duthost, asic)


def test_iptables_rule_persistence(
    frr_config_mode, duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_rand_one_frontend_asic_index
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance(enum_rand_one_frontend_asic_index)
    restart_caclmgrd(duthost, asic=asic)
    verify_daemon_tcp_ports(duthost, asic)
    verify_iptables_rules_exist(duthost, asic)
    for port in UID_RESTRICTED_PORTS:
        verify_port_accessibility_for_other_users(duthost, port, asic=asic)
    verify_port_accessibility_fpmsyncd(duthost, asic)


def test_add_remove_stress(
    frr_config_mode, duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_rand_one_frontend_asic_index,
    restart_caclmgrd_after_stress_test
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance(enum_rand_one_frontend_asic_index)
    for _ in range(10):  # Repeat the add/remove cycle
        setup_iptables_rule(duthost, "remove", asic=asic)
        verify_port_accessibility_fpmsyncd(duthost, asic)

        setup_iptables_rule(duthost, "add", asic=asic)
        for port in UID_RESTRICTED_PORTS:
            verify_port_accessibility_for_other_users(duthost, port, asic=asic)
        verify_port_accessibility_fpmsyncd(duthost, asic)


@pytest.fixture(scope="function")
def restart_caclmgrd_after_stress_test(
    duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_rand_one_frontend_asic_index
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance(enum_rand_one_frontend_asic_index)
    yield
    # Ensure recovery action is always performed
    restart_caclmgrd(duthost, asic=asic)
