import ipaddress
import logging
import pytest
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert as py_assert
from tests.common.helpers.assertions import pytest_require as py_require
from dhcp_server_test_common import clean_dhcp_server_config

DHCP_RELAY_CONTAINER_NAME = "dhcp_relay"
DHCP_SERVER_CONTAINER_NAME = "dhcp_server"
DHCP_SERVER_FEATRUE_NAME = "dhcp_server"


@pytest.fixture(scope="module")
def parse_vlan_setting_from_running_config(duthost, tbinfo):
    vlan_brief = duthost.get_vlan_brief()
    first_vlan_name = list(vlan_brief.keys())[0]
    first_vlan_info = list(vlan_brief.values())[0]
    first_vlan_prefix = first_vlan_info['interface_ipv4'][0]
    disabled_host_interfaces = tbinfo['topo']['properties']['topology'].get('disabled_host_interfaces', [])
    connected_ptf_ports_idx = [interface for interface in
                               tbinfo['topo']['properties']['topology'].get('host_interfaces', [])
                               if interface not in disabled_host_interfaces]
    dut_intf_to_ptf_index = duthost.get_extended_minigraph_facts(tbinfo)['minigraph_ptf_indices']
    connected_dut_intf_to_ptf_index = {k: v for k, v in dut_intf_to_ptf_index.items() if v in connected_ptf_ports_idx}
    vlan_members = first_vlan_info['members']
    vlan_member_with_ptf_idx = [(member, connected_dut_intf_to_ptf_index[member])
                                for member in vlan_members if member in connected_dut_intf_to_ptf_index]
    py_assert(len(vlan_member_with_ptf_idx) >= 2, 'Vlan members is too little for testing')
    vlan_net = ipaddress.ip_network(address=first_vlan_prefix, strict=False)
    vlan_gateway = first_vlan_prefix.split('/')[0]
    vlan_hosts = [str(host) for host in vlan_net.hosts()]
    # to avoid configurate an range contains gateway ip, simply ignore all ip before gateway and gateway itself
    vlan_hosts_after_gateway = vlan_hosts[vlan_hosts.index(vlan_gateway) + 1:]
    py_assert(len(vlan_hosts_after_gateway) >= 2, 'Vlan size is too small for testing')
    vlan_setting = {
        'vlan_name': first_vlan_name,
        'vlan_gateway': vlan_gateway,
        'vlan_subnet_mask': str(vlan_net.netmask),
        'vlan_hosts': vlan_hosts_after_gateway,
        'vlan_member_with_ptf_idx': vlan_member_with_ptf_idx,
    }

    logging.info("The vlan_setting before test is %s" % vlan_setting)
    return vlan_setting['vlan_name'], \
        vlan_setting['vlan_gateway'], \
        vlan_setting['vlan_subnet_mask'], \
        vlan_setting['vlan_hosts'], \
        vlan_setting['vlan_member_with_ptf_idx']


def is_dhcprelayd_running(duthost):
    """
    Check if dhcprelayd is running in the dhcp_relay container, handling
    dynamic supervisor process naming.

    The dhcp_relay container's supervisor config is dynamically generated from
    a Jinja2 template (docker-dhcp-relay.supervisord.conf.j2) at container
    startup based on CONFIG_DB state. The template conditionally includes
    dhcp-relay.programs.j2, which creates a [group:dhcp-relay] section that
    groups dhcprelayd and dhcp6relay together.

    The group is created when there are VLANs with DHCP relay configured
    (dhcp_servers or dhcpv6_servers in CONFIG_DB). On a normal production DUT,
    this is almost always the case, and the process appears as
    "dhcp-relay:dhcprelayd" (group:program format). In this state,
    supervisorctl requires the group prefix; the bare name "dhcprelayd"
    returns "ERROR (no such process)" (rc=4).

    When the relay count is 0 (no VLANs with dhcp_servers or dhcpv6_servers),
    the template skips the group section, and dhcprelayd becomes a standalone
    [program:dhcprelayd]. In this state, the bare name works but the
    group-prefixed name fails.

    Note: the enable_sonic_dhcpv4_relay_agent fixture teardown does not cause
    this condition — config dhcpv4_relay add/del does not modify VLAN.dhcp_servers,
    so the original relay config remains intact after teardown. The no-group state
    has been observed in practice but the exact trigger is unclear; it may result
    from external CONFIG_DB modifications or edge cases during container restarts.

    This function tries both naming conventions to handle either state.
    """
    # Try group format first (normal production state)
    result = duthost.shell(
        "docker exec {} supervisorctl status dhcp-relay:dhcprelayd".format(DHCP_RELAY_CONTAINER_NAME),
        module_ignore_errors=True)
    if "RUNNING" in result.get("stdout", ""):
        return True
    # Fall back to standalone format (after test fixture modifies CONFIG_DB)
    result = duthost.shell(
        "docker exec {} supervisorctl status dhcprelayd".format(DHCP_RELAY_CONTAINER_NAME),
        module_ignore_errors=True)
    return "RUNNING" in result.get("stdout", "")


@pytest.fixture(scope="module", autouse=True)
def dhcp_server_setup_teardown(duthost):
    features_state, _ = duthost.get_feature_status()
    py_require(DHCP_SERVER_FEATRUE_NAME in features_state, "Skip on vs testbed without dhcp server feature")
    was_enabled_at_start = "enabled" in features_state.get(DHCP_SERVER_FEATRUE_NAME, "")
    if not was_enabled_at_start:
        duthost.shell("config feature state dhcp_server enabled")
        duthost.shell("sudo systemctl restart dhcp_relay.service")
        duthost.critical_services_tracking_list()

    def is_supervisor_subprocess_running(duthost, container_name, app_name):
        return "RUNNING" in duthost.shell(f"docker exec {container_name} supervisorctl status {app_name}")["stdout"]

    py_assert(
        wait_until(120, 1, 1,
                   is_supervisor_subprocess_running,
                   duthost,
                   DHCP_SERVER_CONTAINER_NAME,
                   "dhcp-server-ipv4:kea-dhcp4"),
        'feature dhcp_server is enabled but container is not running'
    )
    py_assert(
        wait_until(120, 1, 1,
                   is_dhcprelayd_running,
                   duthost),
        'dhcprelayd in container dhcp_relay is not running'
    )

    yield

    if not was_enabled_at_start:
        # Leave dhcp_server enabled on platforms that ship the feature. Disabling
        # it here persists disabled state in config while pytest may still track
        # dhcp_server as critical (stale list from when the module enabled it),
        # so later config_reload waits for a container that will not start.
        duthost.shell("config feature state dhcp_server enabled", module_ignore_errors=True)
        duthost.shell("sudo systemctl restart dhcp_relay.service", module_ignore_errors=True)
        duthost.critical_services_tracking_list()


@pytest.fixture(scope="function", autouse=True)
def clean_dhcp_server_config_after_test(duthost, request):
    if request.node.get_closest_marker("preserve_dhcp_server_config"):
        yield
        return

    clean_dhcp_server_config(duthost)

    if "enable_sonic_dhcpv4_relay_agent" in request.fixturenames:
        # Make relay restoration run after DHCP server configuration cleanup.
        request.getfixturevalue("enable_sonic_dhcpv4_relay_agent")

    yield

    clean_dhcp_server_config(duthost)
