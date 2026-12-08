import pytest
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert
from dhcp_server_test_common import apply_dhcp_server_config_gcu, empty_config_patch, \
        append_common_config_patch
from tests.common.dhcp_relay_utils import enable_sonic_dhcpv4_relay_agent    # noqa: F401

pytestmark = [
    pytest.mark.topology('mx'),
    pytest.mark.parametrize("relay_agent", ["isc-relay-agent", "sonic-relay-agent"]),
]


@pytest.fixture(scope="module", autouse=True)
def dhcp_client_setup_teardown_on_ptf(ptfhost, creds):
    http_proxy = creds.get("proxy_env", {}).get("http_proxy", "")
    http_param = "-o Acquire::http::proxy='{}'".format(http_proxy) if http_proxy != "" else ""
    ptfhost.shell("apt-get {} update".format(http_param), module_ignore_errors=True)
    ptfhost.shell("apt-get {} install isc-dhcp-client -y".format(http_param))

    yield

    ptfhost.shell("apt-get remove isc-dhcp-client -y", module_ignore_errors=True)


def test_dhcp_server_with_multiple_dhcp_clients(
    duthost,
    ptfhost,
    parse_vlan_setting_from_running_config,
    enable_sonic_dhcpv4_relay_agent,  # noqa: F811
    relay_agent
):
    """
        Make sure all ports can get assigend ip when all ports request ip at same time
    """
    vlan_name, gateway, net_mask, vlan_hosts, vlan_members_with_ptf_idx = parse_vlan_setting_from_running_config
    start_command = " && ".join(["dhclient -nw eth%s" % ptf_index for _, ptf_index in vlan_members_with_ptf_idx])
    end_command = " ; ".join(["dhclient -r eth%s" % ptf_index for _, ptf_index in vlan_members_with_ptf_idx])
    try:
        config_to_apply = empty_config_patch()
        dut_ports, _ = zip(*vlan_members_with_ptf_idx)
        exp_assigned_ip_ranges = [[ip] for ip in vlan_hosts[:len(vlan_members_with_ptf_idx)]]
        append_common_config_patch(
            config_to_apply,
            vlan_name,
            gateway,
            net_mask,
            dut_ports,
            exp_assigned_ip_ranges
        )
        apply_dhcp_server_config_gcu(duthost, config_to_apply)
        ptfhost.shell(start_command)

        def all_ip_shown_up(ptfhost, expected_assigned_ips):
            ip_addr_output = ptfhost.shell("ip addr")['stdout']
            for expected_ip in expected_assigned_ips:
                if expected_ip not in ip_addr_output:
                    return False
            return True
        expected_assigned_ips = [range[0] for range in exp_assigned_ip_ranges]
        pytest_assert(
            wait_until(20, 1, 1,
                       all_ip_shown_up,
                       ptfhost,
                       expected_assigned_ips),
            'Not all configurated IP shown up on ptf interfaces'
        )
    finally:
        ptfhost.shell(end_command, module_ignore_errors=True)
        ptfhost.shell("killall dhclient", module_ignore_errors=True)
