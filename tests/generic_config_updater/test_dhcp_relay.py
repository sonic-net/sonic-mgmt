import logging
import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.fixtures.duthost_utils import utils_vlan_intfs_dict_orig, \
    utils_vlan_intfs_dict_add, utils_create_test_vlans      # noqa: F401
from tests.common.gu_utils import apply_patch, expect_op_success, expect_res_success, expect_op_failure
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import format_json_patch_for_multiasic
from tests.common.gu_utils import create_checkpoint, delete_checkpoint, rollback
from tests.common.dhcp_relay_utils import (
    configure_sonic_dhcpv4_relay,
    dhcpv4_relay_agent_installed,
    preserve_dhcpv4_relay_config,
    sonic_dhcpv4_flag_config_and_unconfig,
    wait_dhcp_relay_ready,
)


pytestmark = [
    pytest.mark.topology('t0', 'm0'),
]

logger = logging.getLogger(__name__)

SETUP_ENV_CP = "test_setup_checkpoint"
CONFIG_ADD_DEFAULT = "config_add_default"
HELPER_TABLES = {
    "sonic": ("DHCPV4_RELAY", "dhcpv4_servers"),
    "isc": ("VLAN", "dhcp_servers"),
}


@pytest.fixture(params=["sonic", "isc"])
def relay_type(duthosts, rand_one_dut_hostname, request):
    if not dhcpv4_relay_agent_installed(duthosts[rand_one_dut_hostname], request.param):
        pytest.skip(f"{request.param} DHCPv4 relay is not installed on this image")
    return request.param


def helper_path(relay_type, vlan, index):
    table, field = HELPER_TABLES[relay_type]
    return f"/{table}/Vlan{vlan}/{field}/{index}"


@pytest.fixture(scope="module")
def vlan_intfs_dict(utils_vlan_intfs_dict_orig):        # noqa: F811
    """ Add two new vlan for test

    If added vlan_id is 108 and 109, it will add a dict as below
    {108: {'ip': u'192.168.8.1/24', 'orig': False},
     109: {'ip': u'192.168.9.1/24', 'orig': False}}
    """
    logger.info("vlan_intrfs_dict ORIG {}".format(utils_vlan_intfs_dict_orig))
    vlan_intfs_dict = utils_vlan_intfs_dict_add(utils_vlan_intfs_dict_orig, 2)
    logger.info("vlan_intrfs_dict FINAL {}".format(vlan_intfs_dict))
    return vlan_intfs_dict


@pytest.fixture(scope="module")
def first_avai_vlan_port(rand_selected_dut, tbinfo):
    mg_facts = rand_selected_dut.get_extended_minigraph_facts(tbinfo)
    logger.info("Find a vlan port for new created vlan member")

    for v in list(mg_facts['minigraph_vlans'].values()):
        for p in v['members']:
            if p.startswith("Ethernet"):
                return p

    logger.error("No vlan port member ready for test")
    pytest_assert(False, "No vlan port member ready for test")


def create_test_vlans(duthost, cfg_facts, vlan_intfs_dict, first_avai_vlan_port):
    """Generate two vlan config for testing

    This function should generate two VLAN detail shown below
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |   VLAN ID | IP Address       | Ports     | Port Tagging   | Proxy ARP   | DHCP Helper Address   |
    +===========+==================+===========+================+=============+=======================+
    |       108 | 192.168.8.1/24   | Ethernet4 | tagged         | disabled    |                       |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |       109 | 192.168.9.1/24   | Ethernet4 | tagged         | disabled    |                       |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    """

    logger.info("CREATE TEST VLANS START")
    vlan_ports_list = [{
        'dev': first_avai_vlan_port,
        'port_index': 'unused',
        'permit_vlanid': [key for key, value in list(vlan_intfs_dict.items())],
        'pvid': 0
    }]

    utils_create_test_vlans(duthost, cfg_facts, vlan_ports_list, vlan_intfs_dict, delete_untagged_vlan=False)
    logger.info("CREATE TEST VLANS DONE")


def default_setup(duthost, vlan_intfs_list, relay_type):
    """Generate 4 dhcp server for each vlan

    This VLAN detail shows below
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |   VLAN ID | IP Address       | Ports     | Port Tagging   | Proxy ARP   | DHCP Helper Address   |
    +===========+==================+===========+================+=============+=======================+
    |       108 | 192.168.108.1/24 | Ethernet4 | tagged         | disabled    | 192.0.108.1           |
    |           |                  |           |                |             | 192.0.108.2           |
    |           |                  |           |                |             | 192.0.108.3           |
    |           |                  |           |                |             | 192.0.108.4           |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |       109 | 192.168.109.1/24 | Ethernet4 | tagged         | disabled    | 192.0.109.1           |
    |           |                  |           |                |             | 192.0.109.2           |
    |           |                  |           |                |             | 192.0.109.3           |
    |           |                  |           |                |             | 192.0.109.4           |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    """
    cmds = []
    expected_content_dict = {}
    logger.info("default_setup is initiated")
    table, field = HELPER_TABLES[relay_type]
    # Generate 4 dhcp servers for each new created vlan
    for vlan in vlan_intfs_list:
        helpers = ["192.0.{}.{}".format(vlan, i) for i in range(1, 5)]
        expected_content_dict[vlan] = helpers
        cmds.append('sonic-db-cli -s --authenticate CONFIG_DB hset "{}|Vlan{}" "{}@" "{}"'
                    .format(table, vlan, field, ",".join(helpers)))

    duthost.shell_cmds(cmds=cmds)

    if relay_type == "sonic":
        configure_sonic_dhcpv4_relay(duthost)
    else:
        sonic_dhcpv4_flag_config_and_unconfig(duthost, False)

    logger.info("default setup expected_content_dict {}".format(expected_content_dict))
    for vlanid in expected_content_dict:
        expect_res_success_by_vlanid(duthost, vlanid, expected_content_dict[vlanid], [], relay_type)

    logger.info("default_setup DONE")


def get_dhcp_relay_info_from_all_vlans(duthost, relay_type):
    table, _ = HELPER_TABLES[relay_type]
    return duthost.get_running_config_facts().get(table, {})


@pytest.fixture(autouse=True)
def setup_vlan(duthosts, rand_one_dut_hostname, vlan_intfs_dict, first_avai_vlan_port, cfg_facts, vlan_intfs_list,
               relay_type):
    duthost = duthosts[rand_one_dut_hostname]

    with preserve_dhcpv4_relay_config(duthost):
        create_test_vlans(duthost, cfg_facts, vlan_intfs_dict, first_avai_vlan_port)
        default_setup(duthost, vlan_intfs_list, relay_type)
        dhcp_relay_info_before_test = get_dhcp_relay_info_from_all_vlans(duthost, relay_type)
        create_checkpoint(duthost, SETUP_ENV_CP)

        try:
            yield
        finally:
            try:
                output = rollback(duthost, SETUP_ENV_CP)
                pytest_assert(
                    not output['rc'] and "Config rolled back successfully" in output['stdout'],
                    "Rollback to previous setup env failed."
                )
                dhcp_relay_info_after_test = get_dhcp_relay_info_from_all_vlans(duthost, relay_type)
                pytest_assert(
                    dhcp_relay_info_before_test == dhcp_relay_info_after_test,
                    "dhcp relay info should be the same after rollback"
                )
                # Rollback restarts relay asynchronously. Wait before removing its VLANs.
                wait_dhcp_relay_ready(duthost, [relay_type])
            finally:
                delete_checkpoint(duthost, SETUP_ENV_CP)


@pytest.fixture(scope="module")
def vlan_intfs_list(vlan_intfs_dict):
    return [key for key, value in list(vlan_intfs_dict.items()) if not value['orig']]


def dhcp_severs_by_vlanid(duthost, vlanid):
    """Get pid and then only output the related dhcp server info for that pid

    Sample output
    admin@vlab-01:~$ docker exec dhcp_relay ps -fp 73
    UID          PID    PPID  C STIME TTY          TIME CMD
    root          73       1  0 06:39 pts/0    00:00:00 /usr/sbin/dhcrelay -d -m discard -a %h:%p %P \
                                               --name-alias-map-file /tmp/port-name-alias-map.txt -id Vlan1000 \
                                               -iu Vlan100 -iu PortChannel0001 -iu PortChannel0002 -iu PortChannel0003 \
                                               -iu PortChannel0004 192.0.0.1 192.0.0.2 192.0.0.3 192.0.0.4
    """
    cmds = "docker exec dhcp_relay supervisorctl status \
        | grep 'dhcpv4-relay-Vlan{} ' | awk '{{print $4}}'".format(vlanid)
    output = duthost.shell(cmds)
    pytest_assert(
        not output['rc'],
        "'{}' is not running successfully".format(cmds)
    )

    pid = output['stdout'].strip(",")
    logger.info("pid {} for Vlan{}".format(pid, vlanid))

    cmds = 'docker exec dhcp_relay ps -fp {} | sed "1d"'.format(pid)
    output = duthost.shell(cmds)
    pytest_assert(
        not output['rc'],
        "'{}' is not running successfully".format(cmds)
    )

    return output


def expect_res_success_by_vlanid(duthost, vlanid, expected_content_list, unexpected_content_list, relay_type):
    if relay_type == "sonic":
        table, field = HELPER_TABLES[relay_type]
        entry = duthost.get_running_config_facts().get(table, {}).get(f"Vlan{vlanid}", {})
        helpers = entry.get(field, [])
        for helper in expected_content_list:
            pytest_assert(helper in helpers, f"Expected {helper} in the helper list for Vlan{vlanid}")
        for helper in unexpected_content_list:
            pytest_assert(helper not in helpers, f"Found removed helper {helper} on Vlan{vlanid}")
        return

    output = dhcp_severs_by_vlanid(duthost, vlanid)
    expect_res_success(duthost, output, expected_content_list, unexpected_content_list)


# DHCP_RELAY TEST
def test_dhcp_relay_tc1_rm_nonexist(rand_selected_dut, vlan_intfs_list, relay_type):
    """Test remove nonexisted dhcp server on default setup
    """
    dhcp_rm_nonexist_json = [
        {
            "op": "remove",
            "path": helper_path(relay_type, vlan_intfs_list[0], 5)
        }]
    dhcp_rm_nonexist_json = format_json_patch_for_multiasic(duthost=rand_selected_dut,
                                                            json_data=dhcp_rm_nonexist_json,
                                                            is_asic_specific=True)

    tmpfile = generate_tmpfile(rand_selected_dut)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(rand_selected_dut, json_data=dhcp_rm_nonexist_json, dest_file=tmpfile)
        expect_op_failure(output)
    finally:
        delete_tmpfile(rand_selected_dut, tmpfile)


def test_dhcp_relay_tc2_add_exist(rand_selected_dut, vlan_intfs_list, relay_type):
    """Test add existed dhcp server on default setup
    """
    dhcp_add_exist_json = [
        {
            "op": "add",
            "path": helper_path(relay_type, vlan_intfs_list[0], 0),
            "value": "192.0." + str(vlan_intfs_list[0]) + ".1"
        }]
    dhcp_add_exist_json = format_json_patch_for_multiasic(duthost=rand_selected_dut, json_data=dhcp_add_exist_json)

    tmpfile = generate_tmpfile(rand_selected_dut)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(rand_selected_dut, json_data=dhcp_add_exist_json, dest_file=tmpfile)
        expect_op_failure(output)
    finally:
        delete_tmpfile(rand_selected_dut, tmpfile)


def test_dhcp_relay_tc3_add_and_rm(rand_selected_dut, vlan_intfs_list, relay_type):
    """Test mixed add and rm ops for dhcp server on default setup

    This VLAN detail should show below after test
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |   VLAN ID | IP Address       | Ports     | Port Tagging   | Proxy ARP   | DHCP Helper Address   |
    +===========+==================+===========+================+=============+=======================+
    |       108 | 192.168.108.1/24 | Ethernet4 | tagged         | disabled    | 192.0.108.1           |
    |           |                  |           |                |             | 192.0.108.2           |
    |           |                  |           |                |             | 192.0.108.3           |
    |           |                  |           |                |             | 192.0.108.4           |
    |           |                  |           |                |             | 192.0.108.5           |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |       109 | 192.168.109.1/24 | Ethernet4 | tagged         | disabled    | 192.0.109.1           |
    |           |                  |           |                |             | 192.0.109.2           |
    |           |                  |           |                |             | 192.0.109.3           |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    """
    dhcp_add_rm_json = [
        {
            "op": "remove",
            "path": helper_path(relay_type, vlan_intfs_list[1], 3)
        },
        {
            "op": "add",
            "path": helper_path(relay_type, vlan_intfs_list[0], 4),
            "value": "192.0." + str(vlan_intfs_list[0]) + ".5"
        }]
    dhcp_add_rm_json = format_json_patch_for_multiasic(duthost=rand_selected_dut, json_data=dhcp_add_rm_json)

    tmpfile = generate_tmpfile(rand_selected_dut)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(rand_selected_dut, json_data=dhcp_add_rm_json, dest_file=tmpfile)
        expect_op_success(rand_selected_dut, output)
        wait_dhcp_relay_ready(rand_selected_dut, [relay_type])

        expected_content_list = ["192.0." + str(vlan_intfs_list[0]) + ".5"]
        unexpected_content_list = ["192.0." + str(vlan_intfs_list[1]) + ".4"]
        expect_res_success_by_vlanid(rand_selected_dut, vlan_intfs_list[0], expected_content_list, [], relay_type)
        expect_res_success_by_vlanid(rand_selected_dut, vlan_intfs_list[1], [], unexpected_content_list, relay_type)
    finally:
        delete_tmpfile(rand_selected_dut, tmpfile)


def test_dhcp_relay_tc4_replace(rand_selected_dut, vlan_intfs_list, relay_type):
    """Test replace dhcp server on default setup

    This VLAN detail should show below after test
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |   VLAN ID | IP Address       | Ports     | Port Tagging   | Proxy ARP   | DHCP Helper Address   |
    +===========+==================+===========+================+=============+=======================+
    |       108 | 192.168.108.1/24 | Ethernet4 | tagged         | disabled    | 192.0.108.2           |
    |           |                  |           |                |             | 192.0.108.3           |
    |           |                  |           |                |             | 192.0.108.4           |
    |           |                  |           |                |             | 192.0.108.8           |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    |       109 | 192.168.109.1/24 | Ethernet4 | tagged         | disabled    | 192.0.109.1           |
    |           |                  |           |                |             | 192.0.109.2           |
    |           |                  |           |                |             | 192.0.109.3           |
    |           |                  |           |                |             | 192.0.109.4           |
    +-----------+------------------+-----------+----------------+-------------+-----------------------+
    """
    dhcp_replace_json = [
        {
            "op": "replace",
            "path": helper_path(relay_type, vlan_intfs_list[0], 0),
            "value": "192.0." + str(vlan_intfs_list[0]) + ".8"
        }]
    dhcp_replace_json = format_json_patch_for_multiasic(duthost=rand_selected_dut, json_data=dhcp_replace_json)

    tmpfile = generate_tmpfile(rand_selected_dut)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(rand_selected_dut, json_data=dhcp_replace_json, dest_file=tmpfile)
        expect_op_success(rand_selected_dut, output)
        wait_dhcp_relay_ready(rand_selected_dut, [relay_type])

        expected_content_list = ["192.0." + str(vlan_intfs_list[0]) + ".8"]
        unexpected_content_list = ["192.0." + str(vlan_intfs_list[0]) + ".1"]
        expect_res_success_by_vlanid(rand_selected_dut, vlan_intfs_list[0],
                                     expected_content_list, unexpected_content_list, relay_type)
    finally:
        delete_tmpfile(rand_selected_dut, tmpfile)
