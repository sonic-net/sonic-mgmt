import pytest

import time
import logging
import ipaddress
import json
from collections import Counter

from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.helpers.constants import ARP_RESPONDER_DEFAULT_CONFIG
from tests.ptf_runner import ptf_runner
from tests.common.utilities import wait_until
from tests.common.fixtures.ptfhost_utils import \
    copy_acstests_directory, copy_ptftests_directory, copy_arp_responder_py  # noqa: F401
from tests.common.config_reload import config_reload

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0")
]

PTF_LAG_NAME = "bond1"
PTF_LAG_MAC = "00:11:22:33:44:66"
DUT_LAG_NAME = "PortChannel1"
# Definition of behind or not behind:
# Port behind lag means ports that in a lag, port not behind lag means ports that not in a lag.
# In this test case, for example, create lag between DUT and PTF.
# Lag on DUT contains Ethernet4, Ethernet8. Lag on PTF contains eth1, eth2.
# Then Ethernet4, Ethernet8, eth1, eth2 are called "port_behind_lag".
# For testing the connectivity of lag, select a port on the DUT that is not in the lag such as Ethernet12,
# and select the port connected to Ethernet12 on PTF such as eth3.
# Then Ethernet12 and eth3 are called "port_not_behind_lag".
ATTR_PORT_BEHIND_LAG = "port_behind_lag"
ATTR_PORT_NOT_BEHIND_LAG = "port_not_behind_lag"
TEST_DIR = "/tmp/acstests/"
HWSKU_INTF_NUMBERS_DICT = {
    "Mellanox-SN2700": 16,
    "ACS-MSN4600C": 16,
    "Mellanox-SN2700": 16,
    "Mellanox-SN3800-D112C8": 16,
    "Force10-S6000": 16
}
# To save time when debugging: if True, wouldn't run config_reload() in dut_teardown() and wouldn't recover acl table
IS_DEBUG = False
DEAFULT_NUMBER_OF_MEMBER_IN_LAG = 8
DISABLE_ARP_REPLY = 8
ENABLE_ARP_REPLY = 0


def config_cmd(asic, group, args):
    """
    Build a 'config <group> <args>' command, with the ASIC namespace option on multi-ASIC DUTs

    Args:
        asic: ASIC instance on multi-ASIC DUTs, None on single-ASIC DUTs
        group: config command group, e.g. 'vlan'
        args: arguments after the command group
    """
    if asic is None:
        return "config {} {}".format(group, args)
    return "config {} {} {}".format(group, asic.cli_ns_option, args)


def del_member_from_vlan(duthost, vlan_id, member_name, asic=None):
    if asic is None:
        duthost.del_member_from_vlan(vlan_id, member_name)
    else:
        duthost.command(config_cmd(asic, "vlan", "member del {} {}".format(vlan_id, member_name)))


def add_member_to_vlan(duthost, vlan_id, member_name, is_tagged=True, asic=None):
    if asic is None:
        duthost.add_member_to_vlan(vlan_id, member_name, is_tagged)
    else:
        duthost.command(config_cmd(asic, "vlan", "member add {}{} {}".format(
            "" if is_tagged else "-u ", vlan_id, member_name)))


def transfer_vlan_member(duthost, src_vlan_id, dst_vlan_id, member_name, asic=None):
    """
    Transfer vlan member from src to dst

    Args:
        duthost: DUT host object
        src_vlan_id: src vlan id
        dst_vlan_id: dst vlan id
        member_name: name of member to be transfered
        asic: ASIC instance on multi-ASIC DUTs, None on single-ASIC DUTs
    """
    del_member_from_vlan(duthost, src_vlan_id, member_name, asic)
    add_member_to_vlan(duthost, dst_vlan_id, member_name, False, asic)


def fast_dut_restore(duthost, dut_ports, src_vlan_id, vlan, asic=None):
    """
    Restore DUT configuration by reverse operation of adding lag
    This function wouldn't recover acl table deleted in previous step!!!

    Args:
        duthost: DUT host object
        dut_lag_map: imformation about lag in dut
        src_vlan_id: src vlan id
        asic: ASIC instance on multi-ASIC DUTs, None on single-ASIC DUTs
    """
    # Del port channel member
    for dut_lag_member in dut_ports[ATTR_PORT_BEHIND_LAG].values():
        duthost.shell(config_cmd(asic, "portchannel", "member del {} {}".format(DUT_LAG_NAME, dut_lag_member)))
        add_member_to_vlan(duthost, src_vlan_id, dut_lag_member, False, asic)

    del_member_from_vlan(duthost, vlan["id"], DUT_LAG_NAME, asic)
    duthost.shell(config_cmd(asic, "portchannel", "del {}".format(DUT_LAG_NAME)))
    transfer_vlan_member(duthost, vlan["id"], src_vlan_id, dut_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"], asic)
    if asic is None:
        duthost.remove_ip_from_port("Vlan{}".format(vlan["id"]), vlan["ip"])
    else:
        duthost.shell(config_cmd(asic, "interface", "ip remove Vlan{} {}".format(vlan["id"], vlan["ip"])))
    duthost.shell(config_cmd(asic, "vlan", "del {}".format(vlan["id"])))


def dut_teardown(duthost, dut_ports, src_vlan_id, vlan, asic=None):
    """
    Restore dut configuration

    Args:
        duthost: DUT host object
        dut_lag_map: imformation about lag in dut
        src_vlan_id: id of vlan members is used for testing
        asic: ASIC instance on multi-ASIC DUTs, None on single-ASIC DUTs
    """
    if IS_DEBUG:
        # To save time, try a fast restore first, wouldn't restore the acl table
        try:
            fast_dut_restore(duthost, dut_ports, src_vlan_id, vlan, asic)
        except Exception:
            config_reload(duthost)
    else:
        config_reload(duthost)


def set_arp_reply(ptfhost, interface_list, value):
    """
    Disable / Enable arp reply per interface
    """
    for interface in interface_list:
        ptfhost.shell("sysctl -w net.ipv4.conf.{}.arp_ignore={}".format(interface, value))
    # "sysctl -w" already applies each setting live. A bare "sysctl -p" only
    # reads the legacy /etc/sysctl.conf, which Debian trixie's procps no longer
    # ships, so it fails on newer PTF images. Reload from the drop-in dirs
    # instead, tolerating their absence.
    ptfhost.shell("sysctl --system", module_ignore_errors=True)


def ptf_teardown(ptfhost, ptf_ports):
    """
    Restore ptf configuration

    Args:
        ptfhost: PTF host object
        ptf_lag_map: imformation about lag in ptf
    """
    # Restore linux arp response
    set_arp_reply(ptfhost, [PTF_LAG_NAME, ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"]], ENABLE_ARP_REPLY)

    ptfhost.set_dev_no_master(PTF_LAG_NAME)

    port_name_list = ptf_ports[ATTR_PORT_BEHIND_LAG].values()
    for ptf_lag_member in port_name_list:
        ptfhost.set_dev_no_master(ptf_lag_member)
        ptfhost.set_dev_up_or_down(ptf_lag_member, True)

    ptfhost.shell("ip link del {}".format(PTF_LAG_NAME))
    ptfhost.shell("ip addr del {} dev {}".format(ptf_ports["ip"][ATTR_PORT_NOT_BEHIND_LAG],
                                                 ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"]))
    ptfhost.ptf_nn_agent()
    ptfhost.shell('supervisorctl stop arp_responder', module_ignore_errors=True)
    # Remove the arp_responder config rendered during setup_ptf_lag so it cannot
    # be re-used by a subsequent test that starts arp_responder with the default
    # config path.
    ptfhost.file(path=ARP_RESPONDER_DEFAULT_CONFIG, state="absent")


def setup_dut_lag(duthost, dut_ports, vlan, src_vlan_id, asic=None):
    """
    Setup dut lag

    Args:
        duthost: DUT host object
        dut_ports: ports need to configure
        vlan: information about vlan configuration
        src_vlan_id: ip of vlan whose member is used for testing
        asic: ASIC instance to configure on multi-ASIC DUTs, None on single-ASIC DUTs

    Returns:
        information about dut lag
    """
    # Port in acl table can't be added to port channel, and acl table can only be updated by json file
    if asic is None:
        duthost.remove_acl_table("EVERFLOW")
        duthost.remove_acl_table("EVERFLOWV6")
    else:
        for acl_table in ["EVERFLOW", "EVERFLOWV6"]:
            duthost.command("config acl remove table {} {}".format(acl_table, asic.cli_ns_option))
    # Create port channel
    duthost.shell(config_cmd(asic, "portchannel", "add {}".format(DUT_LAG_NAME)))

    port_list_idx = 0
    port_list = list(dut_ports[ATTR_PORT_BEHIND_LAG].values())
    # Add ports to port channel
    for port_list_idx in range(0, len(dut_ports[ATTR_PORT_BEHIND_LAG])):
        port_name = port_list[port_list_idx]
        del_member_from_vlan(duthost, src_vlan_id, port_name, asic)
        duthost.shell(config_cmd(asic, "portchannel", "member add {} {}".format(DUT_LAG_NAME, port_name)))
        port_list_idx += 1

    duthost.shell(config_cmd(asic, "vlan", "add {}".format(vlan["id"])))
    duthost.shell(config_cmd(asic, "interface", "ip add Vlan{} {}".format(vlan["id"], vlan["ip"])))
    add_member_to_vlan(duthost, vlan["id"], DUT_LAG_NAME, False, asic)
    transfer_vlan_member(duthost, src_vlan_id, vlan["id"], dut_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"], asic)
    duthost.shell("sonic-clear fdb all")
    if asic is None:
        duthost.shell("sonic-clear arp")
    else:
        duthost.shell("sonic-clear arp {}".format(asic.cli_ns_option))
    time.sleep(5)


def setup_ptf_lag(ptfhost, ptf_ports):
    """
    Setup ptf lag

    Args:
        ptfhost: PTF host object
        ptf_ports: ports need to configure
        vlan: information about vlan configuration

    Returns:
        information about ptf lag
    """
    lag_ip = ptf_ports["ip"]["lag"]
    port_not_behind_lag_ip = ptf_ports["ip"][ATTR_PORT_NOT_BEHIND_LAG]
    # Add lag
    ptfhost.create_lag(PTF_LAG_NAME, lag_ip, "802.3ad")

    # Add member to lag
    for _, port_name in list(ptf_ports[ATTR_PORT_BEHIND_LAG].items()):
        ptfhost.add_intf_to_lag(PTF_LAG_NAME, port_name)

    # Setup MAC manually for bond interface to avoid packets being dropped on leaf fanout or root fanout.
    # The original MAC of bond interface can be seen in /proc/net/bonding/bond1.
    # and will be restored when ptf lag is deleted.
    ptfhost.shell("ip link set {} address {}".format(PTF_LAG_NAME, PTF_LAG_MAC))
    ptfhost.startup_lag(PTF_LAG_NAME)
    ptfhost.add_ip_to_dev(ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"], port_not_behind_lag_ip)
    ptfhost.ptf_nn_agent()
    setup_arp_responder(ptf_ports, ptfhost)
    # Wait for lag sync
    time.sleep(10)


def setup_arp_responder(ptf_ports, ptfhost):
    # Disable linux arp response on port, let arp_responder to response.
    set_arp_reply(ptfhost, [PTF_LAG_NAME, ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"]], DISABLE_ARP_REPLY)

    logger.info('Copy ARP responder to the PTF container  {}'.format(ptfhost.hostname))
    ptfhost.copy(src='scripts/arp_responder.py', dest='/opt')

    arp_responder_conf = {}
    arp_responder_conf[PTF_LAG_NAME] = [ptf_ports["ip"]["lag"].split("/")[0]]
    arp_responder_conf[ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"]] = \
        [ptf_ports["ip"]["port_not_behind_lag"].split("/")[0]]
    with open(ARP_RESPONDER_DEFAULT_CONFIG, "w") as ar_config:
        json.dump(arp_responder_conf, ar_config)
    ptfhost.copy(src=ARP_RESPONDER_DEFAULT_CONFIG, dest=ARP_RESPONDER_DEFAULT_CONFIG)
    ptfhost.host.options["variable_manager"].extra_vars.update({"arp_responder_args": ""})
    ptfhost.template(src="templates/arp_responder.conf.j2", dest="/etc/supervisor/conf.d/arp_responder.conf")

    ptfhost.shell("supervisorctl reread && supervisorctl update")
    ptfhost.shell("supervisorctl restart arp_responder")


def generate_port_config(duthost, tbinfo, most_common_port_speed, asic=None):
    """
    Setup dut and ptf based on ports available in dut vlan

    Args:
        ptfhost: PTF host object
        duthost: DUT host object
        tbinfo: fixture provides information about testbed
        asic: ASIC instance whose VLAN ports are used on multi-ASIC DUTs, None on single-ASIC DUTs

    Returns:
        information about lag of ptf and dut
    """
    # Get number of members in a lag
    dut_hwsku = duthost.facts["hwsku"]
    number_of_lag_member = HWSKU_INTF_NUMBERS_DICT.get(dut_hwsku, DEAFULT_NUMBER_OF_MEMBER_IN_LAG)

    # Get id of vlan that concludes enough up ports as src_vlan_id, port in this vlan is used for testing
    cfg_facts = (asic or duthost).config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    port_status = cfg_facts["PORT"]
    src_vlan_id = get_vlan_id(cfg_facts, number_of_lag_member)
    pytest_require(src_vlan_id != -1, "Can't get usable vlan concluding enough member")

    dut_ports = {
        ATTR_PORT_BEHIND_LAG: {},
        ATTR_PORT_NOT_BEHIND_LAG: {}
    }
    src_vlan_members = cfg_facts["VLAN_MEMBER"]["Vlan{}".format(src_vlan_id)]
    # specific LAG interface from t0-56-po2vlan topo, which can't be tested
    src_vlan_members.pop('PortChannel201', None)
    # Get the port correspondence between DUT and PTF
    if asic is None:
        port_index_map = cfg_facts["port_index_map"]
    else:
        # The per-ASIC port_index_map of config_facts is not guaranteed to match the PTF port indices
        port_index_map = duthost.get_extended_minigraph_facts(tbinfo)["minigraph_ptf_indices"]
    port_speed, ports_num = most_common_port_speed
    number_of_lag_member = ports_num if ports_num < number_of_lag_member else number_of_lag_member
    # Get dut_ports (behind / not behind lag) used for creating dut lag by src_vlan_members and port_index_map
    for port_name, _ in list(src_vlan_members.items()):
        if asic is not None and port_name not in port_index_map:
            continue
        port_id = port_index_map[port_name]
        if port_status[port_name]['speed'] == port_speed and \
                len(dut_ports[ATTR_PORT_BEHIND_LAG]) < number_of_lag_member:
            dut_ports[ATTR_PORT_BEHIND_LAG][port_id] = port_name

        if port_id not in dut_ports[ATTR_PORT_BEHIND_LAG] and not len(dut_ports[ATTR_PORT_NOT_BEHIND_LAG]):
            dut_ports[ATTR_PORT_NOT_BEHIND_LAG] = {
                "port_id": port_id,
                "port_name": port_name
                }

    ptf_ports = {
        ATTR_PORT_BEHIND_LAG: {},
        ATTR_PORT_NOT_BEHIND_LAG: {}
    }
    duts_map = tbinfo["duts_map"]
    dut_indx = duts_map[duthost.hostname]
    # Get available port in PTF
    host_interfaces = tbinfo["topo"]["ptf_map"][str(dut_indx)]
    ptf_ports_available_in_topo = {}
    for key in host_interfaces:
        ptf_ports_available_in_topo[host_interfaces[key]] = "eth{}".format(
            host_interfaces[key] if asic is not None else key)

    # Get ptf_ports (behind / not behind lag) used for creating ptf lag by ptf_ports_available_in_topo and dut_ports
    for port_id in ptf_ports_available_in_topo:
        if port_id in dut_ports[ATTR_PORT_BEHIND_LAG]:
            ptf_ports[ATTR_PORT_BEHIND_LAG][port_id] = ptf_ports_available_in_topo[port_id]
        elif port_id == dut_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_id"]:
            ptf_ports[ATTR_PORT_NOT_BEHIND_LAG] = {
                "port_id": port_id,
                "port_name": ptf_ports_available_in_topo[port_id]
            }

    pytest_require(len(ptf_ports[ATTR_PORT_BEHIND_LAG]) == len(dut_ports[ATTR_PORT_BEHIND_LAG])
                   and "port_id" in ptf_ports[ATTR_PORT_NOT_BEHIND_LAG],
                   "Can't get enough ports in ptf")

    vlan = {
        "id": 109,
        "ip": "192.168.9.1/24"
    }
    ip_splits = vlan["ip"].split("/")
    vlan_ip = ipaddress.ip_address(str(ip_splits[0]))
    lag_ip = "{}/{}".format(vlan_ip + 1, ip_splits[1])
    port_not_behind_lag_ip = "{}/{}".format(vlan_ip + 2, ip_splits[1])
    ptf_ports["ip"] = {
        "lag": lag_ip,
        ATTR_PORT_NOT_BEHIND_LAG: port_not_behind_lag_ip
    }
    return dut_ports, ptf_ports, src_vlan_id, vlan


def get_vlan_id(cfg_facts, number_of_lag_member):
    """
    Determine if Vlan have enough port members needed

    Args:
        cfg_facts: DUT config facts
        number_of_lag_member: number of lag members needed for test
    """
    port_status = cfg_facts["PORT"]
    src_vlan_id = -1
    pytest_require("VLAN_MEMBER" in cfg_facts, "Can't get vlan member")
    for vlan_name, members in list(cfg_facts["VLAN_MEMBER"].items()):
        # Number of members in vlan is insufficient
        if len(members) < number_of_lag_member + 1:
            continue

        # Get count of available port in vlan
        count = 0
        members.pop('PortChannel201', None)  # specific LAG interface from t0-56-po2vlan topo, which can't be tested
        for vlan_member in members:
            if port_status[vlan_member].get("admin_status", "down") != "up":
                continue

            count += 1
            if count == number_of_lag_member + 1:
                src_vlan_id = int(''.join([i for i in vlan_name if i.isdigit()]))
                break

        if src_vlan_id != -1:
            break
    return src_vlan_id


@pytest.fixture(scope="module")
def lag_test_asic(duthost):
    """
    Get the front-end ASIC used by the test on a multi-ASIC DUT.

    The ASICs of a multi-ASIC DUT may not be connected to each other (isolated topologies), so the test
    LAG, VLAN and PTF ports are all taken from the first front-end ASIC with a usable VLAN.

    Returns:
        The SonicAsic instance, or None on single-ASIC DUTs
    """
    if not duthost.is_multi_asic:
        return None
    number_of_lag_member = HWSKU_INTF_NUMBERS_DICT.get(duthost.facts["hwsku"], DEAFULT_NUMBER_OF_MEMBER_IN_LAG)
    selected_asic = None
    for asic in duthost.frontend_asics:
        cfg_facts = asic.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        if cfg_facts.get("VLAN_MEMBER") and get_vlan_id(cfg_facts, number_of_lag_member) != -1:
            selected_asic = asic
            break
    pytest_require(selected_asic is not None, "Can't get usable vlan concluding enough member on any ASIC")
    logger.info("Use {} for the LAG member test".format(selected_asic.namespace))
    return selected_asic


@pytest.fixture(scope="module")
def ptf_dut_setup_and_teardown(duthost, ptfhost, tbinfo, most_common_port_speed, lag_test_asic):
    """
    Setup and teardown of ptf and dut

    Args:
        duthost: DUT host object
        ptfhost: PTF host object
        tbinfo: fixture provides information about testbed
    """
    dut_ports, ptf_ports, src_vlan_id, vlan = generate_port_config(duthost, tbinfo, most_common_port_speed,
                                                                   lag_test_asic)
    try:
        setup_dut_lag(duthost, dut_ports, vlan, src_vlan_id, lag_test_asic)
        setup_ptf_lag(ptfhost, ptf_ports)

        yield dut_ports, ptf_ports, vlan
    except Exception as err:
        pytest.fail("Setup failed with error: {}".format(err))
    finally:
        ptf_teardown(ptfhost, ptf_ports)
        dut_teardown(duthost, dut_ports, src_vlan_id, vlan, lag_test_asic)


@pytest.fixture(scope="module")
def most_common_port_speed(duthost, lag_test_asic):
    """
    Determine ports with most common speed

    Args:
        duthost: DUT host object
    Returns:
        Ports with most common speed and amount of such ports
    """
    cfg_facts = (lag_test_asic or duthost).config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    port_status = cfg_facts["PORT"]
    number_of_lag_member = HWSKU_INTF_NUMBERS_DICT.get(duthost.facts["hwsku"], DEAFULT_NUMBER_OF_MEMBER_IN_LAG)
    src_vlan_id = get_vlan_id(cfg_facts, number_of_lag_member)
    pytest_require(src_vlan_id != -1, "Can't get usable vlan concluding enough member")
    src_vlan_members = cfg_facts["VLAN_MEMBER"]["Vlan{}".format(src_vlan_id)]
    # specific LAG interface from t0-56-po2vlan topo, which can't be tested
    src_vlan_members.pop('PortChannel201', None)
    all_ports_speeds = [port_status[port_name]['speed'] for port_name in src_vlan_members]
    port_speed, ports_num = Counter(all_ports_speeds).most_common(1)[0]
    return port_speed, ports_num


def check_arp(duthost, port_name, ip_address):
    res = duthost.command("show arp", module_ignore_errors=True)
    if res["rc"] != 0:
        return False
    output_lines = res["stdout_lines"]
    for line in output_lines:
        if ip_address in line and port_name in line:
            return True
    return False


def get_port_channel_status(duthost, asic=None):
    if asic is None:
        return duthost.get_port_channel_status(DUT_LAG_NAME)
    teamd_docker = asic.get_docker_name("teamd")
    res = duthost.command("docker exec -i {} teamdctl {} state dump".format(teamd_docker, DUT_LAG_NAME))
    return json.loads(res["stdout"])


def test_lag_member_status(duthost, most_common_port_speed, lag_test_asic, ptf_dut_setup_and_teardown):
    """
    Test ports' status of members in a lag

    Test steps:
        1.) Setup DUT and PTF
        2.) Get status of port channel new added and verify number of member and members' status is correct
    """
    port_channel_status = get_port_channel_status(duthost, lag_test_asic)
    dut_hwsku = duthost.facts["hwsku"]
    number_of_lag_member = HWSKU_INTF_NUMBERS_DICT.get(dut_hwsku, DEAFULT_NUMBER_OF_MEMBER_IN_LAG)
    _, ports_num = most_common_port_speed
    number_of_lag_member = ports_num if ports_num < number_of_lag_member else number_of_lag_member
    pytest_assert("ports" in port_channel_status and number_of_lag_member == len(port_channel_status["ports"]),
                  "get port status error")
    for _, status in list(port_channel_status["ports"].items()):
        pytest_assert(status["runner"]["selected"], "status of lag member error")
        if "partner_retry_count" in status["runner"]:
            pytest_assert(status["runner"]["partner_retry_count"] == 3,
                          "partner retry count is incorrect; expected 3, but is {}"
                          .format(status["runner"]["partner_retry_count"]))


def run_lag_member_traffic_test(duthost, dut_vlan, ptf_ports, ptfhost, asic=None):
    """
    Run lag member traffic test

    Args:
        duthost: DUT host object
        dut_vlan: vlan information in dut
        ptf_lag_map: information about lag in ptf
        ptfhost: PTF host object
        asic: ASIC instance of the test ports on multi-ASIC DUTs, None on single-ASIC DUTs
    """
    ptf_lag = {
        "port_list": list(ptf_ports[ATTR_PORT_BEHIND_LAG].values()),
        "ip": ptf_ports["ip"]["lag"]
    }
    ptf_not_lag = ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]
    ptf_not_lag["ip"] = ptf_ports["ip"][ATTR_PORT_NOT_BEHIND_LAG]
    params = {
        "dut_mac": duthost.facts["router_mac"] if asic is None else asic.get_router_mac(),
        "dut_vlan": dut_vlan,
        "ptf_lag": ptf_lag,
        ATTR_PORT_NOT_BEHIND_LAG: ptf_not_lag,
        "kvm_support": True
    }
    ptf_runner(ptfhost, 'acstests', "lag_test.LagMemberTrafficTest", "/root/ptftests", params=params, is_python3=True)


def test_lag_member_traffic(copy_acstests_directory, ptfhost, duthost, lag_test_asic,  # noqa: F811
                            ptf_dut_setup_and_teardown):
    """
    Test traffic about ports in a lag

    Test steps:
        1.) Setup DUT and PTF
        2.) Send ICMP request packet from port behind lag in PTF to port behind lag in DUT,
            and then verify receive ICMP reply packet in PTF lag
        3.) Send ICMP request packet from port behind lag in PTF to port not behind lag in PTF,
            and then verify receive the packet in port not behind lag
        4.) Send ICMP request packet from port not behind lag in PTF to port behind lag in PTF,
            and then verify recieve the packet in port behind lag
    """
    dut_ports, ptf_ports, vlan = ptf_dut_setup_and_teardown
    ping_format = "ping -c 5 -w 2 -l 5 -I {} {}"

    vlan_ip = vlan["ip"].split("/")[0]
    not_behind_lag_ping_cmd = ping_format.format(ptf_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"], vlan_ip)

    # ping dut from port not behind lag, port not behind lag and lag interface to refresh arp table in dut.
    ptfhost.command(not_behind_lag_ping_cmd, module_ignore_errors=True)
    ptfhost.command(ping_format.format(PTF_LAG_NAME, vlan_ip), module_ignore_errors=True)

    if duthost.facts["asic_type"] != "vs":
        pytest_assert(wait_until(10, 1, 0, check_arp, duthost, DUT_LAG_NAME, ptf_ports["ip"]["lag"].split("/")[0]),
                      "Arp info for portchannel is not correct")
    pytest_assert(wait_until(10, 1, 0, check_arp, duthost, dut_ports[ATTR_PORT_NOT_BEHIND_LAG]["port_name"],
                             ptf_ports["ip"][ATTR_PORT_NOT_BEHIND_LAG].split("/")[0]),
                  "Arp info for port not behind lag is not correct")

    run_lag_member_traffic_test(duthost, vlan, ptf_ports, ptfhost, lag_test_asic)
