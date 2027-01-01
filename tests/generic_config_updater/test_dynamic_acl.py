import logging
import time
import pytest
import binascii
import netaddr
import struct
import math
import json

from tests.common.helpers.assertions import pytest_require, pytest_assert

import scapy

from ptf.mask import Mask
import ptf.packet as packet

from scapy.all import socket

from scapy.fields import MACField, ShortEnumField, FieldLenField, ShortField
from scapy.data import ETHER_ANY
from scapy.layers.dhcp6 import _DHCP6OptGuessPayload

from tests.common import constants

import ptf.testutils as testutils

from ipaddress import ip_interface, ip_network, IPv6Network, IPv4Network

from tests.common.fixtures.ptfhost_utils import remove_ip_addresses     # noqa: F401
from tests.common.fixtures.ptfhost_utils import run_icmp_responder     # noqa: F401
from tests.common.fixtures.ptfhost_utils import change_mac_addresses     # noqa: F401
from tests.common.fixtures.ptfhost_utils import run_garp_service     # noqa: F401
from tests.common.gu_utils import expect_op_success, expect_op_failure
from tests.common.gu_utils import create_checkpoint, delete_checkpoint, rollback_or_reload
from tests.common.gu_utils import apply_formed_json_patch
from tests.common.gu_utils import expect_acl_rule_match, expect_acl_rule_removed
from tests.common.gu_utils import expect_acl_table_match_multiple_bindings
from tests.generic_config_updater.gu_utils import format_and_apply_template, load_and_apply_json_patch
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_rand_selected_tor  # noqa: F401
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports  # noqa: F401
from tests.common.dualtor.dual_tor_utils import setup_standby_ports_on_rand_unselected_tor  # noqa: F401
from tests.common.dualtor.dual_tor_utils import show_muxcable_status
from tests.common.dualtor.dual_tor_common import mux_config  # noqa: F401
from tests.common.utilities import get_all_upstream_neigh_type, get_all_downstream_neigh_type, \
    increment_ipv4_addr, increment_ipv6_addr, is_ipv6_only_topology, wait_until
from tests.common.dualtor.dual_tor_utils import rand_selected_interface  # noqa: F401
from tests.common.dualtor.dual_tor_mock import set_mux_state  # noqa: F401

pytestmark = [
    pytest.mark.topology('t0', 'm0'),
]

logger = logging.getLogger(__name__)

CREATE_CUSTOM_TABLE_TYPE_FILE = "create_custom_table_type.json"
CREATE_CUSTOM_TABLE_TEMPLATE = "create_custom_table.j2"
CREATE_FORWARD_RULES_TEMPLATE = "create_forward_rules.j2"
CREATE_SRC_IP_FORWARD_RULE_TEMPLATE = "create_src_ip_forward_rule.j2"
CREATE_SRC_IPV6_FORWARD_RULE_TEMPLATE = "create_src_ipv6_forward_rule.j2"
CREATE_FORWARD_RULES_SAME_PRIORITY_TEMPLATE = "create_forward_rules_same_priority.j2"
CREATE_SECONDARY_FORWARD_RULES_TEMPLATE = "create_secondary_forward_rules.j2"
CREATE_INITIAL_DROP_RULE_TEMPLATE = "create_initial_drop_rule.j2"
CREATE_SECONDARY_DROP_RULE_TEMPLATE = "create_secondary_drop_rule.j2"
CREATE_THREE_DROP_RULES_TEMPLATE = "create_three_drop_rules.j2"
CREATE_ARP_FORWARD_RULE_FILE = "create_arp_forward_rule.json"
CREATE_NDP_FORWARD_RULE_FILE = "create_ndp_forward_rule.json"
CREATE_DHCP_FORWARD_RULE_FILE = "create_dhcp_forward_rule_both.json"
CREATE_ICMP_IPV4V6_DST_IP_FORWARD_RULES_TEMPLATE = "create_icmp_ipv4v6_dst_ip_forward_rules.j2"
REPLACE_RULES_TEMPLATE = "replace_rules.j2"
REPLACE_NONEXISTENT_RULE_FILE = "replace_nonexistent_rule.json"
REMOVE_RULE_TEMPLATE = "remove_rule.j2"
REMOVE_TABLE_FILE = "remove_table.json"
REMOVE_NONEXISTENT_TABLE_FILE = "remove_nonexistent_table.json"
REMOVE_TABLE_TYPE_FILE = "remove_table_type.json"

IP_SOURCE = "192.168.0.3"
IPV6_SOURCE = "fc02:1000::3"

DST_IP_FORWARDED_ORIGINAL = "103.23.2.1"
DST_IPV6_FORWARDED_ORIGINAL = "103:23:2:1::1"

DST_IP_FORWARDED_REPLACEMENT = "103.23.2.2"
DST_IPV6_FORWARDED_REPLACEMENT = "103:23:2:2::1"

DST_IP_FORWARDED_SCALE_PREFIX = "103.23.4."
DST_IPV6_FORWARDED_SCALE_PREFIX = "103:23:4:"

DST_IP_BLOCKED = "103.23.3.1"
DST_IPV6_BLOCKED = "103:23:3:1::1"

MAX_IP_RULE_PRIORITY = 800
MAX_DROP_RULE_PRIORITY = 200
DEFAULT_MAX_ACL_RULE_SCALE = 75

# DHCP Constants

BROADCAST_MAC = 'ff:ff:ff:ff:ff:ff'
BROADCAST_IP = '255.255.255.255'
DEFAULT_ROUTE_IP = '0.0.0.0'
DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
DHCP_PKT_BOOTP_MIN_LEN = 300

# DHCPv6 Constants

IPv6 = scapy.layers.inet6.IPv6
DHCP6_Solicit = scapy.layers.dhcp6.DHCP6_Solicit
DHCP6_RelayForward = scapy.layers.dhcp6.DHCP6_RelayForward
DHCP6OptRelayMsg = scapy.layers.dhcp6.DHCP6OptRelayMsg

DHCP6OptClientId = scapy.layers.dhcp6.DHCP6OptClientId
DHCP6OptOptReq = scapy.layers.dhcp6.DHCP6OptOptReq
DHCP6OptElapsedTime = scapy.layers.dhcp6.DHCP6OptElapsedTime
DHCP6OptIA_NA = scapy.layers.dhcp6.DHCP6OptIA_NA
DUID_LL = scapy.layers.dhcp6.DUID_LL
DHCP6OptIfaceId = scapy.layers.dhcp6.DHCP6OptIfaceId

BROADCAST_MAC_V6 = '33:33:00:01:00:02'
BROADCAST_IP_V6 = 'ff02::1:2'
DHCP_CLIENT_PORT_V6 = 546
DHCP_SERVER_PORT_V6 = 547

dhcp6opts = {79: "OPTION_CLIENT_LINKLAYER_ADDR",  # RFC6939
             }


# key: hwsku name
# value: max number of ACL entries supported by the sku
rules_per_hwsku = {
    # Wistron
    'Wistron_sw_to3200k_32x100': 50,
    'wistron_6512_32r_32x100': 50
    }


@pytest.fixture(scope="module", autouse=True)
def remove_dataacl_table(duthosts, rand_selected_dut):
    """
    Remove DATAACL to free TCAM resources.
    """
    TABLE_NAME_1 = "DATAACL"
    for duthost in duthosts:
        lines = duthost.shell(cmd="show acl table {}".format(TABLE_NAME_1))['stdout_lines']
        data_acl_existing = False
        for line in lines:
            if TABLE_NAME_1 in line:
                data_acl_existing = True
                break

        if data_acl_existing:
            # Remove DATAACL
            logger.info("Removing ACL table {}".format(TABLE_NAME_1))
            rand_selected_dut.shell(cmd="config acl remove table {}".format(TABLE_NAME_1))

    if not data_acl_existing:
        yield
        return

    yield
    # Recover DATAACL
    config_db_json = "/etc/sonic/config_db.json"
    output = rand_selected_dut.shell("sonic-cfggen -j {} --var-json \"ACL_TABLE\"".format(config_db_json))['stdout']
    entry_json = json.loads(output)
    if TABLE_NAME_1 in entry_json:
        entry = entry_json[TABLE_NAME_1]
        cmd_create_table = "config acl add table {} {} -p {} -s {}"\
            .format(TABLE_NAME_1, entry['type'], ",".join(entry['ports']), entry['stage'])
        logger.info("Restoring ACL table {}".format(TABLE_NAME_1))
        rand_selected_dut.shell(cmd_create_table)


class _LLAddrField(MACField):
    pass


class DHCP6OptClientLinkLayerAddr(_DHCP6OptGuessPayload):  # RFC6939
    name = "DHCP6 Option - Client Link Layer address"
    fields_desc = [ShortEnumField("optcode", 79, dhcp6opts),
                   FieldLenField("optlen", None, length_of="clladdr",
                                 adjust=lambda pkt, x: x + 2),
                   ShortField("lltype", 1),  # ethernet
                   _LLAddrField("clladdr", ETHER_ANY)]


# Fixtures
@pytest.fixture(scope="module")
def setup(rand_selected_dut, rand_unselected_dut, tbinfo, vlan_name, topo_scenario, ptfadapter, ptfhost):
    """Setup various variables neede for different tests"""

    mg_facts = rand_selected_dut.get_extended_minigraph_facts(tbinfo)
    config_facts = rand_selected_dut.get_running_config_facts()
    is_dualtor = False
    if "dualtor" in tbinfo["topo"]["name"]:
        vlan_name = list(mg_facts['minigraph_vlans'].keys())[0]
        # Use VLAN MAC as router MAC on dual-tor testbed
        router_mac = rand_selected_dut.get_dut_iface_mac(vlan_name)
        is_dualtor = True
    else:
        router_mac = rand_selected_dut.facts['router_mac']

    topo = tbinfo["topo"]["type"]
    if topo_scenario == "m0_vlan_scenario":
        topo = "m0_vlan"
    elif topo_scenario == "m0_l3_scenario":
        topo = "m0_l3"

    res = rand_selected_dut.shell('cat /sys/class/net/{}/address'.format(vlan_name))
    v4_vlan_mac = res['stdout']
    switch_loopback_ip = mg_facts['minigraph_lo_interfaces'][0]['addr']

    # Get the list of upstream/downstream ports
    downstream_ports = []
    upstream_ports = []
    downstream_port_ids = []
    upstream_port_ids = []

    # Dynamically check if portchannels exist in the topology
    has_portchannels = bool(mg_facts.get('minigraph_portchannels'))

    if topo == "m0_l3" or not has_portchannels:
        upstream_neigh_type = get_all_upstream_neigh_type(topo)
        downstream_neigh_type = get_all_downstream_neigh_type(topo)
        pytest_require(len(upstream_neigh_type) > 0 and len(downstream_neigh_type) > 0,
                       "Cannot get neighbor type for unsupported topo: {}".format(topo))
        for interface, neighbor in list(mg_facts["minigraph_neighbors"].items()):
            port_id = mg_facts["minigraph_ptf_indices"][interface]
            for downstream_type in downstream_neigh_type:
                if downstream_type in neighbor["name"].upper():
                    downstream_ports.append(interface)
                    downstream_port_ids.append(port_id)
            for upstream_type in upstream_neigh_type:
                if upstream_type in neighbor["name"].upper():
                    upstream_ports.append(interface)
                    upstream_port_ids.append(port_id)
    else:
        downstream_ports = list(mg_facts["minigraph_vlans"][vlan_name]["members"])
        # Put all upstream ports into dst_ports
        upstream_port_ids = []
        upstream_ports = []
        for port in mg_facts['minigraph_ports']:
            if port not in downstream_ports and port in mg_facts['minigraph_ptf_indices']:
                upstream_port_ids.append(mg_facts['minigraph_ptf_indices'][port])
                upstream_ports.append(port)

    for port in downstream_ports:
        if port in mg_facts['minigraph_port_name_to_alias_map']:
            break
        else:
            continue
    block_src_port = port

    unblocked_src_port = downstream_ports[1]
    scale_ports = downstream_ports[:]
    block_src_port_indice = mg_facts['minigraph_ptf_indices'][block_src_port]
    block_src_port_alias = mg_facts['minigraph_port_name_to_alias_map'][block_src_port]
    unblocked_src_port_indice = mg_facts['minigraph_ptf_indices'][unblocked_src_port]
    scale_ports_indices = [mg_facts['minigraph_ptf_indices'][port_name] for port_name in scale_ports]

    # Get the PTF portchannel ports connected to the T1 switchs.
    t1_pc_ports = {}
    for pc in list(config_facts.get('PORTCHANNEL', {}).keys()):
        t1_pc_ports[pc] = []
        for intf in config_facts["PORTCHANNEL"][pc]["members"]:
            ptf_port_index = mg_facts["minigraph_ptf_indices"][intf]
            intf_name = "eth{}".format(ptf_port_index)
            t1_pc_ports[pc].append(intf_name)

    # stop garp service for single tor
    if 'dualtor' not in tbinfo['topo']['name']:
        logging.info("Stopping GARP service on single tor")
        ptfhost.shell("supervisorctl stop garp_service", module_ignore_errors=True)

    # If running on a dual ToR testbed, any uplink for either ToR is an acceptable
    # source or destination port
    if 'dualtor' in tbinfo['topo']['name'] and rand_unselected_dut is not None:
        peer_mg_facts = rand_unselected_dut.get_extended_minigraph_facts(tbinfo)
        for interface, neighbor in list(peer_mg_facts['minigraph_neighbors'].items()):
            if topo == "t0" and "T1" in neighbor["name"]:
                port_id = peer_mg_facts["minigraph_ptf_indices"][interface]
                upstream_port_ids.append(port_id)

    # Generate destination IP's for scale test
    scale_dest_ips = {}
    hwsku = rand_selected_dut.facts['hwsku']
    max_ace = rules_per_hwsku.get(hwsku, DEFAULT_MAX_ACL_RULE_SCALE)
    for i in range(1, max_ace+1):
        ipv4_rule_name = "FORWARD_RULE_" + str(i)
        ipv6_rule_name = "V6_FORWARD_RULE_" + str(i)
        ipv4_address = DST_IP_FORWARDED_SCALE_PREFIX + str(i)
        ipv6_address = DST_IPV6_FORWARDED_SCALE_PREFIX + str(i) + "::1"
        scale_dest_ips[ipv4_rule_name] = ipv4_address
        scale_dest_ips[ipv6_rule_name] = ipv6_address

    config_facts = rand_selected_dut.config_facts(host=rand_selected_dut.hostname, source="running")['ansible_facts']

    vlan_ips = {}
    for vlan_ip_address, value in config_facts['VLAN_INTERFACE'][vlan_name].items():
        try:
            if isinstance(value, dict) and value.get("secondary"):
                continue
            ip_address = vlan_ip_address.split("/")[0]
            if netaddr.IPAddress(str(ip_address)).version == 6:
                vlan_ips["V6"] = ip_address
            elif netaddr.IPAddress(str(ip_address)).version == 4:
                vlan_ips["V4"] = ip_address
        except Exception as e:
            logger.error("Error parsing IP address {} {}: {}".format(vlan_ip_address, value, e))
            continue

    vlans = config_facts['VLAN']
    topology = tbinfo['topo']['name']
    dut_mac = ''
    for vlan_details in list(vlans.values()):
        if 'dualtor' in topology:
            dut_mac = vlan_details['mac'].lower()
        else:
            dut_mac = rand_selected_dut.shell('sonic-cfggen -d -v \'DEVICE_METADATA.localhost.mac\'')["stdout_lines"][0]
        break

    # Obtain MAC address of an uplink interface because vlan mac may be different than that of physical interfaces
    res = rand_selected_dut.shell('cat /sys/class/net/{}/address'.format(upstream_ports[0]))
    uplink_mac = res['stdout']

    """ update_payload method which is automatically called in ptfadapter on .send() or any .verify_packet() method
        is bugged for dhcp_discover packets.  Need to override it to do nothing."""

    def new_update_payload(pkt):
        return pkt

    ptfadapter.update_payload = new_update_payload

    setup_information = {
        "blocked_src_port_name": block_src_port,
        "blocked_src_port_indice": block_src_port_indice,
        "blocked_src_port_alias": block_src_port_alias,
        "unblocked_src_port_indice": unblocked_src_port_indice,
        "scale_port_names": scale_ports,
        "scale_port_indices": scale_ports_indices,
        "scale_dest_ips": scale_dest_ips,
        "dst_port_indices": upstream_port_ids,
        "router_mac": router_mac,
        "bind_ports": downstream_ports,
        "dut_mac": dut_mac,
        "vlan_ips": vlan_ips,
        "is_dualtor": is_dualtor,
        "rand_unselected_dut": rand_unselected_dut,
        "switch_loopback_ip": switch_loopback_ip,
        "ipv4_vlan_mac": v4_vlan_mac,
        "uplink_mac": uplink_mac,
        "topo": topo,
        "minigraph_ptf_indices": mg_facts['minigraph_ptf_indices'],
        "t1_ptf_pc_ports": t1_pc_ports,
    }

    return setup_information


@pytest.fixture(autouse=True)
def setup_env(rand_selected_dut, rand_unselected_dut, setup):
    """
    Setup/teardown fixture for acl config
    Args:
        duthosts: list of DUTs.
        rand_selected_dut: The fixture returns a randomly selected DuT.
    """

    create_checkpoint(rand_selected_dut)
    if setup["is_dualtor"]:
        create_checkpoint(rand_unselected_dut)

    yield

    try:
        logger.info("Rolled back to original checkpoint")
        rollback_or_reload(rand_selected_dut)
        if setup["is_dualtor"]:
            rollback_or_reload(rand_unselected_dut)
    finally:
        delete_checkpoint(rand_selected_dut)
        if setup["is_dualtor"]:
            delete_checkpoint(rand_unselected_dut)


@pytest.fixture(scope="module")
def config_facts(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Get config facts for the duthost"""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    return duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']


@pytest.fixture(scope="module")
def intfs_for_test(duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_frontend_asic_index, tbinfo, config_facts):
    """Get the interfaces that will be used in our ARP test"""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance(enum_frontend_asic_index)
    mg_facts = asic.get_extended_minigraph_facts(tbinfo)
    external_ports = [p for p in list(mg_facts['minigraph_ports'].keys()) if 'BP' not in p]
    ports = list(sorted(external_ports, key=lambda item: int(item.replace('Ethernet', ''))))

    is_storage_backend = 'backend' in tbinfo['topo']['name']
    is_isolated_topo = 'isolated' in tbinfo['topo']['name']

    if tbinfo['topo']['type'] == 't0':
        if is_storage_backend:
            vlan_sub_intfs = mg_facts['minigraph_vlan_sub_interfaces']
            intfs_to_t1 = [_['attachto'].split(constants.VLAN_SUB_INTERFACE_SEPARATOR)[0] for _ in vlan_sub_intfs]
            ports_for_test = [_ for _ in ports if _ not in intfs_to_t1]

            intf1 = ports_for_test[0]
        elif is_isolated_topo:
            upstream_intfs = mg_facts['minigraph_interfaces']
            intfs_to_t1 = [_intf['attachto'] for _intf in upstream_intfs]
            ports_for_test = [_ for _ in ports if _ not in intfs_to_t1]

            intf1 = ports_for_test[0]
        else:
            if 'PORTCHANNEL_MEMBER' in config_facts:
                portchannel_members = []
                for _, v in list(config_facts['PORTCHANNEL_MEMBER'].items()):
                    portchannel_members += list(v.keys())
                ports_for_test = [x for x in ports if x not in portchannel_members]
            else:
                ports_for_test = ports

            intf1 = ports_for_test[0]
    else:
        # Select first port that is admin 'up'
        intf_status = asic.show_interface(command='status')['ansible_facts']['int_status']

        intf1 = None
        for a_port in ports:
            if intf_status[a_port]['admin_state'] == 'up':
                if intf1 is None:
                    intf1 = a_port
                else:
                    break

        if intf1 is None:
            pytest.skip("Not enough interfaces on this host/asic (%s/%s) to support test." % (duthost.hostname,
                                                                                              asic.asic_index))

    logger.info("Selected int is {0}".format(intf1))

    intf1_indice = mg_facts['minigraph_ptf_indices'][intf1]

    return intf1, intf1_indice


@pytest.fixture(params=['IPV4', 'IPV6'])
def prepare_ptf_intf_and_ip(request, rand_selected_dut, config_facts, intfs_for_test, ptfhost):
    """
    Calculate IP addresses and interface to use for test.  Add the ip address to the ptf port.
    """

    ip_type = request.param

    ptf_ports_available_in_topo = ptfhost.host.options['variable_manager'].extra_vars.get("ifaces_map")

    intf1_name, intf1_index = intfs_for_test
    ptf_intf_name = ptf_ports_available_in_topo[intf1_index]

    # Calculate the IPv6 address to assign to the PTF port
    # Get the dictionary for the first VLAN (assumed to be Vlan1000)
    vlan_interface = list(config_facts['VLAN_INTERFACE'].items())[0][1]

    # Filter out addresses that have the "secondary" attribute set
    vlan_addrs = []
    for addr, attrs in vlan_interface.items():
        if isinstance(attrs, dict) and not attrs.get("secondary", False):
            vlan_addrs.append(addr)

    intf_ipv6_addr = None
    intf_ipv4_addr = None

    for addr in vlan_addrs:
        try:
            if type(ip_network(addr, strict=False)) is IPv6Network:
                intf_ipv6_addr = ip_network(addr, strict=False)
            elif type(ip_network(addr, strict=False)) is IPv4Network:
                intf_ipv4_addr = ip_network(addr, strict=False)
        except ValueError:
            continue

    vlan_num = len(config_facts['VLAN_INTERFACE'])
    logging.info("It has {} vlan.".format(config_facts['VLAN_INTERFACE'].keys()))
    # by default, if it's 2 vlan config, ipv4 range for vlan1000 is 192.168.0.1/25
    # and ipv4 range for vlan2000 192.168.0.129/25, so set increment to 65,
    # ptf_intf_ipv4_addr will be in the first VLAN's IP range.
    # otherwise, incrementing by 129 will cause ptf_intf_ipv4_addr overlap within the second VLAN's IP range

    # For 1 vlan, increment is 129
    # for 2 vlans, increment is 65
    increment = math.ceil(129 / vlan_num)

    # Increment address by 3 to offset it from the intf on which the address may be learned
    if intf_ipv4_addr is not None:
        ptf_intf_ipv4_addr = increment_ipv4_addr(intf_ipv4_addr.network_address, incr=increment)
    else:
        ptf_intf_ipv4_addr = None

    if intf_ipv6_addr is not None:
        ptf_intf_ipv6_addr = increment_ipv6_addr(intf_ipv6_addr.network_address, incr=increment)
    else:
        ptf_intf_ipv6_addr = None

    logger.info("Using {}, {}, and PTF interface {}".format(ptf_intf_ipv4_addr, ptf_intf_ipv6_addr, ptf_intf_name))

    if ip_type == "IPV4":
        ip_for_test = ptf_intf_ipv4_addr
        add_command = "ifconfig {} {}".format(ptf_intf_name, ip_for_test)
        remove_command = "ifconfig {} 0.0.0.0".format(ptf_intf_name)
        clear_command = "sonic-clear arp"
    elif ip_type == "IPV6":
        ip_for_test = ptf_intf_ipv6_addr
        add_command = "ifconfig {} inet6 add {}".format(ptf_intf_name, ip_for_test)
        remove_command = "ifconfig {} inet6 del {}".format(ptf_intf_name, ip_for_test)
        clear_command = "sonic-clear ndp"

    ptfhost.shell(add_command)

    rand_selected_dut.shell(clear_command)

    # give table time to clear before starting test

    time.sleep(10)

    yield ip_for_test, ptf_intf_name, intf1_index, intf1_name

    ptfhost.shell(remove_command)

    rand_selected_dut.shell(clear_command)


def generate_link_local_addr(mac):
    """Generate ipv6 link local"""
    parts = mac.split(":")
    parts.insert(3, "ff")
    parts.insert(4, "fe")
    parts[0] = "{:x}".format(int(parts[0], 16) ^ 2)

    ipv6Parts = []
    for i in range(0, len(parts), 2):
        ipv6Parts.append("".join(parts[i:i+2]))
    ipv6 = "fe80::{}".format(":".join(ipv6Parts))
    return ipv6


def generate_dhcp_packets(rand_selected_dut, setup, ptfadapter):
    """Generate a DHCP Discovery packet, as well as the expected relay packet"""
    # Create discover packet

    client_mac = ptfadapter.dataplane.get_mac(0, setup["blocked_src_port_indice"]).decode()

    my_chaddr = binascii.unhexlify(client_mac.replace(':', ''))
    my_chaddr += b'\x00\x00\x00\x00\x00\x00'

    discover_packet = testutils.dhcp_discover_packet(
        eth_client=client_mac, set_broadcast_bit=True)

    discover_packet[packet.Ether].dst = BROADCAST_MAC
    discover_packet[packet.IP].sport = DHCP_CLIENT_PORT

    # testutils.dhcp_discover_packet is bugged and forms chaddr wrong.  We need to overwrite it.

    discover_packet[packet.BOOTP].chaddr = my_chaddr

    # Create discover relayed packet

    ether = packet.Ether(dst=BROADCAST_MAC, src=setup["uplink_mac"], type=0x0800)
    ip = packet.IP(src=DEFAULT_ROUTE_IP, dst=BROADCAST_IP, len=328, ttl=64)
    udp = packet.UDP(sport=DHCP_SERVER_PORT, dport=DHCP_SERVER_PORT, len=308)
    bootp = packet.BOOTP(op=1,
                         htype=1,
                         hlen=6,
                         hops=1,
                         xid=0,
                         secs=0,
                         flags=0x8000,
                         ciaddr=DEFAULT_ROUTE_IP,
                         yiaddr=DEFAULT_ROUTE_IP,
                         siaddr=DEFAULT_ROUTE_IP,
                         giaddr=setup["vlan_ips"]["V4"] if not setup["is_dualtor"] else setup["switch_loopback_ip"],
                         chaddr=my_chaddr)
    circuit_id_string = rand_selected_dut.hostname + ":" + setup["blocked_src_port_alias"]
    option82 = struct.pack('BB', 1, len(circuit_id_string))
    option82 += circuit_id_string.encode('utf-8')
    remote_id_string = setup["ipv4_vlan_mac"]
    option82 += struct.pack('BB', 2, len(remote_id_string))
    option82 += remote_id_string.encode('utf-8')
    if setup["is_dualtor"]:
        link_selection = bytes(list(map(int, setup["vlan_ips"]["V4"].split('.'))))
        option82 += struct.pack('BB', 5, 4)
        option82 += link_selection
    bootp /= packet.DHCP(options=[('message-type', 'discover'),
                                  (82, option82),
                                  ('end')])
    # If our bootp layer is too small, pad it
    pad_bytes = DHCP_PKT_BOOTP_MIN_LEN - len(bootp)
    if pad_bytes > 0:
        bootp /= packet.PADDING('\x00' * pad_bytes)

    discover_relay_pkt = ether / ip / udp / bootp

    # Mask off fields we don't care to match

    masked_discover = Mask(discover_relay_pkt)

    masked_discover.set_do_not_care_scapy(packet.Ether, "dst")

    masked_discover.set_do_not_care_scapy(packet.IP, "version")
    masked_discover.set_do_not_care_scapy(packet.IP, "ihl")
    masked_discover.set_do_not_care_scapy(packet.IP, "tos")
    masked_discover.set_do_not_care_scapy(packet.IP, "len")
    masked_discover.set_do_not_care_scapy(packet.IP, "id")
    masked_discover.set_do_not_care_scapy(packet.IP, "flags")
    masked_discover.set_do_not_care_scapy(packet.IP, "frag")
    masked_discover.set_do_not_care_scapy(packet.IP, "ttl")
    masked_discover.set_do_not_care_scapy(packet.IP, "proto")
    masked_discover.set_do_not_care_scapy(packet.IP, "chksum")
    masked_discover.set_do_not_care_scapy(packet.IP, "src")
    masked_discover.set_do_not_care_scapy(packet.IP, "dst")
    masked_discover.set_do_not_care_scapy(packet.IP, "options")

    masked_discover.set_do_not_care_scapy(packet.UDP, "chksum")
    masked_discover.set_do_not_care_scapy(packet.UDP, "len")

    masked_discover.set_do_not_care_scapy(packet.BOOTP, "sname")
    masked_discover.set_do_not_care_scapy(packet.BOOTP, "file")

    return discover_packet, masked_discover


def generate_dhcpv6_packets(setup, ptfadapter):
    """Generate a DHCPv6 solicit packet, as well as the expected relay packet"""

    client_mac = ptfadapter.dataplane.get_mac(0, setup["blocked_src_port_indice"]).decode()
    client_link_local = generate_link_local_addr(client_mac)

    solicit_packet = packet.Ether(src=client_mac, dst=BROADCAST_MAC_V6)
    solicit_packet /= IPv6(src=client_link_local, dst=BROADCAST_IP_V6)
    solicit_packet /= packet.UDP(sport=DHCP_CLIENT_PORT_V6, dport=DHCP_SERVER_PORT_V6)
    solicit_packet /= DHCP6_Solicit(trid=12345)
    solicit_packet /= DHCP6OptClientId(duid=DUID_LL(lladdr=client_mac))
    solicit_packet /= DHCP6OptIA_NA()
    solicit_packet /= DHCP6OptOptReq(reqopts=[23, 24, 29])
    solicit_packet /= DHCP6OptElapsedTime(elapsedtime=0)

    # build expected relay forward packet

    solicit_relay_forward_packet = packet.Ether(src=setup["uplink_mac"])
    solicit_relay_forward_packet /= IPv6()
    solicit_relay_forward_packet /= packet.UDP(
        sport=DHCP_SERVER_PORT_V6, dport=DHCP_SERVER_PORT_V6)
    solicit_relay_forward_packet /= DHCP6_RelayForward(msgtype=12,
                                                       linkaddr=setup["vlan_ips"]["V6"],
                                                       peeraddr=client_link_local)
    solicit_relay_forward_packet /= DHCP6OptRelayMsg(message=[DHCP6_Solicit(trid=12345) /
                                                              DHCP6OptClientId(duid=DUID_LL(lladdr=client_mac)) /
                                                              DHCP6OptIA_NA()/DHCP6OptOptReq(reqopts=[23, 24, 29]) /
                                                              DHCP6OptElapsedTime(elapsedtime=0)])
    if setup["is_dualtor"]:
        solicit_relay_forward_packet /= DHCP6OptIfaceId(ifaceid=socket.inet_pton(socket.AF_INET6,
                                                                                 setup["vlan_ips"]["V6"]))
    solicit_relay_forward_packet /= DHCP6OptClientLinkLayerAddr()

    masked_packet = Mask(solicit_relay_forward_packet)
    masked_packet.set_do_not_care_scapy(packet.Ether, "dst")
    masked_packet.set_do_not_care_scapy(packet.Ether, "src")
    masked_packet.set_do_not_care_scapy(IPv6, "src")
    masked_packet.set_do_not_care_scapy(IPv6, "dst")
    masked_packet.set_do_not_care_scapy(IPv6, "fl")
    masked_packet.set_do_not_care_scapy(IPv6, "tc")
    masked_packet.set_do_not_care_scapy(IPv6, "plen")
    masked_packet.set_do_not_care_scapy(IPv6, "nh")
    masked_packet.set_do_not_care_scapy(packet.UDP, "chksum")
    masked_packet.set_do_not_care_scapy(packet.UDP, "len")
    masked_packet.set_do_not_care_scapy(
        scapy.layers.dhcp6.DHCP6_RelayForward, "linkaddr")
    masked_packet.set_do_not_care_scapy(
        DHCP6OptClientLinkLayerAddr, "clladdr")

    return solicit_packet, masked_packet


def dynamic_acl_send_and_verify_dhcp_packets(rand_selected_dut, setup, ptfadapter):
    """Send and verify proper relay of dhcp and dhcpv6 packets"""

    dhcp_discovery, expected_dhcp_discovery = generate_dhcp_packets(rand_selected_dut, setup, ptfadapter)

    dhcpv6_solicit, expected_dhcpv6_solicit = generate_dhcpv6_packets(setup, ptfadapter)

    ptfadapter.dataplane.flush()

    testutils.send(ptfadapter, setup["blocked_src_port_indice"], dhcp_discovery)
    verify_expected_packet_behavior(expected_dhcp_discovery, ptfadapter, setup, expect_drop=False)

    ptfadapter.dataplane.flush()

    testutils.send(ptfadapter, setup["blocked_src_port_indice"], dhcpv6_solicit)
    verify_expected_packet_behavior(expected_dhcpv6_solicit, ptfadapter, setup, expect_drop=False)


def verify_expected_packet_behavior(exp_pkt, ptfadapter, setup, expect_drop):
    """Verify that a packet was either dropped or forwarded"""
    if expect_drop:
        testutils.verify_no_packet_any(ptfadapter, exp_pkt, ports=setup["dst_port_indices"])
    else:
        testutils.verify_packet_any_port(ptfadapter, exp_pkt, ports=setup["dst_port_indices"], timeout=20)


def verify_expected_packet_behavior_standby(exp_pkt, ptfadapter, setup, itfs, expect_drop):
    """Verify that a packet was either dropped or forwarded"""

    port_channels = setup['t1_ptf_pc_ports']
    rx_ports = []
    for v in list(port_channels.values()):
        rx_ports += v
    rx_ports = [int(x.strip('eth')) for x in rx_ports]

    if expect_drop:
        testutils.verify_no_packet_any(ptfadapter, exp_pkt, rx_ports)
    else:
        testutils.verify_packet_any_port(ptfadapter, exp_pkt, rx_ports, timeout=20)


def generate_packets(setup, tbinfo, dst_ip=DST_IP_FORWARDED_ORIGINAL, dst_ipv6=DST_IPV6_FORWARDED_ORIGINAL,
                     src_ip=IP_SOURCE, src_ipv6=IPV6_SOURCE):
    """Generate packets that match the source and destination IPs of given ips.
    If no IP is given, default to our original forwarding ips"""

    packets = {}
    if not is_ipv6_only_topology(tbinfo):
        packets["IPV4"] = testutils.simple_tcp_packet(eth_dst=setup["router_mac"],
                                                      ip_src=src_ip,
                                                      ip_dst=dst_ip,
                                                      ip_ttl=64)

    packets["IPV6"] = testutils.simple_tcpv6_packet(eth_dst=setup["router_mac"],
                                                    ipv6_src=src_ipv6,
                                                    ipv6_dst=dst_ipv6)

    return packets


def build_exp_pkt(input_pkt):
    """
    Generate the expected packet for given packet
    """
    pkt_copy = input_pkt.copy()
    if pkt_copy.haslayer('IP'):
        pkt_copy['IP'].ttl -= 1
    exp_pkt = Mask(pkt_copy)
    exp_pkt.set_do_not_care_scapy(packet.Ether, "dst")
    exp_pkt.set_do_not_care_scapy(packet.Ether, "src")
    if input_pkt.haslayer('IP'):
        exp_pkt.set_do_not_care_scapy(packet.IP, "chksum")
    else:
        exp_pkt.set_do_not_care_scapy(packet.IPv6, "hlim")

    return exp_pkt


@pytest.fixture(scope="module")
def dynamic_acl_create_table_type(rand_selected_dut, rand_unselected_dut, setup):
    """Create a new ACL table type that can be used"""

    outputs = load_and_apply_json_patch(rand_selected_dut, CREATE_CUSTOM_TABLE_TYPE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_success(rand_selected_dut, output)

    yield

    dynamic_acl_remove_table_type(rand_selected_dut, setup)


@pytest.fixture(scope="module")
def dynamic_acl_create_table(rand_selected_dut, rand_unselected_dut, dynamic_acl_create_table_type, setup):
    """Create a new ACL table type that can be used"""

    extra_vars = {
        'bind_ports': setup['bind_ports']
        }

    expected_bindings = setup["bind_ports"]
    expected_first_line = ["DYNAMIC_ACL_TABLE",
                           "DYNAMIC_ACL_TABLE_TYPE",
                           setup["bind_ports"][0],
                           "DYNAMIC_ACL_TABLE",
                           "ingress",
                           "Active"]

    outputs = format_and_apply_template(rand_selected_dut, CREATE_CUSTOM_TABLE_TEMPLATE, extra_vars, setup)

    for output in outputs:
        expect_op_success(rand_selected_dut, output)

    expect_acl_table_match_multiple_bindings(rand_selected_dut,
                                             "DYNAMIC_ACL_TABLE",
                                             expected_first_line,
                                             expected_bindings,
                                             setup)

    yield

    dynamic_acl_remove_table(rand_selected_dut, setup)


def dynamic_acl_create_forward_rules(duthost, setup):
    """Create forward ACL rules"""

    IPV4_SUBNET = DST_IP_FORWARDED_ORIGINAL + "/32"
    IPV6_SUBNET = DST_IPV6_FORWARDED_ORIGINAL + "/128"

    extra_vars = {
        'ipv4_subnet': IPV4_SUBNET,
        'ipv6_subnet': IPV6_SUBNET
        }

    outputs = format_and_apply_template(duthost, CREATE_FORWARD_RULES_TEMPLATE, extra_vars, setup)

    expected_rule_1_content = ["DYNAMIC_ACL_TABLE", "RULE_1", "900", "FORWARD", "DST_IP: " + IPV4_SUBNET, "Active"]
    expected_rule_2_content = ["DYNAMIC_ACL_TABLE", "RULE_2", "899", "FORWARD", "DST_IPV6: " + IPV6_SUBNET, "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_1", expected_rule_1_content, setup)
    expect_acl_rule_match(duthost, "RULE_2", expected_rule_2_content, setup)


def dynamic_acl_create_src_ip_forward_rule(duthost, setup):
    """Create a source IPv4 forward ACL rule"""

    IPV4_SUBNET = IP_SOURCE + "/32"

    extra_vars = {
        'ipv4_subnet': IPV4_SUBNET
        }

    outputs = format_and_apply_template(duthost, CREATE_SRC_IP_FORWARD_RULE_TEMPLATE, extra_vars, setup)

    expected_rule_1_content = ["DYNAMIC_ACL_TABLE", "RULE_1", "900", "FORWARD", "SRC_IP: " + IPV4_SUBNET, "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_1", expected_rule_1_content, setup)


def dynamic_acl_create_src_ipv6_forward_rule(duthost, setup):
    """Create a source IPv6 forward ACL rule"""

    IPV6_SUBNET = IPV6_SOURCE + "/128"

    extra_vars = {
        'ipv6_subnet': IPV6_SUBNET
        }

    outputs = format_and_apply_template(duthost, CREATE_SRC_IPV6_FORWARD_RULE_TEMPLATE, extra_vars, setup)

    expected_rule_2_content = ["DYNAMIC_ACL_TABLE", "RULE_2", "899", "FORWARD", "SRC_IPV6: " + IPV6_SUBNET, "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_2", expected_rule_2_content, setup)


def dynamic_acl_create_forward_rules_same_priority(duthost, setup):
    """Create forward ACL rules with same priority"""

    IPV4_SUBNET = DST_IP_FORWARDED_ORIGINAL + "/32"
    IPV4_SUBNET_2 = increment_ipv4_addr(DST_IP_FORWARDED_ORIGINAL, 1) + "/32"
    IPV4_SUBNET_3 = increment_ipv4_addr(DST_IP_FORWARDED_ORIGINAL, 2) + "/32"

    IPV6_SUBNET = DST_IPV6_FORWARDED_ORIGINAL + "/128"
    IPV6_SUBNET_2 = increment_ipv6_addr(DST_IPV6_FORWARDED_ORIGINAL, 1) + "/128"
    IPV6_SUBNET_3 = increment_ipv6_addr(DST_IPV6_FORWARDED_ORIGINAL, 2) + "/128"

    extra_vars = {
        'ipv4_subnet': IPV4_SUBNET,
        'ipv4_subnet_2': IPV4_SUBNET_2,
        'ipv4_subnet_3': IPV4_SUBNET_3,
        'ipv6_subnet': IPV6_SUBNET,
        'ipv6_subnet_2': IPV6_SUBNET_2,
        'ipv6_subnet_3': IPV6_SUBNET_3
        }

    outputs = format_and_apply_template(duthost, CREATE_FORWARD_RULES_SAME_PRIORITY_TEMPLATE, extra_vars, setup)

    expected_rule_1_content = ["DYNAMIC_ACL_TABLE", "RULE_1", "900", "FORWARD", "DST_IP: " + IPV4_SUBNET, "Active"]
    expected_rule_2_content = ["DYNAMIC_ACL_TABLE", "RULE_2", "900", "FORWARD", "DST_IPV6: " + IPV6_SUBNET, "Active"]
    expected_rule_4_content = ["DYNAMIC_ACL_TABLE", "RULE_4", "900", "FORWARD", "DST_IP: " + IPV4_SUBNET_2, "Active"]
    expected_rule_5_content = ["DYNAMIC_ACL_TABLE", "RULE_5", "900", "FORWARD", "DST_IPV6: " + IPV6_SUBNET_2, "Active"]
    expected_rule_6_content = ["DYNAMIC_ACL_TABLE", "RULE_6", "900", "FORWARD", "DST_IP: " + IPV4_SUBNET_3, "Active"]
    expected_rule_7_content = ["DYNAMIC_ACL_TABLE", "RULE_7", "900", "FORWARD", "DST_IPV6: " + IPV6_SUBNET_3, "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_1", expected_rule_1_content, setup)
    expect_acl_rule_match(duthost, "RULE_2", expected_rule_2_content, setup)
    expect_acl_rule_match(duthost, "RULE_4", expected_rule_4_content, setup)
    expect_acl_rule_match(duthost, "RULE_5", expected_rule_5_content, setup)
    expect_acl_rule_match(duthost, "RULE_6", expected_rule_6_content, setup)
    expect_acl_rule_match(duthost, "RULE_7", expected_rule_7_content, setup)


def dynamic_acl_create_secondary_drop_rule(duthost, setup, blocked_port_name=None):
    """Create a drop rule in the format required when an ACL table has rules in it already"""

    blocked_name = setup["blocked_src_port_name"] if blocked_port_name is None else blocked_port_name

    extra_vars = {
        'blocked_port': blocked_name
    }

    outputs = format_and_apply_template(duthost, CREATE_SECONDARY_DROP_RULE_TEMPLATE, extra_vars, setup)

    expected_rule_content = ["DYNAMIC_ACL_TABLE",
                             "RULE_3",
                             "896",
                             "DROP",
                             "IN_PORTS: " + blocked_name,
                             "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_3", expected_rule_content, setup)


def dynamic_acl_create_drop_rule_initial(duthost, setup):
    """Create a drop rule in the format required when an ACL table does not have any rules in it yet"""

    extra_vars = {
        'blocked_port': setup["blocked_src_port_name"]
    }

    outputs = format_and_apply_template(duthost, CREATE_INITIAL_DROP_RULE_TEMPLATE, extra_vars, setup)

    expected_rule_content = ["DYNAMIC_ACL_TABLE",
                             "RULE_3",
                             "898",
                             "DROP",
                             "IN_PORTS: " + setup["blocked_src_port_name"],
                             "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_3", expected_rule_content, setup)


def dynamic_acl_create_three_drop_rules(duthost, setup):
    """Create 3 drop rules in the format required when an ACL table does not have any rules in it yet"""

    if len(setup["scale_port_names"]) < 3:
        pytest.skip("Not enough downstream ports to create three drop rules, skipping this test")

    extra_vars = {
        'blocked_port_1': setup["scale_port_names"][0],
        'blocked_port_2': setup["scale_port_names"][1],
        'blocked_port_3': setup["scale_port_names"][2]

    }

    outputs = format_and_apply_template(duthost, CREATE_THREE_DROP_RULES_TEMPLATE, extra_vars, setup)

    expected_rule_3_content = ["DYNAMIC_ACL_TABLE",
                               "RULE_3",
                               "898",
                               "DROP",
                               "IN_PORTS: " + extra_vars['blocked_port_1'],
                               "Active"]
    expected_rule_4_content = ["DYNAMIC_ACL_TABLE",
                               "RULE_4",
                               "897",
                               "DROP",
                               "IN_PORTS: " + extra_vars['blocked_port_2'],
                               "Active"]
    expected_rule_5_content = ["DYNAMIC_ACL_TABLE",
                               "RULE_5",
                               "896",
                               "DROP",
                               "IN_PORTS: " + extra_vars['blocked_port_3'],
                               "Active"]

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_3", expected_rule_3_content, setup)
    expect_acl_rule_match(duthost, "RULE_4", expected_rule_4_content, setup)
    expect_acl_rule_match(duthost, "RULE_5", expected_rule_5_content, setup)


def dynamic_acl_create_arp_forward_rule(duthost, setup):
    """Create an ARP forward rule with the highest priority"""

    outputs = load_and_apply_json_patch(duthost, CREATE_ARP_FORWARD_RULE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_success(duthost, output)

    expected_rule_content = ["DYNAMIC_ACL_TABLE", "ARP_RULE", "898", "FORWARD", "ETHER_TYPE: 0x0806", "Active"]

    expect_acl_rule_match(duthost, "ARP_RULE", expected_rule_content, setup)


def dynamic_acl_create_ndp_forward_rule(duthost, setup):
    """Create high priority forwarding rules for ICMPv6 types 133, 135, and 136"""

    outputs = load_and_apply_json_patch(duthost, CREATE_NDP_FORWARD_RULE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_success(duthost, output)

    expected_rule_9100_content = ["DYNAMIC_ACL_TABLE",
                                  "RULE_9100", "900",
                                  "FORWARD",
                                  "IP_PROTOCOL: 58",
                                  "ICMPV6_TYPE: 133",
                                  "Active"]

    expected_rule_9101_content = ["DYNAMIC_ACL_TABLE",
                                  "RULE_9101", "899",
                                  "FORWARD",
                                  "IP_PROTOCOL: 58",
                                  "ICMPV6_TYPE: 135",
                                  "Active"]

    expected_rule_9102_content = ["DYNAMIC_ACL_TABLE",
                                  "RULE_9102", "898",
                                  "FORWARD",
                                  "IP_PROTOCOL: 58",
                                  "ICMPV6_TYPE: 136",
                                  "Active"]

    expect_acl_rule_match(duthost, "RULE_9100", expected_rule_9100_content, setup)
    expect_acl_rule_match(duthost, "RULE_9101", expected_rule_9101_content, setup)
    expect_acl_rule_match(duthost, "RULE_9102", expected_rule_9102_content, setup)


def dynamic_acl_create_dhcp_forward_rule(duthost, setup):
    """Create DHCP forwarding rules"""

    outputs = load_and_apply_json_patch(duthost, CREATE_DHCP_FORWARD_RULE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_success(duthost, output)

    expected_v6_rule_content = ["DYNAMIC_ACL_TABLE",
                                "DHCPV6_RULE", "899",
                                "FORWARD",
                                "IP_PROTOCOL: 17",
                                "L4_DST_PORT_RANGE: 547-548",
                                "ETHER_TYPE: 0x86DD",
                                "Active"]

    expected_rule_content = ["DYNAMIC_ACL_TABLE",
                             "DHCP_RULE", "900",
                             "FORWARD",
                             "IP_PROTOCOL: 17",
                             "L4_DST_PORT: 67",
                             "ETHER_TYPE: 0x0800",
                             "Active"]

    expect_acl_rule_match(duthost, "DHCP_RULE", expected_rule_content, setup)

    expect_acl_rule_match(duthost, "DHCPV6_RULE", expected_v6_rule_content, setup)


def dynamic_acl_verify_packets(setup, ptfadapter, packets, packets_dropped, src_port=None, is_standby=False, itfs=None):
    """Verify that the given packets are either dropped/forwarded correctly

    Args:
        packets: the packets that we are sending
        packets_dropped: whether or not we are expecting to drop or forward these packets
        src_port: optionally give a different src_port than what we have in setup"""
    if packets_dropped:
        action_type = "dropped"
    else:
        action_type = "forwarded"

    if src_port is None:
        src_port = setup["blocked_src_port_indice"]

    for rule, pkt in list(packets.items()):
        logger.info("Testing that {} packets are correctly {}".format(rule, action_type))
        exp_pkt = build_exp_pkt(pkt)
        # Send and verify packet
        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, pkt=pkt, port_id=src_port)
        if is_standby:
            verify_expected_packet_behavior_standby(exp_pkt, ptfadapter, setup, itfs, expect_drop=packets_dropped)
        else:
            verify_expected_packet_behavior(exp_pkt, ptfadapter, setup, expect_drop=packets_dropped)


def dynamic_acl_remove_third_drop_rule(duthost, setup):
    """Remove the third drop rule of the three created for the drop rule removal test"""

    extra_vars = {
        'rule_name': "RULE_5"
        }

    outputs = format_and_apply_template(duthost, REMOVE_RULE_TEMPLATE, extra_vars, setup)
    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_removed(duthost, "RULE_5", setup)


def dynamic_acl_replace_nonexistent_rule(duthost, setup):
    """Verify that replacing a non-existent rule fails"""

    outputs = load_and_apply_json_patch(duthost, REPLACE_NONEXISTENT_RULE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_failure(output)


def dynamic_acl_replace_rules(duthost, setup):
    """
    Replace our forward rules on the ACL table"""

    REPLACEMENT_IPV4_SUBNET = DST_IP_FORWARDED_REPLACEMENT + "/32"
    REPLACEMENT_IPV6_SUBNET = DST_IPV6_FORWARDED_REPLACEMENT + "/128"

    extra_vars = {
        'ipv4_subnet': REPLACEMENT_IPV4_SUBNET,
        'ipv6_subnet': REPLACEMENT_IPV6_SUBNET
        }

    expected_rule_1_content = ["DYNAMIC_ACL_TABLE",
                               "RULE_1",
                               "900",
                               "FORWARD",
                               "DST_IP: " + REPLACEMENT_IPV4_SUBNET,
                               "Active"]
    expected_rule_2_content = ["DYNAMIC_ACL_TABLE",
                               "RULE_2",
                               "899",
                               "FORWARD",
                               "DST_IPV6: " + REPLACEMENT_IPV6_SUBNET,
                               "Active"]

    # replacing an ACL rule causing error logs to get flooded because of a SONiC bug currently - temporary fix

    dynamic_acl_remove_ip_forward_rule(duthost, "IPV4", setup)
    dynamic_acl_remove_ip_forward_rule(duthost, "IPV6", setup)

    time.sleep(2)

    outputs = format_and_apply_template(duthost, CREATE_SECONDARY_FORWARD_RULES_TEMPLATE, extra_vars, setup)

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, "RULE_1", expected_rule_1_content, setup)
    expect_acl_rule_match(duthost, "RULE_2", expected_rule_2_content, setup)


def dynamic_acl_apply_forward_scale_rules(duthost, setup):
    """Apply a large amount of forward rules to the duthost"""

    priority = MAX_IP_RULE_PRIORITY
    value_dict = {}
    expected_rule_contents = {}

    for rule_name, dest_ip in setup["scale_dest_ips"].items():
        if "V6" in rule_name:
            subnet = dest_ip + "/128"
            dst_type = "DST_IPV6"
        else:
            subnet = dest_ip + "/32"
            dst_type = "DST_IP"
        full_rule_name = "DYNAMIC_ACL_TABLE|" + rule_name
        rule_vals = {
            dst_type: subnet,
            "PRIORITY": str(priority),
            "PACKET_ACTION": "FORWARD"
        }
        value_dict[full_rule_name] = rule_vals
        expected_content = ["DYNAMIC_ACL_TABLE",
                            rule_name,
                            str(priority),
                            "FORWARD",
                            dst_type + ": " + subnet,
                            "Active"]
        expected_rule_contents[rule_name] = expected_content
        priority -= 1

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_RULE",
            "value": value_dict
        }
    ]

    outputs = apply_formed_json_patch(duthost, json_patch, setup)

    for output in outputs:
        expect_op_success(duthost, output)

    for rule_name, expected_content in expected_rule_contents.items():
        # Scale patch adds ~150 rules at once; orchagent programs them to the ASIC
        # asynchronously in lexicographic order, so allow a longer settle window.
        expect_acl_rule_match(duthost, rule_name, expected_content, setup, timeout=60)


def dynamic_acl_create_icmp_dst_ip_forward_rules(duthost, setup):
    """Allow IPv4 and IPv6 heartbeat traffic above the scale rules."""
    if not setup["is_dualtor"]:
        return

    # Render and verify each ToR separately; the shared helpers otherwise also target its peer.
    dut_setup = dict(setup, is_dualtor=False)
    for dut in [duthost, setup["rand_unselected_dut"]]:
        config_facts = dut.get_running_config_facts()
        loopback_config = config_facts.get("LOOPBACK_INTERFACE", {}).get("Loopback2", {})
        extra_vars = {}
        for subnet in loopback_config:
            if "/" not in subnet:
                continue
            address = ip_interface(subnet).ip
            extra_vars["ipv{}_subnet".format(address.version)] = "{}/{}".format(address, address.max_prefixlen)

        pytest_assert("ipv4_subnet" in extra_vars and "ipv6_subnet" in extra_vars,
                      "{} requires IPv4 and IPv6 Loopback2 heartbeat addresses".format(dut.hostname))
        outputs = format_and_apply_template(
            dut, CREATE_ICMP_IPV4V6_DST_IP_FORWARD_RULES_TEMPLATE, extra_vars, dut_setup)
        for output in outputs:
            expect_op_success(dut, output)

        expected_rules = {
            "ICMP_IPV4_DST_IP": [
                "DYNAMIC_ACL_TABLE", "ICMP_IPV4_DST_IP", "900", "FORWARD",
                "IP_PROTOCOL: 1", "DST_IP: " + extra_vars["ipv4_subnet"], "Active"
            ],
            "ICMP_IPV6_DST_IP": [
                "DYNAMIC_ACL_TABLE", "ICMP_IPV6_DST_IP", "899", "FORWARD",
                "IP_PROTOCOL: 58", "DST_IPV6: " + extra_vars["ipv6_subnet"], "Active"
            ]
        }
        for rule_name, expected_content in expected_rules.items():
            expect_acl_rule_match(dut, rule_name, expected_content, dut_setup, timeout=60)


def dynamic_acl_verify_mux_health(duthost, setup, mux_config):  # noqa: F811
    """Check all configured MUX ports on both ToRs within one polling window."""
    if not setup["is_dualtor"]:
        return

    pytest_assert(mux_config, "No configured MUX ports found on dual-ToR testbed")
    failed_ports = {}

    def mux_ports_healthy():
        failed_ports.clear()
        for dut in [duthost, setup["rand_unselected_dut"]]:
            mux_status = show_muxcable_status(dut)
            failed_ports[dut.hostname] = {
                port: mux_status.get(port)
                for port in mux_config
                if mux_status.get(port, {}).get("health") != "healthy"
            }
        if any(failed_ports.values()):
            logger.warning("MUX ports unhealthy or missing: %s", failed_ports)
            return False
        return True

    pytest_assert(wait_until(10, 1, 0, mux_ports_healthy),
                  "MUX ports unhealthy or missing after ACL scale test: {}".format(failed_ports))


def dynamic_acl_apply_drop_scale_rules(duthost, setup):
    """Apply a large amount of drop rules to the duthost"""

    priority = MAX_DROP_RULE_PRIORITY
    json_patch = []

    rule_name = "DROP_RULE"
    full_rule_name = "/ACL_RULE/DYNAMIC_ACL_TABLE|"+rule_name
    all_ports = ",".join(setup["scale_port_names"])
    rule_vals = {
        "PRIORITY": str(priority),
        "PACKET_ACTION": "DROP",
        "IN_PORTS": all_ports
    }
    patch = {
        "op": "add",
        "path": full_rule_name,
        "value": rule_vals
    }
    json_patch.append(patch)
    expected_content = ["DYNAMIC_ACL_TABLE", rule_name, str(priority), "DROP", "IN_PORTS: " + all_ports, "Active"]

    outputs = apply_formed_json_patch(duthost, json_patch, setup)

    for output in outputs:

        expect_op_success(duthost, output)

    expect_acl_rule_match(duthost, rule_name, expected_content, setup, timeout=60)


def dynamic_acl_remove_ip_forward_rule(duthost, ip_type, setup):
    """Remove selected forward rule from the acl table"""

    if ip_type == "IPV4":
        rule_name = "RULE_1"
    else:
        rule_name = "RULE_2"

    extra_vars = {
        "rule_name": rule_name
    }

    outputs = format_and_apply_template(duthost, REMOVE_RULE_TEMPLATE, extra_vars, setup)

    for output in outputs:
        expect_op_success(duthost, output)

    expect_acl_rule_removed(duthost, rule_name, setup)


def dynamic_acl_remove_table(duthost, setup):
    """Remove an ACL Table Type from the duthost"""

    outputs = load_and_apply_json_patch(duthost, REMOVE_TABLE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_success(duthost, output)


def dynamic_acl_remove_nonexistent_table(duthost, setup):
    """Remove a nonexistent ACL Table from the duthost, verify it fails"""

    outputs = load_and_apply_json_patch(duthost, REMOVE_NONEXISTENT_TABLE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_failure(output)


def dynamic_acl_remove_table_type(duthost, setup):
    """Remove an ACL Table definition from the duthost"""

    outputs = load_and_apply_json_patch(duthost, REMOVE_TABLE_TYPE_FILE, setup, is_asic_specific=True)

    for output in outputs:
        expect_op_success(duthost, output)


def test_gcu_acl_arp_rule_creation(rand_selected_dut,
                                   rand_unselected_dut,
                                   ptfadapter,
                                   setup,
                                   dynamic_acl_create_table,
                                   prepare_ptf_intf_and_ip,
                                   toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that we can create ARP and type-specific NDP packet forwarding rules with GCU, and that ARP/NDP packets
    are correctly forwarded while other test traffic is dropped."""

    ip_address_for_test, _, ptf_intf_index, port_name = prepare_ptf_intf_and_ip

    is_ipv4_test = type(ip_network(ip_address_for_test, strict=False)) is IPv4Network

    if is_ipv4_test:
        show_cmd = "show arp"
        ipv6_ping_option = ""
        dynamic_acl_create_arp_forward_rule(rand_selected_dut, setup)
        output = rand_selected_dut.show_and_parse("show arp")
        logger.info("Result of show arp is: " + str(output))
    else:
        show_cmd = "nbrshow -6 -ip"
        ipv6_ping_option = "-6"
        dynamic_acl_create_ndp_forward_rule(rand_selected_dut, setup)
        output = rand_selected_dut.show_and_parse("nbrshow -6")
        logger.info("Result of nbrshow -6 is: " + str(output))

    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup, port_name)

    rand_selected_dut.shell("ping -c 3 {} {}".format(ipv6_ping_option, ip_address_for_test), module_ignore_errors=True)

    time.sleep(10)
    output = rand_selected_dut.show_and_parse("{} {}".format(show_cmd, ip_address_for_test))

    pytest_assert(len(output) >= 1, "MAC for {} was not learned!".format(ip_address_for_test))
    pytest_assert(output[0]["iface"] == port_name, "MAC was learned for wrong port!")

    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=True,
                               src_port=ptf_intf_index)


def test_gcu_acl_dhcp_rule_creation(rand_selected_dut,
                                    rand_unselected_dut,
                                    ptfadapter,
                                    setup,
                                    dynamic_acl_create_table,
                                    toggle_all_simulator_ports_to_rand_selected_tor,    # noqa: F811
                                    setup_standby_ports_on_rand_unselected_tor, tbinfo):        # noqa: F811
    """Verify that DHCP and DHCPv6 forwarding rules can be created, and that dhcp packets are properly forwarded
    whereas others are dropped"""

    if setup["topo"] == "m0_l3":
        pytest.skip("M0 L3 sets up destination ports differently than what we want for DHCP, skipping test.")

    dynamic_acl_create_dhcp_forward_rule(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)

    dynamic_acl_send_and_verify_dhcp_packets(rand_selected_dut, setup, ptfadapter)

    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=True)


def test_gcu_acl_drop_rule_creation(rand_selected_dut,
                                    rand_unselected_dut,
                                    ptfadapter,
                                    setup,
                                    dynamic_acl_create_table,
                                    toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that we can create a drop rule via GCU, and that once this drop rule is in place packets
    that match the drop rule are dropped and packets that do not match the drop rule are forwarded"""

    dynamic_acl_create_drop_rule_initial(rand_selected_dut, setup)

    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=True)
    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=False,
                               src_port=setup["unblocked_src_port_indice"])


def test_gcu_acl_drop_rule_removal(rand_selected_dut,
                                   rand_unselected_dut,
                                   ptfadapter,
                                   setup,
                                   dynamic_acl_create_table,
                                   toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that once a drop rule is removed, packets that were previously being dropped are now forwarded"""

    dynamic_acl_create_three_drop_rules(rand_selected_dut, setup)
    dynamic_acl_remove_third_drop_rule(rand_selected_dut, setup)

    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=False,
                               src_port=setup["scale_port_indices"][2])


def test_gcu_acl_forward_rule_priority_respected(rand_selected_dut,
                                                 rand_unselected_dut,
                                                 ptfadapter,
                                                 setup,
                                                 dynamic_acl_create_table,
                                                 toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that forward rules and drop rules can be created at the same time, with the forward rules having
    higher priority than drop.  Then, perform a traffic test to confirm that packets that match both the forward
    and drop rules are correctly forwarded, as the forwarding rules have higher priority"""

    dynamic_acl_create_forward_rules(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)

    dynamic_acl_verify_packets(setup, ptfadapter, packets=generate_packets(setup, tbinfo),
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=True)


def test_gcu_acl_src_ip_forward_rule_priority_respected(rand_selected_dut,
                                                        rand_unselected_dut,
                                                        ptfadapter,
                                                        setup,
                                                        dynamic_acl_create_table,
                                                        toggle_all_simulator_ports_to_rand_selected_tor,  # noqa: F811
                                                        tbinfo):
    """Test that packets matching a source IPv4 forward rule are forwarded despite a lower priority drop rule,
    and that packets with a different source IPv4 address are dropped"""

    if is_ipv6_only_topology(tbinfo):
        pytest.skip("IPv4 traffic is not supported on IPv6-only topologies, skipping test.")

    dynamic_acl_create_src_ip_forward_rule(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)

    forward_packets = generate_packets(setup, tbinfo)
    drop_packets = generate_packets(setup, tbinfo, src_ip=increment_ipv4_addr(IP_SOURCE, 1))

    dynamic_acl_verify_packets(setup, ptfadapter, packets={"IPV4": forward_packets["IPV4"]},
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter, packets={"IPV4": drop_packets["IPV4"]},
                               packets_dropped=True)


def test_gcu_acl_src_ipv6_forward_rule_priority_respected(rand_selected_dut,
                                                          rand_unselected_dut,
                                                          ptfadapter,
                                                          setup,
                                                          dynamic_acl_create_table,
                                                          toggle_all_simulator_ports_to_rand_selected_tor,  # noqa: F811
                                                          tbinfo):
    """Test that packets matching a source IPv6 forward rule are forwarded despite a lower priority drop rule,
    and that packets with a different source IPv6 address are dropped"""

    dynamic_acl_create_src_ipv6_forward_rule(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)

    forward_packets = generate_packets(setup, tbinfo)
    drop_packets = generate_packets(setup, tbinfo, src_ipv6=increment_ipv6_addr(IPV6_SOURCE, 1))

    dynamic_acl_verify_packets(setup, ptfadapter, packets={"IPV6": forward_packets["IPV6"]},
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter, packets={"IPV6": drop_packets["IPV6"]},
                               packets_dropped=True)


def test_gcu_acl_forward_rule_same_priority(rand_selected_dut,
                                            rand_unselected_dut,
                                            ptfadapter,
                                            setup,
                                            dynamic_acl_create_table,
                                            toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that forward rules can have the exact same priority and still all be applied correctly
    Then, perform a traffic test to confirm that packets that match both the forward
    and drop rules are correctly forwarded, as the forwarding rules have higher priority"""

    dynamic_acl_create_forward_rules_same_priority(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)

    dynamic_acl_verify_packets(setup, ptfadapter, packets=generate_packets(setup, tbinfo),
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter, packets=generate_packets(setup, tbinfo,
                               increment_ipv4_addr(DST_IP_FORWARDED_ORIGINAL, 1),
                               increment_ipv6_addr(DST_IPV6_FORWARDED_ORIGINAL, 1)),
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter, packets=generate_packets(setup, tbinfo,
                               increment_ipv4_addr(DST_IP_FORWARDED_ORIGINAL, 2),
                               increment_ipv6_addr(DST_IPV6_FORWARDED_ORIGINAL, 2)),
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter,
                               packets=generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=True)


def test_gcu_acl_forward_rule_replacement(rand_selected_dut,
                                          rand_unselected_dut,
                                          ptfadapter,
                                          setup,
                                          dynamic_acl_create_table,
                                          toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that forward rules can be created, and then afterwards can have their match pattern updated to a new value.
    Confirm that packets sent that match this new value are correctly forwarded, and that packets that are sent that
    match the old, replaced value are correctly dropped."""

    dynamic_acl_create_forward_rules(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)
    dynamic_acl_replace_rules(rand_selected_dut, setup)

    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               packets=generate_packets(setup, tbinfo,
                                                        DST_IP_FORWARDED_REPLACEMENT,
                                                        DST_IPV6_FORWARDED_REPLACEMENT),
                               packets_dropped=False)
    dynamic_acl_verify_packets(setup, ptfadapter, packets=generate_packets(setup, tbinfo), packets_dropped=True)


@pytest.mark.parametrize("ip_type", ["IPV4", "IPV6"])
def test_gcu_acl_forward_rule_removal(rand_selected_dut,
                                      rand_unselected_dut,
                                      ptfadapter,
                                      setup,
                                      ip_type,
                                      dynamic_acl_create_table,
                                      toggle_all_simulator_ports_to_rand_selected_tor, tbinfo):  # noqa: F811
    """Test that if a forward rule is created, and then removed, that packets associated with that rule are properly
    no longer forwarded, and packets associated with the remaining rule are forwarded"""

    dynamic_acl_create_forward_rules(rand_selected_dut, setup)
    dynamic_acl_create_secondary_drop_rule(rand_selected_dut, setup)
    dynamic_acl_remove_ip_forward_rule(rand_selected_dut, ip_type, setup)

    forward_packets = generate_packets(setup, tbinfo)
    drop_packets = forward_packets.copy()
    if ip_type == "IPV4":
        other_type = "IPV6"
    else:
        other_type = "IPV4"
    # generate_packets returns ipv4 and ipv6 packets. remove vals from two dicts so that only correct packets remain
    drop_packets.pop(other_type)
    forward_packets.pop(ip_type)
    dynamic_acl_verify_packets(setup, ptfadapter, drop_packets, packets_dropped=True)
    dynamic_acl_verify_packets(setup, ptfadapter, forward_packets, packets_dropped=False)


def test_gcu_acl_scale_rules(rand_selected_dut, rand_unselected_dut, ptfadapter, setup, dynamic_acl_create_table,
                             toggle_all_simulator_ports_to_rand_selected_tor, tbinfo, mux_config):  # noqa:F811
    """Perform a scale test, creating 150 forward rules with top priority,
    and then creating a drop rule for every single VLAN port on our device.
    Select any one of our blocked ports, as well as the ips for two of our forward rules,
    and confirm that packet forwarding and dropping works as expected even with this large amount of rules.
    Allow heartbeat traffic with higher-priority rules and verify MUX health on dual-ToR testbeds."""

    dynamic_acl_apply_forward_scale_rules(rand_selected_dut, setup)
    dynamic_acl_create_icmp_dst_ip_forward_rules(rand_selected_dut, setup)
    dynamic_acl_apply_drop_scale_rules(rand_selected_dut, setup)

    # select one of our src ports blocked by these scale rules
    blocked_scale_port = setup["scale_port_indices"][0]

    # select ipv4 and ipv6 destination ips from our forwarding rules
    v4_dest = setup["scale_dest_ips"]["FORWARD_RULE_10"]
    v6_dest = setup["scale_dest_ips"]["V6_FORWARD_RULE_10"]

    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               generate_packets(setup, tbinfo, v4_dest, v6_dest),
                               packets_dropped=False,
                               src_port=blocked_scale_port)
    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               generate_packets(setup, tbinfo, DST_IP_BLOCKED, DST_IPV6_BLOCKED),
                               packets_dropped=True,
                               src_port=blocked_scale_port)

    dynamic_acl_verify_mux_health(rand_selected_dut, setup, mux_config)


@pytest.mark.topology("dualtor")
def test_gcu_acl_dualtor_standby_drop_takes_priority_across_tables(rand_selected_dut,
                                                                   rand_unselected_dut,
                                                                   ptfadapter,
                                                                   setup,
                                                                   dynamic_acl_create_table,
                                                                   toggle_all_simulator_ports,  # noqa:F811
                                                                   tbinfo,
                                                                   rand_selected_interface):  # noqa:F811
    """In a dual ToR setup, confirm that standby drop rules take priority over active forward rules,
    even when these rules are in different ACL tables"""

    if not setup["is_dualtor"]:
        pytest.skip("Test only valid for active-standby dual ToR setups, skipping on non dual ToR device.")
    if "dualtor-aa" in tbinfo["topo"]["name"]:
        pytest.skip("Test not valid for dualtor active-active setups, skipping on dualtor active-active device.")

    itfs, _ = rand_selected_interface
    set_mux_state(rand_selected_dut, tbinfo, 'standby', [itfs], toggle_all_simulator_ports)  # noqa: F405
    time.sleep(10)
    dynamic_acl_create_forward_rules(rand_selected_dut, setup)
    tx_port = setup['minigraph_ptf_indices'][itfs]
    dynamic_acl_verify_packets(setup,
                               ptfadapter,
                               generate_packets(setup, tbinfo),
                               packets_dropped=True,
                               src_port=tx_port,
                               is_standby=True,
                               itfs=itfs)


def test_gcu_acl_nonexistent_rule_replacement(rand_selected_dut,
                                              toggle_all_simulator_ports_to_rand_selected_tor,  # noqa:F811
                                              setup):
    """Confirm that replacing a nonexistent rule results in operation failure"""
    dynamic_acl_replace_nonexistent_rule(rand_selected_dut, setup)


def test_gcu_acl_nonexistent_table_removal(rand_selected_dut,
                                           toggle_all_simulator_ports_to_rand_selected_tor,     # noqa:F811
                                           setup):
    """Confirm that removing a nonexistent table results in operation failure"""
    dynamic_acl_remove_nonexistent_table(rand_selected_dut, setup)
