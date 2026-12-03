import logging
import json
import os
from ptf.mask import Mask
from ptf.packet import Ether, IP, UDP, TCP
import ptf.testutils as testutils
import pytest
import time
from tests.common.gnmi_setup import apply_cert_config, recover_cert_config
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.config_reload import config_reload
from tests.common.utilities import wait_until
from tests.common.vxlan_ecmp_utils import Ecmp_Utils
from tests.common.helpers.dut_utils import check_container_state
from tests.common.helpers.gnmi_utils import GNMIEnvironment, gnmi_container, create_gnmi_certs, \
    delete_gnmi_certs
from tests.common.helpers.ntp_helper import setup_ntp_context, check_ntp_sync_status

ecmp_utils = Ecmp_Utils()

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0"),
    pytest.mark.device_type('physical'),
    pytest.mark.device_type('vs'),
    pytest.mark.asic('cisco-8000', 'vpp')
]

CONFIG_DB_PATH = '/etc/sonic/config_db.json'
EXABGP_CONFIG_PATH = "/etc/exabgp/exabgp_vnet_bgp.conf"
EXABGP_PORT = 5100

PORTCHANNEL_NAMES = ["PortChannel1031", "PortChannel1032"]
VXLAN_PORT = 4789
VXLAN_ROUTER_MAC = "00:12:34:56:78:9a"
TUNNEL_ENDPOINT = "100.0.1.10"
INNER_SRC_MAC = "00:11:22:33:44:55"
INNER_SRC_IP = "2.2.2.2"
BASE_VNI = 1000
NUM_VNETS = 2

ACL_TYPE_NAME = "INNER_SRC_MAC_REWRITE_TYPE"
ACL_TABLE_NAME = "INNER_SRC_MAC_REWRITE_TABLE"

GNMI_PATH_PREFIX = "/CONFIG_DB/localhost"

temp_files = []


def validate_encap_wl_to_t1(duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs):
    logger.info("Starting WL to T1 VXLAN encapsulation test...")
    is_vpp = duthost.facts["asic_type"] == "vpp"

    for _, val in subintfs_info.items():
        # Build inner TCP packet to inject from southbound side
        pkt_opts = {
            "eth_dst": duthost.facts['router_mac'],
            "eth_src": ptfadapter.dataplane.get_mac(0, val["ptf_port_index"]),
            "ip_dst": "150.0.0.10",
            "ip_src": INNER_SRC_IP,
            "ip_id": 105,
            "ip_ttl": 64,
            "dl_vlan_enable": True,
            "vlan_vid": val["vlan"],
            "tcp_sport": 1234,
            "tcp_dport": 5000,
            "pktlen": 100
        }

        inner_pkt = testutils.simple_tcp_packet(**pkt_opts)

        # Build expected packet
        if is_vpp:
            vxlan_router_mac = test_configs["vxlan_router_mac"]
        else:
            result = duthost.shell("sonic-db-cli APPL_DB HGET 'SWITCH_TABLE:switch' 'vxlan_router_mac'")
            vxlan_router_mac = result["stdout"].strip()
        pkt_opts["eth_src"] = INNER_SRC_MAC  # expected rewritten inner src mac
        pkt_opts["eth_dst"] = vxlan_router_mac
        pkt_opts["ip_ttl"] = 63
        pkt_opts["dl_vlan_enable"] = False
        pkt_opts["pktlen"] = 96  # 100 - 4, remove vlan tag length

        inner_exp_pkt = testutils.simple_tcp_packet(**pkt_opts)

        expected_pkt = testutils.simple_vxlan_packet(
            eth_dst="aa:bb:cc:dd:ee:ff",
            eth_src=duthost.facts['router_mac'],
            ip_src=test_configs["loopback_ip"],
            ip_dst=TUNNEL_ENDPOINT,
            ip_id=0,
            ip_flags=0 if is_vpp else 0x2,
            udp_sport=1234,
            udp_dport=VXLAN_PORT,
            with_udp_chksum=False,
            vxlan_vni=int(val["vnet_vni"]),
            inner_frame=inner_exp_pkt
        )

        masked_expected_pkt = Mask(expected_pkt)
        masked_expected_pkt.set_ignore_extra_bytes()
        masked_expected_pkt.set_do_not_care_packet(Ether, 'dst')
        masked_expected_pkt.set_do_not_care_packet(UDP, 'sport')
        masked_expected_pkt.set_do_not_care_packet(UDP, 'chksum')
        masked_expected_pkt.set_do_not_care_packet(IP, "ttl")
        masked_expected_pkt.set_do_not_care_packet(IP, "chksum")
        masked_expected_pkt.set_do_not_care_packet(IP, "id")
        masked_expected_pkt.set_do_not_care_packet(IP, "len")
        masked_expected_pkt.set_do_not_care_packet(IP, "tos")

        # Clear packet queue on all ports and get initial acl counter
        ptfadapter.dataplane.flush()

        # Send TCP packet from WL port
        testutils.send(ptfadapter, val['ptf_port_index'], inner_pkt)

        # Verify VXLAN encapsulated pkt on T1 port with rewritten inner src MAC
        testutils.verify_packet_any_port(ptfadapter, masked_expected_pkt, test_configs["t1_ptf_port_nums"], timeout=2)

    logger.info("WL to T1 VXLAN encapsulation test passed.")


def validate_decap_t1_to_wl(duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs):
    logger.info("Starting T1 to WL VXLAN decapsulation test...")

    ports_per_vnet = {}
    for _, val in subintfs_info.items():
        vni = val["vnet_vni"]
        if vni not in ports_per_vnet:
            ports_per_vnet[vni] = []
        ports_per_vnet[vni].append(val["ptf_port_index"])

    inner_dst_mac = "aa:bb:cc:dd:ee:ff"
    if duthost.facts["asic_type"] == "vpp":
        # VPP routes the inner frame via a BVI that owns the VXLAN router MAC.
        inner_dst_mac = test_configs["vxlan_router_mac"]

    for _, val in subintfs_info.items():
        pkt_opts = {
            "eth_dst": inner_dst_mac,
            "eth_src": duthost.facts['router_mac'],
            "ip_src": "8.8.8.8",
            "ip_dst": "10.11.255.255",
            "tcp_sport": 1234,
            "tcp_dport": 4321,
            "pktlen": 100
        }

        # Build inner TCP packet expected on WL port
        inner_pkt = testutils.simple_tcp_packet(**pkt_opts)

        # Build VXLAN encapsulated packet to inject from T1 side
        vxlan_pkt = testutils.simple_vxlan_packet(
            eth_dst=duthost.facts['router_mac'],
            eth_src=ptfadapter.dataplane.get_mac(0, test_configs["t1_ptf_port_nums"][0]),
            ip_src="1.1.1.1",
            ip_dst=test_configs["loopback_ip"],
            udp_sport=1234,
            udp_dport=VXLAN_PORT,
            with_udp_chksum=False,
            vxlan_vni=int(val["vnet_vni"]),
            inner_frame=inner_pkt
        )

        # Build expected inner packet after decapsulation
        pkt_opts["vlan_vid"] = val["vlan"]
        pkt_opts["dl_vlan_enable"] = True
        pkt_opts["pktlen"] = 104     # 100 + 4, add vlan tag length
        expected_inner_pkt = testutils.simple_tcp_packet(**pkt_opts)

        masked_expected_pkt = Mask(expected_inner_pkt)
        masked_expected_pkt.set_ignore_extra_bytes()
        masked_expected_pkt.set_do_not_care_packet(Ether, 'dst')
        masked_expected_pkt.set_do_not_care_packet(IP, "ttl")
        masked_expected_pkt.set_do_not_care_packet(IP, "chksum")
        masked_expected_pkt.set_do_not_care_packet(IP, "id")
        masked_expected_pkt.set_do_not_care_packet(TCP, 'chksum')
        masked_expected_pkt.set_do_not_care_packet(IP, "len")
        masked_expected_pkt.set_do_not_care_packet(IP, "tos")

        # Clear packet queue on all ports
        ptfadapter.dataplane.flush()

        # Send VXLAN encapsulated pkt from T1 port
        testutils.send(ptfadapter, test_configs["t1_ptf_port_nums"][0], vxlan_pkt)

        # Verify decapsulated unencapsulated packet on southbound port
        testutils.verify_packet_any_port(ptfadapter, masked_expected_pkt, ports_per_vnet[val["vnet_vni"]], timeout=2)

    logger.info("T1 to WL VXLAN decapsulation test passed.")


def cleanup(duthost, ptfhost, localhost, wl_portchannel_info, subintfs_info):
    """
    Return duthost and ptfhost to original state.

    Args:
        duthost: DUT host
        ptfhost: PTF host
        bond_port_mapping: map of bond port name (bond#) to ptf port name (eth#)
    """
    # Restore config db
    logger.debug("cleanup: Loading backup config db json.")
    duthost.shell(f"mv {CONFIG_DB_PATH}.bak {CONFIG_DB_PATH}")
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True)

    # clean up gnmi server
    recover_cert_config(duthost)

    cmds = []
    # Remove sub port
    try:
        for _, val in subintfs_info.items():
            sub_port = val["bond_name"]
            ip = val['ptf_ip']
            cmds.append("ip address del {} dev {}".format(ip, sub_port))
            cmds.append("ip link del {}".format(sub_port))
        ptfhost.shell_cmds(cmds=cmds)
    except Exception as e:
        logger.error(f"Error occurred while cleaning up sub interfaces: {e}")

    cmds = []
    # Remove bond ports
    try:
        for key, val in wl_portchannel_info.items():
            bond_port = val["bond_port"]
            port_name = val["ptf_port_name"]
            cmds.append("ip link set {} nomaster".format(bond_port))
            cmds.append("ip link set {} nomaster".format(port_name))
            cmds.append("ip link set {} up".format(port_name))
            cmds.append("ip link del {}".format(bond_port))
        ptfhost.shell_cmds(cmds=cmds)
    except Exception as e:
        logger.error(f"Error occurred while cleaning up bond interfaces: {e}")

    # Stop exabgp process
    kill_exabgp = f"""
MAIN_PID=$(pgrep -f "exabgp {EXABGP_CONFIG_PATH}")
if [ -n "$MAIN_PID" ]; then
    echo "Killing test ExaBGP instance PID=$MAIN_PID"
    kill -9 $MAIN_PID 2>/dev/null
fi
"""
    ptfhost.shell(kill_exabgp, module_ignore_errors=True)

    kill_http_api = f"""
API_PID=$(pgrep -f "/usr/share/exabgp/http_api.py {EXABGP_PORT}")
if [ -n "$API_PID" ]; then
    echo "Killing test http_api.py PID=$API_PID"
    kill -9 $API_PID 2>/dev/null
fi
"""
    ptfhost.shell(kill_http_api, module_ignore_errors=True)

    # Remove tmp files
    for file in temp_files:
        if os.path.exists(file):
            os.remove(file)

    # cleanup gnmi cert files
    delete_gnmi_certs(localhost)


def get_available_vlan_id_and_ports(cfg_facts, num_ports_needed):
    """
    Return vlan id and available ports in that vlan if there are enough ports available.

    Args:
        cfg_facts: DUT config facts
        num_ports_needed: number of available ports needed for test
    """
    port_status = cfg_facts["PORT"]
    vlan_id = -1
    available_ports = []
    pytest_require("VLAN_MEMBER" in cfg_facts, "Can't get vlan member")
    for vlan_name, members in list(cfg_facts["VLAN_MEMBER"].items()):
        # Number of members in vlan is insufficient
        if len(members) < num_ports_needed:
            continue

        # Get available ports in vlan
        possible_ports = []
        for vlan_member in members:
            if port_status[vlan_member].get("admin_status", "down") != "up":
                continue

            possible_ports.append(vlan_member)
            if len(possible_ports) == num_ports_needed:
                available_ports = possible_ports[:]
                vlan_id = int(''.join([i for i in vlan_name if i.isdigit()]))
                break

        if vlan_id != -1:
            break

    logger.debug(f"Vlan {vlan_id} has available ports: {available_ports}")
    return vlan_id, available_ports


def convert_ip_int_to_str(ip_int, prefix_size=31):
    """
    Convert integer IP to string format with prefix size.
    """
    return f"{ip_int >> 24 & 0xFF}.{ip_int >> 16 & 0xFF}.{ip_int >> 8 & 0xFF}.{ip_int & 0xFF}/{prefix_size}"


def convert_str_to_ip_int(ip_str):
    """
    Convert string IP to integer format.
    """
    ip_parts = ip_str.split('/')
    ip = ip_parts[0]
    octets = ip.split('.')
    ip_int = int(octets[0]) << 24 | int(octets[1]) << 16 | int(octets[2]) << 8 | int(octets[3])
    prefix = int(ip_parts[1]) if len(ip_parts) > 1 else 32
    return ip_int, prefix


def generate_subintfs_ips(num_vnets, num_portchannels, start_ip_int, prefix_size=31):
    """
    Generate subnets for subintfs, incrementing third octect for each vnet, and fourth octet for each portchannel.
    """
    num_ips_per_prefix = 2 ** (32 - prefix_size)
    pytest_assert(num_ips_per_prefix * num_portchannels + (start_ip_int & 0xFF) < 0xFF,
                  "Not enough IP addresses in last octet to allocate for subinterfaces.")
    pytest_assert(num_vnets + (start_ip_int >> 8 & 0xFF) < 0xFF,
                  "Not enough IP addresses in third octet to allocate for subinterfaces.")

    all_subintf_ips = []
    all_ptf_ips = []

    for i in range(num_portchannels):
        subintf_ips = []
        ptf_ips = []
        fourth_octet_offset = i * num_ips_per_prefix
        for j in range(num_vnets):
            ip_int = start_ip_int + fourth_octet_offset + (j << 8)
            subintf_ips.append(
                convert_ip_int_to_str(ip_int, prefix_size)
            )
            ptf_ips.append(
                convert_ip_int_to_str(ip_int + 1, prefix_size)
            )

        all_subintf_ips.append(subintf_ips)
        all_ptf_ips.append(ptf_ips)

    return all_subintf_ips, all_ptf_ips


def gnmi_set_update_config_db_json(duthost, ptfhost, path, value, filename="test_config"):
    """
    Send GNMI set request with GNMI client. This helper will only send add/update requests with a json value format.
    """
    filename += ".txt"
    with open(filename, 'w') as file:
        file.write(json.dumps(value))
    ptfhost.copy(src=filename, dest='/tmp')

    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    ip = duthost.mgmt_ip
    port = env.gnmi_port

    cmd = f"/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py \
        --timeout 10 -t {ip} -p {port} -xo sonic-db -rcert /root/gnmiCA.pem \
        -pkey /root/gnmiclient.key -cchain /root/gnmiclient.crt -m set-update \
        --xpath \"{path}\" --value \"@/tmp/{filename}\""
    ptfhost.shell(cmd)

    temp_files.append(filename)


def setup_acl_config(duthost, ptfhost, ports, vnet_vnis):
    """
    Add a custom ACL table type definition to CONFIG_DB.
    """
    gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/ACL_TABLE_TYPE", {
        ACL_TYPE_NAME: {
            "BIND_POINTS": [
                "PORT",
                "PORTCHANNEL"
            ],
            "MATCHES": [
                "INNER_SRC_IP",
                "TUNNEL_VNI"
            ],
            "ACTIONS": [
                "COUNTER",
                "INNER_SRC_MAC_REWRITE_ACTION"
            ]
        }
    }, "acl_type")

    gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/ACL_TABLE", {
        ACL_TABLE_NAME: {
            "policy_desc": ACL_TABLE_NAME,
            "ports": ports,
            "stage": "egress",
            "type": ACL_TYPE_NAME
        }
    }, "acl_table")

    gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/ACL_RULE", {
        f"{ACL_TABLE_NAME}|rule_{vni}": {
            "INNER_SRC_IP": f"{INNER_SRC_IP}/32",
            "INNER_SRC_MAC_REWRITE_ACTION": INNER_SRC_MAC,
            "TUNNEL_VNI": f"{vni}",
            "PRIORITY": f"{vni}"
        } for vni in vnet_vnis
    }, "acl_rule")

    pytest_assert(wait_until(60, 2, 0, acl_table_and_rules_active, duthost, vnet_vnis),
                  f"ACL table {ACL_TABLE_NAME} or its rules not active after 60 seconds.")


def acl_table_and_rules_active(duthost, vnet_vnis):
    acl_table = duthost.shell(
        f"sonic-db-cli STATE_DB HGET 'ACL_TABLE_TABLE|{ACL_TABLE_NAME}' 'status'",
        module_ignore_errors=True)
    if acl_table.get('stdout', '').strip().lower() != "active":
        return False

    for vni in vnet_vnis:
        acl_rule = duthost.shell(
            f"sonic-db-cli STATE_DB HGET 'ACL_RULE_TABLE|{ACL_TABLE_NAME}|rule_{vni}' 'status'",
            module_ignore_errors=True)
        if acl_rule.get('stdout', '').strip().lower() != "active":
            return False
    return True


def vnet_tunnel_route_is_active(duthost, vni):
    result = duthost.shell(f"sonic-db-cli STATE_DB HGET 'VNET_ROUTE_TUNNEL_TABLE|Vnet{vni}|0.0.0.0/0' state")
    return result["stdout"].strip().lower() == "active"


def setup_vnet_routes(duthost, ptfhost, vnet_vnis):
    gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/VNET_ROUTE_TUNNEL", {
        f"Vnet{vni}|0.0.0.0/0": {
            "endpoint": TUNNEL_ENDPOINT
        } for vni in vnet_vnis
    }, "vnet_routes")

    # Check vnet routes are set
    time.sleep(5)
    for vni in vnet_vnis:
        pytest_assert(vnet_tunnel_route_is_active(duthost, vni),
                      f"VNET route tunnel for Vnet{vni} not active.")


def setup_bgp(duthost, ptfhost, vnet_vnis, dut_ips, ptf_ips, subnet_ip, loopback_ip, bgp_port, vnet_route_ip):
    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
    dut_asn = config_facts['DEVICE_METADATA']['localhost']['bgp_asn']
    neighbors = config_facts['BGP_NEIGHBOR']
    peer_asn = list(neighbors.values())[0]["asn"]

    for vni in vnet_vnis:
        gnmi_set_update_config_db_json(
            duthost,
            ptfhost,
            f"{GNMI_PATH_PREFIX}/BGP_PEER_RANGE/Vnet{vni}|WLPARTNER_PASSIVE_V4",
            {
                "ip_range": [subnet_ip],
                "name": "WLPARTNER_PASSIVE_V4",
                "peer_asn": peer_asn,
                "src_address": loopback_ip
            },
            f"bgp_peer_{vni}")

    exabgp_config = f"""
process api-vnets {{
    run /usr/bin/python /usr/share/exabgp/http_api.py {bgp_port};
    encoder json;
}}
"""

    for dut_ips_per_portchannel, ptf_ips_per_portchannel in zip(dut_ips, ptf_ips):
        for dut_ip, ptf_ip in zip(dut_ips_per_portchannel, ptf_ips_per_portchannel):
            exabgp_config += f"""
neighbor {dut_ip.split('/')[0]} {{
    router-id {ptf_ip.split('/')[0]};
    local-address {ptf_ip.split('/')[0]};
    local-as {peer_asn};
    peer-as {dut_asn};
    api {{
        processes [api-vnets];
    }}
    family {{
        ipv4 unicast;
    }}
    static {{
        route {vnet_route_ip} next-hop {ptf_ip.split('/')[0]};
    }}
}}
"""

    with open('/tmp/exabgp_update.conf', "w") as f:
        f.write(exabgp_config)

    ptfhost.copy(src='/tmp/exabgp_update.conf', dest=EXABGP_CONFIG_PATH)
    ptfhost.shell(f"nohup exabgp {EXABGP_CONFIG_PATH} > /var/log/exabgp_all_vnets.log 2>&1 &")

    if duthost.facts["asic_type"] == "vpp":
        pytest_assert(wait_until(120, 5, 0, vnet_bgp_peers_ready, duthost, vnet_vnis),
                      "VNET BGP peers did not advertise routes after setup")
        return

    # Check vrf bgp session is up
    time.sleep(40)
    for vni in vnet_vnis:
        vnet_bgps = duthost.show_and_parse(f"show ip bgp vrf Vnet{vni} summary")
        pytest_assert(len(vnet_bgps) > 0, f"No BGP sessions found for vnet Vnet{vni}.")
        for val in vnet_bgps:
            pytest_assert(val["neighborname"] == "WLPARTNER_PASSIVE_V4" and val["state/pfxrcd"].isdigit()
                          and int(val["state/pfxrcd"]) > 0, f"BGP neighbor not found for vnet Vnet{vni}.")


def vnet_bgp_peers_ready(duthost, vnet_vnis):
    for vni in vnet_vnis:
        peers = duthost.show_and_parse(f"show ip bgp vrf Vnet{vni} summary")
        if len(peers) < len(PORTCHANNEL_NAMES):
            return False
        if any(peer.get("neighborname") != "WLPARTNER_PASSIVE_V4"
               or not peer.get("state/pfxrcd", "").isdigit() or int(peer["state/pfxrcd"]) == 0
               for peer in peers):
            return False
    return True


def setup_portchannel_subintfs(duthost, ptfhost, portchannel_info, vnet_vnis, base_vlan, dut_ips, ptf_ips):
    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
    has_subintfs = len(config_facts.get("VLAN_SUB_INTERFACE", {})) > 0

    subintfs_info = {}

    cmds = []
    for i in range(len(vnet_vnis)):
        for j, (key, val) in enumerate(portchannel_info.items()):
            po_num = val["portchannel_num"]
            bond_port = val["bond_port"]
            subintf_name = f"Po{po_num}.{base_vlan + i}"

            if not has_subintfs:
                gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/VLAN_SUB_INTERFACE", {
                    subintf_name: {
                        "admin_status": "up",
                        "vlan": str(base_vlan + i),
                        "vnet_name": f"Vnet{vnet_vnis[i]}"
                    },
                    f"{subintf_name}|{dut_ips[j][i]}": {}
                }, subintf_name)
                has_subintfs = True
            else:
                gnmi_set_update_config_db_json(
                    duthost,
                    ptfhost,
                    f"{GNMI_PATH_PREFIX}/VLAN_SUB_INTERFACE/{subintf_name}",
                    {
                        "admin_status": "up",
                        "vlan": str(base_vlan + i),
                        "vnet_name": f"Vnet{vnet_vnis[i]}"
                    },
                    subintf_name)
                gnmi_set_update_config_db_json(
                    duthost,
                    ptfhost,
                    f"{GNMI_PATH_PREFIX}/VLAN_SUB_INTERFACE/{subintf_name}|{dut_ips[j][i].replace('/', '~1')}",
                    {},
                    f"{subintf_name}_ip")

            # Configure ptf port commands
            cmds.append(f"ip link add link {bond_port} name {bond_port}.{base_vlan + i} type vlan id {base_vlan + i}")
            cmds.append(f"ip address add {ptf_ips[j][i]} dev {bond_port}.{base_vlan + i}")
            cmds.append(f"ip link set {bond_port}.{base_vlan + i} up")

            subintfs_info[subintf_name] = {
                "portchannel_name": key,
                "portchannel_num": po_num,
                "ptf_port_index": val["ptf_port_index"],
                "bond_name": f"{bond_port}.{base_vlan + i}",
                "dut_ip": dut_ips[j][i],
                "ptf_ip": ptf_ips[j][i],
                "vlan": base_vlan + i,
                "vnet": f"Vnet{vnet_vnis[i]}",
                "vnet_vni": vnet_vnis[i],
            }

    ptfhost.shell_cmds(cmds=cmds)
    ptfhost.shell("supervisorctl restart ptf_nn_agent")
    time.sleep(5)

    return subintfs_info


def setup_portchannels(duthost, ptfhost, config_facts, port_indexes, ptf_ports_available_in_topo):
    vlan_id, ports = get_available_vlan_id_and_ports(config_facts, len(PORTCHANNEL_NAMES))
    pytest_assert(len(ports) == len(PORTCHANNEL_NAMES),
                  f"Found {len(ports)} available ports. Needed {len(PORTCHANNEL_NAMES)} ports for the test.")

    cmds = []
    wl_portchannel_mapping_info = {}
    for i in range(len(PORTCHANNEL_NAMES)):
        duthost.shell(f'config vlan member del {vlan_id} {ports[i]}')

        gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/PORTCHANNEL/{PORTCHANNEL_NAMES[i]}", {
            "admin_status": "up"
        }, PORTCHANNEL_NAMES[i])
        gnmi_set_update_config_db_json(
            duthost,
            ptfhost,
            f"{GNMI_PATH_PREFIX}/PORTCHANNEL_MEMBER/{PORTCHANNEL_NAMES[i]}|{ports[i]}",
            {},
            f"{PORTCHANNEL_NAMES[i]}_member")

        # Configure ptf port commands
        dut_port_index = port_indexes[ports[i]]
        ptf_port_name = ptf_ports_available_in_topo[dut_port_index]["name"]
        ptf_port_index = ptf_ports_available_in_topo[dut_port_index]["index"]

        bond_port = 'bond{}'.format(ptf_port_index)
        cmds.append("ip link add {} type bond".format(bond_port))
        cmds.append("ip link set {} type bond miimon 100 mode 802.3ad".format(bond_port))
        cmds.append("ip link set {} down".format(ptf_port_name))
        cmds.append("ip link set {} master {}".format(ptf_port_name, bond_port))
        cmds.append("ip link set dev {} up".format(bond_port))
        cmds.append("ifconfig {} mtu 9216 up".format(bond_port))

        wl_portchannel_mapping_info[PORTCHANNEL_NAMES[i]] = {
            "portchannel_num": ''.join(filter(str.isdigit, PORTCHANNEL_NAMES[i])),
            "ptf_port_name": ptf_port_name,
            "ptf_port_index": ptf_port_index,
            "bond_port": bond_port,
        }

    ptfhost.shell_cmds(cmds=cmds)
    ptfhost.shell("supervisorctl restart ptf_nn_agent")
    time.sleep(5)

    return wl_portchannel_mapping_info


def setup_vnets(duthost, ptfhost, num_vnets, tunnel, base_vni):
    gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/VNET", {
        f"Vnet{base_vni + i}": {
            "vni": f"{base_vni + i}",
            "vxlan_tunnel": tunnel
        } for i in range(num_vnets)
    }, "vnet")

    return [base_vni + i for i in range(num_vnets)]


def setup_vxlan_tunnel(duthost, ptfhost, name, src_ip):
    tunnel_entry = {"src_ip": src_ip}
    # On cisco-8000, base topology IP-in-IP decap tunnels may already use pipe TTL mode.
    # Set VXLAN decap ttl_mode to pipe so orchagent passes DECAP_TTL_MODE consistently.
    if duthost.facts.get("asic_type") == "cisco-8000":
        tunnel_entry["ttl_mode"] = "pipe"
    gnmi_set_update_config_db_json(duthost, ptfhost, f"{GNMI_PATH_PREFIX}/VXLAN_TUNNEL", {
        name: tunnel_entry
    }, "vxlan")


def setup_gnmi_server(duthost, localhost, ptfhost):
    '''
    Setup GNMI server with client certificates
    '''
    # Check if GNMI is enabled on the device
    pytest_require(
        check_container_state(duthost, gnmi_container(duthost), should_be_running=True),
        "Test was not supported on devices which do not support GNMI!")

    create_gnmi_certs(duthost, localhost, ptfhost)

    if duthost.facts['platform'] == 'x86_64-kvm_x86_64-r0' or check_ntp_sync_status(duthost):
        apply_cert_config(duthost)
    else:
        duthost_mgmt_info = duthost.get_mgmt_ip()
        use_v6 = duthost_mgmt_info["version"] == "v6"
        with setup_ntp_context(ptfhost, duthost, use_v6):
            apply_cert_config(duthost)


@pytest.fixture(scope="module")
def common_setup_and_teardown(tbinfo, duthosts, rand_one_dut_hostname, ptfhost, ptfadapter, localhost):
    duthost = duthosts[rand_one_dut_hostname]
    is_vpp = duthost.facts["asic_type"] == "vpp"

    # backup config_db.json for cleanup
    duthost.shell(f"cp {CONFIG_DB_PATH} {CONFIG_DB_PATH}.bak")

    ecmp_utils.Constants["KEEP_TEMP_FILES"] = False
    ecmp_utils.Constants["DEBUG"] = True

    wl_portchannel_info = None
    subintfs_info = None

    try:
        config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']

        port_indexes = config_facts['port_index_map']  # map of dut port name to dut port index
        duts_map = tbinfo["duts_map"]
        dut_indx = duts_map[duthost.hostname]
        # Get available ports in PTF
        host_interfaces = tbinfo["topo"]["ptf_map"][str(dut_indx)]  # map of ptf port index to dut port index
        ptf_ports_available_in_topo = {}
        for key in host_interfaces:
            ptf_ports_available_in_topo[host_interfaces[key]] = {  # map of dut port index to ptf port info
                "index": int(key),
                "name": "eth{}".format(int(key))
            }

        # setup gnmi server
        setup_gnmi_server(duthost, localhost, ptfhost)

        if not is_vpp:
            # Free TCAM space for the inner source MAC rewrite ACL.
            duthost.remove_acl_table("EVERFLOW")
            duthost.remove_acl_table("EVERFLOWV6")

        # Create loopback interface
        duthost.shell("config int ip add Loopback6 10.10.1.1")
        loopback_ip = "10.10.1.1"

        subnet_ip = "10.11.0.0/16"
        subnet_ip_int, _ = convert_str_to_ip_int(subnet_ip)

        vxlan_router_mac = ecmp_utils.get_vxlan_router_mac(duthost) if is_vpp else VXLAN_ROUTER_MAC
        if is_vpp:
            ecmp_utils.configure_vxlan_switch(duthost, VXLAN_PORT, vxlan_router_mac)

        # Set up vxlan
        setup_vxlan_tunnel(duthost, ptfhost, "tunnel_v4", loopback_ip)

        #  Set up vnets
        vnet_vnis = setup_vnets(duthost, ptfhost, NUM_VNETS, "tunnel_v4", BASE_VNI)

        # Set up portchannels
        wl_portchannel_info = setup_portchannels(duthost, ptfhost, config_facts,
                                                 port_indexes, ptf_ports_available_in_topo)

        # Set up subintfs
        dut_ips, ptf_ips = generate_subintfs_ips(NUM_VNETS, len(PORTCHANNEL_NAMES), start_ip_int=subnet_ip_int)
        subintfs_info = setup_portchannel_subintfs(
            duthost,
            ptfhost,
            wl_portchannel_info,
            vnet_vnis,
            base_vlan=10,
            dut_ips=dut_ips,
            ptf_ips=ptf_ips)

        # Set up bgps
        setup_bgp(
            duthost,
            ptfhost,
            vnet_vnis,
            dut_ips,
            ptf_ips,
            subnet_ip,
            loopback_ip,
            bgp_port=EXABGP_PORT,
            vnet_route_ip=subnet_ip)

        # Set up vnet routes
        setup_vnet_routes(duthost, ptfhost, vnet_vnis)

        config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
        setup_acl_config(duthost, ptfhost, list(config_facts.get("PORTCHANNEL", {}).keys()), vnet_vnis)
        if not is_vpp:
            ecmp_utils.configure_vxlan_switch(duthost, VXLAN_PORT, vxlan_router_mac)

        # Get ptf eth of T1 portchannels
        t1_ptf_port_nums = []
        portchannel_members = config_facts.get("PORTCHANNEL_MEMBER", {})
        for key in portchannel_members:
            members = list(portchannel_members[key].keys())
            for intf in members:
                dut_port_idx = port_indexes.get(intf)
                if dut_port_idx is None:
                    continue
                ptf_port = ptf_ports_available_in_topo.get(dut_port_idx)
                if ptf_port is None:
                    # Port not in this DUT's ptf_map (e.g. dualtor: port on other ToR)
                    continue
                if key not in wl_portchannel_info:
                    t1_ptf_port_nums.append(ptf_port["index"])

        # Check have enough T1 ports to run tests
        pytest_assert(len(t1_ptf_port_nums) > 0, "No T1 side portchannel member ports found in PTF topo.")
    except Exception as e:
        # Cleanup on failure during setup
        logger.error(f"Exception during setup: {repr(e)}.")
        cleanup(duthost, ptfhost, localhost, wl_portchannel_info, subintfs_info)
        pytest.fail(f"Setup failed: {repr(e)}")

    test_configs = {
        "vnet_vnis": vnet_vnis,
        "t1_ptf_port_nums": t1_ptf_port_nums,
        "loopback_ip": loopback_ip,
        "vxlan_router_mac": vxlan_router_mac,
    }
    yield duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs

    # Cleanup
    cleanup(duthost, ptfhost, localhost, wl_portchannel_info, subintfs_info)


def test_vnet_with_bgp_intf_smacrewrite(common_setup_and_teardown):
    duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs = common_setup_and_teardown

    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
    logger.debug("post-setup config_facts: {}".format(config_facts))

    validate_decap_t1_to_wl(duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs)

    validate_encap_wl_to_t1(duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs)

    # Test datapath again after config reload
    duthost.shell("config save -y")
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True, yang_validate=False)
    time.sleep(10)

    ecmp_utils.configure_vxlan_switch(duthost, VXLAN_PORT, test_configs["vxlan_router_mac"])
    if duthost.facts["asic_type"] == "vpp":
        vnet_vnis = test_configs["vnet_vnis"]
        pytest_assert(wait_until(120, 5, 0, vnet_bgp_peers_ready, duthost, vnet_vnis),
                      "VNET BGP peers did not advertise routes after config reload")

        def vnet_tunnel_routes_ready():
            return all(vnet_tunnel_route_is_active(duthost, vni) for vni in vnet_vnis)

        pytest_assert(wait_until(120, 5, 0, vnet_tunnel_routes_ready),
                      f"VNET tunnel routes for VNIs {vnet_vnis} did not become active after config reload")

        pytest_assert(wait_until(60, 2, 0, acl_table_and_rules_active, duthost, vnet_vnis),
                      f"ACL table {ACL_TABLE_NAME} or its rules did not become active after config reload")

    validate_decap_t1_to_wl(duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs)

    validate_encap_wl_to_t1(duthost, ptfadapter, wl_portchannel_info, subintfs_info, test_configs)
