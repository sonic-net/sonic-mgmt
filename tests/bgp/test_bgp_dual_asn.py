import pytest
import time
import logging
import ipaddress
import random
import re
import json

from tests.common import constants
from tests.common.utilities import skip_release
from tests.common.utilities import wait_tcp_connection
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.bgp import namespace_cli_arg
from tests.common2.routing.bgp.bgp_route_control import update_routes
from tests.common.gu_utils import get_bgp_speaker_runningconfig
from tests.common.gu_utils import apply_patch, expect_op_success
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import format_json_patch_for_multiasic
from tests.common.gu_utils import (
    create_checkpoint,
    delete_checkpoint,
    rollback_or_reload,
)
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_rand_selected_tor_m    # noqa:F401
from tests.common.helpers.dut_ports import get_vlan_interface_list, get_vlan_interface_info

pytestmark = [pytest.mark.topology("t0")]


@pytest.fixture(autouse=True, scope="module")
def check_image_version(duthosts, rand_one_dut_hostname):
    """Skips this test if the SONiC image installed on DUT is older than 202205

    Args:
        duthosts: DUT host objects.
        rand_one_dut_hostname: Hostname selected for this test module.

    Returns:
        None.
    """
    duthost = duthosts[rand_one_dut_hostname]
    skip_release(duthost, ["201811", "201911", "202012", "202106", "202111"])


logger = logging.getLogger(__name__)

BGPSLB = "BGPSLBPassive"
BGPSLB_2 = "BGPSLBPassive2"
BGPSLB_V6 = "BGPSLBPassiveV6"
BGPSLB_V6_2 = "BGPSLBPassiveV62"
BGP_SRC_ADDR_RE = "neighbor {} update-source {}"
BGP_IP_RANGE_RE = "bgp listen range {} peer-group {}"
NEIGHBOR_ASN_LIST = [64523, 65511]
NEIGHBOR_PORT_LIST = [9000, 9001]
PREFIX = "3.3.3.0/24"
PREFIX_2 = "5.5.5.0/24"
PREFIX_V6 = "2001:3:3:3::0/64"
PREFIX_V6_2 = "2001:5:5:5::0/64"


def lo_intfs(duthost, tbinfo):
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

    lo_int = lo_int_v6 = []
    for lo_interface in mg_facts["minigraph_lo_interfaces"]:
        if ipaddress.ip_address(lo_interface["addr"]).version == 4:
            lo_int = lo_interface
        elif ipaddress.ip_address(lo_interface["addr"]).version == 6:
            lo_int_v6 = lo_interface
        if lo_int and lo_int_v6:
            return lo_int, lo_int_v6
    pytest_assert(True, "Required ipv4 and ipv6 to start the test")


@pytest.fixture(autouse=True)
def setup_env(
    duthosts, rand_one_dut_hostname, toggle_all_simulator_ports_to_rand_selected_tor_m,     # noqa:F811
):
    """
    Setup/teardown fixture for bgp speaker config
    Args:
        duthosts: list of DUTs.
        rand_selected_dut: The fixture returns a randomly selected DuT.
    """
    logger.info("Save bgp speaker configuration on %s" % (rand_one_dut_hostname))
    duthost = duthosts[rand_one_dut_hostname]
    original_bgp_speaker_config = get_bgp_speaker_runningconfig(duthost)
    create_checkpoint(duthost)

    yield

    try:
        logger.info("Rolled back to original checkpoint")
        rollback_or_reload(duthost)
        # sleep for a short time, waiting for config apply
        time.sleep(30)
        current_bgp_speaker_config = get_bgp_speaker_runningconfig(duthost)
        pytest_assert(
            set(original_bgp_speaker_config) == set(current_bgp_speaker_config),
            "bgp speaker config are not suppose to change after test org: {}, cur: {}".format(
                original_bgp_speaker_config, current_bgp_speaker_config
            ),
        )
    finally:
        delete_checkpoint(duthost)


class BgpDualAsn:
    def __init__(self):
        self.local_asn = ""
        self.peer_subnets = []
        self.peer_subnets_v6 = []
        self.peer_addrs = []
        self.peer_addrs_v6 = []
        self.ptf_ports = []

    def __gen_vlan_subnets(self, vlan_ipv4_entry, vlan_ipv6_entry):
        # Generate peer ipv4 addresses
        vlan_network = ipaddress.IPv4Interface(
            "%s/%s"
            % (
                vlan_ipv4_entry["addr"],
                vlan_ipv4_entry["prefixlen"],
            )
        ).network
        peer_subnets = [
            list(vlan_network.subnets())[0],
            list(vlan_network.subnets())[1],
        ]
        logger.info(
            "Generated two bgp speaker ip subnets: %s, %s"
            % (peer_subnets[0], peer_subnets[1])
        )

        # Generate peer ipv6 addresses
        vlan_network_v6 = ipaddress.IPv6Interface(
            "%s/%s"
            % (
                vlan_ipv6_entry["addr"],
                vlan_ipv6_entry["prefixlen"],
            )
        ).network
        peer_subnets_v6 = [
            list(vlan_network_v6.subnets())[0],
            list(vlan_network_v6.subnets())[1],
        ]

        logger.info(
            "Generated two bgp speaker ipv6 subnets: %s, %s"
            % (peer_subnets_v6[0], peer_subnets_v6[1])
        )
        return peer_subnets, peer_subnets_v6

    def dual_asn_setup(
        self, duthosts, rand_one_dut_hostname, ptfhost, localhost, tbinfo
    ):
        logger.info("########### Setup for bgp dual asn testing ###########")
        duthost = duthosts[rand_one_dut_hostname]
        # TBD, for dual-tor add toggle all to this duthost

        mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

        self.local_asn = mg_facts["minigraph_bgp_asn"]

        vlan_interfaces = get_vlan_interface_list(duthost)
        # pick up the first vlan to test
        vlan_if_name = vlan_interfaces[0]
        vlan_ipv4_entry = get_vlan_interface_info(duthost, tbinfo, vlan_if_name, "ipv4")
        vlan_ipv6_entry = get_vlan_interface_info(duthost, tbinfo, vlan_if_name, "ipv6")

        self.peer_subnets, self.peer_subnets_v6 = self.__gen_vlan_subnets(vlan_ipv4_entry, vlan_ipv6_entry)
        self.peer_addrs = [
            str(
                ipaddress.IPv4Address(
                    random.randint(
                        int(self.peer_subnets[0].network_address) + 1,
                        int(self.peer_subnets[0].broadcast_address) - 1,
                    )
                )
            ),
            str(
                ipaddress.IPv4Address(
                    random.randint(
                        int(self.peer_subnets[1].network_address) + 1,
                        int(self.peer_subnets[1].broadcast_address) - 1,
                    )
                )
            ),
        ]
        self.peer_addrs_v6 = [
            str(
                ipaddress.IPv6Address(
                    random.randint(
                        int(self.peer_subnets_v6[0].network_address),
                        int(self.peer_subnets_v6[0].broadcast_address),
                    )
                )
            ),
            str(
                ipaddress.IPv6Address(
                    random.randint(
                        int(self.peer_subnets_v6[1].network_address),
                        int(self.peer_subnets_v6[1].broadcast_address),
                    )
                )
            ),
        ]

        logger.info(
            "Generated two bgp speaker ip: %s, %s, ipv6: %s, %s"
            % (
                self.peer_addrs[0],
                self.peer_addrs[1],
                self.peer_addrs_v6[0],
                self.peer_addrs_v6[1],
            )
        )

        self.lo, self.lo6 = lo_intfs(duthost, tbinfo)

        vlan_addr = vlan_ipv4_entry["addr"]
        vlan_addr6 = vlan_ipv6_entry["addr"]

        # find two vlan member interfaces
        vlan_ports = []
        for i in range(0, 1):
            vlan_ports.append(
                mg_facts["minigraph_ptf_indices"][
                    mg_facts["minigraph_vlans"][vlan_if_name]["members"][i]
                ]
            )
        if "backend" in tbinfo["topo"]["name"]:
            vlan_id = mg_facts["minigraph_vlans"][vlan_if_name]["vlanid"]
            self.ptf_ports = [
                ("eth%s" % _) + constants.VLAN_SUB_INTERFACE_SEPARATOR + vlan_id
                for _ in vlan_ports
            ]
        else:
            self.ptf_ports = ["eth%s" % _ for _ in vlan_ports]
        logger.info("vlan_ports: %s, ptf_ports: %s" % (str(vlan_ports), self.ptf_ports))

        # setup ip addr and routes on ptf
        # config ip addresses on one ptf port to avoid FDB, ND Cache mismatch issue
        # flush addresses left on the port by other modules (e.g. sflow collector IPs) first
        ptfhost.shell("ip addr flush dev {} scope global".format(self.ptf_ports[0]))
        for i in range(0, 2):
            ptfhost.shell(
                "ip addr add %s/%d dev %s:%s"
                % (
                    self.peer_addrs[i],
                    self.peer_subnets[i].prefixlen,
                    self.ptf_ports[0],
                    i,
                )
            )
            ptfhost.shell(
                "ip -6 addr add %s/%d dev %s:%s"
                % (
                    self.peer_addrs_v6[i],
                    self.peer_subnets_v6[i].prefixlen,
                    self.ptf_ports[0],
                    i,
                )
            )

        ptfhost.shell("ip route flush %s/%d" % (self.lo["addr"], self.lo["prefixlen"]))
        try:
            ptfhost.shell(
                "ip route add %s/%d via %s"
                % (self.lo["addr"], self.lo["prefixlen"], vlan_addr)
            )
            ptfhost.shell(
                "ip -6 route add %s/%d via %s"
                % (self.lo6["addr"], self.lo6["prefixlen"], vlan_addr6)
            )
        except Exception:
            logger.info("route may already exists, ignore error !")

        # Issue a ping command to populate entry for next_hop. Set the sender IP explicitly:
        # by default arping uses the port's first IPv4 address, and the DUT (arp_ignore=2)
        # ignores requests whose sender is not in the Vlan subnet.
        for port in self.ptf_ports:
            ptfhost.shell("arping %s -I %s -S %s -c 6" % (vlan_addr, port, self.peer_addrs[0]))

    def dual_asn_teardown(self, duthosts, rand_one_dut_hostname, ptfhost):
        logger.info("########### Teardown for bgp dual-asn testing ###########")

        duthost = duthosts[rand_one_dut_hostname]

        for i in range(0, 2):
            ptfhost.exabgp(name="bgps%d" % i, state="absent")
        logger.info("exabgp stopped")

        # Delete test-specific BGP_PEER_RANGE entries so rollback can
        # restore BGPVac without listen-range overlap
        test_peer_ranges = [BGPSLB, BGPSLB_2, BGPSLB_V6, BGPSLB_V6_2]
        if _is_frr_mode(duthost):
            # frr mode never wrote BGP_PEER_RANGE; clear the native listen-range rows the
            # test added so the setup_env checkpoint/rollback restores a clean baseline.
            for ns in _frr_namespaces(duthost):
                db_cli = "sonic-db-cli {}".format(namespace_cli_arg(ns)).rstrip()
                for prefix in list(self.peer_subnets) + list(self.peer_subnets_v6):
                    duthost.shell(
                        "{} CONFIG_DB del 'BGP_GLOBALS_LISTEN_PREFIX|default|{}'".format(
                            db_cli, prefix),
                        module_ignore_errors=True)
                for n in test_peer_ranges:
                    for af in ("ipv4_unicast", "ipv6_unicast"):
                        duthost.shell(
                            "{} CONFIG_DB del 'BGP_PEER_GROUP_AF|default|{}|{}'".format(
                                db_cli, n, af),
                            module_ignore_errors=True)
                    duthost.shell(
                        "{} CONFIG_DB del 'BGP_PEER_GROUP|default|{}'".format(db_cli, n),
                        module_ignore_errors=True)
        else:
            del_keys = " ".join('"BGP_PEER_RANGE|{}"'.format(n) for n in test_peer_ranges)
            ns_list = duthost.get_frontend_asic_namespace_list() or [None]
            for ns in ns_list:
                ns_flag = namespace_cli_arg(ns)
                duthost.shell(
                    "sonic-db-cli {} CONFIG_DB del {}".format(ns_flag, del_keys),
                    module_ignore_errors=True
                )

        for port in self.ptf_ports:
            ptfhost.shell("ip addr flush dev {} scope global".format(port))
        duthost.command("sonic-clear arp")
        duthost.command("sonic-clear ndp")
        duthost.command("sonic-clear fdb all")
        duthost.command("ip -6 neigh flush all")
        # config_reload(duthost, wait=60)
        logger.info(
            "########### teardown finished for bgp dual-asn testing ###########"
        )


def _is_frr_mode(duthost):
    return bool(duthost.get_frr_mgmt_framework_config())


def _frr_namespaces(duthost):
    """The ASIC namespaces the frr-mode helpers must program.

    The traditional path already iterates get_frontend_asic_namespace_list(); the frr path
    used to write the host CONFIG_DB unconditionally. A multi-ASIC DUT booting natively in
    frrcfgd can run this variant once the #28482 skip is lifted, and each of its frontend
    ASICs has its own CONFIG_DB -- so programming only the default one would leave the other
    ASICs without the listen ranges under test.
    """
    return duthost.get_frontend_asic_namespace_list() or [None]


def _frr_peer_range_add(duthost, name, ip_range, src_addr, peer_asn, afi_safi, namespace=None):
    """frr_mgmt_framework equivalent of a BGP_PEER_RANGE add.

    frrcfgd does not consume the bgpcfgd BGP_PEER_RANGE convenience table; it expresses
    a dynamic listen range through its own native schema. Mirror the exact baseline row
    shape frrcfgd renders on a t0 (verified live): BGP_PEER_GROUP (asn->remote-as,
    local_addr->update-source, passive_mode, ebgp_multihop) + BGP_PEER_GROUP_AF
    (admin_status:up->activate, FROM/TO_BGP_SPEAKER route-maps, soft_reconfiguration_in;
    list-valued fields use the '@' suffix) + BGP_GLOBALS_LISTEN_PREFIX (the listen range).
    """
    vrf = "default"
    db_cli = "sonic-db-cli {}".format(namespace_cli_arg(namespace)).rstrip()
    local_asn = duthost.shell(
        "{} CONFIG_DB HGET 'DEVICE_METADATA|localhost' 'bgp_asn'".format(db_cli)
    )["stdout"].strip()
    duthost.shell(
        "{cli} CONFIG_DB HSET 'BGP_PEER_GROUP|{vrf}|{name}' "
        "asn {asn} local_addr {src} local_asn {lasn} name {name} "
        "passive_mode true ebgp_multihop true peer_group_name {name} vrf_name {vrf}".format(
            cli=db_cli, vrf=vrf, name=name, asn=peer_asn, src=src_addr, lasn=local_asn))
    duthost.shell(
        "{cli} CONFIG_DB HSET 'BGP_PEER_GROUP_AF|{vrf}|{name}|{af}' "
        "admin_status up afi_safi {af} peer_group_name {name} "
        "'route_map_in@' FROM_BGP_SPEAKER 'route_map_out@' TO_BGP_SPEAKER "
        "soft_reconfiguration_in true vrf_name {vrf}".format(
            cli=db_cli, vrf=vrf, name=name, af=afi_safi))
    duthost.shell(
        "{cli} CONFIG_DB HSET 'BGP_GLOBALS_LISTEN_PREFIX|{vrf}|{pfx}' "
        "ip_prefix {pfx} peer_group {name} vrf_name {vrf}".format(
            cli=db_cli, vrf=vrf, pfx=ip_range, name=name))
    time.sleep(3)


def _frr_peer_range_del(duthost, name, ip_range, afi_safi, namespace=None):
    """Reverse of _frr_peer_range_add."""
    vrf = "default"
    db_cli = "sonic-db-cli {}".format(namespace_cli_arg(namespace)).rstrip()
    duthost.shell("{} CONFIG_DB del 'BGP_GLOBALS_LISTEN_PREFIX|{}|{}'".format(db_cli, vrf, ip_range),
                  module_ignore_errors=True)
    duthost.shell("{} CONFIG_DB del 'BGP_PEER_GROUP_AF|{}|{}|{}'".format(db_cli, vrf, name, afi_safi),
                  module_ignore_errors=True)
    duthost.shell("{} CONFIG_DB del 'BGP_PEER_GROUP|{}|{}'".format(db_cli, vrf, name),
                  module_ignore_errors=True)
    time.sleep(3)


def bgp_peer_range_config_cleanup(duthost):
    """Clean up bgp speaker config to avoid ip range conflict"""
    if _is_frr_mode(duthost):
        # frrcfgd expresses listen ranges through BGP_GLOBALS_LISTEN_PREFIX, not
        # BGP_PEER_RANGE. Clear the ranges (clean slate) the way the traditional path
        # clears BGP_PEER_RANGE; the checkpoint/rollback in setup_env restores the
        # baseline ranges at teardown.
        for ns in _frr_namespaces(duthost):
            db_cli = "sonic-db-cli {}".format(namespace_cli_arg(ns)).rstrip()
            cmds = ('{cli} CONFIG_DB keys "BGP_GLOBALS_LISTEN_PREFIX|*" '
                    '| xargs -r -I{{}} {cli} CONFIG_DB del "{{}}"').format(cli=db_cli)
            output = duthost.shell(cmds)
            pytest_assert(not output["rc"], "bgp speaker config cleanup failed.")
        time.sleep(3)
        return
    cmds = 'sonic-db-cli CONFIG_DB keys "BGP_PEER_RANGE|*" | xargs -r sonic-db-cli CONFIG_DB del'
    output = duthost.shell(cmds)
    pytest_assert(not output["rc"], "bgp speaker config cleanup failed.")


def bgp_peer_range_add_config(
    duthost,
    lo,
    lo6,
    ip_range_name,
    ip_range,
    ipv6_range_name,
    ipv6_range,
    peer_asn,
    ip_range_name_2=None,
    ip_range_2=None,
    ipv6_range_name_2=None,
    ipv6_range_2=None,
    peer_asn_2=None,
):
    """Test to add desired v4&v6 bgp peer config"""
    if _is_frr_mode(duthost):
        # frrcfgd ignores runtime BGP_PEER_RANGE writes; program the equivalent native
        # listen-range tables instead. Same three shapes as the GCU path below:
        # first v4+v6 pair, then an add-on v4 range, then an add-on v6 range.
        for ns in _frr_namespaces(duthost):
            if ip_range_name_2 is None:
                _frr_peer_range_add(duthost, ip_range_name, ip_range, lo["addr"], peer_asn,
                                    "ipv4_unicast", namespace=ns)
                _frr_peer_range_add(duthost, ipv6_range_name, ipv6_range, lo6["addr"], peer_asn,
                                    "ipv6_unicast", namespace=ns)
            elif ipv6_range_2 is None:
                _frr_peer_range_add(duthost, ip_range_name_2, ip_range_2, lo["addr"], peer_asn_2,
                                    "ipv4_unicast", namespace=ns)
            else:
                _frr_peer_range_add(duthost, ipv6_range_name_2, ipv6_range_2, lo6["addr"],
                                    peer_asn_2, "ipv6_unicast", namespace=ns)
        bgp_config = duthost.shell("show runningconfiguration bgp")["stdout"]
        pytest_assert(
            re.search(BGP_SRC_ADDR_RE.format(ip_range_name, lo["addr"]), bgp_config)
            and re.search(BGP_SRC_ADDR_RE.format(ipv6_range_name, lo6["addr"]), bgp_config),
            "Failed to update bgp speaker src address.",
        )
        pytest_assert(
            re.search(BGP_IP_RANGE_RE.format(ip_range, ip_range_name), bgp_config)
            and re.search(BGP_IP_RANGE_RE.format(ipv6_range, ipv6_range_name), bgp_config),
            "Failed to add bgp speaker ip range.",
        )
        return
    json_patch = []
    if ip_range_name_2 is None:
        json_patch = [
            {
                "op": "add",
                "path": "/BGP_PEER_RANGE",
                "value": {
                    "{}".format(ip_range_name): {
                        "ip_range": ["{}".format(ip_range)],
                        "name": "{}".format(ip_range_name),
                        "src_address": "{}".format(lo["addr"]),
                        "peer_asn": "{}".format(peer_asn),
                    },
                    "{}".format(ipv6_range_name): {
                        "ip_range": ["{}".format(ipv6_range)],
                        "name": "{}".format(ipv6_range_name),
                        "src_address": "{}".format(lo6["addr"]),
                        "peer_asn": "{}".format(peer_asn),
                    },
                },
            }
        ]
    else:
        # following is add-on config change
        if ipv6_range_2 is None:
            json_patch = [
                {
                    "op": "add",
                    "path": "/BGP_PEER_RANGE/{}".format(ip_range_name_2),
                    "value": {
                        "ip_range": ["{}".format(ip_range_2)],
                        "name": "{}".format(ip_range_name_2),
                        "src_address": "{}".format(lo["addr"]),
                        "peer_asn": "{}".format(peer_asn_2),
                    },
                }
            ]
        else:
            json_patch = [
                {
                    "op": "add",
                    "path": "/BGP_PEER_RANGE/{}".format(ipv6_range_name_2),
                    "value": {
                        "ip_range": ["{}".format(ipv6_range_2)],
                        "name": "{}".format(ipv6_range_name_2),
                        "src_address": "{}".format(lo6["addr"]),
                        "peer_asn": "{}".format(peer_asn_2),
                    },
                }
            ]

    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch, is_asic_specific=True)
    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        bgp_config = duthost.shell("show runningconfiguration bgp")["stdout"]
        pytest_assert(
            re.search(BGP_SRC_ADDR_RE.format(ip_range_name, lo["addr"]), bgp_config)
            and re.search(
                BGP_SRC_ADDR_RE.format(ipv6_range_name, lo6["addr"]), bgp_config
            ),
            "Failed to update bgp speaker src address.",
        )
        pytest_assert(
            re.search(BGP_IP_RANGE_RE.format(ip_range, ip_range_name), bgp_config)
            and re.search(
                BGP_IP_RANGE_RE.format(ipv6_range, ipv6_range_name), bgp_config
            ),
            "Failed to add bgp speaker ip range.",
        )

    finally:
        delete_tmpfile(duthost, tmpfile)


def bgp_peer_range_delete_config(
    duthost, ip_range_name, ip_range, ipv6_range_name, ipv6_range
):
    if _is_frr_mode(duthost):
        for ns in _frr_namespaces(duthost):
            _frr_peer_range_del(duthost, ip_range_name, ip_range, "ipv4_unicast", namespace=ns)
            _frr_peer_range_del(duthost, ipv6_range_name, ipv6_range, "ipv6_unicast", namespace=ns)
        bgp_config = duthost.shell("show runningconfiguration bgp")["stdout"]
        pytest_assert(
            not re.search(BGP_IP_RANGE_RE.format(ip_range, ip_range_name), bgp_config)
            and not re.search(
                BGP_IP_RANGE_RE.format(ipv6_range, ipv6_range_name), bgp_config
            ),
            "Failed to remove bgp speaker dummy ip range.",
        )
        return

    json_patch = [
        {"op": "remove", "path": "/BGP_PEER_RANGE/{}".format(ip_range_name)},
        {"op": "remove", "path": "/BGP_PEER_RANGE/{}".format(ipv6_range_name)},
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch, is_asic_specific=True)

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        bgp_config = duthost.shell("show runningconfiguration bgp")["stdout"]
        pytest_assert(
            not re.search(BGP_IP_RANGE_RE.format(ip_range, ip_range_name), bgp_config)
            and not re.search(
                BGP_IP_RANGE_RE.format(ipv6_range, ipv6_range_name), bgp_config
            ),
            "Failed to remove bgp speaker dummy ip range.",
        )

    finally:
        delete_tmpfile(duthost, tmpfile)


def start_peer_ipv4_bgp_session(
    ptfhost, localhost, lo_addr, local_asn, peer_addr, peer_asn, bgp_index, port
):
    logger.info("Start exabgp %d on ptf" % bgp_index)
    ptfhost.exabgp(
        name="bgps%d" % bgp_index,
        state="started",
        local_ip=peer_addr,
        router_id=peer_addr,
        peer_ip=lo_addr,
        local_asn=peer_asn,
        peer_asn=local_asn,
        port=port,
    )

    # check exabgp http_api port is ready
    if not wait_tcp_connection(localhost, ptfhost.mgmt_ip, port, timeout_s=60):
        pytest.fail(f"exabgp http_api {ptfhost.mgmt_ip} port {port} is not ready")


def verify_bgp_session(duthost, bgp_neighbor):
    """Verify the bgp session to the DUT is established."""
    bgp_facts = duthost.bgp_facts()["ansible_facts"]
    return (
        bgp_neighbor in bgp_facts["bgp_neighbors"]
        and bgp_facts["bgp_neighbors"][bgp_neighbor]["state"] == "established"
    )


def get_bgp_connection_count(duthost, bgp_neighbor):
    """Get the established/dropped connection counts for a dynamic BGP neighbor."""
    output = duthost.shell(
        'vtysh -c "show bgp neighbors {} json"'.format(bgp_neighbor),
        module_ignore_errors=True,
    )
    pytest_assert(
        output["rc"] == 0 and output["stdout"],
        "Could not find connection info for {} (rc={})".format(
            bgp_neighbor, output["rc"]
        ),
    )
    bgp_info = json.loads(output["stdout"])
    pytest_assert(
        bgp_neighbor in bgp_info,
        "Neighbor {} not found in vtysh JSON output".format(bgp_neighbor),
    )
    neighbor_info = bgp_info[bgp_neighbor]
    established = neighbor_info.get("connectionsEstablished", 0)
    dropped = neighbor_info.get("connectionsDropped", 0)
    pytest_assert(
        established > 0,
        "connectionsEstablished is 0 for {} — session was never established".format(bgp_neighbor),
    )
    return established, dropped


def check_bgp_routes_exist(duthost, prefix):
    result = duthost.get_route(prefix)
    pytest_assert(result, "Route {} is not found on DUT".format(prefix))


def announce_route(ptfhost, exabgp_port, prefix, nexthop):
    route = {}
    route["prefix"] = prefix
    route["nexthop"] = nexthop
    update_routes("announce", ptfhost.mgmt_ip, exabgp_port, route)


def test_bgp_dual_asn_v4(
    frr_config_mode, duthosts, rand_one_dut_hostname, ptfhost, localhost, tbinfo, setup_env
):
    duthost = duthosts[rand_one_dut_hostname]

    dualAsn = BgpDualAsn()

    try:
        dualAsn.dual_asn_setup(duthosts, rand_one_dut_hostname, ptfhost, localhost, tbinfo)

        # peer range group cleanup
        bgp_peer_range_config_cleanup(duthost)

        # add first peer range group, note peer range group cleanup must be called
        # before this function
        bgp_peer_range_add_config(
            duthost,
            dualAsn.lo,
            dualAsn.lo6,
            BGPSLB,
            dualAsn.peer_subnets[0],
            BGPSLB_V6,
            dualAsn.peer_subnets_v6[0],
            NEIGHBOR_ASN_LIST[0],
        )
        # start valid bgp peer
        start_peer_ipv4_bgp_session(
            ptfhost,
            localhost,
            dualAsn.lo["addr"],
            dualAsn.local_asn,
            dualAsn.peer_addrs[0],
            NEIGHBOR_ASN_LIST[0],
            0,
            NEIGHBOR_PORT_LIST[0],
        )
        if not wait_until(
            30, 5, 10, verify_bgp_session, duthost, dualAsn.peer_addrs[0]
        ):
            pytest.fail("bgp peer %s should up" % dualAsn.peer_addrs[0])
        initial_established, initial_dropped = get_bgp_connection_count(duthost, dualAsn.peer_addrs[0])
        # announce route from valid bgp peer
        announce_route(ptfhost, NEIGHBOR_PORT_LIST[0], PREFIX, dualAsn.peer_addrs[0])
        # bgp peer which is not in peer range group should not up
        start_peer_ipv4_bgp_session(
            ptfhost,
            localhost,
            dualAsn.lo["addr"],
            dualAsn.local_asn,
            dualAsn.peer_addrs[1],
            NEIGHBOR_ASN_LIST[1],
            1,
            NEIGHBOR_PORT_LIST[1],
        )
        if wait_until(30, 5, 10, verify_bgp_session, duthost, dualAsn.peer_addrs[1]):
            pytest.fail("bgp peer %s should not up" % dualAsn.peer_addrs[0])
        # double confirm valid peer announced route exists
        check_bgp_routes_exist(duthost, PREFIX)

        # add another peer range group with different ASN
        bgp_peer_range_add_config(
            duthost,
            dualAsn.lo,
            dualAsn.lo6,
            BGPSLB,
            dualAsn.peer_subnets[0],
            BGPSLB_V6,
            dualAsn.peer_subnets_v6[0],
            NEIGHBOR_ASN_LIST[0],
            BGPSLB_2,
            dualAsn.peer_subnets[1],
            None,  # ipv4 only
            None,  # ipv4 only
            NEIGHBOR_ASN_LIST[1],
        )
        # double check original valid peer announced route exists
        check_bgp_routes_exist(duthost, PREFIX)
        # bring up second valid peer
        start_peer_ipv4_bgp_session(
            ptfhost,
            localhost,
            dualAsn.lo["addr"],
            dualAsn.local_asn,
            dualAsn.peer_addrs[1],
            NEIGHBOR_ASN_LIST[1],
            1,
            NEIGHBOR_PORT_LIST[1],
        )
        if not wait_until(1, 5, 10, verify_bgp_session, duthost, dualAsn.peer_addrs[0]):
            pytest.fail("bgp peer %s should up" % dualAsn.peer_addrs[0])
        if not wait_until(
            30, 5, 10, verify_bgp_session, duthost, dualAsn.peer_addrs[1]
        ):
            pytest.fail("bgp peer %s should up" % dualAsn.peer_addrs[1])

        # announce route from second neighbor
        announce_route(ptfhost, NEIGHBOR_PORT_LIST[1], PREFIX_2, dualAsn.peer_addrs[1])
        time.sleep(5)
        # check both bgp neighbors announced routes are right there
        check_bgp_routes_exist(duthost, PREFIX)
        check_bgp_routes_exist(duthost, PREFIX_2)

        # check original bgp neighbor no flapping
        # Verify the original BGP peer did not flap by comparing FRR connection counters.
        # Uses established/dropped counts instead of uptime to avoid false positives
        # from wall-clock vs BGP-uptime measurement drift over SSH.
        # Note: Any change in either counter (established or dropped) is treated as unexpected,
        # including reconnections (e.g. graceful restart). This is intentional, during
        # this test window, the original peer should maintain a single stable session without any flap.
        final_established, final_dropped = get_bgp_connection_count(duthost, dualAsn.peer_addrs[0])
        if final_established != initial_established or final_dropped != initial_dropped:
            pytest.fail(
                "bgp %s flapped during testing (established: %d->%d, dropped: %d->%d)"
                % (dualAsn.peer_addrs[0], initial_established, final_established,
                   initial_dropped, final_dropped)
            )

        # remove first peer range group configuration, check it's neighbor's bgp state
        bgp_peer_range_delete_config(
            duthost,
            BGPSLB,
            dualAsn.peer_subnets[0],
            BGPSLB_V6,
            dualAsn.peer_subnets_v6[0],
        )
        if wait_until(5, 5, 10, verify_bgp_session, duthost, dualAsn.peer_addrs[0]):
            pytest.fail("bgp peer %s should not up" % dualAsn.peer_addrs[0])

    finally:
        dualAsn.dual_asn_teardown(duthosts, rand_one_dut_hostname, ptfhost)
