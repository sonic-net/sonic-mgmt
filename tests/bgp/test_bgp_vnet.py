import ipaddress
import sys
import time
from copy import deepcopy
import json
import logging
import traceback
import yaml

from natsort import natsorted
import pytest

from tests.common.reboot import reboot
from tests.common.platform.interface_utils import check_interface_status_of_up_ports
from tests.common.storage_backend.backend_utils import skip_test_module_over_backend_topologies     # noqa F401
from tests.common.utilities import wait_until
import ptf.testutils as testutils
from ptf.mask import Mask
from scapy.all import IP, Ether

pytestmark = [
    pytest.mark.topology('t0'),
    pytest.mark.disable_loganalyzer
]

logger = logging.getLogger(__name__)

# global variables
g_vars = {}

# Wait budget for all admin-up ports to become operationally up after a reboot.
INTF_UP_WAIT_TIMEOUT = 300
INTF_UP_WAIT_INTERVAL = 10

TEMPLATE_CONFIGS = {
    "vnet_dynamic_peer_add": {
        "BGP_PEER_RANGE": {
            "Vnet2|BGPSLBPassive": {
                "ip_range": [],
                "peer_asn": "",
                "src_address": "",
                "name": "BGPSLBPassive"
            }
        }
    },
    "vnet_dynamic_peer_del": {
        "BGP_PEER_RANGE": {
            "Vnet2|BGPSLBPassive": {
                "ip_range": [],
                "peer_asn": "",
                "src_address": "",
                "name": "BGPSLBPassive"
            }
        }
    }
}


# helper functions
def get_vlan_members(vlan_name, cfg_facts):
    tmp_member_list = []

    for m in list(cfg_facts['VLAN_MEMBER'].keys()):
        v, port = m.split('|')
        if vlan_name == v:
            tmp_member_list.append(port)

    return natsorted(tmp_member_list)


def get_cfg_facts(duthost):
    # return config db contents(running-config)
    tmp_facts = json.loads(duthost.shell(
        "sonic-cfggen -d --print-data")['stdout'])

    port_name_list_sorted = natsorted(list(tmp_facts['PORT'].keys()))
    port_index_map = {}
    for idx, val in enumerate(port_name_list_sorted):
        port_index_map[val] = idx

    tmp_facts['config_port_indices'] = port_index_map

    return tmp_facts


def setup_vnet_cfg(duthost, localhost, cfg_facts):
    '''
    setup vrf configuration on dut before test suite
    '''

    cfg_t0 = deepcopy(cfg_facts)

    cfg_t0.pop('config_port_indices', None)

    # get members from Vlan1000, and move half of them to Vlan2000 in vrf basic cfg
    ports = get_vlan_members('Vlan1000', cfg_facts)

    vlan_ports = {'Vlan1000': ports[:len(ports)//2],
                  'Vlan2000': ports[len(ports)//2:]}

    extra_vars = {'cfg_t0': cfg_t0,
                  'vlan_ports': vlan_ports,
                  'asic_type': duthost.facts.get('asic_type')}

    duthost.host.options['variable_manager'].extra_vars.update(extra_vars)

    duthost.template(src="bgp/templates/vnet_config_db.j2",
                     dest="/tmp/config_db_vnet.json")
    duthost.shell("cp /tmp/config_db_vnet.json /etc/sonic/config_db.json")

    reboot(duthost, localhost)

    # After reboot, wait until all admin-up ports are operationally up before
    # configuring/validating BGP, so that VRF (VNET) peers have working
    # underlay links to establish over.
    assert wait_until(
        INTF_UP_WAIT_TIMEOUT,
        INTF_UP_WAIT_INTERVAL,
        0,
        check_interface_status_of_up_ports,
        duthost,
    ), "Not all admin-up ports are operationally up after reboot"

    bgp_asn = cfg_facts.get('DEVICE_METADATA', {}).get('localhost', {}).get('bgp_asn', '')

    # The BGPSLBPassive dynamic peer-group only exists when an IPv4 ARISTA03T1 neighbor is
    # present (see the BGP_PEER_RANGE guard in templates/vnet_config_db.j2). Topologies that
    # lack such a neighbor never create the peer-group: this includes IPv6-only topologies
    # and topologies whose VM naming has no ARISTA03T1 (e.g. the stride-8 t0-isolated-* d32u32
    # variants, both v6 and dual-stack). Configuring allowas-in on a non-existent peer-group
    # fails with "Specify remote-as or peer-group commands first", so only run it when the
    # IPv4 dynamic peer is actually present.
    has_ipv4_dynamic_peer = any(
        data.get('name') == 'ARISTA03T1' and ':' not in neigh
        for neigh, data in cfg_facts.get('BGP_NEIGHBOR', {}).items())
    if has_ipv4_dynamic_peer:
        duthost.shell(
            "vtysh "
            "-c 'configure terminal' "
            "-c 'router bgp {} vrf Vnet2' "
            "-c 'address-family ipv4 unicast' "
            "-c 'neighbor BGPSLBPassive allowas-in 1'".format(bgp_asn))


# fixtures
@pytest.fixture(scope="module")
def dut_facts(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    return duthost.facts


@pytest.fixture(scope="module")
def cfg_facts(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    return get_cfg_facts(duthost)


def restore_config_db(localhost, duthost):
    # In case something went wrong in previous reboot, wait until the DUT is accessible to ensure that
    # the `mv /etc/sonic/config_db.json.bak /etc/sonic/config_db.json` is executed on DUT.
    # If the DUT is still inaccessible after timeout, we may have already lose the DUT. Something sad happened.
    localhost.wait_for(host=g_vars["dut_ip"],
                       port=22,
                       state='started',
                       search_regex='OpenSSH_[\\w\\.]+ Debian',
                       timeout=180)   # Similiar approach to increase the chance that the next line get executed.
    duthost.shell("mv /etc/sonic/config_db.json.bak /etc/sonic/config_db.json")
    reboot(duthost, localhost)


@pytest.fixture(scope="module", autouse=True)
def setup_vnet(tbinfo, duthosts, rand_one_dut_hostname, ptfhost, localhost,
              skip_test_module_over_backend_topologies, ansible_root):        # noqa F811
    duthost = duthosts[rand_one_dut_hostname]

    # backup config_db.json
    duthost.shell("cp /etc/sonic/config_db.json /etc/sonic/config_db.json.bak")

    # Setup global variables
    global g_vars

    try:
        # Setup dut
        g_vars["dut_ip"] = duthost.host.options["inventory_manager"].get_host(
            duthost.hostname).vars["ansible_host"]
        # Don't care about 'pmon' and 'lldp' here
        duthost.critical_services = [
            "swss", "syncd", "database", "teamd", "bgp"]
        cfg_t0 = get_cfg_facts(duthost)  # generate cfg_facts for t0 topo

        bgp_neighbors = cfg_t0.get("BGP_NEIGHBOR", {})

        g_vars["vnet1"] = {"static": [], "dynamic": []}
        g_vars["vnet2"] = {"static": [], "dynamic": {"ARISTA03T1": "", "ARISTA04T1": ""}}
        peer_asn = list(bgp_neighbors.values())[0]["asn"]
        TEMPLATE_CONFIGS["vnet_dynamic_peer_add"]["BGP_PEER_RANGE"]["Vnet2|BGPSLBPassive"]["peer_asn"] = peer_asn
        TEMPLATE_CONFIGS["vnet_dynamic_peer_del"]["BGP_PEER_RANGE"]["Vnet2|BGPSLBPassive"]["peer_asn"] = peer_asn
        for neighbor_ip, attrs in bgp_neighbors.items():
            name = attrs.get("name", "")
            # Check if IPv6 (contains ':')
            is_ipv6 = ":" in neighbor_ip
            if name in ["ARISTA01T1", "ARISTA02T1"]:
                # Static neighbors for vnet1
                g_vars["vnet1"]["static"].append(neighbor_ip)
            elif name == "ARISTA03T1":
                if is_ipv6:
                    # Static neighbors for vnet2 (IPv6)
                    g_vars["vnet2"]["static"].append(neighbor_ip)
                else:
                    # Dynamic neighbors for vnet2 (IPv4)
                    g_vars["vnet2"]["dynamic"]["ARISTA03T1"] = neighbor_ip
                    peer_cfg_add = TEMPLATE_CONFIGS["vnet_dynamic_peer_add"]["BGP_PEER_RANGE"]["Vnet2|BGPSLBPassive"]
                    peer_cfg_del = TEMPLATE_CONFIGS["vnet_dynamic_peer_del"]["BGP_PEER_RANGE"]["Vnet2|BGPSLBPassive"]
                    peer_cfg_add["src_address"] = attrs['local_addr']
                    peer_cfg_del["src_address"] = attrs['local_addr']
                    peer_cfg_add["ip_range"].append(f"{attrs['local_addr']}/31")
                    peer_cfg_del["ip_range"].append(f"{attrs['local_addr']}/31")
            elif name == "ARISTA04T1":
                if is_ipv6:
                    # Static neighbors for vnet2 (IPv6)
                    g_vars["vnet2"]["static"].append(neighbor_ip)
                else:
                    # Dynamic neighbors for vnet2 (IPv4)
                    g_vars["vnet2"]["dynamic"]["ARISTA04T1"] = neighbor_ip
                    peer_cfg_add = TEMPLATE_CONFIGS["vnet_dynamic_peer_add"]["BGP_PEER_RANGE"]["Vnet2|BGPSLBPassive"]
                    peer_cfg_add["ip_range"].append(f"{attrs['local_addr']}/31")

        setup_vnet_cfg(duthost, localhost, cfg_t0)

        duthost.shell("sonic-clear arp")
        duthost.shell("sonic-clear nd")
        duthost.shell("sonic-clear fdb all")

        with open(ansible_root.joinpath("vars/topo_{}.yml".format(tbinfo['topo']['name'])), 'r') as fh:
            g_vars['topo_properties'] = yaml.safe_load(fh)

        g_vars['props'] = g_vars['topo_properties']['configuration_properties']['common']

    except Exception as e:
        # Ensure that config_db is restored.
        # If exception is raised in setup, the teardown code won't be executed. That's why we need to capture
        # exception and do cleanup here in setup part (code before 'yield').
        logger.error("Exception raised in setup: {}".format(repr(e)))
        logger.error(json.dumps(
            traceback.format_exception(*sys.exc_info()), indent=2))

        restore_config_db(localhost, duthost)

        # Setup failed. There is no point to continue running the cases.
        # If this line is hit, script execution will stop here
        pytest.fail("Vnet testing setup failed")

    # --------------------- Testing -----------------------
    yield

    # --------------------- Teardown -----------------------
    restore_config_db(localhost, duthost)


@pytest.fixture(scope="module")
def mg_facts(duthosts, rand_one_dut_hostname, tbinfo):
    duthost = duthosts[rand_one_dut_hostname]
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    return mg_facts


def validate_state_db_entry(duthost, peer, vnet, dynamic_peer):
    '''
    Validate the entry for a given peer in the state db.
    '''
    if dynamic_peer:
        peer_config_db_key = "BGP_PEER_RANGE" + "|" + vnet + "|" + peer
    else:
        peer_config_db_key = "BGP_NEIGHBOR" + "|" + vnet + "|" + peer
    peer_state_db_key = "BGP_PEER_CONFIGURED_TABLE" + "|" + vnet + "|" + peer
    expected_state = duthost.shell(
        'redis-cli -n 4 --json HGETALL "{}"'.format(str(peer_config_db_key)))['stdout']
    expected_state = json.loads(expected_state)
    if isinstance(expected_state, dict):
        expected_state = {k.rstrip('@'): v for k, v in expected_state.items()}
    peer_state = duthost.shell(
        'redis-cli -n 6 --json HGETALL "{}"'.format(str(peer_state_db_key)))['stdout']
    peer_state = json.loads(peer_state)
    assert peer_state == expected_state, \
        "Peer {} vnet {} state in state db is not {}. Found {}".format(peer, vnet, expected_state, peer_state)


def get_bgp_peer_uptime(duthost, static_peers, dynamic_peer=None):
    '''
    Get the uptime of the static and dynamic peers.
    '''
    static_peers_uptime = {}
    bgp_summary_string = duthost.shell("vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
    bgp_summary = json.loads(bgp_summary_string)
    for static_peer in static_peers:
        static_peers_uptime[static_peer] = bgp_summary['ipv4Unicast']['peers'][static_peer]['peerUptimeMsec']
    if dynamic_peer is not None:
        dynamic_peer_uptime = bgp_summary['ipv4Unicast']['peers'][dynamic_peer]['peerUptimeMsec']
        return static_peers_uptime, dynamic_peer_uptime
    else:
        return static_peers_uptime


def validate_dynamic_peer_established(bgp_summary, template):
    '''
    Validate that the dynamic peer is in the established state.
    '''
    dyn_peer1 = g_vars["vnet2"]["dynamic"]["ARISTA03T1"]
    dyn_peer2 = g_vars["vnet2"]["dynamic"]["ARISTA04T1"]
    if template == 'vnet_dynamic_peer_add':
        assert (
            dyn_peer1 in bgp_summary['ipv4Unicast']['peers']
            and bgp_summary['ipv4Unicast']['peers'][dyn_peer1]['state'] == 'Established'
        ), f"BGP peer {dyn_peer1} not in Established state or missing from summary"
        assert (
            dyn_peer2 in bgp_summary['ipv4Unicast']['peers']
            and bgp_summary['ipv4Unicast']['peers'][dyn_peer2]['state'] == 'Established'
        ), f"BGP peer {dyn_peer2} not in Established state or missing from summary"
    elif template == 'vnet_dynamic_peer_del':
        assert (
            dyn_peer1 in bgp_summary['ipv4Unicast']['peers']
            and bgp_summary['ipv4Unicast']['peers'][dyn_peer1]['state'] == 'Established'
        ), f"BGP peer {dyn_peer1} not in Established state or missing from summary"
        assert (
            dyn_peer2 not in bgp_summary['ipv4Unicast']['peers']
        ), f"BGP peer {dyn_peer2} should be absent from show bgp summary output"


def modify_dynamic_peer_cfg(duthost, template):
    '''
    modify dynamic peer configuration on DUT
    '''
    if template not in TEMPLATE_CONFIGS:
        raise ValueError(f"Unknown template name: {template}")

    config_dict = TEMPLATE_CONFIGS[template]
    config_json_str = json.dumps(config_dict, indent=4)

    temp_location = f"/tmp/{template}.json"

    # Copy rendered config to DUT and apply it
    duthost.copy(content=config_json_str, dest=temp_location)
    duthost.shell(f"sonic-cfggen -j {temp_location} --write-to-db")
    time.sleep(10)
    validate_state_db_entry(duthost, "BGPSLBPassive", "Vnet2", True)


def dynamic_range_add_delete(duthost, template):
    '''
    Validate the behavior when a different dynamic range is added/deleted.
    '''
    static_peers = g_vars["vnet2"]["static"]
    dynamic_peer = g_vars["vnet2"]["dynamic"]["ARISTA03T1"]
    static_peer_uptime_before, dynamic_peer_uptime_before = get_bgp_peer_uptime(
        duthost, static_peers, dynamic_peer)
    time.sleep(10)
    modify_dynamic_peer_cfg(duthost, template)
    if template == 'vnet_dynamic_peer_add':
        time.sleep(120)

    static_peer_uptime_after, dynamic_peer_uptime_after = get_bgp_peer_uptime(
        duthost, static_peers, dynamic_peer)

    for static_peer in static_peers:
        # The assertion delta (2 × 10 s) matches the minimum wall-clock time
        # that elapses between the two uptime snapshots: one time.sleep(10)
        # before this point plus the time.sleep(10) inside
        # modify_dynamic_peer_cfg.  If either peer restarts its uptime resets
        # to near zero, making uptime_after < uptime_before + delta.
        assert static_peer_uptime_after[static_peer] >= static_peer_uptime_before[static_peer] + 2*10*1000, \
            f"Static peer {static_peer} should not flap when a different dynamic range is added/deleted!"
    assert dynamic_peer_uptime_after >= dynamic_peer_uptime_before + 2*10*1000, \
        "Peer from other range should not flap when a different dynamic range is added/deleted!"

    bgp_summary_string = duthost.shell("vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
    bgp_summary = json.loads(bgp_summary_string)
    validate_dynamic_peer_established(bgp_summary, template)


BGP_VNET_PEER_WAIT_TIMEOUT = 300
BGP_VNET_PEER_WAIT_INTERVAL = 10


def _check_vnet_bgp_peers_established(duthost, cfg_facts, route_count):
    """
    Return True when every IPv4 BGP peer in every VNET VRF has received at
    least route_count prefixes (i.e. is Established and has learned routes).
    Used with wait_until() to absorb the transient period right after reboot
    while VRF-scoped BGP sessions come up.
    """
    try:
        for vnet in cfg_facts.get('VNET', {}):
            summary_str = duthost.shell(
                "vtysh -c 'show bgp vrf {} summary json'".format(vnet))['stdout']
            bgp_summary = json.loads(summary_str)
            for info, info_data in bgp_summary.items():
                for peer, attr in info_data.get('peers', {}).items():
                    if ((info == "ipv4Unicast" and attr.get('idType') == 'ipv6') or
                            (info == "ipv6Unicast" and attr.get('idType') == 'ipv4')):
                        continue
                    if int(attr.get('pfxRcd', 0)) < route_count:
                        return False
        return True
    except Exception:
        return False


def _check_vnet1_routes_installed(duthost):
    """
    Return True when at least one BGP route has been installed in the Linux
    kernel FIB for the Vnet1 VRF.  Used with wait_until() to gate traffic
    tests until the BGP → Zebra → kernel FIB pipeline has completed.
    """
    try:
        result = duthost.shell(
            "ip route show vrf Vnet1 proto bgp | wc -l",
            module_ignore_errors=True)
        return result['rc'] == 0 and int(result['stdout'].strip()) > 0
    except Exception:
        return False


def _get_vnet1_bgp_dst_ip(duthost):
    """
    Return a usable host IP derived from the first BGP prefix installed in
    the Vnet1 kernel FIB.  Called after wait_until(_check_vnet1_routes_installed)
    has confirmed that routes are present, so the returned IP is guaranteed
    to be reachable via the data plane.

    This avoids the need for a topology-hardcoded destination IP constant.
    """
    result = duthost.shell(
        "ip route show vrf Vnet1 proto bgp | grep -E '^[0-9]' | head -1 | awk '{print $1}'")
    prefix = result['stdout'].strip()
    if not prefix:
        raise RuntimeError("No usable BGP prefix found in Vnet1 kernel FIB")
    net = ipaddress.ip_network(prefix, strict=False)
    hosts = list(net.hosts())
    return str(hosts[0]) if hosts else str(net.network_address)


def _check_vnet2_dynamic_peer_established(duthost, dynamic_peer):
    """
    Return True when the given dynamic peer IP is present in Vnet2's BGP
    summary and is in the Established state.
    """
    try:
        summary_str = duthost.shell(
            "vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
        bgp_summary = json.loads(summary_str)
        peers = bgp_summary.get('ipv4Unicast', {}).get('peers', {})
        return (dynamic_peer in peers and
                peers[dynamic_peer].get('state') == 'Established')
    except Exception:
        return False


def _check_vnet2_all_dynamic_peers_established(duthost):
    """
    Return True when every dynamic peer IP configured in Vnet2 is present
    in the BGP summary and in the Established state.  Used with wait_until()
    in stress tests after re-adding the peer range to ensure all peers have
    fully reconnected before taking uptime snapshots or moving to the next
    iteration.
    """
    try:
        summary_str = duthost.shell(
            "vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
        bgp_summary = json.loads(summary_str)
        peers = bgp_summary.get('ipv4Unicast', {}).get('peers', {})
        for peer_ip in g_vars["vnet2"]["dynamic"].values():
            if not peer_ip:
                continue
            if peer_ip not in peers or peers[peer_ip].get('state') != 'Established':
                return False
        return True
    except Exception:
        return False


def get_ptf_port_index(interface_name, mg_facts):
    """
    Convert Ethernet interface name to PTF port index using the minigraph port map.
    """
    return mg_facts['minigraph_ptf_indices'][interface_name]


def get_expected_unexpected_ptf_ports(cfg_facts, vnet_expected, vnet_unexpected, mg_facts):
    """
    Return two lists of unique PTF port indices:
    - expected_ptf_ports: ports belonging to vnet_expected
    - unexpected_ptf_ports: ports belonging to vnet_unexpected
    """
    portchannel_interfaces = cfg_facts.get("PORTCHANNEL_INTERFACE", {})
    portchannel_members = cfg_facts.get("PORTCHANNEL_MEMBER", {})

    expected_portchannels = set()
    unexpected_portchannels = set()

    # Identify portchannels per vnet
    for pc, attrs in portchannel_interfaces.items():
        if "|" in pc:
            continue  # skip sub-entries with IPs
        vnet_name = attrs.get("vnet_name")
        if vnet_name == vnet_expected:
            expected_portchannels.add(pc)
        elif vnet_name == vnet_unexpected:
            unexpected_portchannels.add(pc)

    def collect_ptf_ports(portchannels):
        ptf_ports = set()
        for key in portchannel_members:
            try:
                pc, iface = key.split("|")
            except ValueError:
                # Malformed key (should be pc|member)
                continue
            if pc in portchannels:
                ptf_ports.add(get_ptf_port_index(iface, mg_facts))
        return sorted(ptf_ports)

    expected_ptf_ports = collect_ptf_ports(expected_portchannels)
    unexpected_ptf_ports = collect_ptf_ports(unexpected_portchannels)

    return expected_ptf_ports, unexpected_ptf_ports


def test_dynamic_peer_vnet(duthosts, rand_one_dut_hostname, cfg_facts):
    '''
    Tests for static and dynamic peers inside a vnet.
    '''
    try:
        duthost = duthosts[rand_one_dut_hostname]
        props = g_vars['props']
        route_count = props['podset_number'] * \
            props['tor_number'] * props['tor_subnet_number']

        # Dynamic (listen-range) peers are passive on the DUT and only come up
        # after ARISTA initiates the session (following its ConnectRetry), which
        # is later than the DUT-initiated static peers.  Wait for them to appear
        # and reach Established first, so the prefix-count wait and validation
        # below also cover the dynamic peers instead of skipping them while they
        # are still absent from the summary.
        assert wait_until(
            BGP_VNET_PEER_WAIT_TIMEOUT,
            BGP_VNET_PEER_WAIT_INTERVAL,
            0,
            _check_vnet2_all_dynamic_peers_established,
            duthost,
        ), "Timed out waiting for Vnet2 dynamic peers to reach Established"

        # After the post-reboot setup the VRF-scoped BGP sessions need extra
        # time to reach Established and learn routes.  Poll until all peers
        # across every VNET VRF report the expected prefix count before
        # running the assertions.
        assert wait_until(
            BGP_VNET_PEER_WAIT_TIMEOUT,
            BGP_VNET_PEER_WAIT_INTERVAL,
            0,
            _check_vnet_bgp_peers_established,
            duthost,
            cfg_facts,
            route_count,
        ), "Timed out waiting for VRF BGP peers to reach {} prefixes".format(
            route_count)

        # Validate static and dynamic peers are established and have correct route counts inside VNET.
        for vnet in cfg_facts['VNET']:
            bgp_summary_string = duthost.shell(
                "vtysh -c 'show bgp vrf {} summary json'".format(vnet))['stdout']
            bgp_summary = json.loads(bgp_summary_string)
            for info in bgp_summary:
                for peer, attr in list(bgp_summary[info]['peers'].items()):
                    prefix_count = attr['pfxRcd']
                    # skip ipv6 peers under 'ipv4Unicast' and compare only ipv4 peers under 'ipv4Unicast',
                    # and ipv4 peers under 'ipv6Unicast'
                    if ((info == "ipv4Unicast" and attr['idType'] == 'ipv6') or
                            (info == "ipv6Unicast" and attr['idType'] == 'ipv4')):
                        continue
                    else:
                        assert int(prefix_count) >= route_count, "%s should received %s route prefixes!" % (
                            peer, route_count)
                        if 'dynamicPeer' in attr:
                            validate_state_db_entry(duthost, peer, vnet, True)
                        else:
                            validate_state_db_entry(duthost, peer, vnet, False)

        # Verify changing ip_range for dynamic peers
        bgp_summary_string = duthost.shell("vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
        bgp_summary = json.loads(bgp_summary_string)
        validate_dynamic_peer_established(bgp_summary, 'vnet_dynamic_peer_add')
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_del')
        bgp_summary_string = duthost.shell("vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
        bgp_summary = json.loads(bgp_summary_string)
        validate_dynamic_peer_established(bgp_summary, 'vnet_dynamic_peer_del')

        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
    except Exception as e:
        logger.error("Exception raised in test_setup_vnet: {}".format(repr(e)))
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        pytest.fail("Vnet testing setup failed: {}".format(repr(e)))


def test_bgp_vnet_route_forwarding(ptfadapter, duthosts, rand_one_dut_hostname, cfg_facts, mg_facts):
    '''
    Verify that the traffic to the peer in Vnet1 is forwarded correctly.
    Send a UDP packet to with the destination as one of the routes learned via bgp in Vnet1
    and verify that it is received on the correct port in Vnet1.
    Also verify that the packet is not received on the other ports which belong to Vnet2.
    '''
    try:
        duthost = duthosts[rand_one_dut_hostname]

        # Wait for BGP routes to be installed in the Vnet1 kernel FIB before
        # sending traffic.  Checking the BGP RIB (pfxRcd) is not sufficient;
        # routes must have propagated through BGP → Zebra → FIB before the
        # data plane can forward packets.
        assert wait_until(
            BGP_VNET_PEER_WAIT_TIMEOUT,
            BGP_VNET_PEER_WAIT_INTERVAL,
            0,
            _check_vnet1_routes_installed,
            duthost,
        ), "Timed out waiting for Vnet1 BGP routes to be installed in kernel FIB"

        router_mac = duthost.facts["router_mac"]
        # Discover the destination IP from the live FIB so the test is not
        # tied to a topology-specific hardcoded address.
        dst_ip = _get_vnet1_bgp_dst_ip(duthost)
        expected_ports, unexpected_ports = get_expected_unexpected_ptf_ports(cfg_facts, "Vnet1", "Vnet2", mg_facts)
        assert expected_ports, \
            "No PTF ports found for Vnet1; check PORTCHANNEL_INTERFACE vnet_name in cfg_facts"
        assert unexpected_ports, \
            "No PTF ports found for Vnet2; check PORTCHANNEL_INTERFACE vnet_name in cfg_facts"
        send_port = expected_ports[0]
        src_mac = ptfadapter.dataplane.get_mac(0, send_port)

        inner_pkt = testutils.simple_udp_packet(
            eth_dst=router_mac,
            eth_src=src_mac,
            ip_dst=dst_ip,
            ip_src="20.20.20.1",
            udp_sport=1234,
            udp_dport=4321,
        )

        expected_pkt = Mask(inner_pkt)
        expected_pkt.set_do_not_care_scapy(Ether, "dst")
        expected_pkt.set_do_not_care_scapy(Ether, "src")
        expected_pkt.set_do_not_care_scapy(IP, "ttl")
        expected_pkt.set_do_not_care_scapy(IP, "chksum")

        logger.info(f"Sending UDP packet on port {send_port}")
        testutils.send(ptfadapter, send_port, inner_pkt)

        logger.info(f"Expecting UDP packet on one of {expected_ports}")
        testutils.verify_packet_any_port(ptfadapter, expected_pkt, expected_ports)

        logger.info(f"Verifying packet is not received on ports {unexpected_ports}")
        testutils.verify_no_packet_any(ptfadapter, expected_pkt, unexpected_ports)
    except Exception as e:
        logger.error("Exception raised in test_bgp_vnet_route_forwarding: {}".format(repr(e)))
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        pytest.fail("Packet test for per vnet BGP failed: {}".format(repr(e)))


def test_add_delete_ip_range(duthosts, rand_one_dut_hostname):
    '''
    Verify adding and deleting of a new dynamic ip range.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    try:
        # Prepare initial config
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_del')

        # Verify adding a new dynamic range.  Wait for the dynamic peer to be
        # Established before measuring uptime / checking prefix counts so that
        # a slow post-reboot convergence does not cause a spurious KeyError.
        dynamic_peer = g_vars["vnet2"]["dynamic"]["ARISTA03T1"]
        assert wait_until(
            BGP_VNET_PEER_WAIT_TIMEOUT,
            BGP_VNET_PEER_WAIT_INTERVAL,
            0,
            _check_vnet2_dynamic_peer_established,
            duthost,
            dynamic_peer,
        ), "Timed out waiting for Vnet2 dynamic peer {} to establish".format(dynamic_peer)
        dynamic_range_add_delete(duthost, 'vnet_dynamic_peer_add')

        # Verify deleting a dynamic range
        dynamic_range_add_delete(duthost, 'vnet_dynamic_peer_del')

        # Restore the config
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
    except Exception as e:
        logger.error("Exception raised in test_add_delete_ip_range: {}".format(repr(e)))
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        pytest.fail("Adding/deleting IP range for dynamic peers failed: {}".format(repr(e)))


def test_dynamic_peer_group_delete(duthosts, rand_one_dut_hostname):
    '''
    Validate the behavior when a dynamic peer group is deleted.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    try:
        static_peers = g_vars["vnet2"]["static"]
        static_peer_uptime_before = get_bgp_peer_uptime(duthost, static_peers)
        redis_cmd = 'redis-cli -n 4 DEL "BGP_PEER_RANGE|Vnet2|BGPSLBPassive"'
        duthost.shell(redis_cmd)
        time.sleep(10)

        static_peer_uptime_after = get_bgp_peer_uptime(duthost, static_peers)
        for static_peer in static_peers:
            assert static_peer_uptime_after[static_peer] >= static_peer_uptime_before[static_peer] + 10000, \
                f"Static peer {static_peer} should not flap when a dynamic peer group is deleted!"

        bgp_summary_string = duthost.shell("vtysh -c 'show bgp vrf Vnet2 summary json'")['stdout']
        bgp_summary = json.loads(bgp_summary_string)
        total_peers = bgp_summary['ipv4Unicast']['dynamicPeers']
        assert int(total_peers) == 0, "There should be no dynamic peer. Found {}".format(total_peers)

        validate_state_db_entry(duthost, "BGPSLBPassive", "Vnet2", True)
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
    except Exception as e:
        logger.error("Exception raised in test_dynamic_peer_group_delete: {}".format(repr(e)))
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        pytest.fail("Dynamic peer group deletion test failed: {}".format(repr(e)))


def test_dynamic_peer_modify_stress(duthosts, rand_one_dut_hostname):
    '''
    Stress test for modifying dynamic peer configuration.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    try:
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        time.sleep(120)
        static_peers = g_vars["vnet2"]["static"]
        dynamic_peer = g_vars["vnet2"]["dynamic"]["ARISTA03T1"]
        static_peer_uptime_before, dynamic_peer_uptime_before = get_bgp_peer_uptime(
            duthost, static_peers, dynamic_peer)
        for i in range(20):
            modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_del')
            modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')

        # After rapid del/add cycling the dynamic peer may not yet be
        # Established.  Wait before snapshotting uptime to avoid a KeyError
        # from get_bgp_peer_uptime if the peer is absent from the summary.
        assert wait_until(
            BGP_VNET_PEER_WAIT_TIMEOUT,
            BGP_VNET_PEER_WAIT_INTERVAL,
            0,
            _check_vnet2_all_dynamic_peers_established,
            duthost,
        ), "Timed out waiting for Vnet2 dynamic peers to re-establish after stress loop"

        static_peer_uptime_after, dynamic_peer_uptime_after = get_bgp_peer_uptime(
            duthost, static_peers, dynamic_peer)

        for static_peer in static_peers:
            assert static_peer_uptime_after[static_peer] >= static_peer_uptime_before[static_peer] + 20*20*1000, \
                f"Static peer {static_peer} should not flap when a dynamic peer is modified!"
        assert dynamic_peer_uptime_after >= dynamic_peer_uptime_before, \
            f"Dynamic peer {dynamic_peer} should not flap when a dynamic peer is modified!"
        # restore the config
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
    except Exception as e:
        logger.error("Exception raised in test_dynamic_peer_modify_stress: {}".format(repr(e)))
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        pytest.fail("Stress test for dynamic peer group modification failed: {}".format(repr(e)))


def test_dynamic_peer_delete_stress(duthosts, rand_one_dut_hostname):
    '''
    Stress test for deleting dynamic peer configuration.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    try:
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        time.sleep(120)
        static_peers = g_vars["vnet2"]["static"]
        static_peer_uptime_before = get_bgp_peer_uptime(duthost, static_peers)
        for i in range(20):
            redis_cmd = 'redis-cli -n 4 DEL "BGP_PEER_RANGE|Vnet2|BGPSLBPassive"'
            duthost.shell(redis_cmd)
            time.sleep(10)
            modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
            # After re-adding the peer range give FRR time to re-establish all
            # dynamic peers before the next del/add iteration.  A fixed 10 s
            # sleep (inside modify_dynamic_peer_cfg) is not enough; use
            # wait_until to poll until both peers are back in Established state.
            assert wait_until(
                BGP_VNET_PEER_WAIT_TIMEOUT,
                BGP_VNET_PEER_WAIT_INTERVAL,
                0,
                _check_vnet2_all_dynamic_peers_established,
                duthost,
            ), "Timed out waiting for Vnet2 dynamic peers to re-establish (iteration {})".format(i)

        static_peer_uptime_after = get_bgp_peer_uptime(duthost, static_peers)
        for static_peer in static_peers:
            assert static_peer_uptime_after[static_peer] >= static_peer_uptime_before[static_peer] + 20*20*1000, \
                f"Static peer {static_peer} should not flap when a dynamic peer is deleted!"
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
    except Exception as e:
        logger.error("Exception raised in test_dynamic_peer_delete_stress: {}".format(repr(e)))
        modify_dynamic_peer_cfg(duthost, 'vnet_dynamic_peer_add')
        pytest.fail("Stress test for dynamic peer group deletion failed: {}".format(repr(e)))
