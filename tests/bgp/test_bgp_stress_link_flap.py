import asyncio
import logging
import pytest
import time
import json
import ipaddress
from jinja2 import Template
from tests.common.platform.device_utils import fanout_switch_port_lookup
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.bgp import get_asic_config_facts, map_bgp_neighbor_to_interfaces
from tests.common.utilities import wait_until, wait_tcp_connection, get_image_type, get_upstream_neigh_type
from tests.common.config_reload import config_reload
from bgp_helpers import BGPMON_TEMPLATE_FILE, BGP_MONITOR_NAME
from bgp_helpers import BGPSENTINEL_CONFIG_FILE
from bgp_helpers import BGP_MONITOR_PORT

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('t0', 't1', "m0", "mx", 'm1', 'lt2', 'ft2', 'c0', 'lma', 'uma')
]

stop_tasks = False
SLEEP_DURATION = 0.005
TEST_RUN_DURATION = 300
MEMORY_EXHAUST_THRESHOLD = 300
dut_flap_count = 0
fanout_flap_count = 0
neighbor_flap_count = 0

LOOP_TIMES_LEVEL_MAP = {
    'debug': 60,
    'basic': 3600,
    'confident': 21600,
    'thorough': 432000
}

BGP_SENTINEL_TMPL = '''{
    "BGP_SENTINELS": {
        "BGPSentinel": {
            "ip_range": {{ v4_listen_range }},
            "name": "BGPSentinel",
            "src_address": "{{ v4_src_address }}"
        },
        "BGPSentinelV6": {
            "ip_range": {{ v6_listen_range }},
            "name": "BGPSentinelV6",
            "src_address": "{{ v6_src_address }}"
        }
    }
}'''

CONFIG_DB_BACKUP_PATH = "/tmp/config_db_backup.json"
CONFIG_DB_PATH = "/etc/sonic/config_db.json"


@pytest.fixture(scope="module")
def backup_and_restore_config_db(duthosts, enum_frontend_dut_hostname):
    """
    Module-level fixture to backup config_db.json before tests and restore it after tests.
    Explicitly requested by tests that modify config (sentinel/monitor variants).
    """
    duthost = duthosts[enum_frontend_dut_hostname]

    # Save current running config and backup config_db.json before tests.
    logger.info("Saving running config on {} before test".format(duthost.hostname))
    duthost.command("sudo config save -y")
    logger.info("Backing up {} to {} on {}".format(CONFIG_DB_PATH, CONFIG_DB_BACKUP_PATH, duthost.hostname))
    duthost.command("sudo cp {} {}".format(CONFIG_DB_PATH, CONFIG_DB_BACKUP_PATH))

    yield

    # Restore config_db.json and reload after tests
    logger.info("Restoring {} from {} on {}".format(CONFIG_DB_PATH, CONFIG_DB_BACKUP_PATH, duthost.hostname))
    duthost.command("sudo mv {} {}".format(CONFIG_DB_BACKUP_PATH, CONFIG_DB_PATH))
    logger.info("Performing config reload on {}".format(duthost.hostname))
    config_reload(duthost, config_source='config_db', safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)


def get_dut_listen_range(tbinfo):
    """Get the DUT listen range for BGP configuration.

    This function finds the backplane interface subnet for BGP Sentinel/Monitor configuration.
    It looks for any neighbor VM that has a backplane interface (bp_interface) defined.

    On T1 topology: T2 neighbors
    On T0 topology: T1 neighbors

    Args:
        tbinfo: testbed info containing topology configuration

    Returns:
        tuple: (ipv4_subnet, ipv6_subnet, spine_bp_addr)
            - ipv4_subnet: IPv4 backplane subnet (e.g., "10.10.246.0/24")
            - ipv6_subnet: IPv6 backplane subnet (e.g., "fc0a::/64")
            - spine_bp_addr: dict of {device_name: {'ipv4': ip, 'ipv6': ip}}
    """
    ipv4_subnet, ipv6_subnet = None, None
    spine_bp_addr = {}
    topo_name = tbinfo['topo']['name']
    upstream_nbr_type = get_upstream_neigh_type(tbinfo, is_upper=True)
    logger.info("get_dut_listen_range: topo_name={}, upstream_nbr_type={}".format(topo_name, upstream_nbr_type))

    for k, v in tbinfo['topo']['properties']['configuration'].items():
        # Check if this device has backplane interface - this is the key indicator
        if 'bp_interface' not in v:
            continue

        # For T1 topology (upstream=T2): T2 neighbors have 'spine' in properties
        # For T0 topology (upstream=T1): T1 neighbors just have bp_interface, no special property
        # So we check: either has 'spine' property, OR is an upstream neighbor type (T1/T2 in VM name)
        is_upstream_neighbor = False

        # Check by property (works for T1 topology where T2 neighbors have 'spine')
        if 'spine' in v.get('properties', []):
            is_upstream_neighbor = True
            logger.debug("Found upstream neighbor {} by 'spine' property".format(k))
        # Check by VM name pattern (works for T0 topology where T1 neighbors are named ARISTAxxT1)
        elif upstream_nbr_type and upstream_nbr_type in k.upper():
            is_upstream_neighbor = True
            logger.debug("Found upstream neighbor {} by name pattern (contains {})".format(k, upstream_nbr_type))

        if is_upstream_neighbor:
            try:
                ipv4_addr = ipaddress.ip_interface(v['bp_interface']['ipv4'].encode().decode())
                ipv6_addr = ipaddress.ip_interface(v['bp_interface']['ipv6'].encode().decode())
                ipv4_subnet = str(ipv4_addr.network)
                ipv6_subnet = str(ipv6_addr.network)
                spine_bp_addr[k] = {'ipv4': str(ipv4_addr.ip), 'ipv6': str(ipv6_addr.ip)}
                logger.info("Found backplane for {}: IPv4={}, IPv6={}".format(k, ipv4_subnet, ipv6_subnet))
            except (KeyError, AttributeError) as e:
                logger.warning("Failed to parse backplane interface for {}: {}".format(k, e))
                continue

    logger.info("get_dut_listen_range result: ipv4_subnet={}, ipv6_subnet={}, spine_bp_addr={}".format(
        ipv4_subnet, ipv6_subnet, spine_bp_addr))
    return ipv4_subnet, ipv6_subnet, spine_bp_addr


def get_bgp_monitor_backplane(tbinfo):
    """Return PTF monitor addresses and reachable neighbor next hops.

    Ordinary topologies keep the historical shared backplane addresses.  A
    converged cSONiC topology instead gives every logical peer an isolated
    point-to-point backplane; the shared addresses and the original per-VM
    ``bp_interface`` next hops are not reachable from those VRFs.  Select one
    logical peer and use both ends of its converged backplane link.
    """
    properties = tbinfo['topo']['properties']
    common = properties['configuration_properties']['common']
    ptf_bp_v4 = common.get('nhipv4', '')
    ptf_bp_v6 = common.get('nhipv6', '').lower()
    _, _, spine_bp_addr = get_dut_listen_range(tbinfo)

    convergence_data = properties.get('convergence_data', {})
    if not (properties.get('topo_is_multi_vrf')
            and convergence_data.get('vrf_name_mapping')):
        return ptf_bp_v4, ptf_bp_v6, spine_bp_addr, False

    ptf_backplanes = convergence_data.get('ptf_backplane_addrs', {})
    if not ptf_backplanes:
        return ptf_bp_v4, ptf_bp_v6, spine_bp_addr, False

    upstream_peers = sorted(set(spine_bp_addr) & set(ptf_backplanes))
    pytest_assert(
        upstream_peers,
        "No converged upstream backplane available for BGP Monitor",
    )
    logical_peer = upstream_peers[0]
    selected = ptf_backplanes[logical_peer]

    def _link_endpoints(prefix):
        interface = ipaddress.ip_interface(prefix)
        peers = [address for address in interface.network.hosts()
                 if address != interface.ip]
        if len(peers) != 1:
            raise ValueError("Expected a point-to-point backplane, got {}".format(prefix))
        return str(interface.ip), str(peers[0])

    ptf_bp_v4, neighbor_bp_v4 = _link_endpoints(selected['ipv4'])
    ptf_bp_v6, neighbor_bp_v6 = _link_endpoints(selected['ipv6'])
    spine_bp_addr = {
        logical_peer: {'ipv4': neighbor_bp_v4, 'ipv6': neighbor_bp_v6}
    }
    logger.info(
        "Using converged BGP Monitor backplane for %s: PTF %s/%s via %s/%s",
        logical_peer, ptf_bp_v4, ptf_bp_v6, neighbor_bp_v4, neighbor_bp_v6)
    return ptf_bp_v4, ptf_bp_v6, spine_bp_addr, True


def add_route_to_dut_lo(ptfhost, spine_bp_addr, lo_ipv4_addr, lo_ipv6_addr,
                        ptf_bp_v4=None, ptf_bp_v6=None,
                        use_converged_backplane=False):
    """Add routes on PTF to reach DUT loopbacks via a backplane peer.

    For a converged backplane, bind each reachability probe to the address
    ExaBGP will use. Binding to the parent ``backplane`` device forces untagged
    traffic and bypasses the VLAN subinterface selected by a converged next
    hop. Preserve the historical commands for ordinary topologies.
    """
    logger.info("Adding routes on PTF to reach DUT loopback addresses")
    ipv4_nh, ipv6_nh = None, None
    for spine_name, v in spine_bp_addr.items():
        # Add ptf route to dut lo address (IPv4)
        if ipv4_nh is None:
            if use_converged_backplane:
                route_cmd = "ip route replace {} via {} src {}".format(
                    lo_ipv4_addr, v['ipv4'], ptf_bp_v4)
                probe_cmd = "ping {} -c 3 -I {}".format(lo_ipv4_addr, ptf_bp_v4)
            else:
                route_cmd = "ip route add {} via {}".format(lo_ipv4_addr, v['ipv4'])
                probe_cmd = "ping {} -c 3 -I backplane".format(lo_ipv4_addr)
            ptfhost.shell(route_cmd, module_ignore_errors=True)
            time.sleep(5)
            if use_converged_backplane:
                ipv4_reachable = wait_until(
                    60, 5, 0,
                    lambda: ptfhost.shell(probe_cmd, module_ignore_errors=True)['rc'] == 0)
            else:
                ipv4_reachable = ptfhost.shell(probe_cmd, module_ignore_errors=True)['rc'] == 0
            if not ipv4_reachable:
                ptfhost.shell("ip route del {} via {}".format(lo_ipv4_addr, v['ipv4']), module_ignore_errors=True)
            else:
                ipv4_nh = v['ipv4']
                logger.info("Added route to DUT loopback IPv4 {} via {}".format(lo_ipv4_addr, ipv4_nh))

        # Add ptf route to dut lo address (IPv6)
        if ipv6_nh is None:
            if use_converged_backplane:
                route_cmd = "ip -6 route replace {} via {} src {}".format(
                    lo_ipv6_addr, v['ipv6'], ptf_bp_v6)
                probe_cmd = "ping {} -c 3 -I {}".format(lo_ipv6_addr, ptf_bp_v6)
            else:
                route_cmd = "ip route add {} via {}".format(lo_ipv6_addr, v['ipv6'])
                probe_cmd = "ping {} -c 3 -I backplane".format(lo_ipv6_addr)
            ptfhost.shell(route_cmd, module_ignore_errors=True)
            time.sleep(5)
            if use_converged_backplane:
                ipv6_reachable = wait_until(
                    60, 5, 0,
                    lambda: ptfhost.shell(probe_cmd, module_ignore_errors=True)['rc'] == 0)
            else:
                ipv6_reachable = ptfhost.shell(probe_cmd, module_ignore_errors=True)['rc'] == 0
            if not ipv6_reachable:
                ptfhost.shell("ip -6 route del {} via {}".format(lo_ipv6_addr, v['ipv6']), module_ignore_errors=True)
            else:
                ipv6_nh = v['ipv6']
                logger.info("Added route to DUT loopback IPv6 {} via {}".format(lo_ipv6_addr, ipv6_nh))

    return ipv4_nh, ipv6_nh


def is_bgp_monitor_session_established(duthost, monitor_ips, require_all=False):
    """Check requested BGP Monitor readiness without changing legacy semantics."""
    bgp_summary = duthost.shell('vtysh -c "show bgp summary json"', module_ignore_errors=True)['stdout']
    if not bgp_summary:
        return False

    bgp_data = json.loads(bgp_summary)
    established = set()
    peer_states = {}

    for af in ['ipv4Unicast', 'ipv6Unicast']:
        peers = bgp_data.get(af, {}).get('peers', {})
        for ip in monitor_ips:
            if ip in peers:
                state = peers[ip].get('state', '')
                peer_states[ip] = state
                if state.lower() == 'established':
                    established.add(ip)

    if require_all:
        missing = sorted(set(monitor_ips) - established)
        if missing:
            logger.info("BGP Monitor sessions not established: %s; observed states: %s", missing, peer_states)
            return False
        logger.info("All BGP Monitor sessions established: %s", sorted(established))
        return True

    if established:
        logger.info("A BGP Monitor session is established: %s", sorted(established))
        return True
    logger.info("No BGP Monitor session is established; observed states: %s", peer_states)
    return False


def configure_bgp_monitor_v6_passive(duthost, dut_asn, monitor_ip, enable=True):
    """Let the IPv6 ExaBGP monitor initiate on non-internal images.

    Non-internal images do not preconfigure BGP Monitor peers as passive. This
    matches the established IPv6 BGP Monitor test behavior and avoids relying
    on two simultaneous active opens. Return whether runtime state changed so
    the caller can undo only changes made by this test.
    """
    if get_image_type(duthost) == "internal":
        return False

    action = "" if enable else "no "
    duthost.run_vtysh(
        "-c 'configure terminal' -c 'router bgp {}' -c '{}neighbor {} passive'".format(
            dut_asn, action, monitor_ip),
        asic_index='all',
    )
    return True


def setup_bgp_sentinel(duthost, ipv4_subnet, ipv6_subnet, lo_ipv4_addr, lo_ipv6_addr, ptf_bp_v4, ptf_bp_v6):
    """Configure BGP Sentinel on DUT

    Args:
        duthost: DUT host object
        ipv4_subnet: IPv4 subnet for listen range (e.g., "10.10.246.0/24")
        ipv6_subnet: IPv6 subnet for listen range (e.g., "fc0a::/64")
        lo_ipv4_addr: DUT loopback IPv4 address (source address)
        lo_ipv6_addr: DUT loopback IPv6 address (source address)
        ptf_bp_v4: PTF backplane IPv4 address (to be included in listen range)
        ptf_bp_v6: PTF backplane IPv6 address (to be included in listen range)
    """
    logger.info("Applying BGPSentinel configuration (IPv4 + IPv6)")
    # Follow the same behavior with test_bgp_sentinel.py.
    sentinel_args = {
        'v4_listen_range': json.dumps([ipv4_subnet, ptf_bp_v4 + '/32']),
        'v6_listen_range': json.dumps([ipv6_subnet, ptf_bp_v6 + '/128']),
        'v4_src_address': lo_ipv4_addr,
        'v6_src_address': lo_ipv6_addr
    }
    sentinel_template = Template(BGP_SENTINEL_TMPL)
    sentinel_config = sentinel_template.render(**sentinel_args)
    duthost.copy(content=sentinel_config, dest=BGPSENTINEL_CONFIG_FILE)
    duthost.shell("sonic-cfggen -j {} -w".format(BGPSENTINEL_CONFIG_FILE))
    time.sleep(5)
    logger.info("BGPSentinel configuration applied")


def setup_bgp_monitor(duthost, ptfhost, ptf_bp_v4, ptf_bp_v6, lo_ipv4_addr, lo_ipv6_addr, dut_asn,
                      enable_v4=True, enable_v6=True):
    """Configure BGP Monitor on DUT and start ExaBGP on PTF"""
    bgpmon_template = Template(open(BGPMON_TEMPLATE_FILE).read())
    monitor_ips = []

    if enable_v4:
        logger.info("Applying BGPMonV4 configuration")
        bgpmon_v4_args = {
            'db_table_name': 'BGP_MONITORS',
            'peer_addr': ptf_bp_v4,
            'asn': dut_asn,
            'local_addr': lo_ipv4_addr,
            'peer_name': BGP_MONITOR_NAME + '_V4'
        }
        bgpmon_v4_config = bgpmon_template.render(**bgpmon_v4_args)
        bgpmon_v4_file = '/tmp/bgpmon_v4.json'
        duthost.copy(content=bgpmon_v4_config, dest=bgpmon_v4_file)
        duthost.shell("sonic-cfggen -j {} -w".format(bgpmon_v4_file))
        monitor_ips.append(ptf_bp_v4)
        time.sleep(5)
        logger.info("BGPMonV4 configuration applied")

    if enable_v6:
        logger.info("Applying BGPMonV6 configuration")
        bgpmon_v6_args = {
            'db_table_name': 'BGP_MONITORS',
            'peer_addr': ptf_bp_v6,
            'asn': dut_asn,
            'local_addr': lo_ipv6_addr,
            'peer_name': BGP_MONITOR_NAME + '_V6'
        }
        bgpmon_v6_config = bgpmon_template.render(**bgpmon_v6_args)
        bgpmon_v6_file = '/tmp/bgpmon_v6.json'
        duthost.copy(content=bgpmon_v6_config, dest=bgpmon_v6_file)
        duthost.shell("sonic-cfggen -j {} -w".format(bgpmon_v6_file))
        monitor_ips.append(ptf_bp_v6)
        time.sleep(5)
        logger.info("BGPMonV6 configuration applied")

    return monitor_ips


def start_exabgp_monitors(ptfhost, ptf_bp_v4, ptf_bp_v6, lo_ipv4_addr, lo_ipv6_addr, dut_asn,
                          enable_v4=True, enable_v6=True):
    """Start ExaBGP processes on PTF for BGP Monitor sessions"""
    logger.info("Starting ExaBGP peers for BGP Monitor on PTF")

    if enable_v4:
        ptfhost.exabgp(name=BGP_MONITOR_NAME + '_V4',
                       state="started",
                       local_ip=ptf_bp_v4,
                       router_id=ptf_bp_v4,
                       peer_ip=lo_ipv4_addr,
                       local_asn=dut_asn,
                       peer_asn=dut_asn,
                       port=BGP_MONITOR_PORT)
        if not wait_tcp_connection(ptfhost, ptfhost.mgmt_ip, BGP_MONITOR_PORT, timeout_s=60):
            raise RuntimeError("Failed to start BGP Monitor V4 on port {}".format(BGP_MONITOR_PORT))
        logger.info("ExaBGP V4 process started on port {}".format(BGP_MONITOR_PORT))

    if enable_v6:
        ptfhost.exabgp(name=BGP_MONITOR_NAME + '_V6',
                       state="started",
                       local_ip=ptf_bp_v6,
                       router_id=ptf_bp_v4,  # Use IPv4 as router-id
                       peer_ip=lo_ipv6_addr,
                       local_asn=dut_asn,
                       peer_asn=dut_asn,
                       port=BGP_MONITOR_PORT + 1)
        if not wait_tcp_connection(ptfhost, ptfhost.mgmt_ip, BGP_MONITOR_PORT + 1, timeout_s=60):
            raise RuntimeError("Failed to start BGP Monitor V6 on port {}".format(BGP_MONITOR_PORT + 1))
        logger.info("ExaBGP V6 process started on port {}".format(BGP_MONITOR_PORT + 1))


def cleanup_bgp_sentinel(duthost):
    """Clean up BGP Sentinel configuration on DUT"""
    logger.info("Cleaning up BGP Sentinel configuration")

    # Remove BGP Sentinel entries from CONFIG_DB
    duthost.run_sonic_db_cli_cmd("CONFIG_DB del 'BGP_SENTINELS|BGPSentinel'", asic_index='all', authenticate=True)
    duthost.run_sonic_db_cli_cmd("CONFIG_DB del 'BGP_SENTINELS|BGPSentinelV6'", asic_index='all', authenticate=True)

    # Remove config file
    duthost.file(path=BGPSENTINEL_CONFIG_FILE, state='absent')

    time.sleep(3)
    logger.info("BGP Sentinel cleanup completed")


def cleanup_bgp_monitor(duthost, ptfhost, bgp_monitor_ips=None, bgp_monitor_routes=None, dut_lo_addr=None):
    """Clean up BGP Monitor configuration on DUT and PTF

    Args:
        duthost: DUT host object
        ptfhost: PTF host object
        bgp_monitor_ips: List of monitor IP addresses to remove from CONFIG_DB
        bgp_monitor_routes: Dict with 'ipv4_nh' and 'ipv6_nh' for PTF route cleanup
        dut_lo_addr: Tuple of (lo_ipv4, lo_ipv6) DUT loopback addresses
    """
    logger.info("Cleaning up BGP Monitor configuration")

    # Stop ExaBGP processes on PTF
    ptfhost.exabgp(name=BGP_MONITOR_NAME + '_V4', state="absent")
    ptfhost.exabgp(name=BGP_MONITOR_NAME + '_V6', state="absent")

    # Remove BGP Monitor config files from DUT
    for f in ['/tmp/bgpmon_v4.json', '/tmp/bgpmon_v6.json']:
        duthost.file(path=f, state='absent')

    # Remove BGP Monitor entries from CONFIG_DB
    if bgp_monitor_ips:
        for monitor_ip in bgp_monitor_ips:
            duthost.run_sonic_db_cli_cmd("CONFIG_DB del 'BGP_MONITORS|{}'".format(monitor_ip),
                                         asic_index='all', authenticate=True)

    # Remove PTF routes to DUT loopback
    if bgp_monitor_routes and dut_lo_addr:
        lo_ipv4, lo_ipv6 = dut_lo_addr
        ipv4_nh = bgp_monitor_routes.get('ipv4_nh')
        ipv6_nh = bgp_monitor_routes.get('ipv6_nh')
        if ipv4_nh and lo_ipv4:
            ptfhost.shell("ip route del {} via {}".format(lo_ipv4, ipv4_nh), module_ignore_errors=True)
        if ipv6_nh and lo_ipv6:
            ptfhost.shell("ip route del {} via {}".format(lo_ipv6, ipv6_nh), module_ignore_errors=True)

    time.sleep(3)
    logger.info("BGP Monitor cleanup completed")


def _external_eth_nbrs(dev_nbrs, nbrhosts):
    """Return DEVICE_NEIGHBOR entries for external testbed neighbors only."""
    return {
        ifname: nbr_info for ifname, nbr_info in dev_nbrs.items()
        if nbr_info.get('name') in nbrhosts
    }


@pytest.fixture(scope='module')
def setup(duthosts, enum_frontend_dut_hostname, enum_rand_one_frontend_asic_index,
          nbrhosts, fanouthosts):
    duthost = duthosts[enum_frontend_dut_hostname]
    asic_index = enum_rand_one_frontend_asic_index
    asichost = duthost.asic_instance(asic_index)

    config_facts = get_asic_config_facts(duthost, asic_index)
    all_bgp_neighbors = config_facts.get('BGP_NEIGHBOR', {})
    if duthost.get_frr_mgmt_framework_config():
        all_bgp_neighbors = all_bgp_neighbors.get('default', {})
    bgp_neighbors = {
        ip: details for ip, details in all_bgp_neighbors.items()
        if details.get('name') in nbrhosts
    }
    if not bgp_neighbors:
        pytest.skip(
            "No external BGP neighbors on ASIC {} of DUT {}".format(asic_index, duthost.hostname)
        )

    dev_nbrs = config_facts.get('DEVICE_NEIGHBOR', {})
    eth_nbrs = _external_eth_nbrs(dev_nbrs, nbrhosts)
    if not eth_nbrs:
        pytest.skip(
            "No external neighbor interfaces on ASIC {} of DUT {}".format(asic_index, duthost.hostname)
        )

    logger.debug("setup config_facts {}".format(config_facts))
    logger.debug("setup nbrhosts {}".format(nbrhosts))
    logger.debug("setup bgp_neighbors {}".format(bgp_neighbors))
    logger.debug("setup eth_nbrs {}".format(eth_nbrs))

    interface_list = list(eth_nbrs.keys())
    logger.debug('interface_list: {}'.format(interface_list))

    neigh_ips = list(bgp_neighbors.keys())
    # verify sessions are established on the selected ASIC
    pytest_assert(wait_until(30, 5, 0, asichost.check_bgp_session_state, neigh_ips),
                  "Not all BGP sessions are established on DUT ASIC {}".format(asic_index))

    for ip, details in bgp_neighbors.items():
        interfaces = map_bgp_neighbor_to_interfaces(details['name'], dev_nbrs)
        if interfaces:
            details['interface'] = interfaces

    setup_info = {
        'neighhosts': bgp_neighbors,
        "eth_nbrs": eth_nbrs,
        "asic_index": asic_index,
    }

    logger.debug('Setup_info: {}'.format(setup_info))

    yield setup_info

    # verify sessions are established after test on the selected ASIC
    if not asichost.check_bgp_session_state(neigh_ips):
        for port in interface_list:
            logger.info("no shutdown dut interface {} port {}".format(duthost, port))
            duthost.no_shutdown_interface(port)

            fanout, fanout_port = fanout_switch_port_lookup(fanouthosts, duthost.hostname, port)
            if fanout and fanout_port:
                logger.info("no shutdown fanout interface, fanout {} port {}".format(fanout, fanout_port))
                fanout.no_shutdown(fanout_port)

            neighbor = eth_nbrs[port]["name"]
            neighbor_port = eth_nbrs[port]["port"]
            neighbor_host = nbrhosts.get(neighbor, {}).get('host', None)
            if neighbor_host:
                neighbor_host.no_shutdown(neighbor_port)
                logger.info("no shutdown neighbor interface, neighbor {} port {}".format(neighbor, neighbor_port))
            else:
                logger.debug("neighbor host not found for {} port {}".format(neighbor, neighbor_port))

            time.sleep(1)

    pytest_assert(wait_until(600, 10, 0, asichost.check_bgp_session_state, neigh_ips),
                  "Not all BGP sessions are established on DUT ASIC {}".format(asic_index))


async def flap_dut_interface(duthost, port, sleep_duration, test_run_duration):
    logger.info("flap dut {} interface {} delay time {} timeout {}".format(
        duthost, port, sleep_duration, test_run_duration))
    global dut_flap_count

    start_time = time.time()  # Record the start time
    while not stop_tasks and time.time() - start_time < test_run_duration:
        duthost.shutdown_interface(port)
        await asyncio.sleep(sleep_duration)
        duthost.no_shutdown_interface(port)
        await asyncio.sleep(sleep_duration)
        dut_flap_count += 1
        if stop_tasks:
            logger.info("Stop flap task, breaking dut flap dut {} interface {} flap count  {}".format(
                duthost, port, dut_flap_count))
            break


async def flap_fanout_interface_all(interface_list, fanouthosts, duthost, sleep_duration, test_run_duration):
    global fanout_flap_count
    fanout_interfaces = {}

    for port in interface_list:
        fanout, fanout_port = fanout_switch_port_lookup(fanouthosts, duthost.hostname, port)
        if fanout and fanout_port:
            if fanout not in fanout_interfaces:
                fanout_interfaces[fanout] = []
            fanout_interfaces[fanout].append(fanout_port)

    logger.info("flap interface fanout port {}".format(fanout_interfaces))

    start_time = time.time()  # Record the start time
    while not stop_tasks and time.time() - start_time < test_run_duration:
        for fanout_host, fanout_ports in fanout_interfaces.items():
            logger.info("flap interface fanout {} port {}".format(fanout_host, fanout_port))
            fanout_host.shutdown_multiple(fanout_ports)
            await asyncio.sleep(sleep_duration)
            fanout_host.no_shutdown_multiple(fanout_ports)
            await asyncio.sleep(sleep_duration)

        fanout_flap_count += 1
        if stop_tasks:
            logger.info("Stop flap task, breaking flap fanout {} dut {} flap count {}".format(
                fanouthosts, duthost, fanout_flap_count))
            break


async def flap_fanout_interface(interface_list, fanouthosts, duthost, sleep_duration, test_run_duration):
    global fanout_flap_count

    start_time = time.time()  # Record the start time
    while not stop_tasks and time.time() - start_time < test_run_duration:
        for port in interface_list:
            fanout, fanout_port = fanout_switch_port_lookup(fanouthosts, duthost.hostname, port)
            if fanout and fanout_port:
                logger.info("flap interface fanout {} port {}".format(fanout, fanout_port))
                fanout.shutdown(fanout_port)
                await asyncio.sleep(sleep_duration)
                fanout.no_shutdown(fanout_port)
                await asyncio.sleep(sleep_duration)
            else:
                logger.warning("fanout not found for {} port {}".format(duthost.hostname, port))

            if stop_tasks:
                break

        fanout_flap_count += 1
        if stop_tasks:
            logger.info("Stop flap task, breaking flap fanout {} dut {} interface {} flap count  {}".format(
                fanouthosts, duthost, port, fanout_flap_count))
            break


async def flap_neighbor_interface(neighbor, neighbor_port, sleep_duration, test_run_duration):
    logger.info("flap neighbor {} interface {}".format(neighbor, neighbor_port))
    global neighbor_flap_count

    start_time = time.time()  # Record the start time
    while not stop_tasks and time.time() - start_time < test_run_duration:
        neighbor.shutdown(neighbor_port)
        await asyncio.sleep(sleep_duration)
        neighbor.no_shutdown(neighbor_port)
        await asyncio.sleep(sleep_duration)
        neighbor_flap_count += 1
        if stop_tasks:
            logger.info("Stop flap task, breaking flap neighbor {} interface {} flap count {}".format(
                neighbor, neighbor_port, neighbor_flap_count))
            break


async def monitor_system_resources(duthost, test_run_duration, interval=60):
    logger.info("Monitoring system resources for {} seconds, interval {} seconds".format(test_run_duration, interval))
    start_time = time.time()

    monitor_count = 0

    while not stop_tasks and time.time() - start_time < test_run_duration:
        logger.info("Memory usage:")
        cmd = "free -m"
        cmd_response = duthost.shell(cmd, module_ignore_errors=True)
        logger.info("loop {} cmd {} rsp {}".format(monitor_count, cmd, cmd_response.get('stdout', None)))
        monitor_count += 1

        await asyncio.sleep(interval)

        if stop_tasks:
            logger.info("Stop monitor task, breaking monitor system resources monitor_count {} ".format(monitor_count))
            break


def _run_stress_link_flap_test(duthost, setup, nbrhosts, fanouthosts, test_type, normalized_level):
    """
    Common function to run stress link flap test.
    This is extracted from test_bgp_stress_link_flap to be reused by other test variants.
    """
    global stop_tasks
    global dut_flap_count
    global fanout_flap_count
    global neighbor_flap_count

    cmd = "vtysh -c \"show running-config\""
    pfcwd_cmd_response = duthost.shell(cmd, module_ignore_errors=True)
    logger.info("Dump the FRR config: cmd: {} response: {}".format(cmd, pfcwd_cmd_response.get('stdout', None)))

    test_run_duration = LOOP_TIMES_LEVEL_MAP[normalized_level]
    logger.debug('normalized_level {}, set test run duration {}'.format(normalized_level, test_run_duration))

    # Fanout flap requires physical fanout switches; skip when unavailable (e.g. VS T1)
    if test_type in ("fanout", "all") and not fanouthosts:
        pytest.skip("Fanout hosts not available; fanout flap test requires fanout switches")

    # Skip fanout/all flap on Virtual Switch
    asic_type = duthost.facts['asic_type']
    if asic_type in ("vs", "vpp") and test_type in ("fanout", "all"):
        pytest.skip("Stress link flap fanout test is not supported on Virtual Switch")

    if asic_type not in ("vs", "vpp"):
        delay_time = SLEEP_DURATION
    else:
        delay_time = SLEEP_DURATION * 100

    eth_nbrs = setup.get('eth_nbrs', {})
    interface_list = eth_nbrs.keys()
    logger.debug('interface_list: {}'.format(interface_list))

    stop_tasks = False
    dut_flap_count = 0
    fanout_flap_count = 0
    neighbor_flap_count = 0

    def check_test_type(match_type):
        return test_type in [match_type, "all"]

    async def flap_interfaces():
        flap_tasks = []
        if check_test_type("dut"):
            for interface in interface_list:
                task = asyncio.create_task(
                    flap_dut_interface(duthost, interface, delay_time, test_run_duration))
                logger.info("Start flap dut {} interface {}".format(duthost, interface))
                flap_tasks.append(task)

        if check_test_type("neighbor"):
            for interface in interface_list:
                neighbor_name = eth_nbrs[interface]["name"]
                neighbor_port = eth_nbrs[interface]["port"]
                neighbor_host = nbrhosts.get(neighbor_name, {}).get('host', None)
                if neighbor_host:
                    task = asyncio.create_task(
                        flap_neighbor_interface(neighbor_host, neighbor_port, delay_time, test_run_duration))
                    logger.info("Start flap neighbor {} port {}".format(neighbor_host, neighbor_port))
                    flap_tasks.append(task)
                else:
                    logger.debug("neighbor host not found for {} port {}".format(neighbor_name, neighbor_port))

        if check_test_type("fanout"):
            task = asyncio.create_task(
                flap_fanout_interface(interface_list, fanouthosts, duthost, delay_time, test_run_duration))
            logger.info("Start flap fanout {} dut {} ".format(fanouthosts, duthost))
            flap_tasks.append(task)

        if normalized_level == 'thorough':
            task = asyncio.create_task(
                monitor_system_resources(duthost, test_run_duration, interval=1800))
            logger.info("Start monitor system resources {}".format(duthost))
            flap_tasks.append(task)

        logger.info("flap_tasks {} ".format(flap_tasks))
        start_time = time.time()

        await asyncio.sleep(test_run_duration)

        global stop_tasks
        stop_tasks = True
        logger.info("stop_tasks {} ".format(flap_tasks))

        await asyncio.gather(*flap_tasks)

        logger.info("Test running for {} seconds".format(time.time() - start_time))
        logger.info("Test run duration dut_flap_count {} fanout_flap_count {} neighbor_flap_count {}".format(
            dut_flap_count, fanout_flap_count, neighbor_flap_count))

        # Clean up the task list after joining all tasks
        logger.info("clear tasks {} ".format(flap_tasks))
        flap_tasks.clear()

    asyncio.run(flap_interfaces())

    if asic_type == "vpp":
        sleep_time = 180
    else:
        sleep_time = 60
    logger.info("Test Completed, waiting for {} seconds to stabilize the system".format(sleep_time))
    time.sleep(sleep_time)


@pytest.mark.parametrize("test_type", ["dut", "fanout", "neighbor", "all"])
def test_bgp_stress_link_flap(duthosts, enum_frontend_dut_hostname, setup, nbrhosts, fanouthosts, test_type,
                              get_function_completeness_level):
    """
    Test BGP stress link flap without any additional features (Sentinel/Monitor).
    This is the basic stress test that flaps interfaces on DUT, fanout, or neighbor.
    """
    duthost = duthosts[enum_frontend_dut_hostname]

    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = 'debug'

    _run_stress_link_flap_test(duthost, setup, nbrhosts, fanouthosts, test_type, normalized_level)


@pytest.mark.parametrize("test_type", ["dut"])
def test_bgp_stress_link_flap_with_sentinel(duthosts, enum_frontend_dut_hostname, setup, nbrhosts, fanouthosts,
                                            ptfhost, tbinfo, test_type, get_function_completeness_level,
                                            backup_and_restore_config_db):
    """
    Test BGP stress link flap with BGP Sentinel enabled.
    BGP Sentinel is a dynamic BGP peering feature that allows passive BGP sessions.
    Only 'dut' flap type is tested since the goal is to verify BGP Sentinel stability
    under interface flaps, not to exhaustively cover all flap types in longevity scope.
    """
    duthost = duthosts[enum_frontend_dut_hostname]

    if duthost.is_multi_asic:
        pytest.skip("BGP Sentinel stress variant requires additional multi-ASIC support")

    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = 'debug'

    # Get required topology information with safe key access
    try:
        common_config = tbinfo['topo']['properties']['configuration_properties']['common']
        ptf_bp_v4 = common_config.get('nhipv4', '')
        ptf_bp_v6 = common_config.get('nhipv6', '').lower()
    except KeyError as e:
        pytest.skip("BGP Sentinel test requires topology configuration_properties: missing {}".format(e))

    if not ptf_bp_v4 or not ptf_bp_v6:
        pytest.skip("BGP Sentinel test requires PTF backplane addresses (nhipv4/nhipv6)")

    ipv4_subnet, ipv6_subnet, spine_bp_addr = get_dut_listen_range(tbinfo)

    if not ipv4_subnet or not ipv6_subnet:
        pytest.skip("BGP Sentinel test requires spine topology with backplane interfaces")

    # Get DUT loopback addresses
    lo_facts = duthost.setup()['ansible_facts']['ansible_Loopback0']
    lo_ipv4_addr = lo_facts['ipv4']['address']
    lo_ipv6_addr = None
    for item in lo_facts['ipv6']:
        if not item['address'].startswith('fe80'):
            lo_ipv6_addr = item['address']
            break

    if not lo_ipv4_addr or not lo_ipv6_addr:
        pytest.skip("BGP Sentinel test requires DUT loopback addresses")

    try:
        # Setup BGP Sentinel
        setup_bgp_sentinel(duthost, ipv4_subnet, ipv6_subnet, lo_ipv4_addr, lo_ipv6_addr, ptf_bp_v4, ptf_bp_v6)

        # Run the stress link flap test
        _run_stress_link_flap_test(duthost, setup, nbrhosts, fanouthosts, test_type, normalized_level)

        # Verify BGP sessions are still established after test
        bgp_neighbors = setup.get('neighhosts', {})
        pytest_assert(wait_until(600, 10, 0, duthost.check_bgp_session_state, list(bgp_neighbors.keys())),
                      "Not all BGP sessions are established on DUT after test")

    finally:
        # Cleanup BGP Sentinel configuration
        cleanup_bgp_sentinel(duthost)


@pytest.mark.parametrize("test_type", ["dut"])
def test_bgp_stress_link_flap_with_monitor(duthosts, enum_frontend_dut_hostname, setup, nbrhosts, fanouthosts,
                                           ptfhost, tbinfo, test_type, get_function_completeness_level,
                                           backup_and_restore_config_db):
    """
    Test BGP stress link flap with BGP Monitor enabled.
    BGP Monitor sessions allow external systems to receive BGP routing updates.
    Only 'dut' flap type is tested since the goal is to verify BGP Monitor stability
    under interface flaps, not to exhaustively cover all flap types in longevity scope.
    """
    duthost = duthosts[enum_frontend_dut_hostname]

    if duthost.is_multi_asic:
        pytest.skip("BGP Monitor stress variant requires additional multi-ASIC support")

    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = 'debug'

    # Get required topology information with safe key access
    use_converged_backplane = False
    try:
        common_config = tbinfo['topo']['properties']['configuration_properties']['common']
        dut_asn = common_config.get('dut_asn')
        ptf_bp_v4, ptf_bp_v6, spine_bp_addr, use_converged_backplane = get_bgp_monitor_backplane(tbinfo)
    except KeyError as e:
        pytest.skip("BGP Monitor test requires topology configuration_properties: missing {}".format(e))

    if not dut_asn or not ptf_bp_v4 or not ptf_bp_v6:
        pytest.skip("BGP Monitor test requires dut_asn and PTF backplane addresses (nhipv4/nhipv6)")

    if not spine_bp_addr:
        pytest.skip("BGP Monitor test requires spine topology with backplane interfaces")

    # Get DUT loopback addresses
    lo_facts = duthost.setup()['ansible_facts']['ansible_Loopback0']
    lo_ipv4_addr = lo_facts['ipv4']['address']
    lo_ipv6_addr = None
    for item in lo_facts['ipv6']:
        if not item['address'].startswith('fe80'):
            lo_ipv6_addr = item['address']
            break

    if not lo_ipv4_addr or not lo_ipv6_addr:
        pytest.skip("BGP Monitor test requires DUT loopback addresses")

    bgp_monitor_ips = []
    bgp_monitor_routes = {}
    bgp_monitor_v6_passive = False
    dut_lo_addr = (lo_ipv4_addr, lo_ipv6_addr)

    try:
        # Add routes on PTF to reach DUT loopback addresses
        ipv4_nh, ipv6_nh = add_route_to_dut_lo(
            ptfhost, spine_bp_addr, lo_ipv4_addr, lo_ipv6_addr,
            ptf_bp_v4, ptf_bp_v6, use_converged_backplane)
        bgp_monitor_routes = {'ipv4_nh': ipv4_nh, 'ipv6_nh': ipv6_nh}
        if use_converged_backplane:
            pytest_assert(
                ipv4_nh is not None and ipv6_nh is not None,
                "Both converged BGP Monitor transport paths must be reachable before session setup")

        # Setup BGP Monitor. Non-internal images require passive DUT
        # peering so the IPv6 ExaBGP process can initiate the session.
        bgp_monitor_ips = setup_bgp_monitor(duthost, ptfhost, ptf_bp_v4, ptf_bp_v6,
                                            lo_ipv4_addr, lo_ipv6_addr, dut_asn)
        if use_converged_backplane:
            bgp_monitor_v6_passive = configure_bgp_monitor_v6_passive(
                duthost, dut_asn, ptf_bp_v6)

        # Start ExaBGP processes on PTF
        start_exabgp_monitors(ptfhost, ptf_bp_v4, ptf_bp_v6, lo_ipv4_addr, lo_ipv6_addr, dut_asn)

        # Wait for BGP Monitor sessions to establish
        logger.info("Waiting for BGP Monitor sessions to establish...")
        pytest_assert(wait_until(
            300, 10, 0, is_bgp_monitor_session_established,
            duthost, bgp_monitor_ips, use_converged_backplane),
            "BGP Monitor sessions did not establish within timeout")
        logger.info("BGP Monitor sessions established successfully")

        # Run the stress link flap test
        _run_stress_link_flap_test(duthost, setup, nbrhosts, fanouthosts, test_type, normalized_level)

        # Verify BGP sessions are still established after test
        bgp_neighbors = setup.get('neighhosts', {})
        pytest_assert(wait_until(600, 10, 0, duthost.check_bgp_session_state, list(bgp_neighbors.keys())),
                      "Not all BGP sessions are established on DUT after test")

        # Verify BGP Monitor sessions are still established
        pytest_assert(is_bgp_monitor_session_established(
            duthost, bgp_monitor_ips, use_converged_backplane),
            "BGP Monitor sessions not established after stress test")
        logger.info("BGP Monitor sessions remain established after stress test")

    finally:
        # Cleanup BGP Monitor configuration
        if bgp_monitor_v6_passive:
            configure_bgp_monitor_v6_passive(duthost, dut_asn, ptf_bp_v6, enable=False)
        cleanup_bgp_monitor(duthost, ptfhost, bgp_monitor_ips=bgp_monitor_ips,
                            bgp_monitor_routes=bgp_monitor_routes, dut_lo_addr=dut_lo_addr)


@pytest.mark.parametrize("test_type", ["dut"])
def test_bgp_stress_link_flap_with_sentinel_and_monitor(duthosts, enum_frontend_dut_hostname, setup, nbrhosts,
                                                        fanouthosts, ptfhost, tbinfo, test_type,
                                                        get_function_completeness_level,
                                                        backup_and_restore_config_db):
    """
    Test BGP stress link flap with both BGP Sentinel and BGP Monitor enabled.
    This test verifies that both features work together under stress conditions.
    Only 'dut' flap type is tested since the goal is to verify feature stability
    under interface flaps, not to exhaustively cover all flap types in longevity scope.
    """
    duthost = duthosts[enum_frontend_dut_hostname]

    if duthost.is_multi_asic:
        pytest.skip("BGP Sentinel and Monitor stress variant requires additional multi-ASIC support")

    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = 'debug'

    # Get required topology information with safe key access
    use_converged_backplane = False
    try:
        common_config = tbinfo['topo']['properties']['configuration_properties']['common']
        dut_asn = common_config.get('dut_asn')
        ptf_bp_v4, ptf_bp_v6, spine_bp_addr, use_converged_backplane = get_bgp_monitor_backplane(tbinfo)
    except KeyError as e:
        pytest.skip("BGP Sentinel and Monitor test requires topology configuration_properties: missing {}".format(e))

    if not dut_asn or not ptf_bp_v4 or not ptf_bp_v6:
        pytest.skip("BGP Sentinel and Monitor test requires dut_asn and PTF backplane addresses (nhipv4/nhipv6)")

    ipv4_subnet, ipv6_subnet, _ = get_dut_listen_range(tbinfo)

    if not ipv4_subnet or not ipv6_subnet or not spine_bp_addr:
        pytest.skip("BGP Sentinel and Monitor test requires spine topology with backplane interfaces")

    # Get DUT loopback addresses
    lo_facts = duthost.setup()['ansible_facts']['ansible_Loopback0']
    lo_ipv4_addr = lo_facts['ipv4']['address']
    lo_ipv6_addr = None
    for item in lo_facts['ipv6']:
        if not item['address'].startswith('fe80'):
            lo_ipv6_addr = item['address']
            break

    if not lo_ipv4_addr or not lo_ipv6_addr:
        pytest.skip("BGP Sentinel and Monitor test requires DUT loopback addresses")

    bgp_monitor_ips = []
    bgp_monitor_routes = {}
    bgp_monitor_v6_passive = False
    dut_lo_addr = (lo_ipv4_addr, lo_ipv6_addr)

    try:
        # Setup BGP Sentinel
        setup_bgp_sentinel(duthost, ipv4_subnet, ipv6_subnet, lo_ipv4_addr, lo_ipv6_addr, ptf_bp_v4, ptf_bp_v6)

        # Add routes on PTF to reach DUT loopback addresses
        ipv4_nh, ipv6_nh = add_route_to_dut_lo(
            ptfhost, spine_bp_addr, lo_ipv4_addr, lo_ipv6_addr,
            ptf_bp_v4, ptf_bp_v6, use_converged_backplane)
        bgp_monitor_routes = {'ipv4_nh': ipv4_nh, 'ipv6_nh': ipv6_nh}
        if use_converged_backplane:
            pytest_assert(
                ipv4_nh is not None and ipv6_nh is not None,
                "Both converged BGP Monitor transport paths must be reachable before session setup")

        # Setup BGP Monitor. Non-internal images require passive DUT
        # peering so the IPv6 ExaBGP process can initiate the session.
        bgp_monitor_ips = setup_bgp_monitor(duthost, ptfhost, ptf_bp_v4, ptf_bp_v6,
                                            lo_ipv4_addr, lo_ipv6_addr, dut_asn)
        if use_converged_backplane:
            bgp_monitor_v6_passive = configure_bgp_monitor_v6_passive(
                duthost, dut_asn, ptf_bp_v6)

        # Start ExaBGP processes on PTF
        start_exabgp_monitors(ptfhost, ptf_bp_v4, ptf_bp_v6, lo_ipv4_addr, lo_ipv6_addr, dut_asn)

        # Wait for BGP Monitor sessions to establish
        logger.info("Waiting for BGP Monitor sessions to establish...")
        pytest_assert(wait_until(
            300, 10, 0, is_bgp_monitor_session_established,
            duthost, bgp_monitor_ips, use_converged_backplane),
            "BGP Monitor sessions did not establish within timeout")
        logger.info("BGP Monitor sessions established successfully")

        # Run the stress link flap test
        _run_stress_link_flap_test(duthost, setup, nbrhosts, fanouthosts, test_type, normalized_level)

        # Verify BGP sessions are still established after test
        bgp_neighbors = setup.get('neighhosts', {})
        pytest_assert(wait_until(600, 10, 0, duthost.check_bgp_session_state, list(bgp_neighbors.keys())),
                      "Not all BGP sessions are established on DUT after test")

        # Verify BGP Monitor sessions are still established
        pytest_assert(is_bgp_monitor_session_established(
            duthost, bgp_monitor_ips, use_converged_backplane),
            "BGP Monitor sessions not established after stress test")
        logger.info("BGP Monitor sessions remain established after stress test")

    finally:
        # Cleanup both BGP Sentinel and Monitor configurations
        if bgp_monitor_v6_passive:
            configure_bgp_monitor_v6_passive(duthost, dut_asn, ptf_bp_v6, enable=False)
        cleanup_bgp_sentinel(duthost)
        cleanup_bgp_monitor(duthost, ptfhost, bgp_monitor_ips=bgp_monitor_ips,
                            bgp_monitor_routes=bgp_monitor_routes, dut_lo_addr=dut_lo_addr)
