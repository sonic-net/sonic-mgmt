import ipaddress
import logging
import os
import pytest

from tests.common.fixtures.conn_graph_facts import enum_fanout_graph_facts      # noqa: F401
from tests.common.helpers.pfc_storm import PFCMultiStorm
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
from tests.common.helpers.pfcwd_helper import start_wd_on_ports, update_pfc_poll_interval  # noqa: F401
from tests.common.helpers.pfcwd_helper import EXPECT_PFC_WD_DETECT_RE, EXPECT_PFC_WD_RESTORE_RE, \
    fetch_vendor_specific_diagnosis_re, verify_all_ports_pfc_storm_in_expected_state, \
    get_pfc_storm_baseline_counters, is_pfcwd_hw_recovery_enabled, get_pfcwd_hw_timers
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m # noqa F401, E501
from tests.common.helpers.pfcwd_helper import send_background_traffic
from tests.common import config_reload
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert

TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "templates")
FILE_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "files")

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any')
]

logger = logging.getLogger(__name__)


@pytest.fixture(scope='module')
def degrade_pfcwd_detection(duthosts, enum_rand_one_per_hwsku_frontend_hostname, fanouthosts):
    """
    A fixture to degrade PFC Watchdog detection logic.
    It's requried because leaf fanout switch can't generate enough PFC pause to trigger
    PFC storm on all ports.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    dut_asic_type = duthost.facts["asic_type"].lower()
    skip_fixture = False
    if dut_asic_type != "mellanox":
        skip_fixture = True
    # The workaround is not applicable for Mellanox leaf-fanout running ONYX or SONiC
    # as we can leverage ASIC to generate PFC pause frames
    for fanouthost in list(fanouthosts.values()):
        fanout_os = fanouthost.get_fanout_os()
        if fanout_os == 'onyx' or fanout_os == 'sonic' and fanouthost.facts['asic_type'] == "mellanox":
            skip_fixture = True
            break
    if skip_fixture:
        yield
        return
    logger.info("--- Degrade PFCWD detection logic --")
    SRC_FILE = FILE_DIR + "/pfc_detect_mellanox.lua"
    DST_FILE = "/usr/share/swss/pfc_detect_mellanox.lua"
    # Backup original PFC Watchdog detection script
    cmd = "docker exec -i swss cp {} {}.bak".format(DST_FILE, DST_FILE)
    duthost.shell(cmd)
    # Copy the new script to DUT
    duthost.copy(src=SRC_FILE, dest='/tmp')
    # Copy the new script to swss container
    cmd = "docker cp /tmp/pfc_detect_mellanox.lua swss:{}".format(DST_FILE)
    duthost.shell(cmd)
    # Reload DUT to apply the new script
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
    yield
    # Restore the original PFC Watchdog detection script
    cmd = "docker exec -i swss cp {}.bak {}".format(DST_FILE, DST_FILE)
    duthost.shell(cmd)
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
    # Cleanup
    duthost.file(path='/tmp/pfc_detect_mellanox.lua', state='absent')


@pytest.fixture(scope='class', autouse=True)
def stop_pfcwd(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Fixture that stops PFC Watchdog before each test run

    Args:
        duthost (AnsibleHost): DUT instance
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    logger.info("--- Stop Pfcwd --")
    duthost.command("pfcwd stop")

    yield

    logger.info("--- Start Pfcwd --")
    duthost.command("pfcwd start_default")


@pytest.fixture(scope='class', autouse=True)
def storm_test_setup_restore(setup_pfc_test, enum_fanout_graph_facts, duthosts,     # noqa: F811
                             enum_rand_one_per_hwsku_frontend_hostname, fanouthosts):
    """
    Fixture that inits the test vars, start PFCwd on ports and cleans up after the test run

    Args:
        setup_pfc_test (fixture): module scoped, autouse PFC fixture
        enum_fanout_graph_facts (fixture): fanout graph info
        duthost (AnsibleHost): DUT instance
        fanouthosts (AnsibleHost): fanout instance

    Yields:
        storm_hndle (PFCStorm): class PFCStorm instance
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic_type = duthost.facts['asic_type']
    setup_info = setup_pfc_test
    neighbors = setup_info['neighbors']
    port_list = setup_info['port_list']
    ports = (" ").join(port_list)
    pfc_queue_index = 3
    pfc_frames_number = 10000000
    pfc_wd_detect_time = 200
    # No poll interval in HW mode
    is_hw_recovery = is_pfcwd_hw_recovery_enabled(duthost, port_list[0])
    pfc_wd_restore_time = 200
    if is_hw_recovery:
        pfc_wd_detect_time, pfc_wd_restore_time = get_pfcwd_hw_timers(
            duthost, pfc_wd_detect_time, 1000, port_list[0])
    peer_params = populate_peer_info(asic_type, port_list, neighbors, pfc_queue_index, pfc_frames_number)
    storm_hndle = set_storm_params(duthost, enum_fanout_graph_facts, fanouthosts, peer_params)
    if not is_hw_recovery:
        update_pfc_poll_interval(duthost, 200)
    start_wd_on_ports(duthost, ports, pfc_wd_restore_time, pfc_wd_detect_time)

    yield storm_hndle

    logger.info("--- Storm test cleanup ---")
    storm_hndle.stop_pfc_storm()


def populate_peer_info(asic_type, port_list, neighbors, q_idx, frames_cnt):
    """
    Build the peer_info map which will be used by the storm generation class

    Args:
        port_list (list): set of ports on which the PFC storm needs to be generated
        neighbors (dict): fanout info for each DUT port
        q_idx (int): queue on which PFC frames need to be generated
        frames_cnt (int): Number of PFC frames to generate

    Returns:
        peer_params (dict): all PFC params needed for each fanout for storm generation
    """
    peer_params = dict()
    if asic_type != 'vs':
        peer_port_map = dict()
        for port in port_list:
            peer_dev = neighbors[port]['peerdevice']
            peer_port = neighbors[port]['peerport']
            peer_port_map.setdefault(peer_dev, []).append(peer_port)

        for peer_dev in peer_port_map:
            peer_port_map[peer_dev] = (',').join(peer_port_map[peer_dev])
            peer_params[peer_dev] = {'pfc_frames_number': frames_cnt,
                                     'pfc_queue_index': q_idx,
                                     'intfs': peer_port_map[peer_dev]
                                     }
    return peer_params


def set_storm_params(duthost, fanout_graph, fanouthosts, peer_params):
    """
    Setup storm parameters

    Args:
        duthost (AnsibleHost): DUT instance
        fanout_graph (fixture): fanout info
        fanouthosts (AnsibleHost): fanout instance
        peer_params (dict): all PFC params needed for each fanout for storm generation

    Returns:
        storm_hndle (PFCMultiStorm): class PFCMultiStorm intance
    """
    storm_hndle = PFCMultiStorm(duthost, fanout_graph, fanouthosts, peer_params)
    storm_hndle.set_storm_params()
    return storm_hndle


def resolve_arp(duthost, ptfhost, test_ports_info, vlan, ip_version):
    """
    Populate ARP info for DUT vlan ports.

    For Cisco-8000: assign a unique IP to each PTF port within the vlan subnet
    so that background traffic creates independent egress flows on each server port.

    For other platforms: uses the test_neighbor_addr of the VLAN ports, once per distinct address

    Args:
        duthost: DUT host instance
        ptfhost: ptf host instance
        test_ports_info: test ports information (modified in place for Cisco)
        vlan: vlan info dict with 'addr' and 'prefix'
        ip_version: "IPv4" or "IPv6"
    """
    # In T1, T2 topology there are no VLANs - nothing to resolve
    if vlan is None:
        return

    if duthost.facts['asic_type'] == 'cisco-8000':
        # Assign unique IPs to each VLAN port starting from gateway + 1
        vlan_addr = vlan['addr']
        prefix = vlan['prefix']
        if ip_version == "IPv4":
            base_ip = ipaddress.IPv4Address(vlan_addr) + 1
            # Set arp_ignore=1 so each PTF interface only responds to ARP for its own IP.
            # Without this, Linux's weak host model causes all interfaces to respond to
            # ARP requests for any local IP, polluting the DUT's ARP table.
            ptfhost.command("sysctl -w net.ipv4.conf.all.arp_ignore=1")
            ptfhost.command("sysctl -w net.ipv4.conf.all.arp_announce=2")
        else:
            base_ip = ipaddress.IPv6Address(vlan_addr) + 1

        idx = 0
        for port, port_info in test_ports_info.items():
            if port_info['test_port_type'] == 'vlan':
                unique_ip = str(base_ip + idx)
                port_info['test_neighbor_addr'] = unique_ip
                ptf_port = f"eth{port_info['test_port_id']}"
                if ip_version == "IPv4":
                    ptfhost.command(f"ifconfig {ptf_port} {unique_ip} netmask "
                                    f"{ipaddress.IPv4Network(f'0.0.0.0/{prefix}').netmask}")
                else:
                    ptfhost.command(f"ip -6 addr add {unique_ip}/{prefix} dev {ptf_port}")
                idx += 1

        # Resolve ARP/NDP after all IPs are configured so each arping gets a single response
        if ip_version == "IPv4":
            for port, port_info in test_ports_info.items():
                if port_info['test_port_type'] == 'vlan':
                    duthost.command(f"docker exec -i swss arping {port_info['test_neighbor_addr']} -c 3")
        else:
            for port, port_info in test_ports_info.items():
                if port_info['test_port_type'] == 'vlan':
                    duthost.command(f"docker exec -i swss ping -6 -c 3 {port_info['test_neighbor_addr']}")
    else:
        # VLAN ports share one neighbor address on single-ToR, but each port has its own server
        # address on dual-ToR. Resolve every distinct address so that background traffic reaches
        # all the ports, instead of relying on entries left behind by a previous test.
        ptf_port_by_neighbor = {}
        for port_info in test_ports_info.values():
            if port_info['test_port_type'] == 'vlan':
                ptf_port_by_neighbor.setdefault(port_info['test_neighbor_addr'], f"eth{port_info['test_port_id']}")

        if ip_version == "IPv4" and len(ptf_port_by_neighbor) > 1:
            # Each PTF interface must only answer ARP for its own IP, see the Cisco-8000 case above.
            ptfhost.command("sysctl -w net.ipv4.conf.all.arp_ignore=1")
            ptfhost.command("sysctl -w net.ipv4.conf.all.arp_announce=2")

        for neighbor_ip, ptf_port in ptf_port_by_neighbor.items():
            if ip_version == "IPv4":
                ptfhost.command(f"ifconfig {ptf_port} {neighbor_ip}")
            else:
                ptfhost.command(f"ip -6 addr add {neighbor_ip}/{vlan['prefix']} dev {ptf_port}")

        for neighbor_ip in ptf_port_by_neighbor:
            if ip_version == "IPv4":
                duthost.command(f"docker exec -i swss arping {neighbor_ip} -c 5")
            else:
                duthost.command(f"docker exec -i swss ping -6 -c 5 {neighbor_ip}")


def cleanup_ptf_ips(ptfhost, test_ports_info, vlan, ip_version):
    """
    Remove IPs configured on PTF ports by resolve_arp.

    Args:
        ptfhost: ptf host instance
        test_ports_info: test ports information
        vlan: vlan info dict with 'addr' and 'prefix'
        ip_version: "IPv4" or "IPv6"
    """
    if vlan is None:
        return

    prefix = vlan['prefix']
    for port, port_info in test_ports_info.items():
        if port_info['test_port_type'] == 'vlan':
            ptf_port = f"eth{port_info['test_port_id']}"
            ip_addr = port_info['test_neighbor_addr']
            if ip_version == "IPv4":
                ptfhost.command(f"ifconfig {ptf_port} 0.0.0.0", module_ignore_errors=True)
            else:
                ptfhost.command(f"ip -6 addr del {ip_addr}/{prefix} dev {ptf_port}",
                                module_ignore_errors=True)

    if ip_version == "IPv4":
        # Restore default arp_ignore/arp_announce settings
        ptfhost.command("sysctl -w net.ipv4.conf.all.arp_ignore=0", module_ignore_errors=True)
        ptfhost.command("sysctl -w net.ipv4.conf.all.arp_announce=0", module_ignore_errors=True)


@pytest.mark.usefixtures('degrade_pfcwd_detection', 'stop_pfcwd', 'storm_test_setup_restore')  # noqa: E501
class TestPfcwdAllPortStorm(object):
    """ PFC storm test class """
    # Threshold percentage for port storm verification (75% of ports must reach expected state)
    PFC_STORM_THRESHOLD_PERCENTAGE = 75
    # Threshold percentage for restore verification (100% of stormed ports must restore)
    PFC_RESTORE_THRESHOLD_PERCENTAGE = 100

    def run_test(self, duthost, storm_hndle, expect_regex, syslog_marker, action, selected_test_ports,
                 stormed_ports_list=None, tbinfo=None, test_ports_info=None):
        """Storm generation/restoration on all ports and verification."""
        loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix=syslog_marker)
        ignore_file = os.path.join(TEMPLATES_DIR, "ignore_pfc_wd_messages")
        reg_exp = loganalyzer.parse_regexp_file(src=ignore_file)
        loganalyzer.ignore_regex.extend(reg_exp)

        if duthost.facts['asic_type'] != 'vs':
            loganalyzer.expect_regex = []
            loganalyzer.expect_regex.extend(expect_regex)

        loganalyzer.match_regex = []

        with loganalyzer:
            if action == "storm":
                baseline_counters = get_pfc_storm_baseline_counters(duthost, storm_hndle)
                storm_hndle.start_pfc_storm()
                threshold = self.PFC_STORM_THRESHOLD_PERCENTAGE
            else:  # restore
                baseline_counters = None
                storm_hndle.stop_pfc_storm()
                threshold = self.PFC_RESTORE_THRESHOLD_PERCENTAGE

            port_type = "ports" if action == "storm" else "stormed ports"
            logger.info(f"Waiting for {threshold}% of {port_type} to reach {action} state")

            # Scale timeout with port count to allow sufficient time on high port-count platforms.
            # Restore needs materially more time than detection: once the storm stops, PFCWD must
            # poll each queue, clear the storm state, and emit the "storm restored" syslog for every
            # stormed port, and these do not all complete at once. On high port-count SKUs (e.g. 48+
            # stormed ports) a detection-sized budget is too short for a strict 100% restore bar, so
            # give the restore phase a larger per-port budget and floor.
            num_ports = len(stormed_ports_list) if stormed_ports_list else len(selected_test_ports)
            if action == "restore":
                timeout = max(120, num_ports * 6)
            else:
                timeout = max(60, num_ports * 3)
            # LT2/FT2 topologies need extra headroom because the traffic generator
            # takes longer to spin up on those setups.
            if tbinfo and tbinfo['topo']['type'] in ["lt2", "ft2"]:
                timeout = max(timeout, 240 if action == "restore" else 120)
            pytest_assert(
                wait_until(timeout, 2, 5, verify_all_ports_pfc_storm_in_expected_state, duthost,
                           storm_hndle, action, selected_test_ports,
                           baseline_counters=baseline_counters, threshold_percentage=threshold,
                           stormed_ports_list=stormed_ports_list, test_ports_info=test_ports_info),
                f"Not enough ports reached {action} state (threshold: {threshold}%)"
            )

    def test_all_port_storm_restore(
            self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
            storm_test_setup_restore, setup_pfc_test, ptfhost,
            setup_standby_ports_on_non_enum_rand_one_per_hwsku_frontend_host_m_unconditionally,     # noqa: F811
            toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m,                  # noqa: F811
            set_pfc_time_cisco_8000, tbinfo):
        """
        Tests PFC storm/restore on all ports

        Args:
            duthost (AnsibleHost): DUT instance
            storm_test_setup_restore (fixture): class scoped autouse setup fixture
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        storm_hndle = storm_test_setup_restore
        logger.info("--- Testing if PFC storm is detected on all ports ---")

        # Track which ports actually enter storm state
        stormed_ports_list = []

        # get all the tested ports.  The DUT may be connected to more than one fanout
        # (e.g. a t1-lag testbed has a T2 facing and a T0 facing fanout), so the
        # fanout -> DUT port mapping has to be accumulated for every peer.  Keeping the
        # port selection inside the per peer loop mirrors
        # pfcwd_helper._get_storm_test_ports(), which is what
        # verify_all_ports_pfc_storm_in_expected_state() uses to build its port list.
        queues = []
        selected_test_ports = []
        for peer in storm_hndle.peer_params.keys():
            fanout_intfs = storm_hndle.peer_params[peer]['intfs'].split(',')
            device_conn = storm_hndle.fanout_graph[peer]['device_conn']
            queues.append(storm_hndle.storm_handle[peer].pfc_queue_idx)

            if duthost.facts['asic_type'] == 'vs':
                continue
            for intf in fanout_intfs:
                test_port = device_conn[intf]['peerport']
                if test_port in setup_pfc_test['test_ports'] and \
                        test_port not in selected_test_ports:
                    selected_test_ports.append(test_port)
        queues = list(set(queues))

        resolve_arp(duthost, ptfhost, setup_pfc_test['test_ports'],
                    setup_pfc_test["vlan"], setup_pfc_test["ip_version"])
        try:
            with send_background_traffic(duthost, ptfhost, queues, selected_test_ports,
                                         setup_pfc_test['test_ports'],
                                         pkt_count=500):
                self.run_test(duthost,
                              storm_hndle,
                              expect_regex=[EXPECT_PFC_WD_DETECT_RE +
                                            fetch_vendor_specific_diagnosis_re(duthost)],
                              syslog_marker="all_port_storm",
                              action="storm",
                              stormed_ports_list=stormed_ports_list,
                              selected_test_ports=selected_test_ports,
                              test_ports_info=setup_pfc_test['test_ports'],
                              tbinfo=tbinfo)

            logger.info(f"--- {len(stormed_ports_list)} ports entered storm state ---")
            logger.info("--- Testing if PFC storm is restored on stormed ports ---")
            # test_ports_info is intentionally not passed during restore: the duplicate-neighbor
            # adjustment in verify_all_ports_pfc_storm_in_expected_state only applies to the storm
            # phase, so it has no effect here.
            self.run_test(duthost, storm_hndle, expect_regex=[EXPECT_PFC_WD_RESTORE_RE],
                          syslog_marker="all_port_storm_restore", action="restore",
                          stormed_ports_list=stormed_ports_list,
                          selected_test_ports=selected_test_ports,
                          tbinfo=tbinfo)
        finally:
            cleanup_ptf_ips(ptfhost, setup_pfc_test['test_ports'],
                            setup_pfc_test["vlan"], setup_pfc_test["ip_version"])
