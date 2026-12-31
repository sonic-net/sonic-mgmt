import datetime
import ipaddress
import json
import sys
import pytest
import contextlib
import time
import logging

from tests.ptf_runner import ptf_runner
from tests.common import constants
from tests.common import config_reload
from tests.common.cisco_data import is_cisco_device
from tests.common.devices.eos import EosHost
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import redis_hget, redis_hgetall
from tests.common.mellanox_data import is_mellanox_device
from tests.common.utilities import wait_until

# If the version of the Python interpreter is greater or equal to 3, set the unicode variable to the str class.
if sys.version_info[0] >= 3:
    unicode = str

EXPECT_PFC_WD_DETECT_RE = ".* detected PFC storm .*"
VENDOR_SPEC_ADDITIONAL_INFO_RE = {
    "mellanox":
        r"additional info: occupancy:[0-9]+\|packets:[0-9]+\|packets_last:[0-9]+\|pfc_rx_packets:[0-9]+\|"
        r"pfc_rx_packets_last:[0-9]+\|pfc_duration:[0-9]+\|pfc_duration_last:[0-9]+\|timestamp:[0-9]+(?:\.[0-9]+)?\|"
        r"timestamp_last:[0-9]+(?:\.[0-9]+)?\|(?:effective|real)_poll_time:[0-9]+(?:\.[0-9]+)?"
    }

EXPECT_PFC_WD_RESTORE_RE = ".*storm restored.*"
PFCWD_DEFAULT_DETECT_TIME = 200
PFCWD_DEFAULT_RESTORE_TIME = 200
PFCWD_DEFAULT_POLL_INTERVAL = 200
PFCWD_DEFAULT_PORT_NUM = 32
PFCWD_MAX_POLL_INTERVAL = 1000
BACKGROUND_TRAFFIC_PORT_MAP = '/root/pfc_wd_background_traffic_port_map.json'

logger = logging.getLogger(__name__)


class TrafficPorts(object):
    """ Generate a list of ports needed for the PFC Watchdog test"""
    def __init__(self, mg_facts, neighbors, vlan_nw, topo, config_facts, ip_version):
        """
        Args:
            mg_facts (dict): parsed minigraph info
            neighbors (list):  'device_conn' info from connection graph facts
            vlan_nw (string): ip in the vlan range specified in the DUT

        """
        self.mg_facts = mg_facts
        self.bgp_info = self.mg_facts['minigraph_bgp']
        self.port_idx_info = self.mg_facts['minigraph_ptf_indices']
        self.pc_info = self.mg_facts['minigraph_portchannels']
        self.vlan_info = self.mg_facts['minigraph_vlans']
        self.neighbors = neighbors
        self.vlan_nw = vlan_nw
        self.test_ports = dict()
        self.pfc_wd_rx_port = None
        self.pfc_wd_rx_port_addr = None
        self.pfc_wd_rx_neighbor_addr = None
        self.pfc_wd_rx_port_id = None
        self.topo = topo
        self.config_facts = config_facts
        self.ip_version = ip_version

    def _l3_addr_count(self, mg_facts_key):
        """Number of entries under mg_facts_key carrying an address of self.ip_version"""
        return sum(1 for item in self.mg_facts.get(mg_facts_key) or []
                   if ipaddress.ip_address(str(item['addr'])).version == self.ip_version)

    def build_port_list(self):
        """
        Generate a list of ports to be used for the test

        For T0 topology, the port list is built parsing the portchannel and vlan info and for T1,
        port list is constructed from the interface info

        parse_intf_list(), parse_pc_list(), and parse_vlan_sub_interface_list() spend their
        first entry on the Rx port and only emit test ports from the second entry on, so a
        source with a single entry of the tested address family yields no test ports at all.
        Prefer whichever of routed interfaces, Port-Channels, or VLAN sub-interfaces can
        actually form a pair instead of taking minigraph_interfaces whenever it is non-empty.
        Topologies with fewer than two same-family bare routed interfaces (for example an
        all-LAG T2, where neighbors are reached over Port-Channels) would previously take
        the interface path and emit nothing.
        """
        routed_intfs = self._l3_addr_count('minigraph_interfaces')
        portchannel_intfs = self._l3_addr_count('minigraph_portchannel_interfaces')
        if routed_intfs > 1:
            self.parse_intf_list()
        elif portchannel_intfs > 1:
            self.parse_pc_list()
        elif 'minigraph_vlan_sub_interfaces' in self.mg_facts:
            self.parse_vlan_sub_interface_list()
        if self.mg_facts['minigraph_vlans']:
            self.test_ports.update(self.parse_vlan_list())
        return self.test_ports

    def parse_intf_list(self):
        """
        Built the port info from the ports in 'minigraph_interfaces'

        The constructed port info is a dict with a port as the key (transmit port) and value contains
        all the info associated with this port (its fanout neighbor, receive port, receive ptf id,
        transmit ptf id, neighbor addr etc).  The first port in the list is assumed to be the Rx port.
        The rest of the ports will use this port as the Rx port while populating their dict
        info. The selected Rx port when used as a transmit port will use the next port in
        the list as its associated Rx port
        """
        pfc_wd_test_port = None
        first_pair = False
        for intf in self.mg_facts['minigraph_interfaces']:
            if ipaddress.ip_address(str(intf['addr'])).version != self.ip_version:
                continue
            # first port
            if not self.pfc_wd_rx_port:
                self.pfc_wd_rx_port = intf['attachto']
                self.pfc_wd_rx_port_addr = intf['addr']
                self.pfc_wd_rx_port_id = self.port_idx_info[self.pfc_wd_rx_port]
            elif not pfc_wd_test_port:
                # second port
                first_pair = True

            # populate info for all ports except the first one
            if first_pair or pfc_wd_test_port:
                pfc_wd_test_port = intf['attachto']
                pfc_wd_test_port_addr = intf['addr']
                pfc_wd_test_port_id = self.port_idx_info[pfc_wd_test_port]
                pfc_wd_test_neighbor_addr = None

                for item in self.bgp_info:
                    if ipaddress.ip_address(str(item['addr'])).version != self.ip_version:
                        continue
                    if not self.pfc_wd_rx_neighbor_addr and\
                            str(item['peer_addr']).lower() == str(self.pfc_wd_rx_port_addr).lower():
                        self.pfc_wd_rx_neighbor_addr = item['addr']
                    if str(item['peer_addr']).lower() == str(pfc_wd_test_port_addr).lower():
                        pfc_wd_test_neighbor_addr = item['addr']

                self.test_ports[pfc_wd_test_port] = {
                    'test_neighbor_addr': pfc_wd_test_neighbor_addr,
                    'rx_port': [self.pfc_wd_rx_port],
                    'rx_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                    'peer_device': self.neighbors.get(pfc_wd_test_port, {}).get('peerdevice', ''),
                    'test_port_id': pfc_wd_test_port_id,
                    'rx_port_id': [self.pfc_wd_rx_port_id],
                    'test_port_type': 'interface'
                    }
            # populate info for the first port
            if first_pair:
                self.test_ports[self.pfc_wd_rx_port] = {
                    'test_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                    'rx_port': [pfc_wd_test_port],
                    'rx_neighbor_addr': pfc_wd_test_neighbor_addr,
                    'peer_device': self.neighbors.get(self.pfc_wd_rx_port, {}).get('peerdevice', ''),
                    'test_port_id': self.pfc_wd_rx_port_id,
                    'rx_port_id': [pfc_wd_test_port_id],
                    'test_port_type': 'interface'
                    }

            first_pair = False

    def parse_pc_list(self):
        """
        Built the port info from the ports in portchannel

        The constructed port info is a dict with a port as the key (transmit port) and value contains
        all the info associated with this port (its fanout neighbor, receive ports, receive
        ptf ids, transmit ptf ids, neighbor portchannel addr, its own portchannel addr etc).
        The first port in the list is assumed to be the Rx port. The rest
        of the ports will use this port as the Rx port while populating their dict
        info. The selected Rx port when used as a transmit port will use the next port in
        the list as its associated Rx port
        """
        pfc_wd_test_port = None
        first_pair = False
        for item in self.mg_facts['minigraph_portchannel_interfaces']:
            if ipaddress.ip_address(str(item['addr'])).version != self.ip_version:
                continue
            pc = item['attachto']
            # first port
            if not self.pfc_wd_rx_port:
                self.pfc_wd_rx_portchannel = pc
                self.pfc_wd_rx_port = self.pc_info[pc]['members']
                self.pfc_wd_rx_port_addr = item['addr']
                self.pfc_wd_rx_port_id = [self.port_idx_info[port] for port in self.pfc_wd_rx_port]
            elif not pfc_wd_test_port:
                # second port
                first_pair = True

            # populate info for all ports except the first one
            if first_pair or pfc_wd_test_port:
                pfc_wd_test_port = self.pc_info[pc]['members']
                pfc_wd_test_port_addr = item['addr']
                pfc_wd_test_port_id = [self.port_idx_info[port] for port in pfc_wd_test_port]
                pfc_wd_test_neighbor_addr = None

                for bgp_item in self.bgp_info:
                    if ipaddress.ip_address(str(bgp_item['addr'])).version != self.ip_version:
                        continue
                    if not self.pfc_wd_rx_neighbor_addr and\
                            str(bgp_item['peer_addr']).lower() == str(self.pfc_wd_rx_port_addr).lower():
                        self.pfc_wd_rx_neighbor_addr = bgp_item['addr']
                    if str(bgp_item['peer_addr']).lower() == str(pfc_wd_test_port_addr).lower():
                        pfc_wd_test_neighbor_addr = bgp_item['addr']

                for port in pfc_wd_test_port:
                    self.test_ports[port] = {'test_neighbor_addr': pfc_wd_test_neighbor_addr,
                                             'rx_port': self.pfc_wd_rx_port,
                                             'rx_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                                             'peer_device': self.neighbors.get(port, {}).get('peerdevice', ''),
                                             'test_port_id': self.port_idx_info[port],
                                             'rx_port_id': self.pfc_wd_rx_port_id,
                                             'test_portchannel_members': pfc_wd_test_port_id,
                                             'test_port_type': 'portchannel'
                                             }
            # populate info for the first port
            if first_pair:
                for port in self.pfc_wd_rx_port:
                    self.test_ports[port] = {'test_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                                             'rx_port': pfc_wd_test_port,
                                             'rx_neighbor_addr': pfc_wd_test_neighbor_addr,
                                             'peer_device': self.neighbors.get(port, {}).get('peerdevice', ''),
                                             'test_port_id': self.port_idx_info[port],
                                             'rx_port_id': pfc_wd_test_port_id,
                                             'test_portchannel_members': self.pfc_wd_rx_port_id,
                                             'test_port_type': 'portchannel'
                                             }

            first_pair = False

    def parse_vlan_list(self):
        """
        Add vlan specific port info to the already populated port info dict.

        Each vlan interface will be the key and value contains all the info associated with this port
        (receive fanout neighbor, receive port receive ptf id, transmit ptf id, neighbor addr etc).

        Args:
            None

        Returns:
            temp_ports (dict): port info constructed from the vlan interfaces
        """
        temp_ports = dict()
        # In Python2, dict.values() returns list object, but in Python3 returns an iterable but not indexable object.
        # So that convert to list explicitly.
        vlan_details = list(self.vlan_info.values())[0]
        # Filter(remove) PortChannel interfaces from VLAN members list
        vlan_members = [port for port in vlan_details['members'] if 'PortChannel' not in port]

        vlan_type = vlan_details.get('type')
        vlan_id = vlan_details['vlanid']
        rx_port = self.pfc_wd_rx_port if isinstance(self.pfc_wd_rx_port, list) else [self.pfc_wd_rx_port]
        rx_port_id = self.pfc_wd_rx_port_id if isinstance(self.pfc_wd_rx_port_id, list) else [self.pfc_wd_rx_port_id]
        for item in vlan_members:
            ip_addr = self.vlan_nw if 'dualtor' not in self.topo else \
                      self.config_facts['MUX_CABLE'][item][f'server_ipv{self.ip_version}'].split('/')[0]
            temp_ports[item] = {'test_neighbor_addr': ip_addr,
                                'rx_port': rx_port,
                                'rx_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                                'peer_device': self.neighbors.get(item, {}).get('peerdevice', ''),
                                'test_port_id': self.port_idx_info[item],
                                'rx_port_id': rx_port_id,
                                'test_port_type': 'vlan'
                                }
            if hasattr(self, 'pfc_wd_rx_port_vlan_id'):
                temp_ports[item]['rx_port_vlan_id'] = self.pfc_wd_rx_port_vlan_id
            if vlan_type is not None and vlan_type == 'Tagged':
                temp_ports[item]['test_port_vlan_id'] = vlan_id

        return temp_ports

    def parse_vlan_sub_interface_list(self):
        """Build the port info from the vlan sub-interfaces."""
        pfc_wd_test_port = None
        first_pair = False
        for sub_intf in self.mg_facts['minigraph_vlan_sub_interfaces']:
            if ipaddress.ip_address(str(sub_intf['addr'])).version != self.ip_version:
                continue
            intf_name, vlan_id = sub_intf['attachto'].split(constants.VLAN_SUB_INTERFACE_SEPARATOR)
            # first port
            if not self.pfc_wd_rx_port:
                self.pfc_wd_rx_port = intf_name
                self.pfc_wd_rx_port_addr = sub_intf['addr']
                self.pfc_wd_rx_port_id = self.port_idx_info[self.pfc_wd_rx_port]
                self.pfc_wd_rx_port_vlan_id = vlan_id
            elif not pfc_wd_test_port:
                # second port
                first_pair = True

            # populate info for all ports except the first one
            if first_pair or pfc_wd_test_port:
                pfc_wd_test_port = intf_name
                pfc_wd_test_port_addr = sub_intf['addr']
                pfc_wd_test_port_id = self.port_idx_info[pfc_wd_test_port]
                pfc_wd_test_neighbor_addr = None

                for item in self.bgp_info:
                    if ipaddress.ip_address(str(item['addr'])).version != self.ip_version:
                        continue
                    if not self.pfc_wd_rx_neighbor_addr and\
                            str(item['peer_addr']).lower() == str(self.pfc_wd_rx_port_addr).lower():
                        self.pfc_wd_rx_neighbor_addr = item['addr']
                    if str(item['peer_addr']).lower() == str(pfc_wd_test_port_addr).lower():
                        pfc_wd_test_neighbor_addr = item['addr']

                self.test_ports[pfc_wd_test_port] = {
                    'test_neighbor_addr': pfc_wd_test_neighbor_addr,
                    'rx_port': [self.pfc_wd_rx_port],
                    'rx_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                    'peer_device': self.neighbors.get(pfc_wd_test_port, {}).get('peerdevice', ''),
                    'test_port_id': pfc_wd_test_port_id,
                    'rx_port_id': [self.pfc_wd_rx_port_id],
                    'rx_port_vlan_id': self.pfc_wd_rx_port_vlan_id,
                    'test_port_vlan_id': vlan_id,
                    'test_port_type': 'interface'
                    }
            # populate info for the first port
            if first_pair:
                self.test_ports[self.pfc_wd_rx_port] = {
                    'test_neighbor_addr': self.pfc_wd_rx_neighbor_addr,
                    'rx_port': [pfc_wd_test_port],
                    'rx_neighbor_addr': pfc_wd_test_neighbor_addr,
                    'peer_device': self.neighbors.get(self.pfc_wd_rx_port, {}).get('peerdevice', ''),
                    'test_port_id': self.pfc_wd_rx_port_id,
                    'rx_port_id': [pfc_wd_test_port_id],
                    'rx_port_vlan_id': vlan_id,
                    'test_port_vlan_id': self.pfc_wd_rx_port_vlan_id,
                    'test_port_type': 'interface'
                    }

            first_pair = False


def set_pfc_timers():
    """
    Set PFC timers

    Args:
        None

    Returns:
        pfc_timers (dict)
    """
    pfc_timers = {'pfc_wd_detect_time': 400,
                  'pfc_wd_restore_time': 400,
                  'pfc_wd_restore_time_large': 3000,
                  'pfc_wd_poll_time': 400
                  }
    return pfc_timers


def update_pfc_poll_interval(duthost, poll_interval):
    logger.info("Setting PFC watchdog poll interval to {}ms".format(poll_interval))
    duthost.command("pfcwd interval {}".format(poll_interval))


def calculate_pfcwd_default_timers(duthost):
    """
    Calculate PFC watchdog default timers dynamically based on port count.

    The logic from sonic-utilities pfcwd start_default:
    https://github.com/sonic-net/sonic-utilities/blob/fb3d73db/pfcwd/main.py#L402

    Args:
        duthost: DUT host instance

    Returns:
        pfc_timers (dict): dynamically calculated PFC watchdog timers
    """
    config_facts = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    port_num = len(config_facts.get('PORT', {}))

    multiply = max(1, (port_num - 1) // PFCWD_DEFAULT_PORT_NUM + 1)

    poll_interval = min(PFCWD_DEFAULT_POLL_INTERVAL * multiply, PFCWD_MAX_POLL_INTERVAL)

    pfc_timers = {
        'pfc_wd_detect_time': PFCWD_DEFAULT_DETECT_TIME * multiply,
        'pfc_wd_restore_time': PFCWD_DEFAULT_RESTORE_TIME * multiply,
        'pfc_wd_restore_time_large': 3000,
        'pfc_wd_poll_time': poll_interval
    }

    logger.info(f"Port count: {port_num}, multiply factor: {multiply}, calculated PFC timers: {pfc_timers}")

    return pfc_timers


def select_test_ports(test_ports):
    """
    Select a subset of ports from the generated port info

    Args:
        test_ports (dict): Constructed port info

    Returns:
        selected_ports (dict): random port info or set of ports matching seed
    """
    selected_ports = dict()
    rx_ports = set()
    if len(test_ports) > 2:
        modulo = int(len(test_ports)/3)
        seed = int(len(test_ports)/2)
        for port, port_info in test_ports.items():
            rx_port = port_info["rx_port"]
            if isinstance(rx_port, (list, tuple)):
                rx_ports.update(rx_port)
            else:
                rx_ports.add(rx_port)
            if (int(port_info['test_port_id']) % modulo) == (seed % modulo):
                selected_ports[port] = port_info
        # filter out selected ports that also act as rx ports
        selected_ports = {p: pi for p, pi in list(selected_ports.items())
                          if p not in rx_ports}
    # if only 1 or 2 ports avail, take only one, as they are eachother's rx ports
    if not selected_ports and test_ports:
        random_port = list(test_ports.keys())[0]
        selected_ports[random_port] = test_ports[random_port]

    logger.info("select_test_ports: {}".format(selected_ports.keys()))
    return selected_ports


def start_wd_on_ports(duthost, port, restore_time, detect_time, action="drop"):
    """
    Starts PFCwd on ports

    Args:
        port (string): single port or space separated list of ports
        restore_time (int): PFC storm restoration time
        detect_time (int): PFC storm detection time
        action (string): PFCwd action. values include 'drop', 'forward'
    """
    duthost.command("pfcwd start --action {} --restoration-time {} {} {}"
                    .format(action, restore_time, port, detect_time))


def fetch_vendor_specific_diagnosis_re(duthost):
    """
    Fetch regular expression of vendor specific diagnosis information
    Args:
        duthost: The duthost object
    """
    unsupported_branches = ['202012', '202205', '202211']
    if duthost.os_version in unsupported_branches or duthost.sonic_release in unsupported_branches:
        return ""

    return VENDOR_SPEC_ADDITIONAL_INFO_RE.get(duthost.facts["asic_type"], "")


HARDWARE = "hardware"
SOFTWARE = "software"
# --pfcwd-recovery-modes value: run the mechanism the DUT boots into, never switch, keep today's test ids.
NATIVE = "native"


def _pfcwd_state_db_host(duthost, port=None):
    """Host to read the watchdog's STATE_DB from: on multi-ASIC, the port's ASIC or the first frontend ASIC"""
    if not getattr(duthost, "is_multi_asic", False):
        return duthost
    if port:
        return duthost.get_port_asic_instance(port)
    return duthost.frontend_asics[0]


def get_pfcwd_recovery_mode(duthost, port=None):
    """Return HARDWARE or SOFTWARE from STATE_DB; SOFTWARE when unset. Raises if the read fails."""
    value = _pfcwd_state_db_host(duthost, port).run_sonic_db_cli_cmd(
        "STATE_DB HGET 'PFC_WD_STATE_TABLE|PFC_WD' RECOVERY_MECHANISM")["stdout"]
    return HARDWARE if value.strip().strip('"\'').lower() == HARDWARE else SOFTWARE


def is_pfcwd_hw_recovery_enabled(duthost, port=None):
    """
    Check if PFC watchdog is using hardware-based recovery mechanism.

    Hardware-based recovery uses ASIC-level PFC DLR which controls egress/TX
    traffic by ignoring PFC XOFF. The per-queue TX OK/DROP cells surfaced by
    'show pfcwd stats' are sourced from the software-recovery code path and
    stay at 0 on HW-recovery platforms even when silicon is dropping.

    Args:
        port (str): port whose ASIC to check on a multi-ASIC DUT

    Returns:
        bool: True if RECOVERY_MECHANISM is "hardware", False otherwise.
    """
    try:
        mode = get_pfcwd_recovery_mode(duthost, port)
    except Exception as e:
        logger.error("Exception while checking recovery mechanism: {}".format(str(e)))
        return False
    logger.info("PFC watchdog recovery mechanism: {}".format(mode))
    return mode == HARDWARE


def get_pfcwd_hw_timer_limits(duthost, port=None):
    """Return the HW PFCWD timer ranges (ms) from STATE_DB, or None if not in HW mode."""
    state = redis_hgetall(_pfcwd_state_db_host(duthost, port), 'STATE_DB', 'PFC_WD_STATE_TABLE|PFC_WD')
    if state.get('RECOVERY_MECHANISM', '').upper() != 'HARDWARE':
        return None
    try:
        limits = {
            'detection_min': int(state['DETECTION_TIME_MIN']),
            'detection_max': int(state['DETECTION_TIME_MAX']),
            'restoration_min': int(state['RESTORATION_TIME_MIN']),
            'restoration_max': int(state['RESTORATION_TIME_MAX']),
        }
    except (KeyError, ValueError) as e:
        logger.error("Failed to parse hardware PFCWD timer limits {}: {}".format(state, e))
        return None
    logger.info("Hardware PFCWD timer limits: {}".format(limits))
    return limits


def get_pfcwd_hw_timers(duthost, detect_time, restore_time, port=None):
    """Clamp detection/restoration times (ms) into the HW ranges; unchanged when none are published."""
    limits = get_pfcwd_hw_timer_limits(duthost, port)
    if not limits:
        return detect_time, restore_time
    return (min(max(detect_time, limits['detection_min']), limits['detection_max']),
            min(max(restore_time, limits['restoration_min']), limits['restoration_max']))


@contextlib.contextmanager
def send_background_traffic(duthost, ptfhost, storm_hndle, selected_test_ports, test_ports_info, pkt_count=100000):
    """Send background traffic, stop the background traffic when the context finish """
    background_traffic_log = None
    if is_mellanox_device(duthost) or is_cisco_device(duthost):
        background_traffic_params = _prepare_background_traffic_params(duthost, storm_hndle,
                                                                       selected_test_ports,
                                                                       test_ports_info,
                                                                       pkt_count)
        _create_ptf_test_port_map(duthost, ptfhost, selected_test_ports, test_ports_info)
        background_traffic_log = _send_background_traffic(ptfhost, background_traffic_params)
        # Ensure the background traffic is running before moving on
        time.sleep(1)
    try:
        yield
    finally:
        if background_traffic_log is not None:
            _stop_background_traffic(ptfhost, background_traffic_log)


def _prepare_background_traffic_params(duthost, queues, selected_test_ports, test_ports_info, pkt_count):
    pytest_assert(selected_test_ports,
                  "No DUT port was selected for PFC watchdog background traffic: the fanout "
                  "to DUT port mapping yielded no port present in setup_pfc_test['test_ports']")
    src_ports = []
    dst_ports = []
    src_ips = []
    dst_ips = []
    for selected_test_port in selected_test_ports:
        selected_test_port_info = test_ports_info[selected_test_port]
        if isinstance(selected_test_port_info["rx_port_id"], list):
            src_ports.append(selected_test_port_info["rx_port_id"][0])
        else:
            src_ports.append(selected_test_port_info["rx_port_id"])
        dst_ports.append(selected_test_port_info["test_port_id"])
        dst_ips.append(selected_test_port_info["test_neighbor_addr"])
        src_ips.append(selected_test_port_info["rx_neighbor_addr"])

    fallback_rx_port = test_ports_info[selected_test_ports[0]]["rx_port"][0]
    ptf_params = {'ptf_test_port_map': BACKGROUND_TRAFFIC_PORT_MAP,
                  'router_mac': duthost.get_dut_iface_mac(fallback_rx_port),
                  'src_ports': src_ports,
                  'dst_ports': dst_ports,
                  'src_ips': src_ips,
                  'dst_ips': dst_ips,
                  'queues': queues,
                  'bidirection': False,
                  'pkt_count': pkt_count}

    return ptf_params


def _create_ptf_test_port_map(duthost, ptfhost, selected_test_ports, test_ports_info):
    ports_map = {}
    for selected_test_port in selected_test_ports:
        selected_test_port_info = test_ports_info[selected_test_port]
        rx_port_id = selected_test_port_info["rx_port_id"]
        if type(rx_port_id) is list:
            rx_port_id = rx_port_id[0]
        ports_map[str(rx_port_id)] = {
            'target_dest_mac': duthost.get_dut_iface_mac(selected_test_port_info["rx_port"][0])
        }

    ptfhost.copy(content=json.dumps(ports_map), dest=BACKGROUND_TRAFFIC_PORT_MAP)


def _send_background_traffic(ptfhost, ptf_params):
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d-%H:%M:%S')
    log_file = "/tmp/pfc_wd_background_traffic.PfcWdBackgroundTrafficTest.{}.log".format(timestamp)
    ptf_runner(ptfhost, "ptftests", "pfc_wd_background_traffic.PfcWdBackgroundTrafficTest", "/root/ptftests",
               params=ptf_params, log_file=log_file, is_python3=True, async_mode=True)

    return log_file


def _stop_background_traffic(ptfhost, background_traffic_log):
    pids = ptfhost.shell(f"pgrep -f {background_traffic_log}")["stdout_lines"]
    for pid in pids:
        ptfhost.shell(f"kill -9 {pid}", module_ignore_errors=True)


def has_neighbor_device(setup_pfc_test):
    """
    Check if there are neighbor devices present

    Args:
        setup_pfc_test (fixture): Module scoped autouse fixture for PFCwd

    Returns:
        bool: True if there are neighbor devices present, False otherwise
    """
    for _, details in setup_pfc_test['selected_test_ports'].items():
        # 'rx_port' and 'rx_port_id' are expected to be conjugate attributes
        # if one is unset or contains None, the other should be as well
        if (not details.get('rx_port') or None in details['rx_port']) or \
                (not details.get('rx_port_id') or None in details['rx_port_id']):
            return False  # neighbor devices are not present
    return True


def check_pfc_storm_state(dut, port, queue):
    """
    Helper function to check if PFC storm is detected/restored on a given queue
    """
    pfcwd_stats = dut.show_and_parse("show pfcwd stats")
    queue_name = str(port) + ":" + str(queue)
    for entry in pfcwd_stats:
        if entry["queue"] == queue_name:
            logger.info("PFCWD status on queue {} stats: {}".format(queue_name, entry))
            return entry['storm detected/restored']
    logger.info("PFCWD not triggered on queue {}".format(queue_name))
    return None


def verify_pfc_storm_in_expected_state(dut, port, queue, expected_state):
    """
    Helper function to verify if PFC storm on a specific queue is in expected state
    """
    pfcwd_stat = parser_show_pfcwd_stat(dut, port, queue)
    if dut.facts['asic_type'] == 'vs':
        return True
    if not pfcwd_stat:
        logger.info(f'Port {port} Storm verification : no watchdog stats')
        return False
    if expected_state == "storm":
        if ("storm" in pfcwd_stat[0]['status']) and \
                int(pfcwd_stat[0]['storm_detect_count']) > int(pfcwd_stat[0]['restored_count']):
            return True
    else:
        if ("storm" not in pfcwd_stat[0]['status']) and \
                int(pfcwd_stat[0]['storm_detect_count']) == int(pfcwd_stat[0]['restored_count']):
            return True
    return False


def _parse_pfcwd_stats(dut):
    """
    Parse 'show pfcwd stat' output into a lookup dictionary.

    Returns:
        dict: {(port, queue): {'status': str, 'storm_detect_count': int, 'restored_count': int}}
    """
    pfcwd_stat_output = dut.show_and_parse('show pfcwd stats')
    stats_dict = {}

    for item in pfcwd_stat_output:
        port, queue = item['queue'].split(':')
        storm_detect_count, restored_count = item['storm detected/restored'].split('/')
        stats_dict[(port, int(queue))] = {
            'status': item['status'],
            'storm_detect_count': int(storm_detect_count),
            'restored_count': int(restored_count)
        }

    return stats_dict


def _get_storm_test_ports(storm_hndle):
    """
    Extract list of (port, queue) tuples from storm handle.

    Returns:
        list: [(port, queue), ...]
    """
    ports = []
    for peer in storm_hndle.peer_params.keys():
        fanout_intfs = storm_hndle.peer_params[peer]['intfs'].split(',')
        device_conn = storm_hndle.fanout_graph[peer]['device_conn']
        queue_idx = storm_hndle.storm_handle[peer].pfc_queue_idx

        for intf in fanout_intfs:
            test_port = device_conn[intf]['peerport']
            ports.append((test_port, queue_idx))

    return ports


def verify_all_ports_pfc_storm_in_expected_state(dut, storm_hndle, expected_state, selected_test_ports,
                                                 baseline_counters=None, threshold_percentage=100,
                                                 stormed_ports_list=None, test_ports_info=None):
    """Verify if threshold percentage of ports reached expected PFC storm state."""
    if dut.facts['asic_type'] == 'vs':
        return True

    # Get all ports to check and current stats
    ports_to_check = _get_storm_test_ports(storm_hndle)

    # Filter to only ports with background traffic if selected_test_ports is provided
    if selected_test_ports:
        ports_to_check = [(p, q) for p, q in ports_to_check if p in selected_test_ports]
        logger.debug(f"Filtered to {len(ports_to_check)} ports with background traffic")

    # For restore, only check ports that actually stormed
    if expected_state == "restore" and stormed_ports_list:
        ports_to_check = [(p, q) for p, q in ports_to_check if p in stormed_ports_list]
        logger.info(f"Restore: checking {len(ports_to_check)}/{len(stormed_ports_list)} stormed ports")

    pfcwd_stats_dict = _parse_pfcwd_stats(dut)

    # Verify each port
    ports_in_expected_state = 0
    # Track per-port result so the duplicate-neighbor grouping below can recompute
    # both the numerator and denominator consistently.
    port_results = {}
    for test_port, queue_idx in ports_to_check:
        port_stats = pfcwd_stats_dict.get((test_port, queue_idx))

        if not port_stats:
            continue

        current_detect_count = port_stats['storm_detect_count']
        current_restored_count = port_stats['restored_count']
        current_status = port_stats['status']

        is_in_expected_state = False
        if expected_state == "storm":
            # For storm state verification, check if detect_count increased since baseline
            # OR if port is currently in storm status with detect_count >= baseline
            baseline_detect = baseline_counters.get(test_port, 0)
            if (current_detect_count > baseline_detect or
                    ("storm" in current_status and current_detect_count >= baseline_detect and
                     current_detect_count > current_restored_count)):
                logger.debug(f"Port {test_port} queue {queue_idx} has new storm detection "
                             f"(baseline={baseline_detect}, current={current_detect_count}, "
                             f"status={current_status})")
                is_in_expected_state = True
        else:  # restore
            if ("storm" not in current_status) and (current_detect_count == current_restored_count):
                is_in_expected_state = True

        port_results[test_port] = port_results.get(test_port, False) or is_in_expected_state

        if is_in_expected_state:
            ports_in_expected_state += 1
            if expected_state == "storm" and stormed_ports_list is not None and test_port not in stormed_ports_list:
                stormed_ports_list.append(test_port)
        else:
            logger.debug(f"Port {test_port}:{queue_idx} not in {expected_state} state")

    total_ports = len(ports_to_check)
    if total_ports == 0:
        logger.warning("No ports found to verify")
        return False

    # Some port types are assigned a single shared neighbor IP by design, so only one
    # of the ports sharing that IP can actually receive the routed PTF background
    # traffic and build the egress queue occupancy that PFCWD needs to declare a storm:
    #   * VLAN ports - on non-dualtor t0, setup_pfc_test assigns self.vlan_nw to every
    #     VLAN port and the DUT does a single ND/ARP lookup for it.
    #   * PortChannel members - parse_pc_list assigns the PortChannel's single BGP peer
    #     address to every member, so the DUT LAG-hashes the flow onto one member.
    # Counting each of those ports individually inflates the denominator and causes
    # false failures even though the fanout is pausing every physical link.
    #
    # To keep the numerator and denominator consistent, group ports of those types that
    # share a test_neighbor_addr and treat each group as one "effective" port (success =
    # any member reached the expected state). Routed interfaces get a unique neighbor
    # address each, so they always form single-port groups and are counted individually.
    # This adjustment only applies to the storm phase.
    if expected_state == "storm" and test_ports_info:
        shared_ip_types = ('vlan', 'portchannel')
        shared_ip_groups = {}
        standalone_ports = []
        seen_ports = set()
        for port, _queue_idx in ports_to_check:
            if port in seen_ports:
                continue
            seen_ports.add(port)
            info = test_ports_info.get(port, {}) or {}
            ip = info.get('test_neighbor_addr')
            port_type = info.get('test_port_type')
            if port_type in shared_ip_types and ip:
                shared_ip_groups.setdefault((port_type, ip), []).append(port)
            else:
                standalone_ports.append(port)

        # Only adjust when ports actually share a neighbor IP.
        if any(len(ports) > 1 for ports in shared_ip_groups.values()):
            effective_total = len(shared_ip_groups) + len(standalone_ports)
            effective_success = 0
            for _group_key, ports in shared_ip_groups.items():
                if any(port_results.get(p, False) for p in ports):
                    effective_success += 1
            for port in standalone_ports:
                if port_results.get(port, False):
                    effective_success += 1
            logger.info(
                "Adjusting for duplicate neighbor IPs: ports_in_expected_state %d->%d, "
                "total_ports %d->%d",
                ports_in_expected_state, effective_success, total_ports, effective_total)
            ports_in_expected_state = effective_success
            total_ports = effective_total

    success_percentage = (ports_in_expected_state / total_ports) * 100
    logger.info(f"{ports_in_expected_state}/{total_ports} ports ({success_percentage:.1f}%) "
                f"in '{expected_state}' state (threshold: {threshold_percentage}%)")

    return success_percentage >= threshold_percentage


def get_pfc_storm_baseline_counters(dut, storm_hndle):
    """Capture baseline storm detect counters to avoid false positives from stale counters."""
    baseline = {}
    if dut.facts['asic_type'] == 'vs':
        return baseline

    stats_dict = _parse_pfcwd_stats(dut)
    ports_to_check = _get_storm_test_ports(storm_hndle)

    for test_port, queue_idx in ports_to_check:
        port_stats = stats_dict.get((test_port, queue_idx))
        baseline[test_port] = port_stats['storm_detect_count'] if port_stats else 0
        logger.debug(f"Baseline {test_port}:{queue_idx} = {baseline[test_port]}")

    return baseline


def parser_show_pfcwd_stat(dut, select_port, select_queue):
    """
    CLI "show pfcwd stats" output:
    admin@bjw-can-7060-1:~$ show pfcwd stats
            QUEUE    STATUS    STORM DETECTED/RESTORED    TX OK/DROP    RX OK/DROP    TX LAST OK/DROP    RX LAST OK/DROP # noqa: E501
    -------------  --------  -------------------------  ------------  ------------  -----------------  ----------------- # noqa: E501
    Ethernet112:4       N/A                        2/2       100/100       100/100              100/0              100/0 # noqa: E501
    admin@bjw-can-7060-1:~$
    """
    logger.info("port {} queue {}".format(select_port, select_queue))
    pfcwd_stat_output = dut.show_and_parse('show pfcwd stats')

    pfcwd_stat = []
    for item in pfcwd_stat_output:
        port, queue = item['queue'].split(':')
        if port != select_port or int(queue) != int(select_queue):
            continue
        storm_detect_count, restored_count = item['storm detected/restored'].split('/')
        tx_ok_count, tx_drop_count = item['tx ok/drop'].split('/')
        rx_ok_count, rx_drop_count = item['rx ok/drop'].split('/')
        tx_last_ok_count, tx_last_drop_count = item['tx last ok/drop'].split('/')
        rx_last_ok_count, rx_last_drop_count = item['rx last ok/drop'].split('/')

        parsed_dict = {
            'port': port,
            'queue': queue,
            'status': item['status'],
            'storm_detect_count': storm_detect_count,
            'restored_count': restored_count,
            'tx_ok_count': tx_ok_count,
            'tx_drop_count': tx_drop_count,
            'rx_ok_count': rx_ok_count,
            'rx_drop_count': rx_drop_count,
            'tx_last_ok_count': tx_last_ok_count,
            'tx_last_drop_count': tx_last_drop_count,
            'rx_last_ok_count': rx_last_ok_count,
            'rx_last_drop_count': rx_last_drop_count
        }
        pfcwd_stat.append(parsed_dict)

    return pfcwd_stat


def pfcwd_show_status(duthost, output_string):
    """
    Get pfcwd status

    Args:
        duthost: AnsibleHost instance for DUT
        output_string: string to be printed

    Returns:
        pfcwd status
    """
    logger.debug("pfcwd_show_status: {}".format(output_string))

    cmd = "show pfc counters"
    cmd_response = duthost.shell(cmd, module_ignore_errors=True)
    logger.debug("execute cmd {} response: \n{}".format(cmd, cmd_response.get('stdout', None)))

    cmd = "show pfcwd config"
    cmd_response = duthost.shell(cmd, module_ignore_errors=True)
    logger.debug("execute cmd {} response: \n{}".format(cmd, cmd_response.get('stdout', None)))

    cmd = "show pfcwd stats"
    cmd_response = duthost.shell(cmd, module_ignore_errors=True)
    logger.debug("execute cmd {} response: \n{}".format(cmd, cmd_response.get('stdout', None)))

    cmd = "grep \"{}\" /var/log/syslog".format("PFC Watchdog")
    cmd_response = duthost.shell(cmd, module_ignore_errors=True)
    logger.debug("execute cmd {} response: \n{}".format(cmd, cmd_response.get('stdout', None)))

    return


def send_tx_egress(traffic_inst, action, verify, async_mode=False, pkt_count=None):
    """Send traffic from the Rx port toward the Tx (egress) port and optionally verify
    that the expected PFC watchdog action (forward/drop) is observed on egress."""
    logger.info("Check for egress {} on Tx port {} (verify={})".format(action, traffic_inst.pfc_wd_test_port, verify))
    dst_port = "[" + str(traffic_inst.pfc_wd_test_port_id) + "]"
    if action == "forward" and isinstance(traffic_inst.pfc_wd_test_port_ids, list):
        dst_port = "".join(str(traffic_inst.pfc_wd_test_port_ids)).replace(',', '')
    ptf_params = {'router_mac': traffic_inst.router_mac,
                  'vlan_mac': traffic_inst.vlan_mac,
                  'queue_index': traffic_inst.pfc_queue_index,
                  'pkt_count': pkt_count or traffic_inst.pfc_wd_test_pkt_count,
                  'port_src': traffic_inst.pfc_wd_rx_port_id[0],
                  'port_dst': dst_port,
                  'ip_dst': traffic_inst.pfc_wd_test_neighbor_addr,
                  'port_type': traffic_inst.port_id_to_type_map[traffic_inst.pfc_wd_rx_port_id[0]],
                  'wd_action': action if verify else "dontcare",
                  'ip_version': traffic_inst.ip_version}
    if traffic_inst.pfc_wd_rx_port_vlan_id is not None:
        ptf_params['port_src_vlan_id'] = traffic_inst.pfc_wd_rx_port_vlan_id
    if traffic_inst.pfc_wd_test_port_vlan_id is not None:
        ptf_params['port_dst_vlan_id'] = traffic_inst.pfc_wd_test_port_vlan_id
    log_format = datetime.datetime.now().strftime("%Y-%m-%d-%H:%M:%S")
    log_file = "/tmp/pfc_wd.PfcWdTest.{}.log".format(log_format)
    ptf_runner(traffic_inst.ptf, "ptftests", "pfc_wd.PfcWdTest", "ptftests", params=ptf_params,
               log_file=log_file, is_python3=True, async_mode=async_mode)


# Beside config_db.json, so that it survives a reboot and its mv back is a rename.
LAG_CONFIG_DB_BACKUP = "/etc/sonic/pfcwd_lag_config_db_backup.json"
# mktemp template beside config_db.json: a new file for every setup, which replaces config_db.json by a
# rename, never by a partial write.
LAG_CONFIG_DB_STAGED = "/etc/sonic/pfcwd_lag_config_db_staged.XXXXXX"


def _lag_up_on_member(duthost, portchannel, member):
    """True when the PortChannel is up and teamd has the member linked and selected."""
    if not duthost.is_interface_status_up(portchannel):
        return False
    state = duthost.get_port_channel_status(portchannel).get('ports', {}).get(member, {})
    return state.get('link', {}).get('up') is True and state.get('runner', {}).get('selected') is True


def shutdown_lag_members(duthost, selected_port, tbinfo, nbrhosts, ports, loganalyzer=None):
    """Shut down all LAG members except the selected port so that PFC watchdog
    testing runs over a single link while keeping the port-channel up
    (min-links=1).

    Multi-asic-aware: uses minigraph_portchannels (frontend port names on both
    single-asic and multi-asic) instead of config_facts['PORTCHANNEL_MEMBER']
    (which on multi-asic is keyed by asic-internal names like Ethernet1/1
    that don't match the frontend names in test_ports/vm_neighbors).

    teammgrd applies min_links only when it creates a LAG, so on single-asic
    DUTs with other members to shut, the running CONFIG_DB, with min_links
    lowered and the member shutdowns added, is staged in config_db.json and
    applied by config_reload, which recreates the LAG and keeps the runtime
    settings of earlier fixtures. The saved config_db.json is put back right
    after that reload, so a later reload or boot gets the original
    configuration, and the setup waits until the PortChannel is up on the
    selected port. Multi-asic DUTs and single-member LAGs keep the runtime
    edits through namespace-aware CLI/sonic-db-cli.

    Passing the `loganalyzer` fixture suppresses syslog analysis for the duration
    of the setup's reload, as in restore_original_config. The rollback's reload
    runs without it, so that it does not depend on syslog.
    """
    if ports[selected_port]['test_port_type'] != 'portchannel':
        return None, None, None

    dst_mgfacts = duthost.get_extended_minigraph_facts(tbinfo)
    portChannel = None
    portChannelMembers = []
    for pc_name, pc_meta in dst_mgfacts['minigraph_portchannels'].items():
        if selected_port in pc_meta.get('members', []):
            portChannel = pc_name
            portChannelMembers = list(pc_meta['members'])
            break
    if portChannel is None:
        return None, None, None

    # A backup left by an earlier run may be the only copy of the original config_db.json, and the saved file
    # may then be the staged one, which the teardown of any path reloads: stop before anything is changed.
    pytest_assert(not duthost.stat(path=LAG_CONFIG_DB_BACKUP)['stat']['exists'],
                  f"{LAG_CONFIG_DB_BACKUP} is left from an earlier run and may be the only copy of the "
                  "original config_db.json: restore or remove it before running this test again")

    vm_neighbors = dst_mgfacts['minigraph_neighbors']
    peer_device = vm_neighbors[portChannelMembers[0]]['name']
    peer_port = vm_neighbors[portChannelMembers[0]]['port']
    vm_host = nbrhosts[peer_device]['host']

    neigh_port_channel = None
    min_links = None
    if isinstance(vm_host, EosHost):
        neigh_port_channels = vm_host.eos_command(
            commands=['show port-channel | json'])['stdout'][0]["portChannels"]
        for po_name, po_config in neigh_port_channels.items():
            for member in po_config['activePorts']:
                if member == peer_port:
                    neigh_port_channel = po_name
                    # Save the peer LAG's *configured* min-links threshold so
                    # teardown can restore the exact original value. Do NOT use
                    # len(activePorts) here: the active-member count is not the
                    # configured threshold, and writing it back on cleanup leaves
                    # the cEOS LAG dirty (e.g. min-links=2 when it was 1). A later
                    # test that selects the same LAG and removes a member then
                    # keeps only one active member while the peer still requires
                    # two, so the LAG never comes up.
                    min_links = po_config.get('minLinks', 1)
                    logger.info(
                        "Peer LAG %s: activePorts=%s, configured minLinks=%s, saved min_links=%s",
                        neigh_port_channel, po_config['activePorts'],
                        po_config.get('minLinks'), min_links)
                    break

    # A fixture's teardown does not run when its setup fails, so undo the changes on any failure.
    peer_changed = backup_started = backup_made = running_changed = False
    try:
        if isinstance(vm_host, EosHost):
            peer_changed = True
            vm_host.eos_config(lines=['port-channel min-links 1'],
                               parents=[f'int {neigh_port_channel}'])

        if not duthost.is_multi_asic and len(portChannelMembers) > 1:
            # A runtime CONFIG_DB update of min_links is not applied to the running LAG, which
            # would then go down when the other members are shut.
            cmd_data = f'.PORTCHANNEL["{portChannel}"].min_links = "1"'
            for port in portChannelMembers:
                if port == selected_port:
                    continue
                cmd_data += f' | .PORT["{port}"].admin_status = "down"'
            backup_started = True
            duthost.shell(f"cp -p /etc/sonic/config_db.json {LAG_CONFIG_DB_BACKUP}")
            backup_made = True
            # Stage from the running CONFIG_DB (as 'config save' does) in a private directory that
            # is removed also when a step fails. The staged file gets the owner and mode of config_db.json
            # before anything is written to it, then replaces it by a rename.
            duthost.shell("d=$(mktemp -d) && trap 'rm -rf $d $s' EXIT && "
                          "sonic-cfggen -d --print-data > $d/running.json && "
                          f"s=$(mktemp {LAG_CONFIG_DB_STAGED}) && "
                          "chown --reference=/etc/sonic/config_db.json $s && "
                          "chmod --reference=/etc/sonic/config_db.json $s && "
                          f"jq '{cmd_data}' $d/running.json > $s && "
                          "mv $s /etc/sonic/config_db.json")
            running_changed = True
            config_reload(duthost, config_source='config_db', safe_reload=True,
                          check_intf_up_ports=True, wait_for_bgp=True,
                          ignore_loganalyzer=loganalyzer)
            # Only the reload needs the staged file: a later reload or boot gets the saved one.
            duthost.shell(f"mv {LAG_CONFIG_DB_BACKUP} /etc/sonic/config_db.json")
            # The reload's BGP wait covers only the sessions that FRR lists when it starts, so wait for the
            # PortChannel itself.
            pytest_assert(wait_until(120, 5, 0, _lag_up_on_member, duthost, portChannel, selected_port),
                          f"{portChannel} is not up on {selected_port} after the reload that isolates it")
            return vm_host, neigh_port_channel, min_links

        # Namespace-aware CLI option: '' on single-asic, '-n asicN' on multi-asic.
        ns = duthost.get_port_asic_instance(selected_port).cli_ns_option
        # Drop min-links to 1 so the LAG stays up while N-1 members are shut.
        running_changed = True
        duthost.shell(
            f"sonic-db-cli -s --authenticate {ns} CONFIG_DB hset 'PORTCHANNEL|{portChannel}' min_links 1")
        for port in portChannelMembers:
            if port == selected_port:
                continue
            duthost.shell(f"sudo config interface {ns} shutdown {port}")
    except BaseException:
        # Best effort, so that the original failure (also pytest's Failed) is the one raised.
        if peer_changed:
            try:
                vm_host.eos_config(lines=[f'port-channel min-links {min_links}'],
                                   parents=[f'int {neigh_port_channel}'])
            except BaseException:
                logger.exception("Failed to restore min-links of %s on %s", neigh_port_channel, peer_device)
        saved_restored = True
        if backup_made:
            try:
                # No backup left means that an earlier mv was done and only its reply was lost.
                duthost.shell(f"[ ! -e {LAG_CONFIG_DB_BACKUP} ] || "
                              f"mv {LAG_CONFIG_DB_BACKUP} /etc/sonic/config_db.json")
            except BaseException:
                saved_restored = False
                logger.exception("Failed to move %s back to /etc/sonic/config_db.json; not reloading the staged "
                                 "configuration", LAG_CONFIG_DB_BACKUP)
        elif backup_started:
            try:
                # Only this attempt's copy can be there: config_db.json itself was not changed yet.
                duthost.shell(f"rm -f {LAG_CONFIG_DB_BACKUP}")
            except BaseException:
                logger.exception("Failed to remove %s", LAG_CONFIG_DB_BACKUP)
        if running_changed and saved_restored:
            try:
                # No syslog ignore marks: placing one waits for syslog, which may be what failed.
                config_reload(duthost, config_source='config_db', safe_reload=True,
                              check_intf_up_ports=True, wait_for_bgp=True)
            except BaseException:
                logger.exception("Failed to reload the original DUT configuration")
        raise

    return vm_host, neigh_port_channel, min_links


def restore_original_config(duthost, selected_port, vm_host, neigh_port_channel, min_links, ports,
                            loganalyzer=None):
    """Revert LAG/min-links edits made by shutdown_lag_members.

    shutdown_lag_members changes the running CONFIG_DB only (it puts the saved
    config_db.json back right after its own reload), so config_reload from the
    on-disk config_db brings members back up and restores the original
    min_links, also when restoring the peer fails.

    Passing the `loganalyzer` fixture suppresses syslog analysis for the duration of the
    reload, which bounces containers and makes monit's memory_checker probe log benign
    ERRs for containers that are momentarily gone.
    """
    if ports[selected_port]['test_port_type'] != 'portchannel':
        return

    try:
        if isinstance(vm_host, EosHost):
            vm_host.eos_config(lines=[f'port-channel min-links {min_links}'],
                               parents=[f'int {neigh_port_channel}'])
    finally:
        config_reload(duthost, config_source='config_db', safe_reload=True,
                      check_intf_up_ports=True, wait_for_bgp=True,
                      ignore_loganalyzer=loganalyzer)


def _is_multi_member_lag(duthost, port, ports):
    if ports[port]['test_port_type'] != 'portchannel':
        return False
    pc_members = duthost.config_facts(
        host=duthost.hostname, source="persistent"
    )['ansible_facts'].get('PORTCHANNEL_MEMBER', {})
    return any(port in members and len(members) > 1 for members in pc_members.values())


@pytest.fixture(scope='module')
def manage_lag_config(duthosts, enum_rand_one_per_hwsku_frontend_hostname, tbinfo, nbrhosts, setup_pfc_test):
    """LAG config resource manager for PFCwd tests.

    Setup: shuts down extra LAG members so only the selected port remains active.
    Teardown: restores the original config_db; runs even on test failure.
    Yields (vm_host, neigh_port_channel, min_links). Skips setup/teardown when
    the selected port is not in a multi-member portchannel.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    ports = setup_pfc_test['selected_test_ports']
    port = list(ports.keys())[0]

    if not _is_multi_member_lag(duthost, port, ports):
        yield None, None, None
        return

    vm_host, neigh_port_channel, min_links = shutdown_lag_members(
        duthost, port, tbinfo, nbrhosts, ports)
    try:
        yield vm_host, neigh_port_channel, min_links
    finally:
        restore_original_config(duthost, port, vm_host, neigh_port_channel, min_links, ports)


def get_pfc_poll_interval(duthost):
    """The PFC_WD|GLOBAL POLL_INTERVAL in CONFIG_DB in ms, or None if unset; single-ASIC DUTs only."""
    value = redis_hget(duthost, "CONFIG_DB", "PFC_WD|GLOBAL", "POLL_INTERVAL")
    return int(value) if value else None


# The timer ranges sonic-pfcwd.yang allows.
PFCWD_YANG_RANGES = {"detection_time": (100, 5000), "restoration_time": (100, 60000)}


def usable_timer_ranges(duthost, hardware):
    """
    {"detection_time": (lo, hi), "restoration_time": (lo, hi)} ms: the sonic-pfcwd.yang range, narrowed in hardware
    mode by the range STATE_DB publishes; with none published, the YANG range.
    """
    ranges = dict(PFCWD_YANG_RANGES)
    limits = get_pfcwd_hw_timer_limits(duthost) if hardware else None
    for field, name in (("detection_time", "detection"), ("restoration_time", "restoration")):
        if limits:
            low, high = ranges[field]
            ranges[field] = (max(low, limits[name + "_min"]), min(high, limits[name + "_max"]))
    return ranges


def timers_outside_message(ranges, **timers):
    """For timers such as detection_time=[ms, ...], a skip message naming the usable range one is outside, or None."""
    for field, values in sorted(timers.items()):
        low, high = ranges[field]
        outside = [ms for ms in values if not low <= ms <= high]
        if outside:
            return "{} {} ms is outside the usable range {}-{} ms".format(field, outside, low, high)
    return None


PFCWD_PROGRAM_TIMEOUT = 60


# orchagent's poll interval when PFC_WD|GLOBAL has none (PFC_WD_POLL_MSECS).
ORCH_DEFAULT_POLL_MS = 100


def pfcwd_cli(duthost, cmd):
    """Run a command; return its exit code and its stdout and stderr together."""
    result = duthost.shell(cmd, module_ignore_errors=True)
    return result["rc"], result["stdout"] + result["stderr"]


def set_pfcwd_poll_interval_or_default(duthost, interval):
    """
    'pfcwd interval' with interval, or orchagent's default when it is None: the software watchdog keeps the last
    interval it was given even after the field goes. Returns the CLI's exit code and output.
    """
    return pfcwd_cli(duthost, "pfcwd interval {}".format(interval or ORCH_DEFAULT_POLL_MS))


def port_qos_map(duthost, port):
    """The port's CONFIG_DB PORT_QOS_MAP row, or None when it has none. A failed read fails the case."""
    key = "PORT_QOS_MAP|{}".format(port)
    exists = duthost.shell("sonic-db-cli CONFIG_DB EXISTS '{}'".format(key), module_ignore_errors=True)
    pytest_assert(exists["rc"] == 0 and exists["stdout"].strip() in ("0", "1"), "could not read CONFIG_DB {}: rc {}, "
                  "{}".format(key, exists["rc"], exists["stderr"] or exists["stdout"]))
    if exists["stdout"].strip() == "0":
        return None
    fields = redis_hgetall(duthost, "CONFIG_DB", key)
    pytest_assert(fields, "CONFIG_DB {} exists but could not be read".format(key))
    return fields


def watched_priorities(qos_map):
    """The priorities the watchdog watches and PFC pauses: in both pfc_enable and pfcwd_sw_enable."""
    def tcs(value):
        return {tc.strip() for tc in (value or "").split(",") if tc.strip()}
    if not qos_map:
        return []
    return sorted(tcs(qos_map.get("pfc_enable")) & tcs(qos_map.get("pfcwd_sw_enable")), key=int)


def watched_ports(duthost):
    """Front-panel ports with a watched priority, in port order."""
    qos_maps = json.loads(duthost.shell("sonic-cfggen -d --var-json PORT_QOS_MAP")["stdout"] or "{}")
    return sorted((port for port, fields in qos_maps.items()
                   if watched_priorities(fields) and port.startswith("Ethernet") and port[8:].isdigit()),
                  key=lambda port: int(port[8:]))


def pfcwd_hw_state(duthost, port):
    return redis_hgetall(duthost, "STATE_DB", "PFC_WD_HW_STATE|{}".format(port))


def wait_pfcwd_hw_programmed(duthost, port, timeout=PFCWD_PROGRAM_TIMEOUT, **expected):
    """Wait for the hardware watchdog to report the port configured with the expected fields."""
    def programmed():
        state = pfcwd_hw_state(duthost, port)
        return state.get("status") == "configured" and all(state.get(k) == str(v) for k, v in expected.items())
    pytest_assert(wait_until(timeout, 2, 0, programmed), "{} is not configured with {} by the hardware watchdog: "
                  "{}".format(port, expected, pfcwd_hw_state(duthost, port)))


def start_pfcwd(duthost, port, detection_ms, restoration_ms, hardware=None, action="drop", platform=None,
                timeout=PFCWD_PROGRAM_TIMEOUT):
    """'pfcwd start' on the port; with hardware True or False, also wait until that watchdog watches it."""
    start_wd_on_ports(duthost, port, restoration_ms, detection_ms, action)
    if hardware is None:
        return
    queues = ["COUNTERS:{}".format(duthost.get_queue_oid(port, tc))
              for tc in watched_priorities(port_qos_map(duthost, port))]
    pytest_assert(queues, "{} has no priority in both pfc_enable and pfcwd_sw_enable to watch".format(port))
    if hardware:
        reported = platform.reported_detection_time(detection_ms) if platform is not None else None
        expected = {} if reported is None else {"hw_detection_time": reported}
        wait_pfcwd_hw_programmed(duthost, port, timeout, **expected)
        # sonic-swss#4854 marks each watched queue operational at start; without it the storm counts stay empty.
        if not wait_until(10, 1, 0, lambda: all(redis_hget(duthost, "COUNTERS_DB", queue, "PFC_WD_STATUS") ==
                                                "operational" for queue in queues)):
            pytest.skip("the hardware watchdog publishes no queue counters on {}: needs "
                        "https://github.com/sonic-net/sonic-swss/pull/4854".format(duthost.hostname))
        return
    pytest_assert(wait_until(timeout, 2, 0, lambda: all(
        redis_hget(duthost, "COUNTERS_DB", queue, "PFC_WD_STATUS") for queue in queues)),
        "the software watchdog does not watch every queue of {} after pfcwd start".format(port))


def get_stormed_queues(dut):
    """
    Return the list of queues currently in the 'stormed' state per 'show pfcwd stats'.
    """
    stats = dut.show_and_parse("show pfcwd stats")
    return [entry["queue"] for entry in stats
            if str(entry.get("status", "")).strip().lower() == "stormed"]


def get_hw_pfcwd_ports(dut):
    """
    Return the STATE_DB PFC_WD_HW_STATE keys, one per port orchagent still runs the hardware watchdog on.
    """
    keys = []
    for asic in dut.asics:
        output = asic.run_sonic_db_cli_cmd("STATE_DB KEYS 'PFC_WD_HW_STATE|*'")["stdout_lines"]
        keys.extend(line.strip() for line in output if line.strip())
    return keys


def stop_pfcwd_safely(dut, timeout=30, poll_interval=2):
    """
    Stop PFC watchdog after waiting for all queues to leave the stormed state.

    This helper waits for the storm to clear, stops PFCWD, then waits for orchagent
    to remove the hardware watchdog from every port when it is the running mechanism.
    """
    def _no_storms():
        stormed = get_stormed_queues(dut)
        if stormed:
            logger.info("Waiting for PFCWD queues to leave stormed state: {}".format(stormed))
        return not stormed

    if not wait_until(timeout, poll_interval, 0, _no_storms):
        logger.warning("PFCWD queues still stormed after {}s: {}; stopping anyway"
                       .format(timeout, get_stormed_queues(dut)))
    result = dut.shell("pfcwd stop", module_ignore_errors=True)
    # A refused stop leaves every port watched with its old action, so the next start fails far
    # from the cause. A queue that never restores usually means a fanout storm was left running.
    pytest_assert(result["rc"] == 0 and "stormed state" not in result["stderr"],
                  "pfcwd stop failed (rc {}), queues stormed after {}s: {}".format(
                      result["rc"], timeout, (result["stderr"] or result["stdout"]).strip()))

    # The hardware watchdog keeps one switch-wide action until its last port is gone, so a start before
    # the stop drains is refused. Software mode never clears PFC_WD_HW_STATE, so it is not waited on.
    if get_pfcwd_recovery_mode(dut) != HARDWARE:
        return
    if not wait_until(timeout, poll_interval, 0, lambda: not get_hw_pfcwd_ports(dut)):
        logger.warning("Hardware PFCWD still configured {}s after stop: {}"
                       .format(timeout, get_hw_pfcwd_ports(dut)))
