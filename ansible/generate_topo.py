#!/usr/bin/env python3

from collections import defaultdict, namedtuple
import copy
from typing import Any, Dict, List, Tuple, Union
from ipaddress import IPv4Network, IPv6Network, IPv4Address
import click
import jinja2

PTF_BACKPLANE_IPV4 = "10.10.246.254"
# current PTF subnet is  10.10.246.0/22
PTF_BACKPLANE_IPV4_LOWER_BOUND = "10.10.244.1"
PTF_BACKPLANE_IPV4_UPPER_BOUND = "10.10.247.254"
PTF_BACKPLANE_IPV4_DEFAULT_START = "10.10.246.1"
backplane_additional_offset_ipv4 = 0
PTF_BACKPLANE_IPV6 = "fc0a::ff"
backplane_additional_offset_ipv6 = 0


class LagPort(set):
    def __init__(self, *ports):
        super().__init__(ports)


class PortList(list):
    def __init__(self, *lag_ports: Union[LagPort, int]):
        super().__init__(lag_ports)

    def __contains__(self, key):
        if super().__contains__(key):
            return True
        return any([key in lag_port for lag_port in self if isinstance(lag_port, LagPort)])


class LagLink(set):
    def __init__(self, *links):
        super().__init__(links)


class LinkList(list):
    def __init__(self, *lag_links: Union[LagLink, int]):
        super().__init__(lag_links)

    def __contains__(self, key):
        if super().__contains__(key):
            return True
        return any([key in lag_link for lag_link in self if isinstance(lag_link, LagLink)])


Breakout = namedtuple('Breakout', ['port', 'index'])

# Define the roles for the devices in the topology
roles_cfg = {
    "t0": {
        "asn": 65100,
        "asn_v6": 4200000000,
        "downlink": None,
        "uplink": {"role": "t1", "asn": 64600, "asn_v6": 4200100000, "asn_increment": 0},
        "peer": {"role": "pt0", "asn": 65100, "asn_v6": 64620, "asn_increment": 1},
    },
    "t1": {
        "asn": 4200100000,
        "asn_v6": 4200100000,
        "downlink": {"role": "t0", "asn": 4200000000, "asn_v6": 4200000000, "asn_increment": 1},
        "uplink": {"role": "t2", "asn": 4200200000, "asn_v6": 4200200000, "asn_increment": 0},
        "peer": {"role": "pt1", "asn": 65100, "asn_v6": 65100, "asn_increment": 1},
    },
    "lt2": {
        "asn": 4200100000,
        "asn_v6": 4200100000,
        "downlink": {"role": "t1", "asn": 4200000000, "asn_v6": 4200000000, "asn_increment": 0, "num_lags": 1},
        "uplink": {"role": "ut2", "asn": 4200200000, "asn_v6": 4200200000, "asn_increment": 0},
        "fabric": {"role": "ft2", "asn": 4200100000, "asn_v6": 4200100000, "asn_increment": 0},
        "peer": None
    },
    "t2": {
        "asn": 4200200000,
        "asn_v6": 4200200000,
        "downlink": {"role": "t1", "asn": 4200100000, "asn_v6": 4200100000, "asn_increment": 1},
        "uplink": None,
        "peer": {"role": "pt1", "asn": 65000, "asn_v6": 65000, "asn_increment": 1},
    },
}

# Backend (BT) neighbor role definitions. These are referenced by the
# "downlink_role_ports" setting in hw_port_cfg, which assigns specific downlink
# panel ports to backend neighbors instead of the DUT role's default downlink.
backend_roles_cfg = {
    "bt0": {"role": "bt0", "asn": 4200000000, "asn_v6": 4200000000, "asn_increment": 1},
    "bt1": {"role": "bt1", "asn": 4200100000, "asn_v6": 4200100000, "asn_increment": 1},
    "bt2": {"role": "bt2", "asn": 4200200000, "asn_v6": 4200200000, "asn_increment": 1},
}

hw_port_cfg = {
    'default':          {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "panel_port_step": 1},
    'c256':             {"ds_breakout": 8, "us_breakout": 8, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': [8, 10, 12, 14, 16, 18, 20, 22, 40, 42, 44, 46, 48, 50, 52, 54],
                         'peer_ports': [64, 65],
                         'skip_ports': [p for p in range(64) if p % 2 != 0],
                         "panel_port_step": 2},
    'c224o8':           {"ds_breakout": 8, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': [12, 16, 44, 48],
                         'peer_ports': [],
                         'skip_ports': [p for p in range(64) if p % 2 != 0],
                         "panel_port_step": 2},
    'o128t0':           {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': list(range(16)),
                         'peer_ports': [64, 65],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'o128t1':           {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': [],
                         'peer_ports': [],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'o128t2':           {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': [],
                         'peer_ports': [64, 65],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'c256-sparse':      {"ds_breakout": 8, "us_breakout": 8, "ds_link_step": 8, "us_link_step": 8,
                         'uplink_ports': [8, 10, 12, 14, 16, 18, 20, 22, 40, 42, 44, 46, 48, 50, 52, 54],
                         'peer_ports': [64, 65],
                         'skip_ports': [p for p in range(64) if p % 2 != 0],
                         "panel_port_step": 2},
    'c224o8-sparse':    {"ds_breakout": 8, "us_breakout": 2, "ds_link_step": 8, "us_link_step": 2,
                         'uplink_ports': [12, 16, 44, 48],
                         'peer_ports': [],
                         'skip_ports': [p for p in range(64) if p % 2 != 0] + [16, 44, 48],
                         "panel_port_step": 2},
    'o128-sparse':      {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 2,
                         "panel_port_step": 1},
    'c512s2':           {"ds_breakout": 8, "us_breakout": 8, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': list(range(8, 24)) + list(range(40, 56)),
                         'peer_ports': [64, 65],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'c512s2-sparse':    {"ds_breakout": 8, "us_breakout": 8, "ds_link_step": 8, "us_link_step": 8,
                         'uplink_ports': list(range(8, 24)) + list(range(40, 56)),
                         'peer_ports': [64, 65],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'c448o16':          {"ds_breakout": 8, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': PortList(12, 13, 16, 17, 44, 45, 48, 49),
                         'peer_ports': [],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'c448o16-lag':      {"ds_breakout": 8, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': PortList(LagPort(12), 13, 16, 17, 44, 45, 48, 49),
                         'peer_ports': [],
                         'skip_ports': [],
                         "panel_port_step": 1},
    'c448o16-sparse':   {"ds_breakout": 8, "us_breakout": 2, "ds_link_step": 8, "us_link_step": 2,
                         'uplink_ports': [12, 13, 16, 17, 44, 45, 48, 49],
                         'peer_ports': [],
                         'skip_ports': [16, 17, 44, 45, 48, 49],
                         "panel_port_step": 1},
    'c448o16-lag-sparse':   {"ds_breakout": 8, "us_breakout": 2, "ds_link_step": 8, "us_link_step": 2,
                             'uplink_ports': PortList(LagPort(12), 13, 16, 17, 44, 45, 48, 49),
                             'peer_ports': [],
                             'skip_ports': [13, 16, 17, 44, 45, 48, 49],
                             "panel_port_step": 1},
    'o256-u32d224lt2':  {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': PortList(*list(range(45, 61))),
                         'peer_ports': [],
                         'skip_ports': PortList(126, 127),
                         'continuous_vms': True,
                         "panel_port_step": 1},
    'o128lt2':          {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': PortList(45, 46, 47, 48, 49, 50, 51, 52),
                         'peer_ports': [],
                         'skip_ports': PortList(63),
                         'continuous_vms': True,
                         "panel_port_step": 1},
    'p32o64lt2':        {"ds_breakout": 2, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': PortList(45, 49, 46, 50),
                         'skip_ports': PortList(11, 12, 13, 14, 27, 28, 29, 30),
                         "fabric_breakout": 1,
                         'fabric_ports': PortList(
                                 *[p for p in range(0, 32)]
                                 ),
                         'peer_ports': [],
                         'continuous_vms': True,
                         "panel_port_step": 1},
    'p16v64f2':        {"ds_breakout": 4, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                        'uplink_ports': PortList(*list(range(0, 16))),
                        'lag_list': LinkList(LagLink(0, 1), LagLink(2, 3), LagLink(4, 5), LagLink(6, 7),
                                             LagLink(8, 9), LagLink(10, 11), LagLink(12, 13), LagLink(14, 15)),
                        'skip_ports': [],
                        'peer_ports': [],
                        'continuous_vms': True,
                        'panel_port_step': 1,
                        "link_based": True},
    'p32v128f2':        {"ds_breakout": 4, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         'uplink_ports': PortList(*list(range(0, 32))),
                         'lag_list': LinkList(LagLink(8, 9), LagLink(10, 11), LagLink(12, 13), LagLink(14, 15),
                                              LagLink(16, 17), LagLink(18, 19), LagLink(20, 21), LagLink(22, 23)),
                         'skip_ports': PortList(*list(range(0, 8)), *list(range(24, 32))),
                         'skip_links': (
                                        [link for port in range(32, 64)
                                         for link in [32 + (port - 32) * 4 + 2, 32 + (port - 32) * 4 + 3]]),
                         'peer_ports': [],
                         'continuous_vms': True,
                         'panel_port_step': 1,
                         "link_based": True},
    'p20o24f2':          {"ds_breakout": 1, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                          'uplink_ports': PortList(*list(range(20, 32))),
                          "lag_list": LinkList(
                                LagLink(0, 1), LagLink(2, 3), LagLink(4, 5), LagLink(6, 7), LagLink(8, 9),
                                LagLink(10, 11), LagLink(12, 13), LagLink(14, 15), LagLink(16, 17), LagLink(18, 19),
                                LagLink(24), LagLink(26), LagLink(28), LagLink(30),
                                LagLink(32), LagLink(34), LagLink(36), LagLink(38)),
                          'skip_ports': PortList(*list(range(20, 22)), *list(range(30, 32))),
                          'skip_links': [link for port in range(22, 30) for link in [20 + (port - 20) * 2 + 1]],
                          'peer_ports': [],
                          'continuous_vms': True,
                          "panel_port_step": 1,
                          "link_based": True},
    'p32o64f2':          {"ds_breakout": 1, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                          'uplink_ports': PortList(*list(range(32, 64))),
                          "lag_list": LinkList(
                                LagLink(0, 1), LagLink(2, 3), LagLink(4, 5), LagLink(6, 7), LagLink(8, 9),
                                LagLink(16, 17), LagLink(18, 19), LagLink(20, 21), LagLink(22, 23), LagLink(24, 25),
                                LagLink(56), LagLink(58), LagLink(60), LagLink(62),
                                LagLink(64), LagLink(66), LagLink(68), LagLink(70)),
                          'skip_ports': PortList(*list(range(10, 16)), *list(range(26, 44)), *list(range(52, 64))),
                          'skip_links': [link for port in range(44, 52) for link in [32 + (port - 32) * 2 + 1]],
                          'peer_ports': [],
                          'continuous_vms': True,
                          "panel_port_step": 1,
                          "link_based": True},
    'd508u1s2':         {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [508],
                         "peer_ports": [509, 510],
                         "skip_ports": [],
                         "panel_port_step": 1},
    'd32u1s2':          {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [508],
                         "peer_ports": [509, 510],
                         # Reduced from d508u1s2: keep only the 1st and 25th downlink port of every
                         # 32-port block (i.e. p % 32 in {0, 24}), giving 32 T0 downlinks total.
                         "skip_ports": [p for p in range(508) if p % 32 not in (0, 24)],
                         "panel_port_step": 1},
    # t1-isolated with 32 downlinks only (no uplinks, no peers).
    # Panel ports 0..127 (16 blocks of 8). Keep p % 8 in {0, 6} → 32 host interfaces
    # (i.e. 1st and 7th port of every 8-port block).
    # NOTE: skip_ports range (128) is tied to the intended `-c 128` invocation; if you
    # invoke generate_topo.py with a different `-c`, edit this range to match.
    'd32':              {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [],
                         "peer_ports": [],
                         "skip_ports": [p for p in range(128) if p % 8 not in (0, 6)],
                         "panel_port_step": 1},
    # t0-isolated 32 DL / 32 UL / 2 peer "mix" layout.
    # 16 interleaved super-blocks of 12 panel ports (4 groups of 3). Within each super-block
    # keep groups 1 and 4 (offsets 0..2 and 9..11) and skip groups 2 and 3 (offsets 3..8).
    # Within every kept group of 3: 1st port (offset 0/9) = downlink (host interface on t0),
    # 3rd port (offset 2/11) = uplink (T1 VM); middle port (offset 1/10) is skipped.
    # 16 * 2 = 32 DL, 16 * 2 = 32 UL.
    # 2 peer (pt0) VMs at panel ports 192, 193 (appended after the 192-port main range).
    # NOTE: the range(192) literals are tied to the intended `-c 192` invocation
    # (peer_ports are appended after panel_port_count, not included in it);
    # update them if `-c` changes.
    'd32u32s2-mix':     {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [p for p in range(192) if p % 12 in (2, 11)],
                         "peer_ports": [192, 193],
                         "skip_ports": [p for p in range(192) if p % 12 not in (0, 2, 9, 11)],
                         "panel_port_step": 1},
    # t1-isolated with 28 downlinks + 4 uplinks (no peers) on a 32-port device.
    # Panel ports 0..27 = T0 downlinks; panel ports 28..31 = T2 uplinks.
    'd28u4':            {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [28, 29, 30, 31],
                         "peer_ports": [],
                         "skip_ports": [],
                         "panel_port_step": 1},
    # t1 with 96 backend downlinks + 4 T2 uplinks on a 28-port device.
    # The middle 4 panel ports (12..15) have no breakout and connect to T2
    # (SpineRouter), while the other 24 panel ports use 4-port breakout for the
    # backend downlinks: 60 BT0 links (ports 0..11, 16..18), 32 BT1 links
    # (ports 19..26) and 4 BT2 links (port 27).
    'd96u4':            {"ds_breakout": 4, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [12, 13, 14, 15],
                         "uplink_role": {"role": "t2", "asn": 65200, "asn_v6": 65200,
                                         "asn_increment": 0},
                         "peer_ports": [],
                         "skip_ports": [],
                         "downlink_role_ports": {
                             "bt0": list(range(0, 12)) + list(range(16, 19)),
                             "bt1": list(range(19, 27)),
                             "bt2": [27],
                         },
                         "panel_port_step": 1},
    # t0-isolated backend with 960 x 200G downlinks + 16 x 800G uplinks on a dual TH6 / 2-ASIC device.
    # Panel port -> role mapping (verified against the physical DUT `show interfaces status`):
    #   * Uplinks (T1): front-panel etp1..8, 2x800G each -> 16 x 800G uplinks
    #     (aliases etp1a..etp8b, Ethernet0..60; us_breakout=2 -> link ids 0..15).
    #   * Downlinks (host ifs): cages 9..16, 120x200G each -> 960 x 200G downlinks
    #     (aliases Eth9/1..Eth16/120, Ethernet64..1023; ds_breakout=120 -> link ids 16..975).
    #   * Peers (PT0): front-panel etp17..18, 4x25G breakout each -> 8 x 25G peer links
    #     (aliases etp17a..etp18d, Ethernet1024..1031; appended peer ports -> link ids 976..983).
    # This is a 2-ASIC device (num_asics: 2). Consecutive downlink cages alternate ASIC
    # (cage 9 -> asic0, cage 10 -> asic1, ...), so the host interfaces are grouped into
    # per-ASIC VLANs (a VLAN cannot span ASIC namespaces on multi-ASIC SONiC).
    # Invoke with `-c 16` (8 uplink + 8 downlink panel ports; peers appended).
    'd960u16s8':        {"ds_breakout": 120, "us_breakout": 2, "ds_link_step": 1, "us_link_step": 1,
                         "num_asics": 2,
                         "uplink_ports": [0, 1, 2, 3, 4, 5, 6, 7],
                         "peer_ports": [16, 17, 18, 19, 20, 21, 22, 23],
                         "skip_ports": [],
                         "panel_port_step": 1},
    # t0-isolated on a 64-port 2-ASIC device whose two front-end ASICs are not connected to each
    # other (msft_two_asic_isolated_vs virtual switch). Each ASIC owns 32 contiguous panel ports
    # (asic0: 0..31, asic1: 32..63) and is laid out as an independent T0:
    #   * ASIC ports 0..23  -> host interfaces, in per-ASIC VLANs
    #   * ASIC ports 24..27 -> T1 uplinks
    #   * ASIC ports 28..31 -> PT0 peers
    # Invoke with `-c 64`. The -asic0/-asic1 variants only cable one ASIC and skip the other one.
    'd48u8s8-2asic':    {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "num_asics": 2,
                         "ports_per_asic": 32,
                         "uplink_ports": [24, 25, 26, 27, 56, 57, 58, 59],
                         "peer_ports": [28, 29, 30, 31, 60, 61, 62, 63],
                         "skip_ports": [],
                         "panel_port_step": 1},
    'd24u4s4-asic0':    {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [24, 25, 26, 27],
                         "peer_ports": [28, 29, 30, 31],
                         "skip_ports": list(range(32, 64)),
                         "panel_port_step": 1},
    'd24u4s4-asic1':    {"ds_breakout": 1, "us_breakout": 1, "ds_link_step": 1, "us_link_step": 1,
                         "uplink_ports": [56, 57, 58, 59],
                         "peer_ports": [60, 61, 62, 63],
                         "skip_ports": list(range(0, 32)),
                         "panel_port_step": 1},
}

overwrite_file_name = {
    'lt2': {
        'p32o64': "lt2-p32o64",
        'o128': "lt2-o128",
        'o256-u32d224': "lt2-o256-u32d224",
    },
    't0': {
        'f2': "t0-f2-d40u8",
        # The auto-named output for the d32u32s2-mix variant would collide with any
        # non-mix d32u32s2 layout. Pin a distinct -mix suffix so testbeds can target it.
        'isolated-mix': "t0-isolated-d32u32s2-mix",
        # 2-ASIC isolated layouts share port counts, so pin the ASIC suffix.
        'isolated-2asic': "t0-isolated-d48u8s8-2asic",
        'isolated-asic0': "t0-isolated-d24u4s4-asic0",
        'isolated-asic1': "t0-isolated-d24u4s4-asic1",
    }
}

vlan_group_cfgs = [
    {"name": "one_vlan_a", "vlan_count": 1,
        "v4_prefix": "192.168.0.0/21", "v6_prefix": "fc02:1000::0/64"},
    {"name": "two_vlan_a", "vlan_count": 2,
        "v4_prefix": "192.168.0.0/22", "v6_prefix": "fc02:100::0/64"},
    {"name": "four_vlan_a", "vlan_count": 4,
        "v4_prefix": "192.168.0.0/22", "v6_prefix": "fc02:100::0/64"},
]

VLAN_RESERVED_V4_RANGE = IPv4Network("192.168.0.0/21")


# Utility functions to calculate IP addresses
def calc_ipv4_pair(subnet_str, port_id):
    subnet = IPv4Network(subnet_str)
    return (str(subnet.network_address + 2*port_id), str(subnet.network_address + 2*port_id + 1))


def calc_ipv6_pair(subnet_str, port_id):
    subnet = IPv6Network(subnet_str)
    return (str(subnet.network_address + 4*port_id+1), str(subnet.network_address + 4*port_id + 2))


def calc_ipv4(subnet_str, port_id):
    subnet = IPv4Network(subnet_str)
    return str(subnet.network_address + port_id)


def calc_ipv6(subnet_str, port_id):
    subnet = IPv6Network(subnet_str)
    return str(subnet.network_address + port_id)


class VM:
    """ Class to represent a VM in the topology """
    def __init__(self,
                 link_id: int,
                 vm_id: int,
                 name_id: int,
                 tornum: int,
                 dut_asn: int,
                 dut_asn_v6: int,
                 role_cfg: Dict[str, Any],
                 ip_offset: int = None,
                 num_lags=0):

        self.role = role_cfg["role"]

        # IDs of the VM
        self.link_id = link_id
        self.vm_offset = vm_id
        self.ip_offset = vm_id if ip_offset is None else ip_offset
        self.name = f"ARISTA{name_id:02d}{self.role.upper()}"  # noqa: E231
        self.tornum = tornum

        # VLAN configuration
        self.vlans = link_id

        # BGP configuration
        self.asn = role_cfg["asn"]
        self.asn_v6 = role_cfg["asn_v6"]
        self.peer_asn = dut_asn
        self.peer_asn_v6 = dut_asn_v6

        # IP addresses
        self.dut_intf_ipv4, self.pc_intf_ipv4 = calc_ipv4_pair(
            "10.0.0.0", self.ip_offset)
        self.dut_intf_ipv6, self.pc_intf_ipv6 = calc_ipv6_pair(
            "FC00::", self.ip_offset)
        self.loopback_ipv4 = calc_ipv4("100.1.0.0", self.ip_offset+1)
        self.loopback_ipv6 = calc_ipv6(
            "2064:100::", (self.ip_offset+1) * 2**64)

        # Set lags
        self.num_lags = num_lags

        # Backplane IPs
        global backplane_additional_offset_ipv4
        self.bp_ipv4 = calc_ipv4(
            PTF_BACKPLANE_IPV4_DEFAULT_START, self.ip_offset+1+backplane_additional_offset_ipv4)
        if self.bp_ipv4 == PTF_BACKPLANE_IPV4:
            backplane_additional_offset_ipv4 = 1
            self.bp_ipv4 = calc_ipv4(
                PTF_BACKPLANE_IPV4_DEFAULT_START, self.ip_offset+1+backplane_additional_offset_ipv4)
        # Ensure backplane IP is within the allowed range
        # Default [10.10.246.1 ---- 10.10.247.254], once crossed the upper bound, it will be starting from
        # lower bound [10.10.244.1 -- 10.10.245.255]. If the backplane IP reaches to 10.10.246.1 again. that
        # means the range is exhausted.
        if IPv4Address(self.bp_ipv4) > IPv4Address(PTF_BACKPLANE_IPV4_UPPER_BOUND):
            diff = int(IPv4Address(self.bp_ipv4)) - int(IPv4Address(PTF_BACKPLANE_IPV4_UPPER_BOUND))
            self.bp_ipv4 = IPv4Address(PTF_BACKPLANE_IPV4_LOWER_BOUND) + diff - 1
            if self.bp_ipv4 >= IPv4Address(PTF_BACKPLANE_IPV4_DEFAULT_START):
                assert False, "Backplane IP address exceeds the allowed range"

        global backplane_additional_offset_ipv6
        self.bp_ipv6 = calc_ipv6(
            "fc0a::1", (self.ip_offset+1+backplane_additional_offset_ipv6))
        if self.bp_ipv6 == PTF_BACKPLANE_IPV6:
            backplane_additional_offset_ipv6 = 1
            self.bp_ipv6 = calc_ipv6(
                "fc0a::1", self.ip_offset+1+backplane_additional_offset_ipv6)


class HostInterface:
    """ Class to represent a host interface in the topology """
    def __init__(self, port_id: int, asic: int = 0):
        self.port_id = port_id
        self.asic = asic

    def __repr__(self):
        return f"HostInterface(port_id={self.port_id}, asic={self.asic})"


class Vlan:
    """ Class to represent a VLAN in the topology """
    def __init__(self,
                 vlan_id: int,
                 hostifs: List[HostInterface],
                 v4_prefix: IPv4Network,
                 v6_prefix: IPv6Network):

        self.id = vlan_id
        self.intfs = hostifs
        self.port_ids = [hostif.port_id for hostif in hostifs]
        self.v4_prefix = copy.deepcopy(v4_prefix)
        self.v4_prefix.network_address += 1
        self.v6_prefix = copy.deepcopy(v6_prefix)
        self.v6_prefix.network_address += 1


class VlanGroup:
    """ Class to represent a group of VLANs in the topology """
    def __init__(self, name: str, vlan_count: int, hostifs: List[HostInterface], v4_prefix: str, v6_prefix: str,
                 num_asics: int = 1):
        self.name = name
        self.vlans = []

        v4_prefix = IPv4Network(v4_prefix)
        v6_prefix = IPv6Network(v6_prefix)

        if num_asics > 1:
            vlan_total = num_asics * vlan_count
            v4_prefix = IPv4Network((int(VLAN_RESERVED_V4_RANGE.network_address),
                                     VLAN_RESERVED_V4_RANGE.prefixlen + (vlan_total - 1).bit_length()))

        # On multi-ASIC devices a VLAN cannot span ASIC namespaces, so the host
        # interfaces are first partitioned per ASIC and then each ASIC's interfaces
        # are split into vlan_count VLANs. On single-ASIC devices this collapses to
        # the original behavior (one partition holding all host interfaces).
        vlan_global_index = 0
        for asic in range(num_asics):
            asic_hostifs = [hostif for hostif in hostifs if hostif.asic == asic]
            if len(asic_hostifs) == 0:
                continue

            # Split the ASIC's host interfaces into the number of VLANs
            hostif_count_per_vlan = len(asic_hostifs) // vlan_count
            hostif_groups = [
                asic_hostifs[i*hostif_count_per_vlan:(i+1)*hostif_count_per_vlan] for i in range(vlan_count)]

            for hostif_group in hostif_groups:
                vlan = Vlan(1000 + vlan_global_index * 100,
                            hostif_group, v4_prefix, v6_prefix)
                self.vlans.append(vlan)
                vlan_global_index += 1

                # Move to next subnet based on the prefix length
                v4_prefix.network_address += 2**(32 - v4_prefix.prefixlen)
                v6_prefix.network_address += 2**96


def generate_topo_link_based(role: str,
                             panel_port_count: int,
                             port_cfg_type: str = "default",
                             ) -> Tuple[List[VM], List[HostInterface]]:

    def _find_lag_link(link_id: int) -> bool:
        if not isinstance(port_cfg["lag_list"], LinkList):
            return False, None

        lag_link = next(
            (lp for lp in (port_cfg["lag_list"])
             if isinstance(lp, LagLink) and link_id in lp), None)
        return (lag_link is not None, lag_link)

    dut_role_cfg = roles_cfg[role]
    port_cfg = hw_port_cfg[port_cfg_type]
    uplink_ports = port_cfg.get('uplink_ports', [])
    peer_ports = port_cfg.get('peer_ports', [])
    skip_ports = port_cfg.get('skip_ports', [])
    skip_links = port_cfg.get("skip_links", [])

    vm_list = []
    downlinkif_list = []
    uplinkif_list = []
    disabled_hostif_list = []
    per_role_vm_count = defaultdict(lambda: 0)
    lag_links_assigned = set()
    tornum = 1
    link_id_start = 0

    for panel_port_id in list(range(0, panel_port_count, port_cfg['panel_port_step'])) + peer_ports:
        vm_role_cfg = None
        link_step = 1
        link_type = None

        if panel_port_id in uplink_ports:
            if dut_role_cfg["uplink"] is None:
                raise ValueError(
                    "Uplink port specified for a role that doesn't have an uplink")

            vm_role_cfg = port_cfg.get("uplink_role", dut_role_cfg["uplink"])

            link_id_end = link_id_start + port_cfg['us_breakout']
            link_step = port_cfg['us_link_step']
            link_type = 'up'
        elif panel_port_id in peer_ports:
            if dut_role_cfg["peer"] is None:
                raise ValueError(
                    "Peer port specified for a role that doesn't have a peer")

            vm_role_cfg = dut_role_cfg["peer"]

            link_id_end = link_id_start + 1
            link_step = 1
            link_type = 'peer'
        elif panel_port_id in port_cfg.get("fabric_ports", []):
            vm_role_cfg = dut_role_cfg["fabric"]

            link_id_end = link_id_start + port_cfg.get("fabric_breakout", 1)
            link_step = 1
            link_type = 'fabric'
        else:
            # If downlink is not specified, we consider it is host interface
            if dut_role_cfg["downlink"] is not None:
                vm_role_cfg = dut_role_cfg["downlink"]

            link_id_end = link_id_start + port_cfg['ds_breakout']
            link_step = port_cfg['ds_link_step']
            link_type = 'down'

        for link_id in range(link_id_start, link_id_end):
            vm = None
            hostif = None

            # Create the VM or host interface based on the configuration
            if vm_role_cfg is not None:
                if not port_cfg.get('continuous_vms', False):  # the VM id is per-link basis if setting is False
                    per_role_vm_count[vm_role_cfg["role"]] += 1

                if (link_id - link_id_start) % link_step == 0 and panel_port_id not in skip_ports:
                    # Skip breakout if defined
                    if panel_port_id in skip_ports:
                        continue

                    if link_id in skip_links or link_id in lag_links_assigned:
                        continue

                    is_lag_link, lag_link = _find_lag_link(link_id)

                    if port_cfg.get('continuous_vms', False):  # the VM id is continuous if setting is true
                        per_role_vm_count[vm_role_cfg["role"]] += 1

                    vm_role_cfg["asn"] += vm_role_cfg.get("asn_increment", 1)
                    vm_role_cfg["asn_v6"] += vm_role_cfg.get("asn_increment", 1)

                    if is_lag_link:
                        # only create VM for first link in the lag
                        vm = VM(list(lag_link), len(vm_list), per_role_vm_count[vm_role_cfg["role"]], tornum,
                                dut_role_cfg["asn"], dut_role_cfg["asn_v6"], vm_role_cfg, link_id_start,
                                num_lags=len(lag_link))
                        lag_links_assigned.update(lag_link)
                    else:
                        vm = VM([link_id], len(vm_list), per_role_vm_count[vm_role_cfg["role"]], tornum,
                                dut_role_cfg["asn"], dut_role_cfg["asn_v6"], vm_role_cfg, link_id,
                                num_lags=0)
                    vm_list.append(vm)
                    if link_type == 'up':
                        uplinkif_list.append(link_id)
                    elif link_type == 'down':
                        tornum += 1
                        downlinkif_list.append(link_id)
            else:
                if ((link_id - link_id_start) % link_step == 0
                        and panel_port_id not in skip_ports
                        and link_id not in port_cfg.get("skip_links", [])):
                    hostif = HostInterface(link_id)
                    downlinkif_list.append(hostif)
                elif (panel_port_id in skip_ports) or (link_id in port_cfg.get("skip_links", [])):
                    hostif = HostInterface(link_id)
                    disabled_hostif_list.append(hostif)
        link_id_start = link_id_end

    return vm_list, downlinkif_list, uplinkif_list, disabled_hostif_list


def generate_topo(role: str,
                  panel_port_count: int,
                  uplink_ports: List[int],
                  peer_ports: List[int],
                  skip_ports: List[int],
                  port_cfg_type: str = "default",
                  ) -> Tuple[List[VM], List[HostInterface]]:

    def _find_lag_port(port_id: int) -> bool:
        if not isinstance(port_cfg["uplink_ports"], PortList):
            return False, None

        lag_port = next(
            (lp for lp in (port_cfg["uplink_ports"] + port_cfg.get("downlink_ports", []))
             if isinstance(lp, LagPort) and port_id in lp), None)
        return (lag_port is not None, lag_port)

    dut_role_cfg = roles_cfg[role]
    port_cfg = hw_port_cfg[port_cfg_type]

    if port_cfg.get("link_based", False):
        return generate_topo_link_based(role, panel_port_count, port_cfg_type)

    vm_list = []
    downlinkif_list = []
    uplinkif_list = []
    disabled_hostif_list = []
    per_role_vm_count = defaultdict(lambda: 0)
    lag_port_assigned = set()
    tornum = 1
    link_id_start = 0

    # Map each downlink panel port to an ASIC. On multi-ASIC devices, consecutive
    # downlink cages alternate ASIC, so the host interfaces can be grouped into
    # per-ASIC VLANs (a VLAN cannot span ASIC namespaces on multi-ASIC SONiC).
    # With "ports_per_asic", each ASIC owns a contiguous block of panel ports instead.
    num_asics = port_cfg.get("num_asics", 1)
    panel_ports = list(range(0, panel_port_count, port_cfg['panel_port_step']))
    # Peer ports inside the panel port range keep their position; the others are appended.
    all_panel_ports = panel_ports + [p for p in peer_ports if p not in panel_ports]
    downlink_panel_ports = [p for p in all_panel_ports
                            if p not in uplink_ports and p not in peer_ports
                            and p not in skip_ports and p not in port_cfg.get("fabric_ports", [])]
    if "ports_per_asic" in port_cfg:
        panel_port_asic = {p: p // port_cfg["ports_per_asic"] for p in downlink_panel_ports}
    else:
        panel_port_asic = {p: idx % num_asics for idx, p in enumerate(downlink_panel_ports)}

    for panel_port_id in all_panel_ports:
        vm_role_cfg = None
        link_step = 1
        link_type = None

        if panel_port_id in uplink_ports:
            if dut_role_cfg["uplink"] is None:
                raise ValueError(
                    "Uplink port specified for a role that doesn't have an uplink")

            vm_role_cfg = port_cfg.get("uplink_role", dut_role_cfg["uplink"])

            link_id_end = link_id_start + port_cfg['us_breakout']
            num_breakout = port_cfg['us_breakout']
            link_step = port_cfg['us_link_step']
            link_type = 'up'
        elif panel_port_id in peer_ports:
            if dut_role_cfg["peer"] is None:
                raise ValueError(
                    "Peer port specified for a role that doesn't have a peer")

            vm_role_cfg = dut_role_cfg["peer"]

            link_id_end = link_id_start + 1
            link_step = 1
            link_type = 'peer'
        elif panel_port_id in port_cfg.get("fabric_ports", []):
            vm_role_cfg = dut_role_cfg["fabric"]

            link_id_end = link_id_start + port_cfg.get("fabric_breakout", 1)
            link_step = 1
            link_type = 'fabric'
        else:
            # If downlink is not specified, we consider it is host interface
            if dut_role_cfg["downlink"] is not None:
                vm_role_cfg = dut_role_cfg["downlink"]

            # If the port is assigned to a specific downlink neighbor role,
            # e.g. backend routers (bt0/bt1/bt2), use that role instead.
            for backend_role, backend_ports in port_cfg.get("downlink_role_ports", {}).items():
                if panel_port_id in backend_ports:
                    vm_role_cfg = backend_roles_cfg[backend_role]
                    break

            link_id_end = link_id_start + port_cfg['ds_breakout']
            num_breakout = port_cfg['ds_breakout']
            link_step = port_cfg['ds_link_step']
            link_type = 'down'

        is_lag_port, lag_port = _find_lag_port(panel_port_id)

        if panel_port_id in lag_port_assigned:
            continue

        if is_lag_port:
            per_role_vm_count[vm_role_cfg["role"]] += 1
            end_vlan_range = link_id_start + len(lag_port) * num_breakout

            vm_role_cfg["asn"] += vm_role_cfg.get("asn_increment", 1)
            vm_role_cfg["asn_v6"] += vm_role_cfg.get("asn_increment", 1)
            vm = VM(list(range(link_id_start, end_vlan_range)), len(vm_list),
                    per_role_vm_count[vm_role_cfg["role"]], tornum,
                    dut_role_cfg["asn"], dut_role_cfg["asn_v6"], vm_role_cfg, link_id_start,
                    num_lags=len(lag_port) * num_breakout)

            vm_list.append(vm)

            if link_type == 'up':
                uplinkif_list.append(link_id_start)
            elif link_type == 'down':
                tornum += 1
                downlinkif_list.append(link_id_start)

            lag_port_assigned.update(lag_port)

            link_id_start = end_vlan_range
            continue

        for link_id in range(link_id_start, link_id_end):
            vm = None
            hostif = None

            # Create the VM or host interface based on the configuration
            if vm_role_cfg is not None:
                if not port_cfg.get('continuous_vms', False):  # the VM id is per-link basis if setting is False
                    per_role_vm_count[vm_role_cfg["role"]] += 1

                if (link_id - link_id_start) % link_step == 0 and panel_port_id not in skip_ports:
                    # Skip breakout if defined
                    if panel_port_id in skip_ports:
                        continue

                    if port_cfg.get('continuous_vms', False):  # the VM id is continuous if setting is true
                        per_role_vm_count[vm_role_cfg["role"]] += 1

                    vm_role_cfg["asn"] += vm_role_cfg.get("asn_increment", 1)
                    vm_role_cfg["asn_v6"] += vm_role_cfg.get("asn_increment", 1)
                    vm = VM([link_id], len(vm_list), per_role_vm_count[vm_role_cfg["role"]], tornum,
                            dut_role_cfg["asn"], dut_role_cfg["asn_v6"], vm_role_cfg, link_id,
                            num_lags=vm_role_cfg.get('num_lags', 0))
                    vm_list.append(vm)
                    if link_type == 'up':
                        uplinkif_list.append(link_id)
                    elif link_type == 'down':
                        tornum += 1
                        downlinkif_list.append(link_id)
            else:
                if ((link_id - link_id_start) % link_step == 0
                        and panel_port_id not in skip_ports
                        and link_id not in port_cfg.get("skip_links", [])):
                    hostif = HostInterface(link_id, asic=panel_port_asic.get(panel_port_id, 0))
                    downlinkif_list.append(hostif)
                elif (panel_port_id in skip_ports) or (link_id in port_cfg.get("skip_links", [])):
                    hostif = HostInterface(link_id, asic=panel_port_asic.get(panel_port_id, 0))
                    disabled_hostif_list.append(hostif)
        link_id_start = link_id_end

    return vm_list, downlinkif_list, uplinkif_list, disabled_hostif_list


def generate_vlan_groups(hostif_list: List[HostInterface], num_asics: int = 1) -> List[VlanGroup]:
    if len(hostif_list) == 0:
        return []

    vlan_groups = []
    for vlan_group_cfg in vlan_group_cfgs:
        vlan_group = VlanGroup(vlan_group_cfg["name"], vlan_group_cfg["vlan_count"], hostif_list,
                               vlan_group_cfg["v4_prefix"], vlan_group_cfg["v6_prefix"], num_asics)
        vlan_groups.append(vlan_group)

    return vlan_groups


def generate_topo_file(role: str,
                       template_file: str,
                       vm_list: List[VM],
                       hostif_list: List[HostInterface],
                       disabled_hostif_list: List[HostInterface],
                       vlan_group_list: List[VlanGroup]
                       ) -> str:

    with open(template_file) as f:
        template = jinja2.Template(f.read())

    output = template.render(role=role,
                             dut=roles_cfg[role],
                             vm_list=vm_list,
                             hostif_list=hostif_list,
                             disabled_hostif_list=disabled_hostif_list,
                             vlan_group_list=vlan_group_list)

    return output


def write_topo_file(role: str,
                    keyword: str,
                    downlink_port_count: int,
                    uplink_port_count: int,
                    peer_port_count: int,
                    suffix: str,
                    file_content: str):
    downlink_keyword = f"d{downlink_port_count}" if downlink_port_count > 0 else ""
    uplink_keyword = f"u{uplink_port_count}" if uplink_port_count > 0 else ""
    peer_keyword = f"s{peer_port_count}" if peer_port_count > 0 else ""

    if keyword != "":
        file_path = f"vars/topo_{role}-{keyword}-{downlink_keyword}{uplink_keyword}{peer_keyword}{suffix}.yml"
    else:
        file_path = f"vars/topo_{role}-{downlink_keyword}{uplink_keyword}{peer_keyword}{suffix}.yml"

    if role in overwrite_file_name and keyword in overwrite_file_name[role]:
        file_path = f"vars/topo_{overwrite_file_name[role][keyword]}.yml"

    with open(file_path, "w") as f:
        f.write(file_content)
        if not file_content.endswith("\n"):
            f.write("\n")

    print(f"Generated topology file: {file_path}")


@click.command()
@click.option("--role", "-r", required=True, type=click.Choice(['t0', 't1', 't2', 'lt2']), help="Role of the device")
@click.option("--keyword", "-k", required=False, type=str, default="", help="Keyword for the topology file")
@click.option("--template", "-t", required=True, type=str, help="Path to the Jinja template file")
@click.option("--port-count", "-c", required=True, type=int, help="Number of physical ports used on the device")
@click.option("--uplinks", "-u", required=False, type=str, default="", help="Comma-separated list of uplink ports")
@click.option("--peers", "-p", required=False, type=str, default="", help="Comma-separated list of peer ports")
@click.option("--link-cfg", "-l", required=False, type=str, default="default", help="hw port/link configuration")
@click.option("--skips", "-s", required=False, type=str, default="", help="skip physical port list")
def main(role: str, keyword: str, template: str, port_count: int, uplinks: str, peers: str, link_cfg: str, skips: str):
    """
    Generate a topology file for a device:

    \b
    Examples (in the ansible directory):
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 128
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 64 -p 64,65 -l 'c256'
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 64 -p 64,65 -l 'c256-sparse'
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 64 -u 12,16,44,48 -l 'c224o8'
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 64 -u 12,16,44,48 -l 'c224o8-sparse' -s 16,44,48
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 64 -u 25,26,27,28,29,30,31,32 -l 'o128'
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 64 -l 'o128t0'
    - ./generate_topo.py -r t0 -k isolated-v6 -t t0-isolated-v6 -c 64 -l 'c256'
    - ./generate_topo.py -r t0 -k isolated-v6 -t t0-isolated-v6 -c 64 -l 'c256-sparse'
    - ./generate_topo.py -r t0 -k isolated-v6 -t t0-isolated-v6 -c 64 -p 64 -l 'c256-sparse'
    - ./generate_topo.py -r t1 -k isolated-v6 -t t1-isolated-v6 -c 64 -l 'c224o8'
    - ./generate_topo.py -r t1 -k isolated-v6 -t t1-isolated-v6 -c 64 -l 'c224o8-sparse'
    - ./generate_topo.py -r t0 -k isolated-v6 -t t0-isolated-v6 -c 64 -l 'o128t0'
    - ./generate_topo.py -r t1 -k isolated-v6 -t t1-isolated-v6 -c 64 -l 'o128t1'
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 64 -l 'c512s2'
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 64 -l 'c512s2-sparse'
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 64 -l 'c448o16-lag'
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 64 -l 'c448o16-lag-sparse'
    - ./generate_topo.py -r t0 -k isolated-v6 -t t0-isolated-v6 -c 64 -l 'c512s2'
    - ./generate_topo.py -r t0 -k isolated-v6 -t t0-isolated-v6 -c 64 -l 'c512s2-sparse'
    - ./generate_topo.py -r t1 -k isolated-v6 -t t1-isolated-v6 -c 64 -l 'c448o16-lag'
    - ./generate_topo.py -r t1 -k isolated-v6 -t t1-isolated-v6 -c 64 -l 'c448o16-lag-sparse'
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 509 -l 'd508u1s2'
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 509 -l 'd32u1s2'  # 509 matches d508u1s2 IPs
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 128 -l 'd32'  # 32 DL only
    - ./generate_topo.py -r t0 -k isolated-mix -t t0-isolated -c 192 -l 'd32u32s2-mix'  # mix layout
    - ./generate_topo.py -r t1 -k isolated -t t1-isolated -c 32 -l 'd28u4'  # 28 DL + 4 UL
    - ./generate_topo.py -r t0 -k isolated -t t0-isolated -c 16 -l 'd960u16s8'  # 960 DL + 16 UL + 8 peer
    - ./generate_topo.py -r t0 -k isolated-2asic -t t0-isolated -c 64 -l 'd48u8s8-2asic'  # 2 isolated ASICs
    - ./generate_topo.py -r t0 -k isolated-asic0 -t t0-isolated -c 64 -l 'd24u4s4-asic0'  # only asic0 cabled
    - ./generate_topo.py -r t0 -k isolated-asic1 -t t0-isolated -c 64 -l 'd24u4s4-asic1'  # only asic1 cabled
    - ./generate_topo.py -r t1 -t t1-hub -c 28 -l 'd96u4'  # 96 backend DLs (60 BT0 + 32 BT1 + 4 BT2) + 4 T2 ULs
    - ./generate_topo.py -r lt2 -k o128 -t lt2_128 -c 64 -l 'o128lt2'
    - ./generate_topo.py -r lt2 -k p32o64 -t lt2_p32o64 -c 64 -l 'p32o64lt2'
    - ./generate_topo.py -r t0 -k f2 -t t0 -c 64 -l 'p32v128f2'
    - ./generate_topo.py -r t1 -k f2 -t t1 -c 64 -l 'p32o64f2'
    """
    uplink_ports = [int(port) for port in uplinks.split(",")] if uplinks != "" else \
        hw_port_cfg[link_cfg]['uplink_ports']
    peer_ports = [int(port) for port in peers.split(
        ",")] if peers != "" else hw_port_cfg[link_cfg]['peer_ports']
    skip_ports = [int(port) for port in skips.split(
        ",")] if skips != "" else hw_port_cfg[link_cfg]['skip_ports']

    vm_list, downlinkif_list, uplinkif_list, disabled_hostif_list = \
        generate_topo(role, port_count, uplink_ports, peer_ports, skip_ports, link_cfg)
    vlan_group_list = []
    if role == "t0":
        vlan_group_list = generate_vlan_groups(downlinkif_list, hw_port_cfg[link_cfg].get("num_asics", 1))
    file_content = generate_topo_file(
        role, f"templates/topo_{template}.j2", vm_list, downlinkif_list, disabled_hostif_list, vlan_group_list)
    write_topo_file(role, keyword, len(downlinkif_list), len(uplinkif_list),
                    len(peer_ports), '-lag' if 'lag' in link_cfg else '',
                    file_content)


if __name__ == "__main__":
    main()
