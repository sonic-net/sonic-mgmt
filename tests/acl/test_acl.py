import os
import time
import ipaddress
import random
import logging
import pprint
import pytest
import json
import six
import ptf.testutils as testutils
import ptf.mask as mask
import ptf.packet as packet
import queue
import re

from abc import ABCMeta, abstractmethod
from collections import defaultdict
from datetime import timedelta

from tests.common import reboot, port_toggle
from tests.common.helpers.assertions import pytest_require, pytest_assert
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer, LogAnalyzerError
from tests.common.config_reload import config_reload
from tests.common.fixtures.ptfhost_utils import \
    copy_arp_responder_py, run_garp_service, change_mac_addresses   # noqa: F401
from tests.common.dualtor.dual_tor_mock import mock_server_base_ip_addr     # noqa: F401
from tests.common.helpers.constants import ARP_RESPONDER_DEFAULT_CONFIG, DEFAULT_NAMESPACE
from tests.common.utilities import get_plt_wait_time, wait_until, check_msg_in_syslog
from tests.common.utilities import get_all_upstream_neigh_type, get_all_downstream_neigh_type
from tests.common.utilities import get_upstream_neigh_type
from tests.common.fixtures.conn_graph_facts import conn_graph_facts         # noqa: F401
from tests.common.platform.processes_utils import wait_critical_processes
from tests.common.platform.interface_utils import check_all_interface_information
from tests.common.utilities import get_iface_ip
from tests.common.sai_validation.sonic_db import start_db_monitor, wait_for_n_keys, stop_db_monitor
from tests.common.validation.sai.acl_validation import validate_acl_asicdb_entries
from tests.common.utilities import is_ipv4_address
from tests.common.utilities import is_ipv6_only_topology
from tests.common.dualtor.dual_tor_utils import show_muxcable_status
from tests.common.fixtures.duthost_utils import is_multi_binding_acl_enabled  # noqa: F401

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.acl,
    pytest.mark.multi_binding_acl,
    pytest.mark.disable_loganalyzer,  # Disable automatic loganalyzer, since we use it for the test
    pytest.mark.topology("t0", "t1", "t2", "lrh", "urh", "lt2", "ft2", "m0", "mx", "m1"),
    pytest.mark.disable_memory_utilization
]

MAX_WAIT_TIME_FOR_INTERFACES = 360

BASE_DIR = os.path.dirname(os.path.realpath(__file__))
DUT_TMP_DIR = "acl_test_dir"  # Keep it under home dir so it persists through reboot
FILES_DIR = os.path.join(BASE_DIR, "files")
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

ACL_TABLE_TEMPLATE = "acltb_table.j2"
ACL_REMOVE_RULES_FILE = "acl_rules_del.json"

MULTI_BINDING_ACL_TABLE_TYPE_SRC_FILE = "acl/templates/acltb_multi_binding_acl_table.json"
MULTI_BINDING_ACL_TABLE_TYPE_DST_FILE = "/tmp/acltb_multi_binding_acl_table.json"

SRC_IP = "1.1.1.1"
DST_IP = "2.2.2.2"
DSCP = 8
TTL = 4
GRE_TYPE = 35145

# TODO: We really shouldn't have two separate templates for v4 and v6, need to combine them somehow
ACL_RULES_FULL_TEMPLATE = {
    "ipv4": "acltb_test_rules_permit_loopback.j2",
    "ipv6": "acltb_v6_test_rules.j2"
}
ACL_RULES_PART_TEMPLATES = {
    "ipv4": tuple("acltb_test_rules_part_{}.j2".format(i) for i in range(1, 3)),
    "ipv6": tuple("acltb_v6_test_rules_part_{}.j2".format(i) for i in range(1, 3))
}

DEFAULT_SRC_IP = {
    "ipv4": "20.0.0.1",
    "ipv6": "60c0:a800::5"
}

myduthosts = []

# TODO: These routes don't match the VLAN interface from the T0 topology.
# This needs to be addressed before we can enable the v6 tests for T0
DOWNSTREAM_DST_IP = {
    "ipv4": "192.168.0.253",
    "ipv6": "20c0:a800::14"
}
DOWNSTREAM_IP_TO_ALLOW = {
    "ipv4": "192.168.0.252",
    "ipv6": "20c0:a800::1"
}
DOWNSTREAM_IP_TO_BLOCK = {
    "ipv4": "192.168.0.251",
    "ipv6": "20c0:a800::11ac:d765:2523:e5e4"
}

# Below T1 V6 topo IPs are announced to DUT by annouce_route.py
# IPv4 addrs are placeholders only
DOWNSTREAM_DST_IP_V6_TOPO = {
    "ipv4": "192.168.0.253",
    "ipv6": "2064:100:0::C0A8:0000:14"
}
DOWNSTREAM_IP_TO_ALLOW_V6_TOPO = {
    "ipv4": "192.168.0.252",
    "ipv6": "2064:100:0::C0A8:0000:1"
}
DOWNSTREAM_IP_TO_BLOCK_V6_TOPO = {
    "ipv4": "192.168.0.251",
    "ipv6": "2064:100:0::C0A8:0000:9"
}

# Below M0_L3 IPs are announced to DUT by annouce_route.py, it point to neighbor mx
DOWNSTREAM_DST_IP_M0_L3 = {
    "ipv4": "192.168.1.65",
    "ipv6": "20c0:a800:0:1::14"
}
DOWNSTREAM_IP_TO_ALLOW_M0_L3 = {
    "ipv4": "192.168.1.66",
    "ipv6": "20c0:a800:0:1::1"
}
DOWNSTREAM_IP_TO_BLOCK_M0_L3 = {
    "ipv4": "192.168.1.67",
    "ipv6": "20c0:a800:0:1::9"
}

# Below M0_VLAN IPs are ip in vlan range
# Note: If two_vlan_a is used, the IP range should choose
# DOWNSTREAM_DST_IP_VLAN and DOWNSTREAM_DST_IP_VLAN2000
# separately for each vlan
DOWNSTREAM_DST_IP_VLAN = {
    "ipv4": "192.168.0.123",
    "ipv6": "fc02:1000::5"
}
DOWNSTREAM_IP_TO_ALLOW_VLAN = {
    "ipv4": "192.168.0.122",
    "ipv6": "fc02:1000::6"
}
DOWNSTREAM_IP_TO_BLOCK_VLAN = {
    "ipv4": "192.168.0.121",
    "ipv6": "fc02:1000::7"
}

DOWNSTREAM_DST_IP_VLAN2000 = {
    "ipv4": "192.168.0.253",
    "ipv6": "fc02:1000:0:1::5"
}
DOWNSTREAM_IP_TO_ALLOW_VLAN2000 = {
    "ipv4": "192.168.0.252",
    "ipv6": "fc02:1000:0:1::6"
}
DOWNSTREAM_IP_TO_BLOCK_VLAN2000 = {
    "ipv4": "192.168.0.251",
    "ipv6": "fc02:1000:0:1::7"
}

VLAN_LEGACY_IPS = {
    ip for ip_set in (DOWNSTREAM_DST_IP_VLAN, DOWNSTREAM_IP_TO_ALLOW_VLAN, DOWNSTREAM_IP_TO_BLOCK_VLAN,
                      DOWNSTREAM_DST_IP_VLAN2000, DOWNSTREAM_IP_TO_ALLOW_VLAN2000, DOWNSTREAM_IP_TO_BLOCK_VLAN2000)
    for ip in ip_set.values()
}


def get_vlan_downstream_ips(mg_facts, vlan_name):
    """Get the (dst, allow, block) downstream test IPs for a VLAN.

    Vlan1000 and Vlan2000 use the fixed IPs above. Any other VLAN uses the highest usable addresses of its own
    subnets, excluding the VLAN interface addresses and the fixed IPs above.
    """
    if vlan_name == "Vlan2000":
        return DOWNSTREAM_DST_IP_VLAN2000, DOWNSTREAM_IP_TO_ALLOW_VLAN2000, DOWNSTREAM_IP_TO_BLOCK_VLAN2000
    if vlan_name == "Vlan1000":
        return DOWNSTREAM_DST_IP_VLAN, DOWNSTREAM_IP_TO_ALLOW_VLAN, DOWNSTREAM_IP_TO_BLOCK_VLAN

    dst_ip, ip_to_allow, ip_to_block = \
        dict(DOWNSTREAM_DST_IP_VLAN), dict(DOWNSTREAM_IP_TO_ALLOW_VLAN), dict(DOWNSTREAM_IP_TO_BLOCK_VLAN)
    vlan_intfs = [intf for intf in mg_facts["minigraph_vlan_interfaces"] if intf["attachto"] == vlan_name]
    for vlan_intf in vlan_intfs:
        network = ipaddress.ip_network("{}/{}".format(vlan_intf["addr"], vlan_intf["prefixlen"]), strict=False)
        reserved = {ipaddress.ip_address(intf["addr"]) for intf in vlan_intfs}
        candidates = []
        candidate = network.broadcast_address - 1
        while candidate > network.network_address and len(candidates) < 3:
            if candidate not in reserved and str(candidate) not in VLAN_LEGACY_IPS:
                candidates.append(str(candidate))
            candidate -= 1
        if len(candidates) < 3:
            pytest.skip("Subnet {} of {} has fewer than 3 usable test addresses".format(network, vlan_name))
        ip_version = "ipv{}".format(network.version)
        dst_ip[ip_version], ip_to_allow[ip_version], ip_to_block[ip_version] = candidates
    return dst_ip, ip_to_allow, ip_to_block


DOWNSTREAM_IP_PORT_MAP = {}

UPSTREAM_DST_IP = {
    "ipv4": "194.50.16.1",
    "ipv6": "20c1:d180::11"
}
UPSTREAM_IP_TO_ALLOW = {
    "ipv4": "193.191.32.1",
    "ipv6": "20c1:cb50::12"
}
UPSTREAM_IP_TO_BLOCK = {
    "ipv4": "193.221.112.1",
    "ipv6": "20c1:e2f0::13"
}

VLAN_BASE_MAC_PATTERN = "72060001{:04}"

LOG_EXPECT_ACL_TABLE_CREATE_RE = ".*Created ACL table.*"
LOG_EXPECT_ACL_TABLE_REMOVE_RE = ".*Successfully deleted ACL table.*"
LOG_EXPECT_ACL_RULE_CREATE_RE = ".*Successfully created ACL rule.*"
LOG_EXPECT_ACL_RULE_REMOVE_RE = ".*Successfully deleted ACL rule.*"

PACKETS_COUNT = "packets_count"
BYTES_COUNT = "bytes_count"

# proc to dump interface status and route specific to this traffic
# Show interface status across duthosts, including bp interface, all dut
# show ip route <dst_ip>
def debug_acl_failure(pkt, ip_version):
    #acl_debug_file = "/var/logs/acl_debug.log"
    global myduthosts
    duthosts = myduthosts

    logger.info("START OF ACL FAILURE DUMPING DEBUG LOGS")
    for duthost in duthosts:
        logger.info("DUMPING DEBUG LOGS for {}".format(duthost.hostname))
        # Print show interfae status -d all
        if_logs = duthost.shell('show interface status -d all')['stdout']

        # print show ip route <dst_ip>
        if ip_version == "ipv4":
            route_logs = duthost.shell("show ip route {}".format(pkt.payload.dst))['stdout']
        else:
            route_logs = duthost.shell("show ipv6 route {}".format(pkt.payload.dst))['stdout']

    logger.info("END OF ACL FAILURE DUMPING DEBUG LOGS")


@pytest.fixture(scope="class")
def restore_duthosts(duthosts):
    temp_duthosts = duthosts
    yield
    duthosts = temp_duthosts


@pytest.fixture(scope="module", autouse=True)
def remove_dataacl_table(duthosts):
    """
    Remove DATAACL to free TCAM resources.
    The change is written to configdb as we don't want DATAACL recovered after reboot
    """
    TABLE_NAME = "DATAACL"
    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts:
            executor.submit(remove_dataacl_table_single_dut, TABLE_NAME, duthost)
    yield
    with SafeThreadPoolExecutor(max_workers=8) as executor:
        # Recover DUT by reloading minigraph
        for duthost in duthosts:
            executor.submit(reload_minigraph_with_optional_override, duthost)


def reload_minigraph_with_optional_override(duthost):
    """
    Reload minigraph, applying golden config override only if the golden
    config file actually exists on the DUT. Passing override_config=True
    causes config_reload/load_minigraph to abort test with
    "Cannot find 'golden_config_db.json'!".
    """
    golden_cfg = duthost.stat(path="/etc/sonic/golden_config_db.json")
    override_config = golden_cfg.get("stat", {}).get("exists", False)
    config_reload(
        duthost,
        config_source="minigraph",
        safe_reload=True,
        override_config=override_config,
        check_intf_up_ports=True,
        wait_for_bgp=True
    )


def remove_dataacl_table_single_dut(table_name, duthost):
    lines = duthost.shell(cmd="show acl table {}".format(table_name))['stdout_lines']
    data_acl_existing = False
    for line in lines:
        if table_name in line:
            data_acl_existing = True
            break
    if data_acl_existing:
        # Remove DATAACL
        logger.info("{} Removing ACL table {}".format(duthost.hostname, table_name))
        cmds = [
            "config acl remove table {}".format(table_name),
            "config save -y"
        ]
        duthost.shell_cmds(cmds=cmds)


def is_multi_binding_acl():
    return os.environ.get('PYTEST_CURRENT_TEST').split('::')[1] == "TestMultiBindingAcl"


def get_t2_info(duthosts, tbinfo):
    # Get the list of upstream/downstream ports
    downstream_ports, upstream_ports, acl_table_ports_per_dut = defaultdict(list), defaultdict(list), defaultdict(list)
    upstream_port_id_to_router_mac_map, downstream_port_id_to_router_mac_map = {}, {}
    downstream_port_ids, upstream_port_ids = [], []
    port_channels = dict()
    # Standard T2 topologies use T3 uplinks, while isolated T2 topologies use PT1 peers.
    # PT1 names also contain "T1", so classify upstream neighbors before downstream T1 neighbors.
    upstream_neigh_type = get_upstream_neigh_type(tbinfo) or "T3"

    for duthost in duthosts:
        if duthost.is_supervisor_node():
            continue
        upstream_ports_per_dut, downstream_ports_per_dut, acl_table_ports = (defaultdict(list),
                                                                             defaultdict(list), defaultdict(list))

        for sonic_host_or_asic_inst in duthost.get_sonic_host_and_frontend_asic_instance():
            namespace = sonic_host_or_asic_inst.namespace if hasattr(sonic_host_or_asic_inst, 'namespace') \
                  else DEFAULT_NAMESPACE
            if duthost.sonichost.is_multi_asic and namespace == DEFAULT_NAMESPACE:
                continue
            asic_id = duthost.get_asic_id_from_namespace(namespace)
            router_mac = duthost.asic_instance(asic_id).get_router_mac()
            mg_facts = duthost.get_extended_minigraph_facts(tbinfo, namespace)
            for interface, neighbor in list(mg_facts["minigraph_neighbors"].items()):
                port_id = mg_facts["minigraph_ptf_indices"][interface]
                if upstream_neigh_type in neighbor["name"]:
                    upstream_ports_per_dut[namespace].append(interface)
                    upstream_port_ids.append(port_id)
                    upstream_port_id_to_router_mac_map[port_id] = router_mac
                elif "T1" in neighbor["name"] or "LT2" in neighbor["name"]:
                    downstream_ports_per_dut[namespace].append(interface)
                    downstream_port_ids.append(port_id)
                    downstream_port_id_to_router_mac_map[port_id] = router_mac
                mg_facts = duthost.get_extended_minigraph_facts(tbinfo, namespace)

            port_channels[namespace] = mg_facts["minigraph_portchannels"]
            backend_pc = list()
            for k in port_channels[namespace]:
                if duthost.is_backend_portchannel(k, mg_facts):
                    backend_pc.append(k)
            for pc in backend_pc:
                port_channels[namespace].pop(pc)

            upstream_rifs = upstream_ports_per_dut[namespace]
            downstream_rifs = downstream_ports_per_dut[namespace]
            for k, v in list(port_channels[namespace].items()):
                acl_table_ports[namespace].append(k)
                acl_table_ports[''].append(k)
                upstream_rifs = list(set(upstream_rifs) - set(v['members']))
                downstream_rifs = list(set(downstream_rifs) - set(v['members']))
            if len(upstream_rifs):
                for port in upstream_rifs:
                    # This code is commented due to a bug which restricts rif interfaces to
                    # be added to global acl table - https://github.com/sonic-net/sonic-utilities/issues/2185
                    if namespace == DEFAULT_NAMESPACE:
                        acl_table_ports[''].append(port)
                    else:
                        acl_table_ports[namespace].append(port)
            if len(downstream_rifs):
                for port in downstream_rifs:
                    # This code is commented due to a bug which restricts rif interfaces to
                    # be added to global acl table - https://github.com/sonic-net/sonic-utilities/issues/2185
                    if namespace == DEFAULT_NAMESPACE:
                        acl_table_ports[''].append(port)
                    else:
                        acl_table_ports[namespace].append(port)

        acl_table_ports_per_dut[duthost] = acl_table_ports
        downstream_ports[duthost] = downstream_ports_per_dut
        upstream_ports[duthost] = upstream_ports_per_dut

    t2_information = {
        "upstream_port_ids": upstream_port_ids,
        "downstream_port_ids": downstream_port_ids,
        "downstream_port_id_to_router_mac_map": downstream_port_id_to_router_mac_map,
        "upstream_port_id_to_router_mac_map": upstream_port_id_to_router_mac_map,
        "acl_table_ports": acl_table_ports_per_dut
    }

    return t2_information


@pytest.fixture(scope="module")
def setup(duthosts, ptfhost, rand_selected_dut, rand_selected_front_end_dut, rand_unselected_dut,
          tbinfo, ptfadapter, topo_scenario, vlan_name, is_macsec_enabled_for_test):
    """Gather all required test information from DUT and tbinfo.

    Args:
        duthosts: All DUTs belong to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
        tbinfo: A fixture to gather information about the testbed.

    Yields:
        A Dictionary with required test information.

    """
    global myduthosts
    myduthosts = duthosts

    topo = tbinfo["topo"]["type"]
    # NOTE: We cannot use rand_unselected_dut in this case
    # ATM it's only used if 'dualtor' in tbinfo['topo']['name']
    if topo == "t2":
        rand_selected_dut = rand_selected_front_end_dut
    mg_facts = rand_selected_dut.get_extended_minigraph_facts(tbinfo)
    pytest_assert(vlan_name == "no_vlan" or vlan_name in mg_facts["minigraph_vlans"], "Invalid vlan name.")

    vlan_ports = []
    vlan_mac = None
    vlan_config = None
    extra_vars = None
    saved_vlan2_rule_vars = {}
    vlan2_rule_var_names = []
    # Need to refresh below constants for two scenarios of M0
    global DOWNSTREAM_DST_IP, DOWNSTREAM_IP_TO_ALLOW, DOWNSTREAM_IP_TO_BLOCK

    if topo == "mx":
        DOWNSTREAM_DST_IP = DOWNSTREAM_DST_IP_VLAN
        DOWNSTREAM_IP_TO_ALLOW = DOWNSTREAM_IP_TO_ALLOW_VLAN
        DOWNSTREAM_IP_TO_BLOCK = DOWNSTREAM_IP_TO_BLOCK_VLAN
    # Announce routes for m0 is something different from t1/t0
    if topo_scenario == "m0_vlan_scenario":
        topo = "m0_vlan"
        if tbinfo["topo"]["name"] == "m0-2vlan":
            DOWNSTREAM_DST_IP = DOWNSTREAM_DST_IP_VLAN2000 if vlan_name == "Vlan2000" else DOWNSTREAM_DST_IP_VLAN
            DOWNSTREAM_IP_TO_ALLOW = DOWNSTREAM_IP_TO_ALLOW_VLAN2000 if vlan_name == "Vlan2000" \
                else DOWNSTREAM_IP_TO_ALLOW_VLAN
            DOWNSTREAM_IP_TO_BLOCK = DOWNSTREAM_IP_TO_BLOCK_VLAN2000 if vlan_name == "Vlan2000" \
                else DOWNSTREAM_IP_TO_BLOCK_VLAN
        else:
            DOWNSTREAM_DST_IP = DOWNSTREAM_DST_IP_VLAN
            DOWNSTREAM_IP_TO_ALLOW = DOWNSTREAM_IP_TO_ALLOW_VLAN
            DOWNSTREAM_IP_TO_BLOCK = DOWNSTREAM_IP_TO_BLOCK_VLAN
    elif topo_scenario == "m0_l3_scenario":
        topo = "m0_l3"
        DOWNSTREAM_DST_IP = DOWNSTREAM_DST_IP_M0_L3
        DOWNSTREAM_IP_TO_ALLOW = DOWNSTREAM_IP_TO_ALLOW_M0_L3
        DOWNSTREAM_IP_TO_BLOCK = DOWNSTREAM_IP_TO_BLOCK_M0_L3
    elif is_ipv6_only_topology(tbinfo) and tbinfo['topo']['type'] not in ['t0']:
        DOWNSTREAM_DST_IP = DOWNSTREAM_DST_IP_V6_TOPO
        DOWNSTREAM_IP_TO_ALLOW = DOWNSTREAM_IP_TO_ALLOW_V6_TOPO
        DOWNSTREAM_IP_TO_BLOCK = DOWNSTREAM_IP_TO_BLOCK_V6_TOPO
    elif tbinfo['topo']['type'] in ['t0']:
        if is_ipv6_only_topology(tbinfo):
            DOWNSTREAM_DST_IP = DOWNSTREAM_DST_IP_VLAN
            DOWNSTREAM_IP_TO_ALLOW = DOWNSTREAM_IP_TO_ALLOW_VLAN
            DOWNSTREAM_IP_TO_BLOCK = DOWNSTREAM_IP_TO_BLOCK_VLAN
        try:
            vlan_config = tbinfo['topo']['properties']['topology']['DUT']['vlan_configs']['default_vlan_config']
            if vlan_config in ('one_vlan_a', 'two_vlan_a'):
                logging.info("topo {} vlan_config {}".format(tbinfo['topo']['name'], vlan_config))
                DOWNSTREAM_DST_IP, DOWNSTREAM_IP_TO_ALLOW, DOWNSTREAM_IP_TO_BLOCK = \
                    get_vlan_downstream_ips(mg_facts, vlan_name)
                if vlan_name == "Vlan1000":
                    vlan2_allow_ip, vlan2_block_ip = DOWNSTREAM_IP_TO_ALLOW_VLAN2000, DOWNSTREAM_IP_TO_BLOCK_VLAN2000
                else:
                    vlan2_allow_ip, vlan2_block_ip = DOWNSTREAM_IP_TO_ALLOW, DOWNSTREAM_IP_TO_BLOCK
                vlan2_rule_vars = {
                    "vlan2_allow_ipv4": vlan2_allow_ip["ipv4"],
                    "vlan2_block_ipv4": vlan2_block_ip["ipv4"],
                    "vlan2_allow_ipv6": vlan2_allow_ip["ipv6"],
                    "vlan2_block_ipv6": vlan2_block_ip["ipv6"]
                }
                extra_vars = rand_selected_dut.host.options["variable_manager"].extra_vars
                saved_vlan2_rule_vars = {key: extra_vars.get(key) for key in vlan2_rule_vars if key in extra_vars}
                extra_vars.update(vlan2_rule_vars)
                vlan2_rule_var_names = list(vlan2_rule_vars)
        except KeyError:
            logger.error("topo {} keys are missing in the tbinfo:{}".format(tbinfo['topo']['name'], tbinfo))
    if topo in ["t0", "mx", "m0_vlan"]:
        vlan_ports = [mg_facts["minigraph_ptf_indices"][ifname]
                      for ifname in mg_facts["minigraph_vlans"][vlan_name]["members"]]

        config_facts = rand_selected_dut.get_running_config_facts()
        vlan_table = config_facts["VLAN"]
        if "mac" in vlan_table[vlan_name]:
            vlan_mac = vlan_table[vlan_name]["mac"]

    # Get the list of upstream/downstream ports
    downstream_ports = defaultdict(list)
    upstream_ports = defaultdict(list)
    upstream_service_ports = defaultdict(list)
    downstream_port_ids = []
    upstream_port_ids = []
    upstream_port_id_to_router_mac_map = {}
    downstream_port_id_to_router_mac_map = {}

    # For M0_VLAN/MX/T0/dual ToR scenario, we need to use the VLAN MAC to interact with downstream ports
    # For T1/M0_L3 scenario, no VLANs are present so using the router MAC is acceptable
    downlink_dst_mac = vlan_mac if vlan_mac is not None else rand_selected_dut.facts["router_mac"]
    if topo == "t2":
        t2_info = get_t2_info(duthosts, tbinfo)
        downstream_port_ids = t2_info['downstream_port_ids']
        upstream_port_ids = t2_info['upstream_port_ids']
        downstream_port_id_to_router_mac_map = t2_info['downstream_port_id_to_router_mac_map']
        upstream_port_id_to_router_mac_map = t2_info['upstream_port_id_to_router_mac_map']
    else:
        upstream_neigh_types = get_all_upstream_neigh_type(topo)
        downstream_neigh_types = get_all_downstream_neigh_type(topo)
        pytest_require(len(upstream_neigh_types) > 0 and len(downstream_neigh_types) > 0,
                       "Cannot get neighbor type for unsupported topo: {}".format(topo))
        mg_vlans = mg_facts["minigraph_vlans"]
        if tbinfo["topo"]["name"] in ("t1-isolated-d32", "t1-isolated-d128"):
            count = 0
            for interface, neighbor in list(mg_facts["minigraph_neighbors"].items()):
                port_id = mg_facts["minigraph_ptf_indices"][interface]
                if count % 2 == 0:
                    downstream_ports[neighbor['namespace']].append(interface)
                    downstream_port_ids.append(port_id)
                    downstream_port_id_to_router_mac_map[port_id] = downlink_dst_mac
                else:
                    upstream_ports[neighbor['namespace']].append(interface)
                    upstream_port_ids.append(port_id)
                    upstream_port_id_to_router_mac_map[port_id] = rand_selected_dut.facts["router_mac"]
                count += 1
        else:
            for interface, neighbor in list(mg_facts["minigraph_neighbors"].items()):
                port_id = mg_facts["minigraph_ptf_indices"][interface]
                for neigh_type in downstream_neigh_types:
                    if neigh_type in neighbor["name"].upper():
                        if topo in ["t0", "mx", "m0_vlan"]:
                            if interface not in mg_vlans[vlan_name]["members"]:
                                continue

                        downstream_ports[neighbor['namespace']].append(interface)
                        downstream_port_ids.append(port_id)
                        # Duplicate all ports to upstream port list for FT2
                        if topo == "ft2":
                            upstream_port_ids.append(port_id)
                        downstream_port_id_to_router_mac_map[port_id] = downlink_dst_mac
                for neigh_type in upstream_neigh_types:
                    if neigh_type in neighbor["name"].upper():
                        upstream_ports[neighbor['namespace']].append(interface)
                        upstream_port_ids.append(port_id)
                        upstream_port_id_to_router_mac_map[port_id] = rand_selected_dut.facts["router_mac"]
                        if neigh_type == "PT0":
                            upstream_service_ports[neighbor['namespace']].append(interface)

    # stop garp service for single tor
    if 'dualtor' not in tbinfo['topo']['name']:
        logging.info("Stopping GARP service on single tor")
        ptfhost.shell("supervisorctl stop garp_service", module_ignore_errors=True)

    # If running on a dual ToR testbed, any uplink for either ToR is an acceptable
    # source or destination port
    if 'dualtor' in tbinfo['topo']['name'] and rand_unselected_dut is not None:
        peer_mg_facts = rand_unselected_dut.get_extended_minigraph_facts(tbinfo)
        lo_dev = "Loopback2"
        if is_multi_binding_acl():
            upstream_port_ids = []
            upstream_port_id_to_router_mac_map = {}
        for interface, neighbor in list(peer_mg_facts['minigraph_neighbors'].items()):
            if (topo == "t1" and "T2" in neighbor["name"]) or (topo == "t0" and "T1" in neighbor["name"]):
                port_id = peer_mg_facts["minigraph_ptf_indices"][interface]
                upstream_port_ids.append(port_id)
                upstream_port_id_to_router_mac_map[port_id] = rand_unselected_dut.facts["router_mac"]
    else:
        lo_dev = "Loopback0"

    # Get the list of LAGs
    port_channels = mg_facts["minigraph_portchannels"]
    selected_tor_loopback_ip = get_iface_ip(mg_facts, lo_dev)

    # TODO: We should make this more robust (i.e. bind all active front-panel ports)
    acl_table_ports = defaultdict(list)

    if (topo in ["t0", "mx", "m0_vlan", "m0_l3", "m1", "ft2"]
            or tbinfo["topo"]["name"] in ("t1", "t1-8", "t1-lag", "t1-28-lag", "t1-48-lag")
            or 't1-isolated' in tbinfo["topo"]["name"]):
        for namespace, port in list(downstream_ports.items()):
            acl_table_ports[namespace] += port
            # In multi-asic we need config both in host and namespace.
            if namespace:
                acl_table_ports[''] += port
    if (
        len(port_channels)
        and (
            topo in ["t0", "m0_vlan", "m0_l3"]
            or tbinfo["topo"]["name"] in (
                "t1-lag", "t1-64-lag", "t1-64-lag-clet",
                "t1-56-lag", "t1-28-lag", "t1-32-lag", "t1-48-lag",
                "t1-f2-d10u8", "t1-f2-d10u8-32",
            )
            or 't1-isolated' in tbinfo["topo"]["name"]
        )
    ):
        for k, v in list(port_channels.items()):
            acl_table_ports[v['namespace']].append(k)
            # In multi-asic we need config both in host and namespace.
            if v['namespace']:
                acl_table_ports[''].append(k)
        # Add upstream ports not covered by any PortChannel
        pc_members = set()
        for pc in port_channels.values():
            pc_members.update(pc.get('members', []))
        for namespace, port in list(upstream_ports.items()):
            non_pc_ports = [p for p in port if p not in pc_members]
            acl_table_ports[namespace] += non_pc_ports
            # In multi-asic we need config both in host and namespace.
            if namespace:
                acl_table_ports[''] += non_pc_ports
    elif topo == "t2":
        acl_table_ports = t2_info['acl_table_ports']
    elif topo == "lt2":
        # For LT2, add portchannels for downstream links
        for k, v in list(port_channels.items()):
            acl_table_ports[v['namespace']].append(k)
        # Add standalone RIFs for upstream links. PortChannel members cannot
        # also be bound to the ACL table as physical interfaces.
        pc_members = defaultdict(set)
        for pc in port_channels.values():
            pc_members[pc['namespace']].update(pc.get('members', []))
        for namespace, port in list(upstream_ports.items()):
            acl_table_ports[namespace] += [
                interface for interface in port if interface not in pc_members[namespace]
            ]
    elif topo in ("urh", "lrh"):
        # For URH/LRH, ports may be in portchannels — raw PC member interfaces
        # cannot bind ACLs, so add PortChannel names and filter out ports in portchannels.
        ports_in_pc = set()
        for pc_name, pc_info in list(port_channels.items()):
            pc_namespace = pc_info.get('namespace', '')
            acl_table_ports[pc_namespace].append(pc_name)
            if pc_namespace:
                acl_table_ports[''].append(pc_name)
            ports_in_pc.update(pc_info.get('members', []))

        # Add any standalone interfaces not in a portchannel
        for namespace, ports in list(upstream_ports.items()) + list(downstream_ports.items()):
            for port in ports:
                if port in ports_in_pc:
                    continue
                acl_table_ports[namespace].append(port)
                if namespace:
                    acl_table_ports[''].append(port)
    else:
        for namespace, port in list(upstream_ports.items()):
            acl_table_ports[namespace] += port
            # In multi-asic we need config both in host and namespace.
            if namespace:
                acl_table_ports[''] += port

    if re.match(r"t0-.*s\d+", tbinfo["topo"]["name"]):
        for namespace, port in list(upstream_service_ports.items()):
            acl_table_ports[namespace] += port
            # In multi-asic we need config both in host and namespace.
            if namespace:
                acl_table_ports[''] += port

    dest_mac_mapping = {
        "downlink->uplink": downstream_port_id_to_router_mac_map,
        "uplink->downlink": upstream_port_id_to_router_mac_map
    }

    setup_information = {
        "destination_mac": dest_mac_mapping,
        "downstream_port_ids": downstream_port_ids,
        "upstream_port_ids": upstream_port_ids,
        "acl_table_ports": acl_table_ports,
        "vlan_ports": vlan_ports,
        "topo": topo,
        "topo_name": tbinfo["topo"]["name"],
        "vlan_mac": vlan_mac,
        "loopback_ip": selected_tor_loopback_ip,
        "vlan_config": vlan_config
    }

    logger.info("Gathered variables for ACL test:\n{}".format(pprint.pformat(setup_information)))

    logger.info("Creating temporary folder \"{}\" for ACL test".format(DUT_TMP_DIR))
    for duthost in duthosts:
        duthost.command("mkdir -p {}".format(DUT_TMP_DIR))

    # Set the flag force_reload_macsec to True, if enable_macsec is set for this test run
    if is_macsec_enabled_for_test:
        setattr(ptfadapter, "force_reload_macsec", True)

    yield setup_information

    # Do not leak the VLAN specific rule IPs to other tests rendering the same ACL rule templates
    for key in vlan2_rule_var_names:
        if key in saved_vlan2_rule_vars:
            extra_vars[key] = saved_vlan2_rule_vars[key]
        else:
            extra_vars.pop(key, None)

    logger.info("Removing temporary directory \"{}\"".format(DUT_TMP_DIR))
    for duthost in duthosts:
        duthost.command("rm -rf {}".format(DUT_TMP_DIR))


@pytest.fixture(scope="module", params=["ipv4", "ipv6"])
def ip_version(request, tbinfo, duthosts, rand_one_dut_hostname):
    v6topo = "isolated-v6" in tbinfo["topo"]["name"]
    if request.param == "ipv4":
        if v6topo:
            pytest.skip("IPV4 ACL test not supported on isolated-v6 testbeds")
    else:       # ipv6
        if tbinfo["topo"]["type"] in ["t0"] and not v6topo:
            pytest.skip("IPV6 ACL test not currently supported on t0 testbeds")

    return request.param


@pytest.fixture(scope="module")
def populate_vlan_arp_entries(setup, ptfhost, duthosts, rand_one_dut_hostname, ip_version):
    """Set up the ARP responder utility in the PTF container."""
    global DOWNSTREAM_IP_PORT_MAP
    # For m0 topo, need to refresh this constant for two different scenario
    DOWNSTREAM_IP_PORT_MAP = {}
    if setup["topo"] not in ["t0", "mx", "m0_vlan"]:
        def noop():
            pass

        yield noop

        return  # Don't fall through to t0/mx/m0_vlan case

    addr_list = [DOWNSTREAM_DST_IP[ip_version], DOWNSTREAM_IP_TO_ALLOW[ip_version], DOWNSTREAM_IP_TO_BLOCK[ip_version]]

    vlan_host_map = defaultdict(dict)
    for i in range(len(addr_list)):
        mac = VLAN_BASE_MAC_PATTERN.format(i)
        port = random.choice(setup["vlan_ports"])
        addr = addr_list[i]
        vlan_host_map[port][str(addr)] = mac
        DOWNSTREAM_IP_PORT_MAP[addr] = port

    arp_responder_conf = {}
    for port in vlan_host_map:
        arp_responder_conf['eth{}'.format(port)] = vlan_host_map[port]

    with open(ARP_RESPONDER_DEFAULT_CONFIG, "w") as ar_config:
        json.dump(arp_responder_conf, ar_config)
    ptfhost.copy(src=ARP_RESPONDER_DEFAULT_CONFIG, dest=ARP_RESPONDER_DEFAULT_CONFIG)

    ready_file = "/tmp/arp_responder_acl.ready"
    ptfhost.host.options["variable_manager"].extra_vars.update({
        "arp_responder_args": "-e --ready-file {}".format(ready_file)
    })
    ptfhost.template(src="templates/arp_responder.conf.j2", dest="/etc/supervisor/conf.d/arp_responder.conf")

    try:
        ptfhost.shell("supervisorctl reread && supervisorctl update")
        ptfhost.shell("supervisorctl stop arp_responder", module_ignore_errors=True)
        ptfhost.file(path=ready_file, state="absent")
        ptfhost.shell("supervisorctl start arp_responder")
        ptfhost.wait_for(path=ready_file, state="present", timeout=60)

        def populate_arp_table():
            for dut in duthosts:
                dut.command("sonic-clear fdb all")
                dut.command("sonic-clear arp")
                dut.command("sonic-clear ndp")
                # Wait some time to ensure the async call of clear is completed
            time.sleep(20)
            for dut in duthosts:
                for addr in addr_list:
                    dut.command("ping {} -c 3".format(addr), module_ignore_errors=True)

        populate_arp_table()

        yield populate_arp_table
    finally:
        logging.info("Stopping ARP responder")
        ptfhost.shell("supervisorctl stop arp_responder", module_ignore_errors=True)
        # Remove the rendered config and readiness marker so a later test
        # cannot inherit stale responder state.
        for path in (ready_file, ARP_RESPONDER_DEFAULT_CONFIG):
            ptfhost.file(path=path, state="absent")

        for dut in duthosts:
            dut.command("sonic-clear fdb all")
            dut.command("sonic-clear arp")
            dut.command("sonic-clear ndp")


@pytest.fixture(scope="module", params=["ingress", "egress"])
def stage(request, duthosts, rand_one_dut_hostname, tbinfo, is_macsec_enabled_for_test):
    """Parametrize tests for Ingress/Egress stage testing.

    Args:
        request: A fixture to interact with Pytest data.
        duthosts: All DUTs belong to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
        is_macsec_enabled_for_test: flag for macsec topology selected for run.

    Returns:
        str: The ACL stage to be tested.

    """
    duthost = duthosts[rand_one_dut_hostname]
    pytest_require(
        request.param == "ingress" or duthost.facts.get("platform_asic") == "broadcom-dnx"
        or duthost.facts["asic_type"] not in ("broadcom"),
        "Egress ACLs are not currently supported on \"{}\" ASICs".format(duthost.facts["asic_type"])
    )

    # Skip ACL egress tests when run on macsec enabled toplogy with braodcom DNX
    if request.param == "egress" and is_macsec_enabled_for_test and \
            duthost.facts.get("platform_asic") == "broadcom-dnx":
        pytest.skip("Egress ACLs not supported with MACSEC on \"{}\" ASICs".format(duthost.facts["asic_type"]))

    return request.param


@pytest.fixture(scope="class")
def setup_standby_ports_on_rand_unselected_tor_class_scope(duthosts, rand_selected_dut, rand_unselected_dut,
                                                           active_active_ports, tbinfo):     # noqa: F811
    """Config the active-active dualtor that one ToR as active and the other as standby."""
    if not ('dualtor-aa' in tbinfo['topo']['name'] and active_active_ports):
        return

    def check_active_active_port_status(duthost, ports, status):
        logging.debug(f"Check mux status for ports {ports} is {status}")
        show_mux_status_ret = show_muxcable_status(duthost)
        logging.debug("show_mux_status_ret: {}".format(
            json.dumps(show_mux_status_ret, indent=4)))
        for port in ports:
            if port not in show_mux_status_ret:
                return False
            elif show_mux_status_ret[port]['status'] != status:
                return False
        return True

    def _config_the_active_active_dualtor(active_tor, standby_tor, ports, unconditionally=False):
        active_side_commands = []
        standby_side_commands = []
        logging.info(f"Configuring {active_tor.hostname} as active")
        logging.info(f"Configuring {standby_tor.hostname} as standby")
        for port in ports:
            active_side_commands.append(f"config mux mode active {port}")
            standby_side_commands.append(f"config mux mode standby {port}")

        if not check_active_active_port_status(active_tor, ports, 'active') or unconditionally:
            active_tor.shell_cmds(cmds=active_side_commands)
        standby_tor.shell_cmds(cmds=standby_side_commands)

        pytest_assert(wait_until(30, 5, 0, check_active_active_port_status, active_tor, ports, 'active'),
                      f"Could not config ports {ports} to active on {active_tor.hostname}")
        pytest_assert(wait_until(30, 5, 0, check_active_active_port_status, standby_tor, ports, 'standby'),
                      f"Could not config ports {ports} to standby on {standby_tor.hostname}")

        ports_to_restore.extend(ports)

    ports_to_restore = []
    _config_the_active_active_dualtor(
        rand_selected_dut, rand_unselected_dut, active_active_ports)

    yield

    if ports_to_restore:
        restore_cmds = []
        for port in ports_to_restore:
            restore_cmds.append(f"config mux mode auto {port}")

        for duthost in duthosts:
            duthost.shell_cmds(cmds=restore_cmds)


def create_custom_acl_table_type(duthost):
    duthost.copy(src=MULTI_BINDING_ACL_TABLE_TYPE_SRC_FILE, dest=MULTI_BINDING_ACL_TABLE_TYPE_DST_FILE)
    duthost.command(f"sonic-cfggen -j {MULTI_BINDING_ACL_TABLE_TYPE_DST_FILE} -w")


def remove_custom_acl_table_type(duthost):
    duthost.shell("sonic-db-cli CONFIG_DB del \'ACL_TABLE_TYPE|MULTI_BINDING_ACL\'")


@pytest.fixture(scope="class", autouse=True)
def multi_binding_acl_table_type(duthosts, rand_selected_dut):
    if is_multi_binding_acl():
        create_custom_acl_table_type(rand_selected_dut)
        yield
        remove_custom_acl_table_type(rand_selected_dut)
    else:
        yield


def create_or_remove_acl_table(duthost, acl_table_config, setup, op, topo):
    for sonic_host_or_asic_inst in duthost.get_sonic_host_and_frontend_asic_instance():
        namespace = sonic_host_or_asic_inst.namespace if hasattr(sonic_host_or_asic_inst, 'namespace') else ''
        if op == "add":
            logger.info("Creating ACL table: \"{}\" in namespace {} on device {}"
                        .format(acl_table_config["table_name"], namespace, duthost))
            if topo == "t2":
                acl_table_ports = setup["acl_table_ports"]
                acl_table_ports = acl_table_ports[duthost]
                if not len(acl_table_ports[namespace]):
                    continue
            else:
                acl_table_ports = setup["acl_table_ports"]
            sonic_host_or_asic_inst.command(
                "config acl add table {} {} -s {} -p {}".format(
                    acl_table_config["table_name"],
                    acl_table_config["table_type"],
                    acl_table_config["table_stage"],
                    ",".join(acl_table_ports[namespace]),
                )
            )
        else:
            logger.info("Removing ACL table \"{}\" in namespace {} on device {}"
                        .format(acl_table_config["table_name"], namespace, duthost))
            sonic_host_or_asic_inst.command("config acl remove table {}".format(acl_table_config["table_name"]))


@pytest.fixture(scope="class")
def acl_table(duthosts, rand_selected_dut, rand_one_dut_hostname, setup, stage, ip_version, tbinfo,
              # make sure the tear down of core_dump_and_config_check happened after acl_table
              core_dump_and_config_check
              ):
    """Apply ACL table configuration and remove after tests.

    Args:
        duthosts: All DUTs belong to the testbed.
        rand_selected_dut: the fixture to select a random dut to run test.
        setup: Parameters for the ACL tests.
        stage: The ACL stage under test.
        ip_version: The IP version under test
        multi_binding_acl_table_type: A fixture to create or remove the multi binding ACL table type.
    Yields:
        The ACL table configuration.

    """
    if is_multi_binding_acl():
        if stage == "egress":
            pytest.skip("Not applicable for multi binding ACL")
        table_name = f"MULTI_BINDING_{stage.upper()}_{ip_version.upper()}_TEST"
        table_type = "MULTI_BINDING_ACL"
        duthosts = [rand_selected_dut]
    else:
        table_name = f"DATA_{stage.upper()}_{ip_version.upper()}_TEST"
        table_type = "L3" if ip_version == "ipv4" else "L3V6"

    topo = tbinfo["topo"]["type"]

    acl_table_config = {
        "table_name": table_name,
        "table_ports": ",".join(setup["acl_table_ports"]['']),
        "table_stage": stage,
        "table_type": table_type,
        "loopback_ip": setup["loopback_ip"]
    }
    logger.info("Generated ACL table configuration:\n{}".format(pprint.pformat(acl_table_config)))

    dut_to_analyzer_map = {}

    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts:
            executor.submit(set_up_acl_table_single_dut, acl_table_config, dut_to_analyzer_map, duthost, setup, topo)
    try:
        yield acl_table_config
    finally:
        with SafeThreadPoolExecutor(max_workers=8) as executor:
            for duthost, loganalyzer in list(dut_to_analyzer_map.items()):
                executor.submit(tear_down_acl_table_single_dut, acl_table_config, duthost, loganalyzer, setup, topo)


def tear_down_acl_table_single_dut(acl_table_config, duthost, loganalyzer, setup, topo):
    loganalyzer.expect_regex = [LOG_EXPECT_ACL_TABLE_REMOVE_RE]
    with loganalyzer:
        create_or_remove_acl_table(duthost, acl_table_config, setup, "remove", topo)
        wait_until(60, 10, 0, check_msg_in_syslog,
                   duthost, LOG_EXPECT_ACL_TABLE_REMOVE_RE)


def set_up_acl_table_single_dut(acl_table_config, dut_to_analyzer_map, duthost, setup, topo):
    if duthost.is_supervisor_node():
        return
    loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix="acl")
    loganalyzer.load_common_config()
    dut_to_analyzer_map[duthost] = loganalyzer
    try:
        loganalyzer.expect_regex = [LOG_EXPECT_ACL_TABLE_CREATE_RE]
        # Ignore any other errors to reduce noise
        loganalyzer.ignore_regex = [r".*"]
        with loganalyzer:
            create_or_remove_acl_table(duthost, acl_table_config, setup, "add", topo)
            wait_until(300, 20, 0, check_msg_in_syslog,
                       duthost, LOG_EXPECT_ACL_TABLE_CREATE_RE)
    except LogAnalyzerError as err:
        # Cleanup Config DB if table creation failed
        logger.error("ACL table creation failed, attempting to clean-up...")
        create_or_remove_acl_table(duthost, acl_table_config, setup, "remove", topo)
        raise err


class BaseAclTest(six.with_metaclass(ABCMeta, object)):
    """Base class for testing ACL rules.

    Subclasses must provide `setup_rules` method to prepare ACL rules for traffic testing.

    They can optionally override `teardown_rules`, which will otherwise remove the rules by
    applying an empty configuration file.
    """

    ACL_COUNTERS_UPDATE_INTERVAL_SECS = 30

    @abstractmethod
    def setup_rules(self, dut, acl_table, ip_version, tbinfo, gnmi_connection):
        """Setup ACL rules for testing.

        Args:
            dut: The DUT having ACLs applied.
            acl_table: Configuration info for the ACL table.

        """
        pass

    def post_setup_hook(self, dut, localhost, populate_vlan_arp_entries, tbinfo, conn_graph_facts):     # noqa: F811
        """Perform actions after rules have been applied.

        Args:
            dut: The DUT having ACLs applied.
            localhost: The host from which tests are run.
            populate_vlan_arp_entries: A function to populate ARP/FDB tables for VLAN interfaces.

        """
        pass

    def teardown_rules(self, dut):
        """Tear down ACL rules once the tests have completed.

        Args:
            dut: The DUT having ACLs applied.

        """
        logger.info("Finished with tests, removing all ACL rules...")

        # Copy empty rules configuration
        dut.copy(src=os.path.join(FILES_DIR, ACL_REMOVE_RULES_FILE), dest=DUT_TMP_DIR)
        remove_rules_dut_path = os.path.join(DUT_TMP_DIR, ACL_REMOVE_RULES_FILE)

        # Remove the rules
        logger.info("Applying \"{}\"".format(remove_rules_dut_path))
        dut.command("config acl update full {}".format(remove_rules_dut_path))

    @pytest.fixture(scope="class", autouse=True)
    def acl_rules(self, duthosts, localhost, setup, acl_table, populate_vlan_arp_entries, tbinfo,
                  ip_version, conn_graph_facts, gnmi_connection, rand_selected_dut):        # noqa: F811
        """Setup/teardown ACL rules for the current set of tests.

        Args:
            duthosts: All DUTs belong to the testbed.
            rand_one_dut_hostname: hostname of a random chosen dut to run test.
            localhost: The host from which tests are run.
            setup: Parameters for the ACL tests.
            acl_table: Configuration info for the ACL table.
            populate_vlan_arp_entries: A function to populate ARP/FDB tables for VLAN interfaces.
            rand_selected_dut: the fixture to select a random dut to run test.

        """
        dut_to_analyzer_map = {}
        if is_multi_binding_acl():
            duthosts = [rand_selected_dut]
        with SafeThreadPoolExecutor(max_workers=8) as executor:
            for duthost in duthosts:
                executor.submit(self.set_up_acl_rules_single_dut, acl_table, conn_graph_facts,
                                dut_to_analyzer_map, duthost, ip_version, localhost,
                                populate_vlan_arp_entries, tbinfo, gnmi_connection)
        logger.info("Set up acl_rules finished")

        try:
            yield
        finally:
            with SafeThreadPoolExecutor(max_workers=8) as executor:
                for duthost, loganalyzer in list(dut_to_analyzer_map.items()):
                    executor.submit(self.tear_down_acl_rule_single_dut, duthost, loganalyzer)
            logger.info("Tear down acl_rules finished")

    def tear_down_acl_rule_single_dut(self, duthost, loganalyzer):
        if duthost.is_supervisor_node():
            return
        loganalyzer.expect_regex = [LOG_EXPECT_ACL_RULE_REMOVE_RE]
        with loganalyzer:
            logger.info("Removing ACL rules")
            self.teardown_rules(duthost)
            wait_until(60, 10, 0, check_msg_in_syslog,
                       duthost, LOG_EXPECT_ACL_RULE_REMOVE_RE)

    def set_up_acl_rules_single_dut(self, acl_table,
                                    conn_graph_facts, dut_to_analyzer_map, duthost,     # noqa: F811
                                    ip_version, localhost,
                                    populate_vlan_arp_entries, tbinfo, gnmi_connection):
        logger.info("{}: ACL rule application started".format(duthost.hostname))
        if duthost.is_supervisor_node():
            return
        loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix="acl_rules")
        loganalyzer.load_common_config()
        dut_to_analyzer_map[duthost] = loganalyzer
        try:
            loganalyzer.expect_regex = [LOG_EXPECT_ACL_RULE_CREATE_RE]
            # Ignore any other errors to reduce noise
            loganalyzer.ignore_regex = [r".*"]
            with loganalyzer:
                self.setup_rules(duthost, acl_table, ip_version, tbinfo, gnmi_connection)
                # Give the dut some time for the ACL rules to be applied and LOG message generated
                wait_until(300, 20, 0, check_msg_in_syslog,
                           duthost, LOG_EXPECT_ACL_RULE_CREATE_RE)

            self.post_setup_hook(duthost, localhost, populate_vlan_arp_entries, tbinfo, conn_graph_facts)

            assert self.check_rule_counters(duthost), "Rule counters should be ready!"

        except LogAnalyzerError as err:
            # Cleanup Config DB if rule creation failed
            logger.error("ACL rule application failed, attempting to clean-up...")
            self.teardown_rules(duthost)
            raise err
        logger.info("{}: ACL rule application finished".format(duthost.hostname))

    @pytest.yield_fixture(scope="class", autouse=True)
    def counters_sanity_check(self, duthosts, acl_rules, acl_table, rand_selected_dut):
        """Validate that the counters for each rule in the rules list increased as expected.

        This fixture yields a list of rule IDs. The test case should add on to this list if
        it is required to check the rule for increased counters.

        After the test cases pass, the fixture will wait for the ACL counters to update and then
        check if the counters for each rule in the list were increased.

        Args:
            duthosts: All DUTs belong to the testbed.
            rand_one_dut_hostname: hostname of a random chosen dut to run test.
            acl_rules: Fixture that sets up the ACL rules.
            acl_table: Fixture that sets up the ACL table.
            rand_selected_dut: the fixture to select a random dut to run test.

        """
        acl_facts = defaultdict(dict)
        table_name = acl_table["table_name"]
        skip_byte_accounting = False
        if is_multi_binding_acl():
            duthosts = [rand_selected_dut]
        for duthost in duthosts:
            if duthost.is_supervisor_node():
                continue
            acl_facts[duthost]['before'] = \
                duthost.acl_facts()["ansible_facts"]["ansible_acl_facts"][table_name]["rules"]

        rule_list = []
        yield rule_list

        if not rule_list:
            return

        # Wait for orchagent to update the ACL counters
        time.sleep(self.ACL_COUNTERS_UPDATE_INTERVAL_SECS)

        for duthost in duthosts:
            if duthost.facts["asic_type"] == 'vs':
                logger.info('Skip checking rule counters for vs platform')
                return
            if duthost.is_supervisor_node():
                continue
            acl_facts[duthost]['after'] = \
                duthost.acl_facts()["ansible_facts"]["ansible_acl_facts"][table_name]["rules"]

        for duthost in duthosts:
            if duthost.is_supervisor_node():
                continue
            pytest_assert(len(acl_facts[duthost]['before']) == len(acl_facts[duthost]['after']),
                          f"ACL rule count mismatch: {len(acl_facts[duthost]['before'])} != "
                          f"{len(acl_facts[duthost]['after'])}")

        for rule in rule_list:
            rule = "RULE_{}".format(rule)

            counters_before = {
                PACKETS_COUNT: 0,
                BYTES_COUNT: 0
            }
            for duthost in duthosts:
                if duthost.is_supervisor_node():
                    continue
                counters_before[PACKETS_COUNT] += acl_facts[duthost]['before'][rule][PACKETS_COUNT]
                counters_before[BYTES_COUNT] += acl_facts[duthost]['before'][rule][BYTES_COUNT]
            logger.info("Counters for ACL rule \"{}\" before traffic:\n{}"
                        .format(rule, pprint.pformat(counters_before)))

            counters_after = {
                PACKETS_COUNT: 0,
                BYTES_COUNT: 0
            }

            for duthost in duthosts:
                if duthost.is_supervisor_node():
                    continue
                counters_after[PACKETS_COUNT] += acl_facts[duthost]['after'][rule][PACKETS_COUNT]
                counters_after[BYTES_COUNT] += acl_facts[duthost]['after'][rule][BYTES_COUNT]
                if duthost.facts["platform"] in ["x86_64-8111_32eh_o-r0",
                                                 "x86_64-8122_64eh_o-r0",
                                                 "x86_64-8122_64ehf_o-r0",
                                                 "x86_64-8122x_64ef_o-r0",
                                                 "x86_64-8223_64e_mo-r0",
                                                 "x86_64-8223_64ef_mo-r0"]:
                    skip_byte_accounting = True

            logger.info("Counters for ACL rule \"{}\" after traffic:\n{}"
                        .format(rule, pprint.pformat(counters_after)))

            pytest_assert(counters_after[PACKETS_COUNT] > counters_before[PACKETS_COUNT],
                          f"ACL rule count mismatch: {counters_after[PACKETS_COUNT]} should be greater than "
                          f"{counters_before[PACKETS_COUNT]}")
            if not skip_byte_accounting:
                pytest_assert(counters_after[BYTES_COUNT] > counters_before[BYTES_COUNT],
                              f"ACL rule count mismatch: {counters_after[BYTES_COUNT]} should be greater than "
                              f"{counters_before[BYTES_COUNT]}")
            else:
                logger.info("No byte counters for this hwsku\n")

    @pytest.fixture(params=["downlink->uplink", "uplink->downlink"])
    def direction(self, request, tbinfo):
        """Parametrize test based on direction of traffic."""
        if is_multi_binding_acl() and request.param == "downlink->uplink":
            pytest.skip("Not applicable for multi binding ACL")

        # Skip uplink->downlink test on FT2 as it's the same as downlink->uplink
        if tbinfo["topo"]["type"] == "ft2" and request.param == "uplink->downlink":
            pytest.skip("Skip uplink->downlink test on FT2")
        return request.param

    def check_rule_counters(self, duthost):
        if duthost.facts['asic_type'] == 'vs':
            logger.info('Skip checking rule counters for vs platform')
            return True

        plt_wait_dict = get_plt_wait_time(duthost, "acl/test_acl.py")
        wait = plt_wait_dict.get("wait", 300)
        logger.info('Wait for {} to ensure all rule counters are ready'.format(wait))
        return wait_until(wait, 2, 0, self.check_rule_counters_internal, duthost)

    def check_rule_counters_internal(self, duthost):
        for asic_id in duthost.get_frontend_asic_ids():
            res = duthost.asic_instance(asic_id).command('aclshow -a')

            num_of_lines = len(res['stdout'].split('\n'))

            if num_of_lines <= 2 or 'N/A' in res['stdout']:
                return False

        return True

    @pytest.fixture(autouse=True)
    def get_src_port(self, setup, direction):
        """Get a source port for the current test."""
        src_ports = setup["downstream_port_ids"] if direction == "downlink->uplink" else setup["upstream_port_ids"]
        src_port = random.choice(src_ports)
        logger.info("Selected source port {}".format(src_port))
        self.src_port = src_port

    def get_dst_ports(self, setup, direction):
        """Get the set of possible destination ports for the current test."""
        if setup["topo_name"] in ("t1-isolated-d32", "t1-isolated-d128"):
            return setup["upstream_port_ids"] + setup["downstream_port_ids"] if direction == "downlink->uplink" \
                    else setup["downstream_port_ids"]
        return setup["upstream_port_ids"] if direction == "downlink->uplink" else setup["downstream_port_ids"]

    def get_dst_ip(self, direction, ip_version):
        """Get the default destination IP for the current test."""
        return UPSTREAM_DST_IP[ip_version] if direction == "downlink->uplink" else DOWNSTREAM_DST_IP[ip_version]

    def tcp_packet(self, setup, direction, ptfadapter, ip_version,
                   src_ip=None, dst_ip=None, proto=None, sport=0x4321, dport=0x51, flags=None):
        """Generate a TCP packet for testing."""
        src_ip = src_ip or DEFAULT_SRC_IP[ip_version]
        dst_ip = dst_ip or self.get_dst_ip(direction, ip_version)
        if ip_version == "ipv4":
            pkt = testutils.simple_tcp_packet(
                eth_dst=setup["destination_mac"][direction][self.src_port],
                eth_src=ptfadapter.dataplane.get_mac(*list(ptfadapter.dataplane.ports.keys())[0]),
                ip_dst=dst_ip,
                ip_src=src_ip,
                tcp_sport=sport,
                tcp_dport=dport,
                ip_ttl=64
            )

            if proto:
                pkt["IP"].proto = proto
        else:
            pkt = testutils.simple_tcpv6_packet(
                eth_dst=setup["destination_mac"][direction][self.src_port],
                eth_src=ptfadapter.dataplane.get_mac(*list(ptfadapter.dataplane.ports.keys())[0]),
                ipv6_dst=dst_ip,
                ipv6_src=src_ip,
                tcp_sport=sport,
                tcp_dport=dport,
                ipv6_hlim=64
            )

            if proto:
                pkt["IPv6"].nh = proto

        if flags:
            pkt["TCP"].flags = flags

        return pkt

    def udp_packet(self, setup, direction, ptfadapter, ip_version, src_ip=None, dst_ip=None, sport=1234, dport=80):
        """Generate a UDP packet for testing."""
        src_ip = src_ip or DEFAULT_SRC_IP[ip_version]
        dst_ip = dst_ip or self.get_dst_ip(direction, ip_version)
        if ip_version == "ipv4":
            return testutils.simple_udp_packet(
                eth_dst=setup["destination_mac"][direction][self.src_port],
                eth_src=ptfadapter.dataplane.get_mac(*list(ptfadapter.dataplane.ports.keys())[0]),
                ip_dst=dst_ip,
                ip_src=src_ip,
                udp_sport=sport,
                udp_dport=dport,
                ip_ttl=64
            )
        else:
            return testutils.simple_udpv6_packet(
                eth_dst=setup["destination_mac"][direction][self.src_port],
                eth_src=ptfadapter.dataplane.get_mac(*list(ptfadapter.dataplane.ports.keys())[0]),
                ipv6_dst=dst_ip,
                ipv6_src=src_ip,
                udp_sport=sport,
                udp_dport=dport,
                ipv6_hlim=64
            )

    def icmp_packet(self, setup, direction, ptfadapter, ip_version, src_ip=None, dst_ip=None, icmp_type=8, icmp_code=0):
        """Generate an ICMP packet for testing."""
        src_ip = src_ip or DEFAULT_SRC_IP[ip_version]
        dst_ip = dst_ip or self.get_dst_ip(direction, ip_version)
        if ip_version == "ipv4":
            return testutils.simple_icmp_packet(
                eth_dst=setup["destination_mac"][direction][self.src_port],
                eth_src=ptfadapter.dataplane.get_mac(*list(ptfadapter.dataplane.ports.keys())[0]),
                ip_dst=dst_ip,
                ip_src=src_ip,
                icmp_type=icmp_type,
                icmp_code=icmp_code,
                ip_ttl=64,
            )
        else:
            return testutils.simple_icmpv6_packet(
                eth_dst=setup["destination_mac"][direction][self.src_port],
                eth_src=ptfadapter.dataplane.get_mac(*list(ptfadapter.dataplane.ports.keys())[0]),
                ipv6_dst=dst_ip,
                ipv6_src=src_ip,
                icmp_type=icmp_type,
                icmp_code=icmp_code,
                ipv6_hlim=64,
            )

    def expected_mask_routed_packet(self, pkt, ip_version):
        """Generate the expected mask for a routed packet."""
        exp_pkt = pkt.copy()

        exp_pkt = mask.Mask(exp_pkt)
        exp_pkt.set_do_not_care_scapy(packet.Ether, "dst")
        exp_pkt.set_do_not_care_scapy(packet.Ether, "src")

        if ip_version == "ipv4":
            exp_pkt.set_do_not_care_scapy(packet.IP, "chksum")
            # In multi-asic we cannot determine this so ignore.
            exp_pkt.set_do_not_care_scapy(packet.IP, 'ttl')
        else:
            # In multi-asic we cannot determine this so ignore.
            exp_pkt.set_do_not_care_scapy(packet.IPv6, 'hlim')

        return exp_pkt

    def test_ingress_unmatched_blocked(self, setup, direction, ptfadapter, ip_version, stage):
        """Verify that unmatched packets are dropped for ingress."""
        if stage == "egress":
            pytest.skip("Only run for ingress")

        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version)
        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)

    def test_egress_unmatched_forwarded(self, setup, direction, ptfadapter, ip_version, stage):
        """Verify that default egress rule allow all traffics"""
        if stage == "ingress":
            pytest.skip("Only run for egress")

        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version)
        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)

    def test_source_ip_match_forwarded(self, setup, direction, ptfadapter,
                                       counters_sanity_check, ip_version):
        """Verify that we can match and forward a packet on source IP."""
        src_ip = "20.0.0.2" if ip_version == "ipv4" else "60c0:a800::6"
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(1)

    def test_rules_priority_forwarded(self, setup, direction, ptfadapter,
                                      counters_sanity_check, ip_version):
        """Verify that we respect rule priorities in the forwarding case."""
        src_ip = "20.0.0.7" if ip_version == "ipv4" else "60c0:a800::7"
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(20)

    def test_rules_priority_dropped(self, setup, direction, ptfadapter,
                                    counters_sanity_check, ip_version):
        """Verify that we respect rule priorities in the drop case."""
        src_ip = "20.0.0.3" if ip_version == "ipv4" else "60c0:a800::4"
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(7)

    def test_dest_ip_match_forwarded(self, setup, direction, ptfadapter,
                                     counters_sanity_check, ip_version, vlan_name):
        """Verify that we can match and forward a packet on destination IP."""
        dst_ip = DOWNSTREAM_IP_TO_ALLOW[ip_version] \
            if direction == "uplink->downlink" else UPSTREAM_IP_TO_ALLOW[ip_version]
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, dst_ip=dst_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        # Because m0_l3_scenario use different IPs, so need to verify different acl rules.
        if direction == "uplink->downlink":
            if setup["topo"] == "m0_l3":
                if ip_version == "ipv6":
                    rule_id = 32
                else:
                    rule_id = 30
            elif setup["topo"] in ["m0_vlan", "mx"] or setup["vlan_config"] in ["one_vlan_a", "two_vlan_a"]:
                if ip_version == "ipv6":
                    rule_id = 34 if vlan_name == "Vlan1000" else 36
                else:
                    rule_id = 33 if vlan_name == "Vlan1000" else 2
                logging.info("topo: {} vlan_config: {} vlan_name: {} rule_id: {} ".format(
                    setup["topo"], setup["vlan_config"], vlan_name, rule_id))
            elif "-v6-" in setup["topo_name"]:
                if setup["topo"] in ['t0']:
                    rule_id = 34
                else:
                    rule_id = 38
            else:
                rule_id = 2
        else:
            rule_id = 3
        counters_sanity_check.append(rule_id)

    def test_dest_ip_match_dropped(self, setup, direction, ptfadapter,
                                   counters_sanity_check, ip_version, vlan_name):
        """Verify that we can match and drop a packet on destination IP."""
        dst_ip = DOWNSTREAM_IP_TO_BLOCK[ip_version] \
            if direction == "uplink->downlink" else UPSTREAM_IP_TO_BLOCK[ip_version]
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, dst_ip=dst_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        # Because m0_l3_scenario use different IPs, so need to verify different acl rules.
        if direction == "uplink->downlink":
            if setup["topo"] == "m0_l3":
                if ip_version == "ipv6":
                    rule_id = 33
                else:
                    rule_id = 31
            elif setup["topo"] in ["m0_vlan", "mx"] or setup["vlan_config"] in ["one_vlan_a", "two_vlan_a"]:
                if ip_version == "ipv6":
                    rule_id = 35 if vlan_name == "Vlan1000" else 37
                else:
                    rule_id = 32 if vlan_name == "Vlan1000" else 15
                logging.info("topo: {} vlan_config: {} vlan_name: {} rule_id: {} ".format(
                    setup["topo"], setup["vlan_config"], vlan_name, rule_id))
            elif "-v6-" in setup["topo_name"]:
                if setup["topo"] in ['t0']:
                    rule_id = 35
                else:
                    rule_id = 39
            else:
                rule_id = 15
        else:
            rule_id = 16
        counters_sanity_check.append(rule_id)

    def test_source_ip_match_dropped(self, setup, direction, ptfadapter,
                                     counters_sanity_check, ip_version):
        """Verify that we can match and drop a packet on source IP."""
        src_ip = "20.0.0.6" if ip_version == "ipv4" else "60c0:a800::3"
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(14)

    def test_udp_source_ip_match_forwarded(self, setup, direction, ptfadapter,
                                           counters_sanity_check, ip_version):
        """Verify that we can match and forward a UDP packet on source IP."""
        src_ip = "20.0.0.4" if ip_version == "ipv4" else "60c0:a800::8"
        pkt = self.udp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(13)

    def test_udp_source_ip_match_dropped(self, setup, direction, ptfadapter,
                                         counters_sanity_check, ip_version):
        """Verify that we can match and drop a UDP packet on source IP."""
        src_ip = "20.0.0.8" if ip_version == "ipv4" else "60c0:a800::2"
        pkt = self.udp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(26)

    def test_icmp_source_ip_match_dropped(self, setup, direction, ptfadapter,
                                          counters_sanity_check, ip_version):
        """Verify that we can match and drop an ICMP packet on source IP."""
        src_ip = "20.0.0.8" if ip_version == "ipv4" else "60c0:a800::2"
        pkt = self.icmp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(25)

    def test_icmp_source_ip_match_forwarded(self, setup, direction, ptfadapter,
                                            counters_sanity_check, ip_version):
        """Verify that we can match and forward an ICMP packet on source IP."""
        src_ip = "20.0.0.4" if ip_version == "ipv4" else "60c0:a800::8"
        pkt = self.icmp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(12)

    def test_l4_dport_match_forwarded(self, setup, direction, ptfadapter,
                                      counters_sanity_check, ip_version):
        """Verify that we can match and forward on L4 destination port."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, dport=0x1217)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(9)

    def test_l4_sport_match_forwarded(self, setup, direction, ptfadapter,
                                      counters_sanity_check, ip_version):
        """Verify that we can match and forward on L4 source port."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, sport=0x120D)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(4)

    def test_l4_dport_range_match_forwarded(self, setup, direction, ptfadapter,
                                            counters_sanity_check, ip_version):
        """Verify that we can match and forward on a range of L4 destination ports."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, dport=0x123B)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(11)

    def test_l4_sport_range_match_forwarded(self, setup, direction, ptfadapter,
                                            counters_sanity_check, ip_version):
        """Verify that we can match and forward on a range of L4 source ports."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, sport=0x123A)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(10)

    def test_l4_dport_range_match_dropped(self, setup, direction, ptfadapter,
                                          counters_sanity_check, ip_version):
        """Verify that we can match and drop on a range of L4 destination ports."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, dport=0x127B)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(22)

    def test_l4_sport_range_match_dropped(self, setup, direction, ptfadapter,
                                          counters_sanity_check, ip_version):
        """Verify that we can match and drop on a range of L4 source ports."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, sport=0x1271)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(17)

    def test_ip_proto_match_forwarded(self, setup, direction, ptfadapter,
                                      counters_sanity_check, ip_version):
        """Verify that we can match and forward on the IP protocol."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, proto=0x7E)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(5)

    def test_tcp_flags_match_forwarded(self, setup, direction, ptfadapter,
                                       counters_sanity_check, ip_version):
        """Verify that we can match and forward on the TCP flags."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, flags=0x1B)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(6)

    def test_l4_dport_match_dropped(self, setup, direction, ptfadapter,
                                    counters_sanity_check, ip_version):
        """Verify that we can match and drop on L4 destination port."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, dport=0x127B)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(22)

    def test_l4_sport_match_dropped(self, setup, direction, ptfadapter,
                                    counters_sanity_check, ip_version):
        """Verify that we can match and drop on L4 source port."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, sport=0x1271)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(17)

    def test_ip_proto_match_dropped(self, setup, direction, ptfadapter,
                                    counters_sanity_check, ip_version):
        """Verify that we can match and drop on the IP protocol."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, proto=0x7F)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(18)

    def test_tcp_flags_match_dropped(self, setup, direction, ptfadapter,
                                     counters_sanity_check, ip_version):
        """Verify that we can match and drop on the TCP flags."""
        pkt = self.tcp_packet(setup, direction, ptfadapter, ip_version, flags=0x24)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, True, ip_version)
        counters_sanity_check.append(19)

    def test_icmp_match_forwarded(self, setup, direction, ptfadapter,
                                  counters_sanity_check, ip_version):
        """Verify that we can match and drop on the TCP flags."""
        src_ip = "20.0.0.10" if ip_version == "ipv4" else "60c0:a800::10"
        pkt = self.icmp_packet(setup, direction, ptfadapter, ip_version, src_ip=src_ip, icmp_type=3, icmp_code=1)

        self._verify_acl_traffic(setup, direction, ptfadapter, pkt, False, ip_version)
        counters_sanity_check.append(29)

    def _verify_acl_traffic(self, setup, direction, ptfadapter, pkt, dropped, ip_version):
        exp_pkt = self.expected_mask_routed_packet(pkt, ip_version)

        if ip_version == "ipv4":
            downstream_dst_port = DOWNSTREAM_IP_PORT_MAP.get(pkt[packet.IP].dst)
        else:
            downstream_dst_port = DOWNSTREAM_IP_PORT_MAP.get(pkt[packet.IPv6].dst)

        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, self.src_port, pkt)
        if direction == "uplink->downlink" and downstream_dst_port:
            if dropped:
                try:
                    testutils.verify_no_packet(ptfadapter, exp_pkt, downstream_dst_port)
                except:
                    debug_acl_failure(pkt, ip_version)
            else:
                try:
                    testutils.verify_packet(ptfadapter, exp_pkt, downstream_dst_port)
                except:
                    debug_acl_failure(pkt, ip_version)
        else:
            if dropped:
                try:
                    testutils.verify_no_packet_any(ptfadapter, exp_pkt, ports=self.get_dst_ports(setup, direction))
                except:
                    debug_acl_failure(pkt, ip_version)
            else:
                try:
                    testutils.verify_packet_any_port(ptfadapter, exp_pkt, ports=self.get_dst_ports(setup, direction),
                                                     timeout=20)
                except:
                    debug_acl_failure(pkt, ip_version)


class TestBasicAcl(BaseAclTest):
    """Test Basic functionality of ACL rules (i.e. setup with full update on a running device)."""

    def setup_rules(self, dut, acl_table, ip_version, tbinfo, gnmi_connection):
        """Setup ACL rules for testing.

        Args:
            dut: The DUT having ACLs applied.
            acl_table: Configuration info for the ACL table.

        """
        if 'dualtor' in tbinfo['topo']['name']:
            dut.host.options["variable_manager"].extra_vars.update({"dualtor": True})
            sonichost = dut.get_asic_or_sonic_host(None)
            config_facts = sonichost.get_running_config_facts()
            tor_ipv4_address = [_ for _ in config_facts["LOOPBACK_INTERFACE"]["Loopback2"]
                                if is_ipv4_address(_.split("/")[0])][0]
            tor_ipv4_address = tor_ipv4_address.split("/")[0]
            dut.host.options["variable_manager"].extra_vars.update({"Loopback2": tor_ipv4_address})

            tor_ipv4_address = [_ for _ in config_facts["LOOPBACK_INTERFACE"]["Loopback3"]
                                if is_ipv4_address(_.split("/")[0])][0]
            tor_ipv4_address = tor_ipv4_address.split("/")[0]
            dut.host.options["variable_manager"].extra_vars.update({"Loopback3": tor_ipv4_address})
        else:
            dut.host.options["variable_manager"].extra_vars.update({"dualtor": False})

        table_name = acl_table["table_name"]
        stage = acl_table["table_stage"]
        loopback_ip = acl_table["loopback_ip"]
        dut.host.options["variable_manager"].extra_vars.update({"acl_table_name": table_name})
        dut.host.options["variable_manager"].extra_vars.update({"loopback_ip": loopback_ip})

        logger.info("Generating basic ACL rules config for ACL table \"{}\" on {}".format(table_name, dut))
        dut_conf_file_path = os.path.join(DUT_TMP_DIR, "acl_rules_{}.json".format(table_name))
        dut.template(src=os.path.join(TEMPLATE_DIR, ACL_RULES_FULL_TEMPLATE[ip_version]),
                     dest=dut_conf_file_path)

        # Skip event verification step for egress as it is not supported / skipped on
        # some platforms
        logger.debug(f'stage: {stage}')
        if stage == "egress":
            dut.command("config acl update full {}".format(dut_conf_file_path))
            return

        with SafeThreadPoolExecutor(max_workers=8) as executor:
            logger.info('Start monitoring for ACL rules')
            path = 'ASIC_DB/localhost/ASIC_STATE'
            filter_path = 'SAI_OBJECT_TYPE_ACL_ENTRY'
            rules = json.loads(dut.command(f'cat {dut_conf_file_path}')['stdout'])
            n_rules = len(rules['acl']['acl-sets']['acl-set'][table_name]['acl-entries']['acl-entry'])
            # n_rules + 1 because of one extra rule created (by default) to DROP all
            # traffic if no rule matches
            event_queue = queue.Queue()
            monitor_ctx = start_db_monitor(executor, gnmi_connection, path, event_queue)
            logger.info("Applying ACL rules config \"{}\"".format(dut_conf_file_path))
            dut.command("config acl update full {}".format(dut_conf_file_path))
            try:
                events = wait_for_n_keys(monitor_ctx, filter_path, event_queue, n_rules+1, timedelta(minutes=5))
                logger.debug(f'Number of received events for Basic ACL events#: {len(events)}')
                logger.debug(f'Events for Basic ACL test: {events}')
                validation = validate_acl_asicdb_entries(acl_rules=rules,
                                                         table_name=table_name,
                                                         events=events,
                                                         ip_version=ip_version,
                                                         gnmi_connection=gnmi_connection)
                # TODO assert on validation
                logger.debug(f'Validation result: {validation}')
                assert n_rules+1 == len(events)
            except TimeoutError:
                logger.error("Timeout waiting for ACL rules to be created in ASIC DB")
            finally:
                stop_db_monitor(monitor_ctx)


class TestIncrementalAcl(BaseAclTest):
    """Test ACL rule functionality with an incremental configuration.

    Verify that everything still works as expected when an ACL configuration is applied in
    multiple parts.
    """

    def setup_rules(self, dut, acl_table, ip_version, tbinfo, gnmi_connection):
        """Setup ACL rules for testing.

        Args:
            dut: The DUT having ACLs applied.
            acl_table: Configuration info for the ACL table.

        """
        if 'dualtor' in tbinfo['topo']['name']:
            dut.host.options["variable_manager"].extra_vars.update({"dualtor": True})
            sonichost = dut.get_asic_or_sonic_host(None)
            config_facts = sonichost.get_running_config_facts()
            tor_ipv4_address = [_ for _ in config_facts["LOOPBACK_INTERFACE"]["Loopback2"]
                                if is_ipv4_address(_.split("/")[0])][0]
            tor_ipv4_address = tor_ipv4_address.split("/")[0]
            dut.host.options["variable_manager"].extra_vars.update({"Loopback2": tor_ipv4_address})
            tor_ipv4_address = [_ for _ in config_facts["LOOPBACK_INTERFACE"]["Loopback3"]
                                if is_ipv4_address(_.split("/")[0])][0]
            tor_ipv4_address = tor_ipv4_address.split("/")[0]
            dut.host.options["variable_manager"].extra_vars.update({"Loopback3": tor_ipv4_address})
        else:
            dut.host.options["variable_manager"].extra_vars.update({"dualtor": False})

        table_name = acl_table["table_name"]
        stage = acl_table["table_stage"]
        loopback_ip = acl_table["loopback_ip"]
        dut.host.options["variable_manager"].extra_vars.update({"acl_table_name": table_name})
        dut.host.options["variable_manager"].extra_vars.update({"loopback_ip": loopback_ip})

        logger.info("Generating incremental ACL rules config for ACL table \"{}\""
                    .format(table_name))

        logger.debug(f'stage: {stage}')

        path = 'ASIC_DB/localhost/ASIC_STATE'
        filter_path = 'SAI_OBJECT_TYPE_ACL_ENTRY'
        with SafeThreadPoolExecutor(max_workers=8) as executor:
            event_queue = queue.Queue()
            monitor_ctx = start_db_monitor(executor, gnmi_connection, path, event_queue)
            for part, config_file in enumerate(ACL_RULES_PART_TEMPLATES[ip_version]):
                logger.info('Start monitoring for ACL rules')
                dut_conf_file_path = os.path.join(DUT_TMP_DIR, "acl_rules_{}_part_{}.json".format(table_name, part))
                dut.template(src=os.path.join(TEMPLATE_DIR, config_file), dest=dut_conf_file_path)
                if stage != "egress":
                    rules = json.loads(dut.command(f'cat {dut_conf_file_path}')['stdout'])
                    n_rules = len(rules['acl']['acl-sets']['acl-set'][table_name]['acl-entries']['acl-entry'])
                    logger.info("Applying ACL rules config incremental ACL \"{}\"".format(dut_conf_file_path))
                    dut.command("config acl update incremental {}".format(dut_conf_file_path))
                    try:
                        events = wait_for_n_keys(monitor_ctx, filter_path, event_queue, n_rules+1, timedelta(minutes=5))
                        logger.debug(f'Number of events for incremental ACL part: {part}, events#: {len(events)}')
                        logger.debug(f'Events for incremental ACL: {events}')
                        validation = validate_acl_asicdb_entries(acl_rules=rules,
                                                                 table_name=table_name,
                                                                 events=events,
                                                                 ip_version=ip_version,
                                                                 gnmi_connection=gnmi_connection)
                        # TODO assert on validation
                        logger.debug(f'Validation result (incremental ACL): {validation}')
                        assert n_rules+1 == len(events)
                    except TimeoutError:
                        logger.error("Timeout waiting for ACL rules to be created in ASIC DB (incremental ACL)")
                else:
                    logger.info("Applying ACL rules config \"{}\"".format(dut_conf_file_path))
                    dut.command("config acl update incremental {}".format(dut_conf_file_path))
            stop_db_monitor(monitor_ctx)


@pytest.mark.reboot
class TestAclWithReboot(TestBasicAcl):
    """Test ACL rule functionality with a reboot.

    Verify that configuration persists correctly after reboot and is applied properly
    upon startup.
    """
    # Flag to ensure reboot only happens once
    dut_rebooted = False

    def post_setup_hook(self, dut, localhost, populate_vlan_arp_entries, tbinfo, conn_graph_facts):     # noqa: F811
        """Save configuration and reboot after rules are applied.

        Args:
            dut: The DUT having ACLs applied.
            localhost: The host from which tests are run.
            populate_vlan_arp_entries: A fixture to populate ARP/FDB tables for VLAN interfaces.

        """
        if TestAclWithReboot.dut_rebooted:
            return
        TestAclWithReboot.dut_rebooted = True
        dut.command("config save -y")

        # Get the original number of eBGP v4 and v6 routes on the DUT.
        sumv4, sumv6 = dut.get_ip_route_summary()
        v4_routes_count = sumv4.get('ebgp', {'routes': 0})['routes']
        v6_routes_count = sumv6.get('ebgp', {'routes': 0})['routes']
        logging.info("eBGP v4 routes: {}, eBGP v6 routes: {}".format(v4_routes_count, v6_routes_count))
        # Dictionary mapping route thresholds to convergence delays
        # e.g. if route_delay_map = {10000: 60, 50000: 120}
        # routes = 0-9999 -> delay = 60s, 10000-49999 -> 120s, 50000+ -> 180s
        route_delay_map = {10000: 60, 25000: 90, 50000: 120, 75000: 150}
        max_routes = max(v4_routes_count, v6_routes_count)

        route_convergence_delay = 180  # Default for 75000+ routes
        for threshold, delay in sorted(route_delay_map.items()):
            if max_routes < threshold:
                route_convergence_delay = delay
                break

        logger.info("Route count: {}, setting convergence delay to: {}".format(max_routes, route_convergence_delay))

        reboot(dut, localhost, safe_reboot=True, check_intf_up_ports=True, wait_for_bgp=True)
        # We need some additional delay on e1031
        if dut.facts["platform"] == "x86_64-cel_e1031-r0":
            route_convergence_delay = 240
        elif dut.get_facts().get("modular_chassis") and dut.facts["asic_type"] in ("cisco", "cisco-8000"):
            # todo: remove the extra sleep on chassis device after bgp suppress fib pending feature is enabled
            # We observe flakiness failure on chassis devices
            # Suspect it's because the route is not programmed into hardware
            # Add external sleep to make sure route is in hardware
            route_convergence_delay = 180

        # We need additional delay and make sure ports are up for Nokia-IXR7250E-36x400G
        if dut.facts["hwsku"] == "Nokia-IXR7250E-36x400G":
            interfaces = conn_graph_facts["device_conn"][dut.hostname]
            logging.info("Wait until all critical services are fully started")
            wait_critical_processes(dut)

            xcvr_skip_list = {dut.hostname: []}
            result = wait_until(MAX_WAIT_TIME_FOR_INTERFACES, 20, 0, check_all_interface_information, dut, interfaces,
                                xcvr_skip_list)
            assert result, "Not all transceivers are detected or interfaces are up in {} seconds".format(
                MAX_WAIT_TIME_FOR_INTERFACES)

        # Delay for route convergence
        time.sleep(route_convergence_delay)

        populate_vlan_arp_entries()


@pytest.mark.port_toggle
class TestAclWithPortToggle(TestBasicAcl):
    """Test ACL rule functionality after toggling ports.

    Verify that ACLs still function as expected after links flap.
    """
    # Flag to ensure port toggle only happens once

    dut_port_toggled = False

    def post_setup_hook(self, dut, localhost, populate_vlan_arp_entries, tbinfo, conn_graph_facts):     # noqa: F811
        """Toggle ports after rules are applied.

        Args:
            dut: The DUT having ACLs applied.
            localhost: The host from which tests are run.
            populate_vlan_arp_entries: A fixture to populate ARP/FDB tables for VLAN interfaces.

        """
        if TestAclWithPortToggle.dut_port_toggled:
            return
        TestAclWithPortToggle.dut_port_toggled = True

        # Get the original number of eBGP v4 and v6 routes on the DUT.
        sumv4, sumv6 = dut.get_ip_route_summary()
        v4_routes_count = sumv4.get('ebgp', {'routes': 0})['routes']
        v6_routes_count = sumv6.get('ebgp', {'routes': 0})['routes']
        logging.info("eBGP v4 routes: {}, eBGP v6 routes: {}".format(v4_routes_count, v6_routes_count))
        # Dictionary mapping route thresholds to convergence delays
        # e.g. if route_delay_map = {10000: 60, 50000: 120}
        # routes = 0-9999 -> delay = 60s, 10000-49999 -> 120s, 50000+ -> 180s
        route_delay_map = {10000: 60, 25000: 90, 50000: 120, 75000: 150}
        max_routes = max(v4_routes_count, v6_routes_count)

        route_convergence_delay = 180  # Default for 75000+ routes
        for threshold, delay in sorted(route_delay_map.items()):
            if max_routes < threshold:
                route_convergence_delay = delay
                break

        asic_type = dut.facts["asic_type"]
        if asic_type in ["vpp"]:
            route_convergence_delay += 60

        logger.info("Route count: {}, setting convergence delay to: {}".format(max_routes, route_convergence_delay))

        # todo: remove the extra sleep on chassis device after bgp suppress fib pending feature is enabled
        # We observe flakiness failure on chassis devices
        # Suspect it's because the route is not programmed into hardware
        # Add external sleep to make sure route is in hardware
        if dut.get_facts().get("modular_chassis"):
            route_convergence_delay = 180

        port_toggle(dut, tbinfo, wait_after_ports_up=route_convergence_delay)
        populate_vlan_arp_entries()


@pytest.mark.multi_binding_acl
@pytest.mark.usefixtures("setup_standby_ports_on_rand_unselected_tor_class_scope",
                         "restore_duthosts", "is_multi_binding_acl_enabled")
class TestMultiBindingAcl(TestBasicAcl):
    """Test ACL rule functionality with multi-binding ACL table."""

    def setup_rules(self, dut, acl_table, ip_version, tbinfo, gnmi_connection):
        """Setup ACL rules for multi-binding ACL testing."""

        dut.host.options["variable_manager"].extra_vars.update(
            {"dualtor": True})

        sonichost = dut.get_asic_or_sonic_host(None)
        config_facts = sonichost.get_running_config_facts()

        tor_ipv4_address = [_ for _ in config_facts["LOOPBACK_INTERFACE"]["Loopback2"]
                            if is_ipv4_address(_.split("/")[0])][0]
        tor_ipv4_address = tor_ipv4_address.split("/")[0]
        dut.host.options["variable_manager"].extra_vars.update(
            {"Loopback2": tor_ipv4_address})

        tor_ipv4_address = [_ for _ in config_facts["LOOPBACK_INTERFACE"]["Loopback3"]
                            if is_ipv4_address(_.split("/")[0])][0]
        tor_ipv4_address = tor_ipv4_address.split("/")[0]
        dut.host.options["variable_manager"].extra_vars.update(
            {"Loopback3": tor_ipv4_address})

        table_name = acl_table["table_name"]
        loopback_ip = acl_table["loopback_ip"]
        dut.host.options["variable_manager"].extra_vars.update({
            "acl_table_name": table_name,
            "loopback_ip": loopback_ip
        })

        dut_conf_file_path = os.path.join(
            DUT_TMP_DIR, "acl_rules_{}.json".format(table_name))
        dut.template(src=os.path.join(TEMPLATE_DIR, ACL_RULES_FULL_TEMPLATE[ip_version]),
                     dest=dut_conf_file_path)
        dut.command(
            f"config mirror_session add everflow_session {SRC_IP} {DST_IP} {DSCP} {TTL} {GRE_TYPE}")
        dut.command(
            f"acl-loader update full {dut_conf_file_path} --table_name {table_name} "
            "--session_name everflow_session")

    def test_ingress_unmatched_blocked(self, setup, direction, ptfadapter, ip_version, stage):
        pytest.skip("Not applicable for multi binding ACL")
