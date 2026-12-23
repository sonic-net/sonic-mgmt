"""
Test cases for testing DSCP to Queue mapping for IP-IP packets in SONiC.
"""
import copy
import json
import logging
import time
import pytest
import allure
import ptf.testutils as testutils
import ptf.packet as scapy
from ptf import mask
from scapy.all import Ether, IP, IPv6
from tabulate import tabulate
from tests.common.reboot import reboot

from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_rand_selected_tor  # noqa F401
from tests.common.helpers.ptf_tests_helper import downstream_links, upstream_links, select_random_link, \
    get_stream_ptf_ports, get_dut_pair_port_from_ptf_port, apply_dscp_cfg_setup, apply_dscp_cfg_teardown  # noqa F401
from tests.common.utilities import (
    find_egress_queue,
    get_dscp_to_queue_value,
    get_egress_queue_pkt_count_all_port_prio,
    get_loopback_ip,
    get_vlan_from_port,
    is_ipv4_address,
    is_ipv6_address,
    is_ipv6_only_topology,
    wait_until,
)
from tests.common.helpers.assertions import pytest_assert
from tests.qos.qos_helpers import get_upstream_exabgp_port, announce_route, collect_qos_drop_diagnostics, \
    snapshot_qos_drop_counters, reset_qos_drop_diag_budget
from tests.common.fixtures.duthost_utils import dut_qos_maps_module  # noqa F401

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('t0', 't1'),
    pytest.mark.disable_memory_utilization
]

DEFAULT_MAPPING_TYPE = "AZURE"
DEFAULT_DSCP = 4
DEFAULT_TTL = 64
DEFAULT_ECN = 1
DEFAULT_PKT_COUNT = 500
BASE_EXABGP_PORT = 5000
BASE_EXABGP_PORT_V6 = 6000
WITHDRAW = 'withdraw'
ANNOUNCE = 'announce'
DUMMY_OUTER_SRC_IP = '8.8.8.8'
DUMMY_INNER_SRC_IP = '9.9.9.9'
INNER_DST_IP_PREFIX = '10.10.10.'
DUMMY_OUTER_SRC_IP_V6 = '2001:db8:1::1'
DUMMY_INNER_SRC_IP_V6 = '2001:db8:2::1'
INNER_DST_IP_PREFIX_V6 = '2001:db8:3::'
output_table = []
packet_egressed_success = []


def check_tunnel_dscp_mode(duthost, dscp_mode):
    real_dscp_mode = duthost.shell('redis-cli hget "TUNNEL_DECAP_TABLE:IPINIP_TUNNEL" "dscp_mode"')["stdout"]
    pytest_assert(dscp_mode == real_dscp_mode, "Wrong DSCP mode configured")


def check_ip_route(duthost, dst_ip_list, is_ipv6_only):
    prefix_len = 128 if is_ipv6_only else 32
    show_cmd_tmpl = f"show ip{'v6' if is_ipv6_only else ''} route {{}}"

    for dst_ip in dst_ip_list:
        prefix = f"{dst_ip}/{prefix_len}"
        route = duthost.shell(show_cmd_tmpl.format(prefix))["stdout"]
        if prefix not in route:
            return False
    return True


def pytest_generate_tests(metafunc):
    if "dscp_mode" in metafunc.fixturenames:
        metafunc.parametrize("dscp_mode", ["uniform", "pipe"])


@pytest.fixture(scope='module')
def completeness_level(pytestconfig):
    return pytestconfig.getoption("--completeness_level")


@pytest.fixture(scope='module')
def route_config(nbrhosts, tbinfo):
    ipv6_only = is_ipv6_only_topology(tbinfo)
    ptf_ip = tbinfo['ptf_ip']
    exabgp_base_port = BASE_EXABGP_PORT_V6 if ipv6_only else BASE_EXABGP_PORT
    inner_dst_ip_prefix = INNER_DST_IP_PREFIX_V6 if ipv6_only else INNER_DST_IP_PREFIX
    prefix_len = '/128' if ipv6_only else '/32'

    upstream_exabgp_port_list = get_upstream_exabgp_port(
        nbrhosts=nbrhosts,
        tbinfo=tbinfo,
        exabgp_base_port=exabgp_base_port
    )
    upstream_vm_num = len(upstream_exabgp_port_list)
    inner_dst_ip_list = [inner_dst_ip_prefix + str(i + 1) for i in range(upstream_vm_num)]

    for i in range(upstream_vm_num):
        logger.info(f"{ANNOUNCE} {inner_dst_ip_list[i] + prefix_len} from upstream VMs")
        announce_route(ptfip=ptf_ip,
                       route=inner_dst_ip_list[i] + prefix_len,
                       port=upstream_exabgp_port_list[i])

    yield inner_dst_ip_list

    for i in range(upstream_vm_num):
        logger.info(f"{WITHDRAW} {inner_dst_ip_list[i]+prefix_len} from upstream VMs")
        announce_route(ptfip=ptf_ip,
                       route=inner_dst_ip_list[i] + prefix_len,
                       port=upstream_exabgp_port_list[i],
                       action=WITHDRAW)


@pytest.fixture(scope='function')
def dscp_config(dscp_mode, rand_selected_dut, loganalyzer):
    """
    Test setup and teardown

    Args:
        request: pytest request
        rand_selected_dut (AnsibleHost): The randomly selected DUT host
    """
    duthost = rand_selected_dut
    asic_type = duthost.facts['asic_type']
    ip_decap_status = duthost.shell("sonic-cfggen -d -v 'SYSTEM_DEFAULTS.ip_decap.status'",
                                    module_ignore_errors=True)["stdout"].strip()
    if ip_decap_status == 'disabled':
        pytest.skip("ip_decap is not enabled in SYSTEM_DEFAULTS")

    # global DSCP_TO_TC_MAP update is not supported on Broadcom platforms
    # Broadcom ASICs do not support inner DSCP-based queue remapping for IPIP pipe mode.
    # Pipe mode decap works correctly (inner DSCP preserved in packet header) but queue
    # selection always uses outer DSCP. Pipe mode DSCP preservation (without queue mapping)
    # is covered by test_pipe_mode_dscp_preservation below.
    if asic_type == 'broadcom':
        if dscp_mode == "pipe":
            pytest.skip("Broadcom does not support IPIP pipe mode egress queue remapping"
                        " -- hardware always uses outer DSCP for egress queue selection")
        apply_dscp_cfg_setup(duthost, dscp_mode, loganalyzer)
        yield
        apply_dscp_cfg_teardown(duthost, loganalyzer)
        return

    is_global_map_key_exist = duthost.shell('redis-cli -n 4 -c KEYS "PORT_QOS_MAP|global"')["stdout"]
    if is_global_map_key_exist:
        origin_dscp_to_tc_map = duthost.shell('redis-cli -n 4 -c HGET "PORT_QOS_MAP|global" "dscp_to_tc_map"')["stdout"]
        logger.info(f"Original dscp_to_tc_map: {origin_dscp_to_tc_map}")

    logger.info(f"Set dscp_to_tc_map to {DEFAULT_MAPPING_TYPE}")
    duthost.shell(f'redis-cli -n 4 -c HSET "PORT_QOS_MAP|global" "dscp_to_tc_map" "{DEFAULT_MAPPING_TYPE}"')
    apply_dscp_cfg_setup(duthost, dscp_mode, loganalyzer)

    yield

    apply_dscp_cfg_teardown(duthost, loganalyzer)
    logger.info("Recover the original QoS map configuration")
    if is_global_map_key_exist:
        duthost.shell(f'redis-cli -n 4 -c HSET "PORT_QOS_MAP|global" "dscp_to_tc_map" "{origin_dscp_to_tc_map}"')
    else:
        duthost.shell('redis-cli -n 4 -c DEL "PORT_QOS_MAP|global"')


@pytest.fixture(scope='function')
def dscp_config_pipe(rand_selected_dut, loganalyzer):
    """
    Test setup and teardown for pipe mode DSCP preservation test.

    Sets up pipe mode on the switch (Broadcom ASICs only for now). This fixture is for tests that validate DSCP
    preservation in the decapsulated packet header, not egress queue placement.

    Args:
        rand_selected_dut (AnsibleHost): The randomly selected DUT host
        loganalyzer: Log analyzer fixture
    """
    duthost = rand_selected_dut
    asic_type = duthost.facts['asic_type']

    if asic_type != 'broadcom':
        # TODO: Remove this skip for other vendors/platforms that want to validate
        # pipe mode DSCP preservation without queue mapping verification.
        pytest.skip(f"{asic_type} pipe mode DSCP-only check not needed:"
                    " covered by test_dscp_to_queue_mapping[pipe]")

    apply_dscp_cfg_setup(duthost, "pipe", loganalyzer)
    yield
    apply_dscp_cfg_teardown(duthost, loganalyzer)


def build_ipv4_ipip_packet(
    outer_src_mac, outer_dst_mac, outer_src_pkt_ip, outer_dst_pkt_ip,
    outer_dscp, inner_src_pkt_ip, inner_dst_pkt_ip, inner_dscp, exp_dscp,
):

    inner_pkt = testutils.simple_tcp_packet(ip_src=inner_src_pkt_ip,
                                            ip_dst=inner_dst_pkt_ip,
                                            ip_dscp=inner_dscp,
                                            ip_ecn=DEFAULT_ECN,
                                            ip_ttl=DEFAULT_TTL)
    inner_pkt.ttl -= 1
    outer_pkt = testutils.simple_ipv4ip_packet(eth_src=outer_src_mac,
                                               eth_dst=outer_dst_mac,
                                               ip_src=outer_src_pkt_ip,
                                               ip_dst=outer_dst_pkt_ip,
                                               ip_dscp=outer_dscp,
                                               ip_ecn=DEFAULT_ECN,
                                               inner_frame=inner_pkt[scapy.IP])
    inner_pkt.ttl += 1

    exp_pkt = testutils.simple_tcp_packet(ip_src=inner_src_pkt_ip,
                                          ip_dst=inner_dst_pkt_ip,
                                          ip_dscp=exp_dscp,
                                          ip_ecn=DEFAULT_ECN,
                                          ip_ttl=DEFAULT_TTL)
    exp_pkt = mask.Mask(exp_pkt)
    exp_pkt.set_do_not_care_scapy(Ether, 'src')
    exp_pkt.set_do_not_care_scapy(Ether, 'dst')
    exp_pkt.set_do_not_care_scapy(IP, 'id')
    exp_pkt.set_do_not_care_scapy(IP, 'ttl')
    exp_pkt.set_do_not_care_scapy(IP, 'chksum')
    return outer_pkt, exp_pkt


def build_ipv6_ipip_packet(
    outer_src_mac, outer_dst_mac, outer_src_pkt_ip, outer_dst_pkt_ip,
    outer_dscp, inner_src_pkt_ip, inner_dst_pkt_ip, inner_dscp, exp_dscp,
):
    # DSCP is carried in the traffic class field: (DSCP << 2) | ECN
    inner_tc = (inner_dscp << 2) | DEFAULT_ECN
    outer_tc = (outer_dscp << 2) | DEFAULT_ECN

    inner_pkt = testutils.simple_tcpv6_packet(ipv6_src=inner_src_pkt_ip,
                                              ipv6_dst=inner_dst_pkt_ip,
                                              ipv6_tc=inner_tc,
                                              ipv6_hlim=DEFAULT_TTL)
    inner_ipv6 = inner_pkt[scapy.IPv6]
    inner_ipv6.hlim -= 1
    outer_pkt = testutils.simple_ipv6ip_packet(eth_src=outer_src_mac,
                                               eth_dst=outer_dst_mac,
                                               ipv6_src=outer_src_pkt_ip,
                                               ipv6_dst=outer_dst_pkt_ip,
                                               ipv6_tc=outer_tc,
                                               ipv6_hlim=DEFAULT_TTL,
                                               inner_frame=inner_ipv6)
    inner_ipv6.hlim += 1

    exp_tc = (exp_dscp << 2) | DEFAULT_ECN
    exp_pkt = testutils.simple_tcpv6_packet(ipv6_src=inner_src_pkt_ip,
                                            ipv6_dst=inner_dst_pkt_ip,
                                            ipv6_tc=exp_tc,
                                            ipv6_hlim=DEFAULT_TTL)
    exp_pkt = mask.Mask(exp_pkt)
    exp_pkt.set_do_not_care_scapy(Ether, 'src')
    exp_pkt.set_do_not_care_scapy(Ether, 'dst')
    exp_pkt.set_do_not_care_scapy(IPv6, 'hlim')
    return outer_pkt, exp_pkt


def create_ipip_packet(
    test_params, outer_src_mac, outer_dscp, inner_dst_pkt_ip, inner_dscp,
    decap_mode, is_ipv6_only=False,
):
    """
    Generate IPV4/IPV6 IP-IP packets.

    Args:
        test_params (dict): Test setup parameters. Uses keys 'dst_mac',
            'outer_src_ip', 'outer_dst_ip', 'inner_src_ip'.
        outer_src_mac: Source MAC for the outer header.
        outer_dscp: DSCP value for the outer header.
        inner_dst_pkt_ip: Destination IP for the inner packet.
        inner_dscp: DSCP value for the inner header.
        decap_mode: Tunnel decap mode ("uniform" or "pipe").
        is_ipv6_only: Whether the topology is IPv6 only. Defaults to False.

    Returns:
        IP-IP packet, expected packet
    """
    exp_dscp = outer_dscp if decap_mode == "uniform" else inner_dscp
    ip_in_ip_packet_builder = (
        build_ipv6_ipip_packet if is_ipv6_only else build_ipv4_ipip_packet
    )
    return ip_in_ip_packet_builder(
        outer_src_mac,
        test_params['dst_mac'],
        test_params['outer_src_ip'],
        test_params['outer_dst_ip'],
        outer_dscp,
        test_params['inner_src_ip'],
        inner_dst_pkt_ip,
        inner_dscp,
        exp_dscp,
    )


def _classify_packet_miss(ptfadapter, exp_pkt, ptf_dst_port_ids, extra_ports=None):
    """Classify why a verify failed: wrong egress port, DSCP mismatch, or a real drop.

    1. WRONG_EXPECTED_PORT: the (correctly DSCP-preserved) packet egressed on a port that
       was excluded from ``ptf_dst_port_ids`` (e.g. the route egresses over a PortChannel
       whose member is the PTF source port). Re-checks on ``ptf_dst_port_ids + extra_ports``.
    2. DSCP_MISMATCH: a packet egressed on an expected port but with the wrong DSCP
       (re-check ignoring the IP DSCP/TOS byte) -> real DSCP-handling behavior.
    3. FORWARDING_DROP: nothing matched anywhere -> not forwarded (routing/FIB/infra).
    """
    # 1. Did it egress on an excluded port (correct DSCP)?
    extra = [p for p in (extra_ports or []) if p not in ptf_dst_port_ids]
    if extra:
        try:
            testutils.verify_packet_any_port(ptfadapter, exp_pkt,
                                             ports=list(ptf_dst_port_ids) + extra, timeout=2)
            return "WRONG_EXPECTED_PORT"
        except AssertionError:
            pass
        except Exception:                                          # noqa: BLE001
            pass
    # 2. Did it egress with the wrong DSCP?
    try:
        dscp_agnostic = copy.deepcopy(exp_pkt)
        try:
            dscp_agnostic.set_do_not_care_scapy(IP, 'tos')
        except (IndexError, AttributeError, ValueError, TypeError):
            dscp_agnostic.set_do_not_care_scapy(IPv6, 'tc')
        testutils.verify_packet_any_port(ptfadapter, dscp_agnostic, ports=ptf_dst_port_ids, timeout=2)
        return "DSCP_MISMATCH"
    except AssertionError:
        return "FORWARDING_DROP"
    except Exception:                                              # noqa: BLE001
        return "UNKNOWN_MISS"


def send_and_verify_traffic(ptfadapter,
                            pkt_list,
                            exp_pkt_list,
                            ptf_src_port_id,
                            ptf_dst_port_ids,
                            duthost=None,
                            inner_dst_ip_list=None,
                            diag_tag=""):
    """
    Send traffic and verify that traffic was received.

    A per-packet result is appended to the module-global ``packet_egressed_success``
    (True on egress, False on miss) for every packet in ``pkt_list``, so the list length
    always equals ``len(pkt_list)`` and callers can index it safely (no IndexError).

    On a miss the failure is classified (FORWARDING_DROP vs DSCP_MISMATCH) and, when a
    ``duthost`` is provided, an on-the-spot diagnostic snapshot is collected via
    ``collect_qos_drop_diagnostics`` while the (often transient) DUT state is still fresh.

    Args:
        ptfadapter: PTF adapter
        pkt_list: Packets to send
        exp_pkt_list: Expected (masked) packets
        ptf_src_port_id: Source port of ptf
        ptf_dst_port_ids: Possible destination ports of ptf
        duthost: Optional DUT host; when set, collect drop diagnostics on a miss
        inner_dst_ip_list: Optional inner destination IPs aligned with pkt_list, used for
            clearer logging and targeted diagnostics
        diag_tag: Optional label prefix for diagnostic log lines

    Returns:
        list aligned with pkt_list: the receiving ptf port per packet, or None on a miss
    """
    global packet_egressed_success
    ptf_dst_port_list = []
    logger.info("Send packet(s) from port {} from downstream to upstream".format(ptf_src_port_id))

    # Cumulative drop counters are only meaningful as a delta. Capture a baseline once,
    # before sending, so a miss can be attributed even after a transient route race has
    # self-healed (the counter increment latches). Only when diagnostics are enabled.
    diag_baseline = snapshot_qos_drop_counters(duthost) if duthost is not None else None

    for idx, (pkt, exp_pkt) in enumerate(zip(pkt_list, exp_pkt_list)):
        dst_ip = inner_dst_ip_list[idx] if inner_dst_ip_list and idx < len(inner_dst_ip_list) else None
        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, ptf_src_port_id, pkt, count=DEFAULT_PKT_COUNT)
        logger.info(f"Send packet (inner dst {dst_ip}): {pkt}, expected packet: {exp_pkt}")
        try:
            result = testutils.verify_packet_any_port(ptfadapter, exp_pkt, ports=ptf_dst_port_ids, timeout=5)
            if isinstance(result, bool):
                logger.info("Return a dummy value for VS platform")
                port_index = 0
            else:
                port_index, _ = result
            logger.info("Received expected packet(s) for inner dst {} on port {}".format(
                dst_ip, ptf_dst_port_ids[port_index]))
            packet_egressed_success.append(True)
            ptf_dst_port_list.append(ptf_dst_port_ids[port_index])
        except AssertionError as detail:
            reason = _classify_packet_miss(ptfadapter, exp_pkt, ptf_dst_port_ids,
                                           extra_ports=[ptf_src_port_id])
            logger.error("MISS (%s): inner dst %s, expected packet not matched on ports %s -> %s",
                         reason, dst_ip, ptf_dst_port_ids, detail)
            packet_egressed_success.append(False)
            ptf_dst_port_list.append(None)
            if duthost is not None:
                collect_qos_drop_diagnostics(duthost, dst_ip=dst_ip, baseline=diag_baseline,
                                             tag="{}-idx{}-{}".format(diag_tag, idx, reason))
    return ptf_dst_port_list


def get_dscp_to_tc_map_bindings(duthost):
    """
    Return the DSCP_TO_TC_MAP configured for the packets entering each front-end port of the DUT.

    The effective binding of a port is its own PORT_QOS_MAP binding, otherwise the switch-global binding
    (PORT_QOS_MAP|global) of its ASIC namespace. Ports with neither are left out.

    Args:
        duthost (AnsibleHost): The DUT host
    Returns:
        dict: DSCP_TO_TC_MAP name keyed by port name
    """
    bindings = {}
    for namespace in duthost.get_frontend_asic_namespace_list():
        cfg_facts = duthost.config_facts(host=duthost.hostname, source="running",
                                         namespace=namespace)["ansible_facts"]
        port_qos_map = cfg_facts.get("PORT_QOS_MAP", {})
        global_ref = port_qos_map.get("global", {}).get("dscp_to_tc_map")
        for port in cfg_facts.get("PORT", {}):
            ref = port_qos_map.get(port, {}).get("dscp_to_tc_map", global_ref)
            if ref:
                # Older releases store the reference as "[DSCP_TO_TC_MAP|AZURE]"
                bindings[port] = ref.strip("[]").split("|")[-1]
    return bindings


def get_src_link_candidates(links, dscp_to_tc_map_bindings, map_name=DEFAULT_MAPPING_TYPE):
    """
    Return the links that can be the ingress port of the test traffic.

    The expected egress queues are computed from DSCP_TO_TC_MAP ``map_name``. A port can bind another map: with
    tunnel_qos_remap enabled, the T2-facing ports of a T1 bind AZURE_UPLINK, which maps DSCP 2 and 6 to TC 1. On
    some platforms (Cisco 8000 T1s, for example) the decapsulated packets are queued according to the ingress
    port's map, so only ports whose effective binding is ``map_name`` are used.

    Args:
        links (dict): Links keyed by DUT interface name
        dscp_to_tc_map_bindings (dict): DSCP_TO_TC_MAP name keyed by port, see get_dscp_to_tc_map_bindings()
        map_name (str): Name of the DSCP_TO_TC_MAP the expected queues are computed from
    Returns:
        dict: The links whose port binds ``map_name``, or all links if there is none
    """
    candidates = {intf: link for intf, link in links.items() if dscp_to_tc_map_bindings.get(intf) == map_name}
    if not candidates:
        logger.warning("No link binds DSCP_TO_TC_MAP {}, selecting the source port among all links".format(map_name))
        return links

    excluded = {intf: dscp_to_tc_map_bindings.get(intf) for intf in links if intf not in candidates}
    if excluded:
        logger.info("Not using these ports as source port, their DSCP_TO_TC_MAP is not {}: {}"
                    .format(map_name, excluded))
    return candidates


def find_queue_count_and_value(duthost, queue_val_list, dut_egress_port_list):
    egress_queue_counts_all_queues = get_egress_queue_pkt_count_all_port_prio(duthost)
    global egress_queue_count_list, egress_queue_val_list
    egress_queue_count_list = []
    egress_queue_val_list = []
    for dut_egress_port, queue_val in zip(dut_egress_port_list, queue_val_list):
        if dut_egress_port is None:
            # Packet for this destination did not egress; keep lists aligned so the
            # caller's verdict loop can classify it as "no packets egressed".
            egress_queue_count_list.append(0)
            egress_queue_val_list.append(-1)
            continue
        egress_queue_count = egress_queue_counts_all_queues[dut_egress_port][queue_val]
        egress_queue_val = find_egress_queue(egress_queue_counts_all_queues[dut_egress_port], DEFAULT_PKT_COUNT)
        egress_queue_count_list.append(egress_queue_count)
        egress_queue_val_list.append(egress_queue_val)

    return egress_queue_count_list, egress_queue_val_list


def _check_ip_routes_programmed(duthost, inner_dst_ip_list):
    """Verify all test routes exist in both FRR RIB and ASIC_DB."""
    ip_route_list = [f"{ip}/32" for ip in inner_dst_ip_list]
    if not ip_route_list:
        return False

    for route in ip_route_list:
        output = duthost.shell(f"show ip route {route}")["stdout"]
        if route not in output:
            logger.info("Route %s not yet present in FRR RIB", route)
            return False

    asics = getattr(duthost, "frontend_asics", None) or [duthost.asic_instance()]
    for asic in asics:
        keys = asic.run_sonic_db_cli_cmd(
            f"ASIC_DB KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*{INNER_DST_IP_PREFIX}*'"
        )["stdout_lines"]
        programmed_dests = set()
        for key in keys:
            _, sep, raw_json = key.partition("SAI_OBJECT_TYPE_ROUTE_ENTRY:")
            if not sep:
                continue
            try:
                dest = json.loads(raw_json).get("dest")
            except ValueError:
                continue
            if dest:
                programmed_dests.add(dest)

        missing = [route for route in ip_route_list if route not in programmed_dests]
        if missing:
            logger.info(
                "Routes %s not yet programmed in ASIC_DB on %s (asic %s)",
                missing, duthost.hostname, asic.asic_index
            )
            return False

    return True


def _wait_for_routes_forwarding(ptfadapter,
                                ptf_src_port_id,
                                ptf_dst_port_ids,
                                ptf_src_mac,
                                dst_mac,
                                outer_src_pkt_ip,
                                outer_dst_pkt_ip,
                                inner_src_pkt_ip,
                                inner_dst_ip_list,
                                decap_mode,
                                timeout=60):
    """Poll a DSCP-agnostic forwarding probe per test route to confirm hardware FIB readiness.

    In Redis-async mode, syncd writes ASIC_DB keys when popping events before
    completing the underlying SAI route create, so ASIC_DB key presence alone
    does not guarantee hardware programming. Probing with TOS masked out
    verifies hardware forwarding readiness without masking DSCP mismatches in
    the measured test loop.
    """
    remaining = list(inner_dst_ip_list)

    def _probe_remaining():
        for dst_ip in list(remaining):
            pkt, exp_pkt = create_ipip_packet(
                outer_src_mac=ptf_src_mac,
                outer_dst_mac=dst_mac,
                outer_src_pkt_ip=outer_src_pkt_ip,
                outer_dst_pkt_ip=outer_dst_pkt_ip,
                outer_dscp=DEFAULT_DSCP,
                inner_src_pkt_ip=inner_src_pkt_ip,
                inner_dst_pkt_ip=dst_ip,
                inner_dscp=DEFAULT_DSCP,
                decap_mode=decap_mode,
            )
            exp_pkt.set_do_not_care_scapy(IP, 'tos')
            ptfadapter.dataplane.flush()
            testutils.send(ptfadapter, ptf_src_port_id, pkt, count=1)
            try:
                testutils.verify_packet_any_port(ptfadapter, exp_pkt, ports=ptf_dst_port_ids, timeout=1)
                remaining.remove(dst_ip)
            except AssertionError:
                logger.info("Route %s/32 not yet forwarding in hardware; will retry", dst_ip)
        return not remaining

    pytest_assert(
        wait_until(timeout, 2, 0, _probe_remaining),
        f"Test routes {remaining} are not forwarding in hardware after config reload",
    )


class TestQoSSaiDSCPQueueMapping_IPIP_Base():
    """
    Test class for DSCP to Queue Mapping for IP-IP packets.
    """
    def _setup_test_params(self,
                           duthost,
                           tbinfo,
                           downstream_links,  # noqa F811
                           upstream_links,  # noqa F811
                           src_dscp_to_tc_map=None,
                           ):
        """
        Set up test parameters for the DSCP to Queue mapping test for IP-IP packets.

        Destination mac returned will prioritize the VLAN mac address and fallback to the router mac
        if no VLAN is found.

        Args:
            duthost (fixture): DUT fixture
            downstream_links (fixture): Dictionary of downstream links info for DUT
            upstream_links (fixture): Dictionary of upstream links info for DUT
            src_dscp_to_tc_map (str): If given, select the source port only among the links whose port binds
                this DSCP_TO_TC_MAP, see get_src_link_candidates()
        """
        is_ipv6_only = is_ipv6_only_topology(tbinfo)
        links = {**downstream_links, **upstream_links}
        src_links = links
        if src_dscp_to_tc_map:
            src_links = get_src_link_candidates(links, get_dscp_to_tc_map_bindings(duthost), src_dscp_to_tc_map)

        identify_ip_ver = is_ipv6_address if is_ipv6_only else is_ipv4_address
        loopback_ip = get_loopback_ip(duthost, identify_ip_ver)
        pytest_assert(loopback_ip is not None, "No loopback IP found")

        src_link = select_random_link(src_links)
        pytest_assert(src_link is not None, "src_link is None")

        ptf_src_port_id = src_link.get("ptf_port_id")
        pytest_assert(src_link is not None, "ptf_src_port_id is None")

        src_port_name = get_dut_pair_port_from_ptf_port(duthost, tbinfo, ptf_src_port_id)
        pytest_assert(src_port_name, "No port on DUT found for ptf src port {}".format(ptf_src_port_id))

        vlan_name = get_vlan_from_port(duthost, src_port_name)
        logger.debug("Found VLAN {} on port {}".format(vlan_name, src_port_name))

        if vlan_name is None or (vlan_mac := duthost.get_dut_iface_mac(vlan_name)) is None:
            logger.info("VLAN mac not found, falling back to router mac")
            dst_mac = duthost.facts["router_mac"]
        else:
            logger.info("Using VLAN mac {} instead of router mac".format(vlan_mac))
            dst_mac = vlan_mac

        pytest_assert(dst_mac is not None, "No router/vlan MAC found")

        outer_src_ip = DUMMY_OUTER_SRC_IP_V6 if is_ipv6_only else DUMMY_OUTER_SRC_IP
        inner_src_ip = DUMMY_INNER_SRC_IP_V6 if is_ipv6_only else DUMMY_INNER_SRC_IP

        ptf_dst_port_ids = get_stream_ptf_ports(links)
        pytest_assert(ptf_dst_port_ids, f"ptf_dst_port_ids is {ptf_dst_port_ids}")

        # NOTE: Do NOT remove ptf_src_port_id from the expected egress set. The expected
        # packet is the DECAPPED inner packet, which has different headers from the
        # injected outer IP-in-IP packet, so it can never false-match the injected
        # traffic. A route can legitimately egress over a PortChannel whose member is the
        # source port; with the source removed, a decapped packet that LAG-hashes back
        # onto that source member is wrongly reported as "not received" (flaky failure).

        return {
            'ptf_src_port_id': ptf_src_port_id,
            'ptf_dst_port_ids': ptf_dst_port_ids,
            'outer_src_ip': outer_src_ip,
            'inner_src_ip': inner_src_ip,
            'outer_dst_ip': loopback_ip,
            'dst_mac': dst_mac,
        }

    def _run_test(self,
                  ptfadapter,
                  duthost,
                  tbinfo,
                  test_params,
                  inner_dst_ip_list,
                  dut_qos_maps_module,  # noqa F811
                  decap_mode):  # noqa F811
        """
            Test QoS SAI DSCP to queue mapping for IP-IP packets
            Args:
                ptfadapter (PtfAdapter): PTF adapter
                duthost (AnsibleHost): The DUT host
                tbinfo (fixture): Testbed info
                test_params (dict): Dictionary of test parameters - initialized in _setup_test_params()
                dut_qos_maps_module (Fixture): A module level fixture, return qos maps on DUT host
                decap_mode (str): DSCP mode
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        is_ipv6_only = is_ipv6_only_topology(tbinfo)
        ptf_port_to_dut_port_map = {}
        # Fresh on-failure-diagnostics budget per test run (module-global counter).
        reset_qos_drop_diag_budget()
        if "backend" in tbinfo["topo"]["type"]:
            pytest.skip("Dscp-queue mapping is not supported on {}".format(tbinfo["topo"]["type"]))

        asic_type = duthost.facts['asic_type']
        dst_mac = test_params['dst_mac']
        ptf_src_port_id = test_params['ptf_src_port_id']
        ptf_dst_port_ids = test_params['ptf_dst_port_ids']
        outer_dst_pkt_ip = test_params['outer_dst_ip']
        outer_src_pkt_ip = test_params['outer_src_ip']
        inner_src_pkt_ip = test_params['inner_src_ip']
        inner_dst_pkt_ip_list = inner_dst_ip_list

        ptf_src_mac = ptfadapter.dataplane.get_mac(0, ptf_src_port_id)
        step = len(inner_dst_ip_list)
        failed_once = False

        def _check_test_port_status(duthost, tbinfo, ptf_port_list):
            dut_test_ports = []
            for ptf_port in ptf_port_list:
                dut_port = get_dut_pair_port_from_ptf_port(duthost, tbinfo, ptf_port)
                dut_test_ports.append(dut_port)
            pytest_assert(wait_until(30, 10, 0, duthost.links_status_up, dut_test_ports), "Test ports are not up")


        def check_tunnel_dscp_mode(duthost, dscp_mode):
            real_dscp_mode = duthost.shell('redis-cli hget "TUNNEL_DECAP_TABLE:IPINIP_TUNNEL" "dscp_mode"')["stdout"]
            pytest_assert(dscp_mode == real_dscp_mode, "Wrong DSCP mode configured")

        logger.info("Checking dscp mode")
        check_tunnel_dscp_mode(duthost, decap_mode)
        logger.info("Checking test ports status")
        _check_test_port_status(duthost, tbinfo, ptf_dst_port_ids[:] + [ptf_src_port_id])
        logger.info("Checking ip routes")
        pytest_assert(wait_until(180, 10, 0, _check_ip_routes_programmed, duthost, inner_dst_pkt_ip_list),
                      "IP routes are not configured in FRR RIB and ASIC_DB")
        if asic_type != 'vs':
            logger.info("Probing hardware forwarding readiness for test routes")
            _wait_for_routes_forwarding(
                ptfadapter=ptfadapter,
                ptf_src_port_id=ptf_src_port_id,
                ptf_dst_port_ids=ptf_dst_port_ids,
                ptf_src_mac=ptf_src_mac,
                dst_mac=dst_mac,
                outer_src_pkt_ip=outer_src_pkt_ip,
                outer_dst_pkt_ip=outer_dst_pkt_ip,
                inner_src_pkt_ip=inner_src_pkt_ip,
                inner_dst_ip_list=inner_dst_pkt_ip_list,
                decap_mode=decap_mode,
            )

        # Log packet information
        logger.info("Outer Pkt Src IP: {}".format(outer_src_pkt_ip))
        logger.info("Outer Pkt Dst IP: {}".format(outer_dst_pkt_ip))
        logger.info("Inner Pkt Src IP: {}".format(inner_src_pkt_ip))
        logger.info("Inner Pkt Dst IP: {}".format(inner_dst_pkt_ip_list))
        logger.info("Pkt Src MAC: {}".format(ptf_src_mac))
        logger.info("Pkt Dst MAC: {}".format(dst_mac))

        pytest_assert(dut_qos_maps_module.get("dscp_to_tc_map") and dut_qos_maps_module.get("tc_to_queue_map"),
                      "No QoS map found on DUT")

        for rotating_dscp in range(0, 64, step):
            pkt_list = []
            exp_pkt_list = []
            logger.info("Clear queue counter, and wait 1 seconds to make sure queue counter cleared")
            duthost.command("sonic-clear queuecounters")
            time.sleep(1)

            outer_dscp = rotating_dscp if decap_mode == "uniform" else DEFAULT_DSCP
            inner_dscp = DEFAULT_DSCP if decap_mode == "uniform" else rotating_dscp
            for i in range(step):
                logger.info(f"{decap_mode} mode: outer_dscp ="
                            f"{outer_dscp + i if decap_mode == 'uniform' else DEFAULT_DSCP}, "
                            f"inner_dscp = {inner_dscp if decap_mode == 'uniform' else inner_dscp + i}")
                pkt, exp_pkt = create_ipip_packet(outer_src_mac=ptf_src_mac,
                                                  test_params=test_params,
                                                  outer_dscp=outer_dscp + i if decap_mode == "uniform" else
                                                  DEFAULT_DSCP,
                                                  inner_dst_pkt_ip=inner_dst_pkt_ip_list[i],
                                                  inner_dscp=inner_dscp if decap_mode == "uniform" else inner_dscp + i,
                                                  decap_mode=decap_mode,
                                                  is_ipv6_only=is_ipv6_only)
                pkt_list.append(pkt)
                exp_pkt_list.append(exp_pkt)
            queue_val_list = []
            global output_table

            for i in range(step):
                queue_val = get_dscp_to_queue_value(rotating_dscp + i,
                                                    dut_qos_maps_module.get("dscp_to_tc_map").get("AZURE"),
                                                    dut_qos_maps_module.get("tc_to_queue_map").get("AZURE"))
                if queue_val is None:
                    logger.info(f"No queue found for dscp {rotating_dscp} on DUT")
                    output_table.append([rotating_dscp, "No queue found", "N/A", "N/A"])
                    continue

                queue_val_list.append(queue_val)

            try:
                dst_ptf_port_id_list = send_and_verify_traffic(ptfadapter=ptfadapter,
                                                               pkt_list=pkt_list,
                                                               exp_pkt_list=exp_pkt_list,
                                                               ptf_src_port_id=ptf_src_port_id,
                                                               ptf_dst_port_ids=ptf_dst_port_ids,
                                                               duthost=duthost,
                                                               inner_dst_ip_list=inner_dst_pkt_ip_list,
                                                               diag_tag="{}-batch{}".format(decap_mode, rotating_dscp))

            except ConnectionError as e:
                # Sending large number of packets can cause socket buffer to be full and leads connection timeout.
                logger.error("{}: Try reducing DEFAULT_PKT_COUNT value".format(str(e)))
                failed_once = True

            if asic_type == 'vs':
                logger.info("Skipping queue verification for VS platform")
                continue
            global packet_egressed_success

            dut_egress_port_list = []
            for i in range(step):
                dst_ptf_port_id = dst_ptf_port_id_list[i]
                if dst_ptf_port_id is None:
                    # Packet for this DSCP/destination did not egress; placeholder keeps
                    # dut_egress_port_list aligned with step so the verdict loop below can
                    # classify it as "no packets egressed".
                    dut_egress_port_list.append(None)
                    continue
                if dst_ptf_port_id in ptf_port_to_dut_port_map:
                    dut_egress_port = ptf_port_to_dut_port_map[dst_ptf_port_id]
                else:
                    dut_egress_port = get_dut_pair_port_from_ptf_port(duthost, tbinfo, dst_ptf_port_id)
                    ptf_port_to_dut_port_map[dst_ptf_port_id] = dut_egress_port
                pytest_assert(dut_egress_port, "No egress port on DUT found for ptf port {}".format(dst_ptf_port_id))
                dut_egress_port_list.append(dut_egress_port)

            def validate_all_queue_counter(duthost, queue_val_list, dut_egress_port_list):
                egress_queue_count_list = find_queue_count_and_value(duthost, queue_val_list, dut_egress_port_list)[0]
                for queue_count in egress_queue_count_list:
                    if queue_count < DEFAULT_PKT_COUNT or queue_count % DEFAULT_PKT_COUNT != 0:
                        return False
                return True

            # Wait for the queue counters to be populated.
            wait_until(30, 0.5, 0, validate_all_queue_counter, duthost, queue_val_list, dut_egress_port_list)

            global egress_queue_count_list, egress_queue_val_list

            for i in range(step):
                cur_dscp = rotating_dscp + i
                if packet_egressed_success[i]:
                    if egress_queue_count_list[i] >= DEFAULT_PKT_COUNT:
                        logger.info(f"SUCCESS: Received expected number of packets on queue {queue_val_list[i]}")
                        output_table.append([cur_dscp, queue_val_list[i], egress_queue_count_list[i], "SUCCESS",
                                             queue_val_list[i]])
                    else:
                        if queue_val_list[i] == egress_queue_val_list[i]:
                            # If the queue value is correct, but the packet count is incorrect, then the DUT poll failed
                            logger.info(
                                f"FAILURE: Not all packets received on queue {queue_val_list[i]}. DUT poll failure.")
                            logger.info(f"Received {egress_queue_count_list[i]} packets instead")
                            output_table.append([cur_dscp, queue_val_list[i], egress_queue_count_list[i],
                                                 "FAILURE - INCORRECT PACKET COUNT", egress_queue_val_list[i]])
                        else:
                            if egress_queue_val_list[i] == -1:
                                logger.info("FAILURE: Packets not received on any queue. DUT poll failure.")
                                output_table.append([cur_dscp, queue_val_list[i], egress_queue_count_list[i],
                                                     "FAILURE - DUT POLL FAILURE", egress_queue_val_list[i]])
                            else:
                                logger.info(
                                    f"FAILURE: Received {DEFAULT_PKT_COUNT} packets on queue "
                                    f"{egress_queue_val_list[i]} instead of queue {queue_val_list[i]}.")
                                output_table.append([cur_dscp, queue_val_list[i], egress_queue_count_list[i],
                                                     "FAILURE - INCORRECT QUEUE", egress_queue_val_list[i]])
                        failed_once = True
                else:
                    output_table.append([cur_dscp, queue_val_list[i], 0, "FAILURE - NO PACKETS EGRESSED", "N/A"])
                    failed_once = True

            # Reset packet egress status
            packet_egressed_success = []

        logger.info("DSCP to queue mapping test results:\n{}"
                    .format(tabulate(output_table,
                                     headers=["Inner Packet DSCP Value", "Expected Egress Queue",
                                              "Egress Queue Count", "Result", "Actual Egress Queue"])))
        # Clear the output_table (for next test functions).
        output_table = []

        pytest_assert(not failed_once, "FAIL: Test failed. Please check table for details.")

    @pytest.mark.disable_loganalyzer
    def test_dscp_to_queue_mapping(self, ptfadapter, rand_selected_dut, localhost, dscp_config, dscp_mode,
                                   toggle_all_simulator_ports_to_rand_selected_tor, completeness_level,  # noqa F811
                                   setup_standby_ports_on_rand_unselected_tor, route_config,
                                   tbinfo, downstream_links, upstream_links, dut_qos_maps_module, loganalyzer, rotate_syslog):  # noqa F811
        """
            Test QoS SAI DSCP to queue mapping for IP-IP packets in DSCP "uniform" and "pipe" mode
        """
        duthost = rand_selected_dut
        inner_dst_ip_list = route_config

        with allure.step("Prepare test parameter"):
            test_params = self._setup_test_params(duthost, tbinfo, downstream_links, upstream_links,
                                                  src_dscp_to_tc_map=DEFAULT_MAPPING_TYPE)

        with allure.step("Run test"):
            self._run_test(ptfadapter, duthost, tbinfo, test_params, inner_dst_ip_list, dut_qos_maps_module, dscp_mode)

        is_smartswitch = duthost.dut_basic_facts()['ansible_facts']['dut_basic_facts'].get("is_smartswitch", False)
        # TH5 devices don't support warm reboot; only cold reboot supported during upgrades.
        # Remove this check if TH5 warm reboot support is added in the future.
        is_th5_device = duthost.get_asic_name() == 'th5'
        topo_name = tbinfo["topo"]["name"]
        if (
            completeness_level != "basic"
            and not is_smartswitch
            and not is_th5_device
            and "dualtor" not in topo_name
            and "t1" not in topo_name
        ):
            with allure.step("Do warm-reboot"):
                reboot(duthost, localhost, reboot_type="warm", safe_reboot=True, check_intf_up_ports=True,
                       wait_warmboot_finalizer=True, ignore_loganalyzer=loganalyzer)

            with allure.step("Run test after warm-reboot"):
                self._run_test(ptfadapter, duthost, tbinfo, test_params, inner_dst_ip_list, dut_qos_maps_module,
                               dscp_mode)

    @pytest.mark.disable_loganalyzer
    def test_pipe_mode_dscp_preservation(self, ptfadapter, rand_selected_dut, localhost, dscp_config_pipe,
                                         toggle_all_simulator_ports_to_rand_selected_tor,  # noqa F811
                                         setup_standby_ports_on_rand_unselected_tor, route_config,
                                         tbinfo, downstream_links, upstream_links, loganalyzer, rotate_syslog):  # noqa F811
        """
        Test that pipe mode decap preserves the inner DSCP value in the decapsulated packet header.

        This test validates the packet-level DSCP preservation guarantee and is designed to run on any platform
        that supports pipe mode decap without full queue remapping support.
        """
        if "backend" in tbinfo["topo"]["type"]:
            pytest.skip("Dscp-queue mapping is not supported on {}".format(tbinfo["topo"]["type"]))

        duthost = rand_selected_dut
        asic_type = duthost.facts['asic_type']

        if asic_type == 'vs':
            pytest.skip("Skipping DSCP preservation check for VS platform")

        inner_dst_ip_list = route_config
        step = len(inner_dst_ip_list)
        is_ipv6_only = is_ipv6_only_topology(tbinfo)

        with allure.step("Prepare test parameters"):
            test_params = self._setup_test_params(duthost, tbinfo, downstream_links, upstream_links)

        ptf_src_port_id = test_params['ptf_src_port_id']
        ptf_dst_port_ids = test_params['ptf_dst_port_ids']
        ptf_src_mac = ptfadapter.dataplane.get_mac(0, ptf_src_port_id)

        failed_once = False
        global output_table, packet_egressed_success
        output_table = []
        packet_egressed_success = []
        # Fresh on-failure-diagnostics budget per test run (module-global counter).
        reset_qos_drop_diag_budget()

        def check_tunnel_dscp_mode(duthost, dscp_mode):
            real_dscp_mode = duthost.shell('redis-cli hget "TUNNEL_DECAP_TABLE:IPINIP_TUNNEL" "dscp_mode"')["stdout"]
            pytest_assert(dscp_mode == real_dscp_mode, "Wrong DSCP mode configured")

        logger.info("Checking pipe mode is active on tunnel")
        check_tunnel_dscp_mode(duthost, "pipe")
        logger.info("Checking ip routes")
        pytest_assert(wait_until(180, 10, 0, _check_ip_routes_programmed, duthost, inner_dst_ip_list),
                      "IP routes are not configured in FRR RIB and ASIC_DB")
        logger.info("Probing hardware forwarding readiness for test routes")
        _wait_for_routes_forwarding(
            ptfadapter=ptfadapter,
            ptf_src_port_id=ptf_src_port_id,
            ptf_dst_port_ids=ptf_dst_port_ids,
            ptf_src_mac=ptf_src_mac,
            dst_mac=dst_mac,
            outer_src_pkt_ip=outer_src_pkt_ip,
            outer_dst_pkt_ip=outer_dst_pkt_ip,
            inner_src_pkt_ip=inner_src_pkt_ip,
            inner_dst_ip_list=inner_dst_ip_list,
            decap_mode="pipe",
        )

        with allure.step("Run DSCP preservation test"):
            for rotating_dscp in range(0, 64, step):
                pkt_list = []
                exp_pkt_list = []
                inner_dst_pkt_ip_list = inner_dst_ip_list

                for i in range(step):
                    inner_dscp = rotating_dscp + i
                    logger.info(f"pipe mode: outer_dscp={DEFAULT_DSCP}, inner_dscp={inner_dscp}")
                    pkt, exp_pkt = create_ipip_packet(
                        outer_src_mac=ptf_src_mac,
                        test_params=test_params,
                        outer_dscp=DEFAULT_DSCP,
                        inner_dst_pkt_ip=inner_dst_pkt_ip_list[i],
                        inner_dscp=inner_dscp,
                        decap_mode="pipe",
                        is_ipv6_only=is_ipv6_only
                    )
                    pkt_list.append(pkt)
                    exp_pkt_list.append(exp_pkt)

                try:
                    send_and_verify_traffic(ptfadapter=ptfadapter,
                                            pkt_list=pkt_list,
                                            exp_pkt_list=exp_pkt_list,
                                            ptf_src_port_id=ptf_src_port_id,
                                            ptf_dst_port_ids=ptf_dst_port_ids,
                                            duthost=duthost,
                                            inner_dst_ip_list=inner_dst_pkt_ip_list,
                                            diag_tag="pipe-batch{}".format(rotating_dscp))
                except ConnectionError as e:
                    logger.error("{}: Try reducing DEFAULT_PKT_COUNT value".format(str(e)))
                    failed_once = True

                for i in range(step):
                    cur_dscp = rotating_dscp + i
                    if packet_egressed_success[i]:
                        logger.info(f"SUCCESS: Inner DSCP {cur_dscp} preserved in decapsulated packet")
                        output_table.append([cur_dscp, inner_dst_pkt_ip_list[i], "SUCCESS - DSCP PRESERVED"])
                    else:
                        logger.info(f"FAILURE: Inner DSCP {cur_dscp} (inner dst {inner_dst_pkt_ip_list[i]}) not "
                                    f"received after decap; see MISS/QOS-DROP-DIAG logs for "
                                    f"FORWARDING_DROP vs DSCP_MISMATCH classification")
                        output_table.append([cur_dscp, inner_dst_pkt_ip_list[i],
                                             "FAILURE - NOT PRESERVED/FORWARDED"])
                        failed_once = True

                packet_egressed_success = []

        logger.info("Pipe mode DSCP preservation test results:\n{}"
                    .format(tabulate(output_table,
                                     headers=["Inner Packet DSCP Value", "Inner Dst IP", "Result"])))
        output_table = []

        pytest_assert(not failed_once, "FAIL: One or more inner DSCP values were not preserved after decap."
                                       " Please check the table above for details.")
