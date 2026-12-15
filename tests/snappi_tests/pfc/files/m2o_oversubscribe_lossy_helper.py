# uncompyle6 version 3.9.0
# Python bytecode version base 2.7 (62211)
# Decompiled from: Python 3.10.4 (tags/v3.10.4:9d38120, Mar 23 2022, 23:13:41) [MSC v.1929 64 bit (AMD64)]
# Embedded file name: /var/johnar/sonic-mgmt/tests/snappi/multi_dut_rdma/files/rdma_helper.py
# Compiled at: 2023-02-10 09:15:26
from math import ceil                                                                               # noqa: F401
import logging                                                                                      # noqa: F401
import sys
from tests.common.helpers.assertions import pytest_assert, pytest_require                           # noqa: F401
from tests.common.fixtures.conn_graph_facts import conn_graph_facts, fanout_graph_facts             # noqa: F401
from tests.common.snappi_tests.snappi_helpers import get_dut_port_id                                # noqa: F401
from tests.common.snappi_tests.common_helpers import pfc_class_enable_vector, \
     stop_pfcwd, disable_packet_aging, get_interface_stats                                          # noqa: F401
from tests.common.snappi_tests.port import select_ports                                             # noqa: F401
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.snappi_tests.traffic_generation import setup_base_traffic_config, \
     run_traffic                                               # noqa: F401
from tests.common.snappi_tests.variables import pfcQueueValueDict
from tests.common.snappi_tests.common_helpers import pfc_queue_group_size
from tests.snappi_tests.files.helper import get_number_of_streams
from tests.common.snappi_tests.snappi_fixtures import gen_data_flow_dest_ip
from tests.snappi_tests.pfc.files.m2o_oversubscribe_lossless_helper import (
    MACSEC_DEVICES_PER_TX_PORT,
    assert_macsec_flow_stat_identities_disjoint,
    get_missing_macsec_flow_identities,
    get_oversubscription_drop_percent,
    log_macsec_flow_statistics,
    macsec_egress_rate_scale,
    macsec_pgid,
)
logger = logging.getLogger(__name__)

PAUSE_FLOW_NAME = 'Pause Storm'
TEST_FLOW_NAME = 'Test Flow'
TEST_FLOW_AGGR_RATE_PERCENT = 30
BG_FLOW_NAME = 'Background Flow'
BG_FLOW_AGGR_RATE_PERCENT = 25
DATA_PKT_SIZE = 1024
DATA_FLOW_DURATION_SEC = 10
DATA_FLOW_DELAY_SEC = 5
SNAPPI_POLL_DELAY_SEC = 2
TOLERANCE_THRESHOLD = 0.05
UDP_PORT_START = 5000


def run_pfc_m2o_oversubscribe_lossy_test(api,
                                         testbed_config,
                                         port_config_list,
                                         conn_data,
                                         fanout_data,
                                         dut_port,
                                         pause_prio_list,
                                         test_prio_list,
                                         bg_prio_list,
                                         prio_dscp_map,
                                         snappi_extra_params=None):
    """
    Run PFC oversubscription lossy test under many to one traffic pattern

    Args:
        api (obj): SNAPPI session
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        conn_data (dict): the dictionary returned by conn_graph_fact.
        fanout_data (dict): the dictionary returned by fanout_graph_fact.
        duthost (Ansible host instance): device under test
        dut_port (str): DUT port to test
        pause_prio_list (list): priorities to pause for PFC pause storm
        test_prio_list (list): priorities of test flows
        bg_prio_list (list): priorities of background flows
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority)
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        N/A
    """
    if snappi_extra_params is None:
        snappi_extra_params = SnappiTestParams()

    # Traffic flow:
    # tx_port (TGEN) --- ingress DUT --- egress DUT --- rx_port (TGEN)

    # initialize the (duthost, port) set.
    dut_asics_to_be_configured = set()

    rx_port = snappi_extra_params.multi_dut_params.multi_dut_ports[0]
    rx_port_id_list = [rx_port["port_id"]]
    egress_duthost = rx_port['duthost']

    # Append the egress here for run_traffic to clear its counters
    snappi_extra_params.multi_dut_params.egress_duthosts.append(egress_duthost)

    dut_asics_to_be_configured.add((egress_duthost, rx_port['asic_value']))

    tx_port = [snappi_extra_params.multi_dut_params.multi_dut_ports[1],
               snappi_extra_params.multi_dut_params.multi_dut_ports[2]]

    # Append the ingress here for run_traffic to clear its counters
    snappi_extra_params.multi_dut_params.ingress_duthosts.append(tx_port[0]['duthost'])
    snappi_extra_params.multi_dut_params.ingress_duthosts.append(tx_port[1]['duthost'])

    tx_port_id_list = [tx_port[0]["port_id"], tx_port[1]["port_id"]]
    # add ingress DUT into the set
    dut_asics_to_be_configured.add((tx_port[0]['duthost'], tx_port[0]['asic_value']))
    dut_asics_to_be_configured.add((tx_port[1]['duthost'], tx_port[1]['asic_value']))

    pytest_assert(testbed_config is not None, 'Fail to get L2/3 testbed config')

    # Disable PFC watchdog on the rx side and tx side of the DUT
    for duthost, asic in dut_asics_to_be_configured:
        stop_pfcwd(duthost, asic)
        disable_packet_aging(duthost)

    test_flow_rate_percent = int(TEST_FLOW_AGGR_RATE_PERCENT)
    bg_flow_rate_percent = int(BG_FLOW_AGGR_RATE_PERCENT)
    no_of_test_streams = get_number_of_streams(egress_duthost, tx_port, rx_port)
    port_id = 0
    # Generate base traffic config
    snappi_extra_params.base_flow_config = setup_base_traffic_config(testbed_config=testbed_config,
                                                                     port_config_list=port_config_list,
                                                                     port_id=port_id)

    __gen_traffic(testbed_config=testbed_config,
                  port_config_list=port_config_list,
                  rx_port_id_list=rx_port_id_list,
                  tx_port_id_list=tx_port_id_list,
                  pause_flow_name=PAUSE_FLOW_NAME,
                  pause_prio_list=pause_prio_list,
                  test_flow_name=TEST_FLOW_NAME,
                  test_flow_prio_list=test_prio_list,
                  test_flow_rate_percent=test_flow_rate_percent,
                  bg_flow_name=BG_FLOW_NAME,
                  bg_flow_prio_list=bg_prio_list,
                  bg_flow_rate_percent=bg_flow_rate_percent,
                  data_flow_dur_sec=DATA_FLOW_DURATION_SEC,
                  data_pkt_size=DATA_PKT_SIZE,
                  prio_dscp_map=prio_dscp_map,
                  snappi_extra_params=snappi_extra_params,
                  no_of_lossy_streams=no_of_test_streams)

    flows = testbed_config.flows
    all_flow_names = [flow.name for flow in flows]
    data_flow_names = [flow.name for flow in flows if PAUSE_FLOW_NAME not in flow.name]

    """ Run traffic """
    flow_stats, switch_flow_stats, _ = run_traffic(duthost=egress_duthost,
                                                   api=api,
                                                   config=testbed_config,
                                                   data_flow_names=data_flow_names,
                                                   all_flow_names=all_flow_names,
                                                   exp_dur_sec=DATA_FLOW_DURATION_SEC + DATA_FLOW_DELAY_SEC,
                                                   snappi_extra_params=snappi_extra_params)

    dut_tx_port = rx_port['peer_port']
    ingress_dut1 = tx_port[0]['duthost']
    ingress_dut2 = tx_port[1]['duthost']
    ingress_port1 = tx_port[0]['peer_port']
    ingress_port2 = tx_port[1]['peer_port']
    ingress_stats_1 = get_interface_stats(ingress_dut1, ingress_port1)[ingress_dut1.hostname][ingress_port1]
    ingress_stats_2 = get_interface_stats(ingress_dut2, ingress_port2)[ingress_dut2.hostname][ingress_port2]
    total_rx_pkts = ingress_stats_1['rx_ok'] + ingress_stats_2['rx_ok']

    # Lossy congestion drops may be counted at ingress (RX_DRP) or egress (TX_DRP)
    # depending on the ASIC; a dropped packet is counted only once, so sum both.
    total_pkt_drop = ingress_stats_1['rx_drp'] + ingress_stats_2['rx_drp']
    if egress_duthost.facts['switch_type'] != "voq":
        egress_stats = get_interface_stats(egress_duthost, dut_tx_port)[egress_duthost.hostname][dut_tx_port]
        total_pkt_drop += egress_stats['tx_drp']
    drop_percentage = 100.0 * total_pkt_drop / total_rx_pkts

    ptype = "--snappi_macsec" in sys.argv and "--snappi_macsec_hw" not in sys.argv
    if ptype:
        # MACsec ingress with a plain egress loads the egress less, so the target is computed from the offered load.
        flows_per_kind = len(tx_port_id_list) * len(rx_port_id_list)
        target_drop_percentage = get_expected_lossy_total_drop_percent(
            lossy_flow_count=flows_per_kind,
            lossy_flow_rate_percent=test_flow_rate_percent,
            lossless_flow_count=flows_per_kind,
            lossless_flow_rate_percent=bg_flow_rate_percent,
            macsec_enabled=True)
    elif egress_duthost.facts.get("platform_asic") == "broadcom-dnx":
        target_drop_percentage = 9
    else:
        target_drop_percentage = 10
    logger.info('Drop percentage: {:.2f}, expected: {:.2f}'.format(drop_percentage, target_drop_percentage))
    pytest_assert(abs(drop_percentage - target_drop_percentage) < 1,
                  'FAIL: Drop packets must be around {:.2f} percent (got {:.2f})'.format(
                      target_drop_percentage, drop_percentage))

    verify_m2o_oversubscribe_lossy_result(flow_stats,
                                          tx_port,
                                          rx_port,
                                          snappi_extra_params)


def __data_flow_name(name_prefix, src_id, dst_id, prio):
    """
    Generate name for a data flow

    Args:
        name_prefix (str): name prefix
        src_id (int): ID of the source port
        dst_id (int): ID of the destination port
        prio (int): priority of the flow

    Returns:
        Name of the flow (str)
    """
    return ('{} {} -> {} Prio {}').format(name_prefix, src_id, dst_id, prio)


def __gen_traffic(testbed_config,
                  port_config_list,
                  rx_port_id_list,
                  tx_port_id_list,
                  pause_flow_name,
                  pause_prio_list,
                  test_flow_name,
                  test_flow_prio_list,
                  test_flow_rate_percent,
                  bg_flow_name,
                  bg_flow_prio_list,
                  bg_flow_rate_percent,
                  data_flow_dur_sec,
                  data_pkt_size,
                  prio_dscp_map,
                  snappi_extra_params,
                  no_of_lossy_streams):

    """
    Generate configurations of flows under all to all traffic pattern, including
    test flows, background flows and pause storm. Test flows and background flows
    are also known as data flows.

    Args:
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        port_id (int): ID of DUT port to test.
        pause_flow_name (str): name of pause storm
        pause_prio_list (list): priorities to pause for PFC frames
        test_flow_name (str): name prefix of test flows
        test_prio_list (list): priorities of test flows
        test_flow_rate_percent (int): rate percentage for each test flow
        bg_flow_name (str): name prefix of background flows
        bg_prio_list (list): priorities of background flows
        bg_flow_rate_percent (int): rate percentage for each background flow
        data_flow_dur_sec (int): duration of data flows in second
        pfc_storm_dur_sec (float): duration of the pause storm in second
        data_pkt_size (int): packet size of data flows in byte
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        N/A
    """
    __gen_data_flows(testbed_config=testbed_config,
                     port_config_list=port_config_list,
                     src_port_id_list=tx_port_id_list,
                     dst_port_id_list=rx_port_id_list,
                     flow_name_prefix=TEST_FLOW_NAME,
                     flow_prio_list=test_flow_prio_list,
                     flow_rate_percent=test_flow_rate_percent,
                     flow_dur_sec=data_flow_dur_sec,
                     data_pkt_size=data_pkt_size,
                     prio_dscp_map=prio_dscp_map,
                     snappi_extra_params=snappi_extra_params,
                     no_of_streams=no_of_lossy_streams)

    __gen_data_flows(testbed_config=testbed_config,
                     port_config_list=port_config_list,
                     src_port_id_list=tx_port_id_list,
                     dst_port_id_list=rx_port_id_list,
                     flow_name_prefix=BG_FLOW_NAME,
                     flow_prio_list=bg_flow_prio_list,
                     flow_rate_percent=bg_flow_rate_percent,
                     flow_dur_sec=data_flow_dur_sec,
                     data_pkt_size=data_pkt_size,
                     prio_dscp_map=prio_dscp_map,
                     snappi_extra_params=snappi_extra_params,
                     no_of_streams=1)


def __gen_data_flows(testbed_config,
                     port_config_list,
                     src_port_id_list,
                     dst_port_id_list,
                     flow_name_prefix,
                     flow_prio_list,
                     flow_rate_percent,
                     flow_dur_sec,
                     data_pkt_size,
                     prio_dscp_map,
                     snappi_extra_params,
                     no_of_streams):
    """
    Generate the configuration for data flows

    Args:
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        src_port_id_list (list): IDs of source ports
        dst_port_id_list (list): IDs of destination ports
        flow_name_prefix (str): prefix of flows' names
        flow_prio_list (list): priorities of data flows
        flow_rate_percent (int): rate percentage for each flow
        flow_dur_sec (int): duration of each flow in second
        data_pkt_size (int): packet size of data flows in byte
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        N/A
    """
    for src_index, src_port_id in enumerate(src_port_id_list):
        for dst_port_id in dst_port_id_list:
            if src_port_id == dst_port_id:
                continue
            __gen_data_flow(testbed_config=testbed_config,
                            port_config_list=port_config_list,
                            src_port_id=src_port_id,
                            dst_port_id=dst_port_id,
                            flow_name_prefix=flow_name_prefix,
                            flow_prio=flow_prio_list,
                            flow_rate_percent=flow_rate_percent,
                            flow_dur_sec=flow_dur_sec,
                            data_pkt_size=data_pkt_size,
                            prio_dscp_map=prio_dscp_map,
                            snappi_extra_params=snappi_extra_params,
                            src_index=src_index,
                            num_src_ports=len(src_port_id_list),
                            no_of_streams=no_of_streams)


def __gen_data_flow(testbed_config,
                    port_config_list,
                    src_port_id,
                    dst_port_id,
                    flow_name_prefix,
                    flow_prio,
                    flow_rate_percent,
                    flow_dur_sec,
                    data_pkt_size,
                    prio_dscp_map,
                    snappi_extra_params,
                    src_index,
                    num_src_ports,
                    no_of_streams):
    """
    Generate the configuration for a data flow

    Args:
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        src_port_id (int): ID of the source port
        dst_port_id (int): ID of destination port
        flow_name_prefix (str): prefix of flow' name
        flow_prio_list (list): priorities of the flow
        flow_rate_percent (int): rate percentage for the flow
        flow_dur_sec (int): duration of the flow in second
        data_pkt_size (int): packet size of the flow in byte
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic
        src_index (int): position of the source port in the source port list
        num_src_ports (int): number of source (MACsec) ports
        no_of_streams (int): Number of udp streams to use.

    Returns:
        N/A
    """
    # SW (encrypt_only) MACsec: egress device bank and PGID stats; HW (inline_crypto): device flows on
    # the standard snappi path
    ptype = "--snappi_macsec" in sys.argv and "--snappi_macsec_hw" not in sys.argv
    macsec_hw = "--snappi_macsec_hw" in sys.argv
    tx_port_config = next((x for x in port_config_list if x.id == src_port_id), None)
    rx_port_config = next((x for x in port_config_list if x.id == dst_port_id), None)
    tx_mac = tx_port_config.mac
    if tx_port_config.gateway == rx_port_config.gateway and tx_port_config.prefix_len == rx_port_config.prefix_len:
        rx_mac = rx_port_config.mac
    else:
        rx_mac = tx_port_config.gateway_mac

    flow = testbed_config.flows.flow(name='{} {} -> {}'.format(flow_name_prefix, src_port_id, dst_port_id))[-1]

    # Priority used by this flow: first priority for the flow from port 1, second for port 2
    if 'Flow 1 -> 0' in flow.name:
        prio = flow_prio[0]
    elif 'Flow 2 -> 0' in flow.name:
        prio = flow_prio[1]
    else:
        prio = flow_prio[src_index]

    if ptype:
        # MACsec devices of the tx ports are the last devices in the config; the rx port has
        # MACSEC_DEVICES_PER_TX_PORT non-MACsec devices per tx port, one per priority.
        tx_device = testbed_config.devices[len(testbed_config.devices) - num_src_ports + src_index]
        rx_device = testbed_config.devices[src_index * MACSEC_DEVICES_PER_TX_PORT + prio]
        flow.tx_rx.device.tx_names = [tx_device.ethernets[0].ipv4_addresses[0].name]
        flow.tx_rx.device.rx_names = [rx_device.ethernets[0].ipv4_addresses[0].name]
        flow.tx_rx.device.mode = flow.tx_rx.device.ONE_TO_ONE
        flow.packet.ethernet().ipv4()
        ipv4 = flow.packet[-1]
        eth = flow.packet[-2]
        eth.src.value = tx_mac
        eth.dst.value = rx_mac
        if pfc_queue_group_size() == 8:
            eth.pfc_queue.value = prio
        else:
            eth.pfc_queue.value = pfcQueueValueDict[prio]
        # MACsec flow statistics are tracked per PGID, keep the flow -> PGID mapping for verification.
        # flow_name_prio_map is deliberately not filled here: run_traffic uses it to select the rows it
        # polls for 'flows stopped'. The priority is derived from the PGID when parsing the statistics.
        snappi_extra_params.flow_name_stats_identity_map[flow.name] = (
            testbed_config.ports[src_port_id].name,
            testbed_config.ports[dst_port_id].name,
            macsec_pgid(src_index, prio),
        )
    else:
        if macsec_hw:
            # One MACsec device per port (see __intf_config_macsec); the devices supply the MAC and IP addresses
            flow.tx_rx.device.tx_names = ["ip_{}".format(src_port_id)]
            flow.tx_rx.device.rx_names = ["ip_{}".format(dst_port_id)]
            flow.tx_rx.device.mode = flow.tx_rx.device.ONE_TO_ONE
        else:
            flow.tx_rx.port.tx_name = testbed_config.ports[src_port_id].name
            flow.tx_rx.port.rx_name = testbed_config.ports[dst_port_id].name
        eth, ipv4, udp = flow.packet.ethernet().ipv4().udp()

        if not macsec_hw:
            eth.src.value = tx_mac
            eth.dst.value = rx_mac

        if pfc_queue_group_size() == 8:
            if 'Test Flow' in flow.name:
                eth.pfc_queue.value = 1
            elif 'Background Flow 1 -> 0' in flow.name:
                eth.pfc_queue.value = flow_prio[0]
            elif 'Background Flow 2 -> 0' in flow.name:
                eth.pfc_queue.value = flow_prio[1]
        else:
            if 'Flow 1 -> 0' in flow.name:
                eth.pfc_queue.value = pfcQueueValueDict[flow_prio[0]]
            elif 'Flow 2 -> 0' in flow.name:
                eth.pfc_queue.value = pfcQueueValueDict[flow_prio[1]]

        global UDP_PORT_START
        src_port = UDP_PORT_START
        UDP_PORT_START += no_of_streams
        udp.src_port.increment.start = src_port
        udp.src_port.increment.step = 1
        udp.src_port.increment.count = no_of_streams

        if not macsec_hw:
            ipv4.src.value = tx_port_config.ip
            ipv4.dst.value = gen_data_flow_dest_ip(rx_port_config.ip)

    ipv4.priority.choice = ipv4.priority.DSCP
    flow.duration.fixed_seconds.delay.nanoseconds = 0
    # Lossless priorities for background flows and lossy priorities for test flows,
    # flow_prio[0] for ingress#1 and flow_prio[1] for ingress#2.
    ipv4.priority.dscp.phb.values = prio_dscp_map[prio]
    if ptype and len(ipv4.priority.dscp.phb.values) > 1:
        # Single DSCP value per MACsec flow so it maps to a single PGID
        ipv4.priority.dscp.phb.values = ipv4.priority.dscp.phb.values[:1]
    logger.info('{} prio {} queue {} dscp {}'.format(flow.name, prio, eth.pfc_queue.value,
                                                     ipv4.priority.dscp.phb.values))

    ipv4.priority.dscp.ecn.value = ipv4.priority.dscp.ecn.CAPABLE_TRANSPORT_1
    flow.size.fixed = data_pkt_size
    flow.rate.percentage = flow_rate_percent
    flow.duration.fixed_seconds.seconds = flow_dur_sec
    flow.metrics.enable = True
    flow.metrics.loss = True


# Expected loss % per flow type (non-MACsec)
EXPECTED_LOSS_PERCENT = {TEST_FLOW_NAME: 16, BG_FLOW_NAME: 0}
# Allowed deviation of the lossy Test Flow loss from the computed expectation (MACsec)
MACSEC_LOSS_TOLERANCE_PERCENT = 1


def get_expected_lossy_loss_percent(lossy_flow_count,
                                    lossy_flow_rate_percent,
                                    lossless_flow_count,
                                    lossless_flow_rate_percent,
                                    macsec_enabled=False,
                                    pkt_size=DATA_PKT_SIZE):
    """
    Expected loss % of each lossy (Test) flow. The lossless (Background) flows are PFC protected, so the
    whole oversubscription of the egress port is dropped from the lossy flows.

    With MACsec on the ingress and a plain egress, the offered rates are scaled by
    macsec_egress_rate_scale (MACsec bytes are removed before the egress port), which lowers the
    oversubscription and therefore the loss.

    Args:
        lossy_flow_count (int): number of lossy flows
        lossy_flow_rate_percent (float): line-rate percent of each lossy flow
        lossless_flow_count (int): number of lossless flows
        lossless_flow_rate_percent (float): line-rate percent of each lossless flow
        macsec_enabled (bool): MACsec on the ingress ports
        pkt_size (int): frame size of the data flows in bytes
    Returns:
        float: expected loss % of each lossy flow
    """
    lossy_offered, lossless_offered = _egress_offered_percent(
        lossy_flow_count, lossy_flow_rate_percent, lossless_flow_count, lossless_flow_rate_percent,
        macsec_enabled, pkt_size)
    excess = max(0.0, lossy_offered + lossless_offered - 100.0)
    return min(100.0, 100.0 * excess / lossy_offered)


def get_expected_lossy_total_drop_percent(lossy_flow_count,
                                          lossy_flow_rate_percent,
                                          lossless_flow_count,
                                          lossless_flow_rate_percent,
                                          macsec_enabled=False,
                                          pkt_size=DATA_PKT_SIZE):
    """
    Expected drop % of all frames received by the ingress ports (the DUT drop counters divided by the
    ingress rx_ok), for the same offered load as get_expected_lossy_loss_percent.
    """
    return get_oversubscription_drop_percent(
        lossy_flow_count * lossy_flow_rate_percent + lossless_flow_count * lossless_flow_rate_percent,
        macsec_enabled, pkt_size)


def _egress_offered_percent(lossy_flow_count,
                            lossy_flow_rate_percent,
                            lossless_flow_count,
                            lossless_flow_rate_percent,
                            macsec_enabled,
                            pkt_size):
    """Offered load of the lossy and lossless flows as a percent of the egress port capacity."""
    rate_scale = macsec_egress_rate_scale(pkt_size) if macsec_enabled else 1.0
    lossy_offered = lossy_flow_count * lossy_flow_rate_percent * rate_scale
    lossless_offered = lossless_flow_count * lossless_flow_rate_percent * rate_scale
    pytest_assert(lossy_offered > 0, "FAIL: lossy offered load must be > 0")
    return lossy_offered, lossless_offered


def verify_m2o_oversubscribe_lossy_result(rows,
                                          tx_port,
                                          rx_port,
                                          snappi_extra_params=None):
    """
    Verifies the required loss % from the Traffic Items Statistics (non-MACsec) or
    from the IxNetwork Flow Statistics (MACsec)

    Args:
        rows (list): Traffic Item Statistics from snappi config (non-MACsec), or
            IxNetwork Flow Statistics rows (MACsec)
        tx_port (list): Ingress Ports
        rx_port : Egress Port
        snappi_extra_params (SnappiTestParams obj): flow name to statistics identity mapping
            (required for MACsec)
    Returns:
        N/A
    """
    ptype = "--snappi_macsec" in sys.argv and "--snappi_macsec_hw" not in sys.argv
    if ptype:
        pytest_assert(snappi_extra_params is not None,
                      "FAIL: snappi_extra_params is required to verify MACsec statistics")
        identity_map = snappi_extra_params.flow_name_stats_identity_map
        assert_macsec_flow_stat_identities_disjoint(identity_map)
        parsed_stats = log_macsec_flow_statistics(rows, identity_map)

        missing_identities = get_missing_macsec_flow_identities(parsed_stats, identity_map)
        pytest_assert(
            not missing_identities,
            "FAIL: No transmitting MACsec statistics rows for flows {}".format(
                sorted(missing_identities)))

        expected_test_loss = get_expected_lossy_loss_percent(
            lossy_flow_count=sum(1 for name in identity_map if TEST_FLOW_NAME in name),
            lossy_flow_rate_percent=TEST_FLOW_AGGR_RATE_PERCENT,
            lossless_flow_count=sum(1 for name in identity_map if BG_FLOW_NAME in name),
            lossless_flow_rate_percent=BG_FLOW_AGGR_RATE_PERCENT,
            macsec_enabled=ptype)
        logger.info('Expected Test Flow loss: {:.2f}% (tolerance +/- {}%)'.format(
            expected_test_loss, MACSEC_LOSS_TOLERANCE_PERCENT))

        for stat in parsed_stats:
            if stat.flow_kind == 'test':
                pytest_assert(
                    abs(stat.loss_percent - expected_test_loss) < MACSEC_LOSS_TOLERANCE_PERCENT,
                    f"{stat.display_name} must have {expected_test_loss:.2f}% loss "
                    f"(+/- {MACSEC_LOSS_TOLERANCE_PERCENT}%), observed {stat.loss_percent:.2f}%")
            else:
                pytest_assert(int(stat.loss_percent) == EXPECTED_LOSS_PERCENT[BG_FLOW_NAME],
                              f"{stat.display_name} must have {EXPECTED_LOSS_PERCENT[BG_FLOW_NAME]}% loss, "
                              f"observed {stat.loss_percent:.2f}%")
    else:
        for row in rows:
            for flow_prefix, expected_loss in EXPECTED_LOSS_PERCENT.items():
                if flow_prefix in row.name:
                    pytest_assert(int(row.loss) == expected_loss,
                                  f"{row.name} must have {expected_loss}% loss")
