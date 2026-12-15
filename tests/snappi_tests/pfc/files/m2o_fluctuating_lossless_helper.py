import logging
import sys
from tests.common.helpers.assertions import pytest_assert, pytest_require               # noqa: F401
from tests.common.fixtures.conn_graph_facts import conn_graph_facts, fanout_graph_facts  # noqa: F401
from tests.common.snappi_tests.snappi_helpers import get_dut_port_id                     # noqa: F401
from tests.common.snappi_tests.common_helpers import pfc_class_enable_vector, stop_pfcwd, \
    disable_packet_aging, sec_to_nanosec, get_interface_stats, \
    get_queue_scheduler_weight_dict                                                     # noqa: F401
from tests.common.snappi_tests.port import select_ports                                 # noqa: F401
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.snappi_tests.traffic_generation import run_traffic, \
     setup_base_traffic_config          # noqa: F401
from tests.common.snappi_tests.variables import pfcQueueValueDict
from tests.common.snappi_tests.common_helpers import pfc_queue_group_size
from tests.snappi_tests.files.helper import get_number_of_streams
from tests.common.snappi_tests.snappi_fixtures import gen_data_flow_dest_ip
logger = logging.getLogger(__name__)

PAUSE_FLOW_NAME = 'Pause Storm'
TEST_FLOW_NAME = 'Test Flow'
TEST_FLOW_AGGR_RATE_PERCENT = [20, 10]
BG_FLOW_NAME = 'Background Flow'
BG_FLOW_AGGR_RATE_PERCENT = [20, 20]
BG_LOSS_TOLERANCE_PERCENT = 1
DATA_PKT_SIZE = 1024
MACSEC_OVERHEAD_BYTES = 32
L1_OVERHEAD_BYTES = 20
DATA_FLOW_DURATION_SEC = 10
DATA_FLOW_DELAY_SEC = 5
SNAPPI_POLL_DELAY_SEC = 2
UDP_PORT_START = 5000


def get_expected_bg_loss_percent(egress_duthost,
                                 test_prio_list,
                                 test_flow_rate_percent,
                                 bg_prio_list,
                                 bg_flow_rate_percent,
                                 asic_value=None,
                                 port=None,
                                 qos_map_profile=None,
                                 macsec_enabled=False):
    """
    Compute the expected per-Background-Flow loss percent for the m2o
    fluctuating-lossless scenario by deriving each flow's egress-queue DWRR
    weight from ``get_queue_scheduler_weight_dict``.

    Args:
        egress_duthost: the DUT whose egress port is the congestion point
        test_prio_list (list[int]): priorities (TCs) of the test flows
        test_flow_rate_percent (list[int]): per-test-flow line-rate percents,
            aligned with ``test_prio_list``
        bg_prio_list (list[int]): priorities (TCs) of the background flows
            (one flow per priority, on a distinct queue)
        bg_flow_rate_percent (list[int]): line-rate percents used to generate
            the background flows; all entries are expected to be equal
        asic_value: asic namespace of the egress port; ``None`` for single-asic
            DUTs.
        port (str, optional): egress port whose ``QUEUE``/``SCHEDULER`` config
            should drive the weight lookup. Defaults to the first interface in
            ``QUEUE``, which may not be the congested port on multi-port DUTs.
        qos_map_profile (str, optional): profile name inside ``DSCP_TO_TC_MAP``
            / ``TC_TO_QUEUE_MAP``. Defaults to the first profile.
        macsec_enabled (bool): whether to adjust offered rates for MACsec
            overhead removed before the congested egress port.

    Returns:
        float: expected per-Background-Flow loss percent
    """
    cfg_args = {"host": egress_duthost.hostname, "source": "running"}
    if asic_value not in (None, "None"):
        cfg_args["namespace"] = asic_value
    config_facts = egress_duthost.config_facts(**cfg_args)["ansible_facts"]
    q_weight_dict = get_queue_scheduler_weight_dict(
        egress_duthost,
        asic_value=asic_value,
        port=port,
        qos_map_profile=qos_map_profile)
    pytest_assert(q_weight_dict,
                  "FAIL: Unable to read queue scheduler weights from config DB")

    def _prio_to_queue(prio):
        """Map a SONiC traffic-class (priority) to its egress queue."""
        tc_to_queue_all = config_facts.get('TC_TO_QUEUE_MAP') or {}
        pytest_assert(tc_to_queue_all, "FAIL: TC_TO_QUEUE_MAP is missing from config DB")
        profile = qos_map_profile or next(iter(tc_to_queue_all))
        tc_to_queue_map = tc_to_queue_all.get(profile) or {}
        pytest_assert(tc_to_queue_map, "FAIL: TC_TO_QUEUE_MAP profile '{}' is missing".format(profile))
        pytest_assert(str(prio) in tc_to_queue_map,
                      "FAIL: TC {} missing from TC_TO_QUEUE_MAP profile '{}'".format(prio, profile))
        return int(tc_to_queue_map[str(prio)])

    def _compute_dwrr_allocation(queue_demand, queue_weight):
        """
        Run the DWRR allocation algorithm: iteratively give each active queue
        its weight-proportional share of the remaining bandwidth. Queues
        whose demand is below their share take only what they need; the
        leftover is redistributed by weight among the remaining queues.
        """
        allocated = {q: 0.0 for q in queue_demand}
        active = {q for q, d in queue_demand.items() if d > 0}
        remaining_bw = 100.0
        while active:
            total_weight = sum(queue_weight[q] for q in active)
            newly_satisfied = [
                q for q in active
                if remaining_bw * queue_weight[q] / total_weight
                >= queue_demand[q] - allocated[q]
            ]
            if newly_satisfied:
                for q in newly_satisfied:
                    pending = queue_demand[q] - allocated[q]
                    allocated[q] = queue_demand[q]
                    remaining_bw -= pending
                    active.discard(q)
            else:
                for q in active:
                    allocated[q] += remaining_bw * queue_weight[q] / total_weight
                return allocated
        return allocated

    queue_demand = {}
    queue_weight = {}
    rate_scale = 1.0
    if macsec_enabled:
        rate_scale = (
            DATA_PKT_SIZE - MACSEC_OVERHEAD_BYTES + L1_OVERHEAD_BYTES
        ) / float(DATA_PKT_SIZE + L1_OVERHEAD_BYTES)

    def _add_demand(prio, rate):
        q = _prio_to_queue(prio)
        pytest_assert(q in q_weight_dict,
                      "FAIL: No scheduler weight found for queue {} (TC {})".format(q, prio))
        queue_demand[q] = queue_demand.get(q, 0.0) + rate * rate_scale
        queue_weight[q] = q_weight_dict[q]["weight"]

    # zip() silently ignores extra entries when lists differ in length; validate equal length first.
    pytest_assert(
        len(test_prio_list) == len(test_flow_rate_percent),
        "FAIL: test_prio_list and test_flow_rate_percent must have same length (got {} and {})".format(
            len(test_prio_list), len(test_flow_rate_percent)))
    for prio, rate in zip(test_prio_list, test_flow_rate_percent):
        _add_demand(prio, rate)

    pytest_assert(bg_flow_rate_percent, "FAIL: bg_flow_rate_percent must be non-empty")

    # Current assumption: all bg_flow_rate_percent entries must be equal; relax once unequal rates are supported.
    pytest_assert(
        len(set(bg_flow_rate_percent)) == 1,
        "FAIL: bg_flow_rate_percent entries must be equal, got {}".format(bg_flow_rate_percent))

    bg_rate_per_flow = bg_flow_rate_percent[0]
    for prio in bg_prio_list:
        _add_demand(prio, bg_rate_per_flow)

    allocated = _compute_dwrr_allocation(queue_demand, queue_weight)

    losses = []
    for prio in bg_prio_list:
        q = _prio_to_queue(prio)
        losses.append((queue_demand[q] - allocated[q]) / queue_demand[q] * 100)
    return sum(losses) / len(losses)


def get_expected_total_drop_percent(test_flow_rate_percent,
                                    bg_prio_list,
                                    bg_flow_rate_percent,
                                    expected_bg_loss_percent):
    """Compute expected overall drop percent from offered-load mix.

    The total drop is background-offered-share multiplied by the expected
    background loss percent, normalized by total offered load.
    """
    pytest_assert(bg_flow_rate_percent, "FAIL: bg_flow_rate_percent must be non-empty")
    pytest_assert(
        len(set(bg_flow_rate_percent)) == 1,
        "FAIL: bg_flow_rate_percent entries must be equal, got {}".format(bg_flow_rate_percent))

    bg_flow_count = len(bg_prio_list)
    bg_rate_per_flow = bg_flow_rate_percent[0]
    total_bg_offered_percent = bg_flow_count * bg_rate_per_flow
    total_test_offered_percent = sum(test_flow_rate_percent)
    total_offered_percent = total_bg_offered_percent + total_test_offered_percent
    pytest_assert(total_offered_percent > 0,
                  "FAIL: total offered percent must be > 0 (got {})".format(total_offered_percent))

    return total_bg_offered_percent * expected_bg_loss_percent / total_offered_percent


def run_m2o_fluctuating_lossless_test(api,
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
    Run PFC Fluctuating Lossless Traffic Congestion with many to one traffic pattern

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

    no_of_bg_streams = get_number_of_streams(egress_duthost, tx_port, rx_port)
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
                  test_flow_rate_percent=TEST_FLOW_AGGR_RATE_PERCENT,
                  bg_flow_name=BG_FLOW_NAME,
                  bg_flow_prio_list=bg_prio_list,
                  bg_flow_rate_percent=BG_FLOW_AGGR_RATE_PERCENT,
                  data_flow_dur_sec=DATA_FLOW_DURATION_SEC,
                  data_pkt_size=DATA_PKT_SIZE,
                  prio_dscp_map=prio_dscp_map,
                  no_of_bg_streams=no_of_bg_streams,
                  snappi_extra_params=snappi_extra_params)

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
    ptype = "--snappi_macsec" in sys.argv and "--snappi_macsec_hw" not in sys.argv
    ingress_stats_1 = get_interface_stats(
        ingress_dut1, ingress_port1)[ingress_dut1.hostname][ingress_port1]
    ingress_stats_2 = get_interface_stats(
        ingress_dut2, ingress_port2)[ingress_dut2.hostname][ingress_port2]
    total_rx_pkts = ingress_stats_1['rx_ok'] + ingress_stats_2['rx_ok']

    # Lossy congestion drops may be counted at ingress (RX_DRP) or egress (TX_DRP)
    # depending on the ASIC; a dropped packet is counted only once, so sum both.
    total_pkt_drop = ingress_stats_1['rx_drp'] + ingress_stats_2['rx_drp']
    if egress_duthost.facts['switch_type'] != "voq":
        egress_stats = get_interface_stats(
            egress_duthost, dut_tx_port)[egress_duthost.hostname][dut_tx_port]
        total_pkt_drop += egress_stats['tx_drp']
    drop_percentage = 100.0 * total_pkt_drop / total_rx_pkts

    expected_bg_loss_percent = get_expected_bg_loss_percent(
        egress_duthost=egress_duthost,
        test_prio_list=test_prio_list,
        test_flow_rate_percent=TEST_FLOW_AGGR_RATE_PERCENT,
        bg_prio_list=bg_prio_list,
        bg_flow_rate_percent=BG_FLOW_AGGR_RATE_PERCENT,
        asic_value=rx_port.get('asic_value'),
        port=dut_tx_port,
        macsec_enabled=ptype)

    expected_drop_percentage = get_expected_total_drop_percent(
        test_flow_rate_percent=TEST_FLOW_AGGR_RATE_PERCENT,
        bg_prio_list=bg_prio_list,
        bg_flow_rate_percent=BG_FLOW_AGGR_RATE_PERCENT,
        expected_bg_loss_percent=expected_bg_loss_percent)

    pytest_assert(
        abs(drop_percentage - expected_drop_percentage) < 1,
        'FAIL: Drop packets must be around {:.2f}% (got {:.2f}%)'.format(
            expected_drop_percentage, drop_percentage))

    logger.info('Expected per-Background-Flow loss: {:.2f}% (tolerance +/- {}%)'.format(
        expected_bg_loss_percent, BG_LOSS_TOLERANCE_PERCENT))

    """ Verify Results """
    verify_m2o_fluctuating_lossless_result(flow_stats,
                                           tx_port,
                                           rx_port,
                                           expected_bg_loss_percent,
                                           snappi_extra_params=snappi_extra_params)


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
                  no_of_bg_streams,
                  snappi_extra_params):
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

    Returns:
        N/A
    """
    __gen_data_flows(testbed_config=testbed_config,
                     port_config_list=port_config_list,
                     src_port_id_list=tx_port_id_list,
                     dst_port_id_list=rx_port_id_list,
                     flow_name_prefix=TEST_FLOW_NAME,
                     flow_prio_list=test_flow_prio_list,
                     flow_rate_percent=TEST_FLOW_AGGR_RATE_PERCENT,
                     flow_dur_sec=data_flow_dur_sec,
                     data_pkt_size=data_pkt_size,
                     prio_dscp_map=prio_dscp_map,
                     snappi_extra_params=snappi_extra_params)

    __gen_data_flows(testbed_config=testbed_config,
                     port_config_list=port_config_list,
                     src_port_id_list=tx_port_id_list,
                     dst_port_id_list=rx_port_id_list,
                     flow_name_prefix=BG_FLOW_NAME,
                     flow_prio_list=bg_flow_prio_list,
                     flow_rate_percent=BG_FLOW_AGGR_RATE_PERCENT,
                     flow_dur_sec=data_flow_dur_sec,
                     data_pkt_size=data_pkt_size,
                     prio_dscp_map=prio_dscp_map,
                     snappi_extra_params=snappi_extra_params,
                     no_of_streams=no_of_bg_streams
                     )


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
                     no_of_streams=1):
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

    Returns:
        N/A
    """
    if TEST_FLOW_NAME in flow_name_prefix:
        for index, src_port_id in enumerate(src_port_id_list):
            for dst_port_id in dst_port_id_list:
                if src_port_id == dst_port_id:
                    continue
                __gen_data_flow(testbed_config=testbed_config,
                                port_config_list=port_config_list,
                                src_port_id=src_port_id,
                                dst_port_id=dst_port_id,
                                flow_name_prefix=flow_name_prefix,
                                flow_prio=flow_prio_list,
                                flow_rate_percent=flow_rate_percent[index],
                                flow_dur_sec=flow_dur_sec,
                                data_pkt_size=data_pkt_size,
                                prio_dscp_map=prio_dscp_map,
                                snappi_extra_params=snappi_extra_params,
                                index=None,
                                no_of_streams=1
                                )
    else:
        index = 1
        for rate_percent in flow_rate_percent:
            for src_port_id in src_port_id_list:
                for dst_port_id in dst_port_id_list:
                    if src_port_id == dst_port_id:
                        continue
                    __gen_data_flow(testbed_config=testbed_config,
                                    port_config_list=port_config_list,
                                    src_port_id=src_port_id,
                                    dst_port_id=dst_port_id,
                                    flow_name_prefix=flow_name_prefix,
                                    flow_prio=flow_prio_list,
                                    flow_rate_percent=rate_percent,
                                    flow_dur_sec=flow_dur_sec,
                                    data_pkt_size=data_pkt_size,
                                    prio_dscp_map=prio_dscp_map,
                                    snappi_extra_params=snappi_extra_params,
                                    index=index,
                                    no_of_streams=no_of_streams)
                    index += 1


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
                    index,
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
    if 'Background Flow' in flow_name_prefix:
        flow = testbed_config.flows.flow(
                name='{} {} {} -> {} Rate:{}'.format(index, flow_name_prefix,
                                                     src_port_id, dst_port_id, flow_rate_percent))[-1]
    else:
        flow = testbed_config.flows.flow(
                name='{} {} -> {} Rate:{}'.format(flow_name_prefix,
                                                  src_port_id, dst_port_id, flow_rate_percent))[-1]
    if ptype:
        fp = None
        if 'Test Flow 1 -> 0' in flow.name:
            index = flow_prio[0]
            flow.tx_rx.device.tx_names = [
                testbed_config.devices[len(testbed_config.devices)-2].ethernets[0].ipv4_addresses[0].name
            ]
            flow.tx_rx.device.rx_names = [
                testbed_config.devices[index].ethernets[0].ipv4_addresses[0].name
            ]
            fp = flow_prio[0]
        elif 'Test Flow 2 -> 0' in flow.name:
            index = (2 - 1) * 7 + (flow_prio[1])
            flow.tx_rx.device.tx_names = [
                testbed_config.devices[len(testbed_config.devices)-1].ethernets[0].ipv4_addresses[0].name
            ]
            flow.tx_rx.device.rx_names = [
                testbed_config.devices[index].ethernets[0].ipv4_addresses[0].name
            ]
            fp = flow_prio[1]
        if 'Background Flow' in flow.name:
            if '1 Background Flow 1 -> 0' in flow.name:
                fp = flow_prio[0]
            elif '2 Background Flow 2 -> 0' in flow.name:
                fp = flow_prio[1]
            elif '3 Background Flow 1 -> 0' in flow.name:
                fp = flow_prio[2]
            elif '4 Background Flow 2 -> 0' in flow.name:
                fp = flow_prio[3]
            if 'Background Flow 1 -> 0' in flow.name:
                index = fp
                flow.tx_rx.device.tx_names = [
                    testbed_config.devices[len(testbed_config.devices)-2].ethernets[0].ipv4_addresses[0].name
                ]
                flow.tx_rx.device.rx_names = [
                    testbed_config.devices[index].ethernets[0].ipv4_addresses[0].name
                ]
            else:
                index = (2 - 1) * 7 + fp
                flow.tx_rx.device.tx_names = [
                    testbed_config.devices[len(testbed_config.devices)-1].ethernets[0].ipv4_addresses[0].name
                ]
                flow.tx_rx.device.rx_names = [
                    testbed_config.devices[index].ethernets[0].ipv4_addresses[0].name
                ]
        flow.tx_rx.device.mode = flow.tx_rx.device.ONE_TO_ONE
        flow.packet.ethernet().ipv4()
        ipv4 = flow.packet[-1]
        eth = flow.packet[-2]
        eth.src.value = tx_mac
        eth.dst.value = rx_mac
        eth.pfc_queue.value = fp
        snappi_extra_params.flow_name_prio_map[flow.name] = fp
        # index is the rx endpoint device slot, which IxNetwork reports as this flow's PGID.
        snappi_extra_params.flow_name_stats_identity_map[flow.name] = (
            testbed_config.ports[src_port_id].name,
            testbed_config.ports[dst_port_id].name,
            index,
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

        global UDP_PORT_START
        src_port = UDP_PORT_START
        UDP_PORT_START += no_of_streams
        udp.src_port.increment.start = src_port
        udp.src_port.increment.step = 1
        udp.src_port.increment.count = no_of_streams

        if not macsec_hw:
            ipv4.src.value = tx_port_config.ip
            ipv4.dst.value = gen_data_flow_dest_ip(rx_port_config.ip)

    if pfc_queue_group_size() == 8:
        if 'Background Flow' in flow.name:
            eth.pfc_queue.value = 1
        elif 'Test Flow 1 -> 0' in flow.name:
            eth.pfc_queue.value = flow_prio[0]
        elif 'Test Flow 2 -> 0' in flow.name:
            eth.pfc_queue.value = flow_prio[1]
    else:
        # Adding queue values based on flow_priorities for both test and background flows.
        if 'Flow 1 -> 0' in flow.name:
            eth.pfc_queue.value = pfcQueueValueDict[flow_prio[0]]
        elif 'Flow 2 -> 0' in flow.name:
            eth.pfc_queue.value = pfcQueueValueDict[flow_prio[1]]

    ipv4.priority.choice = ipv4.priority.DSCP
    if '1 Background Flow 1 -> 0' in flow.name:
        ipv4.priority.dscp.phb.values = prio_dscp_map[flow_prio[0]]
    elif '2 Background Flow 2 -> 0' in flow.name:
        ipv4.priority.dscp.phb.values = prio_dscp_map[flow_prio[1]]
    if '3 Background Flow 1 -> 0' in flow.name:
        ipv4.priority.dscp.phb.values = prio_dscp_map[flow_prio[2]]
    elif '4 Background Flow 2 -> 0' in flow.name:
        ipv4.priority.dscp.phb.values = prio_dscp_map[flow_prio[3]]
    elif 'Test Flow 1 -> 0' in flow.name:
        if ptype:
            ipv4.priority.dscp.phb.values = prio_dscp_map[flow_prio[0]]
        else:
            ipv4.priority.dscp.phb.values = [flow_prio[0]]
    elif 'Test Flow 2 -> 0' in flow.name:
        if ptype:
            ipv4.priority.dscp.phb.values = prio_dscp_map[flow_prio[1]]
        else:
            ipv4.priority.dscp.phb.values = [flow_prio[1]]
    if ptype and len(ipv4.priority.dscp.phb.values) > 1:
        ipv4.priority.dscp.phb.values = ipv4.priority.dscp.phb.values[:1]
    ipv4.priority.dscp.ecn.value = ipv4.priority.dscp.ecn.CAPABLE_TRANSPORT_1
    flow.size.fixed = data_pkt_size
    flow.rate.percentage = flow_rate_percent
    flow.duration.fixed_seconds.seconds = flow_dur_sec
    flow.metrics.enable = True
    flow.metrics.loss = True


def verify_m2o_fluctuating_lossless_result(rows,
                                           tx_port,
                                           rx_port,
                                           expected_bg_loss_percent,
                                           snappi_extra_params=None):
    """
    Verifies the required loss % from the Traffic Items Statistics

    Args:
        rows (list): Traffic Item Statistics from snappi config
        tx_port (list): Ingress Ports
        rx_port : Egress Port
        expected_bg_loss_percent (float): expected per-Background-Flow loss
            percent (derived from the egress DWRR scheduler weights)
        snappi_extra_params (SnappiTestParams): MACsec flow/priority mapping
    Returns:
        N/A
    """
    ptype = "--snappi_macsec" in sys.argv and "--snappi_macsec_hw" not in sys.argv
    if ptype:
        test_row_keys = {
            identity
            for name, identity in snappi_extra_params.flow_name_stats_identity_map.items()
            if 'Test Flow' in name
        }
        bg_row_keys = {
            identity
            for name, identity in snappi_extra_params.flow_name_stats_identity_map.items()
            if 'Background Flow' in name
        }
        pytest_assert(
            test_row_keys.isdisjoint(bg_row_keys),
            "FAIL: Test and Background Flows share a MACsec statistics identity")

        expected_row_keys = test_row_keys | bg_row_keys
        seen_row_keys = set()
        background_loss = 0
        background_flow_count = 0

        for row in rows:
            pgid = int(row['PGID'])
            row_key = (row['Tx Port'], row['Rx Port'], pgid)
            if row_key not in expected_row_keys:
                continue

            tx_frames = int(row['Tx Frames'])
            if tx_frames == 0:
                continue
            seen_row_keys.add(row_key)

            # MACsec PGIDs use blocks of 7 per Tx port; modulo recovers the original priority.
            prio = pgid % 7
            rx_frames = int(row['Rx Frames'])
            loss = 100.0 * (tx_frames - rx_frames) / tx_frames

            if row_key in test_row_keys:
                pytest_assert(
                    tx_frames == rx_frames,
                    "FAIL: Test Flow priority {} lost {} frames".format(
                        prio, tx_frames - rx_frames))
            elif row_key in bg_row_keys:
                background_flow_count += 1
                background_loss += loss

        missing_test_rows = test_row_keys - seen_row_keys
        pytest_assert(
            not missing_test_rows,
            "FAIL: No transmitting MACsec statistics rows for Test Flows {}".format(
                sorted(missing_test_rows)))

        pytest_assert(background_flow_count > 0,
                      "FAIL: No Background Flow rows found in MACsec traffic stats")
        avg_loss = background_loss / background_flow_count
        pytest_assert(abs(avg_loss - expected_bg_loss_percent) < BG_LOSS_TOLERANCE_PERCENT,
                      "Background Flows must have an avg of {:.2f}% loss (got {:.2f}%)".format(
                          expected_bg_loss_percent, avg_loss))
        return

    background_loss = 0
    background_flow_count = 0
    for row in rows:
        if 'Test Flow' in row.name:
            pytest_assert(int(row.loss) == 0, "FAIL: {} must have 0% loss".format(row.name))
        elif 'Background Flow' in row.name:
            background_flow_count += 1
            background_loss += float(row.loss)
    # Total injection = 30% lossless + 80% lossy = 110% line rate (10% oversubscription).
    # Since lossless flows are PFC-protected (0% loss), all drops fall on lossy BG flows:
    #   expected BG loss = 10% excess / 80% BG = 12.5% (theoretical upper bound)
    # In practice, PFC back-pressure is not ideal, so actual BG loss lands around 11%.
    # Use ±2% tolerance around 10% to accommodate this range.
    pytest_assert(abs(background_loss/4 - 10) < 2,
                  "Each Background Flow must have an avg loss within [8%, 12%], got {:.2f}%".format(background_loss/4))
