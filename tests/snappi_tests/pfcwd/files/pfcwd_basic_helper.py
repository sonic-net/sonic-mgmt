import time
import sys
import random
from math import ceil
import logging

from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.utilities import wait                                                           # noqa: F401
from tests.common.broadcom_data import is_broadcom_device
from tests.common.cisco_data import is_cisco_device
from tests.common.nexthop_data import is_nexthop_device
from tests.common.fixtures.conn_graph_facts import conn_graph_facts, fanout_graph_facts     # noqa: F401
from tests.common.snappi_tests.snappi_helpers import get_dut_port_id                              # noqa: F401
from tests.common.snappi_tests.common_helpers import pfc_class_enable_vector, \
    get_pfcwd_timers, disable_packet_aging, enable_packet_aging, \
    start_pfcwd, sec_to_nanosec, get_pfcwd_stats, get_pfcwd_poll_interval    # noqa: F401
from tests.common.helpers.pfcwd_helper import update_pfc_poll_interval
from tests.common.config_reload import pfcwd_feature_enabled
from tests.common.snappi_tests.port import select_ports, select_tx_port                           # noqa: F401
from tests.common.snappi_tests.snappi_helpers import wait_for_arp                                 # noqa: F401
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.snappi_tests.variables import pfcQueueValueDict
from tests.common.snappi_tests.common_helpers import pfc_queue_group_size
from tests.snappi_tests.files.helper import get_number_of_streams
from tests.common.snappi_tests.snappi_fixtures import gen_data_flow_dest_ip
from tests.common.snappi_tests.snappi_helpers import fetch_flow_metrics_for_macsec
from tests.common.snappi_tests.traffic_generation import _configure_macsec_dut_sci_macs

# Imported to support rest_py in ixnetwork
from ixnetwork_restpy.assistants.statistics.statviewassistant import StatViewAssistant

logger = logging.getLogger(__name__)

PAUSE_FLOW_NAME = "Pause Storm"
DATA_FLOW1_NAME = "Data Flow 1"
DATA_FLOW2_NAME = "Data Flow 2"
WARM_UP_TRAFFIC_NAME = "Warm Up Traffic"
WARM_UP_TRAFFIC_DUR = 1
DATA_PKT_SIZE = 1024
SNAPPI_POLL_DELAY_SEC = 2
DEVIATION = 0.3
# Slack kept between the modelled worst-case Data Flow 1 loss and its lower bound.
LOSS_MARGIN = 0.05
UDP_PORT_START = 5000
MACSEC_PRIO_COUNT = 7
# Keep poll well below detection_time so a sub-detection pause can't trip pfcwd in one poll.
PFCWD_POLL_INTERVAL_MS = 100


def run_pfcwd_basic_test(api,
                         testbed_config,
                         port_config_list,
                         conn_data,
                         fanout_data,
                         dut_port,
                         prio_list,
                         prio_dscp_map,
                         trigger_pfcwd,
                         snappi_extra_params=None):
    """
    Run a basic PFC watchdog test

    Args:
        api (obj): SNAPPI session
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        conn_data (dict): the dictionary returned by conn_graph_fact.
        fanout_data (dict): the dictionary returned by fanout_graph_fact.
        duthost (Ansible host instance): device under test
        dut_port (str): DUT port to test
        prio_list (list): priorities of data flows and pause storm
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        trigger_pfcwd (bool): if PFC watchdog is expected to be triggered
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        N/A
    """
    if snappi_extra_params is None:
        snappi_extra_params = SnappiTestParams()

    # Traffic flow:
    # tx_port (TGEN) --- ingress DUT --- egress DUT --- rx_port (TGEN)

    rx_port = snappi_extra_params.multi_dut_params.multi_dut_ports[0]
    egress_duthost = rx_port['duthost']

    tx_port = snappi_extra_params.multi_dut_params.multi_dut_ports[1]
    ingress_duthost = tx_port["duthost"]
    pytest_assert(testbed_config is not None, 'Fail to get L2/3 testbed config')

    # Skip early, before touching the DUT, if pfcwd is neither running nor startable.
    cfg = egress_duthost.get_running_config_facts()
    pytest_require(bool(cfg.get('PFC_WD')) or pfcwd_feature_enabled(egress_duthost),
                   "PFC watchdog cannot be started on {}; skipping".format(egress_duthost.hostname))

    orig_poll_interval_ms = {}
    try:
        for duthost, asic_value in ((egress_duthost, rx_port['asic_value']),
                                    (ingress_duthost, tx_port['asic_value'])):
            # Disable packet aging only on Nexthop (VOQ/DNX) DUTs; others keep it enabled.
            packet_aging = disable_packet_aging if is_nexthop_device(duthost) else enable_packet_aging
            packet_aging(duthost, asic_value)
            start_pfcwd(duthost, asic_value)
            if is_nexthop_device(duthost) and duthost not in orig_poll_interval_ms:
                # `pfcwd interval` is host-global: once per DUT, else a repeat DUT re-reads our own override.
                orig_poll_interval_ms[duthost] = get_pfcwd_poll_interval(duthost, asic_value)
                update_pfc_poll_interval(duthost, PFCWD_POLL_INTERVAL_MS)

        # Must run after the setup loop above so the timers reflect what the DUT runs with.
        timers = get_pfcwd_timers(egress_duthost, dut_port, rx_port['asic_value'])
        poll_interval_sec = timers['poll_interval']
        detect_time_sec = timers['detection_time']
        restore_time_sec = timers['restoration_time']

        ini_stats = {}
        for prio in prio_list:
            ini_stats.update(get_stats(egress_duthost, rx_port['peer_port'], prio))

        # Set appropriate pfcwd loss deviation - these values are based on empirical testing
        if is_cisco_device(egress_duthost) or is_cisco_device(ingress_duthost):
            DEVIATION = 0.5
        elif is_broadcom_device(egress_duthost) or is_broadcom_device(ingress_duthost):
            DEVIATION = 0.35
        else:
            DEVIATION = 0.3

        """ Warm up traffic is initially sent before any other traffic to prevent pfcwd
        fake alerts caused by idle links (non-incremented packet counters) during pfcwd detection periods """
        warm_up_traffic_dur_sec = WARM_UP_TRAFFIC_DUR
        warm_up_traffic_delay_sec = 0

        if trigger_pfcwd:
            # The first poll after storm onset sees ON2OFF move and does not qualify; the
            # detect plugin then needs at least two qualifying polls (sonic-swss#4881).
            detect_polls = max(2, ceil(round(detect_time_sec / poll_interval_sec, 6)))
            worst_detect_sec = (detect_polls + 1) * poll_interval_sec
            # Data Flow 1 is forwarded until detection, so size the storm to keep that
            # undetected head within DEVIATION (less a margin) of Data Flow 1's duration.
            undetected_sec = worst_detect_sec - restore_time_sec / 2
            pfc_storm_dur_sec = max(ceil(detect_time_sec + poll_interval_sec + 0.1),
                                    ceil(round(undetected_sec / (DEVIATION - LOSS_MARGIN), 6)))

            flow1_delay_sec = restore_time_sec / 2 + WARM_UP_TRAFFIC_DUR
            flow1_dur_sec = pfc_storm_dur_sec

            """ Start data traffic 2 after PFC is restored """
            flow2_delay_sec = pfc_storm_dur_sec + restore_time_sec + \
                poll_interval_sec + WARM_UP_TRAFFIC_DUR
            flow2_dur_sec = 1

            flow1_max_loss_rate = 1
            flow1_min_loss_rate = 1 - DEVIATION

        else:
            pfc_storm_dur_sec = detect_time_sec * 0.5
            flow1_delay_sec = pfc_storm_dur_sec * 0.1 + WARM_UP_TRAFFIC_DUR
            flow1_dur_sec = ceil(pfc_storm_dur_sec)

            """ Start data traffic 2 after the completion of data traffic 1 """
            flow2_delay_sec = flow1_delay_sec + flow1_dur_sec + WARM_UP_TRAFFIC_DUR + 0.1
            flow2_dur_sec = 1

            flow1_max_loss_rate = 0
            flow1_min_loss_rate = 0

        exp_dur_sec = flow2_delay_sec + flow2_dur_sec + 1
        cisco_platform = "Cisco" in egress_duthost.facts['hwsku']
        number_of_streams = get_number_of_streams(egress_duthost, tx_port, rx_port)

        """ Generate traffic config """
        __gen_traffic(testbed_config=testbed_config,
                      port_config_list=port_config_list,
                      port_id=0,
                      pause_flow_name=PAUSE_FLOW_NAME,
                      pause_flow_dur_sec=pfc_storm_dur_sec,
                      data_flow_name_list=[WARM_UP_TRAFFIC_NAME,
                                           DATA_FLOW1_NAME, DATA_FLOW2_NAME],
                      data_flow_delay_sec_list=[
                          warm_up_traffic_delay_sec, flow1_delay_sec, flow2_delay_sec],
                      data_flow_dur_sec_list=[
                          warm_up_traffic_dur_sec, flow1_dur_sec, flow2_dur_sec],
                      data_pkt_size=DATA_PKT_SIZE,
                      prio_list=prio_list,
                      prio_dscp_map=prio_dscp_map,
                      traffic_rate=49.99 if cisco_platform else 100.0,
                      number_of_streams=number_of_streams)

        flows = testbed_config.flows

        all_flow_names = [flow.name for flow in flows]

        flow_stats = __run_traffic(api=api,
                                   config=testbed_config,
                                   all_flow_names=all_flow_names,
                                   exp_dur_sec=exp_dur_sec,
                                   duthost=egress_duthost,
                                   snappi_extra_params=snappi_extra_params)

        fin_stats = {}
        for prio in prio_list:
            fin_stats.update(get_stats(egress_duthost, rx_port['peer_port'], prio))

        loss_packets = 0
        for k in fin_stats.keys():
            logger.info('Parameter:{}, Initial Value:{}, Final Value:{}'.format(k, ini_stats[k], fin_stats[k]))
            if 'DROP' in k:
                loss_packets += (int(fin_stats[k]) - int(ini_stats[k]))

        logger.info('Total PFCWD drop packets before and after the test:{}'.format(loss_packets))

        if "--snappi_macsec" in sys.argv:
            __verify_macsec_results(rows=flow_stats,
                                    num_data_flows=2,
                                    data_flow_min_loss_rate_list=[flow1_min_loss_rate, 0],
                                    data_flow_max_loss_rate_list=[flow1_max_loss_rate, 0],
                                    loss_packets=loss_packets)
            return

        __verify_results(rows=flow_stats,
                         data_flow_name_list=[DATA_FLOW1_NAME, DATA_FLOW2_NAME],
                         data_flow_min_loss_rate_list=[flow1_min_loss_rate, 0],
                         data_flow_max_loss_rate_list=[flow1_max_loss_rate, 0],
                         loss_packets=loss_packets)
    finally:
        # Restore the pre-test poll interval overridden above (runtime-only config).
        # get_pfcwd_poll_interval may return None, in which case there is nothing to restore.
        for duthost, orig in orig_poll_interval_ms.items():
            if orig:
                update_pfc_poll_interval(duthost, orig)


def get_stats(duthost, port, prio):
    """
    Returns the PFCWD stats for Tx Ok, Tx drop, Storm detected and restored.

    Args:
        duthost (obj): DUT
        port (string): Port on the DUT
        prio (int):    Priority

    Returns:
        Dictionary with prio_'parameter' as key and associated value.

    """
    my_dict = {}
    new_dict = {}
    init_pfcwd = get_pfcwd_stats(duthost, port, prio)
    key_list = ['TX_OK/DROP', 'STORM_DETECTED/RESTORED']
    for keys in key_list:
        my_dict[keys] = init_pfcwd[keys]
    new_dict = {str(prio)+'_'+k: v for key, value in my_dict.items() for k, v in zip(key.split('/'), value.split('/'))}

    return new_dict


def __gen_traffic(testbed_config,
                  port_config_list,
                  port_id,
                  pause_flow_name,
                  pause_flow_dur_sec,
                  data_flow_name_list,
                  data_flow_delay_sec_list,
                  data_flow_dur_sec_list,
                  data_pkt_size,
                  prio_list,
                  prio_dscp_map,
                  traffic_rate,
                  number_of_streams):
    """
    Generate configurations of flows, including data flows and pause storm.

    Args:
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        port_id (int): ID of DUT port to test.
        pause_flow_name (str): name of pause storm
        pause_flow_dur_sec (float): duration of pause storm in second
        data_flow_name_list (list): list of data flow names
        data_flow_delay_sec_list (list): list of data flow start delays in second
        data_flow_dur_sec_list (list): list of data flow durations in second
        data_pkt_size (int): size of data packets in byte
        prio_list (list): priorities of data flows and pause storm
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        traffic_rate: Total rate of traffic for all streams together.
        number_of_streams: The number of UDP streams needed.

    Returns:
        N/A
    """

    rx_port_id = port_id
    tx_port_id_list, rx_port_id_list = select_ports(port_config_list=port_config_list,
                                                    pattern="many to one",
                                                    rx_port_id=rx_port_id)
    pytest_assert(len(tx_port_id_list) > 0, "Cannot find any TX ports")
    tx_port_id = select_tx_port(tx_port_id_list=tx_port_id_list,
                                rx_port_id=rx_port_id)
    pytest_assert(tx_port_id is not None, "Cannot find a suitable TX port")

    tx_port_config = next(
        (x for x in port_config_list if x.id == tx_port_id), None)
    rx_port_config = next(
        (x for x in port_config_list if x.id == rx_port_id), None)

    tx_mac = tx_port_config.mac
    if tx_port_config.gateway == rx_port_config.gateway and \
       tx_port_config.prefix_len == rx_port_config.prefix_len:
        """ If soruce and destination port are in the same subnet """
        rx_mac = rx_port_config.mac
    else:
        rx_mac = tx_port_config.gateway_mac

    """ PFC storm """
    # PFC pause frames are link-local (01:80:C2:00:00:01) and are never MACsec-protected,
    # so the pause flow stays port based for both MACsec and non-MACsec runs.
    pause_flow = testbed_config.flows.flow(name=pause_flow_name)[-1]
    pause_flow.tx_rx.port.tx_name = testbed_config.ports[rx_port_id].name
    pause_flow.tx_rx.port.rx_name = testbed_config.ports[tx_port_id].name

    pause_pkt = pause_flow.packet.pfcpause()[-1]

    pause_time = []
    for x in range(8):
        if x in prio_list:
            pause_time.append(int('ffff', 16))
        else:
            pause_time.append(int('0000', 16))

    vector = pfc_class_enable_vector(prio_list)

    pause_pkt.src.value = '00:00:fa:ce:fa:ce'
    pause_pkt.dst.value = '01:80:C2:00:00:01'
    pause_pkt.class_enable_vector.value = vector
    pause_pkt.pause_class_0.value = pause_time[0]
    pause_pkt.pause_class_1.value = pause_time[1]
    pause_pkt.pause_class_2.value = pause_time[2]
    pause_pkt.pause_class_3.value = pause_time[3]
    pause_pkt.pause_class_4.value = pause_time[4]
    pause_pkt.pause_class_5.value = pause_time[5]
    pause_pkt.pause_class_6.value = pause_time[6]
    pause_pkt.pause_class_7.value = pause_time[7]

    speed_str = testbed_config.layer1[0].speed
    speed_gbps = int(speed_str.split('_')[1])
    pause_dur = 65535 * 64 * 8.0 / (speed_gbps * 1e9)
    pps = int(2 / pause_dur)
    pause_pkt_cnt = pps * pause_flow_dur_sec

    pause_flow.rate.pps = pps
    pause_flow.size.fixed = 64
    pause_flow.duration.fixed_packets.packets = int(pause_pkt_cnt)
    pause_flow.duration.fixed_packets.delay.nanoseconds = int(
        sec_to_nanosec(WARM_UP_TRAFFIC_DUR))

    pause_flow.metrics.enable = True
    pause_flow.metrics.loss = True

    tx_port_name = testbed_config.ports[tx_port_id].name
    rx_port_name = testbed_config.ports[rx_port_id].name
    data_flow_rate_percent = int(traffic_rate / len(prio_list))

    """ For each data flow """
    for i in range(len(data_flow_name_list)):

        """ For each priority """
        for prio in prio_list:
            data_flow = testbed_config.flows.flow(
                name='{} Prio {}'.format(data_flow_name_list[i], prio))[-1]
            ptype = "--snappi_macsec" in sys.argv
            if ptype:
                # MACsec: flows are device (IPv4 endpoint) based rather than port based
                data_flow.tx_rx.device.tx_names = [
                    testbed_config.devices[len(testbed_config.devices) - 1].ethernets[0].ipv4_addresses[0].name
                ]
                data_flow.tx_rx.device.rx_names = [
                    testbed_config.devices[prio].ethernets[0].ipv4_addresses[0].name
                ]
                data_flow.tx_rx.device.mode = data_flow.tx_rx.device.ONE_TO_ONE
                data_flow.packet.ethernet().ipv4()
                ipv4 = data_flow.packet[-1]
                eth = data_flow.packet[-2]
                if pfc_queue_group_size() == 8:
                    eth.pfc_queue.value = prio
                else:
                    eth.pfc_queue.value = pfcQueueValueDict[prio]
                ipv4.priority.choice = ipv4.priority.DSCP
                ipv4.priority.dscp.phb.values = [random.choice(prio_dscp_map[prio])]
                ipv4.priority.dscp.ecn.value = (
                    ipv4.priority.dscp.ecn.CAPABLE_TRANSPORT_1)
            else:
                data_flow.tx_rx.port.tx_name = tx_port_name
                data_flow.tx_rx.port.rx_name = rx_port_name

                eth, ipv4, udp = data_flow.packet.ethernet().ipv4().udp()

                eth.src.value = tx_mac
                eth.dst.value = rx_mac
                if pfc_queue_group_size() == 8:
                    eth.pfc_queue.value = prio
                else:
                    eth.pfc_queue.value = pfcQueueValueDict[prio]

                global UDP_PORT_START
                src_port = UDP_PORT_START
                UDP_PORT_START += number_of_streams
                udp.src_port.increment.start = src_port
                udp.src_port.increment.step = 1
                udp.src_port.increment.count = number_of_streams

                ipv4.src.value = tx_port_config.ip
                ipv4.dst.value = gen_data_flow_dest_ip(rx_port_config.ip)
                ipv4.priority.choice = ipv4.priority.DSCP
                ipv4.priority.dscp.phb.values = prio_dscp_map[prio]
                ipv4.priority.dscp.ecn.value = (
                    ipv4.priority.dscp.ecn.CAPABLE_TRANSPORT_1)

            data_flow.size.fixed = data_pkt_size
            data_flow.rate.percentage = data_flow_rate_percent
            data_flow.duration.fixed_seconds.seconds = (
                data_flow_dur_sec_list[i])
            data_flow.duration.fixed_seconds.delay.nanoseconds = int(
                sec_to_nanosec(data_flow_delay_sec_list[i]))

            data_flow.metrics.enable = True
            data_flow.metrics.loss = True


def _to_number(value):
    """int value of a statistics cell, or None when the cell is blank."""
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _fetch_macsec_flow_rows(api):
    """IxNetwork 'Flow Statistics' rows (MACsec mode). Rows are keyed by column name,
    e.g. 'Tx Port', 'Rx Port', 'PGID', 'Tx Frames', 'Rx Frames', 'Tx Frame Rate'."""
    flow_stat_view = api._ixnetwork.Statistics.View.find(Caption='Flow Statistics')
    if flow_stat_view:
        flow_stat_view.Page.PageSize = 1000
    return list(fetch_flow_metrics_for_macsec(api).Rows)


def _macsec_flows_stopped(rows):
    """True once every flow row that has a transmit side reports a zero Tx Frame Rate."""
    rates = [_to_number(r['Tx Frame Rate']) for r in rows]
    rates = [r for r in rates if r is not None]
    return len(rates) > 0 and all(r == 0 for r in rates)


def __run_traffic(api, config, all_flow_names, exp_dur_sec, duthost, snappi_extra_params):
    """
    Run traffic and dump per-flow statistics

    Args:
        api (obj): SNAPPI session
        config (obj): experiment config (testbed config + flow config)
        all_flow_names (list): list of names of all the flows
        exp_dur_sec (float): experiment duration in second
        duthost (obj): egress DUT host, used to program static ARP in MACsec mode
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        per-flow statistics (list)
    """
    api.set_config(config)
    ptype = "--snappi_macsec" in sys.argv
    ixnet = None
    if ptype:
        ixnet = api._ixnetwork
        for topology in ixnet.Topology.find():
            for device_group in topology.DeviceGroup.find():
                for ethernet in device_group.Ethernet.find():
                    for mka in ethernet.Mka.find():
                        mka.DelayProtect.Single(False)
                    for static_macsec in ethernet.StaticMacsec.find():
                        static_macsec.SendGratArp = False
        _configure_macsec_dut_sci_macs(ixnet, snappi_extra_params.multi_dut_params.multi_dut_ports)
        for ti in ixnet.Traffic.TrafficItem.find():
            ti.EnableMacsecEgressOnlyAutoConfig = False
            ti.Tracking.find()[0].TrackBy = []
        ixnet.Traffic.EgressOnlyTracking.find().SignatureLengthType = 'twelveByte'
        mac_str = config.devices[0].ethernets[0].mac
        mac_bytes = mac_str.split(':')[-3:]
        final_bytes = ['00'] + mac_bytes + ['00'] * 6 + ['08', '00']
        for index, et in enumerate(ixnet.Traffic.EgressOnlyTracking.find()):
            et.SignatureValue = ' '.join(final_bytes)
            et.SignatureOffset = 2
            et.SignatureMask = 'FF 00 00 00 FF FF FF FF FF FF 00 00'
            if index == 0:
                et.Egress = [
                    {'arg1': 0, 'arg2': 'FF 00 FF FF'},
                    {'arg1': 52, 'arg2': 'FF FF FF FF'},
                    {'arg1': 52, 'arg2': 'FF FF FF FF'}
                ]
            else:
                et.Egress = [
                    {'arg1': 0, 'arg2': 'FF 03 FF FF'},
                    {'arg1': 52, 'arg2': 'FF FF FF FF'},
                    {'arg1': 52, 'arg2': 'FF FF FF FF'}
                ]

        logger.info("Starting all protocols ...")
        cs = api.control_state()
        cs.protocol.all.state = cs.protocol.all.START
        api.set_control_state(cs)
        wait(30, "For Protocols To start")

        protocolsSummary = StatViewAssistant(ixnet, 'Protocols Summary')
        for row in protocolsSummary.Rows:
            if row['Sessions Not Started'] != '0' or row['Sessions Down'] != '0':
                pytest_assert(False, "Not all protocol sessions are up")
        # The egress (rx) port is multi_dut_ports[0], as in run_pfcwd_basic_test
        rx_dut_port = snappi_extra_params.multi_dut_params.multi_dut_ports[0]['peer_port']
        # The last device is the TX endpoint (see __gen_traffic); the rest are the RX
        # devices that need static ARP entries.
        for device in config.devices[:-1]:
            eth_stack = device.ethernets[0]
            mac_address = eth_stack.mac
            ip_address = eth_stack.ipv4_addresses[0].address
            if duthost.facts["num_asic"] > 1:
                asic_value = duthost.get_port_asic_instance(rx_dut_port).namespace
                cmd = ("sudo ip netns exec {} arp -i {} -s {} {}".
                       format(asic_value, rx_dut_port, ip_address, mac_address))
            else:
                cmd = "sudo arp -i {} -s {} {}".format(rx_dut_port, ip_address, mac_address)
            logger.info(cmd)
            duthost.command(cmd)
    else:
        logger.info('Wait for Arp to Resolve ...')
        wait_for_arp(api, max_attempts=30, poll_interval_sec=2)

    logger.info('Starting transmit on all flows ...')
    if ptype:
        for trafficItem in ixnet.Traffic.TrafficItem.find():
            trafficItem.Generate()
        ixnet.Traffic.Apply()
        ixnet.Traffic.StartStatelessTrafficBlocking()
    else:
        cs = api.control_state()
        cs.traffic.flow_transmit.state = cs.traffic.flow_transmit.START
        api.set_control_state(cs)

    time.sleep(exp_dur_sec)

    attempts = 0
    max_attempts = 20
    while attempts < max_attempts:
        if ptype:
            """ MACsec: flows are tracked through IxNetwork Flow Statistics """
            flows_stopped = _macsec_flows_stopped(_fetch_macsec_flow_rows(api))
        else:
            request = api.metrics_request()
            request.flow.flow_names = all_flow_names
            rows = api.get_metrics(request).flow_metrics

            """ If all the flows have stopped """
            transmit_states = [row.transmit for row in rows]
            flows_stopped = len(rows) == len(all_flow_names) and\
                list(set(transmit_states)) == ['stopped']
        if flows_stopped:
            time.sleep(SNAPPI_POLL_DELAY_SEC)
            break
        else:
            time.sleep(1)
            attempts += 1

    pytest_assert(attempts < max_attempts,
                  "Flows do not stop in {} seconds".format(max_attempts))

    """ Dump per-flow statistics """
    if ptype:
        rows = _fetch_macsec_flow_rows(api)
    else:
        request = api.metrics_request()
        request.flow.flow_names = all_flow_names
        rows = api.get_metrics(request).flow_metrics

    logger.info('Stop transmit on all flows ...')
    cs = api.control_state()
    cs.traffic.flow_transmit.state = cs.traffic.flow_transmit.STOP
    api.set_control_state(cs)

    return rows


def __verify_results(rows,
                     data_flow_name_list,
                     data_flow_min_loss_rate_list,
                     data_flow_max_loss_rate_list,
                     loss_packets):
    """
    Verify if we get expected experiment results

    Args:
        rows (list): per-flow statistics
        data_flow_name_list (list): list of data flow names
        data_flow_min_loss_rate_list (list): list of data flow min loss rates
        data_flow_max_loss_rate_list (list): list of data flow max loss rates

    Returns:
        N/A
    """
    num_data_flows = len(data_flow_name_list)
    data_flow_tx_frames_list = num_data_flows * [0]
    data_flow_rx_frames_list = num_data_flows * [0]

    for row in rows:
        flow_name = row.name
        tx_frames = row.frames_tx
        rx_frames = row.frames_rx

        for i in range(num_data_flows):
            if data_flow_name_list[i] in flow_name:
                data_flow_tx_frames_list[i] += tx_frames
                data_flow_rx_frames_list[i] += rx_frames

    tgen_loss_packets = 0
    for i in range(num_data_flows):
        tgen_loss_packets += data_flow_tx_frames_list[i] - data_flow_rx_frames_list[i]
        loss_rate = 1 - \
            float(data_flow_rx_frames_list[i]) / data_flow_tx_frames_list[i]
        min_loss_rate = data_flow_min_loss_rate_list[i]
        max_loss_rate = data_flow_max_loss_rate_list[i]

        pytest_assert(loss_rate <= max_loss_rate and loss_rate >= min_loss_rate,
                      'Loss rate of {} ({}) should be in [{}, {}]'.format(
                          data_flow_name_list[i], loss_rate, min_loss_rate, max_loss_rate))

    logger.info('TGEN Loss packets:{}'.format(tgen_loss_packets))


def __verify_macsec_results(rows,
                            num_data_flows,
                            data_flow_min_loss_rate_list,
                            data_flow_max_loss_rate_list,
                            loss_packets):
    """
    Verify results using IxNetwork Flow Statistics rows (MACsec mode).

    These rows carry no flow name. Data flows are created as separate traffic items in the
    order: warm-up, data flow 1, data flow 2, each with one row per priority, so a row's
    flow is taken from PGID // MACSEC_PRIO_COUNT (its priority is PGID % MACSEC_PRIO_COUNT).
    The pause storm row (no PGID of a data flow group) is ignored here.

    Args:
        rows (list): IxNetwork Flow Statistics rows (keyed by column name)
        num_data_flows (int): number of data flows after the warm-up flow
        data_flow_min_loss_rate_list (list): list of data flow min loss rates
        data_flow_max_loss_rate_list (list): list of data flow max loss rates
        loss_packets (int): PFCWD drop packets reported by the DUT

    Returns:
        N/A
    """
    groups = {}
    for row in rows:
        tx_frames = _to_number(row['Tx Frames'])
        rx_frames = _to_number(row['Rx Frames']) or 0
        if not tx_frames:
            continue
        pgid = int(row['PGID'])
        logger.info('Flow : {} -> {} PGID {} , Tx Frames : {}, Rx Frames : {}'.format(
            row['Tx Port'], row['Rx Port'], pgid, tx_frames, rx_frames))
        group = groups.setdefault(pgid // MACSEC_PRIO_COUNT, [0, 0])
        group[0] += tx_frames
        group[1] += rx_frames

    # Group 0 is the warm-up traffic; groups 1.. are the data flows
    ordered = [groups[k] for k in sorted(groups)]
    pytest_assert(len(ordered) >= num_data_flows + 1,
                  "Expected {} flow groups (warm-up + {} data flows) in the MACsec flow statistics, got {}".
                  format(num_data_flows + 1, num_data_flows, len(ordered)))
    data_groups = ordered[-num_data_flows:]

    tgen_loss_packets = 0
    for i, (tx_frames, rx_frames) in enumerate(data_groups):
        tgen_loss_packets += tx_frames - rx_frames
        loss_rate = 1 - float(rx_frames) / tx_frames
        min_loss_rate = data_flow_min_loss_rate_list[i]
        max_loss_rate = data_flow_max_loss_rate_list[i]

        pytest_assert(loss_rate <= max_loss_rate and loss_rate >= min_loss_rate,
                      'Loss rate of data flow {} ({}) should be in [{}, {}]'.format(
                          i + 1, loss_rate, min_loss_rate, max_loss_rate))

    logger.info('TGEN Loss packets:{}, DUT PFCWD drop packets:{}'.format(tgen_loss_packets, loss_packets))
