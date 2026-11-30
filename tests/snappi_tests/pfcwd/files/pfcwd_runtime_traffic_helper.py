import time
import sys
import random
import logging

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait                                       # noqa: F401
from tests.common.snappi_tests.snappi_helpers import get_dut_port_id          # noqa: F401
from tests.common.snappi_tests.common_helpers import start_pfcwd, stop_pfcwd, sec_to_nanosec
from tests.common.snappi_tests.port import select_ports, select_tx_port       # noqa: F401
from tests.common.snappi_tests.snappi_helpers import wait_for_arp
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.snappi_tests.variables import pfcQueueValueDict
from tests.common.snappi_tests.common_helpers import pfc_queue_group_size
from tests.common.snappi_tests.snappi_fixtures import gen_data_flow_dest_ip

from tests.common.snappi_tests.snappi_helpers import fetch_flow_metrics_for_macsec
from tests.common.snappi_tests.traffic_generation import _configure_macsec_dut_sci_macs

# Imported to support rest_py in ixnetwork
from ixnetwork_restpy.assistants.statistics.statviewassistant import StatViewAssistant


DATA_FLOW_NAME = "Data Flow"
WARM_UP_TRAFFIC_NAME = "Warm Up Traffic"
DATA_PKT_SIZE = 1024
DATA_FLOW_DURATION_SEC = 15
WARM_UP_TRAFFIC_DUR = 1
PFCWD_START_DELAY_SEC = 3 + WARM_UP_TRAFFIC_DUR
SNAPPI_POLL_DELAY_SEC = 2
TOLERANCE_THRESHOLD = 0.05
UDP_PORT_START = 5000

logger = logging.getLogger(__name__)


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


def run_pfcwd_runtime_traffic_test(api,
                                   testbed_config,
                                   port_config_list,
                                   conn_data,
                                   fanout_data,
                                   dut_port,
                                   prio_list,
                                   prio_dscp_map,
                                   snappi_extra_params=None):
    """
    Test PFC watchdog's impact on runtime traffic

    Args:
        api (obj): SNAPPI session
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        conn_data (dict): the dictionary returned by conn_graph_fact.
        fanout_data (dict): the dictionary returned by fanout_graph_fact.
        duthost (Ansible host instance): device under test
        dut_port (str): DUT port to test
        prio_list (list): priorities of data flows
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        N/A
    """
    if snappi_extra_params is None:
        snappi_extra_params = SnappiTestParams()

    # Traffic flow:
    # tx_port (TGEN) --- ingress DUT --- egress DUT --- rx_port (TGEN)

    rx_port = snappi_extra_params.rx_port
    egress_duthost = rx_port['duthost']
    rx_port_id = snappi_extra_params.rx_port_id

    tx_port = snappi_extra_params.tx_port
    ingress_duthost = tx_port['duthost']
    tx_port_id = snappi_extra_params.tx_port_id

    pytest_assert(testbed_config is not None, 'Fail to get L2/3 testbed config')
    stop_pfcwd(egress_duthost, rx_port['asic_value'])
    stop_pfcwd(ingress_duthost, tx_port['asic_value'])

    """ Warm up traffic is initially sent before any other traffic to prevent pfcwd
    fake alerts caused by idle links (non-incremented packet counters) during pfcwd detection periods """
    warm_up_traffic_dur_sec = WARM_UP_TRAFFIC_DUR
    warm_up_traffic_delay_sec = 0

    __gen_traffic(testbed_config=testbed_config,
                  port_config_list=port_config_list,
                  tx_port_id=tx_port_id,
                  rx_port_id=rx_port_id,
                  data_flow_name_list=[WARM_UP_TRAFFIC_NAME, DATA_FLOW_NAME],
                  data_flow_delay_sec_list=[
                      warm_up_traffic_delay_sec, WARM_UP_TRAFFIC_DUR],
                  data_flow_dur_sec_list=[
                      warm_up_traffic_dur_sec, DATA_FLOW_DURATION_SEC],
                  data_pkt_size=DATA_PKT_SIZE,
                  prio_list=prio_list,
                  prio_dscp_map=prio_dscp_map)

    flows = testbed_config.flows

    all_flow_names = [flow.name for flow in flows]

    flow_stats = __run_traffic(api=api,
                               config=testbed_config,
                               duthost=egress_duthost,
                               port=rx_port,
                               all_flow_names=all_flow_names,
                               pfcwd_start_delay_sec=PFCWD_START_DELAY_SEC,
                               exp_dur_sec=DATA_FLOW_DURATION_SEC,
                               snappi_extra_params=snappi_extra_params)

    speed_str = testbed_config.layer1[0].speed
    speed_gbps = int(speed_str.split('_')[1])

    if "--snappi_macsec" in sys.argv:
        # IxNetwork Flow Statistics rows carry no flow name, so every row with a transmit
        # side (warm-up and data flows alike) is checked for packet loss.
        __verify_macsec_results(rows=flow_stats)
        return

    data_flows = [flow_stat for flow_stat in flow_stats if DATA_FLOW_NAME in flow_stat.name]
    __verify_results(rows=data_flows,
                     speed_gbps=speed_gbps,
                     data_flow_dur_sec=DATA_FLOW_DURATION_SEC,
                     data_pkt_size=DATA_PKT_SIZE,
                     tolerance=TOLERANCE_THRESHOLD)


def __gen_traffic(testbed_config,
                  port_config_list,
                  tx_port_id,
                  rx_port_id,
                  data_flow_name_list,
                  data_flow_delay_sec_list,
                  data_flow_dur_sec_list,
                  data_pkt_size,
                  prio_list,
                  prio_dscp_map):
    """
    Generate configurations of flows

    Args:
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        port_id (int): ID of DUT port to test.
        data_flow_name_list (list): list of data flow names
        data_flow_delay_sec_list (list): list of data flow start delays in second
        data_flow_dur_sec_list (list): list of data flow durations in second
        data_pkt_size (int): size of data packets in byte
        prio_list (list): priorities of data flows
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).

    Returns:
        N/A
    """
    tx_port_config = next((x for x in port_config_list if x.id == tx_port_id), None)
    rx_port_config = next((x for x in port_config_list if x.id == rx_port_id), None)

    tx_mac = tx_port_config.mac
    if tx_port_config.gateway == rx_port_config.gateway and \
       tx_port_config.prefix_len == rx_port_config.prefix_len:
        """ If soruce and destination port are in the same subnet """
        rx_mac = rx_port_config.mac
    else:
        rx_mac = tx_port_config.gateway_mac

    tx_port_name = testbed_config.ports[tx_port_id].name
    rx_port_name = testbed_config.ports[rx_port_id].name
    data_flow_rate_percent = int(100 / len(prio_list))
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
                UDP_PORT_START += 1
                udp.src_port.increment.start = src_port
                udp.src_port.increment.step = 1
                udp.src_port.increment.count = 1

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


def __run_traffic(api, config, duthost, port, all_flow_names, pfcwd_start_delay_sec, exp_dur_sec,
                  snappi_extra_params):
    """
    Start traffic at time 0 and enable PFC watchdog at pfcwd_start_delay_sec

    Args:
        api (obj): SNAPPI session
        config (obj): experiment config (testbed config + flow config)
        duthost (Ansible host instance): device under test
        port: Rx port
        all_flow_names (list): list of names of all the flows
        pfcwd_start_delay_sec (int): PFC watchdog start delay in second
        exp_dur_sec (int): experiment duration in second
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
        _configure_macsec_dut_sci_macs(ixnet, [port, snappi_extra_params.tx_port])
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
        import pdb; pdb.set_trace()
        protocolsSummary = StatViewAssistant(ixnet, 'Protocols Summary')
        for row in protocolsSummary.Rows:
            if row['Sessions Not Started'] != '0' or row['Sessions Down'] != '0':
                pytest_assert(False, "Not all protocol sessions are up")
        # The egress (rx) port is passed in as `port`
        rx_dut_port = port['peer_port']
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
    import pdb; pdb.set_trace()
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

    time.sleep(pfcwd_start_delay_sec)
    start_pfcwd(duthost, port['asic_value'])
    time.sleep(exp_dur_sec - pfcwd_start_delay_sec)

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


def __verify_results(rows, speed_gbps, data_flow_dur_sec, data_pkt_size, tolerance):
    """
    Verify if we get expected experiment results

    Args:
        rows (list): per-flow statistics
        speed_gbps (int): link speed in Gbps
        data_flow_dur_sec (int): duration of data flows in second
        data_pkt_size (int): size of data packets in byte
        tolerance (float): maximum allowable deviation

    Returns:
        N/A
    """
    data_flow_rate_percent = int(100 / len(rows))

    for row in rows:
        flow_name = row.name
        tx_frames = row.frames_tx
        rx_frames = row.frames_rx
        logger.info('Flow Name : {} , Tx Frames : {}, Rx Frames : {}'.format(flow_name, tx_frames, rx_frames))

        pytest_assert(tx_frames == rx_frames, "{} packets of {} are dropped".
                      format(tx_frames - rx_frames, flow_name))

        exp_rx_pkts = data_flow_rate_percent / 100.0 * speed_gbps \
            * 1e9 * data_flow_dur_sec / 8.0 / data_pkt_size

        deviation = (rx_frames - exp_rx_pkts) / float(exp_rx_pkts)
        pytest_assert(abs(deviation) < tolerance,
                      "{} should receive {} packets (actual {})".
                      format(flow_name, exp_rx_pkts, rx_frames))


def __verify_macsec_results(rows):
    """
    Verify MACsec runtime traffic using IxNetwork Flow Statistics rows

    Args:
        rows (list): IxNetwork Flow Statistics rows (keyed by column name)

    Returns:
        N/A
    """
    checked = 0
    for row in rows:
        tx_frames = _to_number(row['Tx Frames'])
        rx_frames = _to_number(row['Rx Frames'])
        if not tx_frames:
            continue
        flow_id = '{} -> {} PGID {}'.format(row['Tx Port'], row['Rx Port'], row['PGID'])
        logger.info('Flow : {} , Tx Frames : {}, Rx Frames : {}'.format(flow_id, tx_frames, rx_frames))
        pytest_assert(tx_frames == rx_frames, "{} packets of {} are dropped".
                      format(tx_frames - (rx_frames or 0), flow_id))
        checked += 1
    pytest_assert(checked > 0, "No MACsec flow statistics with transmitted frames found")
