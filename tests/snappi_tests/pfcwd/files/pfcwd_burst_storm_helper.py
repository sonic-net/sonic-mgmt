import time
import sys
from math import ceil
import logging
import random
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait                                           # noqa: F401
from tests.common.snappi_tests.snappi_helpers import get_dut_port_id              # noqa: F401
from tests.common.snappi_tests.common_helpers import pfc_class_enable_vector, \
    get_pfcwd_timers, enable_packet_aging, start_pfcwd, sec_to_nanosec           # noqa: F401
from tests.common.snappi_tests.port import select_ports, select_tx_port           # noqa: F401
from tests.common.snappi_tests.snappi_helpers import wait_for_arp
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.snappi_tests.variables import pfcQueueValueDict
from tests.common.snappi_tests.common_helpers import pfc_queue_group_size
from tests.common.snappi_tests.snappi_fixtures import gen_data_flow_dest_ip
from tests.common.snappi_tests.snappi_helpers import fetch_flow_metrics_for_macsec
from tests.common.snappi_tests.traffic_generation import _configure_macsec_dut_sci_macs

# Imported to support rest_py in ixnetwork
from ixnetwork_restpy.assistants.statistics.statviewassistant import StatViewAssistant

logger = logging.getLogger(__name__)

PAUSE_FLOW_PREFIX = "Pause Storm"
WARM_UP_TRAFFIC_NAME = "Warm Up Traffic"
DATA_FLOW_PREFIX = "Data Flow"
WARM_UP_TRAFFIC_DUR = 1
BURST_EVENTS = 15
DATA_PKT_SIZE = 1024
SNAPPI_POLL_DELAY_SEC = 2


def run_pfcwd_burst_storm_test(api,
                               testbed_config,
                               port_config_list,
                               conn_data,
                               fanout_data,
                               dut_port,
                               prio_list,
                               prio_dscp_map,
                               snappi_extra_params=None):
    """
    Test PFC watchdog under bursty PFC storms

    Args:
        api (obj): SNAPPI session
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        conn_data (dict): the dictionary returned by conn_graph_fact.
        fanout_data (dict): the dictionary returned by fanout_graph_fact.
        duthost (Ansible host instance): device under test
        dut_port (str): DUT port to test
        prio_list (list): priorities to generate PFC storms and data traffic
        prio_dscp_map (dict): Priority vs. DSCP map (key = priority).
        snappi_extra_params (SnappiTestParams obj): additional parameters for Snappi traffic

    Returns:
        N/A
    """
    if snappi_extra_params is None:
        snappi_extra_params = SnappiTestParams()

    # Traffic flow:
    # tx_port (TGEN) --- ingress DUT --- egress DUT --- rx_port (TGEN)

    rx_port = snappi_extra_params.multi_dut_params.multi_dut_ports[0]
    rx_port_id = rx_port["port_id"]
    egress_duthost = rx_port['duthost']

    tx_port = snappi_extra_params.multi_dut_params.multi_dut_ports[1]
    tx_port_id = tx_port["port_id"]
    ingress_duthost = tx_port['duthost']

    pytest_assert(testbed_config is not None, 'Fail to get L2/3 testbed config')

    start_pfcwd(egress_duthost, rx_port['asic_value'])
    enable_packet_aging(egress_duthost)
    start_pfcwd(ingress_duthost, tx_port['asic_value'])
    enable_packet_aging(ingress_duthost)

    timers = get_pfcwd_timers(egress_duthost, rx_port['peer_port'], rx_port['asic_value'])
    poll_interval_sec = timers['poll_interval']
    detect_time_sec = timers['detection_time']
    restore_time_sec = timers['restoration_time']
    burst_cycle_sec = poll_interval_sec + detect_time_sec + restore_time_sec + 0.1
    data_flow_dur_sec = ceil(burst_cycle_sec * BURST_EVENTS)
    pause_flow_dur_sec = poll_interval_sec * 0.5
    pause_flow_gap_sec = burst_cycle_sec - pause_flow_dur_sec

    """ Warm up traffic is initially sent before any other traffic to prevent pfcwd
    fake alerts caused by idle links (non-incremented packet counters) during pfcwd detection periods """
    warm_up_traffic_dur_sec = WARM_UP_TRAFFIC_DUR
    warm_up_traffic_delay_sec = 0

    __gen_traffic(testbed_config=testbed_config,
                  port_config_list=port_config_list,
                  tx_port_id=tx_port_id,
                  rx_port_id=rx_port_id,
                  pause_flow_prefix=PAUSE_FLOW_PREFIX,
                  pause_flow_dur_sec=pause_flow_dur_sec,
                  pause_flow_count=BURST_EVENTS,
                  pause_flow_gap_sec=pause_flow_gap_sec,
                  data_flow_prefix_list=[
                      WARM_UP_TRAFFIC_NAME, DATA_FLOW_PREFIX],
                  data_flow_delay_sec_list=[
                      warm_up_traffic_delay_sec, WARM_UP_TRAFFIC_DUR],
                  data_flow_dur_sec_list=[
                      warm_up_traffic_dur_sec, data_flow_dur_sec],
                  data_pkt_size=DATA_PKT_SIZE,
                  prio_list=prio_list,
                  prio_dscp_map=prio_dscp_map)

    flows = testbed_config.flows

    all_flow_names = [flow.name for flow in flows]
    exp_dur_sec = BURST_EVENTS * poll_interval_sec + 1

    flow_stats = __run_traffic(api=api,
                               config=testbed_config,
                               all_flow_names=all_flow_names,
                               exp_dur_sec=exp_dur_sec,
                               duthost=egress_duthost,
                               snappi_extra_params=snappi_extra_params)

    if "--snappi_macsec" in sys.argv:
        __verify_macsec_results(rows=flow_stats,
                                pause_port_name=testbed_config.ports[rx_port_id].name,
                                duthosts=[egress_duthost, ingress_duthost])
        return

    __verify_results(rows=flow_stats,
                     data_flow_prefix=DATA_FLOW_PREFIX,
                     pause_flow_prefix=PAUSE_FLOW_PREFIX,
                     duthosts=[egress_duthost, ingress_duthost])


def __gen_traffic(testbed_config,
                  port_config_list,
                  tx_port_id,
                  rx_port_id,
                  pause_flow_prefix,
                  pause_flow_count,
                  pause_flow_dur_sec,
                  pause_flow_gap_sec,
                  data_flow_prefix_list,
                  data_flow_delay_sec_list,
                  data_flow_dur_sec_list,
                  data_pkt_size,
                  prio_list,
                  prio_dscp_map):
    """
    Generate flow configurations

    Args:
        testbed_config (obj): testbed L1/L2/L3 configuration
        port_config_list (list): list of port configuration
        tx_port_id: ID of tx port
        rx_port_id: ID of rx port
        pause_flow_prefix (str): prefix of names of PFC pause storms
        pause_flow_count (int): number of PFC pause storms
        pause_flow_dur_sec (float): duration of each PFC pause storm
        pause_flow_gap_sec (float): gap between PFC pause storms
        data_flow_prefix_list (list): list of prefixes of names of data flows
        data_flow_delay_sec_list (list): list of data flow start delays in second
        data_flow_dur_sec_list (list): list of durations of all the data flows
        data_pkt_size (int): data packet size in bytes
        prio_list (list): priorities to generate PFC storms and data traffic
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

    """ Generate long-lived data flows, one for each priority """
    data_flow_rate_percent = int(100 / len(prio_list))
    tx_port_name = testbed_config.ports[tx_port_id].name
    rx_port_name = testbed_config.ports[rx_port_id].name

    """ For each data flow """
    for i in range(len(data_flow_prefix_list)):

        """ For each priority """
        for prio in prio_list:
            data_flow = testbed_config.flows.flow(
                name='{} Prio {}'.format(data_flow_prefix_list[i], prio))[-1]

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
                src_port = random.randint(5000, 6000)
                udp.src_port.increment.start = src_port
                udp.src_port.increment.step = 1
                udp.src_port.increment.count = 1

                eth.src.value = tx_mac
                eth.dst.value = rx_mac
                if pfc_queue_group_size() == 8:
                    eth.pfc_queue.value = prio
                else:
                    eth.pfc_queue.value = pfcQueueValueDict[prio]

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

    """ Generate a series of PFC storms """
    speed_str = testbed_config.layer1[0].speed
    speed_gbps = int(speed_str.split('_')[1])
    pause_dur = 65535 * 64 * 8.0 / (speed_gbps * 1e9)
    pause_pps = int(2 / pause_dur)
    pause_pkt_cnt = pause_pps * pause_flow_dur_sec

    for id in range(pause_flow_count):
        pause_time = []
        for x in range(8):
            if x in prio_list:
                pause_time.append(int('ffff', 16))
            else:
                pause_time.append(int('0000', 16))

        vector = pfc_class_enable_vector(prio_list)

        # PFC pause frames are link-local (01:80:C2:00:00:01) and are never MACsec-protected,
        # so the pause flows stay port based for both MACsec and non-MACsec runs.
        pause_flow = testbed_config.flows.flow(
            name="{} {}".format(pause_flow_prefix, id))[-1]
        pause_flow.tx_rx.port.tx_name = testbed_config.ports[rx_port_id].name
        pause_flow.tx_rx.port.rx_name = testbed_config.ports[tx_port_id].name

        pause_pkt = pause_flow.packet.pfcpause()[-1]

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

        pause_flow_start_time = id * (pause_flow_dur_sec + pause_flow_gap_sec) + WARM_UP_TRAFFIC_DUR

        pause_flow.rate.pps = pause_pps
        pause_flow.size.fixed = 64
        pause_flow.duration.fixed_packets.packets = int(pause_pkt_cnt)
        pause_flow.duration.fixed_packets.delay.nanoseconds = int(
            sec_to_nanosec(pause_flow_start_time))

        pause_flow.metrics.enable = True
        pause_flow.metrics.loss = True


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
    max_attempts = 30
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


def __verify_results(rows, data_flow_prefix, pause_flow_prefix, duthosts):
    """
    Verify if we get expected experiment results

    Args:
        rows (list): per-flow statistics
        data_flow_prefix (str): prefix of names of data flows
        pause_flow_prefix (str): prefix of names of PFC pause storms
        duthosts (list): list of duthost instances

    Returns:
        N/A
    """
    logger.info([duthost.command('show pfcwd stats')['stdout_lines'] for duthost in duthosts])
    for row in rows:
        flow_name = row.name
        tx_frames = row.frames_tx
        rx_frames = row.frames_rx
        logger.info('Flow Name : {} , Tx Frames : {}, Rx Frames : {}'.format(flow_name, tx_frames, rx_frames))

        if data_flow_prefix in flow_name:
            """ Data flow """
            pytest_assert(tx_frames > 0 and rx_frames == tx_frames,
                          "No data packet should be dropped")

        elif pause_flow_prefix in flow_name:
            """ PFC pause storm """
            pytest_assert(tx_frames > 0 and rx_frames == 0,
                          "All the PFC packets should be dropped")


def __verify_macsec_results(rows, pause_port_name, duthosts):
    """
    Verify results using IxNetwork Flow Statistics rows (MACsec mode).

    These rows carry no flow name: the PFC pause storms are the rows transmitted from the
    pause port (Tx Port == pause_port_name); every other row with a transmit side is a
    data flow (warm-up included).

    Args:
        rows (list): IxNetwork Flow Statistics rows (keyed by column name)
        pause_port_name (str): Tx port name of the PFC pause storms
        duthosts (list): list of duthost instances

    Returns:
        N/A
    """
    logger.info([duthost.command('show pfcwd stats')['stdout_lines'] for duthost in duthosts])
    data_rows = 0
    pause_rows = 0
    for row in rows:
        tx_frames = _to_number(row['Tx Frames'])
        rx_frames = _to_number(row['Rx Frames']) or 0
        if not tx_frames:
            continue
        flow_id = '{} -> {} PGID {}'.format(row['Tx Port'], row['Rx Port'], row['PGID'])
        logger.info('Flow : {} , Tx Frames : {}, Rx Frames : {}'.format(flow_id, tx_frames, rx_frames))

        if row['Tx Port'] == pause_port_name:
            """ PFC pause storm """
            pytest_assert(rx_frames == 0, "All the PFC packets should be dropped")
            pause_rows += 1
        else:
            """ Data flow """
            pytest_assert(rx_frames == tx_frames, "No data packet should be dropped")
            data_rows += 1
    pytest_assert(data_rows > 0, "No data flow statistics found")
    pytest_assert(pause_rows > 0, "No PFC pause storm statistics found")
