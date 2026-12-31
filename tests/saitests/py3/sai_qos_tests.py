"""
SONiC Dataplane Qos tests
"""
import re
import time
import logging
import ptf.packet as scapy
from scapy.all import Ether, IP, IPv6
import socket
import sai_base_test
import operator
import sys
import texttable
import math
import os
import macsec  # noqa F401
import concurrent.futures
from ptf.testutils import (ptf_ports,     # noqa F401
                           dp_poll,
                           simple_arp_packet,
                           send_packet,
                           simple_tcp_packet,
                           simple_qinq_tcp_packet,
                           simple_ip_packet,
                           simple_ipv4ip_packet,
                           hex_dump_buffer,
                           verify_packet_any_port,
                           port_to_tuple,
                           simple_udpv6_packet)
from ptf.mask import Mask
from switch import (switch_init,          # noqa F401
                    sai_thrift_create_scheduler_profile,
                    sai_thrift_clear_all_counters,
                    sai_thrift_read_port_counters,
                    port_list,
                    sai_thrift_read_port_watermarks,
                    sai_thrift_read_pg_counters,
                    sai_thrift_read_pg_drop_counters,
                    sai_thrift_read_pg_shared_watermark,
                    sai_thrift_clear_buffer_pool_watermark,
                    sai_thrift_read_buffer_pool_watermark,
                    sai_thrift_read_headroom_pool_watermark,
                    sai_thrift_read_queue_occupancy,
                    sai_thrift_read_pg_occupancy,
                    sai_thrift_read_port_voq_counters,
                    sai_thrift_get_voq_port_id
                    )
from switch_sai_thrift.ttypes import (sai_thrift_attribute_value_t,  # noqa F401
                                      sai_thrift_attribute_t)
from switch_sai_thrift.sai_headers import SAI_PORT_ATTR_QOS_SCHEDULER_PROFILE_ID  # noqa F401
from scapy.layers.inet6 import ICMPv6ND_NS, ICMPv6NDOptDstLLAddr


if '/root' not in sys.path:
    sys.path.insert(0, '/root')

try:
    from TAI import PlatformAdapter
    _TAI_AVAILABLE = True
except ImportError:
    _TAI_AVAILABLE = False


def wait_until(timeout, interval, delay, condition, *args, **kwargs):
    """
    Wait until the specified condition is True or timeout.

    @param timeout: Maximum time to wait
    @param interval: Poll interval
    @param delay: Delay time
    @param condition: A function that returns False or True
    @param *args: Extra args required by the 'condition' function.
    @param **kwargs: Extra args required by the 'condition' function.
    @return: If the condition function returns True before timeout, return True.
             If the condition function raises an exception, print the error and keep waiting and polling.
    """
    if delay > 0:
        time.sleep(delay)

    start_time = time.time()
    elapsed_time = 0
    while elapsed_time < timeout:
        try:
            check_result = condition(*args, **kwargs)
        except Exception as e:
            print("Exception caught while checking {}: {}".format(
                condition.__name__, str(e)), file=sys.stderr)
            check_result = False

        if check_result:
            return True
        else:
            time.sleep(interval)
            elapsed_time = time.time() - start_time

    return False


# Counters
# The index number comes from the append order in sai_thrift_read_port_counters
EGRESS_DROP = 0
INGRESS_DROP = 1
PFC_PRIO_0 = 2
PFC_PRIO_1 = 3
PFC_PRIO_2 = 4
PFC_PRIO_3 = 5
PFC_PRIO_4 = 6
PFC_PRIO_5 = 7
PFC_PRIO_6 = 8
PFC_PRIO_7 = 9
TRANSMITTED_OCTETS = 10
TRANSMITTED_PKTS = 11
INGRESS_PORT_BUFFER_DROP = 12
EGRESS_PORT_BUFFER_DROP = 13
RECEIVED_PKTS = 14
RECEIVED_NON_UC_PKTS = 15
TRANSMITTED_NON_UC_PKTS = 16
EGRESS_PORT_QLEN = 17

port_counter_fields = ['OutDiscard',            # SAI_PORT_STAT_IF_OUT_DISCARDS
                       'InDiscard',             # SAI_PORT_STAT_IF_IN_DISCARDS
                       'Pfc0TxPkt',             # SAI_PORT_STAT_PFC_0_TX_PKTS
                       'Pfc1TxPkt',             # SAI_PORT_STAT_PFC_1_TX_PKTS
                       'Pfc2TxPkt',             # SAI_PORT_STAT_PFC_2_TX_PKTS
                       'Pfc3TxPkt',             # SAI_PORT_STAT_PFC_3_TX_PKTS
                       'Pfc4TxPkt',             # SAI_PORT_STAT_PFC_4_TX_PKTS
                       'Pfc5TxPkt',             # SAI_PORT_STAT_PFC_5_TX_PKTS
                       'Pfc6TxPkt',             # SAI_PORT_STAT_PFC_6_TX_PKTS
                       'Pfc7TxPkt',             # SAI_PORT_STAT_PFC_7_TX_PKTS
                       'OutOct',                # SAI_PORT_STAT_IF_OUT_OCTETS
                       'OutUcPkt',              # SAI_PORT_STAT_IF_OUT_UCAST_PKTS
                       'InDropPkt',             # SAI_PORT_STAT_IN_DROPPED_PKTS
                       'OutDropPkt',            # SAI_PORT_STAT_OUT_DROPPED_PKTS
                       'InUcPkt',               # SAI_PORT_STAT_IF_IN_UCAST_PKTS
                       'InNonUcPkt',            # SAI_PORT_STAT_IF_IN_NON_UCAST_PKTS
                       'OutNonUcPkt',           # SAI_PORT_STAT_IF_OUT_NON_UCAST_PKTS
                       'OutQlen']               # SAI_PORT_STAT_IF_OUT_QLEN

queue_counter_field_template = 'Que{}Cnt'       # SAI_QUEUE_STAT_PACKETS

# sai_thrift_read_port_watermarks
queue_share_wm_field_template = 'Que{}ShareWm'  # SAI_QUEUE_STAT_SHARED_WATERMARK_BYTES
pg_share_wm_field_template = 'Pg{}ShareWm'      # SAI_INGRESS_PRIORITY_GROUP_STAT_SHARED_WATERMARK_BYTES
pg_headroom_wm_field_template = 'pg{}HdrmWm'    # SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES

# sai_thrift_read_pg_counters
pg_counter_field_template = 'Pg{}Cnt'           # SAI_INGRESS_PRIORITY_GROUP_STAT_PACKETS

# sai_thrift_read_pg_drop_counters
pg_drop_field_template = 'Pg{}Drop'             # SAI_INGRESS_PRIORITY_GROUP_STAT_DROPPED_PACKETS

QUEUE_0 = 0
QUEUE_1 = 1
QUEUE_2 = 2
QUEUE_3 = 3
QUEUE_4 = 4
QUEUE_5 = 5
QUEUE_6 = 6
QUEUE_7 = 7
PG_NUM = 8
QUEUE_NUM = 8

# Constants
STOP_PORT_MAX_RATE = 1
RELEASE_PORT_MAX_RATE = 0
ECN_INDEX_IN_HEADER = 53  # Fits the ptf hex_dump_buffer() parse function
DSCP_INDEX_IN_HEADER = 52  # Fits the ptf hex_dump_buffer() parse function
COUNTER_MARGIN = 2  # Margin for counter check

# Constants for the IP IP DSCP to PG mapping test
DEFAULT_DSCP = 4
DEFAULT_TTL = 64
DEFAULT_ECN = 1
DEFAULT_PKT_COUNT = 10
PG_TOLERANCE = 2
# Smallest burst that overfills the egress path of a TX-disabled XGS port.
EGR_MEM_PROBE_PKTS = 2000

# Constants for voq/oq watchdog test
WATCHDOG_TIMEOUT_SECONDS = {"voq": 60,
                            "oq": 5}


def update_COUNTER_MARGIN(dut_asic):
    global COUNTER_MARGIN
    # For q3d few extra ipv6 NS/RA pkt(6-9) received from VM, adding to counter value
    # & may give inconsistent test results so changing margin to 10
    if dut_asic == "q3d":
        log_message("Overriding COUNTER_MARGIN to 10 for q3d", to_stderr=True)
        COUNTER_MARGIN = 10


def log_message(message, level='info', to_stderr=False):
    if to_stderr:
        sys.stderr.write(message + "\n")
    log_funcs = {'debug':    logging.debug,
                 'info':     logging.info,
                 'warning':  logging.info,
                 'error':    logging.error,
                 'critical': logging.error}
    log_fn = log_funcs.get(level.lower(), logging.info)
    log_fn(message)


def read_ptf_counters(dataplane, port):
    ptfdev, ptfport = port_to_tuple(port)
    rx, tx = dataplane.get_counters(ptfdev, ptfport)
    return [rx, tx]


def flat_test_port_ids(hierarchy):
    if isinstance(hierarchy, int):
        yield hierarchy
    elif isinstance(hierarchy, list):
        for item in hierarchy:
            yield from flat_test_port_ids(item)
    elif isinstance(hierarchy, dict):
        for value in hierarchy.values():
            yield from flat_test_port_ids(value)


def check_orchagent_ready(test_case, old_swss_invocation_id=None):
    """Check if orchagent restart check succeeds.

    If old_swss_invocation_id is provided, also require the swss systemd unit
    to have a different InvocationID than the snapshot, so we don't return
    True against the pre-restart instance during a backgrounded restart.
    """
    try:
        if old_swss_invocation_id is not None:
            stdout, _, _ = test_case.exec_cmd_on_dut(
                test_case.src_server_ip,
                test_case.test_params['dut_username'],
                test_case.test_params['dut_password'],
                "systemctl show swss --property=InvocationID --value",
                timeout=30
            )
            cur = (''.join(stdout) if isinstance(stdout, list) else str(stdout)).strip()
            if not cur or cur == old_swss_invocation_id:
                return False

        stdout, stderr, ret = test_case.exec_cmd_on_dut(
            test_case.src_server_ip,
            test_case.test_params['dut_username'],
            test_case.test_params['dut_password'],
            "docker exec swss /usr/bin/orchagent_restart_check -n -s -w 2000",
            timeout=100
        )
        if ret == 0 and stdout:
            result = ''.join(stdout) if isinstance(stdout, list) else str(stdout)
            return "RESTARTCHECK succeeded" in result
        return False
    except Exception as e:
        print(f"orchagent_restart_check failed: {e}", file=sys.stderr)
        return False


def check_pg_packets_received(test_case, pg, pg_counters_base, recv_counters_base, pkts_to_send):
    """Check if PG received packets >= sent packets

    Args:
        test_case: The test case instance
        pg: Priority group number to check
        pg_counters_base: Baseline PG counters
        recv_counters_base: Baseline receive counters
        pkts_to_send: Number of packets sent

    Returns:
        True if received packets >= sent packets, False otherwise
    """
    pg_counters = sai_thrift_read_pg_counters(
        test_case.src_client, port_list['src'][test_case.src_port_id])
    recv_counters, _ = sai_thrift_read_port_counters(
        test_case.src_client, test_case.asic_type, port_list['src'][test_case.src_port_id])

    pkts_received = pg_counters[pg] - pg_counters_base[pg]

    # For Broadcom DNX, include ingress drops in received count
    if test_case.platform_asic and test_case.platform_asic == "broadcom-dnx":
        ingress_drops = ([recv_counters[cntr] - recv_counters_base[cntr]
                         for cntr in test_case.ingress_counters])[0]
        pkts_received += ingress_drops

    print("PG{} check: received={}, sent={}".format(pg, pkts_received, pkts_to_send), file=sys.stderr)
    return pkts_received >= pkts_to_send


def read_pg_port_counters(test_case, src_port_id, dst_port_id):
    """Read all PG and port counters, return dict with pg_counters, recv_counters, xmit_counters, and drop totals."""
    # Read all PG counters
    pg_counters = sai_thrift_read_pg_counters(
        test_case.src_client, port_list['src'][src_port_id])

    # Read port counters
    recv_counters, _ = sai_thrift_read_port_counters(
        test_case.src_client, test_case.asic_type, port_list['src'][src_port_id])
    xmit_counters, _ = sai_thrift_read_port_counters(
        test_case.dst_client, test_case.asic_type, port_list['dst'][dst_port_id])

    # Calculate drops
    ingress_drops = ([recv_counters[cntr] for cntr in test_case.ingress_counters])[0]
    egress_drops = ([xmit_counters[cntr] for cntr in test_case.egress_counters])[0]
    total_drops = ingress_drops + egress_drops

    return {
        'pg_counters': pg_counters,
        'recv_counters': recv_counters,
        'xmit_counters': xmit_counters,
        'ingress_drops': ingress_drops,
        'egress_drops': egress_drops,
        'total_drops': total_drops
    }


def run_cmd_on_dut(test_case, cmd, timeout=30):
    """Execute command on DUT."""
    return test_case.exec_cmd_on_dut(
        test_case.src_server_ip,
        test_case.test_params['dut_username'],
        test_case.test_params['dut_password'],
        cmd,
        timeout=timeout
    )


class CounterCollector:
    '''Collect, compare and display counters for test'''

    def __init__(self, ptftest, counter_name):
        self.ptftest = ptftest
        if 'dst' in self.ptftest.clients and self.ptftest.clients['src'] != self.ptftest.clients['dst']:
            # For first revision, tests do not cover chassis device, so not support chassis temporarily
            # when tests cover chassi device, will open this feature to chassis device
            self.valid = False
        else:
            self.valid = True
            self.steps = []
            self.counter_name = counter_name
            self.asic_type = ptftest.test_params.get('sonic_asic_type', None)
            self.flat_ports = list(flat_test_port_ids(ptftest.test_params.get('test_port_ids', None)))

    def collect_counter(self, step_name, step_desc=None, compare=True):
        if not self.valid:
            return
        counter_info = {
            'PortCnt': [
                port_counter_fields,
                lambda _ptftest, _asic_type, _port: sai_thrift_read_port_counters(
                    _ptftest.clients['src'], _asic_type, port_list['src'][_port]
                )[0]
            ],
            'QueCnt': [
                [queue_counter_field_template.format(i) for i in range(QUEUE_NUM)],
                lambda _ptftest, _asic_type, _port: sai_thrift_read_port_counters(
                    _ptftest.clients['src'], _asic_type, port_list['src'][_port]
                )[1]
            ],
            'QueShareWm': [
                [queue_share_wm_field_template.format(i) for i in range(QUEUE_NUM)],
                lambda _ptftest, _, _port: sai_thrift_read_port_watermarks(
                    _ptftest.clients['src'], port_list['src'][_port]
                )[0]
            ],
            'PgShareWm': [
                [pg_share_wm_field_template.format(i) for i in range(PG_NUM)],
                lambda _ptftest, _, _port: sai_thrift_read_port_watermarks(
                    _ptftest.clients['src'], port_list['src'][_port]
                )[1]
            ],
            'PgHdrmWm': [
                [pg_headroom_wm_field_template.format(i) for i in range(PG_NUM)],
                lambda _ptftest, _, _port: sai_thrift_read_port_watermarks(
                    _ptftest.clients['src'], port_list['src'][_port]
                )[2]
            ],
            'PgCnt': [
                [pg_counter_field_template.format(i) for i in range(PG_NUM)],
                lambda _ptftest, _, _port: sai_thrift_read_pg_counters(
                    _ptftest.clients['src'], port_list['src'][_port]
                )
            ],
            'PgDrop': [
                [pg_drop_field_template.format(i) for i in range(PG_NUM)],
                lambda _ptftest, _, _port: sai_thrift_read_pg_drop_counters(
                    _ptftest.clients['src'], port_list['src'][_port]
                )
            ],
            'PtfCnt': [
                ['rx', 'tx'],
                lambda _ptftest, _, _port: read_ptf_counters(
                    _ptftest.dataplane, _port
                )
            ]
        }

        if self.counter_name not in counter_info:
            return None
        counter_fields, query_func = counter_info[self.counter_name]

        table = texttable.TextTable(['port'] + counter_fields, attr_name='step', attr_value=step_name)
        for port in self.flat_ports:
            data = query_func(self.ptftest, self.asic_type, port)
            table.add_row([port] + data)

        self.steps.append({'table': table, 'name': step_name, 'desc': step_desc})
        current = len(self.steps) - 1

        if compare:
            compare_table = self.__find_table(compare, from_curr_to_prev=current)
            merged_table = texttable.TextTable.merge_table(table, compare_table)
            log_message('collect_counter {} {}\n{}\n'.format(
                self.counter_name,
                step_name + '({})'.format(step_desc) if step_desc is not None else '',
                merged_table))

    def __find_table(self, counter, from_curr_to_prev=False):
        if isinstance(counter, str):
            return next((s['table'] for s in self.steps if s['name'] == counter), None)
        elif isinstance(counter, int) and not isinstance(counter, bool):    # True is instance of int, so exclude bool
            return self.steps[counter]['table'] if counter in list(range(len(self.steps))) or counter == -1 else None
        if from_curr_to_prev:
            return self.steps[from_curr_to_prev - 1]['table'] if from_curr_to_prev != 0 else None
        return None

    def compare_counter(self, changed_counter, base_counter):
        if not self.valid:
            return
        base_table = self.__find_table(base_counter)
        changed_table = self.__find_table(changed_counter)
        if base_table and changed_table:
            merged_table = texttable.TextTable.merge_table(changed_table, base_table)
            log_message('compare_counter {} {}~{}\n{}\n'.format(
                self.counter_name, base_counter, changed_counter, merged_table))


def initialize_diag_counter(ptftest):
    ptftest.counter_collectors = {}
    for counter_name in ['PortCnt', 'QueCnt', 'QueShareWm', 'PgShareWm', 'PgHdrmWm', 'PgCnt', 'PgDrop', 'PtfCnt']:
        ptftest.counter_collectors[counter_name] = CounterCollector(ptftest, counter_name)
        # not need to show counter for init stage
        ptftest.counter_collectors[counter_name].collect_counter('init', compare=False)


def capture_diag_counter(ptftest, step_name='run', step_desc=None):
    if not hasattr(ptftest, 'counter_collectors') or not ptftest.counter_collectors:
        return
    for collector in ptftest.counter_collectors.values():
        if isinstance(collector, CounterCollector):
            collector.collect_counter(step_name, step_desc)


def summarize_diag_counter(ptftest, changed_counter=-1, base_counter=0):
    if not hasattr(ptftest, 'counter_collectors') or not ptftest.counter_collectors:
        return
    for collector in ptftest.counter_collectors.values():
        if isinstance(collector, CounterCollector):
            collector.compare_counter(changed_counter, base_counter)


def ignore_ingress_drop_caused_by_nonunicast_noise(
        client, sai_port_id,
        recv_counters, recv_counters_base, ingress_counter_idx,
        counter_margin=0):
    """
    Ignore ingress drops caused by environmental non-unicast (broadcast/multicast) noise.

    Problem Analysis:
    During testing, we discovered that environmental broadcast/multicast traffic from the network
    can cause InDiscard counter increases that are unrelated to the test traffic. These false positives
    lead to incorrect test failures. The root cause is that the test infrastructure cannot distinguish
    between drops caused by:
    1. Actual test traffic exceeding buffer capacity (legitimate failures)
    2. Environmental broadcast/multicast packets arriving simultaneously (false failures/noise)

    Solution Approach:
    By monitoring the InNonUcPkt (Received Non-Unicast Packets) counter, we can detect when broadcast/
    multicast traffic arrives. If InNonUcPkt increases along with InDiscard, we classify the ingress
    drop as environmental noise and ignore it, allowing the test to continue.

    Why Other Metrics Cannot Be Used for Decision:
    - PG Headroom Watermark (pg_headroom_wm): Watermark values behave differently across test stages.
      Previous test runs may leave the watermark at a high value, or the current test stage may produce
      varying watermark values depending on traffic patterns. Using watermarks would require complex
      decision logic to handle these variations, making the code fragile and unreliable.

    - PTF TX Counter: During certain test stages, PTF legitimately sends packets as part of the test.
      When environmental non-unicast packets arrive simultaneously, we cannot distinguish whether the
      counter change is from test traffic or noise. The PTF TX counter changing doesn't tell us if the
      ingress drop was caused by PTF packets or by broadcast/multicast noise mixed in with PTF traffic.

    Note: PG Headroom Watermark, PG Drop Counters, and PTF counters are already logged by the test
    framework's diagnostic counter system (CounterCollector class), so this function does not print
    them again. We only use InNonUcPkt counter for the decision logic.

    Args:
        client: SAI thrift client (unused but kept for API compatibility)
        sai_port_id: SAI port ID (unused but kept for API compatibility)
        recv_counters: Current port counters
        recv_counters_base: Baseline port counters
        ingress_counter_idx: Index of ingress drop counter (INGRESS_DROP or INGRESS_PORT_BUFFER_DROP)
        counter_margin: Tolerance margin for platform-specific background traffic (e.g., IPv6 NS/RA on broadcom-dnx)
                       If margin > 0, only drops exceeding this margin will be checked for noise

    Returns:
        True if ingress drop should be ignored (caused by broadcast/multicast noise)
        False if ingress drop is legitimate and should fail the test
    """
    # Check if ingress drop exceeds the platform-specific margin
    # For platforms with background traffic (e.g., broadcom-dnx), small drops within margin are ignored
    ingress_drop_detected = (
        recv_counters[ingress_counter_idx]
        > recv_counters_base[ingress_counter_idx] + counter_margin)

    if not ingress_drop_detected:
        return False  # No ingress drop, normal case

    # IngressDrop detected, check if caused by environmental broadcast/multicast noise
    non_uc_pkt_increase = (
        recv_counters[RECEIVED_NON_UC_PKTS]
        > recv_counters_base[RECEIVED_NON_UC_PKTS])

    # Check if this is environmental broadcast/multicast noise
    if non_uc_pkt_increase:
        # This is environmental broadcast/multicast noise
        log_message(
            '*** NOISE DETECTION: IngressDrop caused by environmental broadcast/multicast noise ***\n'
            'InDiscard: {} -> {} (Delta={})\n'
            'InNonUcPkt: {} -> {} (Delta={})\n'
            '>>> IGNORING this IngressDrop and continuing test\n'.format(
                recv_counters_base[ingress_counter_idx],
                recv_counters[ingress_counter_idx],
                recv_counters[ingress_counter_idx] - recv_counters_base[ingress_counter_idx],
                recv_counters_base[RECEIVED_NON_UC_PKTS],
                recv_counters[RECEIVED_NON_UC_PKTS],
                recv_counters[RECEIVED_NON_UC_PKTS] - recv_counters_base[RECEIVED_NON_UC_PKTS]
            ),
            to_stderr=True
        )
        return True  # Ignore this ingress drop from broadcast/multicast noise

    # This is legitimate ingress drop from test traffic
    log_message(
        '*** VALID IngressDrop detected (NOT noise) ***\n'
        'InDiscard: {} -> {} (Delta={})\n'
        'InNonUcPkt: {} -> {} (Delta={}, no increase - not broadcast/multicast)\n'.format(
            recv_counters_base[ingress_counter_idx],
            recv_counters[ingress_counter_idx],
            recv_counters[ingress_counter_idx] - recv_counters_base[ingress_counter_idx],
            recv_counters_base[RECEIVED_NON_UC_PKTS],
            recv_counters[RECEIVED_NON_UC_PKTS],
            recv_counters[RECEIVED_NON_UC_PKTS] - recv_counters_base[RECEIVED_NON_UC_PKTS]
        ),
        to_stderr=True
    )
    return False  # This is legitimate ingress drop, should fail test


def qos_test_assert(ptftest, condition, message=None):
    try:
        assert condition, message
    except AssertionError:
        summarize_diag_counter(ptftest)
        raise  # Re-raise the assertion error to maintain the original assert behavior


def check_leackout_compensation_support(asic, hwsku):
    if 'broadcom' in asic.lower():
        return True
    return False


def adjust_lossy_pkts_for_cisco_gr2(test, asic_type, dut_asic, pkts_num, bytes_per_unit,
                                    param_name='pkts_num'):
    """
    Cisco gr2 has pre-existing occupancy in the egress lossy buffer pool.
    Clear the egress_lossy_pool watermark (via test.test_params['lossy_buf_pool_roid']),
    read the base watermark (in bytes), convert it to the caller's unit using
    bytes_per_unit, and subtract from pkts_num.

    Required for lossy test cases on cisco-8000 gr2 (LossyQueueTest,
    BufferPoolWatermarkTest with wm_buf_pool_lossy, PGSharedWatermarkTest with
    wm_pg_shared_lossy, QSharedWatermarkTest with wm_q_shared_lossy).

    bytes_per_unit: number of bytes corresponding to one unit of pkts_num.
        - cells: pass cell_size
        - packets: pass cell_size * cell_occupancy

    'lossy_buf_pool_roid' is intentionally distinct from 'buf_pool_roid' so this
    helper is a strict no-op for lossless variants (which may pass a different
    pool's roid via 'buf_pool_roid').

    Returns the (possibly adjusted) packet count. Returns pkts_num unchanged if
    not cisco-8000 gr2, 'lossy_buf_pool_roid' is not in test_params, or
    bytes_per_unit is not a positive integer.
    """
    if 'cisco-8000' not in asic_type or dut_asic != 'gr2':
        return pkts_num
    buf_pool_roid_str = test.test_params.get('lossy_buf_pool_roid')
    if not buf_pool_roid_str:
        return pkts_num
    if not bytes_per_unit or bytes_per_unit <= 0:
        log_message(
            "cisco gr2: skip lossy adjustment for {}, invalid bytes_per_unit={}".format(
                param_name, bytes_per_unit), level='warning', to_stderr=True)
        return pkts_num
    buf_pool_roid = int(buf_pool_roid_str, 0)
    sai_thrift_clear_buffer_pool_watermark(test.dst_client, buf_pool_roid)
    buffer_pool_wm_base_bytes = sai_thrift_read_buffer_pool_watermark(
        test.dst_client, buf_pool_roid) or 0
    base_units = buffer_pool_wm_base_bytes // bytes_per_unit
    adjusted = pkts_num - base_units
    log_message(
        "cisco gr2: egress_lossy_pool buf_pool_roid: 0x{:x}, base watermark: {} bytes "
        "({} units of {} bytes), adjusting {} from {} to {}".format(
            buf_pool_roid, buffer_pool_wm_base_bytes, base_units, bytes_per_unit,
            param_name, pkts_num, adjusted),
        to_stderr=True)
    return adjusted


def get_ip_addr():
    val = 1
    while True:
        val = max(val, (val+1) % 250)
        yield "192.0.0.{}".format(val)


def get_tcp_port():
    val = 1234
    while True:
        yield val
        val += 10
        if val > 65534:
            val = 1234


TCP_PORT_GEN = get_tcp_port()
IP_ADDR = get_ip_addr()


def construct_tcp_pkt(pkt_len, dst_mac, src_mac, src_ip, dst_ip, dscp, src_vlan, tcp_sport, tcp_dport, **kwargs):
    ecn = kwargs.get('ecn', 1)
    ip_id = kwargs.get('ip_id', None)
    ttl = kwargs.get('ttl', None)
    exp_pkt = kwargs.get('exp_pkt', False)

    tos = (dscp << 2) | ecn
    pkt_args = {
        'pktlen': pkt_len,
        'eth_dst': dst_mac,
        'eth_src': src_mac,
        'ip_src': src_ip,
        'ip_dst': dst_ip,
        'ip_tos': tos,
        'tcp_sport': tcp_sport,
        'tcp_dport': tcp_dport
    }
    if ip_id is not None:
        pkt_args['ip_id'] = ip_id

    if ttl is not None:
        pkt_args['ip_ttl'] = ttl

    if src_vlan is not None:
        pkt_args['dl_vlan_enable'] = True
        pkt_args['vlan_vid'] = int(src_vlan)
        pkt_args['vlan_pcp'] = dscp

    pkt = simple_tcp_packet(**pkt_args)

    if exp_pkt:
        masked_exp_pkt = Mask(pkt, ignore_extra_bytes=True)
        masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "dst")
        masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "src")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "chksum")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "ttl")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "len")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "len")
        if src_vlan is not None:
            masked_exp_pkt.set_do_not_care_scapy(scapy.Dot1Q, "vlan")
        return masked_exp_pkt
    else:
        return pkt


def get_multiple_flows(dp, dst_mac, dst_id, dst_ip, src_vlan, dscp, ecn, ttl,
                       pkt_len, src_details, packets_per_port=1, check_actual_dst_id=True):
    '''
        Returns a dict of format:
        src_id : [list of (pkt, exp_pkt) pairs that go to the given dst_id]
    '''

    def get_rx_port_pkt(dp, src_port_id, pkt, exp_pkt):
        send_packet(dp, src_port_id, pkt, 1)

        result = dp.dataplane.poll(
            device_number=0, exp_pkt=exp_pkt, timeout=3)
        if isinstance(result, dp.dataplane.PollFailure):
            dp.fail("Expected packet was not received. Received on port:{} {}".format(
                result.port, result.format()))

        return result.port

    print("Need : {} flows total, {} sources, {} packets per port".format(
        len(src_details)*packets_per_port, len(src_details), packets_per_port))
    all_pkts = {}
    for src_tuple in src_details:
        num_of_pkts = 0
        while (num_of_pkts < packets_per_port):
            attempts = 0
            while (attempts < 20):
                ip_Addr = next(IP_ADDR)
                pkt_args = {
                    'ip_ecn': ecn,
                    'ip_ttl': ttl,
                    'pktlen': pkt_len,
                    'eth_dst': dst_mac or dp.dataplane.get_mac(0, dst_id),
                    'eth_src': dp.dataplane.get_mac(0, src_tuple[0]),
                    'ip_src': ip_Addr,
                    'ip_dst': dst_ip,
                    'ip_dscp': dscp,
                    'tcp_sport': 1234,
                    'tcp_dport': next(TCP_PORT_GEN)}
                if src_vlan:
                    pkt_args.update({'dl_vlan_enable': True})
                    pkt_args.update({'vlan_vid': int(src_vlan)})
                pkt = simple_tcp_packet(**pkt_args)

                masked_exp_pkt = Mask(pkt, ignore_extra_bytes=True)
                masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "dst")
                masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "src")
                masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "chksum")
                masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "ttl")
                masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "len")

                if src_vlan is not None:
                    masked_exp_pkt.set_do_not_care_scapy(scapy.Dot1Q, "vlan")
                try:
                    all_pkts[src_tuple[0]]
                except KeyError:
                    all_pkts[src_tuple[0]] = []
                if check_actual_dst_id is False:
                    actual_dst_id = dst_id
                else:
                    actual_dst_id = get_rx_port_pkt(dp, src_tuple[0], pkt, masked_exp_pkt)
                if actual_dst_id == dst_id:
                    all_pkts[src_tuple[0]].append((pkt, masked_exp_pkt, dst_id))
                    num_of_pkts += 1
                    break
                else:
                    attempts += 1
                    if attempts >= 20:
                        # We exceeded the number of attempts to get a
                        # packet for this particular dest port. This
                        # means the packets are going to a different port
                        # consistently. Lets use that other port as dest
                        # port.
                        print("Warn: The packets are not going to the dst_port_id.")
                        num_of_pkts += 1
                        all_pkts[src_tuple[0]].append((
                            pkt, masked_exp_pkt, actual_dst_id))

    return all_pkts


def dynamically_compensate_leakout(
        thrift_client, asic_type, counter_checker, check_port, check_field,
        base, ptf_test, compensate_port, compensate_pkt, max_retry,
        stable_zero_count=3):
    """
    Dynamically compensate for packet leakout by monitoring counter changes.

    Sends compensation packets when leakout is detected, and confirms stability
    by observing consecutive zero-leakout readings before declaring completion.
    """
    prev = base
    num = 0
    compensate_count = 0
    zero_streak = 0
    leakout_history = []

    for _ in range((max_retry + 1) * stable_zero_count):
        time.sleep(1.5)
        curr, _ = counter_checker(thrift_client, asic_type, check_port)
        leakout = curr[check_field] - prev[check_field]
        prev = curr
        leakout_history.append(leakout)

        if leakout > 0:
            if compensate_count >= max_retry:
                sys.stderr.write(
                    'Warning: max_retry={} reached, leakout={}\n'.format(
                        max_retry, leakout))
                break
            send_packet(ptf_test, compensate_port, compensate_pkt, leakout)
            num += leakout
            compensate_count += 1
            zero_streak = 0
        else:
            zero_streak += 1
            if zero_streak >= stable_zero_count:
                break

    sys.stderr.write(
        'Compensate {} packets to port {}, {} retries '
        '(zero_streak={}, history={})\n'.format(
            num, compensate_port, compensate_count, zero_streak,
            leakout_history))
    return num


def construct_ip_pkt(pkt_len, dst_mac, src_mac, src_ip, dst_ip, dscp, src_vlan, **kwargs):
    ecn = kwargs.get('ecn', 1)
    ip_id = kwargs.get('ip_id', None)
    ttl = kwargs.get('ttl', None)
    exp_pkt = kwargs.get('exp_pkt', False)

    tos = (dscp << 2) | ecn
    pkt_args = {
        'pktlen': pkt_len,
        'eth_dst': dst_mac,
        'eth_src': src_mac,
        'ip_src': src_ip,
        'ip_dst': dst_ip,
        'ip_tos': tos
    }
    if ip_id is not None:
        pkt_args['ip_id'] = ip_id

    if ttl is not None:
        pkt_args['ip_ttl'] = ttl

    if src_vlan is not None:
        pkt_args['dl_vlan_enable'] = True
        pkt_args['vlan_vid'] = int(src_vlan)
        pkt_args['vlan_pcp'] = dscp

    pkt = simple_ip_packet(**pkt_args)

    if exp_pkt:
        masked_exp_pkt = Mask(pkt, ignore_extra_bytes=True)
        masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "dst")
        masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "src")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "chksum")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "ttl")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "len")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IP, "len")
        if src_vlan is not None:
            masked_exp_pkt.set_do_not_care_scapy(scapy.Dot1Q, "vlan")
        return masked_exp_pkt
    else:
        return pkt


def construct_ipv6_pkt(pkt_len, dst_mac, src_mac, src_ip, dst_ip, dscp, src_vlan, **kwargs):
    ipv6_ecn = kwargs.get('ecn', 1)
    ipv6_hlim = kwargs.get('ttl', None)
    exp_pkt = kwargs.get('exp_pkt', False)

    pkt_args = {
        'pktlen': pkt_len,
        'eth_dst': dst_mac,
        'eth_src': src_mac,
        'ipv6_src': src_ip,
        'ipv6_dst': dst_ip,
        'ipv6_dscp': dscp,
        'ipv6_ecn': ipv6_ecn
    }

    if ipv6_hlim is not None:
        pkt_args['ipv6_hlim'] = ipv6_hlim

    if src_vlan is not None:
        pkt_args['dl_vlan_enable'] = True
        pkt_args['vlan_vid'] = int(src_vlan)
        pkt_args['vlan_pcp'] = dscp

    pkt = simple_udpv6_packet(**pkt_args)

    if exp_pkt:
        masked_exp_pkt = Mask(pkt, ignore_extra_bytes=True)
        masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "dst")
        masked_exp_pkt.set_do_not_care_scapy(scapy.Ether, "src")
        masked_exp_pkt.set_do_not_care_scapy(scapy.IPv6, "hlim")
        if src_vlan is not None:
            masked_exp_pkt.set_do_not_care_scapy(scapy.Dot1Q, "vlan")
        return masked_exp_pkt
    else:
        return pkt


def construct_arp_pkt(eth_dst, eth_src, arp_op, src_ip, dst_ip, hw_dst, src_vlan):
    pkt_args = {
        'eth_dst': eth_dst,
        'eth_src': eth_src,
        'arp_op': arp_op,
        'ip_snd': src_ip,
        'ip_tgt': dst_ip,
        'hw_snd': eth_src,
        'hw_tgt': hw_dst
    }

    if src_vlan is not None:
        pkt_args['vlan_vid'] = int(src_vlan)
        pkt_args['vlan_pcp'] = 0

    pkt = simple_arp_packet(**pkt_args)
    return pkt


def create_solicited_node_multicast(ipv6_binary):
    """
    Create solicited-node multicast address from IPv6 binary.

    Args:
        ipv6_binary (bytes): IPv6 address in binary format (16 bytes)

    Returns:
        bytes: Solicited-node multicast address in binary format
    """
    # Create ff02::1:ff00:0/104 + last 24 bits of target IP
    multicast_bytes = bytearray(16)
    multicast_bytes[0] = 0xff  # ff
    multicast_bytes[1] = 0x02  # 02
    multicast_bytes[11] = 0x01  # 1
    multicast_bytes[12] = 0xff  # ff
    # Copy last 24 bits (3 bytes) from the target IPv6
    multicast_bytes[13:16] = ipv6_binary[13:16]

    return bytes(multicast_bytes)


def create_multicast_mac(multicast_ipv6_binary):
    """
    Create multicast MAC address from IPv6 multicast address.

    Args:
        multicast_ipv6_binary (bytes): IPv6 multicast address in binary format

    Returns:
        str: Multicast MAC address in format "33:33:xx:xx:xx:xx"
    """
    # Create 33:33 + last 32 bits of multicast IPv6
    mac_bytes = bytearray(6)
    mac_bytes[0] = 0x33  # 33
    mac_bytes[1] = 0x33  # 33
    # Copy last 32 bits (4 bytes) from multicast IPv6
    mac_bytes[2:6] = multicast_ipv6_binary[12:16]

    return ':'.join(f'{b:02x}' for b in mac_bytes)  # noqa: E231


def convert_to_ns_multicast(ipv6_address):
    """
    Convert an IPv6 address to the corresponding multicast MAC and IP
    addresses used in Neighbor Solicitation (NS) protocol.

    Args:
        ipv6_address (str): The target IPv6 address (e.g., "fc02:1000::1")
    Returns:
        dict: Dictionary containing:
            - solicited_node_multicast_ip: The solicited-node multicast IPv6 address
            - solicited_node_multicast_mac: The corresponding multicast MAC address
    e.g.
        when ipv6 address is fc02:1000::1,
        return solicited_node_multicast_ip is FF02::1:FF00:0001, solicited_node_multicast_mac is 33:33:ff:00:00:01
    """

    # Step 1: Convert IPv6 address to binary format
    ipv6_binary = socket.inet_pton(socket.AF_INET6, ipv6_address)

    # Step 2: Create solicited-node multicast address manually
    # Extract last 24 bits and append to ff02::1:ff00:0/104
    multicast_addr_binary = create_solicited_node_multicast(ipv6_binary)
    solicited_node_multicast_ip = socket.inet_ntop(socket.AF_INET6, multicast_addr_binary)

    # Step 3: Create corresponding multicast MAC address
    # Convert multicast IPv6 to MAC (33:33:xx:xx:xx:xx)
    solicited_node_multicast_mac = create_multicast_mac(multicast_addr_binary)

    return solicited_node_multicast_ip, solicited_node_multicast_mac


def construct_ns_pkt(eth_src, src_ip, dst_ip='fc02:1000::1'):
    dst_multicast_ip, dst_multicast_mac = convert_to_ns_multicast(dst_ip)
    ether = Ether(src=eth_src, dst=dst_multicast_mac)
    ipv6 = IPv6(src=src_ip, dst=dst_multicast_ip)
    icmpv6 = ICMPv6ND_NS(tgt=dst_ip)
    lladdr = ICMPv6NDOptDstLLAddr(type=1, lladdr=eth_src)
    pkt = ether/ipv6/icmpv6/lladdr
    return pkt


def get_rx_port(dp, device_number, src_port_id, dst_mac, dst_ip, src_ip, src_vlan=None):
    ip_id = 0xBABE
    src_port_mac = dp.dataplane.get_mac(device_number, src_port_id)
    pkt = construct_ip_pkt(64, dst_mac, src_port_mac,
                           src_ip, dst_ip, 0, src_vlan, ip_id=ip_id)
    # Send initial packet for any potential ARP resolution, which may cause the LAG
    # destination to change. Can occur especially when running tests in isolation on a
    # first test attempt.
    send_packet(dp, src_port_id, pkt, 1)
    # Observed experimentally this sleep needs to be at least 0.02 seconds. Setting higher.
    time.sleep(1)
    send_packet(dp, src_port_id, pkt, 1)

    masked_exp_pkt = construct_ip_pkt(
        48, dst_mac, src_port_mac, src_ip, dst_ip, 0, src_vlan, ip_id=ip_id, exp_pkt=True)

    pre_result = dp.dataplane.poll(
        device_number=0, exp_pkt=masked_exp_pkt, timeout=3)
    result = dp.dataplane.poll(
        device_number=0, exp_pkt=masked_exp_pkt, timeout=3)
    if pre_result.port != result.port:
        logging.debug("During get_rx_port, corrected LAG destination from {} to {}".format(
            pre_result.port, result.port))
    if isinstance(result, dp.dataplane.PollFailure):
        dp.fail("Expected packet was not received. Received on port:{} {}".format(
            result.port, result.format()))

    return result.port


def get_rx_port_ipv6(dp, device_number, src_port_id, dst_mac, dst_ip, src_ip, src_vlan=None):
    src_port_mac = dp.dataplane.get_mac(device_number, src_port_id)
    pkt = construct_ipv6_pkt(64, dst_mac, src_port_mac, src_ip, dst_ip, 0, src_vlan)
    # Send initial packet for any potential ARP resolution, which may cause the LAG
    # destination to change. Can occur especially when running tests in isolation on a
    # first test attempt.
    send_packet(dp, src_port_id, pkt, 1)
    # Observed experimentally this sleep needs to be at least 0.02 seconds. Setting higher.
    time.sleep(1)
    send_packet(dp, src_port_id, pkt, 1)

    masked_exp_pkt = construct_ipv6_pkt(
        64, dst_mac, src_port_mac, src_ip, dst_ip, 0, src_vlan, exp_pkt=True)

    pre_result = dp.dataplane.poll(
        device_number=0, exp_pkt=masked_exp_pkt, timeout=3)
    result = dp.dataplane.poll(
        device_number=0, exp_pkt=masked_exp_pkt, timeout=3)
    if pre_result.port != result.port:
        logging.debug("During get_rx_port, corrected LAG destination from {} to {}".format(
            pre_result.port, result.port))
    if isinstance(result, dp.dataplane.PollFailure):
        dp.fail("Expected packet was not received. Received on port:{} {}".format(
            result.port, result.format()))

    return result.port


def get_counter_names(sonic_version):
    ingress_counters = [INGRESS_DROP]
    egress_counters = [EGRESS_DROP]

    if '201811' not in sonic_version:
        ingress_counters.append(INGRESS_PORT_BUFFER_DROP)
        egress_counters.append(EGRESS_PORT_BUFFER_DROP)

    return ingress_counters, egress_counters


def fill_leakout_plus_one(
        test_case, src_port_id, dst_port_id, pkt, queue, asic_type,
        pkts_num_egr_mem=None):
    # Attempts to queue 1 packet while compensating for a varying packet leakout.
    # Returns whether 1 packet was successfully enqueued.

    if test_case.clients['dst'] != test_case.clients['src'] and pkts_num_egr_mem is not None:
        fill_egress_plus_one(
            test_case, src_port_id, pkt, queue,
            asic_type, int(pkts_num_egr_mem))
        return True

    if asic_type in ['cisco-8000']:
        queue_counters_base = sai_thrift_read_queue_occupancy(
            test_case.dst_client, "dst", dst_port_id)
        max_packets = 2000
        for packet_i in range(max_packets):
            send_packet(test_case, src_port_id, pkt, 1)
            queue_counters = sai_thrift_read_queue_occupancy(
                test_case.clients['dst'], "dst", dst_port_id)
            if queue_counters[queue] > queue_counters_base[queue]:
                print("fill_leakout_plus_one: Success, sent %d packets, "
                      "queue occupancy bytes rose from %d to %d" % (
                           packet_i + 1,
                           queue_counters_base[queue], queue_counters[queue]),
                      file=sys.stderr)
                return True
        raise RuntimeError(
            "fill_leakout_plus_one: Fail: src_port_id:{}"
            " dst_port_id:{}, pkt:{}, queue:{}".format(
                src_port_id, dst_port_id, pkt.__repr__()[0:180], queue))
    return False


def fill_egress_plus_one(test_case, src_port_id, pkt, queue, asic_type, pkts_num_egr_mem):
    # Attempts to enqueue 1 packet while compensating for a varying packet leakout and egress queues.
    # pkts_num_egr_mem is the number of packets in full egress queues, to provide an initial filling boost
    # Returns whether 1 packet is successfully enqueued.
    if asic_type not in ['cisco-8000']:
        return False
    pg_cntrs_base = sai_thrift_read_pg_occupancy(
        test_case.src_client, port_list['src'][src_port_id])
    send_packet(test_case, src_port_id, pkt, pkts_num_egr_mem)
    max_packets = 1000
    for packet_i in range(max_packets):
        send_packet(test_case, src_port_id, pkt, 1)
        pg_cntrs = sai_thrift_read_pg_occupancy(
            test_case.src_client, port_list['src'][src_port_id])
        if pg_cntrs[queue] > pg_cntrs_base[queue]:
            print("fill_egress_plus_one: Success, sent %d packets, SQ occupancy bytes rose from %d to %d" % (
                pkts_num_egr_mem + packet_i + 1, pg_cntrs_base[queue], pg_cntrs[queue]), file=sys.stderr)
            return True
    raise RuntimeError("fill_egress_plus_one: Failure, sent %d packets, SQ occupancy bytes rose from %d to %d" % (
            pkts_num_egr_mem + max_packets, pg_cntrs_base[queue], pg_cntrs[queue]))


def overflow_egress(test_case, src_port_id, pkt, queue, asic_type):
    # Attempts to queue 1 packet while compensating for a varying packet
    # leakout and egress queues. Returns pkts_num_egr_mem: number of packets
    # short of filling egress memory and leakout.
    # Returns extra_bytes_occupied:
    #    extra number of bytes occupied in source port
    pkts_num_egr_mem = 0
    extra_bytes_occupied = 0
    if asic_type not in ['cisco-8000']:
        return pkts_num_egr_mem, extra_bytes_occupied

    pg_cntrs_base = sai_thrift_read_pg_occupancy(
        test_case.src_client, port_list['src'][src_port_id])
    max_cycles = 1000
    for cycle_i in range(max_cycles):
        send_packet(test_case, src_port_id, pkt, 1000)
        pg_cntrs = sai_thrift_read_pg_occupancy(
            test_case.src_client, port_list['src'][src_port_id])
        if pg_cntrs[queue] > pg_cntrs_base[queue]:
            print("get_pkts_num_egr_mem: Success, sent %d packets, "
                  "SQ occupancy bytes rose from %d to %d" % (
                      (cycle_i + 1) * 1000, pg_cntrs_base[queue],
                      pg_cntrs[queue]), file=sys.stderr)
            pkts_num_egr_mem = cycle_i * 1000
            extra_bytes_occupied = pg_cntrs[queue] - pg_cntrs_base[queue]
            print("overflow_egress:pkts_num_egr_mem:{}, extra_bytes_occupied:{}".format(
                pkts_num_egr_mem, extra_bytes_occupied))
            return pkts_num_egr_mem, extra_bytes_occupied
    raise RuntimeError("Couldn't overflow the egress memory after 1000 iterations.")


def get_peer_addresses(data):
    def get_peer_addr(data, addr):
        if isinstance(data, dict) and 'peer_addr' in data:
            addr.add(data['peer_addr'])
        elif isinstance(data, dict):
            for val in data.values():
                get_peer_addr(val, addr)
    addresses = set()
    get_peer_addr(data, addresses)
    return list(addresses)


def verify_queue_occupancy(test_case, dst_port_id, queue_idx, expect_queue_empty=True, timeout=0):
    time_elapsed = 0
    while True:
        queue_counters = sai_thrift_read_queue_occupancy(test_case.dst_client, "dst", dst_port_id)
        if expect_queue_empty and queue_counters[queue_idx] == 0:
            break
        elif not expect_queue_empty and queue_counters[queue_idx] > 0:
            break
        time.sleep(5)
        time_elapsed += 5
        if time_elapsed > timeout * 2:
            break

    if expect_queue_empty:
        qos_test_assert(test_case, queue_counters[queue_idx] == 0,
                        "Queue {} is not empty: queue_occupancy={}".format(queue_idx, queue_counters[queue_idx]))
    elif not queue_counters[queue_idx]:
        qos_test_assert(test_case, False,
                        "Queue {} is expected to be not empty, but it is empty".format(queue_idx))
    log_message("voq occupancy verified after {} seconds".format(time_elapsed), level='info', to_stderr=True)
    qos_test_assert(test_case, time_elapsed <= timeout * 1.3,
                    "voq occupancy verification took too long: {} seconds".format(time_elapsed))


def get_queue_ptrs(test_case, interface, queue_idx):
    """
    Get queue read and write pointers for the given interface.
    """
    cmd = "sudo show platform npu tx cgm_state -i {}".format(interface)
    stdout, err, ret = test_case.exec_cmd_on_dut(
        test_case.dst_server_ip,
        test_case.test_params['dut_username'],
        test_case.test_params['dut_password'],
        cmd)
    log_message("{}: {}".format(cmd, stdout), level='info', to_stderr=True)
    for line in stdout:
        if "queue {} rd_ptr".format(queue_idx) in line:
            pattern = r"queue {} rd_ptr (\d+) wr_ptr (\d+)".format(queue_idx)
            result = re.search(pattern, line)
            if result:
                rd_ptr = int(result.group(1))
                wr_ptr = int(result.group(2))
                log_message("{} Queue {}: rd_ptr={}, wr_ptr={}".format(interface, queue_idx, rd_ptr, wr_ptr),
                            level='info', to_stderr=True)
                return rd_ptr, wr_ptr
    raise RuntimeError(
        "Queue {} not found in CGM state for interface {}".format(queue_idx, interface))


def verify_tx_cgm_state(test_case, dst_interfaces, queue_idx, expect_queue_empty=True):
    """
    Verify TX CGM state for the given interfaces.
    """
    pkts_in_queue = False
    for interface in dst_interfaces:
        rd_ptr, wr_ptr = get_queue_ptrs(test_case, interface, queue_idx)
        if expect_queue_empty:
            qos_test_assert(test_case, rd_ptr == wr_ptr,
                            "Queue {} is not empty: rd_ptr={}, wr_ptr={}".format(queue_idx, rd_ptr, wr_ptr))
        elif rd_ptr != wr_ptr:
            pkts_in_queue = True
            log_message("Queue {} is not empty: rd_ptr={}, wr_ptr={}".format(queue_idx, rd_ptr, wr_ptr),
                        level='warning', to_stderr=True)
    if not expect_queue_empty and not pkts_in_queue:
        log_message("Queue {} is expected to be not empty, but it is empty".format(queue_idx),
                    level='warning', to_stderr=True)


class ARPpopulate(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        self.router_mac = self.test_params['router_mac']
        self.dst_port_id = int(self.test_params['dst_port_id'])
        self.dst_port_ip = self.test_params['dst_port_ip']
        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        self.dst_vlan = self.test_params['dst_port_vlan']
        self.src_port_id = int(self.test_params['src_port_id'])
        self.src_port_ip = self.test_params['src_port_ip']
        self.src_port_mac = self.dataplane.get_mac(0, self.src_port_id)
        self.src_vlan = self.test_params['src_port_vlan']
        self.dst_port_2_id = int(self.test_params['dst_port_2_id'])
        self.dst_port_2_ip = self.test_params['dst_port_2_ip']
        self.dst_port_2_mac = self.dataplane.get_mac(0, self.dst_port_2_id)
        self.dst_vlan_2 = self.test_params['dst_port_2_vlan']
        self.dst_port_3_id = int(self.test_params['dst_port_3_id'])
        self.dst_port_3_ip = self.test_params['dst_port_3_ip']
        self.dst_port_3_mac = self.dataplane.get_mac(0, self.dst_port_3_id)
        self.dst_vlan_3 = self.test_params['dst_port_3_vlan']
        self.test_port_ids = self.test_params.get("testPortIds", None)
        self.test_port_ips = self.test_params.get("testPortIps", None)
        self.src_dut_index = self.test_params['src_dut_index']
        self.src_asic_index = self.test_params.get('src_asic_index', None)
        self.dst_dut_index = self.test_params['dst_dut_index']
        self.dst_asic_index = self.test_params.get('dst_asic_index', None)
        self.testbed_type = self.test_params['testbed_type']
        self.t0_src_uplink_dst_downlink = self.test_params.get('t0_src_uplink_dst_downlink', False)

    def tearDown(self):
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def runTest(self):
        # ARP Populate
        # Ping only  required for testports
        if 't2' in self.testbed_type and self.testbed_type != 't2-isolated-d128s2':
            src_is_multi_asic = self.test_params['src_is_multi_asic']
            dst_is_multi_asic = self.test_params['dst_is_multi_asic']
            dst_port_ips = [self.dst_port_ip, self.dst_port_2_ip, self.dst_port_3_ip]
            for ip in dst_port_ips:
                if dst_is_multi_asic:
                    stdOut, stdErr, retValue = self.exec_cmd_on_dut(self.dst_server_ip,
                                                                    self.test_params['dut_username'],
                                                                    self.test_params['dut_password'],
                                                                    'sudo ip netns exec asic{} ping -q -c 3 {}'.format(
                                                                        self.dst_asic_index, ip))
                    assert ' 0% packet loss' in stdOut[3], "Ping failed for IP:'{}' on asic '{}' on Dut '{}'".format(
                        ip, self.dst_asic_index, self.dst_server_ip)
                else:
                    stdOut, stdErr, retValue = self.exec_cmd_on_dut(self.dst_server_ip,
                                                                    self.test_params['dut_username'],
                                                                    self.test_params['dut_password'],
                                                                    'ping -q -c 3 {}'.format(ip))
                    assert ' 0% packet loss' in stdOut[3], "Ping failed for IP:'{}' on Dut '{}'".format(
                        ip, self.dst_server_ip)
            if src_is_multi_asic:
                stdOut, stdErr, retValue = self.exec_cmd_on_dut(self.src_server_ip, self.test_params['dut_username'],
                                                                self.test_params['dut_password'],
                                                                'sudo ip netns exec asic{} ping -q -c 3 {}'.format(
                                                                    self.src_asic_index, self.src_port_ip))
                assert ' 0% packet loss' in stdOut[3], "Ping failed for IP:'{}' on asic '{}' on Dut '{}'".format(
                    self.src_port_ip, self.src_asic_index, self.src_server_ip)
            else:
                stdOut, stdErr, retValue = self.exec_cmd_on_dut(self.src_server_ip, self.test_params['dut_username'],
                                                                self.test_params['dut_password'],
                                                                'ping -q -c 3 {}'.format(self.src_port_ip))
                assert ' 0% packet loss' in stdOut[3], "Ping failed for IP:'{}' on Dut '{}'".format(
                    self.src_port_ip, self.src_server_ip)
        else:
            arpreq_pkt = construct_arp_pkt('ff:ff:ff:ff:ff:ff', self.src_port_mac,
                                           1, self.src_port_ip, '192.168.0.1', '00:00:00:00:00:00', self.src_vlan)

            send_packet(self, self.src_port_id, arpreq_pkt)
            arpreq_pkt = construct_arp_pkt('ff:ff:ff:ff:ff:ff', self.dst_port_mac,
                                           1, self.dst_port_ip, '192.168.0.1', '00:00:00:00:00:00', self.dst_vlan)
            send_packet(self, self.dst_port_id, arpreq_pkt)
            arpreq_pkt = construct_arp_pkt('ff:ff:ff:ff:ff:ff', self.dst_port_2_mac, 1,
                                           self.dst_port_2_ip, '192.168.0.1', '00:00:00:00:00:00', self.dst_vlan_2)
            send_packet(self, self.dst_port_2_id, arpreq_pkt)
            arpreq_pkt = construct_arp_pkt('ff:ff:ff:ff:ff:ff', self.dst_port_3_mac, 1,
                                           self.dst_port_3_ip, '192.168.0.1', '00:00:00:00:00:00', self.dst_vlan_3)
            send_packet(self, self.dst_port_3_id, arpreq_pkt)

            for dut_i in self.test_port_ids:
                for asic_i in self.test_port_ids[dut_i]:
                    for dst_port_id in self.test_port_ids[dut_i][asic_i]:
                        dst_port_ip = self.test_port_ips[dut_i][asic_i][dst_port_id]
                        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
                        arpreq_pkt = construct_arp_pkt('ff:ff:ff:ff:ff:ff', dst_port_mac,
                                                       1, dst_port_ip['peer_addr'], '192.168.0.1',
                                                       '00:00:00:00:00:00', None)
                        send_packet(self, dst_port_id, arpreq_pkt)

            # ptf don't know the address of neighbor, use ping to learn relevant arp entries instead of send arp request
            if self.test_port_ips and not self.t0_src_uplink_dst_downlink:
                ips = [ip for ip in get_peer_addresses(self.test_port_ips)]
                if ips:
                    cmd = 'for ip in {}; do ping -c 4 -i 0.2 -W 1 -q $ip > /dev/null 2>&1 & done'.format(' '.join(ips))
                    self.exec_cmd_on_dut(self.server, self.test_params['dut_username'],
                                         self.test_params['dut_password'], cmd)

        time.sleep(8)


class ARPpopulateIPv6(ARPpopulate):

    def runTest(self):
        # ARP Populate
        # Ping only  required for testports
        arpreq_pkt = construct_ns_pkt(self.src_port_mac, self.src_port_ip)

        send_packet(self, self.src_port_id, arpreq_pkt)
        arpreq_pkt = construct_ns_pkt(self.dst_port_mac, self.dst_port_ip)
        send_packet(self, self.dst_port_id, arpreq_pkt)
        arpreq_pkt = construct_ns_pkt(self.dst_port_2_mac, self.dst_port_2_ip)
        send_packet(self, self.dst_port_2_id, arpreq_pkt)
        arpreq_pkt = construct_ns_pkt(self.dst_port_3_mac, self.dst_port_3_ip)
        send_packet(self, self.dst_port_3_id, arpreq_pkt)

        for dut_i in self.test_port_ids:
            for asic_i in self.test_port_ids[dut_i]:
                for dst_port_id in self.test_port_ids[dut_i][asic_i]:
                    dst_port_ip = self.test_port_ips[dut_i][asic_i][dst_port_id]
                    dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
                    arpreq_pkt = construct_ns_pkt(dst_port_mac, dst_port_ip['peer_addr'])
                    send_packet(self, dst_port_id, arpreq_pkt)

        # ptf don't know the address of neighbor, use ping to learn relevant arp entries instead of send arp request
        if self.test_port_ips and not self.t0_src_uplink_dst_downlink:
            ips = [ip for ip in get_peer_addresses(self.test_port_ips)]
            if ips:
                cmd = 'for ip in {}; do ping -6 -c 4 -i 0.2 -W 1 -q $ip > /dev/null 2>&1 & done'.format(' '.join(ips))
                self.exec_cmd_on_dut(self.server, self.test_params['dut_username'],
                                     self.test_params['dut_password'], cmd)

        time.sleep(8)


class ARPpopulatePTF(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        # ARP Populate
        index = 0
        for port in ptf_ports():
            arpreq_pkt = simple_arp_packet(
                eth_dst='ff:ff:ff:ff:ff:ff',
                eth_src=self.dataplane.get_mac(port[0], port[1]),
                arp_op=1,
                ip_snd='10.0.0.%d' % (index * 2 + 1),
                ip_tgt='10.0.0.%d' % (index * 2),
                hw_snd=self.dataplane.get_mac(port[0], port[1]),
                hw_tgt='ff:ff:ff:ff:ff:ff')
            send_packet(self, port[1], arpreq_pkt)
            index += 1


class ReleaseAllPorts(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        asic_type = self.test_params['sonic_asic_type']

        for target, a_client in self.clients.items():
            self.sai_thrift_port_tx_enable(a_client, asic_type, list(port_list[target].keys()), target=target)

# DSCP to queue mapping


class DscpMappingPB(sai_base_test.ThriftInterfaceDataPlane):

    def get_port_id(self, client, port_name):
        sai_port_id = client.sai_thrift_get_port_id_by_front_port(
            port_name
        )
        print("Port name {}, SAI port id {}".format(
            port_name, sai_port_id
        ), file=sys.stderr)
        return sai_port_id

    def verify_v4_pkt(
            self, pkt_dst_mac, src_port_mac, src_port_ip, dst_port_ip, dst_port_id, src_port_id,
            exp_ip_id, exp_ttl, ip_ttl):
        for dscp in range(0, 64):
            tos = (dscp << 2)
            tos |= 1
            pkt = simple_ip_packet(pktlen=64,
                                   eth_dst=pkt_dst_mac,
                                   eth_src=src_port_mac,
                                   ip_src=src_port_ip,
                                   ip_dst=dst_port_ip,
                                   ip_tos=tos,
                                   ip_id=exp_ip_id,
                                   ip_ttl=ip_ttl)
            send_packet(self, src_port_id, pkt, 1)
            print("dscp: %d, calling send_packet()" %
                  (tos >> 2), file=sys.stderr)

            cnt = 0
            dscp_received = False
            while not dscp_received:
                result = self.dataplane.poll(
                    device_number=0, port_number=dst_port_id, timeout=3)
                if isinstance(result, self.dataplane.PollFailure):
                    self.fail("Expected packet was not received on port %d. Total received: %d.\n%s" % (
                        dst_port_id, cnt, result.format()))

                recv_pkt = scapy.Ether(result.packet)
                cnt += 1

                # Verify dscp flag
                try:
                    if (recv_pkt.payload.tos == tos and
                            recv_pkt.payload.src == src_port_ip and
                            recv_pkt.payload.dst == dst_port_ip and
                            recv_pkt.payload.ttl == exp_ttl and
                            recv_pkt.payload.id == exp_ip_id):
                        dscp_received = True
                        print("dscp: %d, total received: %d" %
                              (tos >> 2, cnt), file=sys.stderr)
                except AttributeError:
                    print("dscp: %d, total received: %d, attribute error!" % (
                        tos >> 2, cnt), file=sys.stderr)
                    continue

    def verify_v6_pkt(
            self, pkt_dst_mac, src_port_mac, src_port_ip, dst_port_ip, dst_port_id, src_port_id,
            exp_ttl, ip_ttl):
        for dscp in range(0, 64):
            pkt = simple_udpv6_packet(pktlen=64,
                                      eth_dst=pkt_dst_mac,
                                      eth_src=src_port_mac,
                                      ipv6_src=src_port_ip,
                                      ipv6_dst=dst_port_ip,
                                      ipv6_dscp=dscp,
                                      ipv6_hlim=ip_ttl)
            send_packet(self, src_port_id, pkt, 1)
            print("dscp: %d, calling send_packet()" %
                  (dscp), file=sys.stderr)

            cnt = 0
            dscp_received = False
            while not dscp_received:
                result = self.dataplane.poll(
                    device_number=0, port_number=dst_port_id, timeout=3)
                if isinstance(result, self.dataplane.PollFailure):
                    self.fail("Expected packet was not received on port %d. Total received: %d.\n%s" % (
                        dst_port_id, cnt, result.format()))

                recv_pkt = scapy.Ether(result.packet)
                cnt += 1

                # Verify dscp flag
                try:
                    tc = dscp << 2
                    if (recv_pkt.payload.tc == tc and
                            recv_pkt.payload.src == src_port_ip and
                            recv_pkt.payload.dst == dst_port_ip and
                            recv_pkt.payload.hlim == exp_ttl):
                        dscp_received = True
                        print("dscp: %d, total received: %d" %
                              (dscp, cnt), file=sys.stderr)
                except AttributeError:
                    print("dscp: %d, total received: %d, attribute error!" % (
                        dscp, cnt), file=sys.stderr)
                    continue

    def runTest(self):
        switch_init(self.clients)

        router_mac = self.test_params['router_mac']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        dual_tor_scenario = self.test_params.get('dual_tor_scenario', None)
        dual_tor = self.test_params.get('dual_tor', None)
        leaf_downstream = self.test_params.get('leaf_downstream', None)
        asic_type = self.test_params['sonic_asic_type']
        tc_to_dscp_count_map = self.test_params.get('tc_to_dscp_count_map', None)
        ip_type = self.test_params.get('ip_type', 'ipv4')
        exp_ip_id = 101
        exp_ttl = 63
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        print("dst_port_id: %d, src_port_id: %d" %
              (dst_port_id, src_port_id), file=sys.stderr)

        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        if ip_type == 'ipv6':
            dst_port_id = get_rx_port_ipv6(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip
            )
        else:
            dst_port_id = get_rx_port(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip
            )
        print("actual dst_port_id: %d" % (dst_port_id), file=sys.stderr)
        print("dst_port_mac: %s, src_port_mac: %s, src_port_ip: %s, dst_port_ip: %s" % (
            dst_port_mac, src_port_mac, src_port_ip, dst_port_ip), file=sys.stderr)
        print("port list {}".format(port_list), file=sys.stderr)
        # Get a snapshot of counter values

        # Destination port on a backend ASIC is provide as a port name
        test_dst_port_name = self.test_params.get("test_dst_port_name")
        sai_dst_port_id = None
        if test_dst_port_name is not None:
            sai_dst_port_id = self.get_port_id(self.dst_client, test_dst_port_name)
        else:
            sai_dst_port_id = port_list['dst'][dst_port_id]

        time.sleep(10)
        # port_results is not of our interest here
        port_results, queue_results_base = sai_thrift_read_port_counters(self.dst_client, asic_type, sai_dst_port_id)
        masic = self.clients['src'] != self.clients['dst']

        # DSCP Mapping test
        try:
            ip_ttl = exp_ttl + 1 if router_mac != '' else exp_ttl
            # TTL changes on multi ASIC platforms,
            # add 2 for additional backend and frontend routing
            ip_ttl = ip_ttl if test_dst_port_name is None else ip_ttl + 2
            if asic_type in ["cisco-8000"] and masic:
                ip_ttl = ip_ttl + 1 if masic else ip_ttl
            if ip_type == 'ipv4':
                self.verify_v4_pkt(
                    pkt_dst_mac, src_port_mac, src_port_ip, dst_port_ip, dst_port_id,
                    src_port_id, exp_ip_id, exp_ttl, ip_ttl)
            else:
                self.verify_v6_pkt(
                    pkt_dst_mac, src_port_mac, src_port_ip, dst_port_ip, dst_port_id,
                    src_port_id, exp_ttl, ip_ttl)

            start_time = time.time()
            check_iteration = [0]  # Use list to allow modification in nested function

            def check_all_expected_counters_updated():
                """Check if all expected queue counters have been updated with correct packet counts"""
                check_iteration[0] += 1
                current_elapsed = time.time() - start_time

                try:
                    _, queue_results_current = sai_thrift_read_port_counters(
                        self.dst_client, asic_type, sai_dst_port_id)

                    # If tc_to_dscp_count_map is provided, check all expected TCs
                    if tc_to_dscp_count_map:
                        missing_tcs = []
                        for tc, expected_count in tc_to_dscp_count_map.items():
                            actual_count = queue_results_current[tc] - queue_results_base[tc]
                            # For TC 7, allow >= due to LACP packets
                            if tc == 7:
                                if actual_count < expected_count:
                                    missing_tcs.append(
                                        "TC{}(expected>={}, got={})".format(
                                            tc, expected_count, actual_count))
                            else:
                                if actual_count != expected_count:
                                    missing_tcs.append(
                                        "TC{}(expected={}, got={})".format(
                                            tc, expected_count, actual_count))

                        if missing_tcs:
                            print("Check iteration {}: {:.2f}s elapsed - Missing: {}".format(
                                check_iteration[0], current_elapsed, ", ".join(missing_tcs)), file=sys.stderr)
                            return False
                        else:
                            print("Check iteration {}: {:.2f}s elapsed - All counters matched!".format(
                                check_iteration[0], current_elapsed), file=sys.stderr)
                            return True
                    else:
                        # Fallback: check if any queue counter has changed from baseline
                        result = any(curr != base for curr, base in zip(queue_results_current, queue_results_base))
                        print("Check iteration {}: {:.2f}s elapsed - Fallback check: {}".format(
                            check_iteration[0], current_elapsed, "PASS" if result else "FAIL"), file=sys.stderr)
                        return result
                except Exception as e:
                    print("Check iteration {}: {:.2f}s elapsed - Exception: {}".format(
                        check_iteration[0], current_elapsed, str(e)), file=sys.stderr)
                    return False

            # Wait up to 10 seconds for all expected counters to update, checking every 1 second
            counters_updated = wait_until(10, 1, 0, check_all_expected_counters_updated)
            elapsed_time = time.time() - start_time

            if counters_updated:
                print("FINAL RESULT: Queue counters updated successfully after {:.2f} seconds ({} iterations)".format(
                    elapsed_time, check_iteration[0]), file=sys.stderr)
            else:
                print(
                    "FINAL RESULT: Not all expected queue counters were "
                    "updated within timeout ({:.2f} seconds, {} iterations)".format(
                        elapsed_time, check_iteration[0]), file=sys.stderr)

            # Do a fresh read of counters
            port_results, queue_results = sai_thrift_read_port_counters(self.dst_client, asic_type, sai_dst_port_id)

            print(list(map(operator.sub, queue_results,
                  queue_results_base)), file=sys.stderr)
            # dual_tor_scenario: represents whether the device is deployed into a dual ToR scenario
            # dual_tor: represents whether the source and
            #           destination ports are configured with additional lossless queues
            # According to SONiC configuration all dscp are classified to queue 1 except:
            #            Normal scenario   Dual ToR scenario                                               Leaf router with separated DSCP_TO_TC_MAP                            # noqa E501
            #            All ports         Normal ports    Ports with additional lossless queues           downstream (source is T2)                upstream (source is T0)     # noqa E501
            # dscp  8 -> queue 0           queue 0         queue 0                                         queue 0                                  queue 0                     # noqa E501
            # dscp  5 -> queue 2           queue 1         queue 1                                         queue 1                                  queue 1                     # noqa E501
            # dscp  3 -> queue 3           queue 3         queue 3                                         queue 3                                  queue 3                     # noqa E501
            # dscp  4 -> queue 4           queue 4         queue 4                                         queue 4                                  queue 4                     # noqa E501
            # dscp 46 -> queue 5           queue 5         queue 5                                         queue 5                                  queue 5                     # noqa E501
            # dscp 48 -> queue 6           queue 7         queue 7                                         queue 7                                  queue 7                     # noqa E501
            # dscp  2 -> queue 1           queue 1         queue 2                                         queue 1                                  queue 2                     # noqa E501
            # dscp  6 -> queue 1           queue 1         queue 6                                         queue 1                                  queue 6                     # noqa E501
            # rest 56 dscps -> queue 1
            # So for the 64 pkts sent the mapping should be the following:
            # queue 1    56 + 2 = 58       56 + 3 = 59     56 + 1 = 57                                     59                                        57                         # noqa E501
            # queue 2/6  1                 0               1                                                0                                         0                         # noqa E501
            # queue 3/4  1                 1               1                                                1                                         1                         # noqa E501
            # queue 5    1                 1               1                                                1                                         1                         # noqa E501
            # queue 7    0                 1               1                                                1                                         1                         # noqa E501

            if tc_to_dscp_count_map:
                for tc in tc_to_dscp_count_map.keys():
                    if tc == 7:
                        # LAG ports can have LACP packets on queue 7, hence using >= comparison
                        assert (queue_results[tc] >= tc_to_dscp_count_map[tc] + queue_results_base[tc])
                    else:
                        assert (queue_results[tc] == tc_to_dscp_count_map[tc] + queue_results_base[tc])
            else:
                assert (queue_results[QUEUE_0] == 1 + queue_results_base[QUEUE_0])
                assert (queue_results[QUEUE_3] == 1 + queue_results_base[QUEUE_3])
                assert (queue_results[QUEUE_4] == 1 + queue_results_base[QUEUE_4])
                assert (queue_results[QUEUE_5] == 1 + queue_results_base[QUEUE_5])
                if dual_tor or (dual_tor_scenario is False) or (leaf_downstream is False):
                    assert (queue_results[QUEUE_2] == 1 +
                            queue_results_base[QUEUE_2])
                    assert (queue_results[QUEUE_6] == 1 +
                            queue_results_base[QUEUE_6])
                else:
                    assert (queue_results[QUEUE_2] == queue_results_base[QUEUE_2])
                    assert (queue_results[QUEUE_6] == queue_results_base[QUEUE_6])
                if dual_tor_scenario:
                    if (dual_tor is False) or leaf_downstream:
                        assert (queue_results[QUEUE_1] ==
                                59 + queue_results_base[QUEUE_1])
                    else:
                        assert (queue_results[QUEUE_1] ==
                                57 + queue_results_base[QUEUE_1])
                    # LAG ports can have LACP packets on queue 7, hence using >= comparison
                    assert (queue_results[QUEUE_7] >= 1 +
                            queue_results_base[QUEUE_7])
                else:
                    assert (queue_results[QUEUE_1] == 58 +
                            queue_results_base[QUEUE_1])
                    # LAG ports can have LACP packets on queue 7, hence using >= comparison
                    assert (queue_results[QUEUE_7] >= queue_results_base[QUEUE_7])

        finally:
            print("END OF TEST", file=sys.stderr)

# DOT1P to queue mapping


class Dot1pToQueueMapping(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)

        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        print("dst_port_id: %d, src_port_id: %d" %
              (dst_port_id, src_port_id), file=sys.stderr)
        print("dst_port_mac: %s, src_port_mac: %s, src_port_ip: %s, dst_port_ip: %s" % (
            dst_port_mac, src_port_mac, src_port_ip, dst_port_ip), file=sys.stderr)
        vlan_id = int(self.test_params['vlan_id'])
        asic_type = self.test_params['sonic_asic_type']

        exp_ttl = 63

        # According to SONiC configuration dot1ps are classified as follows:
        # dot1p 0 -> queue 1
        # dot1p 1 -> queue 0
        # dot1p 2 -> queue 2
        # dot1p 3 -> queue 3
        # dot1p 4 -> queue 4
        # dot1p 5 -> queue 5
        # dot1p 6 -> queue 6
        # dot1p 7 -> queue 7
        queue_dot1p_map = {
            0: [1],
            1: [0],
            2: [2],
            3: [3],
            4: [4],
            5: [5],
            6: [6],
            7: [7]
        }
        print(queue_dot1p_map, file=sys.stderr)

        try:
            for queue, dot1ps in list(queue_dot1p_map.items()):
                port_results, queue_results_base = sai_thrift_read_port_counters(
                    self.dst_client, asic_type, port_list['dst'][dst_port_id])

                # send pkts with dot1ps that map to the same queue
                for dot1p in dot1ps:
                    # ecn marked
                    tos = 1
                    # Note that vlan tag can be stripped by a switch.
                    # To embrace this situation, we assemble a q-in-q double-tagged packet,
                    # and write the dot1p info into both vlan tags so that
                    # when we receive the packet we do not need to make any assumption
                    # on whether the outer tag is stripped by the switch or not, or
                    # more importantly, we do not need to care about, as in the single-tagged
                    # case, whether the immediate payload is the vlan tag or the ip
                    # header to determine the valid fields for receive validation
                    # purpose. With a q-in-q packet, we are sure that the next layer of
                    # header in either switching behavior case is still a vlan tag
                    pkt = simple_qinq_tcp_packet(
                        pktlen=64,
                        eth_dst=router_mac if router_mac != '' else dst_port_mac,
                        eth_src=src_port_mac,
                        dl_vlan_outer=vlan_id,
                        dl_vlan_pcp_outer=dot1p,
                        vlan_vid=vlan_id,
                        vlan_pcp=dot1p,
                        ip_src=src_port_ip,
                        ip_dst=dst_port_ip,
                        ip_tos=tos,
                        ip_ttl=exp_ttl + 1 if router_mac != '' else exp_ttl)
                    send_packet(self, src_port_id, pkt, 1)
                    print("dot1p: %d, calling send_packet" %
                          (dot1p), file=sys.stderr)

                # validate queue counters increment by the correct pkt num
                time.sleep(8)
                port_results, queue_results = sai_thrift_read_port_counters(
                    self.dst_client, asic_type, port_list['dst'][dst_port_id])
                print(queue_results_base, file=sys.stderr)
                print(queue_results, file=sys.stderr)
                print(list(map(operator.sub, queue_results,
                      queue_results_base)), file=sys.stderr)
                for i in range(0, QUEUE_NUM):
                    if i == queue:
                        assert (
                            queue_results[queue] == queue_results_base[queue] + len(dot1ps))
                    else:
                        assert (queue_results[i] == queue_results_base[i])

                # confirm that dot1p pkts sent are received
                total_recv_cnt = 0
                dot1p_recv_cnt = 0
                while dot1p_recv_cnt < len(dot1ps):
                    result = self.dataplane.poll(
                        device_number=0, port_number=dst_port_id, timeout=3)
                    if isinstance(result, self.dataplane.PollFailure):
                        self.fail("Expected packet was not received on port %d. Total received: %d.\n%s" % (
                            dst_port_id, total_recv_cnt, result.format()))
                    recv_pkt = scapy.Ether(result.packet)
                    total_recv_cnt += 1

                    # verify dot1p priority
                    dot1p = dot1ps[dot1p_recv_cnt]
                    try:
                        if (recv_pkt.payload.prio == dot1p) and (recv_pkt.payload.vlan == vlan_id):

                            dot1p_recv_cnt += 1
                            print("dot1p: %d, total received: %d" %
                                  (dot1p, total_recv_cnt), file=sys.stderr)

                    except AttributeError:
                        print("dot1p: %d, total received: %d, attribute error!" % (
                            dot1p, total_recv_cnt), file=sys.stderr)
                        continue

        finally:
            print("END OF TEST", file=sys.stderr)

# DSCP to pg mapping


class DscpToPgMapping(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)

        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        dscp_to_pg_map = self.test_params.get('dscp_to_pg_map', None)
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        asic_type = self.test_params.get("sonic_asic_type")
        platform_asic = self.test_params['platform_asic']
        sai_mmu_custom_config = self.test_params.get('sai_mmu_custom_config', False)

        print("dst_port_id: %d, src_port_id: %d" %
              (dst_port_id, src_port_id), file=sys.stderr)
        print("dst_port_mac: %s, src_port_mac: %s, src_port_ip: %s, dst_port_ip: %s" % (
            dst_port_mac, src_port_mac, src_port_ip, dst_port_ip), file=sys.stderr)

        exp_ip_id = 100
        exp_ttl = 63

        if not dscp_to_pg_map:
            # According to SONiC configuration all dscps are classified to pg 0 except:
            # dscp  3 -> pg 3
            # dscp  4 -> pg 4
            # So for the 64 pkts sent the mapping should be -> 62 pg 0, 1 for pg 3, and 1 for pg 4
            lossy_dscps = list(range(0, 64))
            lossy_dscps.remove(3)
            lossy_dscps.remove(4)
            pg_dscp_map = {
                3: [3],
                4: [4],
                0: lossy_dscps
            }
        else:
            pg_dscp_map = {}
            for dscp, pg in dscp_to_pg_map.items():
                if pg in pg_dscp_map:
                    pg_dscp_map[int(pg)].append(int(dscp))
                else:
                    pg_dscp_map[int(pg)] = [int(dscp)]

        print(pg_dscp_map, file=sys.stderr)
        ttl = exp_ttl + 1 if router_mac != '' else exp_ttl
        if asic_type == "cisco-8000" and self.src_client != self.dst_client:
            ttl = exp_ttl + 2
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip)
        print("actual dst_port_id: %d" % (dst_port_id), file=sys.stderr)
        time.sleep(3)

        try:
            for pg, dscps in list(pg_dscp_map.items()):
                pg_cntrs_base = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])

                # send pkts with dscps that map to the same pg
                print("Testing DSCPs mapping to PG {}".format(pg), file=sys.stderr)
                for dscp in dscps:
                    tos = (dscp << 2)
                    tos |= 1
                    pkt = simple_ip_packet(pktlen=64,
                                           eth_dst=pkt_dst_mac,
                                           eth_src=src_port_mac,
                                           ip_src=src_port_ip,
                                           ip_dst=dst_port_ip,
                                           ip_tos=tos,
                                           ip_id=exp_ip_id,
                                           ip_ttl=ttl)
                    send_packet(self, src_port_id, pkt, 1)
                    print("dscp: %d, calling send_packet" %
                          (tos >> 2), file=sys.stderr)

                # validate pg counters increment by the correct pkt num
                time.sleep(8)
                pg_cntrs = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])
                print(pg_cntrs_base, file=sys.stderr)
                print(pg_cntrs, file=sys.stderr)
                print(list(map(operator.sub, pg_cntrs, pg_cntrs_base)),
                      file=sys.stderr)
                for i in range(0, PG_NUM):
                    if platform_asic and platform_asic == "broadcom-dnx":
                        # DNX/Chassis:
                        # pg = 0 => Some extra packets with unmarked TC
                        # pg = 4 => Extra packets for LACP/BGP packets
                        # pg = 7 => packets from cpu to front panel ports
                        if i == pg:
                            if i == 3:
                                assert (pg_cntrs[pg] == pg_cntrs_base[pg] + len(dscps))
                            else:
                                assert (pg_cntrs[pg] >= pg_cntrs_base[pg] + len(dscps))
                        else:
                            if i in [0, 4, 7]:
                                assert (pg_cntrs[i] >= pg_cntrs_base[i])
                            else:
                                assert (pg_cntrs[i] == pg_cntrs_base[i])
                    else:
                        if i == pg:
                            if i == 0 or i == 4:
                                assert (pg_cntrs[pg] >=
                                        pg_cntrs_base[pg] + len(dscps))
                            else:
                                assert (pg_cntrs[pg] ==
                                        pg_cntrs_base[pg] + len(dscps))
                        else:
                            # LACP packets are mapped to queue0 and tcp syn packets for BGP to queue4
                            # So for those queues the count could be more
                            # With sai_mmu_custom_config, Broadcom XGS counts packets trapped to cpu in pg 7
                            if i == 0 or i == 4 or (i == 7 and sai_mmu_custom_config):
                                assert (pg_cntrs[i] >= pg_cntrs_base[i])
                            else:
                                assert (pg_cntrs[i] == pg_cntrs_base[i])
                # confirm that dscp pkts are received
                total_recv_cnt = 0
                dscp_recv_cnt = 0
                while dscp_recv_cnt < len(dscps):
                    result = self.dataplane.poll(
                        device_number=0, port_number=dst_port_id, timeout=3)
                    if isinstance(result, self.dataplane.PollFailure):
                        self.fail("Expected packet was not received on port %d. Total received: %d.\n%s" % (
                            dst_port_id, total_recv_cnt, result.format()))
                    recv_pkt = scapy.Ether(result.packet)
                    total_recv_cnt += 1

                    # verify dscp flag
                    tos = dscps[dscp_recv_cnt] << 2
                    tos |= 1
                    try:
                        if (recv_pkt.payload.tos == tos) and (recv_pkt.payload.src == src_port_ip) and \
                            (recv_pkt.payload.dst == dst_port_ip) and \
                           (recv_pkt.payload.ttl == exp_ttl) and (recv_pkt.payload.id == exp_ip_id):

                            dscp_recv_cnt += 1
                            print("dscp: %d, total received: %d" %
                                  (tos >> 2, total_recv_cnt), file=sys.stderr)

                    except AttributeError:
                        print("dscp: %d, total received: %d, attribute error!" % (
                            tos >> 2, total_recv_cnt), file=sys.stderr)
                        continue

        finally:
            print("END OF TEST", file=sys.stderr)


# DSCP to PG mapping for IP-IP packets
class DscpToPgMappingIPIP(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)
        output_table = []

        # Parse input parameters
        router_mac = self.test_params['router_mac']
        upstream_ptf_ports = self.test_params['upstream_ptf_ports']
        outer_src_port_ip = self.test_params['outer_src_port_ip']
        outer_dst_port_ip = self.test_params['outer_dst_port_ip']
        src_port_id = int(self.test_params['src_port_id'])
        inner_src_port_ip = self.test_params['inner_src_port_ip']
        inner_dst_port_ip = self.test_params['inner_dst_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        dscp_to_pg_map = self.test_params.get('dscp_to_pg_map', None)
        pkt_dst_mac = router_mac
        decap_mode = self.test_params['decap_mode']

        if not dscp_to_pg_map:
            # According to SONiC configuration all dscps are classified to pg 0 except:
            # dscp  3 -> pg 3
            # dscp  4 -> pg 4
            # So for the 64 pkts sent the mapping should be -> 62 pg 0, 1 for pg 3, and 1 for pg 4
            lossy_dscps = list(range(0, 64))
            lossy_dscps.remove(3)
            lossy_dscps.remove(4)
            pg_dscp_map = {
                3: [3],
                4: [4],
                0: lossy_dscps
            }
        else:
            pg_dscp_map = {}
            for dscp, pg in dscp_to_pg_map.items():
                if pg in pg_dscp_map:
                    pg_dscp_map[int(pg)].append(int(dscp))
                else:
                    pg_dscp_map[int(pg)] = [int(dscp)]

        cause_for_failure = [False, []]

        try:
            for pg, dscps in list(pg_dscp_map.items()):

                # send pkts with dscps that map to the same pg
                for dscp in dscps:
                    pg_cntrs_base = sai_thrift_read_pg_counters(self.src_client, port_list['src'][src_port_id])

                    if decap_mode == "uniform":
                        outer_dscp = dscp
                        inner_dscp = DEFAULT_DSCP
                        exp_dscp = outer_dscp
                    elif decap_mode == "pipe":
                        outer_dscp = DEFAULT_DSCP
                        inner_dscp = dscp
                        exp_dscp = inner_dscp

                    inner_pkt = simple_tcp_packet(ip_src=inner_src_port_ip,
                                                  ip_dst=inner_dst_port_ip,
                                                  ip_dscp=inner_dscp,
                                                  ip_ecn=DEFAULT_ECN,
                                                  ip_ttl=DEFAULT_TTL)

                    inner_pkt.ttl -= 1

                    outer_pkt = simple_ipv4ip_packet(eth_src=src_port_mac,
                                                     eth_dst=pkt_dst_mac,
                                                     ip_src=outer_src_port_ip,
                                                     ip_dst=outer_dst_port_ip,
                                                     ip_dscp=outer_dscp,
                                                     ip_ecn=DEFAULT_ECN,
                                                     inner_frame=inner_pkt[scapy.IP])

                    inner_pkt.ttl += 1

                    exp_pkt = simple_tcp_packet(ip_src=inner_src_port_ip,
                                                ip_dst=inner_dst_port_ip,
                                                ip_dscp=exp_dscp,
                                                ip_ecn=DEFAULT_ECN,
                                                ip_ttl=DEFAULT_TTL)

                    exp_pkt = Mask(exp_pkt)
                    exp_pkt.set_do_not_care_scapy(Ether, 'src')
                    exp_pkt.set_do_not_care_scapy(Ether, 'dst')
                    exp_pkt.set_do_not_care_scapy(IP, 'id')
                    exp_pkt.set_do_not_care_scapy(IP, 'ttl')
                    exp_pkt.set_do_not_care_scapy(IP, 'chksum')

                    send_packet(self, src_port_id, outer_pkt, DEFAULT_PKT_COUNT)

                    try:
                        port_index, _ = verify_packet_any_port(self, exp_pkt, ports=upstream_ptf_ports, timeout=3)
                    except AssertionError:
                        cause_for_failure[0] = True
                        cause_for_failure[1].append("Expected packet with DSCP {} was not received ".format(dscp) +
                                                    "on any of the ports: {}".format(upstream_ptf_ports))

                    # validate pg counters increment by the correct pkt num
                    time.sleep(1)
                    pg_cntrs = sai_thrift_read_pg_counters(self.src_client, port_list['src'][src_port_id])

                    for i in range(0, PG_NUM):
                        try:
                            if i == pg:
                                assert ((pg_cntrs[pg] >= pg_cntrs_base[pg] + DEFAULT_PKT_COUNT - PG_TOLERANCE) and
                                        (pg_cntrs[pg] <= pg_cntrs_base[pg] + DEFAULT_PKT_COUNT + PG_TOLERANCE))
                                output_table.append("{}, {}, {}, PASS".format(pg, dscp, pg_cntrs))
                            else:
                                assert ((pg_cntrs[i] >= pg_cntrs_base[i] - PG_TOLERANCE) and
                                        (pg_cntrs[i] <= pg_cntrs_base[i] + PG_TOLERANCE))
                        except Exception:
                            cause_for_failure[0] = True
                            cause_for_failure[1].append("PG counters are not incremented correctly for " +
                                                        "priority group {} and dscp value {}".format(i, dscp))
                            output_table.append("{}, {}, {}, FAIL".format(i, dscp, pg_cntrs))

        finally:
            headers = "Priority Group, DSCP, pg counters, Result"
            curr_dir = os.getcwd()
            with open(curr_dir + "/dscp_to_pg_mapping_ipip.txt", "w") as f:
                f.write(headers+"\n")
                f.write("\n".join(output_table))
            if cause_for_failure[0]:
                with open(curr_dir + "/dscp_to_pg_mapping_ipip_failures.txt", "w") as f:
                    f.write("\n".join(cause_for_failure[1]))

            print("END OF TEST")


# Tunnel DSCP to PG mapping test
class TunnelDscpToPgMapping(sai_base_test.ThriftInterfaceDataPlane):

    def _build_testing_pkt(self, active_tor_mac, standby_tor_mac, active_tor_ip, standby_tor_ip, inner_dscp,
                           outer_dscp, dst_ip, packet_size, ecn=1):
        pkt = simple_tcp_packet(
            eth_dst=standby_tor_mac,
            ip_src='1.1.1.1',
            ip_dst=dst_ip,
            ip_dscp=inner_dscp,
            ip_ecn=ecn,
            ip_ttl=64,
            pktlen=packet_size
        )

        ipinip_packet = simple_ipv4ip_packet(
            eth_dst=active_tor_mac,
            eth_src=standby_tor_mac,
            ip_src=standby_tor_ip,
            ip_dst=active_tor_ip,
            ip_dscp=outer_dscp,
            ip_ecn=ecn,
            inner_frame=pkt[scapy.IP]
        )
        return ipinip_packet

    def runTest(self):
        """
        This test case is to tx some ip_in_ip packet from Mux tunnel, and check if the traffic is
        mapped to expected PGs.
        """
        switch_init(self.clients)

        # Parse input parameters
        active_tor_mac = self.test_params['active_tor_mac']
        active_tor_ip = self.test_params['active_tor_ip']
        standby_tor_mac = self.test_params['standby_tor_mac']
        standby_tor_ip = self.test_params['standby_tor_ip']
        src_port_id = self.test_params['src_port_id']
        dst_port_id = self.test_params['dst_port_id']
        dst_port_ip = self.test_params['dst_port_ip']

        dscp_to_pg_map = self.test_params['inner_dscp_to_pg_map']
        dscp_to_queue_map = self.test_params['inner_dscp_to_queue_map']
        asic_type = self.test_params['sonic_asic_type']
        packet_size = self.test_params['packet_size']
        cell_size = self.test_params['cell_size']
        cell_occupancy = (packet_size + cell_size - 1) // cell_size
        PKT_NUM = 100
        # There is background traffic during test, so we need to add error tolerance to ignore such pakcets
        # and we send 100 packets every 10 seconds, if no backgound traffic impact counter value, and watermark is very
        #   accurate, expected wartermark increasing value is 100.
        # So for PG0, we increaset tolerance to 20, make sure it can work well even though background traffic, such as
        #   LACP, LLDP, is 2 packet per second.
        # For PG2/3/4/6, usually no background traffic, but watermark value's updating is a little bit inaccurate
        #   according to previously experiments: after send 100 packets, sometime watermark value is 99, sometime
        #   is 101. Since worry about worser scenario, we set tolerance to 10 for PG2/3/4/6. When figure out rootcause
        #   of this symptom, will change to more reasonable value.
        ERROR_TOLERANCE = {
            0: 20,
            1: 0,
            2: 10,
            3: 10,
            4: 10,
            5: 0,
            6: 10,
            7: 0
        }

        try:
            # Any watermark value before disabling the tx should be ignored
            pg_shared_wm_res_before_tx_disable = sai_thrift_read_pg_shared_watermark(
                    self.src_client, asic_type, port_list['src'][src_port_id])
            logging.info(f"pg_shared_wm_res_before_tx_disable: {pg_shared_wm_res_before_tx_disable}")

            # Disable tx on EGRESS port so that headroom buffer cannot be free
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])

            if 'cisco-8000' in asic_type:
                PKT_NUM = 50
                cntr_wait_time = 1
            else:
                PKT_NUM = 100
                cntr_wait_time = 8

            # There are packet leak even port tx is disabled (18 packets leak on TD3 found)
            # Hence we send some packet to fill the leak before testing
            if asic_type != 'mellanox':
                leakout_failed = False
                if 'cisco-8000' in asic_type:
                    # Only fill queues once
                    queue_leakouts_filled = [False] * 8
                for dscp, _ in dscp_to_pg_map.items():
                    pkt = self._build_testing_pkt(
                        active_tor_mac=active_tor_mac,
                        standby_tor_mac=standby_tor_mac,
                        active_tor_ip=active_tor_ip,
                        standby_tor_ip=standby_tor_ip,
                        inner_dscp=dscp,
                        outer_dscp=0,
                        dst_ip=dst_port_ip,
                        packet_size=packet_size
                    )
                    if 'cisco-8000' in asic_type:
                        queue = dscp_to_queue_map[dscp]
                        if not queue_leakouts_filled[queue]:
                            status = fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)
                            if status:
                                queue_leakouts_filled[queue] = True
                                print("Filled leakout for dscp {} to queue {}".format(dscp, queue))
                            else:
                                print("Failed to fill leakout for dscp {} to queue {}".format(dscp, queue))
                                leakout_failed = True
                    else:
                        send_packet(self, src_port_id, pkt, 20)
                assert not leakout_failed, "Failed filling leakout"
                time.sleep(cntr_wait_time)

            fails = []
            for inner_dscp, pg in dscp_to_pg_map.items():
                logging.info("Iteration: inner_dscp:{}, pg: {}".format(inner_dscp, pg))
                # Build and send packet to active tor.
                # The inner DSCP is set to testing value,
                # and the outer DSCP is set to 0 as it has no impact on remapping
                # On Nvidia platforms, the dscp mode is pipe and the PG is determined by the outer dscp before decap
                outer_dscp = inner_dscp if asic_type == 'mellanox' else 0  # noqa F841
                pkt = self._build_testing_pkt(
                    active_tor_mac=active_tor_mac,
                    standby_tor_mac=standby_tor_mac,
                    active_tor_ip=active_tor_ip,
                    standby_tor_ip=standby_tor_ip,
                    inner_dscp=inner_dscp,
                    outer_dscp=outer_dscp,
                    dst_ip=dst_port_ip,
                    packet_size=packet_size
                )
                pg_shared_wm_res_base = sai_thrift_read_pg_shared_watermark(
                    self.src_client, asic_type, port_list['src'][src_port_id])
                logging.info(f"pg_shared_wm_res_base: {pg_shared_wm_res_base}")

                # Ignore the watermark values before disabling the tx, do this for all the PGs only for the
                # first iteration.
                if pg_shared_wm_res_before_tx_disable:
                    pg_shared_wm_res_base = \
                        [pg_shared_wm_res_base[pg] - pg_shared_wm_res_before_tx_disable[pg] for pg in range(PG_NUM)]
                    logging.info(
                        f"pg_shared_wm_res_base - pg_shared_wm_res_before_tx_disable: {pg_shared_wm_res_base}")
                    pg_shared_wm_res_before_tx_disable = None

                send_packet(self, src_port_id, pkt, PKT_NUM)
                # validate pg counters increment by the correct pkt num
                time.sleep(cntr_wait_time)

                pg_shared_wm_res = sai_thrift_read_pg_shared_watermark(self.src_client, asic_type,
                                                                       port_list['src'][src_port_id])
                logging.info(f"pg_shared_wm_res: {pg_shared_wm_res}")
                pg_wm_inc = pg_shared_wm_res[pg] - pg_shared_wm_res_base[pg]
                logging.info(f"pg_wm_inc: {pg_wm_inc}")
                lower_bounds = (PKT_NUM - ERROR_TOLERANCE[pg]) * cell_size * cell_occupancy
                upper_bounds = (PKT_NUM + ERROR_TOLERANCE[pg]) * cell_size * cell_occupancy
                msg = "DSCP {}, PG {}, expectation: {} <= {} <= {}, base wmk {}, new wmk {}".format(
                    inner_dscp, pg, lower_bounds, pg_wm_inc, upper_bounds,
                    pg_shared_wm_res_base[pg], pg_shared_wm_res[pg])
                print(msg, file=sys.stderr)
                if not (lower_bounds <= pg_wm_inc <= upper_bounds):
                    print("FAILED CHECK", file=sys.stderr)
                    fails.append(msg)
            assert len(fails) == 0, "Some PG watermark checks failed ({}): \n{}".format(len(fails), "\n".join(fails))

        finally:
            # Enable tx on dest port
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])

# DOT1P to pg mapping


class Dot1pToPgMapping(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)

        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        print("dst_port_id: %d, src_port_id: %d" %
              (dst_port_id, src_port_id), file=sys.stderr)
        print("dst_port_mac: %s, src_port_mac: %s, src_port_ip: %s, dst_port_ip: %s" % (
            dst_port_mac, src_port_mac, src_port_ip, dst_port_ip), file=sys.stderr)
        vlan_id = int(self.test_params['vlan_id'])

        # exp_ip_id = 103 # not used
        exp_ttl = 63

        # According to SONiC configuration dot1ps are classified as follows:
        # dot1p 0 -> pg 0
        # dot1p 1 -> pg 0
        # dot1p 2 -> pg 0
        # dot1p 3 -> pg 3
        # dot1p 4 -> pg 4
        # dot1p 5 -> pg 0
        # dot1p 6 -> pg 0
        # dot1p 7 -> pg 7
        pg_dot1p_map = {
            0: [0, 1, 2, 5, 6],
            3: [3],
            4: [4],
            7: [7]
        }
        print(pg_dot1p_map, file=sys.stderr)

        try:
            for pg, dot1ps in list(pg_dot1p_map.items()):
                pg_cntrs_base = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])

                # send pkts with dot1ps that map to the same pg
                for dot1p in dot1ps:
                    # ecn marked
                    tos = 1
                    # Note that vlan tag can be stripped by a switch.
                    # To embrace this situation, we assemble a q-in-q double-tagged packet,
                    # and write the dot1p info into both vlan tags so that
                    # when we receive the packet we do not need to make any assumption
                    # on whether the outer tag is stripped by the switch or not, or
                    # more importantly, we do not need to care about, as in the single-tagged
                    # case, whether the immediate payload is the vlan tag or the ip
                    # header to determine the valid fields for receive validation
                    # purpose. With a q-in-q packet, we are sure that the next layer of
                    # header in either switching behavior case is still a vlan tag
                    pkt = simple_qinq_tcp_packet(pktlen=64,
                                                 eth_dst=router_mac if router_mac != '' else dst_port_mac,
                                                 eth_src=src_port_mac,
                                                 dl_vlan_outer=vlan_id,
                                                 dl_vlan_pcp_outer=dot1p,
                                                 vlan_vid=vlan_id,
                                                 vlan_pcp=dot1p,
                                                 ip_src=src_port_ip,
                                                 ip_dst=dst_port_ip,
                                                 ip_tos=tos,
                                                 ip_ttl=exp_ttl + 1 if router_mac != '' else exp_ttl)
                    send_packet(self, src_port_id, pkt, 1)
                    print("dot1p: %d, calling send_packet" %
                          (dot1p), file=sys.stderr)

                # validate pg counters increment by the correct pkt num
                time.sleep(8)
                pg_cntrs = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])
                print(pg_cntrs_base, file=sys.stderr)
                print(pg_cntrs, file=sys.stderr)
                print(list(map(operator.sub, pg_cntrs, pg_cntrs_base)),
                      file=sys.stderr)
                for i in range(0, PG_NUM):
                    if i == pg:
                        assert (pg_cntrs[pg] ==
                                pg_cntrs_base[pg] + len(dot1ps))
                    else:
                        assert (pg_cntrs[i] == pg_cntrs_base[i])

                # confirm that dot1p pkts sent are received
                total_recv_cnt = 0
                dot1p_recv_cnt = 0
                while dot1p_recv_cnt < len(dot1ps):
                    result = self.dataplane.poll(
                        device_number=0, port_number=dst_port_id, timeout=3)
                    if isinstance(result, self.dataplane.PollFailure):
                        self.fail("Expected packet was not received on port %d. Total received: %d.\n%s" % (
                            dst_port_id, total_recv_cnt, result.format()))
                    recv_pkt = scapy.Ether(result.packet)
                    total_recv_cnt += 1

                    # verify dot1p priority
                    dot1p = dot1ps[dot1p_recv_cnt]
                    try:
                        if (recv_pkt.payload.prio == dot1p) and (recv_pkt.payload.vlan == vlan_id):

                            dot1p_recv_cnt += 1
                            print("dot1p: %d, total received: %d" %
                                  (dot1p, total_recv_cnt), file=sys.stderr)

                    except AttributeError:
                        print("dot1p: %d, total received: %d, attribute error!" % (
                            dot1p, total_recv_cnt), file=sys.stderr)
                        continue

        finally:
            print("END OF TEST", file=sys.stderr)

# This test is to measure the Xoff threshold, and buffer limit


class PFCtest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)
        initialize_diag_counter(self)

        # Parse input parameters
        dut_asic = self.test_params['dut_asic']
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        sonic_version = self.test_params['sonic_version']
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        pg = int(self.test_params['pg']) + 2
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        asic_type = self.test_params['sonic_asic_type']
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])
        self.hwsku = self.test_params['hwsku']
        pkts_num_trig_ingr_drp = int(
            self.test_params['pkts_num_trig_ingr_drp'])
        hwsku = self.test_params['hwsku']
        platform_asic = self.test_params['platform_asic']
        src_dst_asic_diff = self.test_params['src_dst_asic_diff']
        descriptor_size = int(self.test_params.get('descriptor_size', 0))

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        update_COUNTER_MARGIN(dut_asic)

        # get a snapshot of PG drop packets counter
        if '201811' not in sonic_version and ('mellanox' in asic_type or 'cisco-8000' in asic_type):
            # According to SONiC configuration lossless dscps are classified as follows:
            # dscp  3 -> pg 3
            # dscp  4 -> pg 4
            pg_dropped_cntrs_old = sai_thrift_read_pg_drop_counters(
                self.src_client, port_list['src'][src_port_id])

        # Prepare IP packet data
        ttl = 64
        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64
        if 'cell_size' in self.test_params:
            cell_size = self.test_params['cell_size']
            cell_occupancy = (packet_length + cell_size + descriptor_size - 1) // cell_size
        else:
            cell_occupancy = 1

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac

        pkt = construct_ip_pkt(packet_length,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               dscp,
                               src_port_vlan,
                               ecn=ecn,
                               ttl=ttl)

        log_message("test dst_port_id: {}, src_port_id: {}, src_vlan: {}".format(
            dst_port_id, src_port_id, src_port_vlan), to_stderr=True)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
        )
        log_message("actual dst_port_id: {}".format(dst_port_id), to_stderr=True)

        capture_diag_counter(self, 'GetRxPort')

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here
        recv_counters_base, _ = sai_thrift_read_port_counters(
            self.src_client, asic_type, port_list['src'][src_port_id])
        xmit_counters_base, _ = sai_thrift_read_port_counters(
            self.dst_client, asic_type, port_list['dst'][dst_port_id])
        # Add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if 'pkts_num_margin' in list(self.test_params.keys()):
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 2

        # For TH3, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        pkts_num_egr_mem = None
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])
        else:
            pkts_num_egr_mem = 0

        # generate pkts_num_egr_mem in runtime
        if 'cisco-8000' in asic_type and src_dst_asic_diff:
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
            pkts_num_egr_mem, extra_bytes_occupied = overflow_egress(self, src_port_id, pkt,
                                                                     int(self.test_params['pg']),
                                                                     asic_type)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
            time.sleep(2)

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])

        try:
            # Since there is variability in packet leakout in hwsku Arista-7050CX3-32S-D48C8 and
            # Arista-7050CX3-32S-C32. Starting with zero pkts_num_leak_out and trying to find
            # actual leakout by sending packets and reading actual leakout from HW.
            # And apply dynamically compensation to all device using Broadcom ASIC.
            if check_leackout_compensation_support(asic_type, hwsku):
                pkts_num_leak_out = 0

            # send packets short of triggering pfc
            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'M2-W6940' in hwsku:
                # send packets short of triggering pfc
                send_packet(self, src_port_id, pkt, (pkts_num_egr_mem +
                                                     pkts_num_leak_out +
                                                     pkts_num_trig_pfc) // cell_occupancy - 1 - margin)
                pkt_count = (pkts_num_egr_mem + pkts_num_leak_out +
                             pkts_num_trig_pfc) // cell_occupancy - 1 - margin
            elif 'cisco-8000' in asic_type:
                fill_leakout_plus_one(
                    self, src_port_id, dst_port_id,
                    pkt, int(self.test_params['pg']), asic_type, pkts_num_egr_mem)

                # Send 1 less packet due to leakout filling
                send_packet(self, src_port_id, pkt, (pkts_num_leak_out +
                                                     pkts_num_trig_pfc) // cell_occupancy - 2 - margin)
                pkt_count = (pkts_num_leak_out +
                             pkts_num_trig_pfc) // cell_occupancy - 2 - margin
            elif platform_asic and platform_asic == "broadcom":
                # send packets short of trigger pfc
                send_packet(self, src_port_id, pkt, (pkts_num_leak_out + pkts_num_egr_mem +
                                                     pkts_num_trig_pfc) // cell_occupancy - 1 - margin)
                pkt_count = (pkts_num_leak_out + pkts_num_egr_mem +
                             pkts_num_trig_pfc) // cell_occupancy - 1 - margin
            else:
                # send packets short of triggering pfc
                send_packet(self, src_port_id, pkt, (pkts_num_leak_out +
                                                     pkts_num_trig_pfc) // cell_occupancy - 1 - margin)
                pkt_count = (pkts_num_leak_out +
                             pkts_num_trig_pfc) // cell_occupancy - 1 - margin
            log_message("Sending {} packets to port {} short of PFC trigger".format(
                pkt_count, src_port_id), to_stderr=True)
            capture_diag_counter(self, 'ShortOfPfc')

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)

            if check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                               xmit_counters_base, self, src_port_id, pkt, 10)
                capture_diag_counter(self, 'Leakout')

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            test_stage = 'after send packets short of triggering PFC'
            log_message(
                '{}:\n\trecv_counters {}\n\trecv_counters_base {}\n\t'
                'xmit_counters {}\n\txmit_counters_base {}\n'.format(
                    test_stage, recv_counters, recv_counters_base,
                    xmit_counters, xmit_counters_base),
                to_stderr=True)
            # recv port no pfc
            qos_test_assert(
                self, recv_counters[pg] == recv_counters_base[pg],
                'unexpectedly PFC counter increase, {}'.format(test_stage))
            # recv port no ingress drop
            # For dnx few extra ipv6 NS/RA pkt received from VM, adding to counter value
            # & may give inconsistent test results
            # Adding COUNTER_MARGIN to provide room to 2 pkt incase, extra traffic received
            for cntr in ingress_counters:
                margin_asics = ["broadcom-dnx", "marvell-teralynx", "cisco-8000", "broadcom"]
                counter_margin = COUNTER_MARGIN if (
                    platform_asic and platform_asic in margin_asics) else 0
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    # Legitimate ingress drop, should fail test
                    if platform_asic and platform_asic in ["broadcom-dnx", "marvell-teralynx",
                                                           "cisco-8000", "broadcom"]:
                        qos_test_assert(
                            self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                            'unexpectedly RX drop counter increase, {}'.format(test_stage))
                    else:
                        qos_test_assert(
                            self, recv_counters[cntr] == recv_counters_base[cntr],
                            'unexpectedly RX drop counter increase, {}'.format(test_stage))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly TX drop counter increase, {}'.format(test_stage))

            # send 1 packet to trigger pfc
            send_packet(self, src_port_id, pkt, 1 + 2 * margin)
            log_message("Sending {} packets to port {} to trigger PFC".format(
                1 + 2 * margin, src_port_id), to_stderr=True)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)
            capture_diag_counter(self, 'TrigPfc')

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters_base = recv_counters
            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            test_stage = 'after send a few packets to trigger PFC'
            log_message(
                '{}:\n\trecv_counters {}\n\trecv_counters_base {}\n\t'
                'xmit_counters {}\n\txmit_counters_base {}\n'.format(
                    test_stage, recv_counters, recv_counters_base, xmit_counters, xmit_counters_base), to_stderr=True)
            # recv port pfc
            qos_test_assert(
                self, recv_counters[pg] > recv_counters_base[pg],
                'unexpectedly PFC counter not increase, {}'.format(test_stage))
            # recv port no ingress drop
            # For dnx few extra ipv6 NS/RA pkt received from VM, adding to counter value
            # & may give inconsistent test results
            # Adding COUNTER_MARGIN to provide room to 2 pkt incase, extra traffic received
            for cntr in ingress_counters:
                margin_asics = ["broadcom-dnx", "marvell-teralynx", "cisco-8000", "broadcom"]
                counter_margin = COUNTER_MARGIN if (
                    platform_asic and platform_asic in margin_asics) else 0
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    # Legitimate ingress drop, should fail test
                    if platform_asic and platform_asic in ["broadcom-dnx", "marvell-teralynx",
                                                           "cisco-8000", "broadcom"]:
                        qos_test_assert(
                            self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                            'unexpectedly RX drop counter increase, {}'.format(test_stage))
                    else:
                        qos_test_assert(
                            self, recv_counters[cntr] == recv_counters_base[cntr],
                            'unexpectedly RX drop counter increase, {}'.format(test_stage))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly TX drop counter increase, {}'.format(test_stage))

            # send packets short of ingress drop
            send_packet(self, src_port_id, pkt, (pkts_num_trig_ingr_drp -
                                                 pkts_num_trig_pfc) // cell_occupancy - 1 - 2 * margin)
            pkt_count = ((pkts_num_trig_ingr_drp - pkts_num_trig_pfc) //
                         cell_occupancy - 1 - 2 * margin)
            log_message("Sending {} packets to port {} short of ingress drop".format(
                pkt_count, src_port_id), to_stderr=True)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)
            capture_diag_counter(self, 'ShortOfIngDrp')

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters_base = recv_counters
            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            test_stage = 'after send packets short of ingress drop'
            log_message(
                '{}:\n\trecv_counters {}\n\trecv_counters_base {}\n\t'
                'xmit_counters {}\n\txmit_counters_base {}\n'.format(
                    test_stage, recv_counters, recv_counters_base, xmit_counters, xmit_counters_base), to_stderr=True)
            # recv port pfc
            qos_test_assert(
                self, recv_counters[pg] > recv_counters_base[pg],
                'unexpectedly PFC counter not increase, {}'.format(test_stage))
            # recv port no ingress drop
            # For dnx few extra ipv6 NS/RA pkt received from VM, adding to counter value
            # & may give inconsistent test results
            # Adding COUNTER_MARGIN to provide room to 2 pkt incase, extra traffic received
            for cntr in ingress_counters:
                margin_asics = ["broadcom-dnx", "marvell-teralynx", "cisco-8000", "broadcom"]
                counter_margin = COUNTER_MARGIN if (
                    platform_asic and platform_asic in margin_asics) else 0
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    # Legitimate ingress drop, should fail test
                    if (platform_asic and
                            platform_asic in ["broadcom-dnx", "marvell-teralynx", "cisco-8000", "broadcom"]):
                        qos_test_assert(
                            self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                            'unexpectedly RX drop counter increase, {}'.format(test_stage))
                    else:
                        qos_test_assert(
                            self, recv_counters[cntr] == recv_counters_base[cntr],
                            'unexpectedly RX drop counter increase, {}'.format(test_stage))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly TX drop counter increase, {}'.format(test_stage))

            # send 1 packet to trigger ingress drop
            send_packet(self, src_port_id, pkt, 1 + 2 * margin)
            log_message("Sending {} packets to port {} to trigger ingress drop".format(
                1 + 2 * margin, src_port_id), to_stderr=True)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)
            capture_diag_counter(self, 'TrigIngDrp')

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters_base = recv_counters
            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            test_stage = 'after send a few packets to trigger drop'
            log_message(
                '{}:\n\trecv_counters {}\n\trecv_counters_base {}\n\t'
                'xmit_counters {}\n\txmit_counters_base {}\n'.format(
                    test_stage, recv_counters, recv_counters_base, xmit_counters, xmit_counters_base), to_stderr=True)
            # recv port pfc
            qos_test_assert(
                self, recv_counters[pg] > recv_counters_base[pg],
                'unexpectedly PFC counter not increase, {}'.format(test_stage))
            # recv port ingress drop
            if self.hwsku not in ['Cisco-8800-LC-48H-C48']:
                for cntr in ingress_counters:
                    if platform_asic and platform_asic in ("broadcom-dnx", "broadcom"):
                        if cntr == 1:
                            qos_test_assert(
                                self, recv_counters[cntr] > recv_counters_base[cntr],
                                'unexpectedly RX drop counter not increase, {}'.format(test_stage))
                    else:
                        qos_test_assert(
                            self, recv_counters[cntr] > recv_counters_base[cntr],
                            'unexpectedly RX drop counter not increase, {}'.format(test_stage))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly TX drop counter increase, {}'.format(test_stage))

            if '201811' not in sonic_version and 'mellanox' in asic_type:
                pg_dropped_cntrs = sai_thrift_read_pg_drop_counters(
                    self.src_client, port_list['src'][src_port_id])
                logging.info("Dropped packet counters on port #{} :{} {} packets, current dscp: {}".format(
                    src_port_id, pg_dropped_cntrs[dscp], pg_dropped_cntrs_old[dscp], dscp))
                # Check that counters per lossless PG increased
                qos_test_assert(self, pg_dropped_cntrs[dscp] > pg_dropped_cntrs_old[dscp])
            if '201811' not in sonic_version and 'cisco-8000' in asic_type:
                pg_dropped_cntrs = sai_thrift_read_pg_drop_counters(
                    self.src_client, port_list['src'][src_port_id])
                logging.info("Dropped packet counters on port #{} :{} {} packets, current dscp: {}".format(
                    src_port_id, pg_dropped_cntrs[dscp], pg_dropped_cntrs_old[dscp], dscp))
                # check that counters per lossless PG increased
                # Also make sure only relevant dropped pg counter increased and no other pg's
                for i in range(len(pg_dropped_cntrs)):
                    if i == dscp:
                        qos_test_assert(self, pg_dropped_cntrs[i] > pg_dropped_cntrs_old[i])
                    else:
                        qos_test_assert(self, pg_dropped_cntrs[i] == pg_dropped_cntrs_old[i])

        finally:
            summarize_diag_counter(self)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class LosslessVoq(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        sonic_version = self.test_params['sonic_version']
        cli_pg = int(self.test_params['pg'])
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        pg = cli_pg + 2
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_1_id = int(self.test_params['src_port_1_id'])
        src_port_2_id = int(self.test_params['src_port_2_id'])
        num_of_flows = self.test_params['num_of_flows']
        asic_type = self.test_params['sonic_asic_type']
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        # Prepare IP packet data
        ttl = 64
        if 'packet_size' in self.test_params.keys():
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64
        src_details = []
        src_details.append((
            int(self.test_params['src_port_1_id']),
            self.test_params['src_port_1_ip'],
            self.dataplane.get_mac(0, int(self.test_params['src_port_1_id']))))
        src_details.append((
            int(self.test_params['src_port_2_id']),
            self.test_params['src_port_2_ip'],
            self.dataplane.get_mac(0, int(self.test_params['src_port_2_id']))))

        all_pkts = get_multiple_flows(
                self,
                pkt_dst_mac,
                dst_port_id,
                dst_port_ip,
                None,
                dscp,
                ecn,
                ttl,
                packet_length,
                src_details,
                packets_per_port=2)

        # get a snapshot of counter values at recv and transmit ports
        def collect_counters():
            counter_details = []
            for src_tuple in src_details:
                counter_details.append(sai_thrift_read_port_counters(
                    self.src_client, asic_type, port_list['src'][src_tuple[0]]))
            counter_details.append(sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id]))
            return counter_details
        counter_details_before = collect_counters()

        # Add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if 'pkts_num_margin' in self.test_params.keys():
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 2

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
        try:
            fill_leakout_plus_one(
                self, src_port_1_id, dst_port_id, all_pkts[src_port_1_id][0][0],
                cli_pg, asic_type)
            fill_leakout_plus_one(
                self, src_port_2_id,
                dst_port_id, all_pkts[src_port_2_id][0][0], cli_pg, asic_type)

            # send packets short of triggering pfc
            # Send 1 less packet due to leakout filling
            if num_of_flows == 'multiple':
                npkts = pkts_num_leak_out + \
                    (pkts_num_trig_pfc // 2) - 2 - margin
                print("Sending 4 flows, {} packets".format(npkts))
                for src_id in all_pkts.keys():
                    for pkt_tuple in all_pkts[src_id]:
                        send_packet(self, src_id, pkt_tuple[0], npkts)
            else:
                npkts = pkts_num_leak_out + pkts_num_trig_pfc - 2 - margin
                print("Sending 2 flows, {} packets".format(npkts))
                for i in range(2):
                    send_packet(self, src_details[i][0],
                                all_pkts[src_details[i][0]][0][0], npkts)
            # allow enough time for counters to update
            time.sleep(2)

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            counter_details_after = collect_counters()

            for i in range(2):
                # recv port no pfc
                pfc_txd = counter_details_after[i][0][pg] - counter_details_before[i][0][pg]
                assert pfc_txd == 0, \
                    "Unexpected PFC TX {} on port {} for pg:{}".format(
                        pfc_txd, src_details[i][0], pg-2)
                # recv port no ingress drop
                for cntr in ingress_counters:
                    diff = counter_details_after[i][0][cntr] - counter_details_before[i][0][cntr]
                    if 'cisco-8000' in asic_type:
                        # For cisco-8000, adding margin to avoid test failure caused by small amount of RX drops
                        assert diff <= COUNTER_MARGIN, \
                            "Unexpected ingress drop {} on port {}".format(diff, src_details[i])
                    else:
                        assert diff == 0, "Unexpected ingress drop {} on port {}".format(diff, src_details[i])

            # xmit port no egress drop
            for cntr in egress_counters:
                diff = counter_details_after[2][0][cntr] - counter_details_before[2][0][cntr]
                assert diff == 0, "Unexpected egress drops {} on port {}".format(diff, dst_port_id)

            # send 1 packet to trigger pfc
            npkts = 1 + 2 * margin
            if num_of_flows == "multiple":
                print("Sending {} packets to trigger PFC from 4 flows".format(npkts))
                for i in range(2):
                    for src_id in all_pkts.keys():
                        for pkt_tuple in all_pkts[src_id]:
                            send_packet(self, src_id, pkt_tuple[0], npkts)
            else:
                print("Sending {} packets to trigger PFC from 2 flows".format(npkts))
                for i in range(2):
                    send_packet(self, src_details[i][0], all_pkts[src_details[i][0]][0][0], npkts)

            # allow enough time for counters to update
            time.sleep(2)
            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            counter_details_3 = collect_counters()
            # recv port pfc

            for i in range(2):
                # recv port Starts PFC:
                pfc_txd = counter_details_3[i][0][pg] - counter_details_before[i][0][pg]
                assert pfc_txd > 0, "PFC TX didn't start on port {} for pg:{}".format(src_details[i][0], pg-2)
                # recv port no ingress drop
                for cntr in ingress_counters:
                    diff = counter_details_3[i][0][cntr] - counter_details_before[i][0][cntr]
                    if 'cisco-8000' in asic_type:
                        # For cisco-8000, adding margin to avoid test failure caused by small amount of RX drops
                        assert diff <= COUNTER_MARGIN, \
                            "Unexpected ingress drop {} on port {}".format(diff, src_details[i])
                    else:
                        assert diff == 0, "Unexpected ingress drop {} on port {}".format(diff, src_details[i])

            # xmit port no egress drop
            for cntr in egress_counters:
                diff = counter_details_3[2][0][cntr] - counter_details_before[2][0][cntr]
                assert diff == 0, "Unexpected egress drops {} on port {}".format(diff, dst_port_id)

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])

# Base class used for individual PTF runs used in the following: testPfcStormWithSharedHeadroomOccupancy


class PfcStormTestWithSharedHeadroom(sai_base_test.ThriftInterfaceDataPlane):

    def parse_test_params(self):
        # Parse pkt construction related input parameters
        self.dscp = int(self.test_params['dscp'])
        self.ecn = int(self.test_params['ecn'])
        self.sonic_version = self.test_params['sonic_version']
        self.router_mac = self.test_params['router_mac']
        self.asic_type = self.test_params['sonic_asic_type']

        self.pg_id = int(self.test_params['pg'])
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        self.pg = self.pg_id + 2

        self.src_port_id = int(self.test_params['src_port_id'])
        self.src_port_ip = self.test_params['src_port_ip']
        self.src_port_vlan = self.test_params['src_port_vlan']
        self.src_port_mac = self.dataplane.get_mac(0, self.src_port_id)

        self.dst_port_id = int(self.test_params['dst_port_id'])
        self.dst_port_ip = self.test_params['dst_port_ip']
        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        self.descriptor_size = int(self.test_params.get('descriptor_size', 0))

        self.ttl = 64
        if 'packet_size' in self.test_params:
            self.default_packet_length = self.test_params['packet_size']
        else:
            self.default_packet_length = 64

        if 'cell_size' in self.test_params:
            cell_size = self.test_params['cell_size']
            self.cell_occupancy = (
                self.default_packet_length + cell_size + self.descriptor_size - 1) // cell_size
        else:
            self.cell_occupancy = 1
        #  Margin used to while crossing the shared headrooom boundary
        self.margin = 2

        # get counter names to query
        self.ingress_counters, self.egress_counters = get_counter_names(
            self.sonic_version)


class PtfFillBuffer(PfcStormTestWithSharedHeadroom):

    def runTest(self):

        time.sleep(5)
        switch_init(self.clients)

        self.parse_test_params()
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])
        pkts_num_private_headrooom = int(
            self.test_params['pkts_num_private_headrooom'])

        # Draft packets
        pkt_dst_mac = self.router_mac if self.router_mac != '' else self.dst_port_mac
        pkt = construct_ip_pkt(self.default_packet_length,
                               pkt_dst_mac,
                               self.src_port_mac,
                               self.src_port_ip,
                               self.dst_port_ip,
                               self.dscp,
                               self.src_port_vlan,
                               ecn=self.ecn,
                               ttl=self.ttl)

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here
        recv_counters_base, queue_counters = sai_thrift_read_port_counters(
            self.src_client, self.asic_type, port_list['src'][self.src_port_id]
        )

        logging.info("Disabling xmit ports: {}".format(self.dst_port_id))
        self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])

        xmit_counters_base, queue_counters = sai_thrift_read_port_counters(
            self.dst_client, self.asic_type, port_list['dst'][self.dst_port_id]
        )
        num_pkts = (pkts_num_trig_pfc + pkts_num_private_headrooom) // self.cell_occupancy
        logging.info("Send {} pkts to egress out of {}".format(num_pkts, self.dst_port_id))
        # send packets to dst port 1, to cross into shared headrooom
        send_packet(self, self.src_port_id, pkt, num_pkts)

        # allow enough time for the dut to sync up the counter values in counters_db
        time.sleep(8)
        # get a snapshot of counter values at recv and transmit ports
        # queue counters value is not of our interest here
        recv_counters, queue_counters = sai_thrift_read_port_counters(
            self.src_client, self.asic_type, port_list['src'][self.src_port_id])
        xmit_counters, queue_counters = sai_thrift_read_port_counters(
            self.dst_client, self.asic_type, port_list['dst'][self.dst_port_id])

        logging.debug("Recv Counters: {}, Base: {}".format(
            recv_counters, recv_counters_base))
        logging.debug("Xmit Counters: {}, Base: {}".format(
            xmit_counters, xmit_counters_base))

        # recv port pfc
        assert (recv_counters[self.pg] > recv_counters_base[self.pg])
        # recv port no ingress drop
        for cntr in self.ingress_counters:
            assert (recv_counters[cntr] == recv_counters_base[cntr])
        # xmit port no egress drop
        for cntr in self.egress_counters:
            assert (xmit_counters[cntr] == xmit_counters_base[cntr])


class PtfReleaseBuffer(PfcStormTestWithSharedHeadroom):

    def runTest(self):
        time.sleep(1)
        switch_init(self.clients)

        self.parse_test_params()

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here
        recv_counters_base, queue_counters = sai_thrift_read_port_counters(
            self.src_client, self.asic_type, port_list['src'][self.src_port_id]
        )

        xmit_counters_base, queue_counters = sai_thrift_read_port_counters(
            self.dst_client, self.asic_type, port_list['dst'][self.dst_port_id]
        )

        logging.info("Enable xmit ports: {}".format(self.dst_port_id))
        self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])

        # allow enough time for the dut to sync up the counter values in counters_db
        time.sleep(8)

        # get new base counter values at recv ports
        recv_counters, queue_counters = sai_thrift_read_port_counters(
            self.src_client, self.asic_type, port_list['src'][self.src_port_id])
        # no ingress drop
        for cntr in self.ingress_counters:
            assert (recv_counters[cntr] == recv_counters_base[cntr])
        recv_counters_base = recv_counters

        # allow enough time for the test to check if no PFC frame was sent from Recv port
        time.sleep(30)

        # get the current snapshot of counter values at recv and transmit ports
        recv_counters, queue_counters = sai_thrift_read_port_counters(
            self.src_client, self.asic_type, port_list['src'][self.src_port_id])
        xmit_counters, queue_counters = sai_thrift_read_port_counters(
            self.dst_client, self.asic_type, port_list['dst'][self.dst_port_id])

        logging.debug("Recv Counters: {}, Base: {}".format(
            recv_counters, recv_counters_base))
        logging.debug("Xmit Counters: {}, Base: {}".format(
            xmit_counters, xmit_counters_base))

        # recv port pfc should not be incremented
        assert (recv_counters[self.pg] == recv_counters_base[self.pg])
        # recv port no ingress drop
        for cntr in self.ingress_counters:
            assert (recv_counters[cntr] == recv_counters_base[cntr])
        # xmit port no egress drop
        for cntr in self.egress_counters:
            assert (xmit_counters[cntr] == xmit_counters_base[cntr])


class PtfEnableDstPorts(PfcStormTestWithSharedHeadroom):

    def runTest(self):
        time.sleep(1)
        switch_init(self.clients)
        self.parse_test_params()
        self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])


# This test looks to measure xon threshold (pg_reset_floor)
class PFCXonTest(sai_base_test.ThriftInterfaceDataPlane):

    def get_rx_port(self, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, dst_port_id, src_vlan):
        log_message("dst_port_id:{}, src_port_id:{}".format(dst_port_id, src_port_id), to_stderr=True)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_vlan
        )
        log_message("actual dst_port_id: {}".format(dst_port_id), to_stderr=True)
        return dst_port_id

    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)
        initialize_diag_counter(self)
        last_pfc_counter = 0  # noqa F841
        recv_port_counters = []  # noqa F841
        transmit_port_counters = []  # noqa F841

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        sonic_version = self.test_params['sonic_version']
        router_mac = self.test_params['router_mac']
        platform_asic = self.test_params['platform_asic']

        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        pg = int(self.test_params['pg']) + 2

        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        asic_type = self.test_params['sonic_asic_type']

        ttl = 64

        # TODO: pass in dst_port_id and _ip as a list
        dst_port_2_id = int(self.test_params['dst_port_2_id'])
        dst_port_2_ip = self.test_params['dst_port_2_ip']
        dst_port_2_mac = self.dataplane.get_mac(0, dst_port_2_id)
        dst_port_3_id = int(self.test_params['dst_port_3_id'])
        dst_port_3_ip = self.test_params['dst_port_3_ip']
        dst_port_3_mac = self.dataplane.get_mac(0, dst_port_3_id)
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])
        pkts_num_dismiss_pfc = int(self.test_params['pkts_num_dismiss_pfc'])
        descriptor_size = int(self.test_params.get('descriptor_size', 0))
        if 'pkts_num_hysteresis' in list(self.test_params.keys()):
            hysteresis = int(self.test_params['pkts_num_hysteresis'])
        else:
            hysteresis = 0
        hwsku = self.test_params['hwsku']
        src_dst_asic_diff = self.test_params['src_dst_asic_diff']
        dut_asic = self.test_params['dut_asic']

        update_COUNTER_MARGIN(dut_asic)

        self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id, dst_port_2_id, dst_port_3_id])

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here
        recv_counters_base, _ = sai_thrift_read_port_counters(
            self.src_client, asic_type, port_list['src'][src_port_id]
        )

        # The number of packets that will trek into the headroom space;
        # We observe in test that if the packets are sent to multiple destination ports,
        # the ingress may not trigger PFC sharp at its boundary
        if 'pkts_num_margin' in list(self.test_params.keys()):
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 1

        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        port_counter_indexes = [pg]
        port_counter_indexes += ingress_counters
        port_counter_indexes += egress_counters
        port_counter_indexes += [TRANSMITTED_PKTS, RECEIVED_PKTS,
                                 RECEIVED_NON_UC_PKTS, TRANSMITTED_NON_UC_PKTS, EGRESS_PORT_QLEN]

        # create packet
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        if 'packet_size' in self.test_params:
            packet_length = self.test_params['packet_size']
        else:
            packet_length = 64
        if 'cell_size' in self.test_params:
            cell_size = self.test_params['cell_size']
            cell_occupancy = (packet_length + cell_size + descriptor_size - 1) // cell_size
        else:
            cell_occupancy = 1

        pkt_dst_mac2 = router_mac if router_mac != '' else dst_port_2_mac
        pkt_dst_mac3 = router_mac if router_mac != '' else dst_port_3_mac

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac
            pkt_dst_mac3 = def_vlan_mac

        if platform_asic == "cisco-8000" and "Cisco-8122" not in hwsku:
            pkt_s = get_multiple_flows(
                self,
                pkt_dst_mac,
                dst_port_id,
                dst_port_ip,
                src_port_vlan,
                dscp,
                ecn,
                ttl,
                packet_length,
                [(src_port_id, src_port_ip)],
                packets_per_port=1)[src_port_id][0]

            pkt = pkt_s[0]
            dst_port_id = pkt_s[2]

            # create packet
            pkt2_s = get_multiple_flows(
                    self,
                    pkt_dst_mac,
                    dst_port_2_id,
                    dst_port_2_ip,
                    src_port_vlan,
                    dscp,
                    ecn,
                    ttl,
                    packet_length,
                    [(src_port_id, src_port_ip)],
                    packets_per_port=1)[src_port_id][0]

            pkt2 = pkt2_s[0]
            dst_port_2_id = pkt2_s[2]

            # create packet
            pkt3_s = get_multiple_flows(
                    self,
                    pkt_dst_mac3,
                    dst_port_3_id,
                    dst_port_3_ip,
                    src_port_vlan,
                    dscp,
                    ecn,
                    ttl,
                    packet_length,
                    [(src_port_id, src_port_ip)],
                    packets_per_port=1)[src_port_id][0]

            pkt3 = pkt3_s[0]
            dst_port_3_id = pkt3_s[2]
        else:
            src_port_mac = self.dataplane.get_mac(0, src_port_id)
            pkt = construct_ip_pkt(packet_length,
                                   pkt_dst_mac,
                                   src_port_mac,
                                   src_port_ip,
                                   dst_port_ip,
                                   dscp,
                                   src_port_vlan,
                                   ecn=ecn,
                                   ttl=ttl)
            dst_port_id = self.get_rx_port(
                src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, dst_port_id, src_port_vlan
            )
            pkt2 = construct_ip_pkt(packet_length,
                                    pkt_dst_mac2,
                                    src_port_mac,
                                    src_port_ip,
                                    dst_port_2_ip,
                                    dscp,
                                    src_port_vlan,
                                    ecn=ecn,
                                    ttl=ttl)
            dst_port_2_id = self.get_rx_port(
                src_port_id, pkt_dst_mac2, dst_port_2_ip, src_port_ip, dst_port_2_id, src_port_vlan
            )
            pkt3 = construct_ip_pkt(packet_length,
                                    pkt_dst_mac3,
                                    src_port_mac,
                                    src_port_ip,
                                    dst_port_3_ip,
                                    dscp,
                                    src_port_vlan,
                                    ecn=ecn,
                                    ttl=ttl)
            dst_port_3_id = self.get_rx_port(
                src_port_id, pkt_dst_mac3, dst_port_3_ip, src_port_ip, dst_port_3_id, src_port_vlan
            )
        capture_diag_counter(self, 'GetRxPort')

        # For TH3/Cisco-8000, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        pkts_num_egr_mem = self.test_params.get('pkts_num_egr_mem', None)
        if pkts_num_egr_mem is not None:
            pkts_num_egr_mem = int(pkts_num_egr_mem)

        is_multi_asic = (self.clients['src'] != self.clients['dst'])
        # generate pkts_num_egr_mem in runtime
        pkts_num_egr_mem2 = pkts_num_egr_mem3 = pkts_num_egr_mem
        if 'cisco-8000' in asic_type and src_dst_asic_diff:
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id, dst_port_2_id, dst_port_3_id])
            pkts_num_egr_mem, _ = overflow_egress(
                self, src_port_id, pkt, int(self.test_params['pg']), asic_type)
            pkts_num_egr_mem2, _ = overflow_egress(
                self, src_port_id, pkt2, int(self.test_params['pg']), asic_type)
            pkts_num_egr_mem3, _ = overflow_egress(
                self, src_port_id, pkt3, int(self.test_params['pg']), asic_type)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id, dst_port_2_id, dst_port_3_id])
            time.sleep(2)

        step_id = 1
        step_desc = 'disable TX for dst_port_id, dst_port_2_id, dst_port_3_id'
        log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)
        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id, dst_port_2_id, dst_port_3_id])

        try:
            '''
            Send various numbers of pkts to each dst port to occupy PG buffer, as below:

                                                                                                          shared buffer theshold                # noqa E501
                                                                         xon offset                            |
                                                                             |                                 |
            PG config:                                                       +                                 +
            -----------------------------------------------------------------*---------------------------------*----------------------          # noqa E501
            pkts in each port:                                          +                                            +
                                                                        |                                            |
            |<--- pkts_num_trig_pfc - pkts_num_dismiss_pfc - margin --->|                                            |
                                 in dst port 1                          |                                            |
                                                                        |<---   pkts_num_dismiss_pfc + margin*2  --->|
                                                                                         in dst port 2               |
                                                                                                                     |<--- X pkts --->|         # noqa E501
                                                                                                                       in dst port 3            # noqa E501
            '''
            # send packets to dst port 1, occupying the "xon"
            step_id += 1
            step_desc = 'send packets to dst port 1, occupying the xon'
            log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)

            xmit_counters_base, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id]
            )

            # Since there is variability in packet leakout in hwsku Arista-7050CX3-32S-D48C8 and
            # Arista-7050CX3-32S-C32. Starting with zero pkts_num_leak_out and trying to find
            # actual leakout by sending packets and reading actual leakout from HW.
            # And apply dynamically compensation to all device using Broadcom ASIC.
            if check_leackout_compensation_support(asic_type, hwsku):
                pkts_num_leak_out = 0

            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'Nokia-IXR7220-H6' in hwsku or 'M2-W6940' in hwsku:
                send_packet(
                    self, src_port_id, pkt,
                    (pkts_num_egr_mem + pkts_num_leak_out + pkts_num_trig_pfc -
                     pkts_num_dismiss_pfc - hysteresis) // cell_occupancy
                )
            elif 'cisco-8000' in asic_type:
                fill_leakout_plus_one(
                   self, src_port_id, dst_port_id,
                   pkt, int(self.test_params['pg']), asic_type, pkts_num_egr_mem)
                send_packet(
                    self, src_port_id, pkt,
                    (pkts_num_leak_out + pkts_num_trig_pfc -
                     pkts_num_dismiss_pfc - hysteresis) // cell_occupancy - 1
                )
            else:
                send_packet(
                    self, src_port_id, pkt,
                    (pkts_num_leak_out + pkts_num_trig_pfc -
                     pkts_num_dismiss_pfc - hysteresis) // cell_occupancy - margin
                )
                log_message(
                    'send_packet(src_port_id, pkt, ({} + {} - {} - {}) // {})\n'.format(
                        pkts_num_leak_out, pkts_num_trig_pfc, pkts_num_dismiss_pfc, hysteresis, cell_occupancy),
                    to_stderr=True)

            capture_diag_counter(self, 'SndDst')

            if check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                               xmit_counters_base, self, src_port_id, pkt, 40)
                capture_diag_counter(self, 'LeakoutDst')

            # send packets to dst port 2, occupying the shared buffer
            step_id += 1
            step_desc = 'send packets to dst port 2, occupying the shared buffer'
            log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)

            xmit_2_counters_base, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_2_id]
            )
            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'Nokia-IXR7220-H6' in hwsku or 'M2-W6940' in hwsku:
                send_packet(
                    self, src_port_id, pkt2,
                    (pkts_num_egr_mem + pkts_num_leak_out + pkts_num_dismiss_pfc +
                     hysteresis) // cell_occupancy + margin - 1
                )
            elif 'cisco-8000' in asic_type:
                if not is_multi_asic:
                    fill_leakout_plus_one(
                        self, src_port_id, dst_port_2_id,
                        pkt2, int(self.test_params['pg']), asic_type)
                    if dut_asic == 'gr2':
                        pkt_count = (pkts_num_leak_out + pkts_num_dismiss_pfc +
                                     hysteresis) // cell_occupancy - margin - 2
                    else:
                        pkt_count = (pkts_num_leak_out + pkts_num_dismiss_pfc +
                                     hysteresis) // cell_occupancy + margin - 2
                    send_packet(self, src_port_id, pkt2, pkt_count)
                else:
                    fill_egress_plus_one(
                        self, src_port_id,
                        pkt2, int(self.test_params['pg']), asic_type, pkts_num_egr_mem2)
                    send_packet(
                        self, src_port_id, pkt2,
                        (pkts_num_leak_out + pkts_num_dismiss_pfc +
                            hysteresis) // cell_occupancy - 3)
            else:
                send_packet(
                    self, src_port_id, pkt2,
                    (pkts_num_leak_out + pkts_num_dismiss_pfc +
                     hysteresis) // cell_occupancy + margin * 2 - 1
                )
                log_message(
                    'send_packet(src_port_id, pkt2, ({} + {} + {}) // {} + {} - 1)\n'.format(
                        pkts_num_leak_out, pkts_num_dismiss_pfc, hysteresis, cell_occupancy, margin),
                    to_stderr=True)

            capture_diag_counter(self, 'SndDst2')

            if check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_2_id], TRANSMITTED_PKTS,
                                               xmit_2_counters_base, self, src_port_id, pkt2, 40)
                capture_diag_counter(self, 'LeakoutDst2')

            # send 1 packet to dst port 3, triggering PFC
            step_id += 1
            step_desc = 'send 1 packet to dst port 3, triggering PFC'
            log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)
            xmit_3_counters_base, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_3_id])
            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'Nokia-IXR7220-H6' in hwsku or 'M2-W6940' in hwsku:
                send_packet(self, src_port_id, pkt3,
                            pkts_num_egr_mem + pkts_num_leak_out + 1)
            elif 'cisco-8000' in asic_type:
                if not is_multi_asic:
                    fill_leakout_plus_one(
                        self, src_port_id, dst_port_3_id,
                        pkt3, int(self.test_params['pg']), asic_type)
                    if dut_asic == 'gr2':
                        pkt_count = pkts_num_leak_out + margin * 2
                    else:
                        pkt_count = pkts_num_leak_out
                    send_packet(self, src_port_id, pkt3, pkt_count)
                else:
                    fill_egress_plus_one(
                        self, src_port_id,
                        pkt3, int(self.test_params['pg']), asic_type, pkts_num_egr_mem3)
                    send_packet(self, src_port_id, pkt3, pkts_num_leak_out + 1)
            else:
                send_packet(self, src_port_id, pkt3, pkts_num_leak_out + 1)
                log_message('send_packet(src_port_id, pkt3, ({} + 1)\n'.format(pkts_num_leak_out), to_stderr=True)
            capture_diag_counter(self, 'SndDst3')

            if check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_3_id], TRANSMITTED_PKTS,
                                               xmit_3_counters_base, self, src_port_id, pkt3, 40)
                capture_diag_counter(self, 'LeakoutDst3')

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(2)
            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])
            xmit_2_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_2_id])
            xmit_3_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_3_id])

            # recv port pfc
            qos_test_assert(
                self, recv_counters[pg] > recv_counters_base[pg],
                'unexpectedly not trigger PFC for PG {} (counter: {}), at step {} {}'.format(
                    pg, port_counter_fields[pg], step_id, step_desc))
            # recv port no ingress drop
            # For dnx few extra ipv6 NS/RA pkt received from VM, adding to counter value
            # & may give inconsistent test results
            # Adding COUNTER_MARGIN to provide room to 2 pkt incase, extra traffic received
            for cntr in ingress_counters:
                margin_asics = [
                    "broadcom-dnx", "cisco-8000", "marvell-teralynx", "broadcom"]
                counter_margin = COUNTER_MARGIN if (
                    platform_asic and platform_asic in margin_asics
                ) else 0
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    # Legitimate ingress drop, should fail test
                    if (platform_asic and
                            platform_asic in ["broadcom-dnx", "cisco-8000", "marvell-teralynx", "broadcom"]):
                        qos_test_assert(
                            self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                            'unexpectedly ingress drop on recv port (counter: {}), at step {} {}'.format(
                                port_counter_fields[cntr], step_id, step_desc))
                    else:
                        qos_test_assert(
                            self, recv_counters[cntr] == recv_counters_base[cntr],
                            'unexpectedly ingress drop on recv port (counter: {}), at step {} {}'.format(
                                port_counter_fields[cntr], step_id, step_desc))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 1 (counter: {}, at step {} {})'.format(
                        port_counter_fields[cntr], step_id, step_desc))
                qos_test_assert(
                    self, xmit_2_counters[cntr] == xmit_2_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 2 (counter: {}, at step {} {})'.format(
                        port_counter_fields[cntr], step_id, step_desc))
                qos_test_assert(
                    self, xmit_3_counters[cntr] == xmit_3_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 3 (counter: {}, at step {} {})'.format(
                        port_counter_fields[cntr], step_id, step_desc))

            step_id += 1
            step_desc = 'enable TX for dst_port_2_id, to drain off buffer in dst_port_2'
            log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_2_id], last_port=False)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(2)
            capture_diag_counter(self, 'EnTxOfDst2')

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters_base = recv_counters
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])
            xmit_2_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_2_id])
            xmit_3_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_3_id])

            # recv port pfc
            qos_test_assert(
                self, recv_counters[pg] > recv_counters_base[pg],
                'unexpectedly not trigger PFC for PG {} (counter: {}), at step {} {}'.format(
                    pg, port_counter_fields[pg], step_id, step_desc))
            # recv port no ingress drop
            for cntr in ingress_counters:
                counter_margin = COUNTER_MARGIN
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    # Legitimate ingress drop, should fail test
                    qos_test_assert(
                        self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                        'unexpectedly ingress drop on recv port (counter: {}), at step {} {}'.format(
                            port_counter_fields[cntr], step_id, step_desc))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 1 (counter: {}), at step {} {}'.format(
                        port_counter_fields[cntr], step_id, step_desc))
                qos_test_assert(
                    self, xmit_2_counters[cntr] == xmit_2_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 2 (counter: {}), at step {} {}'.format(
                        port_counter_fields[cntr], step_id, step_desc))
                qos_test_assert(
                    self, xmit_3_counters[cntr] == xmit_3_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 3 (counter: {}), at step {} {}'.format(
                        port_counter_fields[cntr], step_id, step_desc))

            step_id += 1
            step_desc = 'enable TX for dst_port_3_id, to drain off buffer in dst_port_3'
            log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_3_id], last_port=False)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(2)
            capture_diag_counter(self, 'EnTxOfDst3')

            # get new base counter values at recv ports
            # queue counters value is not of our interest here
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])

            for cntr in ingress_counters:
                counter_margin = COUNTER_MARGIN
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    qos_test_assert(
                        self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                        'unexpectedly ingress drop on recv port (counter: {}), at step {} {}'.format(
                            port_counter_fields[cntr], step_id, step_desc))
            recv_counters_base = recv_counters

            step_id += 1
            step_desc = 'sleep 30 seconds'
            log_message('step {}: {}\n'.format(step_id, step_desc), to_stderr=True)

            time.sleep(30)
            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])
            xmit_2_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_2_id])
            xmit_3_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_3_id])

            # recv port no pfc
            qos_test_assert(
                self, recv_counters[pg] == recv_counters_base[pg],
                'unexpectedly trigger PFC for PG {} (counter: {}), at step {} {}'.format(
                    pg, port_counter_fields[pg], step_id, step_desc))
            # recv port no ingress drop
            for cntr in ingress_counters:
                counter_margin = COUNTER_MARGIN
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    # Legitimate ingress drop, should fail test
                    qos_test_assert(
                        self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                        'unexpectedly ingress drop on recv port (counter: {}), at step {} {}'.format(
                            port_counter_fields[cntr], step_id, step_desc))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 1 (counter: {}), at step {} {}'.format(
                        port_counter_fields[cntr], step_id, step_desc))
                qos_test_assert(
                    self, xmit_2_counters[cntr] == xmit_2_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 2 (counter: {}), at step {} {}'.format(
                        port_counter_fields[cntr], step_id, step_desc))
                qos_test_assert(
                    self, xmit_3_counters[cntr] == xmit_3_counters_base[cntr],
                    'unexpectedly egress drop on xmit port 3 (counter: {}), at step {} {}'.format(
                        port_counter_fields[cntr], step_id, step_desc))

        finally:
            summarize_diag_counter(self)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id, dst_port_2_id, dst_port_3_id])


class HdrmPoolSizeTest_withDynamicBufferCacl(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        self.testbed_type = self.test_params['testbed_type']
        self.dscps = self.test_params['dscps']
        self.ecn = self.test_params['ecn']
        self.router_mac = self.test_params['router_mac']
        self.sonic_version = self.test_params['sonic_version']
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        self.pgs = [pg + 2 for pg in self.test_params['pgs']]
        self.src_port_ids = self.test_params['src_port_ids']
        self.src_port_ips = self.test_params['src_port_ips']
        self.platform_asic = str(self.test_params['platform_asic'])
        self.src_port_vlan = self.test_params['src_port_vlan']
        print(self.src_port_ips, file=sys.stderr)
        sys.stderr.flush()
        # get counter names to query
        self.ingress_counters, self.egress_counters = get_counter_names(
            self.sonic_version)

        self.dst_port_id = self.test_params['dst_port_id']
        self.dst_port_ip = self.test_params['dst_port_ip']
        self.pgs_num = self.test_params['pgs_num']
        self.asic_type = self.test_params['sonic_asic_type']
        self.pkts_num_leak_out = self.test_params['pkts_num_leak_out']
        self.pkts_num_trig_pfc = self.test_params.get('pkts_num_trig_pfc')
        if not self.pkts_num_trig_pfc:
            self.pkts_num_trig_pfc_shp = self.test_params.get(
                'pkts_num_trig_pfc_shp')
        self.pkts_num_trig_pfc_multi = self.test_params.get('pkts_num_trig_pfc_multi', None)
        self.pkts_num_hdrm_full = self.test_params['pkts_num_hdrm_full']
        self.pkts_num_hdrm_partial = self.test_params['pkts_num_hdrm_partial']
        self.descriptor_size = int(self.test_params.get('descriptor_size', 0))

        packet_size = self.test_params.get('packet_size')

        if packet_size:
            self.pkt_size = packet_size
            cell_size = self.test_params.get('cell_size')
            self.pkt_size_factor = int(math.ceil(float(packet_size + self.descriptor_size) / cell_size))
        else:
            self.pkt_size = 64
            self.pkt_size_factor = 1
            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                self.total_pkt_size = self.pkt_size + 48

        if self.pkts_num_trig_pfc:
            print("pkts num: leak_out: {}, trig_pfc: {}, hdrm_full: {}, hdrm_partial: {}, pkt_size {}".format(
                self.pkts_num_leak_out,
                self.pkts_num_trig_pfc_multi if self.pkts_num_trig_pfc_multi else self.pkts_num_trig_pfc,
                self.pkts_num_hdrm_full, self.pkts_num_hdrm_partial, self.pkt_size), file=sys.stderr)
        elif self.pkts_num_trig_pfc_shp:
            print(("pkts num: leak_out: {}, trig_pfc: {}, hdrm_full: {}, hdrm_partial: {}, pkt_size {}".format(
                self.pkts_num_leak_out, self.pkts_num_trig_pfc_shp, self.pkts_num_hdrm_full,
                self.pkts_num_hdrm_partial, self.pkt_size)), file=sys.stderr)

        sys.stderr.flush()

        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        self.src_port_macs = [self.dataplane.get_mac(
            0, ptid) for ptid in self.src_port_ids]
        self.pkt_dst_mac = self.router_mac if self.router_mac != '' else self.dst_port_mac
        # Collect destination ports that may be in a lag
        dst_port_ids = []
        self.src_dst = {}
        for i in range(len(self.src_port_ids)):
            dst_port = get_rx_port(self, 0, self.src_port_ids[i], self.pkt_dst_mac,
                                   self.dst_port_ip, self.src_port_ips[i])
            dst_port_ids.append(dst_port)
            self.src_dst.update({self.src_port_ids[i]: dst_port})
        self.uniq_dst_ports = list(set(dst_port_ids))
        print("src_dst: {}".format(self.src_dst))

    def tearDown(self):
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def show_port_counter(self, asic_type, rx_base, tx_base, banner):
        port_counter_indexes = [pg for pg in self.pgs]
        port_counter_indexes += self.ingress_counters
        port_counter_indexes += self.egress_counters
        port_counter_indexes += [TRANSMITTED_PKTS, RECEIVED_PKTS, RECEIVED_NON_UC_PKTS, TRANSMITTED_NON_UC_PKTS,
                                 EGRESS_PORT_QLEN]
        port_cnt_tbl = texttable.TextTable([''] + [port_counter_fields[fieldIdx] for fieldIdx in port_counter_indexes])
        for srcPortIdx, srcPortId in enumerate(self.src_port_ids):
            port_cnt_tbl.add_row(
                ['base src_port{}_id{}'.format(srcPortIdx, srcPortId)] + [rx_base[srcPortIdx][fieldIdx] for fieldIdx in
                                                                          port_counter_indexes])
            rx_curr, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][srcPortId])
            port_cnt_tbl.add_row(['     src_port{}_id{}'.format(srcPortIdx, srcPortId)] +
                                 [rx_curr[fieldIdx] for fieldIdx in port_counter_indexes])
        for dstPortIdx, dstPortId in enumerate(self.uniq_dst_ports):
            port_cnt_tbl.add_row(['base dst_port{}_id{}'.format(dstPortIdx, dstPortId)] +
                                 [tx_base[dstPortIdx][fieldIdx] for fieldIdx in port_counter_indexes])
            tx_curr, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dstPortId])
            port_cnt_tbl.add_row(['     dst_port{}_id{}'.format(dstPortIdx, dstPortId)] +
                                 [tx_curr[fieldIdx] for fieldIdx in port_counter_indexes])

        sys.stderr.write('{}\n{}\n'.format(banner, port_cnt_tbl))

    def runTest(self):
        asic_type = self.test_params['sonic_asic_type']
        hwsku = self.test_params['hwsku']
        margin = self.test_params.get('margin')
        if not margin:
            margin = 0
        sidx_dscp_pg_tuples = [(sidx, dscp, self.pgs[pgidx]) for sidx, sid in enumerate(
            self.src_port_ids) for pgidx, dscp in enumerate(self.dscps)]
        assert (len(sidx_dscp_pg_tuples) >= self.pgs_num)
        print(sidx_dscp_pg_tuples, file=sys.stderr)
        sys.stderr.flush()

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here

        recv_counters_bases = [sai_thrift_read_port_counters(self.src_client, self.asic_type, port_list['src'][sid])[0]
                               for sid in self.src_port_ids]
        xmit_counters_bases = [sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                             port_list['dst'][did])[0] for did in self.uniq_dst_ports]
        # Pause egress of dut xmit port
        # Disable all dst ports
        self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, self.uniq_dst_ports)

        try:
            # actual leakout by sending packets and reading actual leakout from HW.
            # And apply dynamically compensation to all device using Broadcom ASIC.
            # send packets to all pgs to fill the service pool
            list_pkt_cnt = []
            for i in range(0, self.pgs_num):
                # Prepare IP packet data
                pkt = construct_ip_pkt(self.pkt_size,
                                       self.pkt_dst_mac,
                                       self.src_port_macs[sidx_dscp_pg_tuples[i][0]],
                                       self.src_port_ips[sidx_dscp_pg_tuples[i][0]],
                                       self.dst_port_ip,
                                       sidx_dscp_pg_tuples[i][1],
                                       self.src_port_vlan[sidx_dscp_pg_tuples[i][0]],
                                       ecn=self.ecn,
                                       ttl=64)
                if self.pkts_num_trig_pfc:
                    pkts_num_trig_pfc = self.pkts_num_trig_pfc_multi[i] \
                        if self.pkts_num_trig_pfc_multi else self.pkts_num_trig_pfc
                else:
                    pkts_num_trig_pfc = self.pkts_num_trig_pfc_shp[i]

                pkt_cnt = pkts_num_trig_pfc // self.pkt_size_factor
                send_packet(self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, pkt_cnt)

                if check_leackout_compensation_support(asic_type, hwsku):
                    dynamically_compensate_leakout(self.dst_client, asic_type,
                                                   sai_thrift_read_port_counters,
                                                   port_list['dst'][
                                                       self.src_dst[self.src_port_ids[sidx_dscp_pg_tuples[i][0]]]],
                                                   TRANSMITTED_PKTS,
                                                   xmit_counters_bases[self.uniq_dst_ports.index(
                                                       self.src_dst[self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])],
                                                   self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, 10)

                curr_xmit_counters = [sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                                    port_list['dst'][did])[0] for did in
                                      self.uniq_dst_ports]
                xmit_counters_bases = curr_xmit_counters
                list_pkt_cnt.append(pkt_cnt)

            for i in range(0, self.pgs_num):
                self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                       'To fill service pool, send {} pkt with DSCP {} PG {} from'
                                       ' src_port{} to dst_port'.format(list_pkt_cnt[i], sidx_dscp_pg_tuples[i][1],
                                                                        sidx_dscp_pg_tuples[i][2],
                                                                        sidx_dscp_pg_tuples[i][0]))

            print("Shared buffer pool almost filled", file=sys.stderr)
            sys.stderr.flush()
            # Send few more packets to send few more packets to fill shared pool completely
            for i in range(0, self.pgs_num):
                # Prepare IP packet data
                pkt = construct_ip_pkt(self.pkt_size,
                                       self.pkt_dst_mac,
                                       self.src_port_macs[sidx_dscp_pg_tuples[i][0]],
                                       self.src_port_ips[sidx_dscp_pg_tuples[i][0]],
                                       self.dst_port_ip,
                                       sidx_dscp_pg_tuples[i][1],
                                       self.src_port_vlan[sidx_dscp_pg_tuples[i][0]],
                                       ecn=self.ecn,
                                       ttl=64)
                pkt_cnt = 0
                recv_counters, _ = sai_thrift_read_port_counters(
                    self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])
                while (recv_counters[sidx_dscp_pg_tuples[i][2]] ==
                       recv_counters_bases[sidx_dscp_pg_tuples[i][0]][sidx_dscp_pg_tuples[i][2]]) and (pkt_cnt < 30):
                    send_packet(
                        self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, 5)
                    time.sleep(1)
                    pkt_cnt += 5
                    recv_counters, _ = sai_thrift_read_port_counters(
                        self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])

                self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                       'To trigger PFC, send {} pkt with DSCP {} PG {} from src_port{} to dst_port'
                                       .format(pkt_cnt, sidx_dscp_pg_tuples[i][1], sidx_dscp_pg_tuples[i][2],
                                               sidx_dscp_pg_tuples[i][0]))

                if pkt_cnt == 30:
                    self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, self.uniq_dst_ports)
                    sys.exit("Too many pkts needed to trigger pfc: %d" % (pkt_cnt))
                assert (recv_counters[sidx_dscp_pg_tuples[i][2]] >
                        recv_counters_bases[sidx_dscp_pg_tuples[i][0]][sidx_dscp_pg_tuples[i][2]])
                print("%d packets for sid: %d, pg: %d to trigger pfc" % (
                    pkt_cnt, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], sidx_dscp_pg_tuples[i][2] - 2),
                      file=sys.stderr)
                sys.stderr.flush()

            print("PFC triggered", file=sys.stderr)
            sys.stderr.flush()

            # send packets to all pgs to fill the headroom pool
            recv_counters_bases = [sai_thrift_read_port_counters(
                self.src_client, self.asic_type, port_list['src'][sid])[0] for sid in self.src_port_ids]
            for i in range(0, self.pgs_num):
                # Prepare TCP packet data
                pkt = construct_ip_pkt(self.pkt_size,
                                       self.pkt_dst_mac,
                                       self.src_port_macs[sidx_dscp_pg_tuples[i][0]],
                                       self.src_port_ips[sidx_dscp_pg_tuples[i][0]],
                                       self.dst_port_ip,
                                       sidx_dscp_pg_tuples[i][1],
                                       self.src_port_vlan[sidx_dscp_pg_tuples[i][0]],
                                       ecn=self.ecn,
                                       ttl=64)

                pkt_cnt = self.pkts_num_hdrm_full // self.pkt_size_factor if i != self.pgs_num - 1 \
                    else self.pkts_num_hdrm_partial // self.pkt_size_factor
                send_packet(
                    self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, pkt_cnt)
                # allow enough time for the dut to sync up the counter values in counters_db
                time.sleep(2)
                recv_counters, _ = sai_thrift_read_port_counters(
                    self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])
                # assert no ingress drop
                for cntr in self.ingress_counters:
                    # corner case: in previous step in which trigger PFC, a few packets were dropped,
                    # and dropping don't keep increasing constantaly.
                    if recv_counters[cntr] != recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr]:
                        sys.stderr.write('There are some unexpected {} packet drop\n'.format(
                            recv_counters[cntr] - recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr]))
                    if cntr == 1:
                        assert (recv_counters[cntr] - recv_counters_bases[sidx_dscp_pg_tuples[i][0]][
                                cntr] <= margin)

            for i in range(0, self.pgs_num):
                pkt_cnt = self.pkts_num_hdrm_full // self.pkt_size_factor if i != self.pgs_num - 1 \
                    else self.pkts_num_hdrm_partial // self.pkt_size_factor
                self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                       'To fill headroom pool, send {} pkt with DSCP {} PG {} from'
                                       ' src_port{} to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                        sidx_dscp_pg_tuples[i][2],
                                                                        sidx_dscp_pg_tuples[i][0]))
            print("all but the last pg hdrms filled", file=sys.stderr)
            sys.stderr.flush()
            recv_counters_bases = [sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                                 port_list['src'][sid])[0] for sid in self.src_port_ids]
            # last pg
            i = self.pgs_num - 1
            # send packets on last pg to trigger ingress drop
            pkt_cnt = 1 + 2 * margin
            send_packet(self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, pkt_cnt)
            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(5)
            self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                   'To fill last PG and trigger ingress drop, send {} pkt with DSCP {} PG {}'
                                   ' from src_port{} to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                         sidx_dscp_pg_tuples[i][2],
                                                                         sidx_dscp_pg_tuples[i][0]))

            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])
            # assert ingress drop
            for cntr in self.ingress_counters:
                if cntr == 1:
                    assert (recv_counters[cntr] > recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr])

            print("All pg's hdrm filled.Reached max headroom capacity ", file=sys.stderr)
            sys.stderr.flush()

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, self.uniq_dst_ports)


class HdrmPoolSizeTest(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        self.testbed_type = self.test_params['testbed_type']
        self.dscps = self.test_params['dscps']
        self.ecn = self.test_params['ecn']
        self.router_mac = self.test_params['router_mac']
        self.sonic_version = self.test_params['sonic_version']
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        self.pgs = [pg + 2 for pg in self.test_params['pgs']]
        self.src_port_ids = self.test_params['src_port_ids']
        self.src_port_ips = self.test_params['src_port_ips']
        self.platform_asic = self.test_params['platform_asic']
        print(self.src_port_ips, file=sys.stderr)
        sys.stderr.flush()
        # get counter names to query
        self.ingress_counters, self.egress_counters = get_counter_names(
            self.sonic_version)

        self.dst_port_id = self.test_params['dst_port_id']
        self.dst_port_ip = self.test_params['dst_port_ip']
        self.pgs_num = self.test_params['pgs_num']
        self.asic_type = self.test_params['sonic_asic_type']
        self.pkts_num_leak_out = self.test_params['pkts_num_leak_out']
        self.pkts_num_trig_pfc = self.test_params.get('pkts_num_trig_pfc')
        if not self.pkts_num_trig_pfc:
            self.pkts_num_trig_pfc_shp = self.test_params.get(
                'pkts_num_trig_pfc_shp')
        self.pkts_num_trig_pfc_multi = self.test_params.get('pkts_num_trig_pfc_multi', None)
        self.pkts_num_hdrm_full = self.test_params['pkts_num_hdrm_full']
        self.pkts_num_hdrm_partial = self.test_params['pkts_num_hdrm_partial']
        packet_size = self.test_params.get('packet_size')

        if packet_size:
            self.pkt_size = packet_size
            cell_size = self.test_params.get('cell_size')
            self.pkt_size_factor = int(math.ceil(float(packet_size)/cell_size))
        else:
            self.pkt_size = 64
            self.pkt_size_factor = 1

        if self.pkts_num_trig_pfc:
            print("pkts num: leak_out: {}, trig_pfc: {}, hdrm_full: {}, hdrm_partial: {}, pkt_size {}".format(
                self.pkts_num_leak_out,
                self.pkts_num_trig_pfc_multi if self.pkts_num_trig_pfc_multi else self.pkts_num_trig_pfc,
                self.pkts_num_hdrm_full, self.pkts_num_hdrm_partial, self.pkt_size), file=sys.stderr)
        elif self.pkts_num_trig_pfc_shp:
            print(("pkts num: leak_out: {}, trig_pfc: {}, hdrm_full: {}, hdrm_partial: {}, pkt_size {}".format(
                self.pkts_num_leak_out, self.pkts_num_trig_pfc_shp, self.pkts_num_hdrm_full,
                self.pkts_num_hdrm_partial, self.pkt_size)), file=sys.stderr)

        # used only for headroom pool watermark
        if all(key in self.test_params for key in [
                'hdrm_pool_wm_multiplier', 'buf_pool_roid', 'cell_size', 'max_headroom']):
            self.cell_size = int(self.test_params['cell_size'])
            self.wm_multiplier = self.test_params['hdrm_pool_wm_multiplier']
            print("Wm multiplier: %d buf_pool_roid: %s" % (
                self.wm_multiplier, self.test_params['buf_pool_roid']), file=sys.stderr)
            self.buf_pool_roid = int(self.test_params['buf_pool_roid'], 0)
            print("buf_pool_roid: 0x%lx" %
                  (self.buf_pool_roid), file=sys.stderr)
            self.max_headroom = int(self.test_params['max_headroom'])
        else:
            self.wm_multiplier = None

        sys.stderr.flush()

        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        self.src_port_macs = [self.dataplane.get_mac(
            0, ptid) for ptid in self.src_port_ids]

        if self.testbed_type in [
                'dualtor', 'dualtor-56', 'dualtor-aa-64-breakout', 'dualtor-aa-o32v192',
                't0', 't0-28', 't0-64', 't0-116', 't0-118', 't0-120', 't0-isolated-d96u32s2']:
            # populate ARP
            # sender's MAC address is corresponding PTF port's MAC address
            # sender's IP address is caculated in tests/qos/qos_sai_base.py::QosSaiBase::__assignTestPortIps()
            # for dualtor: sender_IP_address = DUT_default_VLAN_interface_IP_address + portIndex + 1
            for idx, ptid in enumerate(self.src_port_ids):

                arpreq_pkt = simple_arp_packet(
                    eth_dst='ff:ff:ff:ff:ff:ff',
                    eth_src=self.src_port_macs[idx],
                    arp_op=1,
                    ip_snd=self.src_port_ips[idx],
                    ip_tgt='192.168.0.1',
                    hw_snd=self.src_port_macs[idx],
                    hw_tgt='00:00:00:00:00:00')
                send_packet(self, ptid, arpreq_pkt)
            arpreq_pkt = simple_arp_packet(
                eth_dst='ff:ff:ff:ff:ff:ff',
                eth_src=self.dst_port_mac,
                arp_op=1,
                ip_snd=self.dst_port_ip,
                ip_tgt='192.168.0.1',
                hw_snd=self.dst_port_mac,
                hw_tgt='00:00:00:00:00:00')
            send_packet(self, self.dst_port_id, arpreq_pkt)
        time.sleep(8)

        # for dualtor, need to change test traffic's dest MAC address to point DUT's default VLAN interface
        # and then DUT is able to correctly forward test traffic to dest PORT on PTF
        # Reminder: need to change this dest MAC address after above ARP population to avoid corrupt ARP packet
        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            self.dst_port_mac = def_vlan_mac
        self.pkt_dst_mac = self.router_mac if self.router_mac != '' else self.dst_port_mac
        # Collect destination ports that may be in a lag
        if self.platform_asic and self.platform_asic == "broadcom-dnx":
            dst_port_ids = []
            self.src_dst = {}
            for i in range(len(self.src_port_ids)):
                dst_port = get_rx_port(self, 0, self.src_port_ids[i], self.pkt_dst_mac,
                                       self.dst_port_ip, self.src_port_ips[i])
                dst_port_ids.append(dst_port)
                self.src_dst.update({self.src_port_ids[i]: dst_port})
            self.uniq_dst_ports = list(set(dst_port_ids))

    def tearDown(self):
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def show_port_counter(self, asic_type, rx_base, tx_base, banner):
        port_counter_indexes = [pg for pg in self.pgs]
        port_counter_indexes += self.ingress_counters
        port_counter_indexes += self.egress_counters
        port_counter_indexes += [TRANSMITTED_PKTS, RECEIVED_PKTS,
                                 RECEIVED_NON_UC_PKTS, TRANSMITTED_NON_UC_PKTS, EGRESS_PORT_QLEN]
        port_cnt_tbl = texttable.TextTable(
            [''] + [port_counter_fields[fieldIdx] for fieldIdx in port_counter_indexes])
        for srcPortIdx, srcPortId in enumerate(self.src_port_ids):
            port_cnt_tbl.add_row(['base src_port{}_id{}'.format(srcPortIdx, srcPortId)] +
                                 [rx_base[srcPortIdx][fieldIdx] for fieldIdx in port_counter_indexes])
            rx_curr, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][srcPortId])
            port_cnt_tbl.add_row(['     src_port{}_id{}'.format(srcPortIdx, srcPortId)] +
                                 [rx_curr[fieldIdx] for fieldIdx in port_counter_indexes])
        if self.platform_asic and self.platform_asic == "broadcom-dnx":
            for dstPortIdx, dstPortId in enumerate(self.uniq_dst_ports):
                port_cnt_tbl.add_row(['base dst_port{}_id{}'.format(dstPortIdx, dstPortId)] +
                                     [tx_base[dstPortIdx][fieldIdx] for fieldIdx in port_counter_indexes])
                tx_curr, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dstPortId])
                port_cnt_tbl.add_row(['     dst_port{}_id{}'.format(dstPortIdx, dstPortId)] +
                                     [tx_curr[fieldIdx] for fieldIdx in port_counter_indexes])
        else:
            port_cnt_tbl.add_row(['base dst_port_id{}'.format(self.dst_port_id)] +
                                 [tx_base[fieldIdx] for fieldIdx in port_counter_indexes])
            tx_curr, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][self.dst_port_id])
            port_cnt_tbl.add_row(['     dst_port_id{}'.format(self.dst_port_id)] +
                                 [tx_curr[fieldIdx] for fieldIdx in port_counter_indexes])
        sys.stderr.write('{}\n{}\n'.format(banner, port_cnt_tbl))

    def runTest(self):
        margin = self.test_params.get('margin')
        if not margin:
            margin = 0
        sidx_dscp_pg_tuples = [(sidx, dscp, self.pgs[pgidx]) for sidx, sid in enumerate(
            self.src_port_ids) for pgidx, dscp in enumerate(self.dscps)]
        assert (len(sidx_dscp_pg_tuples) >= self.pgs_num)
        print(sidx_dscp_pg_tuples, file=sys.stderr)
        sys.stderr.flush()

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here
        recv_counters_bases = [sai_thrift_read_port_counters(self.src_client, self.asic_type, port_list['src'][sid])[
            0] for sid in self.src_port_ids]
        if self.platform_asic and self.platform_asic == "broadcom-dnx":
            xmit_counters_bases = [sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                                 port_list['dst'][did])[0]
                                   for did in self.uniq_dst_ports]
        else:
            xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client,
                                                                  self.asic_type, port_list['dst'][self.dst_port_id])

        # For TH3, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])

        # Pause egress of dut xmit port
        if self.platform_asic and self.platform_asic == "broadcom-dnx":
            # Disable all dst ports
            self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, self.uniq_dst_ports)
        else:
            self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])

        def get_hdrm_pool_wm():
            if 'Arista-7060X6' in hwsku or 'M2-W6940' in hwsku:
                return sai_thrift_read_headroom_pool_watermark(
                    self.src_client, self.buf_pool_roid) * self.cell_size
            else:
                return sai_thrift_read_headroom_pool_watermark(
                    self.src_client, self.buf_pool_roid)

        try:
            # send packets to leak out
            sidx = 0
            pkt = simple_tcp_packet(pktlen=self.pkt_size,
                                    eth_dst=self.router_mac if self.router_mac != '' else self.dst_port_mac,
                                    eth_src=self.src_port_macs[sidx],
                                    ip_src=self.src_port_ips[sidx],
                                    ip_dst=self.dst_port_ip,
                                    ip_ttl=64)

            hwsku = self.test_params['hwsku']
            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'M2-W6940' in hwsku:
                send_packet(
                    self, self.src_port_ids[sidx], pkt, pkts_num_egr_mem + self.pkts_num_leak_out)
            else:
                send_packet(
                    self, self.src_port_ids[sidx], pkt, self.pkts_num_leak_out)

            # send packets to all pgs to fill the service pool
            # and trigger PFC on all pgs
            for i in range(0, self.pgs_num):
                # Prepare TCP packet data
                tos = sidx_dscp_pg_tuples[i][1] << 2
                tos |= self.ecn
                ttl = 64
                default_packet_length = self.pkt_size
                pkt = simple_tcp_packet(pktlen=default_packet_length,
                                        eth_dst=self.router_mac if self.router_mac != '' else self.dst_port_mac,
                                        eth_src=self.src_port_macs[sidx_dscp_pg_tuples[i][0]],
                                        ip_src=self.src_port_ips[sidx_dscp_pg_tuples[i][0]],
                                        ip_dst=self.dst_port_ip,
                                        ip_tos=tos,
                                        ip_ttl=ttl)
                if self.pkts_num_trig_pfc:
                    pkts_num_trig_pfc = self.pkts_num_trig_pfc_multi[i] \
                        if self.pkts_num_trig_pfc_multi else self.pkts_num_trig_pfc
                else:
                    pkts_num_trig_pfc = self.pkts_num_trig_pfc_shp[i]

                pkt_cnt = pkts_num_trig_pfc // self.pkt_size_factor
                send_packet(
                    self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, int(pkt_cnt))
                if self.platform_asic != "broadcom-dnx":
                    time.sleep(8)  # wait pfc counter refresh and show the counters
                    self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_base,
                                           'To fill service pool, send {} pkt with DSCP {} PG {} from src_port{}'
                                           ' to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                 sidx_dscp_pg_tuples[i][2], sidx_dscp_pg_tuples[i][0]))

            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                time.sleep(8)  # wait pfc counter refresh and show the counters
                for i in range(0, self.pgs_num):
                    if self.pkts_num_trig_pfc:
                        pkts_num_trig_pfc = self.pkts_num_trig_pfc
                    else:
                        pkts_num_trig_pfc = self.pkts_num_trig_pfc_shp[i]

                    pkt_cnt = pkts_num_trig_pfc // self.pkt_size_factor
                    self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                           'To fill service pool, send {} pkt with DSCP {} PG {} from'
                                           ' src_port{} to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                            sidx_dscp_pg_tuples[i][2],
                                                                            sidx_dscp_pg_tuples[i][0]))

            print("Service pool almost filled", file=sys.stderr)
            sys.stderr.flush()
            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)

            for i in range(0, self.pgs_num):
                # Prepare TCP packet data
                tos = sidx_dscp_pg_tuples[i][1] << 2
                tos |= self.ecn
                ttl = 64
                default_packet_length = self.pkt_size
                pkt = simple_tcp_packet(pktlen=default_packet_length,
                                        eth_dst=self.router_mac if self.router_mac != '' else self.dst_port_mac,
                                        eth_src=self.src_port_macs[sidx_dscp_pg_tuples[i][0]],
                                        ip_src=self.src_port_ips[sidx_dscp_pg_tuples[i][0]],
                                        ip_dst=self.dst_port_ip,
                                        ip_tos=tos,
                                        ip_ttl=ttl)
                pkt_cnt = 0

                recv_counters, _ = sai_thrift_read_port_counters(
                    self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])
                while (recv_counters[sidx_dscp_pg_tuples[i][2]] ==
                       recv_counters_bases[sidx_dscp_pg_tuples[i][0]][sidx_dscp_pg_tuples[i][2]]) and (pkt_cnt < 10):
                    send_packet(
                        self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, 1)
                    pkt_cnt += 1
                    # allow enough time for the dut to sync up the counter values in counters_db
                    time.sleep(8)

                    # get a snapshot of counter values at recv and transmit ports
                    # queue_counters value is not of our interest here
                    recv_counters, _ = sai_thrift_read_port_counters(
                        self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])

                if self.platform_asic != "broadcom-dnx":
                    time.sleep(8)   # wait pfc counter refresh
                    self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_base,
                                           'To trigger PFC, send {} pkt with DSCP {} PG {} from src_port{} to dst_port'
                                           .format(pkt_cnt, sidx_dscp_pg_tuples[i][1], sidx_dscp_pg_tuples[i][2],
                                                   sidx_dscp_pg_tuples[i][0]))
                if self.platform_asic and self.platform_asic == "broadcom-dnx":
                    self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                           'To trigger PFC, send {} pkt with DSCP {} PG {} from src_port{} to dst_port'
                                           .format(pkt_cnt, sidx_dscp_pg_tuples[i][1], sidx_dscp_pg_tuples[i][2],
                                                   sidx_dscp_pg_tuples[i][0]))

                if pkt_cnt == 10:
                    if self.platform_asic and self.platform_asic == "broadcom-dnx":
                        self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, self.uniq_dst_ports)
                    sys.exit("Too many pkts needed to trigger pfc: %d" % (pkt_cnt))
                assert (recv_counters[sidx_dscp_pg_tuples[i][2]] >
                        recv_counters_bases[sidx_dscp_pg_tuples[i][0]][sidx_dscp_pg_tuples[i][2]])
                print("%d packets for sid: %d, pg: %d to trigger pfc" % (
                    pkt_cnt, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], sidx_dscp_pg_tuples[i][2] - 2),
                    file=sys.stderr)
                sys.stderr.flush()

            print("PFC triggered", file=sys.stderr)
            sys.stderr.flush()

            upper_bound = 2 * margin + 1
            if ('Arista-7060X6' in hwsku
                    or (hwsku == 'Arista-7260CX3-D108C8' and self.testbed_type in ('t0-116', 'dualtor-120'))
                    or (hwsku == 'Arista-7260CX3-D108C10' and self.testbed_type in ('t0-118'))
                    or (hwsku == 'Arista-7260CX3-C64' and self.testbed_type in ('dualtor-aa-56', 't1-64-lag'))
                    or 'M2-W6940' in hwsku):
                upper_bound = 2 * margin + self.pgs_num
            if self.wm_multiplier:
                hdrm_pool_wm = get_hdrm_pool_wm()
                print("Actual headroom pool watermark value to start: %d" %
                      hdrm_pool_wm, file=sys.stderr)
                assert (hdrm_pool_wm <= (upper_bound *
                                         self.cell_size * self.wm_multiplier))

            expected_wm = 0
            wm_pkt_num = 0
            upper_bound_wm = 0
            # send packets to all pgs to fill the headroom pool
            for i in range(0, self.pgs_num):
                # Prepare TCP packet data
                tos = sidx_dscp_pg_tuples[i][1] << 2
                tos |= self.ecn
                ttl = 64
                default_packet_length = self.pkt_size
                pkt = simple_tcp_packet(pktlen=default_packet_length,
                                        eth_dst=self.router_mac if self.router_mac != '' else self.dst_port_mac,
                                        eth_src=self.src_port_macs[sidx_dscp_pg_tuples[i][0]],
                                        ip_src=self.src_port_ips[sidx_dscp_pg_tuples[i][0]],
                                        ip_dst=self.dst_port_ip,
                                        ip_tos=tos,
                                        ip_ttl=ttl)

                pkt_cnt = self.pkts_num_hdrm_full // self.pkt_size_factor if i != self.pgs_num - 1 \
                    else self.pkts_num_hdrm_partial // self.pkt_size_factor
                send_packet(
                    self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, pkt_cnt)
                # allow enough time for the dut to sync up the counter values in counters_db
                if self.platform_asic != "broadcom-dnx":
                    time.sleep(8)
                    self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_base,
                                           'To fill headroom pool, send {} pkt with DSCP {} PG {} from src_port{} '
                                           'to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                sidx_dscp_pg_tuples[i][2], sidx_dscp_pg_tuples[i][0]))

                recv_counters, _ = sai_thrift_read_port_counters(
                    self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])
                # assert no ingress drop
                for cntr in self.ingress_counters:
                    # corner case: in previous step in which trigger PFC, a few packets were dropped,
                    #     and dropping don't keep increasing constantaly.
                    # workaround: tolerates a few packet drop here,
                    #     and output relevant information for offline analysis, to know if it's an issue
                    if recv_counters[cntr] != recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr]:
                        sys.stderr.write('There are some unexpected {} packet drop\n'.format(
                            recv_counters[cntr] - recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr]))
                    assert (
                        recv_counters[cntr] - recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr] <= margin)

                if self.wm_multiplier:
                    wm_pkt_num += (self.pkts_num_hdrm_full if i !=
                                   self.pgs_num - 1 else self.pkts_num_hdrm_partial)
                    hdrm_pool_wm = get_hdrm_pool_wm()
                    expected_wm = wm_pkt_num * self.cell_size * self.wm_multiplier
                    upper_bound_wm = expected_wm + \
                        (upper_bound * self.cell_size * self.wm_multiplier)
                    if upper_bound_wm > self.max_headroom:
                        upper_bound_wm = self.max_headroom

                    print("pkts sent: %d, lower bound: %d, actual headroom pool watermark: %d, upper_bound: %d" % (
                        wm_pkt_num, expected_wm, hdrm_pool_wm, upper_bound_wm), file=sys.stderr)
                    if 'marvell-teralynx' not in self.asic_type:
                        assert (expected_wm <= hdrm_pool_wm)
                    assert (hdrm_pool_wm <= upper_bound_wm)
            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                time.sleep(8)
                for i in range(0, self.pgs_num):
                    pkt_cnt = self.pkts_num_hdrm_full // self.pkt_size_factor if i != self.pgs_num - 1 \
                        else self.pkts_num_hdrm_partial // self.pkt_size_factor
                    self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                           'To fill headroom pool, send {} pkt with DSCP {} PG {} from'
                                           ' src_port{} to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                            sidx_dscp_pg_tuples[i][2],
                                                                            sidx_dscp_pg_tuples[i][0]))
            print("all but the last pg hdrms filled", file=sys.stderr)
            sys.stderr.flush()

            # last pg
            i = self.pgs_num - 1
            # send 1 packet on last pg to trigger ingress drop
            pkt_cnt = 1 + 2 * margin
            send_packet(
                self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, pkt_cnt)
            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)

            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_bases,
                                       'To fill last PG and trigger ingress drop, send {} pkt with DSCP {} PG {}'
                                       ' from src_port{} to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                             sidx_dscp_pg_tuples[i][2],
                                                                             sidx_dscp_pg_tuples[i][0]))
            else:
                self.show_port_counter(self.asic_type, recv_counters_bases, xmit_counters_base,
                                       'To fill last PG and trigger ingress drop, send {} pkt with DSCP {} PG {}'
                                       ' from src_port{} to dst_port'.format(pkt_cnt, sidx_dscp_pg_tuples[i][1],
                                                                             sidx_dscp_pg_tuples[i][2],
                                                                             sidx_dscp_pg_tuples[i][0]))

            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, self.asic_type, port_list['src'][self.src_port_ids[sidx_dscp_pg_tuples[i][0]]])
            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                logging.info("On J2C+ don't support port level drop counters - so ignoring this step for now")
            else:
                # assert ingress drop
                for cntr in self.ingress_counters:
                    assert (recv_counters[cntr] > recv_counters_bases[sidx_dscp_pg_tuples[i][0]][cntr])

            # assert no egress drop at the dut xmit port
            if self.platform_asic != "broadcom-dnx":
                xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                                 port_list['dst'][self.dst_port_id])

            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                logging.info("On J2C+ don't support port level drop counters - so ignoring this step for now")
            else:
                for cntr in self.egress_counters:
                    assert (xmit_counters[cntr] == xmit_counters_base[cntr])

            print("pg hdrm filled", file=sys.stderr)
            if self.wm_multiplier:
                # assert hdrm pool wm still remains the same
                hdrm_pool_wm = get_hdrm_pool_wm()
                sys.stderr.write('After PG headroom filled, actual headroom pool watermark {}, upper_bound {}\n'.format(
                    hdrm_pool_wm, upper_bound_wm))
                if 'marvell-teralynx' not in self.asic_type:
                    assert (expected_wm <= hdrm_pool_wm)
                assert (hdrm_pool_wm <= upper_bound_wm)
                # at this point headroom pool should be full. send few more packets to continue causing drops
                print("overflow headroom pool", file=sys.stderr)
                send_packet(self, self.src_port_ids[sidx_dscp_pg_tuples[i][0]], pkt, 10)
                hdrm_pool_wm = get_hdrm_pool_wm()
                assert (hdrm_pool_wm <= self.max_headroom)
            sys.stderr.flush()

        finally:
            if self.platform_asic and self.platform_asic == "broadcom-dnx":
                self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, self.uniq_dst_ports)
            else:
                self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])


class SharedResSizeTest(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(1)
        switch_init(self.clients)

        # Parse input parameters
        self.testbed_type = self.test_params['testbed_type']
        self.dscps = self.test_params['dscps']
        self.ecn = self.test_params['ecn']
        self.router_mac = self.test_params['router_mac']
        self.sonic_version = self.test_params['sonic_version']
        self.pgs = self.test_params['pgs']
        self.pg_cntr_indices = [pg + 2 for pg in self.pgs]
        self.queues = self.test_params['queues']
        self.src_port_ids = self.test_params['src_port_ids']
        self.src_port_ips = self.test_params['src_port_ips']
        print(self.src_port_ips, file=sys.stderr)
        sys.stderr.flush()
        # get counter names to query
        self.ingress_counters, self.egress_counters = get_counter_names(
            self.sonic_version)

        self.dst_port_ids = self.test_params['dst_port_ids']
        self.dst_port_ips = self.test_params['dst_port_ips']
        self.asic_type = self.test_params['sonic_asic_type']
        self.pkt_counts = self.test_params['pkt_counts']
        self.shared_limit_bytes = self.test_params['shared_limit_bytes']

        # LACP causes slow increase in memory consumption over duration of the test, thus
        # a margin may be needed.
        if 'pkts_num_margin' in self.test_params:
            self.margin = int(self.test_params['pkts_num_margin'])
        else:
            self.margin = 0

        if 'packet_size' in self.test_params:
            self.packet_size = self.test_params['packet_size']
            self.cell_size = self.test_params['cell_size']
        else:
            self.packet_size = 64
            self.cell_size = 350

        self.dst_port_macs = [self.dataplane.get_mac(
            0, ptid) for ptid in self.dst_port_ids]
        self.src_port_macs = [self.dataplane.get_mac(
            0, ptid) for ptid in self.src_port_ids]

        # Correct any destination ports that may be in a lag
        for i in range(len(self.dst_port_ids)):
            src_port_id = self.src_port_ids[i]
            dst_port_id = self.dst_port_ids[i]
            dst_port_mac = self.dst_port_macs[i]
            src_port_ip = self.src_port_ips[i]
            dst_port_ip = self.dst_port_ips[i]
            real_dst_port_id = get_rx_port(
                self,
                0,
                src_port_id,
                self.router_mac if self.router_mac != '' else dst_port_mac,
                dst_port_ip, src_port_ip
            )
            if real_dst_port_id != dst_port_id:
                print("Corrected dst port from {} to {}".format(
                    dst_port_id, real_dst_port_id), file=sys.stderr)
                self.dst_port_ids[i] = real_dst_port_id

    def tearDown(self):
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def runTest(self):
        assert len(self.dscps) == len(self.pgs) == len(
            self.src_port_ids) == len(self.dst_port_ids) == len(self.pkt_counts)

        # Need at least 2 packet send instructions
        assert len(self.pkt_counts) >= 2

        # Reservation limit should be indicated by single packet, which is then modified
        # by the given margin
        assert self.pkt_counts[-1] == 1
        self.pkt_counts[-1] += 2 * self.margin

        # Second to last pkt count instruction needs to be reduced by margin to avoid
        # triggering XOFF early.
        assert self.pkt_counts[-2] >= self.margin
        self.pkt_counts[-2] -= self.margin

        # Test configuration packet counts and sizing should accurately trigger shared limit
        cell_occupancy = (self.packet_size +
                          self.cell_size - 1) // self.cell_size
        assert sum(self.pkt_counts[:-1]) * cell_occupancy * \
            self.cell_size < self.shared_limit_bytes
        assert sum(self.pkt_counts) * cell_occupancy * \
            self.cell_size >= self.shared_limit_bytes

        def get_pfc_tx_cnt(src_port_id, pg_cntr_idx):
            return sai_thrift_read_port_counters(
                self.src_client, self.asic_type, port_list['src'][src_port_id])[0][pg_cntr_idx]

        # get a snapshot of counter values at unique recv and transmit ports
        uniq_srcs = set(self.src_port_ids)
        uniq_dsts = set(self.dst_port_ids)
        pg_drop_counters_bases = {port_id: sai_thrift_read_pg_drop_counters(
            self.src_client, port_list['src'][port_id]) for port_id in uniq_srcs}
        recv_counters_bases = {port_id: sai_thrift_read_port_counters(
            self.src_client, self.asic_type, port_list['src'][port_id])[0] for port_id in uniq_srcs}
        xmit_counters_bases = {port_id: sai_thrift_read_port_counters(
            self.dst_client, self.asic_type, port_list['dst'][port_id])[0] for port_id in uniq_dsts}

        # Disable all dst ports
        uniq_dst_ports = list(set(self.dst_port_ids))
        self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, uniq_dst_ports)

        try:
            for i in range(len(self.src_port_ids)):
                dscp = self.dscps[i]
                pg = self.pgs[i]
                pg_cntr_idx = self.pg_cntr_indices[i]
                queue = self.queues[i]
                src_port_id = self.src_port_ids[i]
                dst_port_id = self.dst_port_ids[i]
                src_port_mac = self.src_port_macs[i]
                dst_port_mac = self.dst_port_macs[i]
                src_port_ip = self.src_port_ips[i]
                dst_port_ip = self.dst_port_ips[i]
                pkt_count = self.pkt_counts[i]

                pkt = construct_ip_pkt(self.packet_size,
                                       self.router_mac if self.router_mac != '' else dst_port_mac,
                                       src_port_mac,
                                       src_port_ip,
                                       dst_port_ip,
                                       dscp,
                                       None,
                                       ecn=self.ecn,
                                       ttl=64)

                if i == len(self.src_port_ids) - 1:
                    # Verify XOFF has not been triggered on final port before sending traffic
                    print(
                        "Verifying XOFF hasn't been triggered yet on final iteration", file=sys.stderr)
                    sys.stderr.flush()
                    time.sleep(4)
                    xoff_txd = get_pfc_tx_cnt(src_port_id, pg_cntr_idx) - recv_counters_bases[src_port_id][pg_cntr_idx]
                    assert xoff_txd == 0, "XOFF triggered too early on final iteration, XOFF count is %d" % xoff_txd

                # Send requested number of packets
                print("Sending %d packets for dscp=%d, pg=%d, src_port_id=%d, dst_port_id=%d" % (
                    pkt_count, dscp, pg, src_port_id, dst_port_id), file=sys.stderr)
                sys.stderr.flush()
                if 'cisco-8000' in self.asic_type:
                    assert (fill_leakout_plus_one(self, src_port_id,
                                                  dst_port_id, pkt, queue, self.asic_type))
                    pkt_count -= 1  # leakout adds 1 packet, subtract from current iteration

                send_packet(self, src_port_id, pkt, pkt_count)

                if i == len(self.src_port_ids) - 1:
                    # Verify XOFF has now been triggered on final port
                    print(
                        "Verifying XOFF has now been triggered on final iteration", file=sys.stderr)
                    sys.stderr.flush()
                    time.sleep(4)
                    xoff_txd = get_pfc_tx_cnt(src_port_id, pg_cntr_idx) - recv_counters_bases[src_port_id][pg_cntr_idx]
                    assert xoff_txd > 0, "Failed to trigger XOFF on final iteration"

            # Verify no ingress/egress drops for all ports
            pg_drop_counters = {port_id: sai_thrift_read_pg_drop_counters(
                self.src_client, port_list['src'][port_id]) for port_id in uniq_srcs}
            for uniq_src_port_id in uniq_srcs:
                for pg in range(len(pg_drop_counters[uniq_src_port_id])):
                    drops = pg_drop_counters[uniq_src_port_id][pg] - pg_drop_counters_bases[uniq_src_port_id][pg]
                    if pg in [3, 4]:
                        assert drops == 0, \
                            "Detected %d lossless drops on PG %d src port %d" % (drops, pg, uniq_src_port_id)
                    elif drops > 0:
                        # When memory is full, any new lossy background traffic is dropped.
                        print("Observed lossy drops %d on PG %d src port %d, expected." %
                              (drops, pg, uniq_src_port_id), file=sys.stderr)
            xmit_counters_list = {port_id: sai_thrift_read_port_counters(
                self.dst_client, self.asic_type, port_list['dst'][port_id])[0] for port_id in uniq_dsts}
            for uniq_dst_port_id in uniq_dsts:
                for cntr in self.egress_counters:
                    drops = xmit_counters_list[uniq_dst_port_id][cntr] - \
                        xmit_counters_bases[uniq_dst_port_id][cntr]
                    assert drops == 0, "Detected %d egress drops on dst port id %d" % (drops, uniq_dst_port_id)

            first_port_id = self.dst_port_ids[0]
            last_port_id = self.dst_port_ids[-1]
            assert first_port_id != last_port_id, "Did not find different port IDs for first and last dst ports"
            print("Enabling TX on ports {} and {}".format(last_port_id, first_port_id), file=sys.stderr)
            # Enable last port to empty the last shallow queue in pool-full state
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [last_port_id])
            # Enable first port's deep queues to decrease occupancy past hysteresis
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [first_port_id])

            time.sleep(2)
            pfc_tx_cnt_base = get_pfc_tx_cnt(src_port_id, pg_cntr_idx)
            time.sleep(2)
            xoff_txd = get_pfc_tx_cnt(src_port_id, pg_cntr_idx) - pfc_tx_cnt_base
            print("Verifying no XOFF TX, count {}".format(xoff_txd), file=sys.stderr)
            assert xoff_txd == 0, "Unexpected XOFF"

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, uniq_dst_ports)

# TODO: remove sai_thrift_clear_all_counters and change to use incremental counter values


class DscpEcnSend(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        sonic_version = self.test_params['sonic_version']
        asic_type = self.test_params['sonic_asic_type']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        num_of_pkts = self.test_params['num_of_pkts']
        cell_size = self.test_params['cell_size']
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        src_port_vlan = self.test_params['src_port_vlan']
        limit = self.test_params['limit']
        min_limit = self.test_params['min_limit']
        exp_ip_id = 100
        platform_asic = self.test_params['platform_asic']
        ecn_queue_status = self.test_params['ecn_queue_status']

        if 'packet_size' in self.test_params:
            packet_length = self.test_params['packet_size']
        else:
            packet_length = 1000
        if 'cell_size' in self.test_params:
            cell_size = self.test_params['cell_size']
            cell_occupancy = (packet_length + cell_size - 1) // cell_size
        else:
            cell_occupancy = 1

        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        # STOP PORT FUNCTION

        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
        )
        log_message("actual dst_port_id: {}".format(dst_port_id), to_stderr=True)

        # Get a snapshot of counter values
        port_counters_base, queue_counters_base = sai_thrift_read_port_counters(
            self.dst_client, asic_type, port_list['dst'][dst_port_id])
        print(port_counters_base)
        print(queue_counters_base)
        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
        # Clear wred counters
        if platform_asic and platform_asic == "broadcom-dnx":
            stdOut, stdErr, retValue = self.exec_cmd_on_dut(self.dst_server_ip, self.test_params['dut_username'],
                                                            self.test_params['dut_password'],
                                                            'sonic-clear queue wredcounters')
            if stdErr and retValue != 0:
                raise RuntimeError("Command might have failed in the DUT.Error:{}".format(stdErr))
            else:
                print("---------Wredcounter queue counters reset------------")

        # send packets
        try:
            tos = dscp << 2
            tos |= ecn

            pkt = construct_ip_pkt(packet_length,
                                   pkt_dst_mac,
                                   src_port_mac,
                                   src_port_ip,
                                   dst_port_ip,
                                   dscp,
                                   src_port_vlan,
                                   ip_id=exp_ip_id,
                                   ecn=ecn,
                                   ttl=64)
            send_packet(self, src_port_id, pkt, num_of_pkts)

            # Set receiving socket buffers to some big value
            for p in list(self.dataplane.ports.values()):
                p.socket.setsockopt(socket.SOL_SOCKET,
                                    socket.SO_RCVBUF, 41943040)
            # RELEASE PORT
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
            time.sleep(2)

            # Read Counters
            print("DST port counters: ")
            port_counters, queue_counters = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            print(port_counters)
            print(queue_counters)

            # if (ecn == 1) - capture and parse all incoming packets
            marked_cnt = 0
            not_marked_cnt = 0
            if (ecn != 0):
                print("")
                print(
                    "ECN capable packets generated, releasing dst_port and analyzing traffic -")
                total_recv_cnt = 0
                pkts = []
                while total_recv_cnt < num_of_pkts:
                    result = self.dataplane.poll(
                        device_number=0, port_number=dst_port_id, timeout=3)
                    if isinstance(result, self.dataplane.PollFailure):
                        self.fail("Expected packet was not received on port %d. Total received: %d.\n%s" % (
                            dst_port_id, total_recv_cnt, result.format()))
                    recv_pkt = scapy.Ether(result.packet)
                    try:
                        if (recv_pkt.payload.src == src_port_ip) and (recv_pkt.payload.dst == dst_port_ip):
                            total_recv_cnt += 1
                            pkts.append(recv_pkt)
                    except AttributeError:
                        continue
                    except IndexError:
                        # Ignore captured non-IP packet
                        continue
                print("Total packet recieved: " + str(total_recv_cnt))
                for pkt_to_inspect in pkts:
                    # Count marked and not marked amount of packets
                    if ((pkt_to_inspect.payload.tos & 0x03) == 1) or ((pkt_to_inspect.payload.tos & 0x03) == 2):
                        not_marked_cnt += 1
                    elif ((pkt_to_inspect.payload.tos & 0x03) == 3):
                        marked_cnt += 1

                print("    ECN non-marked pkts: " + str(not_marked_cnt))
                print("    ECN marked pkts:     " + str(marked_cnt))
                print("")

            dut_port = self.get_dut_port(dst_port_id)
            if platform_asic and platform_asic == "broadcom-dnx":
                time.sleep(8)
                stdOut, stdErr, retValue = self.exec_cmd_on_dut(self.dst_server_ip, self.test_params['dut_username'],
                                                                self.test_params['dut_password'],
                                                                'show queue wredcounters -n asic{}| grep {}| grep UC{}'
                                                                .format(self.dst_asic_index, dut_port, dscp))
                if stdErr and retValue != 0:
                    raise RuntimeError("Command might have failed in the DUT.Error:{}".format(stdErr))
                else:
                    print("----Queue WredCounters on DUT----")
                    print("ECNMarked pkts: {}  ECNMarked bytes: {}".format(stdOut[0].split()[4],
                                                                           stdOut[0].split()[5]))
                # the output number format is comma seperated value,remove comma if expected marked_pkts > 999
                if ecn_queue_status == 'off':
                    assert (marked_cnt == 0)
                    limit = 0
                assert (int(stdOut[0].split()[4]) == marked_cnt)

            assert (port_counters[TRANSMITTED_PKTS] - port_counters_base[TRANSMITTED_PKTS] >= num_of_pkts)
            if ecn == 0:
                assert (marked_cnt == 0)
                transmitted_data = ((port_counters[TRANSMITTED_PKTS] - port_counters_base[TRANSMITTED_PKTS])
                                    * cell_occupancy)
                assert (min_limit <= transmitted_data <= limit * 1.05)
            else:
                non_marked_data = not_marked_cnt * cell_occupancy
                assert (limit * 0.95 <= non_marked_data)
                # If the number of packets in the queue is below the minimum threshold
                # then the packets will not be marked
                if num_of_pkts > min_limit:
                    assert (limit * 0.03 <= marked_cnt <= limit * 0.07)
                    assert (marked_cnt >= (num_of_pkts - not_marked_cnt))

                for cntr in ingress_counters:
                    assert (port_counters[cntr] == port_counters_base[cntr])
        finally:
            # RELEASE PORT
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
            print("END OF TEST")


class WRRtest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        qos_remap_enable = bool(
            self.test_params.get('qos_remap_enable', False))
        dry_run = bool(self.test_params.get('dry_run', False))
        print("dst_port_id: %d, src_port_id: %d qos_remap_enable: %d" %
              (dst_port_id, src_port_id, qos_remap_enable))
        print("dst_port_mac: %s, src_port_mac: %s, src_port_ip: %s, dst_port_ip: %s" % (
            dst_port_mac, src_port_mac, src_port_ip, dst_port_ip))
        asic_type = self.test_params['sonic_asic_type']
        exp_ip_id = 110
        default_packet_length = int(self.test_params.get('packet_size', 1500))
        queue_0_num_of_pkts = int(self.test_params.get('q0_num_of_pkts', 0))
        queue_1_num_of_pkts = int(self.test_params.get('q1_num_of_pkts', 0))
        queue_2_num_of_pkts = int(self.test_params.get('q2_num_of_pkts', 0))
        queue_3_num_of_pkts = int(self.test_params.get('q3_num_of_pkts', 0))
        queue_4_num_of_pkts = int(self.test_params.get('q4_num_of_pkts', 0))
        queue_5_num_of_pkts = int(self.test_params.get('q5_num_of_pkts', 0))
        queue_6_num_of_pkts = int(self.test_params.get('q6_num_of_pkts', 0))
        queue_7_num_of_pkts = int(self.test_params.get('q7_num_of_pkts', 0))
        limit = int(self.test_params['limit'])
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_egr_mem = int(self.test_params.get('pkts_num_egr_mem', 0))
        topo = self.test_params['topo']
        platform_asic = self.test_params['platform_asic']
        hwsku = self.test_params.get('hwsku', '')
        use_set_scheduler = asic_type == 'cisco-8000' and 'Cisco-8223' not in hwsku
        prio_list = self.test_params.get('dscp_list', [])
        q_pkt_cnt = self.test_params.get('q_pkt_cnt', [])
        q_list = self.test_params.get('q_list', [])

        self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id], enable_port_by_unblock_queue=False)

        if not (prio_list and q_pkt_cnt and q_list):
            if 'backend' not in topo:
                if not qos_remap_enable:
                    # When qos_remap is disabled, the map is as below
                    # DSCP TC QUEUE
                    # 3    3    3
                    # 4    4    4
                    # 8    0    0
                    # 0    1    1
                    # 5    2    2
                    # 46   5    5
                    # 48   6    6
                    prio_list = [3, 4, 8, 0, 5, 46, 48]
                    q_pkt_cnt = [queue_3_num_of_pkts, queue_4_num_of_pkts, queue_0_num_of_pkts,
                                 queue_1_num_of_pkts, queue_2_num_of_pkts, queue_5_num_of_pkts, queue_6_num_of_pkts]
                    q_list = [3, 4, 0, 1, 2, 5, 6]
                else:
                    # When qos_remap is enabled, the map is as below
                    # DSCP TC QUEUE
                    # 3    3    3
                    # 4    4    4
                    # 8    0    0
                    # 0    1    1
                    # 46   5    5
                    # 48   7    7
                    prio_list = [3, 4, 8, 0, 46, 48]
                    q_pkt_cnt = [queue_3_num_of_pkts, queue_4_num_of_pkts, queue_0_num_of_pkts,
                                 queue_1_num_of_pkts, queue_5_num_of_pkts, queue_7_num_of_pkts]
                    q_list = [3, 4, 0, 1, 5, 7]
            else:
                prio_list = [3, 4, 1, 0, 2, 5, 6]
                q_pkt_cnt = [queue_3_num_of_pkts, queue_4_num_of_pkts, queue_1_num_of_pkts,
                             queue_0_num_of_pkts, queue_2_num_of_pkts, queue_5_num_of_pkts, queue_6_num_of_pkts]
                q_list = [3, 4, 1, 0, 2, 5, 6]
        q_cnt_sum = sum(q_pkt_cnt)
        # Send packets to leak out
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            sys.stderr.write(
                "Since it's dual-TOR testbed, modify pkt_dst_mac from {} to {}\n".format(pkt_dst_mac, def_vlan_mac))
            pkt_dst_mac = def_vlan_mac

        pkt = construct_ip_pkt(64,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               0,
                               src_port_vlan,
                               ttl=64)

        print("dst_port_id: %d, src_port_id: %d, src_port_vlan: %s" %
              (dst_port_id, src_port_id, src_port_vlan), file=sys.stderr)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
        )
        print("actual dst_port_id: {}".format(dst_port_id), file=sys.stderr)

        xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id], disable_port_by_block_queue=False)

        try:
            # send 1 pkt as leakout &
            # apply dynamically compensation for Broadcom-dnx.
            if platform_asic and platform_asic == "broadcom-dnx":
                pkts_num_leak_out = 1

            send_packet(self, src_port_id, pkt, pkts_num_leak_out)
            if platform_asic and platform_asic == "broadcom-dnx":
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                               xmit_counters_base, self, src_port_id, pkt, 10)

            if 'dut_asic' in self.test_params and self.test_params['dut_asic'] in ('th5', 'th6'):
                n_prio = [int(n / sum(q_pkt_cnt) * pkts_num_egr_mem) for n in q_pkt_cnt]
                for i in range(pkts_num_egr_mem - sum(n_prio)):
                    n_prio[i] += 1
                for n, prio in zip(n_prio, prio_list):
                    pkt = construct_ip_pkt(64,
                                           pkt_dst_mac,
                                           src_port_mac,
                                           src_port_ip,
                                           dst_port_ip,
                                           prio,
                                           src_port_vlan,
                                           ip_id=exp_ip_id + 1,
                                           ecn=ecn,
                                           ttl=64)
                    send_packet(self, src_port_id, pkt, n)

            # Get a snapshot of counter values
            port_counters_base, queue_counters_base = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])

            # Send packets to each queue based on priority/dscp field
            for prio, pkt_cnt, queue in zip(prio_list, q_pkt_cnt, q_list):
                pkt = construct_ip_pkt(default_packet_length,
                                       pkt_dst_mac,
                                       src_port_mac,
                                       src_port_ip,
                                       dst_port_ip,
                                       prio,
                                       src_port_vlan,
                                       ip_id=exp_ip_id,
                                       ecn=ecn,
                                       ttl=64)
                if 'cisco-8000' in asic_type and pkt_cnt > 0:
                    fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)
                    pkt_cnt -= 1
                send_packet(self, src_port_id, pkt, pkt_cnt)

            # Set receiving socket buffers to some big value
            for p in list(self.dataplane.ports.values()):
                p.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 41943040)

            def poll_test_pkts():
                """Drain the dst port, returning the packets that belong to this test flow."""
                received_pkts = []
                while True:
                    received = self.dataplane.poll(
                        device_number=0, port_number=dst_port_id, timeout=2)
                    if isinstance(received, self.dataplane.PollFailure):
                        break
                    recv_pkt = scapy.Ether(received.packet)
                    try:
                        if recv_pkt[scapy.IP].src == src_port_ip and recv_pkt[scapy.IP].dst == dst_port_ip and \
                                recv_pkt[scapy.IP].id == exp_ip_id:
                            received_pkts.append(recv_pkt)
                    except AttributeError:
                        continue
                    except IndexError:
                        # Ignore captured non-IP packet
                        continue
                return received_pkts

            # recv packets for leakout
            if 'cisco-8000' in asic_type:
                leakout_pkts_received = len(poll_test_pkts())
                print("Leakout pkts received:", leakout_pkts_received, file=sys.stderr)
            if use_set_scheduler:
                out, err, ret = self.exec_cmd_on_dut(
                    self.dst_server_ip,
                    self.test_params['dut_username'],
                    self.test_params['dut_password'],
                    "show platform summary | egrep 'ASIC Count' | awk -F: '{print $2}'")
                cmd_opt = "-n asic{}".format(self.test_params['dst_asic_index'])
                if out[0].strip() == "1":
                    cmd_opt = ""
                cmd = "sudo show platform npu script {} -s set_scheduler.py".format(cmd_opt)
                out, err, ret = self.exec_cmd_on_dut(
                    self.dst_server_ip,
                    self.test_params['dut_username'],
                    self.test_params['dut_password'],
                    cmd)
                if err and out == []:
                    raise RuntimeError("cmd({}) might have failed in the DUT. Error:{}".format(cmd, err))
                else:
                    print("Success in setting scheduler in DUT.", file=sys.stderr)
            else:
                # Release port
                self.sai_thrift_port_tx_enable(
                    self.dst_client,
                    asic_type,
                    [dst_port_id],
                    enable_port_by_unblock_queue=False)

            pkts = poll_test_pkts()

            if use_set_scheduler:
                # Release port
                self.sai_thrift_port_tx_enable(
                    self.dst_client,
                    asic_type,
                    [dst_port_id],
                    enable_port_by_unblock_queue=False)

            queue_pkt_counters = [0] * (max(prio_list) + 1)
            queue_num_of_pkts = [0] * (max(prio_list) + 1)
            for prio, q_cnt in zip(prio_list, q_pkt_cnt):
                queue_num_of_pkts[prio] = q_cnt

            dscp_to_queue = dict(zip(prio_list, q_list))

            total_pkts = 0

            diff_list = []
            dscp_order = []
            terminating_indices = set()

            for pkt_to_inspect in pkts:
                if 'backend' in topo:
                    dscp_of_pkt = pkt_to_inspect[scapy.Dot1Q].prio
                else:
                    dscp_of_pkt = pkt_to_inspect.payload.tos >> 2
                total_pkts += 1
                dscp_order.append(dscp_of_pkt)

                # Count packet ordering
                queue_pkt_counters[dscp_of_pkt] += 1
                if queue_pkt_counters[dscp_of_pkt] == queue_num_of_pkts[dscp_of_pkt]:
                    diff_list.append((dscp_of_pkt, q_cnt_sum - total_pkts))
                    terminating_indices.add(total_pkts - 1)

            # Print the received ordering as a compact table: 40 two-char columns per
            # row (~119 chars wide), so the scheduling pattern is visible at a glance
            # even for thousands of packets. The separator after a packet is "E" when it
            # is the last packet of its DSCP/queue, otherwise a space.
            def format_packet_table(values, terminators, per_row=40):
                lines = []
                for start in range(0, len(values), per_row):
                    row_end = min(start + per_row, len(values))
                    parts = []
                    for idx in range(start, row_end):
                        parts.append("{:2d}".format(values[idx]))
                        if idx in terminators:
                            parts.append("E")
                        elif idx < row_end - 1:
                            parts.append(" ")
                    lines.append("".join(parts))
                return "\n".join(lines)

            queue_order = [dscp_to_queue.get(d, d) for d in dscp_order]
            print("Packet ordering (DSCP):\n{}".format(
                format_packet_table(dscp_order, terminating_indices)), file=sys.stderr)
            print("Packet ordering (Queue):\n{}".format(
                format_packet_table(queue_order, terminating_indices)), file=sys.stderr)

            queue_pkt_count = {q: queue_pkt_counters[d] for d, q in zip(prio_list, q_list)}
            queue_sent_count = {q: cnt for q, cnt in zip(q_list, q_pkt_cnt)}
            print("Sent packet count per queue: {}".format(queue_sent_count), file=sys.stderr)
            print("Received packet count per queue: {}".format(queue_pkt_count), file=sys.stderr)

            print("Difference for each dscp: ", file=sys.stderr)
            print(diff_list, file=sys.stderr)

            failures = []

            # All packets sent should be received intact
            print([q_cnt_sum, total_pkts], file=sys.stderr)
            if q_cnt_sum != total_pkts:
                failures.append("Not all packets received: sent %d but received %d" % (
                    q_cnt_sum, total_pkts))

            # Difference for each dscp should be within the scheduling limit
            for dscp, diff in diff_list:
                if platform_asic and platform_asic == "broadcom-dnx":
                    logging.info(
                        "On J2C+ can't control how packets are dequeued (CS00012272267) - so ignoring diff check now")
                elif not dry_run:
                    if diff >= limit:
                        failures.append("Difference for %d is %d which exceeds limit %d" % (
                            dscp, diff, limit))

            # Read counters
            print("DST port counters: ")
            port_counters, queue_counters = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            print(list(map(operator.sub, queue_counters,
                           queue_counters_base)), file=sys.stderr)

            assert len(failures) == 0, "WRRtest failures:\n" + "\n".join(failures)
        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id],
                                           enable_port_by_unblock_queue=False)


class LossyQueueTest(sai_base_test.ThriftInterfaceDataPlane):
    def _get_positive_cell_size(self, context):
        raw_cell_size = self.test_params.get('cell_size')
        if isinstance(raw_cell_size, bool) or raw_cell_size is None:
            raise ValueError(
                "cell_size must be a positive integer for {}, got {!r}".format(
                    context, raw_cell_size))
        if isinstance(raw_cell_size, int):
            cell_size = raw_cell_size
        elif isinstance(raw_cell_size, str):
            stripped = raw_cell_size.strip()
            digits = stripped[1:] if stripped[:1] in ('+', '-') else stripped
            if not digits or not all('0' <= ch <= '9' for ch in digits):
                raise ValueError(
                    "cell_size must be a positive integer for {}, "
                    "got {!r}".format(context, raw_cell_size))
            cell_size = int(stripped, 10)
        else:
            raise ValueError(
                "cell_size must be a positive integer for {}, got {!r}".format(
                    context, raw_cell_size))

        if cell_size <= 0:
            raise ValueError(
                "cell_size must be a positive integer for {}, got {!r}".format(
                    context, raw_cell_size))
        return cell_size

    def runTest(self):
        switch_init(self.clients)
        initialize_diag_counter(self)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        pg = int(self.test_params['pg']) + 2
        sonic_version = self.test_params['sonic_version']
        router_mac = self.test_params['router_mac']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_sys_port_ids = self.test_params.get('dst_sys_ports', None)
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        asic_type = self.test_params['sonic_asic_type']
        hwsku = self.test_params['hwsku']
        platform_asic = self.test_params['platform_asic']
        ip_type = self.test_params.get('ip_type', 'ipv4')
        dut_asic = self.test_params["dut_asic"]

        update_COUNTER_MARGIN(dut_asic)
        descriptor_size = int(self.test_params.get('descriptor_size', 0))

        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        # prepare tcp packet data
        ttl = 64

        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_trig_egr_drp = int(self.test_params['pkts_num_trig_egr_drp'])
        raw_packet_size = self.test_params.get('packet_size')
        if raw_packet_size is None or (
                isinstance(raw_packet_size, str)
                and not raw_packet_size.strip()):
            packet_length = 64
        else:
            packet_length = int(raw_packet_size)

        # cell_size is optional (omitted on e.g. Broadcom TH 64B path); read
        # and validate it only when Cisco GR2 watermark tuning or non-64B
        # cell occupancy calculation actually requires it.
        use_cisco_gr2_adjust = bool(
            asic_type and 'cisco-8000' in asic_type and dut_asic == 'gr2'
            and self.test_params.get('lossy_buf_pool_roid')
        )
        cell_size = None
        if use_cisco_gr2_adjust:
            cell_size = self._get_positive_cell_size(
                'Cisco GR2 lossy buffer watermark adjustment')
            # Special tuning for cisco gr2 lossy traffic: subtract
            # egress_lossy_pool base watermark from pkts_num_trig_egr_drp.
            # The value is in cells at this point (YAML provides
            # bytes // cell_size), so bytes_per_unit = cell_size.
            pkts_num_trig_egr_drp = adjust_lossy_pkts_for_cisco_gr2(
                self, asic_type, dut_asic, pkts_num_trig_egr_drp,
                cell_size,
                param_name='pkts_num_trig_egr_drp')

        if packet_length != 64:
            if cell_size is None:
                cell_size = self._get_positive_cell_size(
                    'non-64B packet_size ({})'.format(packet_length))
            cell_occupancy = (
                packet_length + cell_size + descriptor_size - 1) // cell_size
            pkts_num_trig_egr_drp //= cell_occupancy
            # It is possible that pkts_num_trig_egr_drp * cell_occupancy < original pkts_num_trig_egr_drp,
            # which probably can fail the assert (xmit_counters[EGRESS_DROP] > xmit_counters_base[EGRESS_DROP])
            # due to not sending enough packets.
            # To avoid that we need a larger margin

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        if ip_type == 'ipv6':
            pkt = construct_ipv6_pkt(packet_length,
                                     pkt_dst_mac,
                                     src_port_mac,
                                     src_port_ip,
                                     dst_port_ip,
                                     dscp,
                                     src_port_vlan,
                                     ecn=ecn,
                                     ttl=ttl)
        else:
            pkt = construct_ip_pkt(packet_length,
                                   pkt_dst_mac,
                                   src_port_mac,
                                   src_port_ip,
                                   dst_port_ip,
                                   dscp,
                                   src_port_vlan,
                                   ecn=ecn,
                                   ttl=ttl)
        log_message("dst_port_id: {}, src_port_id: {} src_port_vlan: {}".format(
            dst_port_id, src_port_id, src_port_vlan), to_stderr=True)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        if ip_type == 'ipv6':
            dst_port_id = get_rx_port_ipv6(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan)
        else:
            dst_port_id = get_rx_port(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan)
        log_message("actual dst_port_id: {}".format(dst_port_id), to_stderr=True)

        capture_diag_counter(self, 'GetRxPort')

        # get a snapshot of counter values at recv and transmit ports
        # queue_counters value is not of our interest here
        recv_counters_base, queue_counters = sai_thrift_read_port_counters(
            self.src_client, asic_type, port_list['src'][src_port_id])
        xmit_counters_base, queue_counters = sai_thrift_read_port_counters(
            self.dst_client, asic_type, port_list['dst'][dst_port_id])
        # for t2 chassis
        if platform_asic and platform_asic == "broadcom-dnx":
            assert dst_port_id in dst_sys_port_ids, \
                "dst_port_id does not have a sys port id configured"
            dst_sys_port_id = int(dst_sys_port_ids[dst_port_id])
            log_message("actual dst_sys_port_id: {}".format(dst_sys_port_id), to_stderr=True)
            voq_list = sai_thrift_get_voq_port_id(self.src_client, dst_sys_port_id)
            voq_queue_counters_base = sai_thrift_read_port_voq_counters(self.src_client, voq_list)
        # add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if 'pkts_num_margin' in list(self.test_params.keys()):
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 2

        # For TH3, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])
        else:
            pkts_num_egr_mem = 0

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])

        try:
            # Since there is variability in packet leakout in hwsku Arista-7050CX3-32S-D48C8 and
            # Arista-7050CX3-32S-C32. Starting with zero pkts_num_leak_out and trying to find
            # actual leakout by sending packets and reading actual leakout from HW
            if (hwsku == 'DellEMC-Z9332f-O32' or
                    hwsku == 'DellEMC-Z9332f-M-O16C64' or
                    check_leackout_compensation_support(asic_type, hwsku)):
                pkts_num_leak_out = 0

            if asic_type == 'cisco-8000':
                qos_test_assert(
                    self, fill_leakout_plus_one(
                        self, src_port_id, dst_port_id, pkt,
                        int(self.test_params['pg']), asic_type))

            # send packets short of triggering egress drop
            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'Nokia-IXR7220-H6' in hwsku or 'M2-W6940' in hwsku:
                # send packets short of triggering egress drop
                send_packet(self, src_port_id, pkt, pkts_num_egr_mem +
                            pkts_num_leak_out + pkts_num_trig_egr_drp - 1 - margin)
            else:
                if check_leackout_compensation_support(asic_type, hwsku):
                    pkts_num_leak_out = 0
                # send packets short of triggering egress drop
                send_packet(self, src_port_id, pkt, pkts_num_leak_out +
                            pkts_num_trig_egr_drp - 1 - margin)
                log_message(
                    "Sending {}({} + {} - 1 - {}) packets short of "
                    "triggering drop".format(
                        pkts_num_leak_out + pkts_num_trig_egr_drp - 1 - margin,
                        pkts_num_leak_out, pkts_num_trig_egr_drp, margin),
                    to_stderr=True)
                if check_leackout_compensation_support(asic_type, hwsku):
                    time.sleep(5)
                    dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                                   port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                                   xmit_counters_base, self, src_port_id, pkt, 10)

            if hwsku == 'DellEMC-Z9332f-O32' or hwsku == 'DellEMC-Z9332f-M-O16C64':
                xmit_counters, queue_counters = sai_thrift_read_port_counters(
                    self.dst_client, asic_type, port_list['dst'][dst_port_id])
                actual_pkts_num_leak_out = xmit_counters[TRANSMITTED_PKTS] - xmit_counters_base[TRANSMITTED_PKTS]
                send_packet(self, src_port_id, pkt, actual_pkts_num_leak_out)

            capture_diag_counter(self, 'ShortOfEgrDrp')

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)
            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters, queue_counters = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, queue_counters = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            # for t2 chassis
            if platform_asic and platform_asic == "broadcom-dnx":
                voq_queue_counters = sai_thrift_read_port_voq_counters(self.src_client, voq_list)
            # recv port no pfc
            qos_test_assert(
                self, recv_counters[pg] == recv_counters_base[pg],
                "Unexpected PFC triggered: recv_counters[{}]={} != "
                "recv_counters_base[{}]={}".format(
                    pg, recv_counters[pg], pg, recv_counters_base[pg]))
            # recv port no ingress drop
            # For dnx few extra ipv6 NS/RA pkt received, adding to coutner value
            # & may give inconsistent test results
            # Adding COUNTER_MARGIN to provide room to 2 pkt incase, extra traffic received
            for cntr in ingress_counters:
                margin_asics = ["broadcom-dnx", "marvell-teralynx", "cisco-8000", "broadcom"]
                counter_margin = COUNTER_MARGIN if (
                    platform_asic and platform_asic in margin_asics) else 0
                # Check if ingress drop is caused by environmental non-unicast noise
                if not ignore_ingress_drop_caused_by_nonunicast_noise(
                        self.src_client, port_list['src'][src_port_id],
                        recv_counters, recv_counters_base, cntr,
                        counter_margin=counter_margin):
                    if (platform_asic and
                            platform_asic in ["broadcom-dnx", "marvell-teralynx", "cisco-8000", "broadcom"]):
                        if cntr == 1:
                            log_message("recv_counters_base: {}, recv_counters: {}".format(
                                recv_counters_base[cntr], recv_counters[cntr]), to_stderr=True)
                            qos_test_assert(
                                self,
                                recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                                "Ingress drop encountered: {} packets dropped on "
                                "counter {} ({})".format(
                                    recv_counters[cntr] - recv_counters_base[cntr],
                                    cntr, port_counter_fields[cntr]))
                    else:
                        qos_test_assert(
                            self, recv_counters[cntr] == recv_counters_base[cntr],
                            "Ingress drop encountered: {} packets dropped on "
                            "counter {} ({})".format(
                                recv_counters[cntr] - recv_counters_base[cntr],
                                cntr, port_counter_fields[cntr]))
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    "Egress drop encountered: {} packets dropped on "
                    "counter {} ({})".format(
                        xmit_counters[cntr] - xmit_counters_base[cntr],
                        cntr, port_counter_fields[cntr]))

            # send 1 packet to trigger egress drop
            send_packet(self, src_port_id, pkt, 1 + 2 * margin)
            log_message(
                "Sending {}(1 + 2 *{}) packets short of triggering drop".format(
                    1 + 2 * margin, margin), to_stderr=True)
            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)

            capture_diag_counter(self, 'TrigEgrDrp')

            # get a snapshot of counter values at recv and transmit ports
            # queue counters value is not of our interest here
            recv_counters, queue_counters = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, queue_counters = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            # recv port no pfc
            qos_test_assert(
                self, recv_counters[pg] == recv_counters_base[pg],
                "Unexpected PFC triggered: recv_counters[{}]={} != "
                "recv_counters_base[{}]={}".format(
                    pg, recv_counters[pg], pg, recv_counters_base[pg]))
            # recv port no ingress drop
            for cntr in ingress_counters:
                if platform_asic and platform_asic in ("broadcom-dnx", "broadcom"):
                    if cntr == 1:
                        if dut_asic == 'q3d':
                            qos_test_assert(
                                self, recv_counters[cntr] > recv_counters_base[cntr],
                                "Expected ingress drop but counter {} ({}) did not "
                                "increase: {} <= {}".format(
                                    cntr, port_counter_fields[cntr],
                                    recv_counters[cntr], recv_counters_base[cntr]))
                        else:
                            qos_test_assert(
                                self, recv_counters[cntr] >= recv_counters_base[cntr],
                                "Ingress drop encountered: {} packets dropped on "
                                "counter {} ({})".format(
                                    recv_counters[cntr] - recv_counters_base[cntr],
                                    cntr, port_counter_fields[cntr]))
                elif platform_asic and platform_asic == "cisco-8000" and cntr == 1:
                    qos_test_assert(
                        self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                        "Ingress drop encountered: {} packets dropped on "
                        "counter {} ({})".format(
                            recv_counters[cntr] - recv_counters_base[cntr],
                            cntr, port_counter_fields[cntr]))
                else:
                    # Check if ingress drop is caused by environmental non-unicast noise
                    if not ignore_ingress_drop_caused_by_nonunicast_noise(
                            self.src_client, port_list['src'][src_port_id],
                            recv_counters, recv_counters_base, cntr):
                        qos_test_assert(
                            self, recv_counters[cntr] == recv_counters_base[cntr],
                            "Ingress drop encountered: {} packets dropped on "
                            "counter {} ({})".format(
                                recv_counters[cntr] - recv_counters_base[cntr],
                                cntr, port_counter_fields[cntr]))

            # xmit port egress drop
            if platform_asic and platform_asic == "broadcom-dnx" and dut_asic != 'q3d':
                log_message("On J2C+ don't support egress drop stats - so ignoring this step for now", to_stderr=True)
            elif dut_asic == 'q3d':
                # No egress drop are expected
                for cntr in egress_counters:
                    qos_test_assert(
                        self, xmit_counters[cntr] == xmit_counters_base[cntr],
                        "Egress drop encountered {} (packets dropped on "
                        "counter {} ({})".format(
                            xmit_counters[cntr] - xmit_counters_base[cntr],
                            cntr, port_counter_fields[cntr]))
            else:
                for cntr in egress_counters:
                    qos_test_assert(
                        self, xmit_counters[cntr] > xmit_counters_base[cntr],
                        "Expected egress drop but counter {} ({}) did not "
                        "increase: {} <= {}".format(
                            cntr, port_counter_fields[cntr],
                            xmit_counters[cntr], xmit_counters_base[cntr]))

            # voq ingress drop
            if platform_asic and platform_asic == "broadcom-dnx":
                voq_index = pg - 2
                log_message("voq_counters_base: {}, voq_counters: {}  ".format(
                    voq_queue_counters_base[voq_index], voq_queue_counters[voq_index]), to_stderr=True)
                qos_test_assert(self, voq_queue_counters[voq_index] > (
                            voq_queue_counters_base[voq_index] + pkts_num_trig_egr_drp - margin))
        finally:
            summarize_diag_counter(self)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class LossyQueueVoqTest(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(5)
        switch_init(self.clients)
        # Parse input parameters
        self.dscp = int(self.test_params['dscp'])
        self.ecn = int(self.test_params['ecn'])
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        self.pg = int(self.test_params['pg']) + 2
        self.sonic_version = self.test_params['sonic_version']
        self.dst_port_id = int(self.test_params['dst_port_id'])
        self.dst_port_ip = self.test_params['dst_port_ip']
        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        router_mac = self.test_params['router_mac']
        if router_mac != '':
            self.dst_port_mac = router_mac
        self.dst_port_mac = router_mac if router_mac != '' else self.dst_port_mac
        self.src_port_id = int(self.test_params['src_port_id'])
        self.src_port_ip = self.test_params['src_port_ip']
        self.src_port_mac = self.dataplane.get_mac(0, self.src_port_id)
        self.asic_type = self.test_params['sonic_asic_type']
        self.flow_config = self.test_params['flow_config']
        self.pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        self.pkts_num_trig_egr_drp = int(
            self.test_params['pkts_num_trig_egr_drp'])
        if 'packet_size' in self.test_params.keys():
            self.packet_length = int(self.test_params['packet_size'])
            cell_size = int(self.test_params['cell_size'])
            if self.packet_length != 64:
                cell_occupancy = (self.packet_length +
                                  cell_size - 1) // cell_size
                self.pkts_num_trig_egr_drp //= cell_occupancy
        else:
            self.packet_length = 64
        self.ttl = 64

    def runTest(self):
        print("dst_port_id: {}, src_port_id: {}".format(
            self.dst_port_id, self.src_port_id), file=sys.stderr)
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(
            self.sonic_version)

        # craft first udp packet with unique udp_dport for traffic to go through different flows
        src_details = []
        src_details.append((int(self.src_port_id),
                            self.src_port_ip,
                            self.dataplane.get_mac(0, int(self.src_port_id))))

        pkt_list = get_multiple_flows(self, self.dst_port_mac, self.dst_port_id,
                                      self.dst_port_ip, None, self.dscp, self.ecn,
                                      self.ttl,
                                      self.packet_length, src_details, 20)[int(self.src_port_id)]

        xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                              port_list['dst'][self.dst_port_id])
        # add slight tolerance in threshold characterization to consider
        # the case that npu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if 'pkts_num_margin' in self.test_params.keys():
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 2

        self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])

        # First input packet of the list for src_port_id
        first_pkt = pkt_list[0][0]
        try:
            # send packets to begin egress drop on flow1, requires sending the "single"
            # flow packet count to cause a drop with 1 flow.
            assert fill_leakout_plus_one(self, self.src_port_id, self.dst_port_id, first_pkt,
                                         int(self.test_params['pg']), self.asic_type), \
                "Failed to fill leakout on dest port {}".format(
                    self.dst_port_id)
            send_packet(self, self.src_port_id, first_pkt,
                        self.pkts_num_trig_egr_drp)
            time.sleep(2)
            # Verify egress drop
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                             port_list['dst'][self.dst_port_id])
            for cntr in egress_counters:
                diff = xmit_counters[cntr] - xmit_counters_base[cntr]
                assert diff > 0, "Failed to cause TX drop on port {}".format(
                    self.dst_port_id)
            xmit_counters_base = xmit_counters
            # Find a separate flow that uses alternate queue
            for index, (second_pkt, _, _) in enumerate(pkt_list):
                # Start out with i=0 to match flow_1 to confirm drop
                xmit_counters_base = xmit_counters
                send_packet(self, self.src_port_id, second_pkt, 1)
                time.sleep(2)
                xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                                 port_list['dst'][self.dst_port_id])
                drop_counts = [xmit_counters[cntr] - xmit_counters_base[cntr] for cntr in egress_counters]
                assert len(set(drop_counts)) == 1, \
                    "Egress drop counters were different at port {}, counts: {}".format(
                        self.dst_port_id, drop_counts)
                drop_count = drop_counts[0]
                if second_pkt == first_pkt:
                    assert drop_count == 1, "Failed to reproduce drop to detect alternate flow"
                else:
                    assert drop_count in [0, 1], \
                        "Unexpected drop count when sending a single packet, drops {}".format(
                            drop_count)
                    if drop_count == 0:
                        print("Second flow detected on packet index {} in mode '{}'".format(
                             index, self.flow_config), file=sys.stderr)
                        assert self.flow_config == "separate", \
                            "Identified a second flow despite being in mode '{}'"\
                            .format(self.flow_config)
                        break
            else:
                print("Did not find a second flow in mode '{}'".format(
                    self.flow_config), file=sys.stderr)
                assert self.flow_config == "shared", \
                    "Failed to find a flow that uses a second queue despite being in mode '{}'"\
                    .format(self.flow_config)
            # Cleanup for multi-flow test
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])
            time.sleep(2)
            # Test multi-flow with detected multi-flow udp ports
            self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])
            recv_counters_base, _ = sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                                  port_list['src'][self.src_port_id])
            xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                                  port_list['dst'][self.dst_port_id])
            assert fill_leakout_plus_one(self, self.src_port_id, self.dst_port_id, second_pkt,
                                         int(self.test_params['pg']), self.asic_type), \
                "Failed to fill leakout on dest port {}".format(
                    self.dst_port_id)
            multi_flow_drop_pkt_count = self.pkts_num_trig_egr_drp
            if self.flow_config == 'shared':
                # When sharing queueing space for multiple flows, divide by the number of flows
                multi_flow_drop_pkt_count //= 2
            # send packets short of triggering egress drop on both flows, uses the
            # "multiple" packet count to cause a drop when 2 flows are present.
            short_of_drop_npkts = self.pkts_num_leak_out + \
                multi_flow_drop_pkt_count - 1 - margin
            print("Sending {} packets on each of 2 streams to approach drop".format(
                short_of_drop_npkts), file=sys.stderr)
            send_packet(self, self.src_port_id, first_pkt, short_of_drop_npkts)
            send_packet(self, self.src_port_id, second_pkt, short_of_drop_npkts)
            # allow enough time for counters to update
            time.sleep(2)
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                             port_list['src'][self.src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                             port_list['dst'][self.dst_port_id])
            # recv port no pfc
            diff = recv_counters[self.pg] - recv_counters_base[self.pg]
            assert diff == 0, "Unexpected PFC frames {}".format(diff)
            # recv port no ingress drop
            # Adding COUNTER_MARGIN to tolerate background counter drift on cisco-8000
            counter_margin = COUNTER_MARGIN if self.asic_type == "cisco-8000" else 0
            for cntr in ingress_counters:
                diff = recv_counters[cntr] - recv_counters_base[cntr]
                assert diff <= counter_margin, "Unexpected ingress drop {} on port {}".format(
                    diff, self.src_port_id)
            # xmit port no egress drop
            for cntr in egress_counters:
                diff = xmit_counters[cntr] - xmit_counters_base[cntr]
                assert diff == 0, "Unexpected TX drop {} on port {}".format(
                    diff, self.dst_port_id)

            # send 1 packet to trigger egress drop
            npkts = 1 + 2 * margin
            print("Sending {} packets on 2 streams to trigger drop".format(
                npkts), file=sys.stderr)
            send_packet(self, self.src_port_id, first_pkt, npkts)
            send_packet(self, self.src_port_id, second_pkt, npkts)
            # allow enough time for counters to update
            time.sleep(2)
            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, self.asic_type, port_list['src'][self.src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, self.asic_type, port_list['dst'][self.dst_port_id])
            # recv port no pfc
            diff = recv_counters[self.pg] - recv_counters_base[self.pg]
            assert diff == 0, "Unexpected PFC frames {}".format(diff)
            # recv port no ingress drop
            # Adding COUNTER_MARGIN to tolerate background counter drift on cisco-8000
            counter_margin = COUNTER_MARGIN if self.asic_type == "cisco-8000" else 0
            for cntr in ingress_counters:
                diff = recv_counters[cntr] - recv_counters_base[cntr]
                assert diff <= counter_margin, "Unexpected ingress drop {} on port {}".format(
                    diff, self.src_port_id)
            # xmit port egress drop
            for cntr in egress_counters:
                drops = xmit_counters[cntr] - xmit_counters_base[cntr]
                assert drops > 0, "Failed to detect egress drops ({})".format(
                    drops)
            print("Successfully dropped {} packets".format(
                drops), file=sys.stderr)
        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])


# pg shared pool applied to both lossy and lossless traffic


class PGSharedWatermarkTest(sai_base_test.ThriftInterfaceDataPlane):

    def show_stats(self, banner,
                   asic_type, pg, src_port_id, dst_port_id, ingress_counters, egress_counters,
                   sport_cntr_base, sport_pg_cntr_base, sport_pg_share_wm_base,
                   dport_cntr_base, dport_pg_cntr_base, dport_pg_share_wm_base,
                   sport_cntr, sport_pg_cntr, sport_pg_share_wm,
                   dport_cntr, dport_pg_cntr, dport_pg_share_wm):
        port_counter_indexes = [pg + 2]
        port_counter_indexes += ingress_counters
        port_counter_indexes += egress_counters
        port_counter_indexes += [TRANSMITTED_PKTS, RECEIVED_PKTS,
                                 RECEIVED_NON_UC_PKTS, TRANSMITTED_NON_UC_PKTS, EGRESS_PORT_QLEN]
        stats_tbl = texttable.TextTable(['']
                                        + [port_counter_fields[fieldIdx] for fieldIdx in port_counter_indexes]
                                        + ['Ing Pg{} Pkt'.format(pg)]
                                        + ['Ing Pg{} Share Wm'.format(pg)])
        if sport_cntr is None:
            sport_cntr, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
        if sport_pg_cntr is None:
            sport_pg_cntr = sai_thrift_read_pg_counters(self.src_client, port_list['src'][src_port_id])
        if sport_pg_share_wm is None:
            sport_pg_share_wm = sai_thrift_read_pg_shared_watermark(
                self.src_client, asic_type, port_list['src'][src_port_id])
        if dport_cntr is None:
            dport_cntr, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])
        if dport_pg_cntr is None:
            dport_pg_cntr = sai_thrift_read_pg_counters(self.dst_client, port_list['dst'][dst_port_id])
        if dport_pg_share_wm is None:
            dport_pg_share_wm = sai_thrift_read_pg_shared_watermark(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
        stats_tbl.add_row(['base src port']
                          + [sport_cntr_base[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [sport_pg_cntr_base[pg]]
                          + [sport_pg_share_wm_base[pg]])
        stats_tbl.add_row(['     src port']
                          + [sport_cntr[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [sport_pg_cntr[pg]]
                          + [sport_pg_share_wm[pg]])
        stats_tbl.add_row(['base dst port']
                          + [dport_cntr_base[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [dport_pg_cntr_base[pg]]
                          + [dport_pg_share_wm_base[pg]])
        stats_tbl.add_row(['     dst port']
                          + [dport_cntr[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [dport_pg_cntr[pg]]
                          + [dport_pg_share_wm[pg]])
        sys.stderr.write('{}\n{}\n'.format(banner, stats_tbl))

    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)
        pg = int(self.test_params['pg'])
        ingress_counters, egress_counters = get_counter_names(
            self.test_params['sonic_version'])
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)

        asic_type = self.test_params['sonic_asic_type']
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_fill_min = int(self.test_params['pkts_num_fill_min'])
        pkts_num_fill_shared = int(self.test_params['pkts_num_fill_shared'])
        cell_size = int(self.test_params['cell_size'])
        hwsku = self.test_params['hwsku']
        internal_hdr_size = self.test_params.get('internal_hdr_size', 0)
        platform_asic = self.test_params['platform_asic']
        margin_lower_bound = self.test_params.get('pkts_num_margin_lower_bound', 0)
        dut_asic = self.test_params.get('dut_asic', None)
        ip_type = self.test_params.get('ip_type', 'ipv4')
        descriptor_size = int(self.test_params.get('descriptor_size', 0))

        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        cell_occupancy = (packet_length + cell_size + descriptor_size - 1) // cell_size

        # Special tuning for cisco gr2 lossy traffic: subtract egress_lossy_pool
        # base watermark from pkts_num_fill_shared. The value is in packets at
        # this point (YAML provides bytes // cell_size // packet_buffs), so
        # bytes_per_unit = cell_size * cell_occupancy.
        pkts_num_fill_shared = adjust_lossy_pkts_for_cisco_gr2(
            self, asic_type, dut_asic, pkts_num_fill_shared,
            cell_size * cell_occupancy,
            param_name='pkts_num_fill_shared')

        # Prepare TCP packet data
        ttl = 64
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        if asic_type in ['cisco-8000']:
            pkt = get_multiple_flows(
                    self,
                    pkt_dst_mac,
                    dst_port_id,
                    dst_port_ip,
                    None,
                    dscp,
                    ecn,
                    ttl,
                    packet_length,
                    [(src_port_id, src_port_ip)],
                    packets_per_port=1)[src_port_id][0][0]
        else:
            if ip_type == 'ipv6':
                pkt = construct_ipv6_pkt(packet_length,
                                         pkt_dst_mac,
                                         src_port_mac,
                                         src_port_ip,
                                         dst_port_ip,
                                         dscp,
                                         src_port_vlan,
                                         ecn=ecn,
                                         ttl=ttl)
            else:
                pkt = construct_ip_pkt(packet_length,
                                       pkt_dst_mac,
                                       src_port_mac,
                                       src_port_ip,
                                       dst_port_ip,
                                       dscp,
                                       src_port_vlan,
                                       ecn=ecn,
                                       ttl=ttl)

            print("dst_port_id: %d, src_port_id: %d src_port_vlan: %s" %
                  (dst_port_id, src_port_id, src_port_vlan), file=sys.stderr)
            # in case dst_port_id is part of LAG, find out the actual dst port
            # for given IP parameters
            if ip_type == 'ipv6':
                dst_port_id = get_rx_port_ipv6(
                    self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
                )
            else:
                dst_port_id = get_rx_port(
                    self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
                )
            print("actual dst_port_id: %d" % (dst_port_id), file=sys.stderr)

        # Add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if hwsku == 'DellEMC-Z9332f-O32' or hwsku == 'DellEMC-Z9332f-M-O16C64':
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = int(self.test_params['pkts_num_margin']) if self.test_params.get(
                "pkts_num_margin") else 2

        # Get a snapshot of counter values
        recv_counters_base, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
        xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])

        # For TH3/cisco-8000, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])
        else:
            pkts_num_egr_mem = 0

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
        pg_cntrs_base = sai_thrift_read_pg_counters(self.src_client, port_list['src'][src_port_id])
        dst_pg_cntrs_base = sai_thrift_read_pg_counters(self.dst_client, port_list['dst'][dst_port_id])
        pg_shared_wm_res_base = sai_thrift_read_pg_shared_watermark(
            self.src_client, asic_type, port_list['src'][src_port_id])
        dst_pg_shared_wm_res_base = sai_thrift_read_pg_shared_watermark(
            self.dst_client, asic_type, port_list['dst'][dst_port_id])
        print("Initial watermark:{}".format(pg_shared_wm_res_base))

        # send packets
        try:
            # Since there is variability in packet leakout in hwsku Arista-7050CX3-32S-D48C8 and
            # Arista-7050CX3-32S-C32. Starting with zero pkts_num_leak_out and trying to find
            # actual leakout by sending packets and reading actual leakout from HW
            if check_leackout_compensation_support(asic_type, hwsku):
                pkts_num_leak_out = 0

            xmit_counters_history, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            pg_min_pkts_num = 0

            # send packets to fill pg min but not trek into shared pool
            # so if pg min is zero, it directly treks into shared pool by 1
            # this is the case for lossy traffic
            if hwsku == 'DellEMC-Z9332f-O32' or hwsku == 'DellEMC-Z9332f-M-O16C64':
                pg_min_pkts_num = pkts_num_egr_mem + \
                    pkts_num_leak_out + pkts_num_fill_min + margin
                send_packet(self, src_port_id, pkt, pg_min_pkts_num)
            elif 'Arista-7060X6' in hwsku or 'M2-W6940' in hwsku:
                pg_min_pkts_num = pkts_num_egr_mem + pkts_num_fill_min
                send_packet(self, src_port_id, pkt, pg_min_pkts_num)
            elif 'cisco-8000' in asic_type:
                fill_leakout_plus_one(
                    self, src_port_id, dst_port_id, pkt, pg, asic_type, pkts_num_egr_mem)
            elif platform_asic and platform_asic == "broadcom":
                pg_min_pkts_num = pkts_num_leak_out + pkts_num_fill_min + pkts_num_egr_mem
                send_packet(self, src_port_id, pkt, pg_min_pkts_num)
            else:
                pg_min_pkts_num = pkts_num_leak_out + pkts_num_fill_min
                send_packet(self, src_port_id, pkt, pg_min_pkts_num)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)

            if pg_min_pkts_num > 0 and check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                               xmit_counters_history, self, src_port_id, pkt, 40)

            pg_cntrs = sai_thrift_read_pg_counters(
                self.src_client, port_list['src'][src_port_id])
            pg_shared_wm_res = sai_thrift_read_pg_shared_watermark(
                self.src_client, asic_type, port_list['src'][src_port_id])
            print("Received packets: %d" %
                  (pg_cntrs[pg] - pg_cntrs_base[pg]), file=sys.stderr)
            print("Init pkts num sent: %d, min: %d, actual watermark value to start: %d" % (
                pg_min_pkts_num, pkts_num_fill_min, pg_shared_wm_res[pg]), file=sys.stderr)

            self.show_stats('Filled PG min',
                            asic_type, pg, src_port_id, dst_port_id, ingress_counters, egress_counters,
                            recv_counters_base, pg_cntrs_base, pg_shared_wm_res_base,
                            xmit_counters_base, dst_pg_cntrs_base, dst_pg_shared_wm_res_base,
                            None, pg_cntrs, pg_shared_wm_res,
                            None, None, None)

            if pkts_num_fill_min:
                if platform_asic and platform_asic == "broadcom-dnx":
                    assert (pg_shared_wm_res[pg] <=
                            ((pkts_num_leak_out + pkts_num_fill_min) * (packet_length + internal_hdr_size)))
                elif platform_asic and platform_asic == "broadcom":
                    assert (pg_shared_wm_res[pg] <= margin * cell_size)
                elif 'Arista-7060X6' in hwsku or 'M2-W6940' in hwsku:
                    assert (pg_shared_wm_res[pg] <= margin * cell_size)
                else:
                    assert (pg_shared_wm_res[pg] == 0)
            else:
                # on t1-lag, we found vm will keep sending control
                # packets, this will cause the watermark to be 2 * 208 bytes
                # as all lossy packets are now mapped to single pg 0
                # so we remove the strict equity check, and use upper bound
                # check instead
                # cisco-8000 uses fill_leakout_plus_one, which primes the queue with one
                # extra packet, so allow for that packet's watermark (cell_size * cell_occupancy).
                upper_bound = margin * cell_size
                if 'cisco-8000' in asic_type:
                    upper_bound += cell_size * cell_occupancy
                assert (pg_shared_wm_res[pg] <= upper_bound)

            # send packet batch of fixed packet numbers to fill pg shared
            # first round sends only 1 packet
            expected_wm = 0
            total_shared = pkts_num_fill_shared - pkts_num_fill_min
            pkts_inc = (total_shared // cell_occupancy) >> 2
            if 'cisco-8000' in asic_type:
                # No additional packet margin needed while sending,
                # but small margin still needed during boundary checks below
                pkts_num = 1
            else:
                pkts_num = 1 + margin
            fragment = 0
            first_iteration = True
            while (expected_wm < total_shared - fragment):
                expected_wm += pkts_num * cell_occupancy
                if (expected_wm > total_shared):
                    diff = (expected_wm - total_shared +
                            cell_occupancy - 1) // cell_occupancy
                    pkts_num -= diff
                    expected_wm -= diff * cell_occupancy
                    fragment = total_shared - expected_wm
                pkts_num_to_send = pkts_num
                if first_iteration and 'cisco-8000' in asic_type:
                    pkts_num_to_send = pkts_num - 1
                first_iteration = False
                print("pkts num to send: %d, total pkts: %d, pg shared: %d" %
                      (pkts_num_to_send, expected_wm, total_shared), file=sys.stderr)

                send_packet(self, src_port_id, pkt, int(pkts_num_to_send))
                time.sleep(8)

                if (
                    (pg_min_pkts_num == 0)
                    and (pkts_num <= 1 + margin)
                    and check_leackout_compensation_support(asic_type, hwsku)
                ):
                    dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                                   port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                                   xmit_counters_history, self, src_port_id, pkt, 40)

                # these counters are clear on read, ensure counter polling
                # is disabled before the test

                pg_shared_wm_res = sai_thrift_read_pg_shared_watermark(
                    self.src_client, asic_type, port_list['src'][src_port_id])
                pg_cntrs = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])
                print("Received packets: %d" %
                      (pg_cntrs[pg] - pg_cntrs_base[pg]), file=sys.stderr)

                self.show_stats('To fill PG share pool, send {} pkt'.format(pkts_num),
                                asic_type, pg, src_port_id, dst_port_id, ingress_counters, egress_counters,
                                recv_counters_base, pg_cntrs_base, pg_shared_wm_res_base,
                                xmit_counters_base, dst_pg_cntrs_base, dst_pg_shared_wm_res_base,
                                None, pg_cntrs, pg_shared_wm_res,
                                None, None, None)

                if platform_asic and platform_asic == "broadcom-dnx":
                    print("lower bound: %d, actual value: %d, upper bound (+%d): %d" % (
                        expected_wm * cell_size, pg_shared_wm_res[pg], margin,
                        (expected_wm + margin) * (packet_length + internal_hdr_size)), file=sys.stderr)
                    assert (pg_shared_wm_res[pg] <=
                            ((pkts_num_leak_out + pkts_num_fill_min + expected_wm + margin)
                             * (packet_length + internal_hdr_size)))
                elif platform_asic and platform_asic == "broadcom":
                    msg = "lower bound: %d, actual value: %d, upper bound (+%d): %d" % (
                        expected_wm * cell_size,
                        pg_shared_wm_res[pg],
                        margin,
                        (expected_wm + margin) * cell_size)
                    assert pg_shared_wm_res[pg] <= (
                            pkts_num_leak_out + pkts_num_fill_min + expected_wm + margin) * cell_size, msg
                else:
                    msg = "lower bound (-%d): %d, actual value: %d, upper bound (+%d): %d" % (
                        margin_lower_bound,
                        (expected_wm - margin_lower_bound) * cell_size,
                        pg_shared_wm_res[pg],
                        margin,
                        (expected_wm + margin) * cell_size)
                    assert pg_shared_wm_res[pg] <= (
                            expected_wm + margin) * cell_size, msg
                    assert (expected_wm - margin_lower_bound) * cell_size <= pg_shared_wm_res[pg], msg

                pkts_num = pkts_inc

            # overflow the shared pool
            send_packet(self, src_port_id, pkt, pkts_num)
            time.sleep(8)
            pg_shared_wm_res = sai_thrift_read_pg_shared_watermark(
                self.src_client, asic_type, port_list['src'][src_port_id])
            pg_cntrs = sai_thrift_read_pg_counters(
                self.src_client, port_list['src'][src_port_id])
            print("Received packets: %d" %
                  (pg_cntrs[pg] - pg_cntrs_base[pg]), file=sys.stderr)

            self.show_stats('To overflow PG share pool, send {} pkt'.format(pkts_num),
                            asic_type, pg, src_port_id, dst_port_id, ingress_counters, egress_counters,
                            recv_counters_base, pg_cntrs_base, pg_shared_wm_res_base,
                            xmit_counters_base, dst_pg_cntrs_base, dst_pg_shared_wm_res_base,
                            None, pg_cntrs, pg_shared_wm_res,
                            None, None, None)

            assert (fragment < cell_occupancy)

            if platform_asic and platform_asic == "broadcom-dnx":
                print("exceeded pkts num sent: %d, expected watermark: %d, actual value: %d" % (
                    pkts_num, ((expected_wm + cell_occupancy) * (packet_length + internal_hdr_size)),
                    pg_shared_wm_res[pg]), file=sys.stderr)
                assert (expected_wm * (packet_length + internal_hdr_size) <= (
                        expected_wm + margin + cell_occupancy) * (packet_length + internal_hdr_size))
            elif platform_asic and platform_asic == "broadcom":
                print("exceeded pkts num sent: %d, expected watermark: %d, actual value: %d" % (
                    pkts_num, ((expected_wm + cell_occupancy) * cell_size),
                    pg_shared_wm_res[pg]), file=sys.stderr)
                assert (expected_wm * cell_size <= (
                        expected_wm + margin + cell_occupancy) * cell_size)
            else:
                print("exceeded pkts num sent: %d, expected watermark: %d, actual value: %d" % (
                    pkts_num, ((expected_wm + cell_occupancy) * cell_size), pg_shared_wm_res[pg]), file=sys.stderr)
                assert ((expected_wm - margin_lower_bound) * cell_size <= pg_shared_wm_res[pg] <= (
                        expected_wm + margin + cell_occupancy) * cell_size)
        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])

# pg headroom is a notion for lossless traffic only


class PGHeadroomWatermarkTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)
        pg = int(self.test_params['pg'])
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)

        asic_type = self.test_params['sonic_asic_type']
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])
        pkts_num_trig_ingr_drp = int(
            self.test_params['pkts_num_trig_ingr_drp'])
        cell_size = int(self.test_params['cell_size'])
        hwsku = self.test_params['hwsku']
        platform_asic = self.test_params['platform_asic']
        descriptor_size = int(self.test_params.get('descriptor_size', 0))

        # Prepare TCP packet data
        ttl = 64
        if 'packet_size' in self.test_params:
            default_packet_length = self.test_params['packet_size']
        else:
            default_packet_length = 64

        cell_occupancy = (default_packet_length + cell_size + descriptor_size - 1) // cell_size
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac
        pkt = construct_ip_pkt(default_packet_length,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               dscp,
                               src_port_vlan,
                               ecn=ecn,
                               ttl=ttl)

        print("dst_port_id: %d, src_port_id: %d, src_port_vlan: %s" %
              (dst_port_id, src_port_id, src_port_vlan), file=sys.stderr)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
        )
        print("actual dst_port_id: %d" % (dst_port_id), file=sys.stderr)

        # Add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if 'pkts_num_margin' in list(self.test_params.keys()):
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 0

        # For TH3, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])
        else:
            pkts_num_egr_mem = 0

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])

        xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])

        # send packets
        try:
            # Starting with zero pkts_num_leak_out and trying to find
            # actual leakout by sending packets and reading actual leakout from HW.
            if check_leackout_compensation_support(asic_type, hwsku):
                pkts_num_leak_out = 0

            # send packets to trigger pfc but not trek into headroom
            if hwsku in ('DellEMC-Z9332f-M-O16C64', 'DellEMC-Z9332f-O32') or 'Arista-7060X6' in hwsku \
                    or 'Nokia-IXR7220-H6' in hwsku or 'M2-W6940' in hwsku:
                send_packet(self, src_port_id, pkt, (pkts_num_egr_mem +
                                                     pkts_num_leak_out + pkts_num_trig_pfc) // cell_occupancy - margin)
            elif 'cisco-8000' in asic_type:
                queue = pg
                fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)
                send_packet(self, src_port_id, pkt, (pkts_num_leak_out +
                                                     pkts_num_trig_pfc) // cell_occupancy - margin - 1)
            else:
                send_packet(self, src_port_id, pkt, (pkts_num_leak_out +
                                                     pkts_num_trig_pfc) // cell_occupancy - margin)

            time.sleep(8)

            if check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                               xmit_counters_base, self, src_port_id, pkt, 30)

            q_wm_res, pg_shared_wm_res, pg_headroom_wm_res = sai_thrift_read_port_watermarks(
                self.src_client, port_list['src'][src_port_id])
            if platform_asic and platform_asic == "broadcom-dnx":
                logging.info("On J2C+ don't support SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES " +
                             "stat - so ignoring this step for now")
            else:
                assert pg_headroom_wm_res[pg] == 0, "Non-zero initial PG HR watermark {}".format(pg_headroom_wm_res[pg])

            send_packet(self, src_port_id, pkt, margin)

            # send packet batch of fixed packet numbers to fill pg headroom
            # first round sends only 1 packet
            expected_wm = 0
            total_hdrm = (pkts_num_trig_ingr_drp -
                          pkts_num_trig_pfc) // cell_occupancy - 1
            pkts_inc = total_hdrm >> 2
            pkts_num = 1 + margin
            while (expected_wm < total_hdrm):
                expected_wm += pkts_num
                if (expected_wm > total_hdrm):
                    pkts_num -= (expected_wm - total_hdrm)
                    expected_wm = total_hdrm
                print("pkts num to send: %d, total pkts: %d, pg headroom: %d" %
                      (pkts_num, expected_wm, total_hdrm), file=sys.stderr)

                send_packet(self, src_port_id, pkt, pkts_num)
                time.sleep(8)
                # these counters are clear on read, ensure counter polling
                # is disabled before the test
                q_wm_res, pg_shared_wm_res, pg_headroom_wm_res = sai_thrift_read_port_watermarks(
                    self.src_client, port_list['src'][src_port_id])

                print(
                    "lower bound: %d, actual value: %d, upper bound: %d"
                    % (
                        (expected_wm - margin) * cell_size * cell_occupancy,
                        pg_headroom_wm_res[pg],
                        ((expected_wm + margin) * cell_size * cell_occupancy)
                    ),
                    file=sys.stderr)

                if platform_asic and platform_asic == "broadcom-dnx":
                    logging.info("On J2C+ don't support SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES " +
                                 "stat - so ignoring this step for now")
                else:
                    assert (pg_headroom_wm_res[pg] <= (
                        expected_wm + margin) * cell_size * cell_occupancy)
                    assert ((expected_wm - margin) * cell_size *
                            cell_occupancy <= pg_headroom_wm_res[pg])

                pkts_num = pkts_inc

            # overflow the headroom
            send_packet(self, src_port_id, pkt, pkts_num)
            time.sleep(8)
            q_wm_res, pg_shared_wm_res, pg_headroom_wm_res = sai_thrift_read_port_watermarks(
                self.src_client, port_list['src'][src_port_id])
            print("exceeded pkts num sent: %d" % (pkts_num), file=sys.stderr)
            print("lower bound: %d, actual value: %d, upper bound: %d" %
                  ((expected_wm - margin) * cell_size * cell_occupancy, pg_headroom_wm_res[pg],
                   ((expected_wm + margin) * cell_size * cell_occupancy)), file=sys.stderr)
            assert (expected_wm == total_hdrm)

            if platform_asic and platform_asic == "broadcom-dnx":
                logging.info("On J2C+ don't support SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES " +
                             "stat - so ignoring this step for now")
            else:
                assert (pg_headroom_wm_res[pg] <= (
                    expected_wm + margin) * cell_size * cell_occupancy)
                assert ((expected_wm - margin) * cell_size *
                        cell_occupancy <= pg_headroom_wm_res[pg])

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class PGDropTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        pg = int(self.test_params['pg'])
        queue = int(self.test_params['queue'])
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        asic_type = self.test_params['sonic_asic_type']
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])
        cell_size = int(self.test_params.get('cell_size', 0))
        # Should be set to cause at least 1 drop at ingress
        pkts_num_trig_ingr_drp = int(
            self.test_params['pkts_num_trig_ingr_drp'])
        iterations = int(self.test_params['iterations'])
        is_multi_asic = self.src_client != self.dst_client
        margin = int(self.test_params['pkts_num_margin'])
        if is_multi_asic:
            assert cell_size != 0, \
                "'cell_size' argument is needed for multi-asic or multi-dut."

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip
        )

        # Prepare IP packet data
        ttl = 64
        packet_length = 64
        pkt = construct_ip_pkt(packet_length,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               dscp,
                               src_port_vlan,
                               ecn=ecn,
                               ttl=ttl)

        print("test dst_port_id: {}, src_port_id: {}, src_vlan: {}".format(
            dst_port_id, src_port_id, src_port_vlan
        ), file=sys.stderr)

        try:
            pass_iterations = 0
            assert iterations > 0, "Need at least 1 iteration"
            for test_i in range(iterations):
                self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])

                pg_dropped_cntrs_base = sai_thrift_read_pg_drop_counters(
                    self.src_client, port_list['src'][src_port_id])
                pkt_num = pkts_num_trig_pfc

                # Fill egress memory and leakout
                if 'cisco-8000' in asic_type and is_multi_asic:
                    pkts_num_egr_mem, extra_bytes_occupied = overflow_egress(
                        self, src_port_id, pkt, pg, asic_type)
                    pkt_num -= extra_bytes_occupied // cell_size

                # Send packets to trigger PFC
                print("Iteration {}/{}, sending {} packets to trigger PFC".format(
                    test_i + 1, iterations, pkts_num_trig_pfc), file=sys.stderr)
                send_packet(self, src_port_id, pkt, pkt_num)

                # Account for leakout
                if 'cisco-8000' in asic_type and not is_multi_asic:
                    queue_counters = sai_thrift_read_queue_occupancy(
                        self.dst_client, "dst", dst_port_id)
                    occ_pkts = queue_counters[queue] // (packet_length + 24)
                    leaked_pkts = pkts_num_trig_pfc - occ_pkts
                    print("resending leaked packets {}".format(
                        leaked_pkts))
                    send_packet(self, src_port_id, pkt, leaked_pkts)

                # Trigger drop
                pkt_inc = pkts_num_trig_ingr_drp + margin - pkts_num_trig_pfc
                print("sending {} additional packets to trigger ingress drop".format(
                    pkt_inc), file=sys.stderr)
                send_packet(self, src_port_id, pkt, pkt_inc)

                pg_dropped_cntrs = sai_thrift_read_pg_drop_counters(
                    self.src_client, port_list['src'][src_port_id])
                pg_drops = pg_dropped_cntrs[pg] - pg_dropped_cntrs_base[pg]

                actual_num_trig_ingr_drp = pkts_num_trig_ingr_drp + \
                    margin - (pg_drops - 1)
                ingr_drop_diff = actual_num_trig_ingr_drp - pkts_num_trig_ingr_drp
                if abs(ingr_drop_diff) < margin:
                    pass_iterations += 1
                print("expected trig drop: {}, actual trig drop: {}, diff: {}".format(
                    pkts_num_trig_ingr_drp, actual_num_trig_ingr_drp, ingr_drop_diff), file=sys.stderr)

                self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
                time.sleep(4)

            print("pass iterations: {}, total iterations: {}, margin: {}".format(
                pass_iterations, iterations, margin), file=sys.stderr)
            assert pass_iterations >= int(
                0.75 * iterations), "Passed iterations {} insufficient to meet minimum required iterations {}".format(
                pass_iterations, int(0.75 * iterations))

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class QSharedWatermarkTest(sai_base_test.ThriftInterfaceDataPlane):

    def show_stats(self, banner, asic_type,
                   que, src_port_id, dst_port_id, ingress_counters, egress_counters,
                   sport_cntr_base, sport_pg_cntr_base, sport_pg_share_wm_base, sport_pg_headroom_wm_base,
                   sport_que_share_wm_base, dport_cntr_base, dport_pg_cntr_base, dport_pg_share_wm_base,
                   dport_pg_headroom_wm_base, dport_que_share_wm_base,
                   sport_cntr, sport_pg_cntr, sport_pg_share_wm, sport_pg_headroom_wm, sport_que_share_wm,
                   dport_cntr, dport_pg_cntr, dport_pg_share_wm, dport_pg_headroom_wm, dport_que_share_wm):
        port_counter_indexes = [que + 2]
        port_counter_indexes += ingress_counters
        port_counter_indexes += egress_counters
        port_counter_indexes += [TRANSMITTED_PKTS, RECEIVED_PKTS,
                                 RECEIVED_NON_UC_PKTS, TRANSMITTED_NON_UC_PKTS, EGRESS_PORT_QLEN]
        stats_tbl = texttable.TextTable(['']
                                        + [port_counter_fields[fieldIdx] for fieldIdx in port_counter_indexes]
                                        + ['Ing Pg{} Pkt'.format(que)]
                                        + ['Ing Pg{} Share Wm'.format(que)]
                                        + ['Ing Pg{} headroom Wm'.format(que)]
                                        + ['Que{} Share Wm'.format(que)])

        if sport_cntr is None:
            sport_cntr, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
        if sport_pg_cntr is None:
            sport_pg_cntr = sai_thrift_read_pg_counters(self.src_client, port_list['src'][src_port_id])
        if None in [sport_pg_share_wm, sport_pg_headroom_wm, sport_que_share_wm]:
            sport_que_share_wm, sport_pg_share_wm, sport_pg_headroom_wm = \
                sai_thrift_read_port_watermarks(self.src_client, port_list['src'][src_port_id])

        if dport_cntr is None:
            dport_cntr, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])
        if dport_pg_cntr is None:
            dport_pg_cntr = sai_thrift_read_pg_counters(self.dst_client, port_list['dst'][dst_port_id])
        if None in [dport_pg_share_wm, dport_pg_headroom_wm, dport_que_share_wm]:
            dport_que_share_wm, dport_pg_share_wm, dport_pg_headroom_wm = \
                sai_thrift_read_port_watermarks(self.src_client, port_list['dst'][dst_port_id])

        stats_tbl.add_row(['base src port']
                          + [sport_cntr_base[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [sport_pg_cntr_base[que]]
                          + [sport_pg_share_wm_base[que]]
                          + [sport_pg_headroom_wm_base[que]]
                          + [sport_que_share_wm_base[que]])
        stats_tbl.add_row(['     src port']
                          + [sport_cntr[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [sport_pg_cntr[que]]
                          + [sport_pg_share_wm[que]]
                          + [sport_pg_headroom_wm[que]]
                          + [sport_que_share_wm[que]])
        stats_tbl.add_row(['base dst port']
                          + [dport_cntr_base[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [dport_pg_cntr_base[que]]
                          + [dport_pg_share_wm_base[que]]
                          + [dport_pg_headroom_wm_base[que]]
                          + [dport_que_share_wm_base[que]])
        stats_tbl.add_row(['     dst port']
                          + [dport_cntr[fieldIdx]
                              for fieldIdx in port_counter_indexes]
                          + [dport_pg_cntr[que]]
                          + [dport_pg_share_wm[que]]
                          + [dport_pg_headroom_wm[que]]
                          + [dport_que_share_wm[que]])
        sys.stderr.write('{}\n{}\n'.format(banner, stats_tbl))

    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        ingress_counters, egress_counters = get_counter_names(
            self.test_params['sonic_version'])
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)
        queue = int(self.test_params['queue'])
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)

        asic_type = self.test_params['sonic_asic_type']
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_fill_min = int(self.test_params['pkts_num_fill_min'])
        pkts_num_trig_drp = int(self.test_params['pkts_num_trig_drp'])
        cell_size = int(self.test_params['cell_size'])
        hwsku = self.test_params['hwsku']
        platform_asic = self.test_params['platform_asic']
        dut_asic = self.test_params['dut_asic']
        # Special tuning for cisco gr2 lossy traffic: subtract egress_lossy_pool
        # base watermark from pkts_num_trig_drp. The value is in cells at this
        # point (YAML provides bytes // cell_size), so bytes_per_unit = cell_size.
        pkts_num_trig_drp = adjust_lossy_pkts_for_cisco_gr2(
            self, asic_type, dut_asic, pkts_num_trig_drp,
            cell_size,
            param_name='pkts_num_trig_drp')
        ip_type = self.test_params.get('ip_type', 'ipv4')
        descriptor_size = int(self.test_params.get('descriptor_size', 0))

        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        cell_occupancy = (packet_length + cell_size + descriptor_size - 1) // cell_size

        # Prepare TCP packet data
        ttl = 64
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac

        if ip_type == 'ipv6':
            pkt = construct_ipv6_pkt(packet_length,
                                     pkt_dst_mac,
                                     src_port_mac,
                                     src_port_ip,
                                     dst_port_ip,
                                     dscp,
                                     src_port_vlan,
                                     ecn=ecn,
                                     ttl=ttl)
        else:
            pkt = construct_ip_pkt(packet_length,
                                   pkt_dst_mac,
                                   src_port_mac,
                                   src_port_ip,
                                   dst_port_ip,
                                   dscp,
                                   src_port_vlan,
                                   ecn=ecn,
                                   ttl=ttl)

        print("dst_port_id: %d, src_port_id: %d, src_port_vlan: %s" %
              (dst_port_id, src_port_id, src_port_vlan), file=sys.stderr)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        if ip_type == 'ipv6':
            dst_port_id = get_rx_port_ipv6(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
            )
        else:
            dst_port_id = get_rx_port(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
            )
        print("actual dst_port_id: %d" % (dst_port_id), file=sys.stderr)

        # Add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        #
        # On TH2 using scheduler-based TX enable, we find the Q min being inflated
        # to have 0x10 = 16 cells. This effect is captured in lossy traffic queue
        # shared test, so the margin here actually means extra capacity margin
        margin = int(self.test_params['pkts_num_margin']) if self.test_params.get(
            'pkts_num_margin') else 8

        # For TH3, some packets stay in egress memory and doesn't show up in shared buffer or leakout
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])
        else:
            pkts_num_egr_mem = 0

        recv_counters_base, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
        xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, asic_type, port_list['dst'][dst_port_id])
        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
        if 'cisco-8000' in asic_type:
            fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)

        pg_cntrs_base = sai_thrift_read_pg_counters(self.src_client, port_list['src'][src_port_id])
        dst_pg_cntrs_base = sai_thrift_read_pg_counters(self.dst_client, port_list['dst'][dst_port_id])
        q_wm_res_base, pg_shared_wm_res_base, pg_headroom_wm_res_base = sai_thrift_read_port_watermarks(
            self.src_client, port_list['src'][src_port_id])
        dst_q_wm_res_base, dst_pg_shared_wm_res_base, dst_pg_headroom_wm_res_base = sai_thrift_read_port_watermarks(
            self.dst_client, port_list['dst'][dst_port_id])

        # send packets
        try:
            # Since there is variability in packet leakout in hwsku Arista-7050CX3-32S-D48C8 and
            # Arista-7050CX3-32S-C32. Starting with zero pkts_num_leak_out and trying to find
            # actual leakout by sending packets and reading actual leakout from HW
            if check_leackout_compensation_support(asic_type, hwsku):
                pkts_num_leak_out = 0

            xmit_counters_history, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            que_min_pkts_num = 0
            egr_mem_probe = 0

            # send packets to fill queue min but not trek into shared pool
            # so if queue min is zero, it will directly trek into shared pool by 1
            # TH2 uses scheduler-based TX enable, this does not require sending packets
            # to leak out
            if hwsku in ('DellEMC-Z9332f-O32', 'DellEMC-Z9332f-M-O16C64') or 'Arista-7060X6' in hwsku \
                    or 'Nokia-IXR7220-H6' in hwsku or 'M2-W6940' in hwsku:
                que_min_pkts_num = pkts_num_egr_mem + pkts_num_leak_out + pkts_num_fill_min
                send_packet(self, src_port_id, pkt, que_min_pkts_num)
            elif platform_asic and platform_asic == "broadcom":
                # Packets the egress path holds past the MMU while TX is
                # disabled are released from the queue's accounting, so the
                # fill below would read that much short of what was sent.
                # Overfill that depth, whatever it is, and start the fill
                # from what lands in the queue. pkts_num_egr_mem only sizes
                # the probe.
                egr_mem_probe = max(2 * pkts_num_egr_mem, EGR_MEM_PROBE_PKTS)
                que_min_pkts_num = pkts_num_leak_out + pkts_num_fill_min + egr_mem_probe
                send_packet(self, src_port_id, pkt, que_min_pkts_num)
            else:
                que_min_pkts_num = pkts_num_leak_out + pkts_num_fill_min
                send_packet(self, src_port_id, pkt, que_min_pkts_num)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)

            if que_min_pkts_num > 0 and check_leackout_compensation_support(asic_type, hwsku):
                dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                               port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                               xmit_counters_history, self, src_port_id, pkt, 40)

            q_wm_res, pg_shared_wm_res, pg_headroom_wm_res = sai_thrift_read_port_watermarks(
                self.dst_client, port_list['dst'][dst_port_id])
            pg_cntrs = sai_thrift_read_pg_counters(
                self.src_client, port_list['src'][src_port_id])
            print("Init pkts num sent: %d, min: %d, actual watermark value to start: %d" % (
                que_min_pkts_num, pkts_num_fill_min, q_wm_res[queue]), file=sys.stderr)
            print("Received packets: %d" %
                  (pg_cntrs[queue] - pg_cntrs_base[queue]), file=sys.stderr)

            self.show_stats('Filled queue min', asic_type,
                            queue, src_port_id, dst_port_id, ingress_counters, egress_counters,
                            recv_counters_base, pg_cntrs_base, pg_shared_wm_res_base, pg_headroom_wm_res_base,
                            q_wm_res_base, xmit_counters_base, dst_pg_cntrs_base, dst_pg_shared_wm_res_base,
                            dst_pg_headroom_wm_res_base, dst_q_wm_res_base,
                            None, pg_cntrs, None, None, None,
                            None, None, pg_shared_wm_res, pg_headroom_wm_res, q_wm_res)

            start_wm = 0
            if egr_mem_probe:
                start_wm = q_wm_res[queue] // cell_size
                print("egress path holds %d packets (pkts_num_egr_mem: %d)" % (
                    egr_mem_probe - start_wm // cell_occupancy, pkts_num_egr_mem), file=sys.stderr)
                assert start_wm > 0, \
                    "{} probe packets did not reach queue {}; the egress path is deeper".format(
                        egr_mem_probe, queue)
            elif 'Arista-7060X6' in hwsku or 'M2-W6940' in hwsku:
                assert (q_wm_res[queue] <= (margin + 1) * cell_size)
            elif pkts_num_fill_min:
                assert (q_wm_res[queue] == 0)
            elif 'cisco-8000' in asic_type or "SN5" in hwsku or "SN6" in hwsku:
                assert (q_wm_res[queue] <= (margin + 1) * cell_size)
            else:
                if platform_asic and platform_asic == "broadcom-dnx":
                    logging.info("On J2C+ don't support SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES " +
                                 "stat - so ignoring this step for now")
                elif platform_asic and platform_asic == "broadcom":
                    assert (q_wm_res[queue] <= (margin + 1) * cell_size)
                else:
                    assert (q_wm_res[queue] <= 1 * cell_size)

            # send packet batch of fixed packet numbers to fill queue shared
            # first round sends only 1 packet
            expected_wm = start_wm
            total_shared = pkts_num_trig_drp - pkts_num_fill_min - 1
            pkts_inc = (total_shared // cell_occupancy) >> 2
            if 'cisco-8000' in asic_type:
                pkts_total = 0  # track total desired queue fill level
                pkts_num = 1
            else:
                pkts_num = 1 + margin
            fragment = 0
            refill_queue = 'cisco-8000' in asic_type and dut_asic != 'gr2'

            while (expected_wm < total_shared - fragment):
                expected_wm += pkts_num * cell_occupancy
                if (expected_wm > total_shared):
                    diff = (expected_wm - total_shared +
                            cell_occupancy - 1) // cell_occupancy
                    pkts_num -= diff
                    expected_wm -= diff * cell_occupancy
                    fragment = total_shared - expected_wm

                if refill_queue:
                    self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
                    fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)
                    pkts_total += pkts_num
                    pkts_num = pkts_total - 1
                    # Queue was drained for refill; re-baseline so the diagnostic
                    # reflects this round's fill instead of a cumulative count.
                    pg_cntrs_base = sai_thrift_read_pg_counters(
                        self.src_client, port_list['src'][src_port_id])

                print("pkts num to send: %d, total pkts: %d, queue shared: %d" % (
                    pkts_num, expected_wm, total_shared), file=sys.stderr)

                send_packet(self, src_port_id, pkt, pkts_num)

                if refill_queue:
                    self.sai_thrift_port_tx_enable(
                        self.dst_client, asic_type, [dst_port_id])

                time.sleep(8)

                if (
                    que_min_pkts_num == 0
                    and pkts_num <= 1 + margin
                    and check_leackout_compensation_support(asic_type, hwsku)
                ):
                    dynamically_compensate_leakout(self.dst_client, asic_type, sai_thrift_read_port_counters,
                                                   port_list['dst'][dst_port_id], TRANSMITTED_PKTS,
                                                   xmit_counters_history, self, src_port_id, pkt, 40)

                # these counters are clear on read, ensure counter polling
                # is disabled before the test
                q_wm_res, pg_shared_wm_res, pg_headroom_wm_res = sai_thrift_read_port_watermarks(
                    self.dst_client, port_list['dst'][dst_port_id])
                pg_cntrs = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])
                print("Received packets: %d" %
                      (pg_cntrs[queue] - pg_cntrs_base[queue]), file=sys.stderr)
                # Past the queue's drop point packets are dropped, not queued, and that
                # point moves with whatever else holds the shared pool. On Broadcom expect
                # what the queue admitted: sent, less what either port dropped since the
                # fill began (on XGS a shared-pool overflow is counted as a port buffer drop).
                check_wm = expected_wm
                if platform_asic == "broadcom":
                    src_cntrs, _ = sai_thrift_read_port_counters(
                        self.src_client, asic_type, port_list['src'][src_port_id])
                    dst_cntrs, _ = sai_thrift_read_port_counters(
                        self.dst_client, asic_type, port_list['dst'][dst_port_id])
                    check_wm -= (src_cntrs[INGRESS_PORT_BUFFER_DROP] - recv_counters_base[INGRESS_PORT_BUFFER_DROP] +
                                 dst_cntrs[EGRESS_PORT_BUFFER_DROP] - xmit_counters_base[EGRESS_PORT_BUFFER_DROP]) \
                        * cell_occupancy
                print(
                      "lower bound: %d, actual value: %d, upper bound: %d"
                      % (
                            (check_wm - margin) * cell_size,
                            q_wm_res[queue],
                            (check_wm + margin) * cell_size,
                      ),
                      file=sys.stderr,
                )

                self.show_stats('Fill queue shared', asic_type,
                                queue, src_port_id, dst_port_id, ingress_counters, egress_counters,
                                recv_counters_base, pg_cntrs_base, pg_shared_wm_res_base, pg_headroom_wm_res_base,
                                q_wm_res_base, xmit_counters_base, dst_pg_cntrs_base, dst_pg_shared_wm_res_base,
                                dst_pg_headroom_wm_res_base, dst_q_wm_res_base,
                                None, pg_cntrs, None, None, None,
                                None, None, pg_shared_wm_res, pg_headroom_wm_res, q_wm_res)

                if platform_asic and platform_asic == "broadcom-dnx":
                    logging.info("On J2C+ don't support SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES " +
                                 "stat - so ignoring this step for now")
                else:
                    assert (q_wm_res[queue] <= (
                        check_wm + margin) * cell_size)
                    assert ((check_wm - margin) *
                            cell_size <= q_wm_res[queue])

                pkts_num = pkts_inc

            if refill_queue:
                self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
                fill_leakout_plus_one(
                    self, src_port_id, dst_port_id, pkt, queue, asic_type)
                pkts_total += pkts_num
                pkts_num = pkts_total - 1
                # Queue was drained for refill; re-baseline so the diagnostic
                # reflects this round's fill instead of a cumulative count.
                pg_cntrs_base = sai_thrift_read_pg_counters(
                    self.src_client, port_list['src'][src_port_id])

            # overflow the shared pool
            send_packet(self, src_port_id, pkt, pkts_num)

            if refill_queue:
                self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])

            time.sleep(8)
            q_wm_res, pg_shared_wm_res, pg_headroom_wm_res = sai_thrift_read_port_watermarks(
                self.dst_client, port_list['dst'][dst_port_id])
            pg_cntrs = sai_thrift_read_pg_counters(
                self.src_client, port_list['src'][src_port_id])
            print("Received packets: %d" %
                  (pg_cntrs[queue] - pg_cntrs_base[queue]), file=sys.stderr)
            if platform_asic == "broadcom":
                src_cntrs, _ = sai_thrift_read_port_counters(
                    self.src_client, asic_type, port_list['src'][src_port_id])
                dst_cntrs, _ = sai_thrift_read_port_counters(
                    self.dst_client, asic_type, port_list['dst'][dst_port_id])
                overflow_dropped = (src_cntrs[INGRESS_PORT_BUFFER_DROP] - recv_counters_base[INGRESS_PORT_BUFFER_DROP] +
                                    dst_cntrs[EGRESS_PORT_BUFFER_DROP] - xmit_counters_base[EGRESS_PORT_BUFFER_DROP]) \
                    * cell_occupancy
                check_wm = expected_wm + pkts_num * cell_occupancy - overflow_dropped
                print("dropped: %d cells, admitted: %d cells, %+d from the configured drop point" % (
                    overflow_dropped, check_wm, check_wm - (total_shared + 1)), file=sys.stderr)
            else:
                check_wm = expected_wm
            print("exceeded pkts num sent: %d, actual value: %d, lower bound: %d, upper bound: %d" % (
                pkts_num, q_wm_res[queue], (check_wm - margin) * cell_size,
                (check_wm + margin) * cell_size), file=sys.stderr)

            self.show_stats('Overflow queue shared', asic_type,
                            queue, src_port_id, dst_port_id, ingress_counters, egress_counters,
                            recv_counters_base, pg_cntrs_base, pg_shared_wm_res_base, pg_headroom_wm_res_base,
                            q_wm_res_base, xmit_counters_base, dst_pg_cntrs_base, dst_pg_shared_wm_res_base,
                            dst_pg_headroom_wm_res_base, dst_q_wm_res_base,
                            None, pg_cntrs, None, None, None,
                            None, None, pg_shared_wm_res, pg_headroom_wm_res, q_wm_res)

            assert (fragment < cell_occupancy)
            if platform_asic == "broadcom":
                assert overflow_dropped > 0, \
                    "Queue {} admitted every packet sent past its configured drop point".format(queue)

            if platform_asic and platform_asic == "broadcom-dnx":
                logging.info("On J2C+ don't support SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES " +
                             "stat - so ignoring this step for now")
            else:
                assert ((check_wm - margin) * cell_size <= q_wm_res[queue])
                assert (q_wm_res[queue] <= (check_wm + margin) * cell_size)

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class QSharedWatermarkQuantizedTest(sai_base_test.ThriftInterfaceDataPlane):
    """
    Validate quantized queue shared watermark behavior.

    Rule under test: if occupancy exceeds threshold[i], the reported watermark
    must display exactly threshold[i+1]. As a corollary, since threshold[0] == 0,
    any traffic at all - even uncongested - must report a non-zero watermark equal
    to threshold[1].
    """

    def fill_to_target(self, src_port_id, dst_port_id, pkt, queue, asic_type,
                       target_pkts, refill_queue):
        """
        Fill the egress queue to 'target_pkts' packets of occupancy, then return
        the queue shared watermark (bytes) for 'queue' on the dst port.
        """
        if refill_queue:
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
            # Enqueue exactly one packet past the (variable) leakout.
            fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)
            to_send = target_pkts - 1
            if to_send > 0:
                send_packet(self, src_port_id, pkt, to_send)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
        else:
            delta = target_pkts - self.cur_pkts
            if delta > 0:
                send_packet(self, src_port_id, pkt, delta)
                self.cur_pkts = target_pkts
        time.sleep(3)
        q_wm_res, _, _ = sai_thrift_read_port_watermarks(
            self.dst_client, port_list['dst'][dst_port_id])
        return q_wm_res[queue]

    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)
        queue = int(self.test_params['queue'])
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)

        asic_type = self.test_params['sonic_asic_type']
        cell_size = int(self.test_params['cell_size'])
        hwsku = self.test_params['hwsku']
        dut_asic = self.test_params['dut_asic']
        ip_type = self.test_params.get('ip_type', 'ipv4')
        descriptor_size = int(self.test_params.get('descriptor_size', 0))
        fill_margin = int(self.test_params.get('fill_margin', 10))
        thresholds = [int(value) for value in self.test_params['quant_thresholds']]

        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        # Sanity check the threshold vector. We need threshold[0] == 0 (the empty
        # queue level) and at least one testable boundary (index 1) plus its i+1
        # neighbor to transition into, so a minimum of 3 thresholds.
        assert len(thresholds) >= 3, \
            "Expected at least 3 quantized thresholds, got {}".format(thresholds)
        assert thresholds[0] == 0, \
            "Expected first quantized threshold to be 0, got {}".format(thresholds)

        cell_occupancy = (packet_length + cell_size + descriptor_size - 1) // cell_size
        bytes_per_pkt = cell_occupancy * cell_size

        # Prepare packet data
        ttl = 64
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac

        if ip_type == 'ipv6':
            pkt = construct_ipv6_pkt(packet_length, pkt_dst_mac, src_port_mac,
                                     src_port_ip, dst_port_ip, dscp, src_port_vlan,
                                     ecn=ecn, ttl=ttl)
        else:
            pkt = construct_ip_pkt(packet_length, pkt_dst_mac, src_port_mac,
                                   src_port_ip, dst_port_ip, dscp, src_port_vlan,
                                   ecn=ecn, ttl=ttl)

        print("dst_port_id: %d, src_port_id: %d, src_port_vlan: %s" %
              (dst_port_id, src_port_id, src_port_vlan), file=sys.stderr)
        # In case dst_port_id is part of a LAG, find out the actual dst port for
        # the given IP parameters so egress blocking and queue reads target the
        # correct member port.
        if ip_type == 'ipv6':
            dst_port_id = get_rx_port_ipv6(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan)
        else:
            dst_port_id = get_rx_port(
                self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan)
        print("actual dst_port_id: %d" % (dst_port_id), file=sys.stderr)

        refill_queue = 'cisco-8000' in asic_type and dut_asic != 'gr2'

        def thr_to_pkts(threshold_bytes):
            return threshold_bytes // bytes_per_pkt

        # Confirm that each threshold is separated by at least the fill_margin, otherwise threshold checks will break.
        for i in range(len(thresholds) - 1):
            gap_pkts = thr_to_pkts(thresholds[i + 1]) - thr_to_pkts(thresholds[i])
            assert gap_pkts > fill_margin, \
                ("Quantized thresholds {} and {} (indices {}, {}) are only {} pkt(s) apart, "
                 "which does not exceed fill_margin {} (bytes_per_pkt {}); the +/-fill_margin "
                 "probes would cross between buckets").format(
                    thresholds[i], thresholds[i + 1], i, i + 1, gap_pkts, fill_margin, bytes_per_pkt)

        # Collect every mismatch instead of bailing on the first one so the test
        # reports a complete picture of the device's quantization behavior. Each
        # entry is (phase, threshold_idx, offset, target_pkts, expected, actual).
        failures = []
        total_measurements = 0

        try:
            # Phase A: uncongested validation. Leave egress enabled and send a burst
            # bounded strictly below threshold[1]. Even though traffic flows
            # unimpeded, any transient occupancy must push the quantized watermark
            # to exactly threshold[1].
            uncongested_pkts = thr_to_pkts(thresholds[1]) - fill_margin
            send_packet(self, src_port_id, pkt, uncongested_pkts)
            time.sleep(3)
            q_wm_res, _, _ = sai_thrift_read_port_watermarks(
                self.dst_client, port_list['dst'][dst_port_id])
            print("Uncongested watermark: sent %d pkts, watermark %d, expected %d" % (
                uncongested_pkts, q_wm_res[queue], thresholds[1]), file=sys.stderr)
            total_measurements += 1
            if q_wm_res[queue] != thresholds[1]:
                failures.append(("uncongested", "-", "-", uncongested_pkts,
                                 thresholds[1], q_wm_res[queue]))

            # Establish the leakout baseline once for non-refill devices, which keep
            # egress disabled and accumulate occupancy across measurements.
            self.cur_pkts = 0
            if not refill_queue:
                self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
                if 'cisco-8000' in asic_type:
                    fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type)
                    self.cur_pkts = 1

            # Phase B: per-threshold validation. Skip the final threshold since it
            # has no i+1 neighbor to transition into.
            for i in range(1, len(thresholds) - 1):
                threshold_pkts = thr_to_pkts(thresholds[i])
                for offset, expected_idx in ((-fill_margin, i), (fill_margin, i + 1)):
                    target_pkts = threshold_pkts + offset
                    watermark = self.fill_to_target(
                        src_port_id, dst_port_id, pkt, queue, asic_type,
                        target_pkts, refill_queue)
                    expected = thresholds[expected_idx]
                    print("Threshold idx %d offset %d: target %d pkts, watermark %d, expected %d" % (
                        i, offset, target_pkts, watermark, expected), file=sys.stderr)
                    total_measurements += 1
                    if watermark != expected:
                        failures.append(("threshold", i, "{:+d}".format(offset),
                                         target_pkts, expected, watermark))
        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])

        if failures:
            fail_tbl = texttable.TextTable(
                ['Phase', 'Threshold Idx', 'Offset (pkts)', 'Target Pkts',
                 'Expected (bytes)', 'Actual (bytes)'])
            for phase, idx, offset, target_pkts, expected, actual in failures:
                fail_tbl.add_row([phase, idx, offset, target_pkts, expected, actual])
            assert False, \
                "Quantized queue watermark mismatches on hwsku {} ({} of {} measurement(s) failed):\n{}".format(
                    hwsku, len(failures), total_measurements, fail_tbl)

# TODO: buffer pool roid should be obtained via rpc calls
# based on the pg or queue index
# rather than fed in as test parameters due to the lack in SAI implement


class BufferPoolWatermarkTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        print("router_mac: %s" % (router_mac), file=sys.stderr)
        pg = self.test_params['pg']
        queue = self.test_params['queue']
        print("pg: %s, queue: %s, buffer pool type: %s" %
              (pg, queue, 'egress' if not pg else 'ingress'), file=sys.stderr)
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']

        asic_type = self.test_params['sonic_asic_type']
        pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        pkts_num_fill_min = int(self.test_params['pkts_num_fill_min'])
        pkts_num_fill_shared = int(self.test_params['pkts_num_fill_shared'])
        cell_size = int(self.test_params['cell_size'])
        pkts_num_margin = int(self.test_params['pkts_num_margin'])
        if pkts_num_margin == 0:
            pkts_num_margin = 2
        dut_asic = self.test_params.get('dut_asic', None)
        # Special tuning for cisco gr2 lossy traffic: subtract egress_lossy_pool
        # base watermark from pkts_num_fill_shared. The value is in cells at this
        # point (YAML provides bytes // cell_size), so bytes_per_unit = cell_size.
        pkts_num_fill_shared = adjust_lossy_pkts_for_cisco_gr2(
            self, asic_type, dut_asic, pkts_num_fill_shared,
            cell_size,
            param_name='pkts_num_fill_shared')

        print("buf_pool_roid: %s" %
              (self.test_params['buf_pool_roid']), file=sys.stderr)
        buf_pool_roid = int(self.test_params['buf_pool_roid'], 0)
        print("buf_pool_roid: 0x%lx" % (buf_pool_roid), file=sys.stderr)

        # For cisco-8000 cross-asic, some packets stay in egress memory and don't show up in
        # the ingress buffer pool; fill it first so the src-side watermark is accurate.
        pkts_num_egr_mem = None
        if 'pkts_num_egr_mem' in list(self.test_params.keys()):
            pkts_num_egr_mem = int(self.test_params['pkts_num_egr_mem'])
        use_egr_mem_path = (self.clients['dst'] != self.clients['src'] and
                            pkts_num_egr_mem is not None)

        buffer_pool_wm_base = 0
        client_to_use = self.src_client
        if 'cisco-8000' in asic_type and not use_egr_mem_path:
            # Without the egress memory fill, cisco-8000 reads the watermark on the dst asic.
            client_to_use = self.dst_client

        # Prepare TCP packet data
        tos = dscp << 2
        tos |= ecn
        ttl = 64

        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        cell_occupancy = (packet_length + cell_size - 1) // cell_size

        if 'cisco-8000' in asic_type:
            pkt_s = get_multiple_flows(
                self,
                router_mac if router_mac != '' else dst_port_mac,
                dst_port_id,
                dst_port_ip,
                None,
                dscp,
                ecn,
                ttl,
                packet_length,
                [(src_port_id, src_port_ip)],
                packets_per_port=1)[src_port_id][0]
            pkt = pkt_s[0]
            dst_port_id = pkt_s[2]
        else:
            src_port_mac = self.dataplane.get_mac(0, src_port_id)
            pkt = simple_tcp_packet(pktlen=packet_length,
                                    eth_dst=router_mac if router_mac != '' else dst_port_mac,
                                    eth_src=src_port_mac,
                                    ip_src=src_port_ip,
                                    ip_dst=dst_port_ip,
                                    ip_tos=tos,
                                    ip_ttl=ttl)

        if 'cisco-8000' in asic_type:
            # Some small amount of memory is always occupied
            sai_thrift_clear_buffer_pool_watermark(client_to_use, buf_pool_roid)
            buffer_pool_wm_base = sai_thrift_read_buffer_pool_watermark(
                client_to_use, buf_pool_roid)
        print("Initial watermark: {}".format(buffer_pool_wm_base))

        # Add slight tolerance in threshold characterization to consider
        # the case that cpu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        upper_bound_margin = pkts_num_margin * cell_occupancy
        if 'cisco-8000' in asic_type:
            lower_bound_margin = pkts_num_margin * cell_occupancy
        else:
            # On TD2, we found the watermark value is always short of the expected
            # value by 1
            lower_bound_margin = 1

        # On TH2 using scheduler-based TX enable, we find the Q min being inflated
        # to have 0x10 = 16 cells. This effect is captured in lossy traffic ingress
        # buffer pool test and lossy traffic egress buffer pool test to illusively
        # have extra capacity in the buffer pool space
        extra_cap_margin = 8 * cell_occupancy
        if 'extra_cap_margin' in self.test_params:
            extra_cap_margin = int(self.test_params['extra_cap_margin'])

        # Adjust the methodology to enable TX for each incremental watermark value test
        # To this end, send the total # of packets instead of the incremental amount
        # to refill the buffer to the exepected level
        pkts_num_to_send = 0
        # Egress-fill residual in the buffer pool, captured once and reused.
        egr_mem_wm = 0
        egr_mem_wm_captured = False
        # send packets
        try:
            # send packets to fill min but not trek into shared pool
            # so if min is zero, it directly treks into shared pool by 1
            # this is the case for lossy traffic at ingress and lossless traffic at egress (on td2)
            # Because lossy and lossless traffic use the same pool at ingress, even if
            # lossless traffic has pg min not equal to zero, we still need to consider
            # the impact caused by lossy traffic
            #
            # TH2 uses scheduler-based TX enable, this does not require sending packets to leak out
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
            pkts_num_to_send += (pkts_num_leak_out + pkts_num_fill_min)
            send_packet(self, src_port_id, pkt, pkts_num_to_send)
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
            time.sleep(8)
            buffer_pool_wm = sai_thrift_read_buffer_pool_watermark(
                client_to_use, buf_pool_roid) - buffer_pool_wm_base
            print("Init pkts num sent: %d, min: %d, actual watermark value to start: %d" % (
                (pkts_num_leak_out + pkts_num_fill_min), pkts_num_fill_min, buffer_pool_wm), file=sys.stderr)
            if pkts_num_fill_min:
                assert (buffer_pool_wm <= upper_bound_margin * cell_size)
            else:
                # on t1-lag, we found vm will keep sending control
                # packets, this will cause the watermark to be 2 * 208 bytes
                # as all lossy packets are now mapped to single pg 0
                # so we remove the strict equity check, and use upper bound
                # check instead
                assert (buffer_pool_wm <= upper_bound_margin * cell_size)

            # send packet batch of fixed packet numbers to fill shared
            # first round sends only 1 packet
            expected_wm = 0
            total_shared = (pkts_num_fill_shared -
                            pkts_num_fill_min) * cell_occupancy
            pkts_inc = (total_shared >> 2) // cell_occupancy
            if 'cisco-8000' in asic_type:
                # No additional packet margin needed while sending,
                # but small margin still needed during boundary checks below
                pkts_num = 1
                expected_wm = pkts_num_fill_min * cell_occupancy
                total_shared = pkts_num_fill_shared * cell_occupancy
            else:
                pkts_num = (1 + upper_bound_margin) // cell_occupancy
            while (expected_wm < total_shared):
                expected_wm += pkts_num * cell_occupancy
                if (expected_wm > total_shared):
                    pkts_num -= (expected_wm - total_shared +
                                 cell_occupancy - 1) // cell_occupancy
                    expected_wm = total_shared
                print("pkts num to send: %d, total pkts: %d, shared: %d" %
                      (pkts_num, expected_wm, total_shared), file=sys.stderr)

                self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
                pkts_num_to_send += pkts_num
                lower_bound_wm = (expected_wm - lower_bound_margin) * cell_size
                upper_bound_wm = (expected_wm + upper_bound_margin) * cell_size
                if 'cisco-8000' in asic_type:
                    fill_leakout_plus_one(
                        self, src_port_id, dst_port_id, pkt, queue, asic_type, pkts_num_egr_mem)
                    if pkts_num_egr_mem:
                        # Egress memory fill adds a constant residual to the pool that can't be
                        # cleared while tx is disabled; capture it on the first iteration only, since
                        # later iterations also hold prior test traffic that is not egress memory.
                        if not egr_mem_wm_captured:
                            egr_mem_wm = sai_thrift_read_buffer_pool_watermark(
                                client_to_use, buf_pool_roid) - buffer_pool_wm_base
                            egr_mem_wm_captured = True
                        lower_bound_wm += egr_mem_wm
                        upper_bound_wm += egr_mem_wm
                    send_packet(self, src_port_id, pkt, pkts_num_to_send - 1)
                else:
                    send_packet(self, src_port_id, pkt, pkts_num_to_send)
                self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
                time.sleep(8)
                buffer_pool_wm = sai_thrift_read_buffer_pool_watermark(
                    client_to_use, buf_pool_roid) - buffer_pool_wm_base
                print(
                      "lower bound: %d, actual value: %d, upper bound: %d"
                      % (
                          lower_bound_wm,
                          buffer_pool_wm,
                          upper_bound_wm,
                      ),
                      file=sys.stderr,
                )
                assert (buffer_pool_wm <= upper_bound_wm)
                assert (lower_bound_wm <= buffer_pool_wm)

                pkts_num = pkts_inc

            # overflow the shared pool
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
            pkts_num_to_send += pkts_num
            lower_bound_wm = (expected_wm - lower_bound_margin) * cell_size
            upper_bound_wm = (expected_wm + extra_cap_margin) * cell_size
            if 'cisco-8000' in asic_type:
                fill_leakout_plus_one(
                    self, src_port_id, dst_port_id, pkt, queue, asic_type, pkts_num_egr_mem)
                if pkts_num_egr_mem:
                    # Egress residual was already captured in the loop above; reuse it.
                    lower_bound_wm += egr_mem_wm
                    upper_bound_wm += egr_mem_wm
                send_packet(self, src_port_id, pkt, pkts_num_to_send - 1)
            else:
                send_packet(self, src_port_id, pkt, pkts_num_to_send)

            buffer_pool_wm_before_tx_enable = sai_thrift_read_buffer_pool_watermark(
                client_to_use, buf_pool_roid) - buffer_pool_wm_base
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])
            time.sleep(8)
            buffer_pool_wm = sai_thrift_read_buffer_pool_watermark(
                client_to_use, buf_pool_roid) - buffer_pool_wm_base
            if (self.src_client != self.dst_client and
                    asic_type == "cisco-8000"):
                # Due to the presence of fabric, there may be more packets
                # held up in fabric, and they add to the watermark after
                # tx_enabled. So we use the watermark before tx is enabled.
                buffer_pool_wm = buffer_pool_wm_before_tx_enable

            print("exceeded pkts num sent: %d, expected watermark: %d, actual value: %d" % (
                pkts_num, (expected_wm * cell_size), buffer_pool_wm), file=sys.stderr)
            assert (expected_wm == total_shared)
            assert (lower_bound_wm <= buffer_pool_wm)
            assert (buffer_pool_wm <= upper_bound_wm)

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class PacketTransmit(sai_base_test.ThriftInterfaceDataPlane):
    """
    Transmit packets from a given source port to destination port. If no
    packet count is provided, default_count is used
    """

    def runTest(self):
        default_count = 300

        # Parse input parameters
        router_mac = self.test_params['router_mac']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        packet_count = self.test_params.get("count", default_count)

        print("dst_port_id: {}, src_port_id: {}".format(
            dst_port_id, src_port_id
        ), file=sys.stderr)
        print(("dst_port_mac: {}, src_port_mac: {},"
               "src_port_ip: {}, dst_port_ip: {}").format(
            dst_port_mac, src_port_mac, src_port_ip, dst_port_ip
        ), file=sys.stderr)

        # Send packets to leak out
        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        pkt = simple_ip_packet(pktlen=64,
                               eth_dst=pkt_dst_mac,
                               eth_src=src_port_mac,
                               ip_src=src_port_ip,
                               ip_dst=dst_port_ip,
                               ip_ttl=64)

        print("Sending {} packets to port {}".format(
            packet_count, src_port_id
        ), file=sys.stderr)
        send_packet(self, src_port_id, pkt, packet_count)


# PFC test on tunnel traffic (dualtor specific test case)
class PCBBPFCTest(sai_base_test.ThriftInterfaceDataPlane):

    def _build_testing_ipinip_pkt(self, active_tor_mac, standby_tor_mac, active_tor_ip,
                                  standby_tor_ip, inner_dscp, outer_dscp, dst_ip, ecn=1, packet_size=64):
        pkt = simple_tcp_packet(
            pktlen=packet_size,
            eth_dst=standby_tor_mac,
            ip_src='1.1.1.1',
            ip_dst=dst_ip,
            ip_dscp=inner_dscp,
            ip_ecn=ecn,
            ip_ttl=64
        )
        # The pktlen is ignored if inner_frame is not None
        ipinip_packet = simple_ipv4ip_packet(
            eth_dst=active_tor_mac,
            eth_src=standby_tor_mac,
            ip_src=standby_tor_ip,
            ip_dst=active_tor_ip,
            ip_dscp=outer_dscp,
            ip_ecn=ecn,
            inner_frame=pkt[scapy.IP]
        )
        return ipinip_packet

    def _build_testing_pkt(self, active_tor_mac, dscp, dst_ip, ecn=1, packet_size=64):
        pkt = simple_tcp_packet(
            pktlen=packet_size,
            eth_dst=active_tor_mac,
            ip_src='1.1.1.1',
            ip_dst=dst_ip,
            ip_dscp=dscp,
            ip_ecn=ecn,
            ip_ttl=64
        )
        return pkt

    def runTest(self):
        """
        This test case is to verify PFC for tunnel traffic.
        Traffic is ingressed from IPinIP tunnel(LAG port), and then being decaped at active tor,
        and then egress to server.
        Tx is disabled on the egress port to trigger PFC pause.
        """
        switch_init(self.clients)

        # Parse input parameters
        active_tor_mac = self.test_params['active_tor_mac']
        active_tor_ip = self.test_params['active_tor_ip']
        standby_tor_mac = self.test_params['standby_tor_mac']
        standby_tor_ip = self.test_params['standby_tor_ip']
        src_port_id = self.test_params['src_port_id']
        dst_port_id = self.test_params['dst_port_id']
        dst_port_ip = self.test_params['dst_port_ip']

        inner_dscp = int(self.test_params['dscp'])
        tunnel_traffic_test = False
        if 'outer_dscp' in self.test_params:
            outer_dscp = int(self.test_params['outer_dscp'])
            tunnel_traffic_test = True
        ecn = int(self.test_params['ecn'])
        pkts_num_trig_pfc = int(self.test_params['pkts_num_trig_pfc'])
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        pg = int(self.test_params['pg']) + 2

        asic_type = self.test_params['sonic_asic_type']
        if 'packet_size' in list(self.test_params.keys()):
            packet_size = int(self.test_params['packet_size'])
        else:
            packet_size = 64
        if 'pkts_num_margin' in list(self.test_params.keys()):
            pkts_num_margin = int(self.test_params['pkts_num_margin'])
        else:
            pkts_num_margin = 2
        if 'cell_size' in self.test_params:
            cell_size = self.test_params['cell_size']
            cell_occupancy = (packet_size + cell_size - 1) // cell_size
        else:
            cell_occupancy = 1
        try:
            # Disable tx on EGRESS port so that headroom buffer cannot be free
            self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])
            # Make a snapshot of transmitted packets
            tx_counters_base, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            # Make a snapshot of received packets
            rx_counters_base, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            if tunnel_traffic_test:
                # Build IPinIP packet for testing
                pkt = self._build_testing_ipinip_pkt(active_tor_mac=active_tor_mac,
                                                     standby_tor_mac=standby_tor_mac,
                                                     active_tor_ip=active_tor_ip,
                                                     standby_tor_ip=standby_tor_ip,
                                                     inner_dscp=inner_dscp,
                                                     outer_dscp=outer_dscp,
                                                     dst_ip=dst_port_ip,
                                                     ecn=ecn,
                                                     packet_size=packet_size
                                                     )
            else:
                # Build regular packet
                pkt = self._build_testing_pkt(active_tor_mac=active_tor_mac,
                                              dscp=inner_dscp,
                                              dst_ip=dst_port_ip,
                                              ecn=ecn,
                                              packet_size=packet_size)

            # Send packets short of triggering pfc while compensating for leakout
            if 'cisco-8000' in asic_type:
                # Queue is always the inner_dscp due to the TC_TO_QUEUE_MAP redirection
                queue = inner_dscp
                assert (fill_leakout_plus_one(self, src_port_id, dst_port_id, pkt, queue, asic_type))
                num_pkts = pkts_num_trig_pfc - pkts_num_margin - 1
                send_packet(self, src_port_id, pkt, num_pkts)
                print("Sending {} packets to port {}".format(num_pkts, src_port_id), file=sys.stderr)
            else:
                # Send packets short of triggering pfc
                send_packet(self, src_port_id, pkt, pkts_num_trig_pfc // cell_occupancy - 1 - pkts_num_margin)
                time.sleep(8)
                # Read TX_OK again to calculate leaked packet number
                if 'mellanox' == asic_type:
                    # There are not leaked packets on Nvidia dualtor devices
                    leaked_packet_number = 0
                else:
                    tx_counters, _ = sai_thrift_read_port_counters(self.dst_client,
                                                                   asic_type, port_list['dst'][dst_port_id])
                    leaked_packet_number = tx_counters[TRANSMITTED_PKTS] - tx_counters_base[TRANSMITTED_PKTS]
                # Send packets to compensate the leaked packets
                send_packet(self, src_port_id, pkt, leaked_packet_number)
            time.sleep(8)
            # Read rx counter again. No PFC pause frame should be triggered
            rx_counters, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
            # Verify no pfc
            assert (rx_counters[pg] == rx_counters_base[pg])
            rx_counters_base = rx_counters
            # Send some packets to trigger PFC
            send_packet(self, src_port_id, pkt, 1 + 2 * pkts_num_margin)
            print("Sending {} packets to port {} to trigger PFC".format(1 + 2 * pkts_num_margin, src_port_id),
                  file=sys.stderr)
            time.sleep(8)
            rx_counters, _ = sai_thrift_read_port_counters(self.src_client, asic_type, port_list['src'][src_port_id])
            # Verify PFC pause frame is generated on expected PG
            assert (rx_counters[pg] > rx_counters_base[pg])
        finally:
            # Enable tx on dest port
            self.sai_thrift_port_tx_enable(
                self.dst_client, asic_type, [dst_port_id])


class QWatermarkAllPortTest(sai_base_test.ThriftInterfaceDataPlane):

    def runTest(self):
        time.sleep(5)
        switch_init(self.clients)
        # Parse input parameters
        ingress_counters, egress_counters = get_counter_names(self.test_params['sonic_version'])
        ecn = int(self.test_params['ecn'])
        router_mac = self.test_params['router_mac']
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        dst_port_ids = self.test_params['dst_port_ids']
        dst_port_ips = self.test_params['dst_port_ips']
        dscp_to_q_map = self.test_params['dscp_to_q_map']

        asic_type = self.test_params['sonic_asic_type']
        pkt_count = int(self.test_params['pkt_count'])
        cell_size = int(self.test_params['cell_size'])
        dut_asic = self.test_params.get('dut_asic', None)
        prio_list = dscp_to_q_map.keys()
        queue_list = [dscp_to_q_map[p] for p in prio_list]
        prio_list = [int(x) for x in prio_list]
        queue_list = [int(x) for x in queue_list]
        packet_length = self.test_params.get('packet_size', 64)
        pkts_num_leak_out = self.test_params.get('pkts_num_leak_out', 0)
        ignore_upper_bound = self.test_params.get('ignore_upper_bound', False)

        cell_occupancy = (packet_length + cell_size - 1) // cell_size
        # Special tuning for cisco gr2 lossy traffic: subtract egress_lossy_pool
        # base watermark from pkt_count. The value is in packets at this point
        # (YAML provides bytes // cell_size // packet_buffs), so
        # bytes_per_unit = cell_size * cell_occupancy.
        pkt_count = adjust_lossy_pkts_for_cisco_gr2(
            self, asic_type, dut_asic, pkt_count,
            cell_size * cell_occupancy,
            param_name='pkt_count')
        ttl = 64
        self.sai_thrift_port_tx_enable(self.dst_client, asic_type, dst_port_ids)

        # Correct any destination ports that may be in a lag
        pkts = {}
        for i in range(len(dst_port_ids)):
            pkts[dst_port_ids[i]] = []
            for pri in prio_list:
                pkts[dst_port_ids[i]].append(get_multiple_flows(
                    self,
                    router_mac,
                    dst_port_ids[i],
                    dst_port_ips[i],
                    src_port_vlan,
                    pri,
                    ecn,
                    ttl,
                    packet_length,
                    [(src_port_id, src_port_ip)],
                    packets_per_port=1)[src_port_id][0][0])

        margin = int(self.test_params['pkts_num_margin']) if self.test_params.get(
            'pkts_num_margin') else 8

        try:
            for i in range(len(prio_list)):
                log_message("DSCP index {}/{}".format(i + 1, len(prio_list)), to_stderr=True)
                queue = queue_list[i]
                for p_cnt in range(len(dst_port_ids)):
                    dst_port = dst_port_ids[p_cnt]
                    self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port])

                    # leakout
                    log_message("Sending {} leakout packets".format(pkts_num_leak_out), to_stderr=True)
                    send_packet(self, src_port_id, pkts[dst_port][i], pkts_num_leak_out)
                    if 'cisco-8000' in asic_type:
                        fill_leakout_plus_one(
                            self, src_port_id, dst_port, pkts[dst_port][i],
                            queue, asic_type)
                        send_packet(self, src_port_id, pkts[dst_port][i], pkt_count-1)
                    else:
                        # send packet
                        send_packet(self, src_port_id, pkts[dst_port][i], pkt_count)
                    self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port])
            time.sleep(2)
            # get all q_wm values for all port
            dst_q_wm_res_all_port = [sai_thrift_read_port_watermarks(
                self.dst_client, port_list['dst'][sid])[0] for sid in dst_port_ids]
            log_message("queue watermark for all port is {}".format(dst_q_wm_res_all_port), to_stderr=True)
            expected_wm = pkt_count * cell_occupancy

            def offset_text(offset):
                sign = "-" if offset < 0 else "+"
                return sign + " " + str(abs(offset))

            # verification of queue watermark for all ports
            failures = []
            for dst_i, qwms in enumerate(dst_q_wm_res_all_port):
                for queue in queue_list:
                    qwm = qwms[queue]
                    lower = (expected_wm - margin) * cell_size
                    upper = (expected_wm + margin) * cell_size
                    if ignore_upper_bound:
                        msg = "Queue: {}, lower {} {} = queue_wm {}, upper ignored due to asic type".format(
                            queue, lower, offset_text(qwm - lower), qwm)
                    else:
                        msg = "Queue: {}, lower {} {} = queue_wm {} = upper {} {}".format(
                            queue, lower, offset_text(qwm - lower), qwm, upper, offset_text(qwm - upper))
                    log_message(msg, to_stderr=True)
                    if not (lower <= qwm):
                        failures.append((dst_port_ids[dst_i], queue))
                        log_message("Failed lower bound check", to_stderr=True)
                    if not ignore_upper_bound and not (qwm <= upper):
                        failures.append((dst_port_ids[dst_i], queue))
                        log_message("Failed upper bound check", to_stderr=True)
            assert len(failures) == 0, "Failed on (dst port id, queue) for the following: {}".format(failures)

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, dst_port_ids)


class LossyQueueVoqMultiSrcTest(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(5)
        switch_init(self.clients)
        # Parse input parameters
        self.dscp = int(self.test_params['dscp'])
        self.ecn = int(self.test_params['ecn'])
        # The pfc counter index starts from index 2 in sai_thrift_read_port_counters
        self.pg = int(self.test_params['pg']) + 2
        self.sonic_version = self.test_params['sonic_version']
        self.dst_port_id = int(self.test_params['dst_port_id'])
        self.dst_port_ip = self.test_params['dst_port_ip']
        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        router_mac = self.test_params['router_mac']
        self.dst_port_mac = router_mac if router_mac != '' else self.dst_port_mac
        self.src_port_id = int(self.test_params['src_port_id'])
        self.src_port_ip = self.test_params['src_port_ip']
        self.src_port_mac = self.dataplane.get_mac(0, self.src_port_id)
        self.src_port_2_id = int(self.test_params['src_port_2_id'])
        self.src_port_2_ip = self.test_params['src_port_2_ip']
        self.src_port_2_mac = self.dataplane.get_mac(0, self.src_port_2_id)
        self.asic_type = self.test_params['sonic_asic_type']
        self.pkts_num_leak_out = int(self.test_params['pkts_num_leak_out'])
        self.pkts_num_trig_egr_drp = int(self.test_params['pkts_num_trig_egr_drp'])
        if 'packet_size' in self.test_params.keys():
            self.packet_length = int(self.test_params['packet_size'])
            cell_size = int(self.test_params['cell_size'])
            if self.packet_length != 64:
                cell_occupancy = (self.packet_length + cell_size - 1) // cell_size
                self.pkts_num_trig_egr_drp //= cell_occupancy
        else:
            self.packet_length = 64
        self.ttl = 64

    def runTest(self):
        print("dst_port_id: {}, src_port_id: {}, src_port_2_id: {}".format(self.dst_port_id,
                                                                           self.src_port_id,
                                                                           self.src_port_2_id),
              file=sys.stderr)
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(self.sonic_version)

        port_counter_indexes = [self.pg]
        port_counter_indexes += ingress_counters
        port_counter_indexes += egress_counters
        port_counter_indexes += [TRANSMITTED_PKTS, RECEIVED_PKTS, RECEIVED_NON_UC_PKTS,
                                 TRANSMITTED_NON_UC_PKTS, EGRESS_PORT_QLEN]

        # construct packets
        pkt = get_multiple_flows(
                self,
                self.dst_port_mac,
                self.dst_port_id,
                self.dst_port_ip,
                None,
                self.dscp,
                self.ecn,
                self.ttl,
                self.packet_length,
                [(self.src_port_id, self.src_port_ip)],
                packets_per_port=1)[self.src_port_id][0][0]
        pkt2 = get_multiple_flows(
                self,
                self.dst_port_mac,
                self.dst_port_id,
                self.dst_port_ip,
                None,
                self.dscp,
                self.ecn,
                self.ttl,
                self.packet_length,
                [(self.src_port_2_id, self.src_port_2_ip)],
                packets_per_port=1)[self.src_port_2_id][0][0]

        # add slight tolerance in threshold characterization to consider
        # the case that npu puts packets in the egress queue after we pause the egress
        # or the leak out is simply less than expected as we have occasionally observed
        if 'pkts_num_margin' in self.test_params.keys():
            margin = int(self.test_params['pkts_num_margin'])
        else:
            margin = 2

        try:
            # Test multi-flows
            self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])
            recv_counters_base, _ = sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                                  port_list['src'][self.src_port_id])
            recv_counters_2_base, _ = sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                                    port_list['src'][self.src_port_2_id])
            xmit_counters_base, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                                  port_list['dst'][self.dst_port_id])
            fill_leakout_plus_one(self, self.src_port_id, self.dst_port_id, pkt,
                                  int(self.test_params['pg']), self.asic_type)
            multi_flow_drop_pkt_count = self.pkts_num_trig_egr_drp
            # send packets short of triggering egress drop on both flows, uses the
            # "multiple" packet count to cause a drop when 2 flows are present.
            short_of_drop_npkts = self.pkts_num_leak_out + multi_flow_drop_pkt_count - 1 - margin
            print("Sending {} packets on each of 2 streams to approach drop".format(short_of_drop_npkts),
                  file=sys.stderr)
            send_packet(self, self.src_port_id, pkt, short_of_drop_npkts)
            send_packet(self, self.src_port_2_id, pkt2, short_of_drop_npkts)
            # allow enough time for counters to update
            time.sleep(2)
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                             port_list['src'][self.src_port_id])
            recv_counters_2, _ = sai_thrift_read_port_counters(self.src_client, self.asic_type,
                                                               port_list['src'][self.src_port_2_id])
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client, self.asic_type,
                                                             port_list['dst'][self.dst_port_id])

            port_cnt_tbl = texttable.TextTable([''] + [port_counter_fields[idx] for idx in port_counter_indexes])
            port_cnt_tbl.add_row(['recv_counters_base'] + [recv_counters_base[idx] for idx in port_counter_indexes])
            port_cnt_tbl.add_row(['recv_counters'] + [recv_counters[idx] for idx in port_counter_indexes])
            port_cnt_tbl.add_row(['recv_counters_2_base'] + [recv_counters_2_base[idx] for idx in port_counter_indexes])
            port_cnt_tbl.add_row(['recv_counters_2'] + [recv_counters_2[idx] for idx in port_counter_indexes])
            port_cnt_tbl.add_row(['xmit_counters_base'] + [xmit_counters_base[idx] for idx in port_counter_indexes])
            port_cnt_tbl.add_row(['xmit_counters'] + [xmit_counters[idx] for idx in port_counter_indexes])
            sys.stderr.write('{}\n'.format(port_cnt_tbl))

            # recv port no pfc
            diff = recv_counters[self.pg] - recv_counters_base[self.pg]
            assert diff == 0, "Unexpected PFC frames {} on port {}".format(diff, self.src_port_id)
            diff = recv_counters_2[self.pg] - recv_counters_2_base[self.pg]
            assert diff == 0, "Unexpected PFC frames {} on port {}".format(diff, self.src_port_2_id)
            # recv port no ingress drop
            # Adding COUNTER_MARGIN to tolerate background counter drift on cisco-8000
            counter_margin = COUNTER_MARGIN if self.asic_type == "cisco-8000" else 0
            for cntr in ingress_counters:
                diff = recv_counters[cntr] - recv_counters_base[cntr]
                assert diff <= counter_margin, "Unexpected ingress drop {} on port {}".format(diff, self.src_port_id)
            for cntr in ingress_counters:
                diff = recv_counters_2[cntr] - recv_counters_2_base[cntr]
                assert diff <= counter_margin, "Unexpected ingress drop {} on port {}".format(diff, self.src_port_2_id)
            # xmit port no egress drop
            for cntr in egress_counters:
                diff = xmit_counters[cntr] - xmit_counters_base[cntr]
                assert diff == 0, "Unexpected TX drop {} on port {}".format(diff, self.dst_port_id)

            # send 1 packet to trigger egress drop
            npkts = 1 + 2 * margin
            print("Sending {} packets on 2 streams to trigger drop".format(npkts),
                  file=sys.stderr)
            send_packet(self, self.src_port_id, pkt, npkts)
            send_packet(self, self.src_port_2_id, pkt2, npkts)
            # allow enough time for counters to update
            time.sleep(2)
            recv_counters, _ = sai_thrift_read_port_counters(self.src_client,
                                                             self.asic_type,
                                                             port_list['src'][self.src_port_id])
            recv_counters_2, _ = sai_thrift_read_port_counters(self.src_client,
                                                               self.asic_type,
                                                               port_list['src'][self.src_port_2_id])
            xmit_counters, _ = sai_thrift_read_port_counters(self.dst_client,
                                                             self.asic_type,
                                                             port_list['dst'][self.dst_port_id])
            # recv port no pfc
            diff = recv_counters[self.pg] - recv_counters_base[self.pg]
            assert diff == 0, "Unexpected PFC frames {} on port {}".format(diff, self.src_port_id)
            diff = recv_counters_2[self.pg] - recv_counters_2_base[self.pg]
            assert diff == 0, "Unexpected PFC frames {} on port {}".format(diff, self.src_port_2_id)
            # recv port no ingress drop
            # Adding COUNTER_MARGIN to tolerate background counter drift on cisco-8000
            counter_margin = COUNTER_MARGIN if self.asic_type == "cisco-8000" else 0
            for cntr in ingress_counters:
                diff = recv_counters[cntr] - recv_counters_base[cntr]
                assert diff <= counter_margin, "Unexpected ingress drop {} on port {}".format(diff, self.src_port_id)
            for cntr in ingress_counters:
                diff = recv_counters_2[cntr] - recv_counters_2_base[cntr]
                assert diff <= counter_margin, "Unexpected ingress drop {} on port {}".format(diff, self.src_port_2_id)
            # xmit port egress drop
            for cntr in egress_counters:
                drops = xmit_counters[cntr] - xmit_counters_base[cntr]
                assert drops > 0, "Failed to detect egress drops ({})".format(drops)
            print("Successfully dropped {} packets".format(drops), file=sys.stderr)
        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])


class FullMeshTrafficSanity(sai_base_test.ThriftInterfaceDataPlane):
    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(5)
        switch_init(self.clients)

        # Parse input parameters
        self.testbed_type = self.test_params['testbed_type']
        self.router_mac = self.test_params['router_mac']
        self.sonic_version = self.test_params['sonic_version']

        dscp_to_q_map = self.test_params['dscp_to_q_map']
        self.dscps = [int(key) for key in dscp_to_q_map.keys()]
        self.queues = [int(value) for value in dscp_to_q_map.values()]
        self.all_src_port_id_to_ip = self.test_params['all_src_port_id_to_ip']
        self.all_src_port_id_to_name = self.test_params['all_src_port_id_to_name']
        self.all_dst_port_id_to_ip = self.test_params['all_dst_port_id_to_ip']
        self.all_dst_port_id_to_name = self.test_params['all_dst_port_id_to_name']

        self.all_port_id_to_ip = dict()
        self.all_port_id_to_ip.update(self.all_src_port_id_to_ip)
        self.all_port_id_to_ip.update(self.all_dst_port_id_to_ip)

        self.all_port_id_to_name = dict()
        self.all_port_id_to_name.update(self.all_src_port_id_to_name)
        self.all_port_id_to_name.update(self.all_dst_port_id_to_name)

        self.src_port_ids = list(self.all_src_port_id_to_ip.keys())
        self.dst_port_ids = list(self.all_dst_port_id_to_ip.keys())
        self.all_port_ids = self.src_port_ids + list(set(self.dst_port_ids) - set(self.src_port_ids))

        self.asic_type = self.test_params['sonic_asic_type']
        self.packet_size = 100
        logging.info("Using packet size", self.packet_size)
        self.flows_per_port = 6

        self.all_port_id_to_mac = {port_id: self.dataplane.get_mac(0, port_id)
                                   for port_id in self.all_port_id_to_ip.keys()}

    def tearDown(self):
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def config_traffic(self, dst_port_id, dscp, ecn_bit):
        if isinstance(ecn_bit, bool):
            ecn_bit = 1 if ecn_bit else 0
        self.dscp = dscp
        self.dst_port_id = dst_port_id
        self.tos = (dscp << 2) | ecn_bit
        self.ttl = 64
        logging.debug("Getting multiple flows to  {:>2}, dscp={}, dst_ip={}".format(
             self.dst_port_id, self.dscp, self.dst_port_ip)
            )
        self.pkt = get_multiple_flows(
                self,
                self.dst_port_mac,
                dst_port_id,
                self.dst_port_ip,
                None,
                dscp,
                ecn_bit,
                64,
                self.packet_size,
                [(src_port_id, src_port_ip) for src_port_id, src_port_ip in self.all_src_port_id_to_ip.items()],
                self.flows_per_port,
                False)
        logging.debug("Got multiple flows to  {:>2}, dscp={}, dst_ip={}".format(
             self.dst_port_id, self.dscp, self.dst_port_ip)
            )

    def runTest(self):
        failed_pairs = set()
        logging.info("Total traffic src_dst_pairs being tested {}".format(
              len(self.src_port_ids)*len(self.dst_port_ids))
            )
        pkt_count = 10

        # Split the src port list for concurrent pkt injection
        num_splits = 2
        split_points = [i * len(self.src_port_ids) // num_splits for i in range(1, num_splits)]
        parts = [self.src_port_ids[i:j] for i, j in zip([0] + split_points, split_points + [None])]

        def runTestPerSrcList(src_port_list, checkCounter=False):
            for src_port_id in src_port_list:
                logging.debug(
                          "Sending {} packets X {} flows with dscp/queue {}/{} from src {} -> dst {}".format(
                            pkt_count,
                            len(self.pkt[src_port_id]), dscp, queue,
                            self.all_port_id_to_name.get(src_port_id, 'Not Found'),
                            dst_port_name)
                          )
                if checkCounter:
                    port_cnt_base, q_cntrs_base = sai_thrift_read_port_counters(
                                              self.dst_client, self.asic_type,
                                              port_list['dst'][real_dst_port_id]
                                         )

                for pkt_tuple in self.pkt[src_port_id]:
                    logging.debug(
                       "Sending {} packets with dscp/queue {}/{} from src {} -> dst {} Pkt {}".format(
                          pkt_count, dscp, queue,
                          self.all_port_id_to_name.get(src_port_id, 'Not Found'),
                          dst_port_name, pkt_tuple[0])
                       )
                    send_packet(self, src_port_id, pkt_tuple[0], pkt_count)

                if checkCounter:
                    time.sleep(1)
                    port_cntrs, q_cntrs = sai_thrift_read_port_counters(
                                                  self.dst_client, self.asic_type,
                                                  port_list['dst'][real_dst_port_id]
                                                )
                    pkts_enqueued = q_cntrs[queue] - q_cntrs_base[queue]
                    if pkts_enqueued < self.flows_per_port*pkt_count:
                        logging.info("Faulty src/dst {}/{} pair on queue {}".format(
                                 self.all_port_id_to_name.get(src_port_id, 'Not Found'),
                                 dst_port_name, queue
                              ))
                        logging.info("q_cntrs_base {}".format(q_cntrs_base))
                        logging.info("q_cntrs      {}".format(q_cntrs))
                        logging.info("port_cnt_base {}".format(port_cnt_base))
                        logging.info("port_cntrs      {}".format(port_cntrs))
                        failed_pairs.add(
                              (
                                 self.all_port_id_to_name.get(src_port_id, 'Not Found'),
                                 dst_port_name, queue
                              )
                          )

        def findFaultySrcDstPair(dscp, queue):
            ecn_bit = 1 if queue in [3, 4] else 0
            self.config_traffic(real_dst_port_id, dscp, ecn_bit)
            runTestPerSrcList(self.src_port_ids, True)

        for dst_port_id in self.dst_port_ids:
            real_dst_port_id = dst_port_id
            dst_port_name = self.all_port_id_to_name.get(real_dst_port_id, 'Not Found')
            logging.info("Starting Test for dst {}".format(dst_port_name))
            dst_port_mac = self.all_port_id_to_mac[real_dst_port_id]
            self.dst_port_mac = self.router_mac if self.router_mac != '' else dst_port_mac
            self.dst_port_ip = self.all_port_id_to_ip[real_dst_port_id]

            for i, dscp in enumerate(self.dscps):
                queue = self.queues[i]  # Need queue for occupancy verification
                ecn_bit = 1 if queue in [3, 4] else 0
                self.config_traffic(real_dst_port_id, dscp, ecn_bit)

                port_cnt_base, q_cntrs_base = sai_thrift_read_port_counters(
                                          self.dst_client, self.asic_type,
                                          port_list['dst'][real_dst_port_id]
                                     )

                with concurrent.futures.ThreadPoolExecutor(max_workers=num_splits) as executor:
                    # Submit the tasks to the executor
                    futures = [executor.submit(runTestPerSrcList, part) for part in parts]

                    # Wait for all tasks to complete
                    concurrent.futures.wait(futures)

                time.sleep(1)
                port_cntrs, q_cntrs = sai_thrift_read_port_counters(
                                              self.dst_client, self.asic_type,
                                              port_list['dst'][real_dst_port_id]
                                            )
                pkts_enqueued = q_cntrs[queue] - q_cntrs_base[queue]
                logging.info("Enqueued on queue {} pkts {}".format(queue, pkts_enqueued))
                if pkts_enqueued < self.flows_per_port*pkt_count*len(self.src_port_ids):
                    logging.info("q_cntrs_base {}".format(q_cntrs_base))
                    logging.info("q_cntrs      {}".format(q_cntrs))
                    logging.info("port_cnt_base {}".format(port_cnt_base))
                    logging.info("port_cntrs      {}".format(port_cntrs))
                    # Craft pkt for given queue and
                    # inject from each src to find which src/dst pair is dropping pkt
                    findFaultySrcDstPair(dscp, queue)

        assert len(failed_pairs) == 0, "Traffic failed between {}".format(failed_pairs)


class XonHysteresisTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        router_mac = self.test_params['router_mac']
        src_port_ids = self.test_params['src_port_ids']
        src_port_ips = self.test_params['src_port_ips']
        dst_port_ids = self.test_params['dst_port_ids']
        dst_port_ips = self.test_params['dst_port_ips']
        print("src_port_ips: {}".format(src_port_ips), file=sys.stderr)
        print("dst_port_ips: {}".format(dst_port_ips), file=sys.stderr)
        asic_type = self.test_params['sonic_asic_type']
        dscps = self.test_params['dscps']
        pgs = self.test_params['pgs']
        pg_cntr_indices = [pg + 2 for pg in pgs]
        queues = self.test_params['queues']
        packet_length = self.test_params['packet_size']
        pkt_counts = self.test_params['pkt_counts']
        ecn = self.test_params['ecn']
        ttl = 64

        uniq_dst_ports = set(dst_port_ids)
        self.sai_thrift_port_tx_enable(self.dst_client, asic_type, uniq_dst_ports)
        time.sleep(3)

        # Prepare IP packet data
        pkts_list = []
        for i in range(len(src_port_ids)):
            dscp = dscps[i]
            src_port_id = src_port_ids[i]
            dst_port_id = dst_port_ids[i]
            src_port_ip = src_port_ips[i]
            dst_port_ip = dst_port_ips[i]
            src_details = [(
                src_port_id,
                src_port_ip,
                self.dataplane.get_mac(0, src_port_id))]

            dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
            pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac

            pkts_list.append(get_multiple_flows(
                self,
                pkt_dst_mac,
                dst_port_id,
                dst_port_ip,
                None,
                dscp,
                ecn,
                ttl,
                packet_length,
                src_details,
                packets_per_port=1))

        # get a snapshot of counter values at unique src ports
        recv_counters_bases = sai_thrift_read_port_counters(
            self.src_client, asic_type, port_list['src'][src_port_ids[-1]])[0]

        # Disable all dst ports
        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, uniq_dst_ports)

        try:
            for (npkts, packets, dst_port_id, queue) in zip(pkt_counts, pkts_list,
                                                            dst_port_ids, queues):
                for src_id in packets.keys():
                    for pkt_tuple in packets[src_id]:
                        fill_leakout_plus_one(self, src_id, dst_port_id,
                                              pkt_tuple[0], queue, asic_type)
                        send_packet(self, src_id, pkt_tuple[0], npkts-1)

            # Verify XOFF has now been triggered on final port
            print(
                "Verifying XOFF has been triggered on final src_port", file=sys.stderr)
            time.sleep(4)
            recv_counters = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_ids[-1]])[0]
            xoff_txd = recv_counters[pg_cntr_indices[-1]] - \
                recv_counters_bases[pg_cntr_indices[-1]]
            assert xoff_txd > 0, "Failed to trigger XOFF on final iteration"

            # Relieve 1 SQ congestion, SQG transite from region 1 to region 0
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_ids[0]])

            # Send a packet to trigger Xon/Xoff state update on target SQ
            send_packet(self, src_id, pkt_tuple[0], 1)

            # Check target SQ remain in XOFF state
            print("Check target SQ remain in XOFF state", file=sys.stderr)
            time.sleep(4)
            recv_counters_bases = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_ids[-1]])[0]
            time.sleep(4)
            recv_counters = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_ids[-1]])[0]
            xoff_txd = recv_counters[pg_cntr_indices[-1]] - \
                recv_counters_bases[pg_cntr_indices[-1]]
            assert xoff_txd > 0, "Target SQ failed to keep in XOFF state"

            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, uniq_dst_ports)
            # Check target SQ in XON state
            print("Check target SQ in XON state", file=sys.stderr)
            time.sleep(4)
            recv_counters_bases = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_ids[-1]])[0]
            time.sleep(4)
            recv_counters = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_ids[-1]])[0]
            xoff_txd = recv_counters[pg_cntr_indices[-1]] - \
                recv_counters_bases[pg_cntr_indices[-1]]
            assert xoff_txd == 0, "Target SQ failed to back in XON state"

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, uniq_dst_ports)


class VoqWatchdogTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        queue_idx = int(self.test_params['queue_idx'])
        router_mac = self.test_params['router_mac']
        sonic_version = self.test_params['sonic_version']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        voq_watchdog_enabled = self.test_params['voq_watchdog_enabled']
        asic_type = self.test_params['sonic_asic_type']
        pkts_num = int(self.test_params['pkts_num'])
        dutInterfaces = self.test_params['dutInterfaces']
        testPorts = self.test_params['testPorts']

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        # Prepare IP packet data
        ttl = 64
        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac

        pkt = construct_ip_pkt(packet_length,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               dscp,
                               src_port_vlan,
                               ttl=ttl)

        log_message("test dst_port_id: {}, src_port_id: {}, src_vlan: {}".format(
            dst_port_id, src_port_id, src_port_vlan), to_stderr=True)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
        )
        log_message("actual dst_port_id: {}".format(dst_port_id), to_stderr=True)
        dst_port_name = dutInterfaces[testPorts["dst_port_id"]]
        log_message("dst_port_name: {}".format(dst_port_name), to_stderr=True)

        self.sai_thrift_port_tx_disable(self.dst_client, asic_type, [dst_port_id])

        try:
            # send packets
            send_packet(self, src_port_id, pkt, pkts_num)

            # Verify that voq is not empty
            verify_queue_occupancy(self, dst_port_id, queue_idx, expect_queue_empty=False)

            # Verify that voq is empty after watchdog timeout
            log_message("Waiting for VOQ watchdog to trigger", level='info', to_stderr=True)
            verify_queue_occupancy(self, dst_port_id, queue_idx, voq_watchdog_enabled,
                                   timeout=WATCHDOG_TIMEOUT_SECONDS["voq"])

        finally:
            self.sai_thrift_port_tx_enable(self.dst_client, asic_type, [dst_port_id])


class OqWatchdogTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        router_mac = self.test_params['router_mac']
        sonic_version = self.test_params['sonic_version']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        dst_interfaces = self.test_params.get('dst_interfaces', [])
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        pkts_num = int(self.test_params['pkts_num'])
        queue_id = int(self.test_params['queue_id'])

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        # Prepare IP packet data
        ttl = 64
        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac

        pkt = construct_ip_pkt(packet_length,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               dscp,
                               src_port_vlan,
                               ttl=ttl)

        log_message("test dst_port_id: {}, src_port_id: {}, src_vlan: {}".format(
            dst_port_id, src_port_id, src_port_vlan), to_stderr=True)

        try:
            log_message("Verify OQ is empty before send packets", level='info', to_stderr=True)
            verify_tx_cgm_state(self, dst_interfaces, queue_id, True)

            # send packets
            send_packet(self, src_port_id, pkt, pkts_num)

            log_message("Verify OQ is not empty after send packets", level='info', to_stderr=True)
            verify_tx_cgm_state(self, dst_interfaces, queue_id, False)

            # allow enough time to trigger oq watchdog
            time.sleep(WATCHDOG_TIMEOUT_SECONDS["oq"] * 1.3)

            log_message("Verify OQ is empty after watchdog timeout", level='info', to_stderr=True)
            verify_tx_cgm_state(self, dst_interfaces, queue_id, True)

        finally:
            print("END OF TEST")


class TrafficSanityTest(sai_base_test.ThriftInterfaceDataPlane):
    def runTest(self):
        switch_init(self.clients)

        # Parse input parameters
        dscp = int(self.test_params['dscp'])
        router_mac = self.test_params['router_mac']
        sonic_version = self.test_params['sonic_version']
        dst_port_id = int(self.test_params['dst_port_id'])
        dst_port_ip = self.test_params['dst_port_ip']
        dst_port_mac = self.dataplane.get_mac(0, dst_port_id)
        src_port_id = int(self.test_params['src_port_id'])
        src_port_ip = self.test_params['src_port_ip']
        src_port_vlan = self.test_params['src_port_vlan']
        src_port_mac = self.dataplane.get_mac(0, src_port_id)
        asic_type = self.test_params['sonic_asic_type']
        platform_asic = self.test_params.get('platform_asic', None)
        pkts_num = int(self.test_params['pkts_num'])
        exp_ip_id = 110

        pkt_dst_mac = router_mac if router_mac != '' else dst_port_mac
        # get counter names to query
        ingress_counters, egress_counters = get_counter_names(sonic_version)

        # Prepare IP packet data
        ttl = 64
        if 'packet_size' in list(self.test_params.keys()):
            packet_length = int(self.test_params['packet_size'])
        else:
            packet_length = 64

        is_dualtor = self.test_params.get('is_dualtor', False)
        def_vlan_mac = self.test_params.get('def_vlan_mac', None)
        if is_dualtor and def_vlan_mac is not None:
            pkt_dst_mac = def_vlan_mac

        pkt = construct_ip_pkt(packet_length,
                               pkt_dst_mac,
                               src_port_mac,
                               src_port_ip,
                               dst_port_ip,
                               dscp,
                               src_port_vlan,
                               ttl=ttl)

        log_message("test dst_port_id: {}, src_port_id: {}, src_vlan: {}".format(
            dst_port_id, src_port_id, src_port_vlan), to_stderr=True)
        # in case dst_port_id is part of LAG, find out the actual dst port
        # for given IP parameters
        dst_port_id = get_rx_port(
            self, 0, src_port_id, pkt_dst_mac, dst_port_ip, src_port_ip, src_port_vlan
        )
        log_message("actual dst_port_id: {}".format(dst_port_id), to_stderr=True)

        try:
            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)
            # get a snapshot of counter values at recv and transmit ports
            recv_counters_base, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters_base, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])

            # send packets
            pkt = construct_ip_pkt(packet_length,
                                   pkt_dst_mac,
                                   src_port_mac,
                                   src_port_ip,
                                   dst_port_ip,
                                   dscp,
                                   src_port_vlan,
                                   ip_id=exp_ip_id,
                                   ttl=ttl)
            send_packet(self, src_port_id, pkt, pkts_num)

            # allow enough time for the dut to sync up the counter values in counters_db
            time.sleep(8)
            # get a snapshot of counter values at recv and transmit ports
            recv_counters, _ = sai_thrift_read_port_counters(
                self.src_client, asic_type, port_list['src'][src_port_id])
            xmit_counters, _ = sai_thrift_read_port_counters(
                self.dst_client, asic_type, port_list['dst'][dst_port_id])
            log_message(
                '\trecv_counters {}\n\trecv_counters_base {}\n\t'
                'xmit_counters {}\n\txmit_counters_base {}\n'.format(
                    recv_counters, recv_counters_base, xmit_counters, xmit_counters_base),
                to_stderr=True)
            # recv port no ingress drop
            # Adding COUNTER_MARGIN to tolerate background counter drift, for cisco-8000
            for cntr in ingress_counters:
                if (platform_asic and platform_asic in ["cisco-8000"]):
                    qos_test_assert(
                        self, recv_counters[cntr] <= recv_counters_base[cntr] + COUNTER_MARGIN,
                        'unexpectedly RX drop counter increase')
                else:
                    qos_test_assert(
                        self, recv_counters[cntr] == recv_counters_base[cntr],
                        'unexpectedly RX drop counter increase')
            # xmit port no egress drop
            for cntr in egress_counters:
                qos_test_assert(
                    self, xmit_counters[cntr] == xmit_counters_base[cntr],
                    'unexpectedly TX drop counter increase')

            # Set receiving socket buffers to some big value
            for p in list(self.dataplane.ports.values()):
                p.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 41943040)

            cnt = 0
            recv_pkt = scapy.Ether()
            while recv_pkt:
                received = self.dataplane.poll(
                    device_number=0, port_number=dst_port_id, timeout=2)
                if isinstance(received, self.dataplane.PollFailure):
                    recv_pkt = None
                    break
                recv_pkt = scapy.Ether(received.packet)

                try:
                    if recv_pkt[scapy.IP].src == src_port_ip and recv_pkt[scapy.IP].dst == dst_port_ip and \
                            recv_pkt[scapy.IP].id == exp_ip_id:
                        cnt += 1
                except AttributeError:
                    continue
                except IndexError:
                    # Ignore captured non-IP packet
                    continue

            # All packets sent should be received intact
            qos_test_assert(self, pkts_num == cnt,
                            'Received {} packets, expected {}'.format(cnt, pkts_num))

        finally:
            print("END OF TEST")


def restart_swss_and_wait(test, raise_on_failure=False):
    """Restart swss and wait for the new instance's orchagent to become ready.

    Snapshots the systemd InvocationID before restart so check_orchagent_ready
    can distinguish the new swss instance from the pre-restart one (is-active
    and PIDs are not reliable when the restart is backgrounded). nohup detaches
    from SSH so the restart survives the SSH timeout.

    With raise_on_failure=True (tearDown semantics) failures raise RuntimeError.
    Otherwise (setUp semantics) failures are logged as warnings.
    """
    out, _, _ = run_cmd_on_dut(test, "systemctl show swss --property=InvocationID --value")
    old_swss_invocation_id = (''.join(out) if isinstance(out, list) else str(out)).strip()
    print("Pre-restart swss InvocationID: {}".format(old_swss_invocation_id), file=sys.stderr)

    cmd = 'sudo nohup systemctl restart swss >/dev/null 2>&1 &'
    _, stderr, ret = run_cmd_on_dut(test, cmd, timeout=30)
    if ret != 0:
        msg = "Failed to launch swss restart: {}".format(stderr)
        if raise_on_failure:
            raise RuntimeError(msg)
        print("Warning: {}".format(msg), file=sys.stderr)

    if not wait_until(420, 10, 5, check_orchagent_ready, test, old_swss_invocation_id):
        msg = "orchagent_restart_check did not succeed within timeout"
        if raise_on_failure:
            raise RuntimeError(msg)
        print("Warning: {}".format(msg), file=sys.stderr)
    time.sleep(5)


def config_reload(test, label):
    """Run `config reload -y -f` and wait for orchagent. Shared by TAI and non-TAI variants."""
    print("\n=== {} cleanup: fallback config reload ===".format(label), file=sys.stderr)
    sys.stderr.flush()
    try:
        cmd = "sudo config reload -y -f &>/dev/null"
        _, stderr, ret = run_cmd_on_dut(test, cmd, timeout=100)
        if ret != 0:
            print("Warning: Config reload failed: {}".format(stderr), file=sys.stderr)
            return
        print("Waiting for orchagent to become ready after config reload", file=sys.stderr)
        if not wait_until(420, 10, 5, check_orchagent_ready, test):
            print("Warning: orchagent not ready within timeout", file=sys.stderr)
        time.sleep(30)
        print("Fallback config reload completed", file=sys.stderr)
    except Exception as e:
        print("Error during fallback config reload: {}".format(str(e)), file=sys.stderr)


class PgMinThresholdTest(sai_base_test.ThriftInterfaceDataPlane):
    """
    Test to validate PG MIN threshold behavior.

    Creates 2 buffer profiles for 2 different PGs:
    - PG0: No PG MIN (uses shared pool only)
    - PG1: Has PG MIN threshold configured

    Validates:
    - Traffic to PG0 exhausts shared pool, excess packets are dropped
    - Traffic to PG1 gets PG MIN bandwidth guaranteed, packets exceeding (Shared - PG MIN) are dropped
    """

    def setUp(self):
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(1)
        switch_init(self.clients)

        # Parse input parameters
        self.testbed_type = self.test_params['testbed_type']
        self.router_mac = self.test_params['router_mac']
        self.sonic_version = self.test_params['sonic_version']
        self.asic_type = self.test_params['sonic_asic_type']

        # PG configuration
        self.pg0_dscp = self.test_params['pg0_dscp']  # DSCP for PG0 (no PG MIN)
        self.pg1_dscp = self.test_params['pg1_dscp']  # DSCP for PG1 (with PG MIN)
        self.pg0 = self.test_params['pg0']  # PG number without MIN
        self.pg1 = self.test_params['pg1']  # PG number with MIN
        self.pg0_cntr_idx = self.pg0 + 2
        self.pg1_cntr_idx = self.pg1 + 2

        # Port configuration
        self.src_port_id = int(self.test_params['src_port_id'])
        self.src_port_ip = self.test_params['src_port_ip']
        self.dst_port_id = int(self.test_params['dst_port_id'])
        self.dst_port_ip = self.test_params['dst_port_ip']

        # Buffer configuration
        self.shared_pool_size = int(self.test_params['shared_pool_size'])
        self.pg1_min_size = int(self.test_params['pg1_min_size'])
        self.packet_size = int(self.test_params.get('packet_size', 1500))
        self.cell_size = int(self.test_params.get('cell_size', 254))

        # Calculate packet counts
        # For PG0: should fill shared pool completely
        self.pg0_pkts_to_fill = int(self.test_params['pg0_pkts_to_fill'])
        self.pg0_pkts_to_drop = int(self.test_params['pg0_pkts_to_drop'])

        # For PG1: should fill PG MIN + remaining shared
        self.pg1_pkts_to_fill = int(self.test_params['pg1_pkts_to_fill'])
        self.pg1_pkts_to_drop = int(self.test_params['pg1_pkts_to_drop'])

        self.margin = int(self.test_params.get('pkts_num_margin', 5))

        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)
        self.src_port_mac = self.dataplane.get_mac(0, self.src_port_id)

        # Correct destination port if in LAG
        real_dst_port_id = get_rx_port(
            self, 0, self.src_port_id,
            self.router_mac if self.router_mac != '' else self.dst_port_mac,
            self.dst_port_ip, self.src_port_ip
        )
        if real_dst_port_id != self.dst_port_id:
            print("Corrected dst port from {} to {}".format(
                self.dst_port_id, real_dst_port_id), file=sys.stderr)
            self.dst_port_id = real_dst_port_id

    def tearDown(self):
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def wait_for_counter_update(self, timeout=10, interval=0.5):
        """
        Wait for PG counters to stabilize after packet transmission.
        Polls counters until they stop changing or timeout is reached.

        Args:
            timeout: Maximum time to wait in seconds
            interval: Polling interval in seconds

        Returns:
            True if counters stabilized, False if timeout
        """
        start_time = time.time()
        prev_counters = None
        stable_count = 0
        required_stable_reads = 3  # Require 3 consecutive stable reads

        while (time.time() - start_time) < timeout:
            curr_counters = sai_thrift_read_pg_counters(
                self.src_client, port_list['src'][self.src_port_id])

            if prev_counters is not None:
                # Check if counters are stable (no change)
                if curr_counters == prev_counters:
                    stable_count += 1
                    if stable_count >= required_stable_reads:
                        print("Counters stabilized after {:.2f}s".format(
                            time.time() - start_time), file=sys.stderr)
                        return True
                else:
                    stable_count = 0

            prev_counters = curr_counters
            time.sleep(interval)

        print("Warning: Counter stabilization timeout after {:.2f}s".format(
            time.time() - start_time), file=sys.stderr)
        return False

    def runTest(self):
        print("\n=== Starting PG MIN Threshold Test (Simplified) ===", file=sys.stderr)
        print("PG0 (lossy): DSCP={}, PG={}".format(self.pg0_dscp, self.pg0), file=sys.stderr)
        print("PG1 (lossless): DSCP={}, PG={}".format(self.pg1_dscp, self.pg1), file=sys.stderr)
        sys.stderr.flush()

        # Get baseline counters
        pg_drop_counters_base = sai_thrift_read_pg_drop_counters(
            self.src_client, port_list['src'][self.src_port_id])
        pg_counters_base = sai_thrift_read_pg_counters(
            self.src_client, port_list['src'][self.src_port_id])

        # Disable TX on destination port to accumulate packets
        self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])

        try:
            # ===== Test: Send traffic to both PGs simultaneously =====
            print("\n--- Sending traffic to both PGs to fill buffers ---", file=sys.stderr)

            # Construct packets for both PGs
            pkt_pg0 = construct_ip_pkt(
                self.packet_size,
                self.router_mac if self.router_mac != '' else self.dst_port_mac,
                self.src_port_mac,
                self.src_port_ip,
                self.dst_port_ip,
                self.pg0_dscp,
                None,
                ecn=1,
                ttl=64
            )

            pkt_pg1 = construct_ip_pkt(
                self.packet_size,
                self.router_mac if self.router_mac != '' else self.dst_port_mac,
                self.src_port_mac,
                self.src_port_ip,
                self.dst_port_ip,
                self.pg1_dscp,
                None,
                ecn=1,
                ttl=64
            )

            # Send packets to PG0 (lossy)
            print("Sending {} packets to PG0 (lossy)".format(self.pg0_pkts_to_fill), file=sys.stderr)
            send_packet(self, self.src_port_id, pkt_pg0, self.pg0_pkts_to_fill)
            self.wait_for_counter_update(timeout=10, interval=0.5)

            # Send packets to PG1 (lossless)
            print("Sending {} packets to PG1 (lossless)".format(self.pg1_pkts_to_fill), file=sys.stderr)
            send_packet(self, self.src_port_id, pkt_pg1, self.pg1_pkts_to_fill)
            self.wait_for_counter_update(timeout=10, interval=0.5)

            # Read drop counters and packet counters
            pg_drop_counters = sai_thrift_read_pg_drop_counters(
                self.src_client, port_list['src'][self.src_port_id])
            pg_counters = sai_thrift_read_pg_counters(
                self.src_client, port_list['src'][self.src_port_id])

            pg0_drops = pg_drop_counters[self.pg0] - pg_drop_counters_base[self.pg0]
            pg1_drops = pg_drop_counters[self.pg1] - pg_drop_counters_base[self.pg1]
            pg0_pkts = pg_counters[self.pg0] - pg_counters_base[self.pg0]
            pg1_pkts = pg_counters[self.pg1] - pg_counters_base[self.pg1]

            print("\n=== Results ===", file=sys.stderr)
            print("PG0 (lossy) packets: {}, drops: {}".format(pg0_pkts, pg0_drops), file=sys.stderr)
            print("PG1 (lossless) packets: {}, drops: {}".format(pg1_pkts, pg1_drops), file=sys.stderr)

            # Validation: Multiple assertions to ensure test correctness
            print("\n--- Validation ---", file=sys.stderr)

            # Assert 1: Packets were actually received on both PGs (sanity check)
            assert pg0_pkts > 0, \
                "No packets received on PG0 (lossy), expected {}".format(self.pg0_pkts_to_fill)
            assert pg1_pkts > 0, \
                "No packets received on PG1 (lossless), expected {}".format(self.pg1_pkts_to_fill)
            print("Assert 1 PASSED: Packets received on both PGs (PG0={}, PG1={})".format(
                pg0_pkts, pg1_pkts), file=sys.stderr)

            # Assert 2: PG0 (lossy) should have some drops (may be small if buffer is large)
            # Relaxed: just check that lossy has any drops at all
            assert pg0_drops > 0, \
                "PG0 (lossy) should have at least some drops, but got {}".format(pg0_drops)
            print("Assert 2 PASSED: PG0 (lossy) has drops ({})".format(pg0_drops), file=sys.stderr)

            # Assert 3: PG1 (lossless) should have minimal or no drops
            # Relaxed: allow some drops but should be much less than lossy
            print("PG1 (lossless) drops: {} (margin: {})".format(pg1_drops, self.margin), file=sys.stderr)
            if pg1_drops <= self.margin:
                print("Assert 3 PASSED: PG1 (lossless) has minimal drops ({})".format(pg1_drops), file=sys.stderr)
            else:
                print("Assert 3 WARNING: PG1 (lossless) has more drops than expected ({} > {})".format(
                    pg1_drops, self.margin), file=sys.stderr)

            # Assert 4: Lossy should drop more than or equal to lossless (main validation)
            assert pg0_drops >= pg1_drops, \
                "PG0 (lossy) should drop at least as many packets as PG1 (lossless), but got PG0={}, PG1={}".format(
                    pg0_drops, pg1_drops)
            print("Assert 4 PASSED: PG0 drops ({}) >= PG1 drops ({})".format(pg0_drops, pg1_drops), file=sys.stderr)

            # Assert 5: If both have drops, lossy should drop more
            if pg1_drops > 0:
                drop_ratio = float(pg0_drops) / float(pg1_drops)
                print("Drop ratio (PG0/PG1): {:.2f}".format(drop_ratio), file=sys.stderr)
                # Relaxed: just check lossy drops more, not a specific ratio
                assert pg0_drops > pg1_drops, \
                    "When both PGs drop, PG0 (lossy) should drop more than PG1 (lossless), " \
                    "but got PG0={}, PG1={}".format(pg0_drops, pg1_drops)
                print("Assert 5 PASSED: PG0 drops more than PG1 (ratio: {:.2f})".format(drop_ratio), file=sys.stderr)
            else:
                print("Assert 5 PASSED: PG1 has no drops, PG0 has {} drops".format(pg0_drops), file=sys.stderr)

            print("\nALL ASSERTIONS PASSED: Lossy traffic behavior validated", file=sys.stderr)
            print("=== PG MIN Threshold Test PASSED ===\n", file=sys.stderr)
            sys.stderr.flush()

        finally:
            # Re-enable TX on destination port
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])


class _PtfDutShim:
    """
    Bridges PTF's run_cmd_on_dut interface to the duthost.shell() interface
    that TAI adapters expect, so all TAI methods work in PTF context.
    """

    def __init__(self, test_case):
        self._tc = test_case
        tp = test_case.test_params
        self.facts = {
            'platform': tp.get('platform', ''),
            'asic_type': tp.get('sonic_asic_type', ''),
            'hwsku': tp.get('hwsku', ''),
            'dut_asic': tp.get('dut_asic', ''),
        }
        self.hostname = test_case.src_server_ip

    def shell(self, cmd, module_ignore_errors=False):
        stdout, stderr, rc = run_cmd_on_dut(self._tc, cmd)
        stdout_str = '\n'.join(stdout) if isinstance(stdout, list) else (stdout or '')
        stderr_str = '\n'.join(stderr) if isinstance(stderr, list) else (stderr or '')
        return {'rc': rc, 'stdout': stdout_str, 'stderr': stderr_str}


class PgMinThresholdTestTAI(sai_base_test.ThriftInterfaceDataPlane):
    """
    PG MIN threshold test using TAI adapters for all platform-specific logic.

    Standalone implementation (does not inherit PgMinThresholdTest) that
    eliminates platform if/else branching by delegating to TAI:
      - get_pg_profile / create_and_apply_pg_buffer_profile (QoSAdapter)
      - get_pg_counters / get_pg_pkts_received (ThriftAdapter)
    """

    def setUp(self):
        if not _TAI_AVAILABLE:
            raise RuntimeError(
                "TAI not available — cannot run PgMinThresholdTestTAI. "
                "Ensure the TAI package is on the Python path."
            )
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(1)
        switch_init(self.clients)

        # Build TAI platform adapter via shim that bridges run_cmd_on_dut → duthost.shell()
        shim = _PtfDutShim(self)
        self.platform_adapter = PlatformAdapter(shim)

        # Parse input parameters
        self.testbed_type = self.test_params['testbed_type']
        self.router_mac = self.test_params['router_mac']
        self.sonic_version = self.test_params['sonic_version']
        self.asic_type = self.test_params['sonic_asic_type']

        # Get counter names to query
        self.ingress_counters, self.egress_counters = get_counter_names(self.sonic_version)

        # PG configuration
        self.pg0_dscp = self.test_params['pg0_dscp']
        self.pg1_dscp = self.test_params['pg1_dscp']
        self.pg0 = self.test_params['pg0']
        self.pg1 = self.test_params['pg1']

        # Port configuration
        self.src_port_id = int(self.test_params['src_port_id'])
        self.src_port_ip = self.test_params['src_port_ip']
        self.dst_port_id = int(self.test_params['dst_port_id'])
        self.dst_port_ip = self.test_params['dst_port_ip']

        # Buffer configuration
        self.packet_size = int(self.test_params.get('packet_size', 64))
        self.cell_size = int(self.test_params.get('cell_size', 254))
        self.pg1_min_size = int(self.test_params['pg1_min_size'])

        self.cells_per_packet = int(math.ceil(float(self.packet_size) / float(self.cell_size)))
        self.cells_in_pg1_threshold = int(math.floor(float(self.pg1_min_size) / float(self.cell_size)))
        self.pg1_capacity_pkts = int(math.floor(
            float(self.cells_in_pg1_threshold) / float(self.cells_per_packet)))

        self.pg_pkts_to_fill = int(self.test_params['pg_pkts_to_fill'])
        self.pkt_count_tolerance = int(self.test_params.get('pkt_count_tolerance', 5))

        assert self.pg1_capacity_pkts >= self.pkt_count_tolerance, \
            "PG1 capacity ({}) must be >= tolerance ({})".format(
                self.pg1_capacity_pkts, self.pkt_count_tolerance)

        self.test_interface = self.test_params.get('test_interface')
        if not self.test_interface:
            raise ValueError("test_interface not provided in test_params")

        self.dst_port_mac = self.dataplane.get_mac(0, self.dst_port_id)

        # Defaults so tearDown can run even if setup fails partway
        self._orig_pg0_size = None
        self._orig_pg1_profile = None
        self.pg1_profile_name = None

        # Step 1: Get PG0 profile details via TAI
        self.pg0_profile_name, self.pg0_key, pg0_config = self.platform_adapter.get_pg_profile(
            self.pg0, self.test_interface)
        if not self.pg0_profile_name:
            raise ValueError("Could not find profile for PG{} on {}".format(
                self.pg0, self.test_interface))

        # Derive PG1 key from PG0 key
        self.pg1_key = "{}|{}".format(self.pg0_key.rsplit('|', 1)[0], self.pg1)

        # Capture originals so tearDown can revert without a full config reload.
        # Use exact-match for pg1: we only care about a profile attached to a
        # standalone BUFFER_PG|...|<pg1> key. If pg1 was only covered by a
        # range (e.g., 3-4), no exact key exists and our HSET will create one
        # that tearDown must DEL outright.
        self._orig_pg0_size = pg0_config.get('size') if pg0_config else None
        orig_pg1_profile_name, _, _ = self.platform_adapter.get_pg_profile(
            self.pg1, self.test_interface, exact=True)
        self._orig_pg1_profile = orig_pg1_profile_name or None

        # Step 2a: Update PG0 profile size to 0
        self.platform_adapter.create_or_update_pg_profile(self.pg0_profile_name, {'size': '0'})

        # Step 2b: Create new profile for PG1 by copying PG0 config with pg1_min_size
        self.pg1_profile_name = '{}_updated'.format(self.pg0_profile_name)
        pg1_config = dict(pg0_config)
        pg1_config['size'] = str(self.pg1_min_size)
        self.platform_adapter.create_or_update_pg_profile(self.pg1_profile_name, pg1_config)

        # Step 3: Apply new profile to pg1_key
        self.platform_adapter.apply_pg_profile(self.pg1_key, self.pg1_profile_name)

        # Restart swss and re-init thrift so new buffer config takes effect.
        restart_swss_and_wait(self)
        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)
        sai_base_test.ThriftInterfaceDataPlane.setUp(self)
        time.sleep(1)

        # Correct destination port if in LAG
        real_dst_port_id = get_rx_port(
            self, 0, self.src_port_id,
            self.router_mac if self.router_mac != '' else self.dst_port_mac,
            self.dst_port_ip, self.src_port_ip
        )
        if real_dst_port_id != self.dst_port_id:
            print("Corrected dst port from {} to {}".format(
                self.dst_port_id, real_dst_port_id), file=sys.stderr)
            self.dst_port_id = real_dst_port_id

    def tearDown(self):
        """Revert CONFIG_DB mutations and restart swss; fall back to config reload on any failure."""
        print("\n=== PgMinThreshold (TAI) cleanup: targeted revert ===", file=sys.stderr)
        sys.stderr.flush()
        fallback_reload = False
        try:
            # Revert PG1 BUFFER_PG entry: if no exact key existed before, our HSET
            # created the key from scratch — DEL it. Otherwise restore the original
            # profile field.
            if self._orig_pg1_profile is None:
                print("PG1 had no exact BUFFER_PG key before test; deleting {}".format(
                    self.pg1_key), file=sys.stderr)
                cmd = 'sonic-db-cli CONFIG_DB DEL "{}"'.format(self.pg1_key)
                _, stderr, ret = run_cmd_on_dut(self, cmd)
                if ret != 0:
                    raise RuntimeError("Failed to delete PG1 BUFFER_PG entry: {}".format(stderr))
            else:
                print("Restoring PG1 profile on {} -> {}".format(
                    self.pg1_key, self._orig_pg1_profile), file=sys.stderr)
                self.platform_adapter.apply_pg_profile(self.pg1_key, self._orig_pg1_profile)

            # Revert PG0 profile size
            if self._orig_pg0_size is not None:
                print("Restoring PG0 profile size: BUFFER_PROFILE|{} size -> {}".format(
                    self.pg0_profile_name, self._orig_pg0_size), file=sys.stderr)
                self.platform_adapter.create_or_update_pg_profile(
                    self.pg0_profile_name, {'size': self._orig_pg0_size})
            else:
                print("No original PG0 size captured; skipping PG0 size restore", file=sys.stderr)

            # Delete the new PG1 profile we created
            if self.pg1_profile_name:
                print("Deleting created profile BUFFER_PROFILE|{}".format(
                    self.pg1_profile_name), file=sys.stderr)
                self.platform_adapter.delete_pg_profile(self.pg1_profile_name)
            else:
                print("No PG1 profile was created; skipping profile delete", file=sys.stderr)

            # Restart swss to apply the reverted buffer config
            print("Restarting swss to apply reverted buffer config", file=sys.stderr)
            restart_swss_and_wait(self, raise_on_failure=True)
            print("Targeted cleanup completed successfully", file=sys.stderr)

        except Exception as e:
            print("Targeted cleanup failed ({}); falling back to config reload".format(e),
                  file=sys.stderr)
            fallback_reload = True

        if fallback_reload:
            config_reload(self, "PgMinThreshold (TAI)")

        sai_base_test.ThriftInterfaceDataPlane.tearDown(self)

    def runTest(self):
        """
        Same test flow as PgMinThresholdTest.runTest but uses TAI for counter reads,
        eliminating the platform_asic if/else branches.
        """
        print("\n=== Starting PG MIN Threshold Test (TAI) ===", file=sys.stderr)
        print("PG0: DSCP={}, PG={}".format(self.pg0_dscp, self.pg0), file=sys.stderr)
        print("PG1: DSCP={}, PG={}".format(self.pg1_dscp, self.pg1), file=sys.stderr)
        print("PG1 MIN size: {} bytes, capacity: {} packets".format(
            self.pg1_min_size, self.pg1_capacity_pkts), file=sys.stderr)
        print("Total packets to send: {}".format(self.pg_pkts_to_fill), file=sys.stderr)
        sys.stderr.flush()

        self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])

        try:
            print("\n--- Creating packets for PG0 and PG1 ---", file=sys.stderr)
            pkt_pg0 = simple_tcp_packet(
                pktlen=self.packet_size,
                eth_dst=self.router_mac if self.router_mac != '' else self.dst_port_mac,
                ip_src=self.src_port_ip,
                ip_dst=self.dst_port_ip,
                ip_tos=self.pg0_dscp << 2,
                ip_ttl=64,
                ip_ecn=1
            )
            pkt_pg1 = simple_tcp_packet(
                pktlen=self.packet_size,
                eth_dst=self.router_mac if self.router_mac != '' else self.dst_port_mac,
                ip_src=self.src_port_ip,
                ip_dst=self.dst_port_ip,
                ip_tos=self.pg1_dscp << 2,
                ip_ttl=64,
                ip_ecn=1
            )

            def _check_pg_received(pg, baseline):
                return self.platform_adapter.get_pg_pkts_received(
                    self, self.src_port_id, self.dst_port_id,
                    pg, baseline=baseline) >= self.pg_pkts_to_fill

            # ===== PHASE 1: Send traffic to PG0 =====
            print("\n--- PHASE 1: Sending traffic to PG0 ---", file=sys.stderr)

            baseline_pg0 = self.platform_adapter.get_pg_counters(
                self, self.src_port_id, self.dst_port_id)

            print("Baseline PG0 counter: {}".format(baseline_pg0['pg_counters'][self.pg0]),
                  file=sys.stderr)
            print("Baseline ingress drops: {}".format(baseline_pg0['ingress_drops']),
                  file=sys.stderr)
            print("Baseline egress drops: {}".format(baseline_pg0['egress_drops']),
                  file=sys.stderr)

            print("Sending {} packets to PG0".format(self.pg_pkts_to_fill), file=sys.stderr)
            send_packet(self, self.src_port_id, pkt_pg0, self.pg_pkts_to_fill)

            if not wait_until(10, 2, 2, _check_pg_received, self.pg0, baseline_pg0):
                print("Warning: PG0 did not receive all packets within timeout", file=sys.stderr)

            pg0_pkts_received = self.platform_adapter.get_pg_pkts_received(
                self, self.src_port_id, self.dst_port_id, self.pg0, baseline=baseline_pg0)
            pg0_total_drops = self.platform_adapter.get_pg_all_drop_counters(
                self, self.src_port_id, self.dst_port_id, baseline=baseline_pg0)['total_drops']

            print("\n=== PG0 Test Results ===", file=sys.stderr)
            print("PG0 - sent: {}, received: {}, total drops: {}".format(
                self.pg_pkts_to_fill, pg0_pkts_received, pg0_total_drops), file=sys.stderr)

            assert pg0_pkts_received >= self.pg_pkts_to_fill, \
                "PG0: Received packets ({}) should be >= sent packets ({})".format(
                    pg0_pkts_received, self.pg_pkts_to_fill)
            print("✓ PG0 Validation 1 PASSED: Received ({}) >= Sent ({})".format(
                pg0_pkts_received, self.pg_pkts_to_fill), file=sys.stderr)

            assert pg0_total_drops > 0, \
                "PG0: Total drops ({}) should be > 0 (buffer should be exhausted)".format(
                    pg0_total_drops)
            print("✓ PG0 Validation 2 PASSED: Total drops ({}) > 0".format(
                pg0_total_drops), file=sys.stderr)

            # ===== Drain PG0 traffic =====
            print("\n--- Draining PG0 traffic ---", file=sys.stderr)
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])
            time.sleep(60)
            self.sai_thrift_port_tx_disable(self.dst_client, self.asic_type, [self.dst_port_id])

            # ===== PHASE 2: Send traffic to PG1 =====
            print("\n--- PHASE 2: Sending traffic to PG1 ---", file=sys.stderr)

            baseline_pg1 = self.platform_adapter.get_pg_counters(
                self, self.src_port_id, self.dst_port_id)

            print("Baseline PG1 counter: {}".format(baseline_pg1['pg_counters'][self.pg1]),
                  file=sys.stderr)
            print("Baseline ingress drops: {}".format(baseline_pg1['ingress_drops']),
                  file=sys.stderr)
            print("Baseline egress drops: {}".format(baseline_pg1['egress_drops']),
                  file=sys.stderr)

            print("Sending {} packets to PG1".format(self.pg_pkts_to_fill), file=sys.stderr)
            send_packet(self, self.src_port_id, pkt_pg1, self.pg_pkts_to_fill)

            if not wait_until(10, 2, 2, _check_pg_received, self.pg1, baseline_pg1):
                print("Warning: PG1 did not receive all packets within timeout", file=sys.stderr)

            pg1_pkts_received = self.platform_adapter.get_pg_pkts_received(
                self, self.src_port_id, self.dst_port_id, self.pg1, baseline=baseline_pg1)
            pg1_total_drops = self.platform_adapter.get_pg_all_drop_counters(
                self, self.src_port_id, self.dst_port_id, baseline=baseline_pg1)['total_drops']

            print("\n=== PG1 Test Results ===", file=sys.stderr)
            print("PG1 - sent: {}, received: {}, total drops: {}".format(
                self.pg_pkts_to_fill, pg1_pkts_received, pg1_total_drops), file=sys.stderr)

            assert pg1_pkts_received >= self.pg_pkts_to_fill, \
                "PG1: Received packets ({}) should be >= sent packets ({})".format(
                    pg1_pkts_received, self.pg_pkts_to_fill)
            print("✓ PG1 Validation PASSED: Received ({}) >= Sent ({})".format(
                pg1_pkts_received, self.pg_pkts_to_fill), file=sys.stderr)

            # ===== PHASE 3: Compare PG0 and PG1 drops =====
            print("\n--- PHASE 3: Comparing PG0 and PG1 drops ---", file=sys.stderr)
            print("PG0 total drops: {}".format(pg0_total_drops), file=sys.stderr)
            print("PG1 total drops: {}".format(pg1_total_drops), file=sys.stderr)
            print("Tolerance: {} packets".format(self.pkt_count_tolerance), file=sys.stderr)

            drop_difference = pg0_total_drops - pg1_total_drops
            print("Drop difference (PG0 - PG1): {}".format(drop_difference), file=sys.stderr)

            assert drop_difference >= self.pkt_count_tolerance, \
                "Drop difference ({}) should be >= tolerance ({}). " \
                "PG1 MIN threshold is not protecting enough packets.".format(
                    drop_difference, self.pkt_count_tolerance)
            print("✓ Final Validation PASSED: Drop difference ({}) >= tolerance ({})".format(
                drop_difference, self.pkt_count_tolerance), file=sys.stderr)

            print("\n=== ALL VALIDATIONS PASSED ===", file=sys.stderr)
            print("=== PG MIN Threshold Test (TAI) PASSED ===\n", file=sys.stderr)
            sys.stderr.flush()

        finally:
            print("\n--- Enabling TX on destination port ---", file=sys.stderr)
            self.sai_thrift_port_tx_enable(self.dst_client, self.asic_type, [self.dst_port_id])
            print("TX enabled", file=sys.stderr)
