import math
import pytest
import random
import logging
from itertools import zip_longest
from tabulate import tabulate
from tests.common.helpers.assertions import pytest_assert, pytest_require    # noqa: F401
from tests.common.fixtures.conn_graph_facts import conn_graph_facts, fanout_graph_facts, \
    fanout_graph_facts_multidut     # noqa: F401
from tests.common.snappi_tests.snappi_fixtures import snappi_api_serv_ip, snappi_api_serv_port, \
    get_snappi_ports_single_dut, snappi_testbed_config, \
    get_snappi_ports_multi_dut, is_snappi_multidut, \
    snappi_api, snappi_dut_base_config, get_snappi_ports, get_snappi_ports_for_rdma, cleanup_config,  \
    tgen_port_info, snappi_port_selection   # noqa: F401
from tests.common.snappi_tests.qos_fixtures import prio_dscp_map, \
    lossless_prio_list   # noqa: F401
from tests.snappi_tests.files.helper import skip_ecn_tests
from tests.common.snappi_tests.read_pcap import is_ecn_marked
from tests.snappi_tests.ecn.files.helper import run_ecn_test, \
    clear_snappi_port_wred_counters, log_snappi_port_wred_counters
from tests.common.snappi_tests.common_helpers import packet_capture
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.broadcom_data import is_broadcom_dnx_device

logger = logging.getLogger(__name__)
pytestmark = [pytest.mark.topology('multidut-tgen', 'tgen')]


# Data flow per platform. The histogram places each packet at queue depth = packets left x frame size,
# so the frame must match what the packet really occupies in the queue. On Broadcom DNX a 3950 B frame
# fills about one 4096 B DRAM cell; a 1024 B frame takes more buffer than its size and the histogram
# then over-reports marking near kmax. A platform whose buffer cells do not divide the default frame
# evenly (e.g. 1024 B = 5 x 208 B cells on TH2) can get an entry here with a cell-aligned frame.
# pkt_count fills the queue past kmax (ceil(kmax / frame_size))
# with room for the egress-buffered packets skipped from the deep end and ~20 packets above kmax.
RED_FLOW_BY_PLATFORM = {
    'default': {'frame_size': 1024, 'pkt_count': 910},
    'dnx':     {'frame_size': 3950, 'pkt_count': 260},
}


def _describe_packets(points):
    """Summarize (pkt index, queue depth) points, e.g. '3 packet(s) (queue depth 4096..6144, pkt idx 7..9)'."""
    qlens = [qlen for _, qlen in points]
    return "%d packet(s) (queue depth %d..%d, pkt idx %d..%d)" % (
        len(points), min(qlens), max(qlens), points[0][0], points[-1][0])


@pytest.fixture(autouse=True, scope='module')
def number_of_tx_rx_ports():
    yield (1, 1)


def test_red_accuracy(request,
                      snappi_api,                       # noqa: F811
                      conn_graph_facts,                 # noqa: F811
                      fanout_graph_facts_multidut,               # noqa: F811
                      duthosts,
                      lossless_prio_list,     # noqa: F811
                      tgen_port_info,                            # noqa: F811
                      enable_wred_ecn_counterpoll,               # noqa: F811
                      tbinfo,      # noqa: F811
                      prio_dscp_map):                    # noqa: F811
    """
    Measure RED/ECN marking accuracy of the device under test (DUT).
    Dump queue length vs. ECN marking probability results into a file.

    Args:
        request (pytest fixture): pytest request object
        snappi_api (pytest fixture): SNAPPI session
        conn_graph_facts (pytest fixture): connection graph
        fanout_graph_facts_multidut (pytest fixture): fanout graph
        duthosts (pytest fixture): list of DUTs
        lossless_prio_list (pytest fixture): list of all the lossless priorities
        tgen_port_info (pytest fixture): testbed config, port config list, and snappi ports
        tbinfo (pytest fixture): fixture provides information about testbed
        prio_dscp_map (pytest fixture): priority vs. DSCP map (key = priority).
    Returns:
        N/A
    """
    skip_ecn_tests(duthosts[0])
    testbed_config, port_config_list, snappi_ports = tgen_port_info
    lossless_prio = random.sample(lossless_prio_list, 1)
    lossless_prio = int(lossless_prio[0])

    snappi_extra_params = SnappiTestParams()
    snappi_extra_params.multi_dut_params.multi_dut_ports = snappi_ports

    snappi_extra_params.packet_capture_type = packet_capture.IP_CAPTURE
    snappi_extra_params.is_snappi_ingress_port_cap = True
    kmin, kmax, pmax = 500000, 900000, 5
    snappi_extra_params.ecn_params = {'kmin': kmin, 'kmax': kmax, 'pmax': pmax}
    egress_duthost = snappi_ports[0]['duthost']  # run_ecn_test sends to snappi_ports[0]; marking happens there
    flow = RED_FLOW_BY_PLATFORM['dnx' if is_broadcom_dnx_device(egress_duthost) else 'default']
    frame_size, data_flow_pkt_count = flow['frame_size'], flow['pkt_count']
    num_iterations = 1

    logger.info("Running ECN red accuracy test with ECN params: {}".format(snappi_extra_params.ecn_params))
    logger.info("Running ECN red accuracy test for {} iterations".format(num_iterations))

    snappi_extra_params.traffic_flow_config.data_flow_config = {
            "flow_pkt_size": frame_size,
            "flow_pkt_count": data_flow_pkt_count
        }

    clear_snappi_port_wred_counters(snappi_ports)
    ip_pkts_list = run_ecn_test(api=snappi_api,
                                testbed_config=testbed_config,
                                port_config_list=port_config_list,
                                conn_data=conn_graph_facts,
                                fanout_data=fanout_graph_facts_multidut,
                                dut_port=snappi_ports[0]['peer_port'],
                                lossless_prio=lossless_prio,
                                prio_dscp_map=prio_dscp_map,
                                iters=num_iterations,
                                snappi_extra_params=snappi_extra_params)
    log_snappi_port_wred_counters(snappi_ports, lossless_prio)
    # Check if we capture packets of all the rounds
    pytest_assert(len(ip_pkts_list) == num_iterations,
                  'Only capture {}/{} rounds of packets'.format(len(ip_pkts_list), num_iterations))

    # Skip the first egress_offset packets: buffered in the egress port before the VOQ filled, so their
    # marking reflects the VOQ depth when they left it, not the depth on this histogram's axis.
    egress_offset = snappi_extra_params.egress_offset
    if egress_offset:
        logger.info("Dropping first %d egress-buffered packets from the ECN histogram",
                    egress_offset)
    logger.info("Building queue length vs. ECN marking count histogram")

    pkt_mark_cnt = {j: 0 for j in range(egress_offset, data_flow_pkt_count)}

    for i, ip_pkts in enumerate(ip_pkts_list):
        # Check if we capture all the packets in each round
        pytest_assert(len(ip_pkts) == data_flow_pkt_count,
                      'Only capture {}/{} packets in round {}'.format(len(ip_pkts), data_flow_pkt_count, i))
        for j in range(egress_offset, data_flow_pkt_count):
            if is_ecn_marked(ip_pkts[j]):
                pkt_mark_cnt[j] += 1

    # Marking is decided at dequeue (from the ingress VOQ on DNX), so judge each packet by the queue
    # depth on departure, including itself. Marks below kmin on this axis are flagged.
    cells = []
    below_min_marks = []
    above_max_misses = []
    for j, mark_cnt in sorted(pkt_mark_cnt.items()):
        qlen = (data_flow_pkt_count - j) * frame_size
        cells.append([qlen, mark_cnt / num_iterations])
        if mark_cnt and qlen < kmin:
            below_min_marks.append((j, qlen))
        if mark_cnt < num_iterations and qlen > kmax:
            above_max_misses.append((j, qlen))
    cells.reverse()  # built deepest-first; dump shallowest-first

    below_min_msg = None
    if below_min_marks:
        below_min_msg = "{} were ECN-marked below kmin={} at the platform's marking point".format(
            _describe_packets(below_min_marks), kmin)
        logger.error("ANOMALY: %s", below_min_msg)
    else:
        logger.info("No packet was marked below kmin=%d at the platform's marking point", kmin)

    if above_max_misses:
        logger.warning("ANOMALY: %s were NOT ECN-marked in every iteration above kmax=%d at the "
                       "platform's marking point", _describe_packets(above_max_misses), kmax)
    else:
        logger.info("All packets above kmax=%d were marked at the platform's marking point", kmax)

    # Pack into NUM_COLS columns side-by-side to reduce vertical scrolling.
    logger.info("------- Dumping queue length vs. ECN marking probability data ------")
    NUM_COLS = 6
    if not cells:
        logger.warning("No packets left to plot after dropping %d egress-buffered "
                       "packets of %d; skipping ECN marking histogram dump", egress_offset, data_flow_pkt_count)
    else:
        rows_per_col = math.ceil(len(cells) / NUM_COLS)
        columns = [cells[i:i + rows_per_col] for i in range(0, len(cells), rows_per_col)]
        output_table = [
            [v for cell in row for v in (cell or ('', ''))]
            for row in zip_longest(*columns)
        ]
        headers = ['Queue', 'Probability'] * NUM_COLS
        logger.info("\n%s", tabulate(output_table, headers=headers, tablefmt='psql'))

    cleanup_config(duthosts, snappi_ports)

    # No packet should be ECN-marked below kmin. Known Broadcom DNX SDK issue: an ECN mark applied at
    # the OCB->DRAM transition persists through dequeue after the queue drains below kmin. The SDK fix
    # is opt-in through an SAI attribute. Remove this xfail when the test enables that attribute.
    if below_min_marks and is_broadcom_dnx_device(egress_duthost):
        pytest.xfail("Known DNX ECN marking issue: {}".format(below_min_msg))
    pytest_assert(not below_min_marks,
                  "ECN marking observed below kmin: {}".format(below_min_msg))
