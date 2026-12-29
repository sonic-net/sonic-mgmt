import pytest
import random
import logging

from tests.common.helpers.assertions import pytest_assert, pytest_require    # noqa: F401
from tests.common.fixtures.conn_graph_facts import conn_graph_facts, fanout_graph_facts, \
    fanout_graph_facts_multidut     # noqa: F401
from tests.common.snappi_tests.snappi_fixtures import snappi_api_serv_ip, snappi_api_serv_port, \
    get_snappi_ports_single_dut, snappi_testbed_config, \
    get_snappi_ports_multi_dut, is_snappi_multidut, \
    snappi_api, snappi_dut_base_config, get_snappi_ports, get_snappi_ports_for_rdma, cleanup_config, \
    tgen_port_info, snappi_port_selection   # noqa: F401
from tests.common.snappi_tests.qos_fixtures import prio_dscp_map, lossless_prio_list      # noqa: F401

from tests.snappi_tests.ecn.files.helper import run_ecn_test, \
    clear_snappi_port_wred_counters, log_snappi_port_wred_counters
from tests.common.snappi_tests.read_pcap import is_ecn_marked
from tests.snappi_tests.files.helper import skip_ecn_tests
from tests.common.snappi_tests.common_helpers import packet_capture
from tests.common.snappi_tests.snappi_test_params import SnappiTestParams
from tests.common.broadcom_data import is_broadcom_dnx_device
from tests.common.snappi_tests.snappi_helpers import fetch_snappi_flow_metrics
logger = logging.getLogger(__name__)
pytestmark = [pytest.mark.topology('multidut-tgen', 'tgen')]


# Per-ASIC ECN dequeue test parameters.
# Broadcom devices have a different queue kmin and require more packets to be
# sent to see the marked packets at the end of the flow.
ECN_PARAMS_BY_ASIC = {
    'default':  {'ecn_params': {'kmin': 50000, 'kmax': 51000, 'pmax': 100}, 'pkt_count': 101},
    'broadcom': {'ecn_params': {'kmin': 40000, 'kmax': 168000, 'pmax': 100}, 'pkt_count': 301},
}


@pytest.fixture(autouse=True, scope='module')
def number_of_tx_rx_ports():
    yield (1, 1)


def test_dequeue_ecn(request,
                     snappi_api,                    # noqa: F811
                     conn_graph_facts,              # noqa: F811
                     fanout_graph_facts_multidut,            # noqa: F811
                     duthosts,
                     lossless_prio_list,   # noqa: F811
                     tgen_port_info,        # noqa: F811
                     enable_wred_ecn_counterpoll,   # noqa: F811
                     tbinfo,      # noqa: F811
                     prio_dscp_map):                # noqa: F811
    """
    Test if the device under test (DUT) performs ECN marking at the egress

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
    def _get_ecn_test_params(duthost):
        asic_type = duthost.facts['asic_type']
        return ECN_PARAMS_BY_ASIC.get(asic_type, ECN_PARAMS_BY_ASIC['default'])

    skip_ecn_tests(duthosts[0])
    testbed_config, port_config_list, snappi_ports = tgen_port_info

    lossless_prio = random.sample(lossless_prio_list, 1)
    lossless_prio = int(lossless_prio[0])
    snappi_extra_params = SnappiTestParams()

    snappi_extra_params.multi_dut_params.multi_dut_ports = snappi_ports
    snappi_extra_params.packet_capture_type = packet_capture.IP_CAPTURE
    snappi_extra_params.is_snappi_ingress_port_cap = True

    data_flow_pkt_size = 1024
    ecn_test_params = _get_ecn_test_params(snappi_ports[0]['duthost'])  # egress DUT, where marking happens
    snappi_extra_params.ecn_params = ecn_test_params['ecn_params']
    data_flow_pkt_count = ecn_test_params['pkt_count']

    num_iterations = 1
    logger.info("Running ECN dequeue test with params: {}".format(snappi_extra_params.ecn_params))

    snappi_extra_params.traffic_flow_config.data_flow_config = {
            "flow_pkt_size": data_flow_pkt_size,
            "flow_pkt_count": data_flow_pkt_count
        }

    clear_snappi_port_wred_counters(snappi_ports)
    ip_pkts = run_ecn_test(api=snappi_api,
                           testbed_config=testbed_config,
                           port_config_list=port_config_list,
                           conn_data=conn_graph_facts,
                           fanout_data=fanout_graph_facts_multidut,
                           dut_port=snappi_ports[0]['peer_port'],
                           lossless_prio=lossless_prio,
                           prio_dscp_map=prio_dscp_map,
                           iters=num_iterations,
                           snappi_extra_params=snappi_extra_params)[0]
    log_snappi_port_wred_counters(snappi_ports, lossless_prio)

    flow_names = [flow.name for flow in testbed_config.flows]
    try:
        flow_metrics = fetch_snappi_flow_metrics(snappi_api, flow_names)
    except Exception:
        logger.exception("Unable to retrieve ECN dequeue flow metrics")
        flow_metrics = []
    for metric in flow_metrics:
        logger.info(f"ECN dequeue flow {metric.name}: "
                    f"TX packets={metric.frames_tx}, RX packets={metric.frames_rx}")
    logger.info(f"ECN dequeue capture: captured IP packets={len(ip_pkts)}, "
                f"expected packets={data_flow_pkt_count}")

    logger.info("Running verification for ECN dequeue test")
    # Check if all the packets are captured
    pytest_assert(len(ip_pkts) == data_flow_pkt_count,
                  'Only capture {}/{} IP packets'.format(len(ip_pkts), data_flow_pkt_count))

    # On VOQ (Broadcom DNX) switches, when PFC is sent to the egress port, a few
    # packets build up in the egress block before congestion builds in the ingress
    # VOQ. ECN marking is done on dequeue from the ingress VOQ, based on the VOQ's
    # congestion level at that moment, so the marking of packets already in the
    # egress block reflects the VOQ depth when they left it, not their place in the
    # drain once PFC is removed; they are not judged. run_ecn_test derives the count from the
    # capture timeline (snappi_extra_params.egress_offset); it stays 0 on other
    # platforms, keeping the original first-packet check.
    egress_offset = snappi_extra_params.egress_offset
    if egress_offset:
        logger.info("Skipping first %d egress-buffered packets", egress_offset)
        pytest_assert(egress_offset < data_flow_pkt_count,
                      'Egress-buffered count {} covers the whole burst'.format(egress_offset))

    # Check if the first marking candidate is ECN marked
    pytest_assert(is_ecn_marked(ip_pkts[egress_offset]),
                  "The first packet after the egress-buffered ones (index {}) should be marked".format(egress_offset))

    # Check if the last packet is not ECN marked. Known Broadcom DNX SDK issue: an ECN mark applied at
    # the OCB->DRAM transition persists through dequeue. The SDK fix is opt-in through an SAI
    # attribute. Remove this xfail when the test enables that attribute.
    last_marked = is_ecn_marked(ip_pkts[-1])
    if last_marked and is_broadcom_dnx_device(snappi_ports[0]['duthost']):
        cleanup_config(duthosts, snappi_ports)
        pytest.xfail("Known DNX ECN marking issue: the last packet is ECN-marked")
    pytest_assert(not last_marked, "The last packet should not be marked")
    cleanup_config(duthosts, snappi_ports)
