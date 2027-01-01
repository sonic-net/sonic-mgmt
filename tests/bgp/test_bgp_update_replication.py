import json
import time
import math
import datetime
from typing import Any
import pytest
import logging
import textfsm
from tabulate import tabulate

from tests.common.helpers.bgp import BGPNeighbor
from tests.common.helpers.constants import DEFAULT_NAMESPACE
from tests.bgp.bgp_helpers import is_neighbor_sessions_established
from tests.common.dualtor.mux_simulator_control import \
    toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m  # noqa: F401

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until, is_ipv6_only_topology

logger = logging.getLogger(__name__)

# Fixture params
PEER_COUNT = 16
WAIT_TIMEOUT = 120
STATS_COLLECT_TIMEOUT = 30
STATS_COLLECT_INTERVAL = 5

pytestmark = [
    pytest.mark.topology('t0', 't1', 't2', 'lrh', 'urh', 'lt2', 'ft2', 'lma', 'uma'),
    pytest.mark.disable_loganalyzer
]


'''
    Helper functions
'''


def generate_routes(num_routes, nexthop, is_ipv6=False):
    '''
    Generator which yields specified amount of dummy routes, in a dict that the route injector
    can use to announce and withdraw these routes.
    '''
    if is_ipv6:
        SUBNET_TMPL = "2001:db8:{first_iter:x}:{second_iter:x}::/64"
    else:
        SUBNET_TMPL = "10.{first_iter}.{second_iter}.0/24"
    loop_iterations = math.floor(num_routes ** 0.5)

    for first_iter in range(1, loop_iterations + 1):
        for second_iter in range(1, loop_iterations + 1):
            yield {
                "prefix": SUBNET_TMPL.format(first_iter=first_iter, second_iter=second_iter),
                "nexthop": nexthop
            }


def _read_parsed_stats(dut, cmd, template_path):
    '''
    Run a stats command on the DUT and TextFSM-parse its output, retrying while the DUT
    returns empty/unparseable output. Under the heavy route churn this test drives, the DUT
    management plane can momentarily return empty output for "show ip bgp summary", which
    would otherwise crash the caller with an IndexError when indexing the empty parse.
    '''
    parsed = []

    def _parsed_ready():
        nonlocal parsed
        output = dut.shell(cmd, module_ignore_errors=True)['stdout']
        with open(template_path) as template:
            parsed = textfsm.TextFSM(template).ParseTextToDicts(output)
        if not parsed:
            logger.warning("Empty parse for '%s', retrying; output=%r", cmd, output)
        return bool(parsed)

    pytest_assert(
        wait_until(STATS_COLLECT_TIMEOUT, STATS_COLLECT_INTERVAL, 0, _parsed_ready),
        f"DUT did not return parseable output for '{cmd}' within {STATS_COLLECT_TIMEOUT} sec"
    )
    return parsed


def measure_stats(dut, is_ipv6=False):
    '''
    Validates that the provided DUT is responsive during test, and that device stats do not
    exceed specified thresholds, and if so, returns a dictionary containing device statistics
    at the time of function call.
    '''
    PROC_TEMPLATE = "./bgp/templates/show_proc_extended.textfsm"
    BGP_SUM_TEMPLATE = "./bgp/templates/bgp_summary_extended.textfsm"

    # Time in seconds commands should execute within
    responsive_threshold = 2

    time_before_cmd = time.process_time()

    parsed_proc = _read_parsed_stats(dut, "show processes cpu | head -n 10", PROC_TEMPLATE)
    time_first_cmd = time.process_time()

    bgp_cmd = f"show ip{'v6' if is_ipv6 else ''} bgp summary | grep memory"
    parsed_bgp_sum = _read_parsed_stats(dut, bgp_cmd, BGP_SUM_TEMPLATE)
    time_second_cmd = time.process_time()

    num_cores = dut.shell('cat /proc/cpuinfo | grep "cpu cores" | uniq', module_ignore_errors=True)['stdout']
    time_third_cmd = time.process_time()

    # Check that DUT remains responsive - average the response time for each command
    response_times = [
        time_first_cmd - time_before_cmd,
        time_second_cmd - time_first_cmd,
        time_third_cmd - time_second_cmd
    ]
    average_response_time = sum(response_times) / len(response_times)

    pytest_assert(
        responsive_threshold > average_response_time,
        f"SSH session took longer than average of {responsive_threshold} sec to respond"
    )

    stats: dict[str, Any] = {"timestamp": datetime.datetime.now().time()}
    stats.update(parsed_proc[0])
    stats.update(parsed_bgp_sum[0])

    cpu_usage = float(stats['av1']) * 100 / float(num_cores.split()[-1])
    mem_usage = (float(stats["mem_total"]) - float(stats["mem_free"])) * 100 / float(stats["mem_total"])

    stats.update({
        'cpu_usage': cpu_usage,
        'mem_usage': mem_usage
    })

    logger.debug(stats)

    return stats


@pytest.fixture
def setup_duthost_intervals(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    '''
    Fixture to allow for dynamic interval definitions for each interval, based on duthost facts.
    The default is left relatively long to ensure that it passes on all platforms.

    Returns a list of float values.
    '''
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    DEFAULT_INTERVALS = [10.0, 9.0, 8.0]
    PLATFORM_INTERVALS = {
        'mellanox': [4.0, 3.5, 3.0],
        'arista': [5.0, 4.5, 4.0]
    }
    dut_platform = duthost.facts["platform"]

    for platform, intervals in PLATFORM_INTERVALS.items():
        if dut_platform not in platform:
            continue
        logger.info(f"'{platform}' found in platform {dut_platform}, intervals {intervals} selected")
        return intervals

    logger.info(f"No matching conditions for platform {dut_platform}, selecting default intervals {DEFAULT_INTERVALS}")
    return DEFAULT_INTERVALS


@pytest.fixture
def setup_bgp_peers(
    duthosts,
    enum_rand_one_per_hwsku_frontend_hostname,
    tbinfo,
    ptfhost,
    setup_interfaces,
    is_dualtor,
    is_quagga,
    toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m  # noqa: F811
):
    # On active-standby dual-ToR the toggle fixture keeps every mux port active on the DUT, in manual
    # mode, so linkmgrd cannot move the peers' sessions between the direct path and the IPinIP tunnel
    # mid-test. Requesting it here sets the muxes up before the sessions start and restores them (with
    # a config save) only after the peers are removed. It is a no-op on other topologies.
    ASN_BASE = 61000
    PORT_BASE = 11000
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

    dut_asn = mg_facts["minigraph_bgp_asn"]
    confed_asn = duthost.get_bgp_confed_asn()
    use_vtysh = False
    dut_type = mg_facts["minigraph_devices"][duthost.hostname]["type"]
    if dut_type in ["ToRRouter", "SpineRouter", "BackEndToRRouter", "LowerSpineRouter"]:
        neigh_type = "LeafRouter"
    elif dut_type == "UpperSpineRouter" and confed_asn is not None:
        # On confederation-based UT2 topologies the UpperSpineRouter peers with
        # AZNGHub neighbors using the confederation ASN, not the per-DUT ASN.
        neigh_type = "AZNGHub"
        dut_asn = int(confed_asn)
    elif dut_type in ["UpperSpineRouter", "FabricSpineRouter"]:
        neigh_type = "LowerSpineRouter"
        if dut_type == "FabricSpineRouter" and confed_asn is not None:
            # For FT2, we need to use vtysh to configure BGP neigh if BGP confed is enabled
            use_vtysh = True
    elif dut_type in ["LowerRegionalHub"]:
        neigh_type = "SpineRouter"  # or "UpperSpineRouter"
        if confed_asn is not None:
            use_vtysh = True
    elif dut_type in ["UpperRegionalHub"]:
        neigh_type = "LowerRegionalHub"
        if confed_asn is not None:
            use_vtysh = True
    else:
        neigh_type = "ToRRouter"

    # Establish peers - 1 route injector, the rest receivers
    connections = setup_interfaces
    bgp_peers: list[BGPNeighbor] = []

    # Validate that the expected number of connections were established
    pytest_assert(
        len(connections) == PEER_COUNT,
        f"Incorrect number of bgp peers established: {len(bgp_peers)} exist, {PEER_COUNT} expected"
    )

    # Validate that all connection namespaces are the same
    connection_ns_set = {connection.get("namespace") for connection in connections}
    pytest_assert(
        len(connection_ns_set) == 1,
        f"Multiple namespaces present: {connection_ns_set}"
    )

    for i, connection in enumerate(connections):
        peer_asn = ASN_BASE + i
        peer_port = PORT_BASE + i
        connection_namespace = connection.get("namespace", DEFAULT_NAMESPACE)

        peer = BGPNeighbor(
            duthost=duthost,
            ptfhost=ptfhost,
            name=f"peer{i}",
            neighbor_ip=connection["neighbor_addr"].split("/")[0],
            neighbor_asn=peer_asn,
            dut_ip=connection["local_addr"].split("/")[0],
            dut_asn=dut_asn,
            port=peer_port,
            neigh_type=neigh_type,
            is_ipv6_only=is_ipv6_only_topology(tbinfo),
            namespace=connection_namespace,
            is_multihop=is_quagga or is_dualtor,
            is_passive=False,
            confed_asn=confed_asn,
            use_vtysh=use_vtysh,
        )

        bgp_peers.append(peer)

    # Start sessions
    started_peers = []
    try:
        for peer in bgp_peers:
            started_peers.append(peer)
            peer.start_session()
        yield bgp_peers
    finally:
        # Always cleanup, even on setup failure
        for peer in started_peers:
            peer.stop_session()


'''
    Helper functions for wait conditions
'''


def _get_injector_pfx_count(duthost, is_ipv6, injector_ip):
    """Return the accepted-prefix count (pfxRcd) for *injector_ip* from the BGP summary."""
    if is_ipv6:
        cmd = "vtysh -c 'show bgp ipv6 summary json'"
    else:
        cmd = "vtysh -c 'show ip bgp summary json'"
    output = duthost.shell(cmd, module_ignore_errors=True)['stdout']
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, ValueError):
        return -1
    af_key = 'ipv6Unicast' if is_ipv6 else 'ipv4Unicast'
    return int(data.get(af_key, {}).get('peers', {}).get(injector_ip, {}).get('pfxRcd', -1))


def _check_pfx_received(duthost, is_ipv6, injector_ip, expected_count):
    """Return True when the injector's pfxRcd reaches *expected_count*."""
    return _get_injector_pfx_count(duthost, is_ipv6, injector_ip) >= expected_count


def _check_pfx_withdrawn(duthost, is_ipv6, injector_ip):
    """Return True when the injector's pfxRcd drops to 0."""
    return _get_injector_pfx_count(duthost, is_ipv6, injector_ip) == 0


'''
    Tests
'''


def test_bgp_update_replication(
    duthosts,
    enum_rand_one_per_hwsku_frontend_hostname,
    tbinfo,
    setup_bgp_peers,
    setup_duthost_intervals,
):
    NUM_ROUTES = 10_000
    ROUTE_WAIT_TIMEOUT = 60
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    bgp_peers: list[BGPNeighbor] = setup_bgp_peers
    duthost_intervals: list[float] = setup_duthost_intervals
    is_ipv6 = is_ipv6_only_topology(tbinfo)

    # Ensure new sessions are ready
    if not wait_until(
        WAIT_TIMEOUT,
        5,
        20,
        lambda: is_neighbor_sessions_established(duthost, bgp_peers),
    ):
        pytest.fail(f"Could not establish the following bgp sessions: {bgp_peers}")

    # Extract injector and receivers
    route_injector = bgp_peers[0]
    route_receivers = bgp_peers[1:PEER_COUNT]

    logger.info(f"Route injector: '{route_injector}', route receivers: '{route_receivers}'")

    results = [measure_stats(duthost, is_ipv6)]
    injector_ip = route_injector.ip

    # Inject and withdraw routes with a specified interval in between iterations
    for interval in duthost_intervals:
        # Repeat 20 times
        for _ in range(20):
            # Inject 10000 routes
            route_injector.announce_routes_batch(
                generate_routes(
                    num_routes=NUM_ROUTES, nexthop=injector_ip,
                    is_ipv6=is_ipv6
                )
            )
            routes_received = wait_until(ROUTE_WAIT_TIMEOUT, 2, 0,
                                         _check_pfx_received, duthost, is_ipv6, injector_ip, NUM_ROUTES)

            # Measure after injection
            results.append(measure_stats(duthost, is_ipv6))

            # Validate all routes have been received. If the wait timed out, the final count may
            # still have converged during the measurement window, so check the actual condition.
            if not routes_received:
                curr_pfx = _get_injector_pfx_count(duthost, is_ipv6, injector_ip)
                pytest_assert(
                    curr_pfx >= NUM_ROUTES,
                    f"All routes have not been received: pfxRcd '{curr_pfx}', expected: '{NUM_ROUTES}'"
                )

            # Remove routes
            route_injector.withdraw_routes_batch(
                generate_routes(
                    num_routes=NUM_ROUTES, nexthop=injector_ip,
                    is_ipv6=is_ipv6
                )
            )
            routes_withdrawn = wait_until(ROUTE_WAIT_TIMEOUT, 2, 0,
                                          _check_pfx_withdrawn, duthost, is_ipv6, injector_ip)

            # Measure after removal
            results.append(measure_stats(duthost, is_ipv6))

            # Validate all routes have been withdrawn (same late-convergence handling as above)
            if not routes_withdrawn:
                curr_pfx = _get_injector_pfx_count(duthost, is_ipv6, injector_ip)
                pytest_assert(
                    curr_pfx == 0,
                    f"All withdrawals have not been received: pfxRcd '{curr_pfx}', expected: '0'"
                )

    results.append(measure_stats(duthost, is_ipv6))

    # Output results as TSV for analysis in other programs
    results_tsv = tabulate(results, headers="keys", tablefmt="tsv")

    # Output results in human-readable format as well
    results_table = tabulate(results, headers="keys")

    logger.info('TSV: \n' + results_tsv)
    logger.info('Results: \n' + results_table)
