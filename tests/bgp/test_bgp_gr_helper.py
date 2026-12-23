import pytest
import logging
import ipaddress
import random
import json

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until
from tests.common.utilities import is_ipv4_address
from tests.common.utilities import is_ipv6_only_topology
from tests.common.devices.csonic import CsonicHost


pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.device_type('vs'),
    pytest.mark.disable_memory_utilization
]

logger = logging.getLogger(__name__)


def _is_converged_csonic_t1_lag_neighbor(neighbor, tbinfo):
    """Return whether this peer belongs to the T1-LAG shared cSONiC path."""
    topo = tbinfo.get('topo', {})
    properties = topo.get('properties', {})
    host = neighbor.get('host')
    return (
        topo.get('name') == 't1-lag'
        and properties.get('topo_is_multi_vrf', False)
        and neighbor.get('is_multi_vrf_peer', False)
        and isinstance(host, CsonicHost)
        and bool(host.bgp_vrf)
    )


def get_csonic_t1_lag_prime_peer_names(nbrhosts, selected_neighbor, tbinfo):
    """Return logical T1-LAG peers sharing the selected cSONiC daemon."""
    selected = nbrhosts[selected_neighbor]
    if not _is_converged_csonic_t1_lag_neighbor(selected, tbinfo):
        return [selected_neighbor]
    selected_host = selected['host']
    return sorted(
        name for name, neighbor in nbrhosts.items()
        if _is_converged_csonic_t1_lag_neighbor(neighbor, tbinfo)
        and neighbor['host'].container_name == selected_host.container_name
    )


def get_csonic_t1_lag_prime_peer_ports(peer_names, nbrhosts, dev_nbrs):
    """Return every logical host/port pair on the selected shared prime."""
    ports = []
    found_peer_names = set()
    for details in dev_nbrs.values():
        peer_name = details.get('name')
        if peer_name in peer_names and peer_name in nbrhosts:
            ports.append((nbrhosts[peer_name]['host'], details['port']))
            found_peer_names.add(peer_name)
    missing = sorted(set(peer_names) - found_peer_names)
    if missing:
        raise ValueError(
            'Missing connected ports for logical peers: {}'.format(missing))
    return ports


def get_complete_csonic_t1_lag_session_map(peer_names, bgp_neighbors):
    """Map every logical peer to at least one DUT BGP session."""
    session_map = {
        peer_name: sorted(
            str(ipaddress.ip_address(bgp_neighbor))
            for bgp_neighbor, details in bgp_neighbors.items()
            if details.get('name') == peer_name
        )
        for peer_name in peer_names
    }
    missing = sorted(
        peer_name for peer_name, sessions in session_map.items()
        if not sessions
    )
    if not session_map or missing:
        raise ValueError(
            'Missing DUT BGP sessions for logical peers: {}'.format(missing))
    return session_map


def verify_shared_prime_routes_during_graceful_restart(
        prime_neighbor_routes, rib, prime_bgp_neighbors):
    """Require one stale shared-prime path for every pre-restart prefix."""
    expected_prefixes = set()
    for neighbor_routes in prime_neighbor_routes.values():
        expected_prefixes.update(neighbor_routes)
    if not expected_prefixes:
        pytest.fail('No shared-prime routes were captured before restart')
    prime_bgp_neighbors = set(prime_bgp_neighbors)

    for prefix in expected_prefixes:
        if prefix not in rib:
            pytest.fail(
                "Route to prefix {} doesn't exist during prime-wide graceful "
                "restart.".format(prefix))
        prime_paths = [
            path for path in rib[prefix]
            if path.get('peerId') in prime_bgp_neighbors
        ]
        if not prime_paths:
            pytest.fail(
                'Route to prefix {} has no path from the restarting prime.'
                .format(prefix))
        if any(not path.get('stale', False) for path in prime_paths):
            pytest.fail(
                'Route to prefix {} should have only stale paths from the '
                'restarting prime.'.format(prefix))


def get_shared_prime_preserved_prefix_counters(walk_counters):
    """Return the complete accepted-route counter baseline."""
    return {
        name: walk_counters[name]
        for name in ('All RIB', 'Valid', 'Useable')
    }


def shared_prime_prefix_counter_snapshots_match(
        previous, current, expected_keys):
    """Return whether a non-empty, complete snapshot stayed unchanged."""
    return (
        previous is not None
        and bool(current)
        and set(current) == set(expected_keys)
        and previous == current
        and all(counters.get('All RIB', 0) > 0
                for counters in current.values())
    )


def shared_prime_prefix_counters_preserved(
        counters, expected_counters, during_restart):
    """Return whether one logical session retained its route counts."""
    walk_counters = counters['ribTableWalkCounters']
    expected_all_rib = expected_counters['All RIB']
    if during_restart:
        return (
            walk_counters['Stale'] == expected_all_rib
            and all(
                walk_counters.get(name, 0) == value
                for name, value in expected_counters.items()
            )
        )
    return (
        walk_counters['Stale'] == 0
        and all(
            walk_counters.get(name, 0) >= value
            for name, value in expected_counters.items()
        )
    )


def test_bgp_gr_helper_routes_perserved(duthosts, rand_one_dut_hostname, nbrhosts,
                                        setup_bgp_graceful_restart, tbinfo, cct=8):
    """Verify that routes received from one neighbor are all preserved during peer graceful restart."""

    def _find_test_bgp_neighbors(test_neighbor_name, bgp_neighbors):
        """Find test BGP neighbor peers."""
        test_bgp_neighbors = []
        for bgp_neighbor, neighbor_details in list(bgp_neighbors.items()):
            if test_neighbor_name == neighbor_details['name']:
                test_bgp_neighbors.append(bgp_neighbor)
        return test_bgp_neighbors

    def _get_rib(duthost):
        """Return DUT rib."""
        routes = {}
        for namespace in duthost.get_frontend_asic_namespace_list():
            bgp_cmd_ipv4 = "vtysh -c \"show bgp ipv4 json\""
            bgp_cmd_ipv6 = "vtysh -c \"show bgp ipv6 json\""
            cmd = duthost.get_vtysh_cmd_for_namespace(bgp_cmd_ipv4, namespace)
            routes.update(json.loads(duthost.shell(cmd, verbose=False)['stdout'])["routes"])
            cmd = duthost.get_vtysh_cmd_for_namespace(bgp_cmd_ipv6, namespace)
            routes.update(json.loads(duthost.shell(cmd, verbose=False)['stdout'])["routes"])
        return routes

    def _get_learned_bgp_routes_from_neighbor(duthost, bgp_neighbor):
        """Get all learned routes from the BGP neighbor."""
        routes = {}
        if is_ipv4_address(bgp_neighbor.encode().decode()):
            cmd = "vtysh -c 'show bgp ipv4 neighbor %s routes json'" % bgp_neighbor
        else:
            cmd = "vtysh -c 'show bgp ipv6 neighbor %s routes json'" % bgp_neighbor
        for namespace in duthost.get_frontend_asic_namespace_list():
            cmd = duthost.get_vtysh_cmd_for_namespace(cmd, namespace)
            routes.update(json.loads(duthost.shell(cmd, verbose=False)["stdout"])["routes"])
        return routes

    def _get_prefix_counters(duthost, bgp_neighbor, namespace):
        """Get Rib route counters for neighbor."""
        if is_ipv4_address(bgp_neighbor.encode().decode()):
            cmd = "vtysh -c 'show bgp ipv4 neighbor %s prefix-counts json'" % bgp_neighbor
        else:
            cmd = "vtysh -c 'show bgp ipv6 neighbor %s prefix-counts json'" % bgp_neighbor
        cmd = duthost.get_vtysh_cmd_for_namespace(cmd, namespace)
        cmd_result = json.loads(duthost.shell(cmd, verbose=False)["stdout"])
        return cmd_result

    def _verify_prefix_counters_from_neighbor_during_graceful_restart(duthost, bgp_neighbors):
        """Verify that all routes received from neighbor are stale during graceful restart."""
        for bgp_neighbor in bgp_neighbors:
            for namespace in duthost.get_frontend_asic_namespace_list():
                counters = _get_prefix_counters(duthost, bgp_neighbor, namespace)
                logging.debug("Prefix counters for bgp neighbor %s in namespace %s:\n%s\n",
                              bgp_neighbor, namespace, counters)
                assert counters["ribTableWalkCounters"]["Stale"] == counters["ribTableWalkCounters"]["All RIB"]

    def _verify_bgp_neighbor_routes_during_graceful_restart(neighbor_routes, rib):
        for prefix, nexthops in list(neighbor_routes.items()):
            logging.debug("Check prefix %s, nexthops:\n%s\n", prefix, json.dumps(nexthops))
            if prefix not in rib:
                pytest.fail("Route to prefix %s doesn't exist during graceful restart." % prefix)
            nexthop_expected = nexthops[0]
            bgp_neighbor_expected = nexthop_expected["peerId"]
            for nexthop in rib[prefix]:
                if nexthop["peerId"] == bgp_neighbor_expected:
                    if nexthop.get("stale", False) is False:
                        logging.error("Rib route entry to prefix %s:\n%s\n", prefix, json.dumps(rib[prefix]))
                        pytest.fail("Route to prefix %s should be stale during graceful restart." % prefix)
                    break
            else:
                logging.error("Rib route entry to prefix %s:\n%s\n", prefix, json.dumps(rib[prefix]))
                pytest.fail("Route to prefix doesn't originate from BGP neighbor %s." % bgp_neighbor_expected)

    def _verify_prefix_counters_from_neighbor_after_graceful_restart(duthost, bgp_neighbors):
        """Verify routes from neighbor are relearned and out of stale after graceful restart."""
        for bgp_neighbor in bgp_neighbors:
            for namespace in duthost.get_frontend_asic_namespace_list():
                counters = _get_prefix_counters(duthost, bgp_neighbor, namespace)
                logging.debug("Prefix counters for bgp neighbor %s in namespace %s:\n%s\n",
                              bgp_neighbor, namespace, json.dumps(counters))
                if not (counters["ribTableWalkCounters"]["Stale"] == 0 and
                        counters["ribTableWalkCounters"]["Valid"] > 0):
                    return False
        return True

    def _snapshot_shared_prime_counters(duthost, expected_counter_keys):
        snapshots = {}
        for bgp_neighbor, namespace in expected_counter_keys:
            counters = _get_prefix_counters(
                duthost, bgp_neighbor, namespace)['ribTableWalkCounters']
            snapshots[(bgp_neighbor, namespace)] = (
                get_shared_prime_preserved_prefix_counters(counters)
            )
        return snapshots

    def _snapshot_shared_prime_state_when_stable(
            duthost, bgp_neighbors, expected_counter_keys):
        state = {'previous': None, 'routes': None, 'counters': None}

        def _capture_if_stable():
            counters = _snapshot_shared_prime_counters(
                duthost, expected_counter_keys)
            if not shared_prime_prefix_counter_snapshots_match(
                    state['previous'], counters, expected_counter_keys):
                state['previous'] = counters
                return False

            routes = {
                bgp_neighbor: _get_learned_bgp_routes_from_neighbor(
                    duthost, bgp_neighbor)
                for bgp_neighbor in bgp_neighbors
            }
            counters_after_routes = _snapshot_shared_prime_counters(
                duthost, expected_counter_keys)
            state['previous'] = counters_after_routes
            if not shared_prime_prefix_counter_snapshots_match(
                    counters, counters_after_routes, expected_counter_keys):
                return False

            state['routes'] = routes
            state['counters'] = counters_after_routes
            return True

        pytest_assert(
            wait_until(300, 10, 0, _capture_if_stable),
            'shared-prime BGP prefix counters did not stabilize before GR'
        )
        return state['routes'], state['counters']

    def _shared_prime_counters_stale(
            duthost, expected_counters, expected_counter_keys):
        for bgp_neighbor, namespace in expected_counter_keys:
            counters = _get_prefix_counters(duthost, bgp_neighbor, namespace)
            if not shared_prime_prefix_counters_preserved(
                    counters, expected_counters[(bgp_neighbor, namespace)],
                    during_restart=True):
                return False
        return True

    def _shared_prime_counters_recovered(
            duthost, expected_counters, expected_counter_keys):
        for bgp_neighbor, namespace in expected_counter_keys:
            counters = _get_prefix_counters(duthost, bgp_neighbor, namespace)
            if not shared_prime_prefix_counters_preserved(
                    counters, expected_counters[(bgp_neighbor, namespace)],
                    during_restart=False):
                return False
        return True

    duthost = duthosts[rand_one_dut_hostname]

    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
    bgp_neighbors = config_facts.get('BGP_NEIGHBOR', {})
    portchannels = config_facts.get('PORTCHANNEL_MEMBER', {})
    dev_nbrs = config_facts.get('DEVICE_NEIGHBOR', {})
    configurations = tbinfo['topo']['properties']['configuration_properties']
    is_v6_topo = is_ipv6_only_topology(tbinfo)
    if is_v6_topo:
        exabgp_ips = [configurations['common']['nhipv6']]
        exabgp_sessions = ['exabgp_v6']
    else:
        exabgp_ips = [configurations['common']['nhipv4'], configurations['common']['nhipv6']]
        exabgp_sessions = ['exabgp_v4', 'exabgp_v6']
    vrf = "default"

    # select neighbor to test
    if duthost.check_bgp_default_route(ipv4=not is_v6_topo):
        # if default route is present, select from default route nexthops
        if is_v6_topo:
            rtinfo_v6 = duthost.get_ip_route_info(ipaddress.ip_network("::/0"))
            ifnames_v6 = [nh[1] for nh in rtinfo_v6['nexthops']]

            test_interface = ifnames_v6[0]
        else:
            rtinfo_v4 = duthost.get_ip_route_info(ipaddress.ip_network("0.0.0.0/0"))
            rtinfo_v6 = duthost.get_ip_route_info(ipaddress.ip_network("::/0"))

            ifnames_v4 = [nh[1] for nh in rtinfo_v4['nexthops']]
            ifnames_v6 = [nh[1] for nh in rtinfo_v6['nexthops']]

            ifnames_common = [ifname for ifname in ifnames_v4 if ifname in ifnames_v6]
            if len(ifnames_common) == 0:
                pytest.skip("No common ifnames between ifnames_v4 and ifname_v6: %s and %s" % (ifnames_v4, ifnames_v6))
            test_interface = ifnames_common[0]
    else:
        # if default route is not present, randomly select a neighbor to test
        test_interface = random.sample(
            [k for k, v in list(dev_nbrs.items()) if not v['name'].startswith("Server")], 1
        )[0]

    # get neighbor device connected ports
    nbr_ports = []
    if test_interface.startswith("PortChannel"):
        for member in list(portchannels[test_interface].keys()):
            nbr_ports.append(dev_nbrs[member]['port'])
        test_neighbor_name = dev_nbrs[member]['name']
    else:
        nbr_ports.append(dev_nbrs[test_interface]['port'])
        test_neighbor_name = dev_nbrs[test_interface]['name']

    nbrhost = nbrhosts[test_neighbor_name]
    if nbrhost.get('is_multi_vrf_peer', False):
        # cEOS uses the logical peer name as its VRF, while cSONiC maps it to a
        # SONiC-safe runtime name.  The converger metadata is authoritative for
        # both backends.
        vrf = nbrhost['multi_vrf_data']['vrf']
        exabgp_ips = [nbrhost['multi_vrf_data']['ptf_bp_config'].get("ipv4"),
                      nbrhost['multi_vrf_data']['ptf_bp_config'].get("ipv6")]
        exabgp_ips = list(filter(None, exabgp_ips))
        exabgp_ips = [ip.split("/")[0] for ip in exabgp_ips]
    test_neighbor_host = nbrhost['host']

    # A converged cSONiC T1-LAG prime has one bgpd shared by all logical VRFs.
    # Keep this physical-runtime behavior isolated from every established
    # cEOS, SONiC, ordinary cSONiC, and converged cSONiC T0 path below.
    prime_peer_names = get_csonic_t1_lag_prime_peer_names(
        nbrhosts, test_neighbor_name, tbinfo)
    prime_session_map = {}
    if len(prime_peer_names) > 1:
        prime_peer_ports = get_csonic_t1_lag_prime_peer_ports(
            prime_peer_names, nbrhosts, dev_nbrs)
        prime_session_map = get_complete_csonic_t1_lag_session_map(
            prime_peer_names, bgp_neighbors)
        prime_bgp_neighbors = sorted({
            bgp_neighbor
            for sessions in prime_session_map.values()
            for bgp_neighbor in sessions
        })
        namespaces = list(duthost.get_frontend_asic_namespace_list())
        expected_counter_keys = {
            (bgp_neighbor, namespace)
            for bgp_neighbor in prime_bgp_neighbors
            for namespace in namespaces
        }
        pytest_assert(
            bool(expected_counter_keys),
            'No complete shared-prime BGP counter map was produced'
        )

        (prime_neighbor_routes_before_gr,
         prime_prefix_counters_before_gr) = (
            _snapshot_shared_prime_state_when_stable(
                duthost, prime_bgp_neighbors, expected_counter_keys))

        pytest_assert(
            test_neighbor_host.check_bgp_session_state(
                exabgp_ips, exabgp_sessions, vrf=vrf),
            'exabgp sessions {} are not up before graceful restart'.format(
                exabgp_sessions)
        )

        try:
            logger.info(
                'shutdown shared BGP process on cSONiC T1-LAG prime %s',
                test_neighbor_host.container_name)
            test_neighbor_host.kill_bgpd()

            for prime_bgp_neighbor in prime_bgp_neighbors:
                pytest_assert(
                    wait_until(60, 5, 0, duthost.check_bgp_session_nsf,
                               prime_bgp_neighbor),
                    'prime-wide neighbor {} does not enter NSF state'.format(
                        prime_bgp_neighbor)
                )

            verify_shared_prime_routes_during_graceful_restart(
                prime_neighbor_routes_before_gr, _get_rib(duthost),
                prime_bgp_neighbors)
            pytest_assert(
                wait_until(
                    60, 5, 0, _shared_prime_counters_stale,
                    duthost, prime_prefix_counters_before_gr,
                    expected_counter_keys),
                'shared-prime route counters did not become completely stale'
            )
        except Exception:
            test_neighbor_host.start_bgpd()
            raise

        try:
            logging.info(
                'shutdown all DUT-facing ports on shared prime %s: %s',
                test_neighbor_host.container_name,
                [port for _, port in prime_peer_ports])
            for peer_host, peer_port in prime_peer_ports:
                peer_host.shutdown(peer_port)

            logger.info(
                'startup shared BGP process on cSONiC T1-LAG prime %s',
                test_neighbor_host.container_name)
            test_neighbor_host.start_bgpd()

            pytest_assert(
                wait_until(
                    300, 10, 0, test_neighbor_host.check_bgp_session_state,
                    exabgp_ips, exabgp_sessions, vrf=vrf),
                'exabgp sessions {} are not coming back'.format(
                    exabgp_sessions)
            )
        finally:
            logging.info(
                'unshut all DUT-facing ports on shared prime %s: %s',
                test_neighbor_host.container_name,
                [port for _, port in prime_peer_ports])
            for peer_host, peer_port in prime_peer_ports:
                peer_host.no_shutdown(peer_port)

        pytest_assert(
            wait_until(
                300, 10, 0, duthost.check_bgp_session_state,
                prime_bgp_neighbors),
            'prime-wide graceful restarted BGP sessions {} are not coming back'
            .format(prime_bgp_neighbors)
        )
        pytest_assert(
            wait_until(
                300, 10, 0, _shared_prime_counters_recovered,
                duthost, prime_prefix_counters_before_gr,
                expected_counter_keys),
            'after prime-wide graceful restart, collateral RIBs are not restored'
        )
        return

    # get neighbor BGP peers
    test_bgp_neighbors = _find_test_bgp_neighbors(test_neighbor_name, bgp_neighbors)

    logging.info("Select neighbor %s to verify that all bgp routes are preserved during graceful restart",
                 test_neighbor_name)

    # get all routes received from neighbor before GR
    all_neighbor_routes_before_gr = {}
    for test_bgp_neighbor in test_bgp_neighbors:
        all_neighbor_routes_before_gr.update(_get_learned_bgp_routes_from_neighbor(duthost, test_bgp_neighbor))

    # verify exabgp sessions to the neighbor are up before GR process
    pytest_assert(
        test_neighbor_host.check_bgp_session_state(exabgp_ips, exabgp_sessions, vrf=vrf),
        "exabgp sessions {} are not up before graceful restart".format(exabgp_sessions)
    )

    try:
        # shutdown Rib agent, starting GR process
        logger.info("shutdown rib process on neighbor {}".format(test_neighbor_name))
        test_neighbor_host.kill_bgpd()

        # wait till DUT enters NSF state
        for test_bgp_neighbor in test_bgp_neighbors:
            pytest_assert(
                wait_until(60, 5, 0, duthost.check_bgp_session_nsf, test_bgp_neighbor),
                "neighbor {} does not enter NSF state".format(test_bgp_neighbor)
            )

        # confirm routes from the neighbor still there
        rib_after_gr = _get_rib(duthost)
        _verify_bgp_neighbor_routes_during_graceful_restart(all_neighbor_routes_before_gr, rib_after_gr)

        # confirm routes from the neighbor are in STALE state
        _verify_prefix_counters_from_neighbor_during_graceful_restart(duthost, test_bgp_neighbors)

    except Exception:
        test_neighbor_host.start_bgpd()
        raise

    try:
        # shutdown the connected ports from nbr
        logging.info("shutdown the ports connected to neighbor %s: %s", test_neighbor_name, nbr_ports)
        for nbr_port in nbr_ports:
            test_neighbor_host.shutdown(nbr_port)

        # start Rib agent
        logging.info("startup rib process on neighbor {}".format(test_neighbor_name))
        test_neighbor_host.start_bgpd()

        # wait for exabgp sessions to establish
        pytest_assert(
            wait_until(300, 10, 0, test_neighbor_host.check_bgp_session_state, exabgp_ips, exabgp_sessions, vrf=vrf),
            "exabgp sessions {} are not coming back".format(exabgp_sessions)
        )

    finally:
        # unshut the connected ports from nbr
        logging.info("unshut the ports connected to neighbor %s: %s", test_neighbor_name, nbr_ports)
        for nbr_port in nbr_ports:
            test_neighbor_host.no_shutdown(nbr_port)

    # confirm BGP session are up
    pytest_assert(
        wait_until(300, 10, 0, duthost.check_bgp_session_state, test_bgp_neighbors),
        "graceful restarted bgp sessions {} are not coming back".format(test_bgp_neighbors)
    )

    # confirm routes from the neighbor are restored
    pytest_assert(
        wait_until(300, 10, 0, _verify_prefix_counters_from_neighbor_after_graceful_restart,
                   duthost, test_bgp_neighbors),
        "after graceful restart, Rib is not restored"
    )

    # Verify no route changes in the application db
    # TODO
