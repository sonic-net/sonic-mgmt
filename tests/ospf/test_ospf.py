import logging
import re
import shlex
import sys

import pytest

from tests.common.utilities import wait_until
from tests.ospf import ospf_helpers

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('t0')
]


def _vtysh(commands):
    return "vtysh {}".format(
        " ".join("-c {}".format(shlex.quote(command)) for command in commands)
    )


def _ospf_neighbor_rows(output):
    return [
        columns for columns in (line.split() for line in output.splitlines())
        if len(columns) >= 7 and columns[0][0].isdigit()
    ]


def _ospf_route_prefixes(output):
    pattern = re.compile(r'^\s*O[^\n]*?([0-9]+(?:\.[0-9]+){3}/[0-9]+)', re.MULTILINE)
    return sorted(set(pattern.findall(output)))


def _configure_dut_ospf(duthost, setup_info):
    start = (
        "docker exec bgp bash -lc "
        "'pgrep -x ospfd >/dev/null || /usr/lib/frr/ospfd -d'"
    )
    ospf_helpers.assert_command_succeeded(
        duthost.shell(start, module_ignore_errors=True),
        "starting DUT ospfd",
    )

    commands = [
        'configure terminal',
        'no router bgp',
        'router ospf',
    ]
    commands.extend(
        'network {}/31 area 0'.format(ip_addr)
        for ip_addr in setup_info['nbr_addr'].values()
    )
    commands.append('exit')
    for details in setup_info['neighbors'].values():
        if details.get('dut_interface'):
            commands.extend([
                'interface {}'.format(details['dut_interface']),
                'ip ospf mtu-ignore',
                'exit',
            ])
    commands.extend(['do write', 'end'])
    ospf_helpers.assert_command_succeeded(
        duthost.shell(_vtysh(commands), module_ignore_errors=True),
        "configuring DUT OSPF",
    )


def test_ospf_neighborship(ospf_setup, duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    expected_prefixes = sorted(set(ospf_setup['bgp_routes']))
    assert expected_prefixes, "OSPF route comparison requires nonempty expected prefixes"

    _configure_dut_ospf(duthost, ospf_setup)

    # Always wait for complete peer and route convergence before taking the
    # assertion snapshots, even when stale/existing rows were already visible.
    ospf_helpers.wait_for_ospf_peers(duthost, ospf_setup['nbr_addr'].values())
    ospf_helpers.wait_for_ospf_routes(duthost, expected_prefixes)

    neighbor_output = duthost.shell('vtysh -c "show ip ospf neighbor"')['stdout']
    neighbors = _ospf_neighbor_rows(neighbor_output)
    assert neighbors, "No OSPF neighbors were reported"
    assert len(neighbors) == len(ospf_setup['nbr_addr'])
    assert all(any(column.startswith('Full') for column in neighbor) for neighbor in neighbors)

    ospf_routes = duthost.shell("show ip route ospf")['stdout']
    actual_prefixes = _ospf_route_prefixes(ospf_routes)
    assert actual_prefixes, "No OSPF routes were installed"
    assert set(expected_prefixes).issubset(set(actual_prefixes)), (
        "OSPF routes {} do not contain expected routes {}".format(
            actual_prefixes, expected_prefixes
        )
    )


def test_ospf_dynamic_routing(ospf_setup, duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    _configure_dut_ospf(duthost, ospf_setup)

    first_neighbor = ospf_setup['neighbors'][sorted(ospf_setup['neighbors'])[0]]
    host = first_neighbor['host']
    prefix = '192.168.10.1/32'
    nexthop = 'Null0'
    route_owned = False
    try:
        route_state = host.get_static_route_state(prefix, nexthop)
        ospf_helpers.assert_command_succeeded(
            route_state,
            "preflighting dynamic-test route on {}".format(host.hostname),
        )
        assert not route_state.get('exists'), (
            "Refusing to overwrite pre-existing static route {} on {}"
        ).format(prefix, host.hostname)

        # Claim cleanup ownership before the add because a remote command can
        # apply the route and still return an ambiguous failure.
        route_owned = True
        result = host.add_static_route(prefix, nexthop)
        ospf_helpers.assert_command_succeeded(
            result,
            "adding dynamic-test route on {}".format(host.hostname),
        )
        assert wait_until(
            60,
            3,
            0,
            lambda: prefix in ospf_helpers.route_prefixes(duthost),
        ), "OSPF route {} was not installed".format(prefix)

        result = host.remove_static_route(prefix, nexthop)
        ospf_helpers.assert_command_succeeded(
            result,
            "removing dynamic-test route on {}".format(host.hostname),
        )
        route_owned = False
        assert wait_until(
            60,
            3,
            0,
            lambda: prefix not in ospf_helpers.route_prefixes(duthost),
        ), "OSPF route {} was not withdrawn".format(prefix)
    finally:
        primary_error = sys.exc_info()[1]
        if route_owned:
            try:
                result = host.remove_static_route(prefix, nexthop)
                ospf_helpers.assert_command_succeeded(
                    result,
                    "cleaning dynamic-test route on {}".format(host.hostname),
                )
            except Exception as cleanup_error:
                if primary_error is None:
                    raise
                logger.error(
                    "Failed to clean dynamic-test route after %r: %s",
                    primary_error,
                    cleanup_error,
                )
