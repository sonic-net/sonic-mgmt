"""Exercise IPv6 scale CRM withdrawal sizing without requiring a SONiC testbed.

Run from sonic-mgmt with::

    python -m pytest --noconftest --confcutdir=tests/bgp/unit_tests \
        tests/bgp/unit_tests/unit_test_ipv6_bgp_scale.py
"""

import argparse
import ast
import logging
import re
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml


MODULE_PATH = Path(__file__).resolve().parents[1] / "test_ipv6_bgp_scale.py"
REPO_ROOT = MODULE_PATH.parents[2]


@pytest.fixture
def scale_module():
    sources = {
        MODULE_PATH: {"get_nexthop_group_crm_budget", "calculate_neighbor_limit",
                      "get_max_flap_neighbor_number", "select_routes_to_withdraw"},
        MODULE_PATH.with_name("bgp_helpers.py"): {"nhg_crm_headroom_percent"},
        REPO_ROOT / "tests/common/utilities.py": {"wait_until"},
        REPO_ROOT / "tests/common/helpers/assertions.py": {"pytest_assert"},
    }
    now = [0]

    def advance(seconds):
        now[0] += seconds

    namespace = {
        "pytest": pytest, "argparse": argparse, "logger": Mock(spec=logging.Logger),
        "re": re, "sys": sys, "traceback": traceback,
        "time": SimpleNamespace(time=lambda: now[0], sleep=Mock(side_effect=advance)),
    }
    for path, names in sources.items():
        tree = ast.parse(path.read_text())
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


@pytest.mark.parametrize("neighbor_count", [479, 480, 481, 510])
@pytest.mark.parametrize("configured_limit", [None, 0, 1, 480, 500])
def test_max_flap_neighbor_number(scale_module, monkeypatch, neighbor_count, configured_limit):
    dut = Mock()
    dut.is_multi_asic = False
    neighbor_ecmp_routes = {peer: ["prefix{}".format(peer)] for peer in range(neighbor_count)}
    startup_routes = {
        prefixes[0]: [{"nexthops": [{"ip": "fc00::1"}, {"ip": "fc00::2"}, {"ip": "fc00::3"}]}]
        for prefixes in neighbor_ecmp_routes.values()
    }
    read_budget = Mock(return_value=(480, 960))
    monkeypatch.setitem(scale_module, "get_nexthop_group_crm_budget", read_budget)

    result = scale_module["get_max_flap_neighbor_number"](
        dut, startup_routes, neighbor_ecmp_routes, configured_limit=configured_limit
    )

    expected_limit = configured_limit if configured_limit is not None else min(neighbor_count, 480)
    assert result == expected_limit
    if configured_limit is None:
        read_budget.assert_called_once_with(dut, 5)
    else:
        read_budget.assert_not_called()


def _startup_routes(routes):
    return {
        prefix: [{'nexthops': [{'ip': peer} for peer in nexthops]}]
        for prefix, nexthops in routes.items()
    }


def _route_snapshot(group_sizes, shared_prefix=False):
    routes = {}
    offset = 0
    for group_index, size in enumerate(group_sizes):
        nexthops = range(offset, offset + size)
        for prefix_index in range(size):
            routes['group{}_prefix{}'.format(group_index, prefix_index)] = nexthops
        offset += size
    if shared_prefix:
        routes['shared_prefix'] = range(offset)
    neighbors = {peer: [prefix for prefix, nexthops in routes.items() if peer in nexthops] for peer in range(offset)}
    return _startup_routes(routes), neighbors


def _dut(sample=(2, 99, 4, 998), is_multi_asic=False, polling_interval=300):
    asic = Mock()
    asic.run_sonic_db_cli_cmd.return_value = {'stdout_lines': [str(value) for value in sample]}
    command = Mock(return_value={'stdout': 'Polling Interval: {} second(s)'.format(polling_interval)})
    return SimpleNamespace(is_multi_asic=is_multi_asic, asic_instance=Mock(return_value=asic), command=command)


@pytest.mark.parametrize('group_sizes,budget,expected', [
    pytest.param([4], (10, 6), 2, id='member-limit'),
    pytest.param([4], (1, 100), 1, id='group-limit'),
    pytest.param([4], (10, 100), 4, id='all-peers-fit'),
    pytest.param([1], (10, 100), 1, id='single-nexthop'),
    pytest.param([2], (10, 100), 2, id='two-nexthops'),
    # Full cost is 254 * 253 + 256 * 255 = 129542 members.
    pytest.param([254, 256], (510, 129542), 510, id='unequal-groups-exact-budget'),
    pytest.param([254, 256], (510, 129541), 509, id='unequal-groups-one-member-short'),
    pytest.param([254, 256], (510, 65786), 259, id='unequal-groups-partial-budget'),
    pytest.param([3, 4], (7, 8), 3, id='smaller-group-first'),
    pytest.param([4, 3], (7, 8), 2, id='larger-group-first'),
    pytest.param([3, 2, 1], (3, 6), 6, id='small-groups-keep-peer-positions'),
    pytest.param([1, 3], (0, 0), 1, id='free-withdrawal-before-exhausted-budget'),
    pytest.param([4], (0, 100), 0, id='no-groups-available'),
    pytest.param([4], (10, 2), 0, id='too-few-members-available'),
    pytest.param([], (10, 100), 0, id='no-peers'),
])
def test_crm_limit_respects_route_groups_and_peer_order(scale_module, group_sizes, budget, expected):
    routes, neighbors = _route_snapshot(group_sizes)
    assert scale_module["calculate_neighbor_limit"](routes, neighbors, *budget) == expected


@pytest.mark.parametrize('topology,group_sizes,shared_prefix,expected', [
    ('t0-isolated-d2u254s1', [254], False, 11),
    ('t0-isolated-d2u254s2', [254], False, 11),
    ('t0-isolated-d2u510', [510], False, 5),
    ('t0-isolated-d2u510s2', [254, 256], False, 11),
    ('t1-isolated-d254u2', [254], False, 11),
    ('t1-isolated-d254u2s1', [255], False, 11),
    ('t1-isolated-d254u2s2', [256], False, 11),
    ('t1-isolated-d510u2', [255, 255], True, 11),
    ('t1-isolated-d510u2s2', [256, 256], True, 11),
])
def test_estimate_for_supported_topologies(scale_module, topology, group_sizes, shared_prefix, expected):
    topo = yaml.load(
        (REPO_ROOT / 'ansible/vars' / ('topo_' + topology + '.yml')).read_text(),
        Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader)
    )
    peer_role = 'leaf' if topology.startswith('t0') else 'tor'
    peers = [name for name, config in topo['configuration'].items() if peer_role in config['properties']]
    routes, neighbors = _route_snapshot(group_sizes, shared_prefix)
    assert len(peers) == len(neighbors)
    assert scale_module["calculate_neighbor_limit"](routes, neighbors, 100, 3000) == expected


def test_shared_full_width_prefix_is_counted_once(scale_module):
    routes, neighbors = _route_snapshot([3, 3], shared_prefix=True)
    neighbors = {
        peer: ['shared_prefix'] + [prefix for prefix in prefixes if prefix != 'shared_prefix']
        for peer, prefixes in neighbors.items()
    }
    # One 5-member group plus five 2-member groups covers all six withdrawals.
    assert scale_module["calculate_neighbor_limit"](routes, neighbors, 6, 15) == 6


@pytest.mark.parametrize('first_prefix,expected', [('wide', 0), ('narrow', 1)])
def test_budget_follows_first_unused_prefix_without_searching_for_cheaper_routes(scale_module, first_prefix, expected):
    routes = _startup_routes({'wide': range(4), 'narrow': range(3), 'other': range(4)})
    other_prefix = 'narrow' if first_prefix == 'wide' else 'wide'
    neighbors = {0: [first_prefix, other_prefix], 1: ['other'], 2: ['wide'], 3: ['wide']}
    assert scale_module["calculate_neighbor_limit"](routes, neighbors, 4, 2) == expected


def test_duplicate_prefixes_are_skipped_before_charging_members(scale_module):
    routes = _startup_routes({'shared': range(3), 'wide': range(4)})
    neighbors = {0: ['shared'], 1: ['shared', 'wide'], 2: ['wide'], 3: ['wide']}
    # The second peer chooses 'wide' (3 members), exceeding the 2 remaining members.
    assert scale_module["calculate_neighbor_limit"](routes, neighbors, 4, 4) == 1


@pytest.mark.parametrize('is_multi_asic', [False, True])
@pytest.mark.parametrize('override', [0, -1, 1, 10])
def test_configured_override_is_returned_without_checking_crm(scale_module, is_multi_asic, override):
    dut = _dut(is_multi_asic=is_multi_asic)
    assert scale_module["get_max_flap_neighbor_number"](dut, {}, {}, configured_limit=override) == override
    dut.asic_instance.assert_not_called()


@pytest.mark.parametrize('group_sizes,groups,members', [([4], 0, 100), ([4], 10, 2), ([], 10, 100)])
def test_zero_estimate_skips_before_selection(scale_module, group_sizes, groups, members):
    routes, neighbors = _route_snapshot(group_sizes)
    with pytest.raises(pytest.skip.Exception, match='No route withdrawals fit'):
        scale_module["get_max_flap_neighbor_number"](
            _dut((0, groups, 0, members)), routes, neighbors, headroom_percent=0
        )


@pytest.mark.parametrize('headroom_percent,expected', [
    (0, (99, 998)), (5, (94, 948)), (25, (74, 748)), (100, (0, 0)),
])
def test_crm_refreshes_counters_and_reserves_headroom(scale_module, headroom_percent, expected):
    dut = _dut()
    assert scale_module["get_nexthop_group_crm_budget"](dut, headroom_percent) == expected
    dut.asic_instance.return_value.run_sonic_db_cli_cmd.assert_called_once_with(
        'COUNTERS_DB HMGET CRM:STATS crm_stats_nexthop_group_used '
        'crm_stats_nexthop_group_available crm_stats_nexthop_group_member_used '
        'crm_stats_nexthop_group_member_available'
    )
    assert [call.args[0] for call in dut.command.call_args_list] == [
        'crm show summary', 'crm config polling interval 1', 'crm config polling interval 300',
    ]
    scale_module['time'].sleep.assert_called_once_with(2)


@pytest.mark.parametrize('value,expected', [('0', 0), ('5', 5), ('25', 25), ('100', 100)])
def test_headroom_option_valid_percentages(scale_module, value, expected):
    assert scale_module["nhg_crm_headroom_percent"](value) == expected


@pytest.mark.parametrize('value', ['-1', '101', '2.5', 'invalid'])
def test_headroom_option_rejects_invalid_percentages(scale_module, value):
    with pytest.raises(argparse.ArgumentTypeError, match='from 0 to 100'):
        scale_module["nhg_crm_headroom_percent"](value)


@pytest.mark.parametrize('is_multi_asic,cap,expected_peers', [
    (True, None, ['z', 'a', 'b']), (True, 0, ['z', 'a', 'b']), (True, -1, ['z', 'a', 'b']),
    (True, 1, ['z']), (True, 10, ['z', 'a', 'b']), (False, 2, ['z', 'a']),
])
def test_multi_asic_and_overrides_use_original_selection_without_crm(scale_module, is_multi_asic, cap, expected_peers):
    neighbors = {'z': ['prefix0'], 'a': ['prefix1'], 'b': ['prefix2']}
    dut = _dut(is_multi_asic=is_multi_asic)
    limit = scale_module["get_max_flap_neighbor_number"](dut, {}, neighbors, configured_limit=cap)
    assert limit == cap
    assert scale_module["select_routes_to_withdraw"](neighbors, 'fc0a::ff', limit) == {
        peer: [(neighbors[peer][0], 'fc0a::ff', None)] for peer in expected_peers
    }
    dut.asic_instance.assert_not_called()


@pytest.mark.parametrize('is_multi_asic', [False, True])
def test_original_insufficient_routes_failure_is_preserved(scale_module, is_multi_asic):
    neighbors = {'z': ['prefix0'], 'a': ['prefix0'], 'b': ['prefix1'], 'c': ['prefix2']}
    routes = _startup_routes({prefix: neighbors for prefixes in neighbors.values() for prefix in prefixes})
    limit = scale_module["get_max_flap_neighbor_number"](_dut(is_multi_asic=is_multi_asic), routes, neighbors)
    with pytest.raises(pytest.fail.Exception, match='Flap neighbor count is not enough'):
        scale_module["select_routes_to_withdraw"](neighbors, 'fc0a::ff', limit)


@pytest.mark.parametrize('headroom_percent', [5, 25])
def test_single_asic_dispatch_uses_crm_budget(scale_module, monkeypatch, headroom_percent):
    dut = _dut()
    routes, neighbors = _route_snapshot([4])
    read_budget = Mock(return_value=(1, 1000))
    monkeypatch.setitem(scale_module, 'get_nexthop_group_crm_budget', read_budget)
    limit = scale_module["get_max_flap_neighbor_number"](dut, routes, neighbors, headroom_percent=headroom_percent)
    assert limit == 1
    assert scale_module["select_routes_to_withdraw"](neighbors, 'fc0a::ff', limit) == {
        0: [('group0_prefix0', 'fc0a::ff', None)]
    }
    read_budget.assert_called_once_with(dut, headroom_percent)


def test_original_prefix_order_is_preserved(scale_module):
    neighbors = {'peer': ['first', 'second'], 'peer1': ['third'], 'peer2': ['fourth']}
    assert scale_module["select_routes_to_withdraw"](neighbors, 'fc0a::ff', 1) == {
        'peer': [('first', 'fc0a::ff', None)]
    }


@pytest.mark.parametrize('sample', [[], ['', '', '', ''], [1, 100, 2, '(nil)'], [1, 100, 2, -1]])
def test_missing_or_invalid_crm_counters_fail_and_restore_interval(scale_module, sample):
    dut = _dut(sample, polling_interval=17)
    with pytest.raises(pytest.fail.Exception, match='unavailable or invalid after refresh'):
        scale_module["get_nexthop_group_crm_budget"](dut, 10)
    assert dut.asic_instance.return_value.run_sonic_db_cli_cmd.call_count == 30
    dut.command.assert_called_with('crm config polling interval 17')
    assert scale_module['time'].time() == 32


def test_crm_read_failure_times_out_and_restores_interval(scale_module):
    dut = _dut()
    dut.asic_instance.return_value.run_sonic_db_cli_cmd.side_effect = RuntimeError('database unavailable')
    with pytest.raises(pytest.fail.Exception, match='unavailable or invalid after refresh'):
        scale_module["get_nexthop_group_crm_budget"](dut, 10)
    dut.command.assert_called_with('crm config polling interval 300')


def test_missing_counters_are_retried_until_valid(scale_module):
    dut = _dut(polling_interval=17)
    read = dut.asic_instance.return_value.run_sonic_db_cli_cmd
    read.side_effect = [
        {'stdout_lines': []},
        {'stdout_lines': ['1', '100', '2', '(nil)']},
        {'stdout_lines': ['2', '99', '4', '998']},
    ]
    assert scale_module['get_nexthop_group_crm_budget'](dut, 5) == (94, 948)
    assert read.call_count == 3
    dut.command.assert_called_with('crm config polling interval 17')


def test_first_read_waits_for_refresh_even_when_stale_counters_are_numeric(scale_module):
    dut = _dut()

    def read(command):
        # The previous poll overstates capacity; the next poll updates it.
        available = 1000 if scale_module['time'].time() < 2 else 10
        return {'stdout_lines': ['2', str(available), '4', str(available)]}

    dut.asic_instance.return_value.run_sonic_db_cli_cmd.side_effect = read
    assert scale_module['get_nexthop_group_crm_budget'](dut, 0) == (10, 10)


def test_crm_read_exception_is_retried(scale_module):
    dut = _dut()
    read = dut.asic_instance.return_value.run_sonic_db_cli_cmd
    read.side_effect = [RuntimeError('database unavailable'), {'stdout_lines': ['2', '99', '4', '998']}]
    assert scale_module['get_nexthop_group_crm_budget'](dut, 0) == (99, 998)
    assert read.call_count == 2
    dut.command.assert_called_with('crm config polling interval 300')


def test_failure_to_change_interval_still_restores_original(scale_module):
    dut = _dut(polling_interval=17)
    dut.command.side_effect = [
        {'stdout': 'Polling Interval: 17 second(s)'}, RuntimeError('configuration failed'), {},
    ]
    with pytest.raises(RuntimeError, match='configuration failed'):
        scale_module['get_nexthop_group_crm_budget'](dut, 0)
    dut.command.assert_called_with('crm config polling interval 17')
    dut.asic_instance.return_value.run_sonic_db_cli_cmd.assert_not_called()


def test_unparseable_polling_interval_fails_without_changing_configuration(scale_module):
    dut = _dut()
    dut.command.return_value = {'stdout': 'Unexpected summary'}
    with pytest.raises(pytest.fail.Exception, match='Unable to determine the original CRM polling interval'):
        scale_module['get_nexthop_group_crm_budget'](dut, 0)
    dut.command.assert_called_once_with('crm show summary')
    dut.asic_instance.return_value.run_sonic_db_cli_cmd.assert_not_called()
