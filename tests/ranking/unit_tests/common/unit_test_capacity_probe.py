import ast
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
import time
import ipaddress

import pytest

CASES = Path(__file__).resolve().parents[2] / 'cases' / 'ptf'


def _class(filename, name, namespace, methods=None):
    tree = ast.parse((CASES / filename).read_text())
    original = next((node for node in tree.body
                     if isinstance(node, ast.ClassDef) and node.name == name), None)
    assert original is not None, '{} must be available'.format(name)
    body = [node for node in original.body
            if isinstance(node, ast.FunctionDef) and (methods is None or node.name in methods)]
    definition = ast.ClassDef(name=name, bases=[ast.Name(id='Base', ctx=ast.Load())],
                              keywords=[], body=body, decorator_list=[])
    namespace = dict(namespace, Base=TestCase)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[definition], type_ignores=[])),
                 str(CASES / filename), 'exec'), namespace)
    return namespace[name]


def _probe():
    return _class('sai_test_result.py', 'CapacityProbe', {})()


def test_capacity_requires_ten_consecutive_resource_failures():
    probe = _probe()
    assert not any(probe.observe(-4) for _ in range(9))
    assert not probe.observe(0)
    assert not any(probe.observe(-4) for _ in range(9))
    assert probe.observe(-4)
    assert probe.successful_count == 1
    assert probe.resource_failure_count == 19
    assert probe.details()['stop_reason'] == 'resource_exhausted'


def test_capacity_other_errors_do_not_count_as_resource_exhaustion():
    probe = _probe()
    for _ in range(9):
        probe.observe(-4)
    assert not probe.observe(-1)
    assert probe.error_count == 1
    assert probe.consecutive_resource_failures == 0


def _routes(count):
    return [SimpleNamespace(index=i, destination=SimpleNamespace(addr_family=i % 2))
            for i in range(count)]


def _route_case(method, statuses, use_probe=False):
    calls = []
    sequence = iter(statuses)

    def bulk(client, batch, *args, **kwargs):
        calls.append(list(batch))
        return [next(sequence) for _ in batch]

    namespace = {'time': time, 'SAI_STATUS_SUCCESS': 0,
                 'SAI_STATUS_INSUFFICIENT_RESOURCES': -4,
                 'SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR': 0,
                 'sai_thrift_bulk_create_route_entry': bulk,
                 'sai_thrift_create_route_entry': lambda *args, **kwargs: next(sequence)}
    if use_probe:
        namespace['CapacityProbe'] = type(_probe())
    methods = [method]
    if method == 'bulk_create_routes':
        methods.append('_calc_and_report_perf')
    case = _class('ext_sai_l3_scale_base.py', 'SaiHelperScaleL3', namespace, methods)()
    case.client = object()
    case.created_route_entries = []
    case._prepare_nh_list = lambda routes: [1] * len(routes)
    case.get_route_prefix = lambda route: str(route.index)
    case.expected_load_factor = 0.85
    case._spec_name = 'ipv4_route_scale'
    case.status = lambda: 0
    case._read_sai_api_time = lambda: 0
    case._calc_sai_elapsed = lambda *args: 0.1
    case.record_spec = lambda *args, **kwargs: None
    return case, calls


def test_route_capacity_counts_tail_successes_after_resource_stop():
    routes = _routes(13)
    case, calls = _route_case('bulk_create_routes_load_factor', [-4] * 10 + [0, 0, 0], True)
    passed, count = case.bulk_create_routes_load_factor(routes, 12)
    assert count == 2
    assert case.created_route_entries == routes[10:12]
    assert len(calls) == 1
    assert not passed
    assert case._route_capacity_details['attempted_count'] == 12


def test_route_capacity_rejects_non_resource_failures_and_keeps_successes():
    routes = _routes(3)
    case, _ = _route_case('bulk_create_routes_load_factor', [0, -5, 0], True)
    with pytest.raises(AssertionError, match='Non-resource'):
        case.bulk_create_routes_load_factor(routes, 3)
    assert case.created_route_entries == [routes[0], routes[2]]


def test_fixed_route_bulk_does_not_trust_global_success_over_entry_failure():
    routes = _routes(3)
    case, _ = _route_case('bulk_create_routes', [0, -4, 0])
    with pytest.raises(AssertionError, match='Failed to'):
        case.bulk_create_routes(routes, 3)
    assert case.created_route_entries == [routes[0], routes[2]]


def test_neighbor_capacity_uses_success_count_and_stops_only_after_ten_failures():
    statuses = iter([0, -4, 0] + [-4] * 10 + [0])
    calls = []

    def create(client, entry, **kwargs):
        calls.append(entry)
        return next(statuses)

    case = _class('ext_sai_l3_neighbor_scale_test.py', 'SaiHelperScaleNeighbor', {
        'CapacityProbe': type(_probe()), 'time': time, 'SAI_STATUS_SUCCESS': 0,
        'SAI_STATUS_FAILURE': -1, 'SAI_PACKET_ACTION_FORWARD': 1,
        'ipaddress': ipaddress,
        'sai_ipaddress': lambda ip: ip, 'sai_thrift_neighbor_entry_t': SimpleNamespace,
        'sai_thrift_create_neighbor_entry': create,
    }, ['_add_neighbors_bulk'])()
    case.client = object()
    case.switch_id = 1
    case._scenario = 'ipv4'
    case._created_neighbors = {}
    case.neighbor_error_count = 0
    records = []
    case.record_spec = lambda *args, **kwargs: records.append((args, kwargs))
    entries = [('10.16.0.{}'.format(i), {'rif': 1, 'mac': '00:00:00:00:00:01'})
               for i in range(14)]
    count, passed, perf = case._add_neighbors_bulk(entries, 20)
    assert count == 2
    assert passed
    assert len(calls) == 13
    assert perf > 0
    assert next(kwargs['actual_value'] for args, kwargs in records
                if args[0] == 'ipv4_neighbor') == 2


def test_nexthop_failure_releases_its_neighbor_and_never_tracks_invalid_oid():
    events = []
    case = _class('ext_sai_l3_nexthop_scale_test.py', 'SaiHelperScaleNexthop', {
        'CapacityProbe': type(_probe()), 'time': time, 'SAI_STATUS_SUCCESS': 0,
        'SAI_STATUS_FAILURE': -1, 'SAI_NULL_OBJECT_ID': 0,
        'sai_ipaddress': lambda ip: ip, 'sai_thrift_neighbor_entry_t': SimpleNamespace,
        'sai_thrift_create_neighbor_entry': lambda *args, **kwargs: 0,
        'sai_thrift_create_next_hop': lambda *args, **kwargs: 0.0,
        'sai_thrift_remove_neighbor_entry': lambda *args: events.append('remove neighbor') or 0,
    }, ['_create_nexthops'])()
    case.client = object()
    case.switch_id = 1
    case.status = lambda: 0
    case.NEXTHOP_DST_MAC = '00:00:00:00:00:01'
    case._scenario = 'ipv4'
    case._nexthop_error_count = 0
    case._nexthop_cleanup_errors = []
    case.record_spec = lambda *args, **kwargs: None
    entries = [{'rif': 1, 'ip': '10.16.0.1', 'type': 1}]
    assert case._create_nexthops(entries) == 0
    assert entries[0]['nh_id'] is None
    assert entries[0]['nbr_entry'] is None
    assert events == ['remove neighbor']
    assert case._nexthop_error_count == 1


@pytest.mark.parametrize('count,elapsed', [(0, 1.0), (1, 0.0), (1, -1.0), (1, float('nan'))])
def test_counter_measurement_requires_positive_count_and_duration(count, elapsed):
    import math
    case = _class('ext_sai_l3_scale_base.py', 'SaiHelperScaleL3',
                  {'math': math}, ['_report_counter_perf'])()
    with pytest.raises(AssertionError):
        case._report_counter_perf(count, elapsed)


def _port_counter_case(durations, stats=None):
    import math
    tree = ast.parse((CASES / 'ext_sai_counter_stress_test.py').read_text())
    namespace = {node.id: 0 for node in ast.walk(tree)
                 if isinstance(node, ast.Name) and node.id.startswith('SAI_')}
    namespace.update({'time': time, 'math': math, 'get_platform': lambda: 'brcm',
                      'sai_thrift_object_list_t': SimpleNamespace})

    def switch(client, **kwargs):
        ports = SimpleNamespace(count=1, idlist=[1])
        return {'number_of_active_ports': 1, 'SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS': 1,
                'port_list': ports, 'SAI_SWITCH_ATTR_PORT_LIST': ports}

    def get_stats(*args):
        return [0] * 31 if stats is None else stats

    namespace.update({'sai_thrift_get_switch_attribute': switch,
                      'sai_thrift_get_port_stats': get_stats})
    case = _class('ext_sai_counter_stress_test.py', 'CollectPortCountersTest',
                  namespace, ['runTest'])()
    case.client = SimpleNamespace(sai_thrift_get_port_stats=get_stats)
    case.port_list = [1]
    case.counter_error_count = 0
    case.status = lambda: 0
    case._read_sai_api_time = lambda: 0
    values = iter(durations)
    case._calc_sai_elapsed = lambda *args: next(values)
    case._report_counter_perf = lambda count, duration: duration / count
    case.print_time_result = lambda *args: None
    case.record_spec = lambda *args, **kwargs: None
    return case


def test_counter_rejects_an_invalid_sample_even_when_average_would_be_positive():
    case = _port_counter_case([0] + [0.1] * 9)
    with pytest.raises(AssertionError, match='Counter duration'):
        case.runTest()


def test_counter_short_stats_result_is_an_error():
    case = _port_counter_case([0.1] * 10, stats=[])
    with pytest.raises(AssertionError, match='Counter operations failed'):
        case.runTest()
    assert case.counter_error_count == 10


@pytest.mark.parametrize('method,api', [
    ('bulk_remove_routes', 'sai_thrift_bulk_remove_route_entry'),
    ('bulk_set_routes', 'sai_thrift_bulk_set_route_entry_attribute'),
])
def test_fixed_bulk_failures_preserve_successful_tail_and_fail(method, api):
    routes = _routes(3)
    case = _class('ext_sai_l3_scale_base.py', 'SaiHelperScaleL3', {
        'time': time, 'SAI_STATUS_SUCCESS': 0, 'SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR': 0,
        api: lambda *args, **kwargs: [0, -4, 0],
    }, [method, '_calc_and_report_perf'])()
    case.client = object()
    case.created_route_entries = list(routes)
    case._prepare_nh_list = lambda routes: [1] * len(routes)
    case.status = lambda: 0
    case._read_sai_api_time = lambda: 0
    case._calc_sai_elapsed = lambda *args: 0.1
    case._spec_name = 'ipv4_route_scale'
    records = []
    case.record_spec = lambda *args, **kwargs: records.append(kwargs)
    with pytest.raises(AssertionError, match='Failed to'):
        getattr(case, method)(routes, 3)
    assert records[0]['count'] == 2
    assert records[0]['result'] == 'ERROR'
    if method == 'bulk_remove_routes':
        assert case.created_route_entries == [routes[1]]


def test_bulk_remove_updates_the_route_ledger_without_per_entry_list_removal():
    class Ledger(list):
        scans = 0

        def __contains__(self, item):
            self.scans += 1
            return super().__contains__(item)

        def remove(self, item):
            self.scans += 1
            return super().remove(item)

    routes = _routes(8)
    case = _class('ext_sai_l3_scale_base.py', 'SaiHelperScaleL3', {
        'time': time, 'SAI_STATUS_SUCCESS': 0, 'SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR': 0,
        'sai_thrift_bulk_remove_route_entry': lambda client, batch, *args: [0] * len(batch),
    }, ['bulk_remove_routes', '_calc_and_report_perf'])()
    case.client = object()
    case.created_route_entries = Ledger(routes)
    ledger = case.created_route_entries
    case._read_sai_api_time = lambda: 0
    case._calc_sai_elapsed = lambda *args: 0.1
    case._spec_name = 'ipv4_route_scale'
    case.record_spec = lambda *args, **kwargs: None

    assert case.bulk_remove_routes(routes, 3) > 0
    assert ledger == []
    assert ledger.scans == 0


def _ecmp_route_case(statuses):
    case = _class('ext_sai_l3_ecmp_scale_test.py', 'L3EcmpScaleTestBase', {
        'CapacityProbe': type(_probe()), 'time': time,
        'SAI_STATUS_SUCCESS': 0, 'SAI_STATUS_FAILURE': -1,
        'SAI_STATUS_INSUFFICIENT_RESOURCES': -4,
        'SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR': 0,
        'sai_thrift_bulk_create_route_entry': lambda *args, **kwargs: statuses,
    }, ['create_routes', '_bulk_statuses', '_record_capacity_result'])()
    case.client = object()
    case.test_routes = []
    case.route_nh_map = {}
    case.support_route_bulk_api = True
    case.bulk_size = len(statuses)
    case.status = lambda: 0
    case.get_route_prefix = lambda route: str(route.index)
    case.record_spec = lambda *args, **kwargs: None
    return case


def test_ecmp_fixed_route_workload_rejects_resource_failure_and_tracks_successes():
    case = _ecmp_route_case([0, -4, 0])
    routes = _routes(3)
    with pytest.raises(AssertionError, match='Fixed route workload'):
        case.create_routes(routes, [5] * 3)
    assert case.test_routes == [routes[0], routes[2]]
    assert case.route_nh_map == {'0': 5, '2': 5}


def test_ecmp_capacity_route_tracks_batch_tail_after_exhaustion():
    case = _ecmp_route_case([-4] * 10 + [0, 0])
    routes = _routes(12)
    case.create_routes(routes, [5] * 12, capacity_mode=True)
    assert case.test_routes == routes[10:]
    assert case.route_nh_map == {'10': 5, '11': 5}


def test_incomplete_bulk_statuses_preserve_known_successes_and_fail():
    routes = _routes(3)
    case = _ecmp_route_case([0, 0])
    case.bulk_size = 3
    with pytest.raises(AssertionError, match='Incomplete bulk'):
        case.create_routes(routes, [5] * 3)
    assert case.test_routes == routes[:2]
