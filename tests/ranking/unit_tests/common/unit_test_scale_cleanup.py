import ast
from collections import Counter, namedtuple
from pathlib import Path
import random
import time
import math
from types import SimpleNamespace
from unittest import SkipTest, TestCase

import pytest


CASES = Path(__file__).resolve().parents[2] / 'cases' / 'ptf'


def _load_method(filename, class_name, method_name, namespace, base=TestCase):
    tree = ast.parse((CASES / filename).read_text(encoding='utf-8'))
    original = next(node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in original.body
                  if isinstance(node, ast.FunctionDef) and node.name == method_name)
    cls = ast.ClassDef(name=class_name, bases=[ast.Name(id='Base', ctx=ast.Load())],
                       keywords=[], body=[method], decorator_list=[])
    module = ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[]))
    namespace['Base'] = base
    exec(compile(module, filename, 'exec'), namespace)
    return namespace[class_name]()


def _topology_case(fail_next_hop=False):
    state = {'routes': {'route4': 4, 'route6': 6},
             'next_hops': {4: '10.0.0.1', 6: '2001:db8::1'},
             'neighbors': {'10.0.0.1', '2001:db8::1'}, 'rifs': {7}}
    events = []

    class Base(TestCase):
        def tearDown(self):
            events.append('base cleanup')

        def mark_test_fail(self, message):
            self.cleanup_failure = message

    def remove_route(client, route):
        del state['routes'][route]
        return 0

    def remove_next_hop(client, oid):
        events.append(('next hop', oid))
        if fail_next_hop or oid in state['routes'].values():
            return -17
        del state['next_hops'][oid]
        return 0

    def remove_neighbor(client, entry):
        events.append(('neighbor', entry.ip_address))
        if entry.ip_address in state['next_hops'].values():
            return -17
        state['neighbors'].remove(entry.ip_address)
        return 0

    def remove_rif(client, oid):
        events.append(('rif', oid))
        if state['next_hops'] or state['neighbors']:
            return -17
        state['rifs'].remove(oid)
        return 0

    namespace = {
        'sai_thrift_remove_route_entry': remove_route,
        'sai_thrift_remove_next_hop': remove_next_hop,
        'sai_thrift_remove_neighbor_entry': remove_neighbor,
        'sai_thrift_remove_router_interface': remove_rif,
        'sai_thrift_neighbor_entry_t': SimpleNamespace,
        'sai_ipaddress': lambda value: value,
        'SAI_STATUS_SUCCESS': 0,
    }
    case = _load_method('ext_sai_l3_scale_base.py', 'SaiHelperScaleL3',
                        'tearDown', namespace, Base)
    case.client = object()
    case.created_route_entries = ['route4', 'route6']
    case.nh_v4_dict = {0: {'rif': 7, 'nh': 4, 'ip': '10.0.0.1'}}
    case.nh_v6_dict = {0: {'rif': 7, 'nh': 6, 'ip': '2001:db8::1'}}
    case.rif_info = {7: {}}
    return case, state, events


def test_scale_topology_cleanup_releases_references_before_dependencies():
    case, state, events = _topology_case()

    case.tearDown()

    assert not any(state.values())
    assert case.created_route_entries == []
    assert events[-1] == 'base cleanup'


def test_scale_cleanup_failure_still_fails_and_attempts_base_cleanup():
    case, state, events = _topology_case(fail_next_hop=True)

    with pytest.raises(AssertionError, match='Failed to remove next hop'):
        case.tearDown()

    assert 'next hop' in case.cleanup_failure
    assert ('next hop', 6) in events
    assert ('rif', 7) in events
    assert events[-1] == 'base cleanup'
    assert state['next_hops']


@pytest.mark.parametrize('rif_status', [0, -17])
def test_ecmp_cleanup_failure_still_attempts_traffic_rif_and_parent(rif_status):
    events = []
    original = AssertionError('member cleanup failed')

    class Parent(TestCase):
        def tearDown(self):
            events.append('parent cleanup')

    def remove_rif(client, oid):
        events.append(('traffic rif', oid))
        return rif_status

    case = _load_method('ext_sai_l3_ecmp_scale_test.py', 'L3EcmpScaleTestBase',
                        'tearDown', {
                            'sai_thrift_remove_router_interface': remove_rif,
                            'SAI_STATUS_SUCCESS': 0,
                        }, Parent)
    case.client = object()
    case.traffic_in_rif = 7

    def fail_cleanup():
        raise original

    case._cleanup_all_ecmp_resources = fail_cleanup
    with pytest.raises(AssertionError, match='member cleanup failed') as failure:
        case.tearDown()

    assert events == [('traffic rif', 7), 'parent cleanup']
    assert case.traffic_in_rif == (None if rif_status == 0 else 7)
    assert failure.value is original or failure.value.__cause__ is original
    if rif_status:
        assert 'traffic' in str(failure.value).lower()


def _pg_case(error, phase):
    errors = iter(error if isinstance(error, list) else [error])

    def unavailable(*args, **kwargs):
        raise next(errors)

    def get_switch(client, **kwargs):
        if kwargs.get('number_of_active_ports'):
            return {'number_of_active_ports': 1,
                    'SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS': 1}
        value = SimpleNamespace(count=1, idlist=[1])
        return {'port_list': value, 'SAI_SWITCH_ATTR_PORT_LIST': value}

    def get_port(client, port, **kwargs):
        if phase == 'port':
            unavailable()
        return {'number_of_ingress_priority_groups': 1,
                'ingress_priority_group_list': SimpleNamespace(count=1, idlist=[port + 10])}

    namespace = {
        'SkipTest': SkipTest,
        'time': time,
        'math': math,
        'SAI_STATUS_SUCCESS': 0,
        'get_platform': lambda: 'brcm',
        'SAI_INGRESS_PRIORITY_GROUP_STAT_PACKETS': 0,
        'SAI_INGRESS_PRIORITY_GROUP_STAT_DROPPED_PACKETS': 1,
        'sai_thrift_get_switch_attribute': get_switch,
        'sai_thrift_get_port_attribute': get_port,
        'sai_thrift_get_ingress_priority_group_stats': unavailable,
        'sai_thrift_object_list_t': SimpleNamespace,
    }
    case = _load_method('ext_sai_counter_stress_test.py', 'CollectPGCountersTest',
                        'runTest', namespace)
    case.client = SimpleNamespace(sai_thrift_get_ingress_priority_group_stats=unavailable)
    case.status = lambda: 0
    case._read_sai_api_time = lambda: 0
    case._calc_sai_elapsed = lambda *args: 0.1
    case._report_counter_perf = lambda *args: 1
    case.record_spec = lambda *args, **kwargs: None
    case.print_time_result = lambda *args: None
    case.port_list = [1]
    case.ingress_priority_group_list = []
    case.ingress_priority_group_list_pop_id = []
    case.counter_error_count = 0
    return case


@pytest.mark.parametrize('phase', ['port', 'stats'])
def test_pg_counter_preserves_adapter_unsupported_skip(phase):
    case = _pg_case(SkipTest('SAI_STATUS_NOT_SUPPORTED'), phase)

    with pytest.raises(SkipTest, match='SAI_STATUS_NOT_SUPPORTED'):
        case.runTest()

    assert case.counter_error_count == 0


def test_pg_counter_unexpected_error_remains_a_failure():
    case = _pg_case(RuntimeError('RPC failed'), 'stats')

    with pytest.raises(AssertionError, match='No ingress priority group counters'):
        case.runTest()

    assert case.counter_error_count == 1


@pytest.mark.parametrize('phase', ['port', 'stats'])
def test_pg_counter_unsupported_does_not_mask_an_earlier_error(phase):
    case = _pg_case([RuntimeError('RPC failed'),
                     SkipTest('SAI_STATUS_NOT_SUPPORTED')], phase)
    case.port_list = [1, 2]

    try:
        case.runTest()
    except SkipTest:
        pytest.fail('Unsupported response masked an earlier RPC failure')
    except AssertionError as error:
        assert 'Counter operations failed' in str(error)
    else:
        pytest.fail('An earlier RPC failure was ignored')

    assert case.counter_error_count == 1


class _ResourcesReady(Exception):
    pass


def _counter_workload(class_name, asic_type):
    tree = ast.parse((CASES / 'ext_sai_counter_stress_test.py').read_text())
    cls = next(node for node in tree.body
               if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in cls.body
                  if isinstance(node, ast.FunctionDef) and node.name == '_run_counter_test')
    namespace = {node.id: 0 for node in ast.walk(method)
                 if isinstance(node, ast.Name) and node.id.startswith('SAI_')}
    namespace.update({'SAI_ACL_STAGE_INGRESS': 1, 'SAI_ACL_STAGE_EGRESS': 2,
                      'SAI_METER_TYPE_BYTES': 1, 'SAI_POLICER_COLOR_SOURCE_AWARE': 1,
                      'namedtuple': namedtuple, 'random': random.Random(0),
                      'get_platform': lambda: 'brcm'})
    calls = []

    def api(name):
        def invoke(*args, **kwargs):
            calls.append((name, kwargs))
            return len(calls) if name.startswith('sai_thrift_create_') else 0
        return invoke

    for node in ast.walk(method):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        name = node.func.id
        if name.startswith('sai_thrift_'):
            namespace[name] = SimpleNamespace if name.endswith('_t') else api(name)
    helper = next((node for node in tree.body
                   if isinstance(node, ast.FunctionDef)
                   and node.name == '_counter_acl_table_size'), None)
    if helper is not None:
        exec(compile(ast.Module(body=[helper], type_ignores=[]),
                     'ext_sai_counter_stress_test.py', 'exec'), namespace)
    case = _load_method('ext_sai_counter_stress_test.py', class_name,
                        '_run_counter_test', namespace)
    case.client = object()
    case.test_params = {'asic_type': asic_type} if asic_type else {}
    case.port_list = [1]
    case.status = lambda: 0
    fields = ('entries', 'members', 'tables', 'groups', 'policers', 'counters')
    case._acl_resources = {field: [] for field in fields}
    case._policer_resources = {field: [] for field in fields}

    def ready():
        raise _ResourcesReady()

    case._read_sai_api_time = ready
    with pytest.raises(_ResourcesReady):
        case._run_counter_test()
    return calls


@pytest.mark.parametrize('class_name,size,entries,resource', [
    ('CollectACLCountersTest', 512, 512, 'sai_thrift_create_acl_counter'),
    ('CollectPolicerCountersTest', 256, 100, 'sai_thrift_create_policer'),
])
@pytest.mark.parametrize('asic_type', [None, 'TD5', 'TH6'])
def test_counter_optional_size_adaptation_preserves_default_and_workload(
        class_name, size, entries, resource, asic_type):
    calls = _counter_workload(class_name, asic_type)
    tables = [kwargs for name, kwargs in calls if name == 'sai_thrift_create_acl_table']
    assert len(tables) == 1
    if asic_type == 'TD5':
        assert 'size' not in tables[0]
    else:
        assert tables[0]['size'] == size
    counts = Counter(name for name, _ in calls)
    assert counts['sai_thrift_create_acl_entry'] == entries
    assert counts[resource] == entries
