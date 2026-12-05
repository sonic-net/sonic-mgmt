import ast
import ipaddress
from pathlib import Path
import random
from types import SimpleNamespace
from unittest import TestCase

import pytest


SOURCE = (Path(__file__).resolve().parents[2] / 'cases' / 'ptf' /
          'ext_sai_l3_ecmp_scale_test.py')


def _case(class_name, method_name, namespace=None):
    tree = ast.parse(SOURCE.read_text(encoding='utf-8'))
    original = next(node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in original.body
                  if isinstance(node, ast.FunctionDef) and node.name == method_name)
    cls = ast.ClassDef(name=class_name, bases=[ast.Name(id='Base', ctx=ast.Load())],
                       keywords=[], body=[method], decorator_list=[])
    module = ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[]))
    namespace = dict(namespace or {}, Base=TestCase)
    exec(compile(module, str(SOURCE), 'exec'), namespace)
    return namespace[class_name]()


@pytest.mark.parametrize('ipv6', [False, True])
def test_ecmp_probes_preserve_packet_count_and_vary_ipv6_hash_inputs(ipv6):
    packets = []
    namespace = {
        'ipaddress': ipaddress,
        'random': SimpleNamespace(
            sample=lambda pool, count: list(pool)[:count], Random=random.Random),
        'time': SimpleNamespace(sleep=lambda seconds: None),
        'ROUTER_MAC': '00:77:66:55:44:00',
        'clear_counter': lambda *args: None,
        'sai_thrift_clear_port_stats': object(),
        'sai_thrift_get_next_hop_group_member_attribute':
            lambda client, member, **kwargs: {'next_hop_id': member + 100},
        'SAI_PORT_STAT_IF_OUT_UCAST_PKTS': 0,
        'simple_tcpv6_packet': lambda **kwargs: kwargs,
        'simple_tcp_packet': lambda **kwargs: kwargs,
        'send_packet': lambda case, port, packet: packets.append(packet),
    }
    case = _case('L3EcmpScaleTestBase', 'verify_ecmp_traffic', namespace)
    case.port_list = [10, 11]
    case.dev_port25 = 25
    case.client = SimpleNamespace(
        sai_thrift_get_port_stats=lambda *args: [len(packets) // 2])
    case.group_to_members = {99: [201, 202]}
    next_hops = {0: {'nh': 301, 'port': 0}, 1: {'nh': 302, 'port': 1}}
    case.nh_v4_dict = next_hops
    case.nh_v6_dict = next_hops
    prefixes = (['1000:0:{:x}::/56'.format(i * 256) for i in range(100)]
                if ipv6 else ['10.0.{}.0/24'.format(i) for i in range(100)])
    case.route_nh_map = dict.fromkeys(prefixes, 99)

    assert case.verify_ecmp_traffic(candidate_prefixes=prefixes)

    assert len(packets) == 1000
    if ipv6:
        # Some ASIC hash configurations fold IPv6 addresses into their low bits.
        # Different /56 routes must still provide distinct flows in that view.
        keys = {(int(ipaddress.IPv6Address(packet['ipv6_src'])) & 0xffffffff,
                 int(ipaddress.IPv6Address(packet['ipv6_dst'])) & 0xffffffff,
                 packet.get('tcp_sport', 1234), packet.get('tcp_dport', 80))
                for packet in packets}
        assert len(keys) == len(packets)
        assert all(ipaddress.IPv6Address(packet['ipv6_src']) in
                   ipaddress.IPv6Network('2001:db8::/64') for packet in packets)
    else:
        assert all(packet['ip_src'] == '192.168.0.1' for packet in packets)
        assert all('tcp_sport' not in packet for packet in packets)


def _flap_case(ip_version, fail_traffic=False, fail_summary=False):
    events = []
    case = _case('L3IPv{}EcmpRouteFlapTest'.format(ip_version), 'runTest')
    case.init_group_count = 6
    case.init_member_count = 96
    case.fg_route_prefix_to_group_idx = {'prefix': 0}
    case._create_background_topology = lambda: True
    case._create_background_ecmp = lambda *args: [10]
    case._build_foreground_groups = lambda: [(20, [])]
    case._create_foreground_routes = lambda *args: None
    case._create_background_routes = lambda *args: None
    case._simulate_nh_down = lambda *args: None
    case._simulate_nh_up_restore_full = lambda: None
    case._cleanup_flap_resources = lambda: events.append('cleanup')

    def verify(**kwargs):
        if fail_traffic:
            raise AssertionError('original traffic failure')
        return True

    def report():
        events.append('summary')
        if fail_traffic or fail_summary:
            raise AssertionError('Missing route-flap performance measurements')

    case.verify_ecmp_traffic = verify
    case._report_route_flap_performance_summary = report
    return case, events


@pytest.mark.parametrize('ip_version', [4, 6])
def test_route_flap_preserves_primary_failure_after_cleanup(ip_version):
    case, events = _flap_case(ip_version, fail_traffic=True)

    with pytest.raises(AssertionError, match='original traffic failure'):
        case.runTest()

    assert events == ['cleanup']


@pytest.mark.parametrize('ip_version', [4, 6])
@pytest.mark.parametrize('fail_summary', [False, True])
def test_route_flap_still_validates_measurements_after_successful_cleanup(
        ip_version, fail_summary):
    case, events = _flap_case(ip_version, fail_summary=fail_summary)

    if fail_summary:
        with pytest.raises(AssertionError, match='Missing route-flap'):
            case.runTest()
    else:
        case.runTest()

    assert events == ['cleanup', 'summary']
