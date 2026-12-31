"""Exercise controller and sanity paths without loading DUT fixtures or starting Ansible."""
import ast
import hashlib
import importlib.util
import json
import logging
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest


COMMON = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("native_first_boot", COMMON / "native_first_boot.py")
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)


def definition(path, name, **dependencies):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), dependencies)
    return dependencies[name]


@pytest.fixture
def case():
    v4, v6 = "192.0.2.1", "2001:db8::2"
    host, vm, pc = "dut", "neighbor", "PortChannel101"
    props = {'topology': {'VMs': {vm: {'vlans': [0]}}},
             'configuration': {vm: {'interfaces': {'Port-Channel1': {'ipv4': v4 + '/31', 'ipv6': v6 + '/126'}}}}}
    topo = {'type': 't0', 'name': 't0', 'ptf_map': {'0': {'0': 7}}, 'properties': props}
    bed = {'conf-name': 'bed', 'duts': [host], 'topo': topo}
    identity = {'asic_type': 'vs', 'num_asic': 1, 'hwsku': 'sku'}
    facts = {'inventory_hostname': host, 'minigraph_hostname': host, 'minigraph_hwsku': 'sku',
             'minigraph_interfaces': [], 'minigraph_port_indices': {'Ethernet0': 0},
             'minigraph_portchannels': {pc: {'members': ['Ethernet0']}},
             'minigraph_portchannel_interfaces': [{'attachto': pc, 'peer_addr': a} for a in (v4, v6)],
             'minigraph_neighbors': {'Ethernet0': {'name': vm, 'port': 'Ethernet1'}},
             'minigraph_bgp': [{'name': vm, 'addr': a} for a in (v4, v6)],
             'minigraph_lo_interfaces': [{'name': 'Loopback0', 'addr': '192.0.2.100'}]}
    bundle = {'schema_version': 1, 'hosts': {host: {'default': {'ansible_facts': facts}}},
              'metadata': {'testbed': 'bed', 'duts': [host], 'ptf_map': {'0': 7}}}
    return SimpleNamespace(bundle=bundle, bed=bed, facts=facts, identity=identity, peers=(v4, v6))


def test_bundle_pin_and_schema(case):
    for version in (1, 2):
        wire = json.dumps(dict(case.bundle, schema_version=version)).encode()
        digest = hashlib.sha256(wire).hexdigest()
        with patch.object(Path, 'read_bytes', return_value=wire):
            with pytest.raises(ValueError, match="SHA-256"):
                native.read_first_boot_bundle('facts.json', '0' * 64)
            if version == 1:
                assert native.read_first_boot_bundle('facts.json', digest) == case.bundle
            else:
                with pytest.raises(ValueError, match="version 1"):
                    native.read_first_boot_bundle('facts.json', digest)


@pytest.mark.parametrize("change", ["bed", "dut", "sku", "map", "missing_peer", "missing_interface", "wrong_wire",
                                    "loopback_override"])
def test_wrong_context_or_incomplete_topology(case, change):
    if change == "bed":
        case.bed['conf-name'] = 'other-bed'
    elif change == "dut":
        case.bed['duts'] = ['another-dut']
    elif change == "sku":
        case.identity['hwsku'] = 'another-sku'
    elif change == "map":
        case.bundle['metadata']['ptf_map']['0'] = 0
    elif change == "missing_peer":
        case.facts['minigraph_bgp'].pop()
    elif change == "missing_interface":
        case.facts['minigraph_portchannel_interfaces'].pop()
    elif change == "wrong_wire":
        case.facts['minigraph_neighbors']['Ethernet0']['name'] = 'other-neighbor'
    else:
        case.bed['topo']['properties']['topology']['DUT'] = {'loopback': {'ipv4': ['192.0.2.99/32']}}
    with pytest.raises(ValueError):
        native.first_boot_facts(case.bundle, case.bed, "dut", case.identity)


def test_collection_does_not_reuse_legacy_facts(case):
    path = COMMON / "plugins" / "conditional_mark" / "__init__.py"
    config = Mock()
    config.native_first_boot_bundle = case.bundle
    config.option.testbed = 'bed'
    config.option.customize_inventory_file = 'inventory'
    config.getoption.side_effect = lambda name, default: default
    session = SimpleNamespace(config=config)
    cache = config.cache
    cache.get.return_value = {'minigraph_neighbors': {'stale': {}}}
    raw = Mock(side_effect=AssertionError("native collection read minigraph"))
    load = definition(path, 'load_basic_facts', logger=logging.getLogger(__name__),
                      get_testbed_info=lambda _: SimpleNamespace(testbed_topo={'bed': case.bed}),
                      get_http_proxies=lambda _: {}, load_dut_basic_facts=lambda *_: case.identity,
                      load_config_facts=lambda *_: {}, load_switch_capabilities_facts=lambda *_: {},
                      first_boot_facts=native.first_boot_facts, load_minigraph_facts=raw)
    get = definition(path, 'get_basic_facts', get_dut_name=lambda _: 'dut', load_basic_facts=load)
    assert get(session)['minigraph_neighbors'] == case.facts['minigraph_neighbors']
    cache.get.assert_not_called()
    raw.assert_not_called()
    assert all(call.args[0] == 'PROXIES' for call in cache.set.call_args_list)
    del config.native_first_boot_bundle
    assert get(session) == {'minigraph_neighbors': {'stale': {}}}


@pytest.mark.parametrize("fault", [None, "down", "missing_v6", "no_v6_route", "wrong_router_id", "ipv6_only"])
def test_native_bgp_never_repairs(case, fault):
    result, dut = run_bgp(case, fault, native_mode=True)
    assert result['failed'] is (fault is not None)
    if fault == 'missing_v6':
        assert result['peer_set']['missing'] == [case.peers[1]]
    if fault == 'no_v6_route':
        assert result['bgp']['no_v6_default_route']
    if fault in ('wrong_router_id', 'ipv6_only'):
        assert result['expected_router_id'] == '192.0.2.100'
    dut.command.assert_not_called()
    dut.get_extended_minigraph_facts.assert_not_called()


def test_legacy_bgp_preserves_existing_recovery(case):
    result, dut = run_bgp(case, 'down', native_mode=False)
    assert result['failed'] is False
    dut.command.assert_called_once_with("systemctl restart bgp.service")
    dut.get_extended_minigraph_facts.assert_called_once_with(case.bed)


@pytest.mark.parametrize("policy", ["legacy", "golden_native"])
@pytest.mark.parametrize("backup_present", [False, True])
def test_golden_backup_setup(policy, backup_present):
    dut = Mock()
    request = SimpleNamespace(config=SimpleNamespace(getoption=lambda _: policy))
    fixture = definition(COMMON.parent / 'conftest.py', 'restore_golden_config_db', pytest=pytest,
                         file_exists_on_dut=lambda *_: backup_present, logger=logging.getLogger(__name__),
                         GOLDEN_CONFIG_DB_PATH_ORI='backup', GOLDEN_CONFIG_DB_PATH='golden')
    if backup_present and policy == 'golden_native':
        with pytest.raises(pytest.fail.Exception, match="refusing to restore"):
            list(fixture(dut, request))
    else:
        assert list(fixture(dut, request)) == [None]
    if backup_present and policy == 'legacy':
        dut.shell.assert_called_once_with("cp backup golden")
    else:
        dut.shell.assert_not_called()


def run_bgp(case, fault, native_mode):
    dut = Mock(hostname='dut', is_multi_asic=False, facts=case.identity)
    dut.sonic_basic_facts.return_value = {'ansible_facts': {'basic_facts': case.identity}}
    dut.get_networking_uptime.return_value = timedelta(hours=1)
    dut.get_facts.return_value = case.identity
    dut.num_asics.return_value = 1
    neighbors = {a: {'ip_version': ip_address(a).version, 'state': 'established'} for a in case.peers}
    if fault == 'down':
        neighbors[case.peers[0]]['state'] = 'idle'
    if fault == 'missing_v6':
        del neighbors[case.peers[1]]
    dut.bgp_facts.return_value = [{'ansible_facts': {'bgp_neighbors': neighbors}}]
    dut.command.side_effect = lambda _: neighbors[case.peers[0]].update(state='established')

    def shell(cmd, **kwargs):
        if cmd.startswith('vtysh'):
            summary = {family: {'routerId': '192.0.2.100'} for family in ('ipv4Unicast', 'ipv6Unicast')}
            if fault == 'wrong_router_id':
                summary['ipv6Unicast']['routerId'] = '192.0.2.99'
            if fault == 'ipv6_only':
                del summary['ipv4Unicast']
            return {'rc': 0, 'stdout': json.dumps(summary)}
        prefix = '::/0' if 'ipv6' in cmd else '0.0.0.0/0'
        routes = {} if prefix == '::/0' and fault == 'no_v6_route' else {prefix: [{'protocol': 'bgp'}]}
        return {'rc': 0, 'stdout': json.dumps(routes)}

    def parallel(fn, args, kwargs, nodes, **options):
        results = {}
        fn(node=nodes[0], results=results)
        return results

    dut.shell.side_effect = shell
    fixture = definition(COMMON / 'plugins' / 'sanity_check' / 'checks.py', 'check_bgp', parallel_run=parallel,
                         first_boot_facts=native.first_boot_facts,
                         native_router_ids_match=native.native_router_ids_match,
                         check_bgp_router_id=lambda *_: True, wait_until=lambda t, i, d, fn, *a: fn(*a),
                         ip_address=ip_address, json=json, logger=logging.getLogger(__name__),
                         reset_ansible_local_tmp=lambda fn: fn, SYSTEM_STABILIZE_MAX_TIME=300)
    config = SimpleNamespace(native_first_boot_bundle=case.bundle) if native_mode else SimpleNamespace()
    return fixture(SimpleNamespace(frontend_nodes=[dut]), case.bed, SimpleNamespace(config=config))()[0], dut
