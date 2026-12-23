"""Exercise benchmark setup and cleanup without gNMI or DUT fixtures."""
import ast
from contextlib import contextmanager, ExitStack, redirect_stdout
import fnmatch
import io
import ipaddress
import logging
from pathlib import Path
import shlex
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock
import uuid

import pytest


BENCHMARK_DIR = Path(__file__).resolve().parents[2] / 'gnmi_benchmark'


def load_definitions(filename, names, namespace):
    path = BENCHMARK_DIR / filename
    definitions = []
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names:
            node.decorator_list = [decorator for decorator in node.decorator_list
                                   if isinstance(decorator, ast.Name) and decorator.id == 'contextmanager']
            definitions.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in names for target in node.targets):
            definitions.append(node)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


@pytest.fixture
def helpers():
    return load_definitions('helpers.py', {
        'BYPASS_METADATA', '_REDIS_CLEANUP_CLIENT', 'BenchmarkCleanupError', 'route_resources',
        '_remove_routes', '_restore_config', '_run_cleanup_command',
    }, {
        'contextmanager': contextmanager, 'ExitStack': ExitStack, 'ipaddress': ipaddress,
        'shlex': shlex, 'uuid': uuid, 'apply_gcu_patch': Mock(), 'build_native_set_request': Mock(),
        'gnmi_pb2': SimpleNamespace(GetRequest=Mock(ALL=0, JSON_IETF=1)),
    })


@pytest.fixture
def dut_redis(monkeypatch):
    pool = Mock(name='native_pool')
    client = Mock()
    client.scan_iter.return_value = iter(())
    redis = ModuleType('redis')
    redis.Redis = Mock(return_value=client)
    package = ModuleType('swsscommon')
    package.__path__ = []
    auth = ModuleType('swsscommon.redis')
    auth.connection_pool = Mock(return_value=pool)
    for name, module in [('redis', redis), ('swsscommon', package), ('swsscommon.redis', auth)]:
        monkeypatch.setitem(sys.modules, name, module)

    def shell(command, **kwargs):
        args = shlex.split(command)
        if args[:2] != ['python3', '-c']:
            return {'rc': 0}
        assert kwargs == {'module_ignore_errors': True}
        output = io.StringIO()
        try:
            with redirect_stdout(output):
                exec(compile(args[2], '<DUT Redis command>', 'exec'), {})
        except Exception as error:
            return {'rc': 1, 'stderr': str(error)}
        return {'rc': 0, 'stdout': output.getvalue()}

    host = Mock(is_multi_asic=False)
    host.shell.side_effect = shell
    host.get_running_config_facts.return_value = {'LOOPBACK_INTERFACE': {'Loopback0': {'192.0.2.1/32': {}}}}
    return SimpleNamespace(host=host, client=client, redis=redis, auth=auth, pool=pool)


def test_cleanup_uses_local_login_and_preserves_unrelated_keys(helpers, dut_redis):
    keys = {'VNET_ROUTE_TUNNEL|Test_0|1/32', 'VNET_ROUTE_TUNNEL|Test_1|2/32',
            'VNET|Test_0', 'VXLAN_TUNNEL|TunnelTest',
            'VNET_ROUTE_TUNNEL|Other_0|1/32', 'VNET|Other_0', 'VXLAN_TUNNEL|Other'}
    unrelated = {key for key in keys if 'Other' in key}
    dut_redis.client.scan_iter.side_effect = lambda match: iter(
        sorted(key for key in keys if fnmatch.fnmatchcase(key, match)))
    dut_redis.client.delete.side_effect = lambda *names: keys.difference_update(names)

    helpers['_remove_routes'](dut_redis.host, 'Test', 'TunnelTest')

    dut_redis.auth.connection_pool.assert_called_once_with(
        unix_socket_path='/var/run/redis/redis.sock', db=4, authenticate=True)
    dut_redis.redis.Redis.assert_called_once_with(connection_pool=dut_redis.pool)
    assert keys == unrelated


@pytest.mark.parametrize('failure', ['missing_package', 'missing_credential', 'inaccessible_socket'])
def test_preflight_failure_prevents_benchmark_mutations(helpers, dut_redis, monkeypatch, failure):
    if failure == 'missing_package':
        monkeypatch.delitem(sys.modules, 'swsscommon.redis')
    elif failure == 'missing_credential':
        dut_redis.auth.connection_pool.side_effect = RuntimeError('missing selected credential')
    else:
        dut_redis.client.scan_iter.side_effect = RuntimeError('socket unavailable')
    stub = Mock()

    with pytest.raises(helpers['BenchmarkCleanupError'], match='Unable to check the benchmark Redis cleanup client'):
        with helpers['route_resources'](dut_redis.host, {1: 1}, 1, stub, 30):
            pytest.fail("preflight allowed the benchmark to run")

    # No configuration backup, GCU change or route preload followed the failed Redis check.
    assert dut_redis.host.shell.call_count == 1
    dut_redis.host.get_running_config_facts.assert_not_called()
    helpers['apply_gcu_patch'].assert_not_called()
    stub.Set.assert_not_called()


def test_route_preload_checks_client_and_restores_config_after_cleanup_failure(helpers, dut_redis):
    dut_redis.client.scan_iter.side_effect = lambda match: iter(())
    dut_redis.client.delete.side_effect = RuntimeError('Redis rejected deletion')
    response = SimpleNamespace(message=SimpleNamespace(code=0), response=[])
    stub = Mock()
    stub.Set.return_value = response

    with pytest.raises(helpers['BenchmarkCleanupError'], match='Redis rejected deletion'):
        with helpers['route_resources'](dut_redis.host, {1: 1}, 1, stub, 30):
            dut_redis.auth.connection_pool.assert_called_once_with(
                unix_socket_path='/var/run/redis/redis.sock', db=4, authenticate=True)
            dut_redis.client.scan_iter.assert_called_once_with(match='VNET_ROUTE_TUNNEL|*')
            helpers['apply_gcu_patch'].assert_called_once()
            stub.Set.assert_called_once()

    assert dut_redis.auth.connection_pool.call_count == 2
    assert dut_redis.host.shell.call_args.args[0].startswith('cp -a --remove-destination')


@pytest.mark.parametrize('transport_error', [False, True])
def test_cleanup_reports_failed_dut_command(helpers, transport_error):
    host = Mock()
    if transport_error:
        host.shell.side_effect = RuntimeError('DUT unreachable')
    else:
        host.shell.return_value = {'rc': 1, 'stderr': 'DUT unreachable'}

    with pytest.raises(helpers['BenchmarkCleanupError'],
                       match='Unable to remove generated benchmark routes.*unreachable'):
        helpers['_remove_routes'](host, 'Test', 'TunnelTest')


def test_failed_cleanup_skips_later_cases_and_module_recovery_still_runs(helpers):
    failure_type = helpers['BenchmarkCleanupError']
    host = Mock(hostname='dut', facts={'hwsku': 'Cisco-8102'})
    config_reload = Mock()
    restore = Mock()
    namespace = load_definitions('test_gnmi_benchmark.py', {
        'benchmark_cleanup_failures', 'benchmark_recovery', 'test_gnmi_benchmark',
    }, {
        'BenchmarkCleanupError': failure_type, 'BenchmarkReport': Mock(), '_restore_config': restore,
        'config_reload': config_reload, 'logger': logging.getLogger(__name__), 'pytest': pytest,
        'pytest_require': Mock(), 'uuid': uuid,
    })
    duthosts = {'dut': host}
    recovery = namespace['benchmark_recovery'](duthosts, 'dut', None)
    request = Mock()
    request.getfixturevalue.side_effect = [next(recovery), SimpleNamespace(transport='tls', pygnmi_client=object())]
    runner = Mock()
    runner.return_value.run.side_effect = failure_type('could not remove generated routes')
    blaster = Mock(return_value=SimpleNamespace(hwsku_prefixes=('Cisco-8102',)))
    failures = namespace['benchmark_cleanup_failures']()
    benchmark = namespace['test_gnmi_benchmark']

    with pytest.raises(failure_type, match='could not remove generated routes'):
        benchmark(runner, blaster, duthosts, 'dut', request, failures)
    request.reset_mock()
    with pytest.raises(pytest.skip.Exception, match='could not remove generated routes'):
        benchmark(runner, blaster, duthosts, 'dut', request, failures)

    runner.assert_called_once()
    blaster.assert_called_once()
    request.getfixturevalue.assert_not_called()
    with pytest.raises(StopIteration):
        next(recovery)
    restore.assert_called_once()
    config_reload.assert_called_once_with(
        host, config_source='config_db', safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
