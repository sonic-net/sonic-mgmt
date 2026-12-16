"""Exercise local socket and chassis TCP commands without DUT fixtures."""

import ast
import logging
from pathlib import Path
from types import MethodType, SimpleNamespace
from unittest.mock import Mock, call

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load_function(relative, name, class_name=None):
    source = ROOT / relative
    body = ast.parse(source.read_text()).body
    if class_name:
        body = next(node for node in body if isinstance(node, ast.ClassDef) and node.name == class_name).body
    function = next(node for node in body if isinstance(node, ast.FunctionDef) and node.name == name)
    namespace = {}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), 'exec'), namespace)
    return namespace[name]


@pytest.mark.parametrize('use_tcp', [False, True])
def test_host_command_preserves_explicit_transport(use_tcp):
    method = load_function('common/devices/sonic.py', 'run_sonic_db_cli_cmd', 'SonicHost')
    host = SimpleNamespace(command=Mock(return_value={'stdout': 'PONG'}))
    database = 'CHASSIS_APP_DB' if use_tcp else 'CONFIG_DB'
    assert method(host, database + ' PING', use_tcp=use_tcp) == {'stdout': 'PONG'}
    expected = 'sonic-db-cli ' + ('' if use_tcp else '-s ') + database + ' PING'
    host.command.assert_called_once_with(expected, verbose=False)


@pytest.mark.parametrize('use_tcp,authenticate', [(False, False), (False, True), (True, False)])
def test_asic_command_preserves_namespace_transport_and_writer_opt_in(use_tcp, authenticate):
    method = load_function('common/devices/sonic_asic.py', 'run_sonic_db_cli_cmd', 'SonicAsic')
    host = SimpleNamespace(sonichost=SimpleNamespace(command=Mock()),
                           sonic_db_cli='sonic-db-cli -s -n asic3', cli_ns_option='-n asic3')
    command = 'STATE_DB HSET key field value' if authenticate else 'STATE_DB PING'
    method(host, command, use_tcp=use_tcp, authenticate=authenticate)
    prefix = 'sonic-db-cli -n asic3' if use_tcp else 'sonic-db-cli -s -n asic3'
    if authenticate:
        prefix += ' --authenticate'
    host.sonichost.command.assert_called_once_with(prefix + ' ' + command, verbose=False)


@pytest.mark.parametrize('asic,cli', [
    (None, ['sonic-db-cli', '-s']),
    ('asic3', ['sudo', 'sonic-db-cli', '-s', '-n', 'asic3']),
])
def test_snappi_counter_reads_use_the_selected_socket(asic, cli):
    get_pg_dropped_packets = load_function('common/snappi_tests/common_helpers.py', 'get_pg_dropped_packets')
    duthost = Mock()
    duthost.command.side_effect = [{'stdout_lines': ['oid:0x123']}, {'stdout_lines': ['12']}]
    assert get_pg_dropped_packets(duthost, 'Ethernet4', 3, asic) == 12
    assert duthost.command.call_args_list == [
        call(argv=cli + ['COUNTERS_DB', 'HGET', 'COUNTERS_QUEUE_NAME_MAP', 'Ethernet4:3']),
        call(argv=cli + ['COUNTERS_DB', 'HGET', 'COUNTERS:oid:0x123', 'SAI_QUEUE_STAT_DROPPED_PACKETS']),
    ]


@pytest.mark.parametrize('name,peer_addr', [
    ('test_bgpmon_v4', '192.0.2.10'),
    ('test_bgpmon_v6', '2001:db8::10'),
])
def test_bgpmon_cleanup_authenticates_on_selected_asic(name, peer_addr):
    source = ROOT / 'bgp/test_bgpmon.py'
    tree = ast.parse(source.read_text())
    bgp_test = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
    cleanup = next(
        stmt for node in bgp_test.body if isinstance(node, ast.Try)
        for stmt in node.finalbody if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
        and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == 'run_sonic_db_cli_cmd'
    )
    asichost, duthost = Mock(), Mock()
    namespace = {'asichost': asichost, 'duthost': duthost, 'peer_addr': peer_addr}
    exec(compile(ast.Module(body=[cleanup], type_ignores=[]), str(source), 'exec'), namespace)
    asichost.run_sonic_db_cli_cmd.assert_called_once_with(
        "CONFIG_DB del 'BGP_MONITORS|{}'".format(peer_addr), authenticate=True)
    duthost.run_sonic_db_cli_cmd.assert_not_called()


@pytest.mark.parametrize('class_name,database,use_tcp', [('SonicDbCli', 'APPL_DB', False),
                                                         ('VoqDbCli', 'CHASSIS_APP_DB', True)])
def test_database_helpers_keep_chassis_on_tcp(class_name, database, use_tcp):
    source = ROOT / 'common/helpers/sonic_db.py'
    tree = ast.parse(source.read_text())
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
               and node.name in ('SonicDbCli', 'VoqDbCli')]
    namespace = {'logger': logging.getLogger(__name__)}
    exec(compile(ast.Module(body=classes, type_ignores=[]), str(source), 'exec'), namespace)
    command = Mock(return_value={'stdout': 'PONG', 'stdout_lines': ['PONG']})
    host = SimpleNamespace(command=command)
    host.run_sonic_db_cli_cmd = MethodType(
        load_function('common/devices/sonic.py', 'run_sonic_db_cli_cmd', 'SonicHost'), host)
    helper = namespace[class_name].__new__(namespace[class_name])
    helper.host, helper.database = host, database
    helper._run_and_raise(helper._cli_prefix() + 'PING')
    argv = command.call_args.args[0].split()
    assert argv == ['sonic-db-cli'] + ([] if use_tcp else ['-s']) + [database, 'PING']
