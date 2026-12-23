"""Exercise Redis callers missed by the platform migration and techsupport matching."""

import ast
from collections import defaultdict
import json
import logging
from pathlib import Path
import re
import shlex
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


TESTS = Path(__file__).resolve().parents[2]
LOGGER = logging.getLogger(__name__)


def load(relative, names, namespace):
    path = TESTS / relative
    nodes = []
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names:
            node.decorator_list = []
            nodes.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in names for target in node.targets):
            nodes.append(node)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


def test_hft_cleanup_and_acknowledgement_use_the_local_reader():
    host = Mock()
    states = iter(['stopping', 'disabled'])

    def command(value=None, *, argv=None):
        if argv and argv[0] == 'sonic-db-cli':
            assert argv[:5] == ['sonic-db-cli', '-s', 'STATE_DB', 'HGET', 'FEATURE|hft']
            return {'stdout': 'local' if argv[-1] == 'current_owner' else next(states)}
        if argv and argv[:3] == ['docker', 'ps', '-aq']:
            return {'stdout': 'container-id'}
        if value and value.startswith('systemctl show'):
            return {'stdout': 'inactive'}
        return {'stdout': ''}

    def wait(timeout, interval, delay, callback):
        assert (timeout, interval, delay) == (60, 2, 0)
        assert callback() is False
        return callback()

    host.command.side_effect = command
    ns = load('high_frequency_telemetry/conftest.py', {'_remove_hft_container', '_wait_hft_state'},
              {'pytest': pytest, 'wait_until': wait})
    ns['_remove_hft_container'](host)
    ns['_wait_hft_state'](host, 'disabled')
    host.command.assert_any_call('/usr/local/bin/container stop hft')
    host.command.assert_any_call(argv=['docker', 'rm', '-f', 'container-id'])


@pytest.mark.parametrize('method', [
    'test_no_sfp_entries_in_temperature_info', 'test_platform_sensors_still_in_temperature_info',
])
def test_platform_sensor_checks_keep_host_state_db_and_validate_results(method):
    ns = load('platform_tests/test_sfp_thermal_state_db.py', {'TestSfpThermalStateDb'},
              {'logger': LOGGER, 'pytest': pytest,
               'pytest_assert': lambda condition, message: condition or pytest.fail(message)})
    obj = ns['TestSfpThermalStateDb']()
    obj._get_sfp_ports_with_dom_temperature = Mock(return_value=['Ethernet0'])
    obj._get_sfp_sensor_names = Mock(return_value={'xSFP module 1 Temp'})
    host = Mock()

    def shell(command, **kwargs):
        if 'supervisorctl' in command:
            return {'rc': 0, 'stdout': 'thermalctld RUNNING'}
        assert shlex.split(command) == ['sonic-db-cli', '-s', 'STATE_DB', 'KEYS', 'TEMPERATURE_INFO|*']
        return {'rc': 0, 'stdout': 'TEMPERATURE_INFO|CPU\nTEMPERATURE_INFO|ASIC'}

    host.shell.side_effect = shell
    getattr(obj, method)({'dut': host}, 'dut')
    obj._get_sfp_ports_with_dom_temperature.assert_called_once_with(host)


@pytest.mark.parametrize('entries,expected', [
    ({}, {}),
    ({'VNET_ROUTE_TUNNEL_TABLE|Vnet1|10.0.0.1/32': {'value': {'state': 'active'}}},
     {'10.0.0.1/32': 'active'}),
    ({'VNET_ROUTE_TUNNEL_TABLE|Vnet1|10.0.0.2/32': {'value': {}}}, {'10.0.0.2/32': None}),
])
def test_restapi_route_dump_preserves_native_value_shape(entries, expected):
    ns = load('restapi/test_restapi_vxlan_ecmp.py', {'VNET_ROUTE_STATE_DUMP_CMD', 'get_vnet_route_states'},
              {'json': json})
    host = Mock()
    host.shell.return_value = {'stdout': json.dumps(entries)}
    assert ns['get_vnet_route_states'](host, 'Vnet1') == expected
    assert shlex.split(host.shell.call_args.args[0]) == [
        'sonic-db-dump', '-t', 'unix_socket', '-n', 'STATE_DB',
        '-k', 'VNET_ROUTE_TUNNEL_TABLE|Vnet1|*',
    ]


def test_icmp_session_creation_and_removal_use_the_authenticated_producer():
    writer, reader = object(), object()
    constructor = Mock(side_effect=[writer, reader])
    producer = Mock()
    ns = load('snappi_tests/files/icmporch_util.py', {'ICMPOrchUtil', 'REDIS_SOCK_PATH'}, {
        'DBConnector': constructor, 'ProducerStateTable': Mock(return_value=producer),
        'Table': Mock(), 'FieldValuePairs': list, 'APPL_DB': 0, 'STATE_DB': 6,
    })
    util = ns['ICMPOrchUtil'](verbose=False)
    assert constructor.call_args_list[0].args == ('APPL_DB', 1, False, '', True)
    assert constructor.call_args_list[1].args == (6, '/var/run/redis/redis.sock', True)
    ns['ProducerStateTable'].assert_called_once_with(writer, 'ICMP_ECHO_SESSION_TABLE')
    ns['Table'].assert_called_once_with(reader, 'ICMP_ECHO_SESSION_TABLE')
    key = 'default:Ethernet0:guid:ipv4'
    values = [('dst_ip', '192.0.2.1')]
    util.create_icmp_session(key, values)
    producer.set.assert_called_once_with(key, values)
    util.remove_icmp_echo_session(key)
    producer._del.assert_called_once_with(key)


@pytest.mark.parametrize('asics', [1, 4])
@pytest.mark.parametrize('escaped', [False, True])
def test_techsupport_matches_dump_transport_and_every_asic(asics, escaped):
    commands = load('show_techsupport/tech_support_cmds.py', {'redis_db_cmds'}, {'re': re})
    ns = load('show_techsupport/test_techsupport.py', {'add_asic_arg', 'check_cmds', 'commands_to_check'}, {
        're': re, 'defaultdict': defaultdict, 'logger': LOGGER, 'cmds': SimpleNamespace(ignore_list={}),
    })
    # Read the actual fixture's namespace formatter as well as its command patterns.
    tree = ast.parse((TESTS / 'show_techsupport/test_techsupport.py').read_text())
    formatter = next(node for node in ast.walk(tree)
                     if isinstance(node, ast.Dict) and any(
                         isinstance(key, ast.Constant) and key.value == 'redis_db_cmds' for key in node.keys))
    formatter = next(value.args[0].value for key, value in zip(formatter.keys, formatter.values)
                     if isinstance(key, ast.Constant) and key.value == 'redis_db_cmds')
    expected = ns['add_asic_arg'](formatter, commands['redis_db_cmds'], asics)
    databases = ['APPL_DB', 'ASIC_DB', 'COUNTERS_DB', 'CONFIG_DB', 'FLEX_COUNTER_DB', 'STATE_DB']
    # generate_dump emits the host command and, on multi-ASIC, --netns after -t.
    emitted = [f"sonic-db-dump -t 'unix_socket' {namespace}-n '{db}' -y"
               for db in databases
               for namespace in ([''] if asics == 1 else ['', *(f'--netns asic{i} ' for i in range(asics))])]
    assert not ns['check_cmds']('redis_db_cmds', expected, emitted, escaped)
    assert ns['check_cmds']('redis_db_cmds', expected, [], escaped)
    assert ns['check_cmds']('redis_db_cmds', expected, [cmd.replace('unix_socket', 'tcp') for cmd in emitted], escaped)
    if asics > 1:
        incomplete = [cmd for cmd in emitted if '--netns asic3 ' not in cmd]
        assert ns['check_cmds']('redis_db_cmds', expected, incomplete, escaped)


def test_lldp_diagnostics_can_read_local_databases():
    diagnose = load('snmp/test_snmp_lldp.py', {'collect_lldp_diagnostics'}, {'logger': Mock()})
    host = Mock()
    host.shell.return_value = {'stdout': 'diagnostic'}
    diagnose['collect_lldp_diagnostics'](host)
    redis_calls = [shlex.split(call.args[0]) for call in host.shell.call_args_list
                   if call.args[0].startswith('sonic-db-cli')]
    assert redis_calls == [
        ['sonic-db-cli', '-s', 'CONFIG_DB', 'KEYS', 'MGMT_INTERFACE*'],
        ['sonic-db-cli', '-s', 'APPL_DB', 'HGETALL', 'LLDP_LOC_CHASSIS'],
    ]


def test_techsupport_secret_fixture_restores_existing_values():
    ns = load('show_techsupport/test_techsupport_no_secret.py', {'setup_password', 'TEST_RADIUS_SERVER_ADDRESS'},
              {'delete_running_config': Mock()})
    host = Mock()
    host.shell.side_effect = [
        {'stdout': 'original-tacacs'}, {'stdout': 'original-radius'}, {'stdout': '1.2.3.4'},
        *[{} for _ in range(8)],
    ]
    fixture = ns['setup_password'](
        {'dut': host}, 'dut', {host.hostname: {'tacacs_passkey': 'test-tacacs', 'radius_passkey': 'test-radius'}})
    next(fixture)
    with pytest.raises(StopIteration):
        next(fixture)
    reads = [shlex.split(call.args[0]) for call in host.shell.call_args_list[:3]]
    assert all(argv[:3] == ['sonic-db-cli', '-s', 'CONFIG_DB'] for argv in reads)
    host.shell.assert_any_call('sudo config tacacs passkey original-tacacs')
    host.shell.assert_any_call('sudo config radius passkey original-radius')
    ns['delete_running_config'].assert_not_called()


def test_icmp_login_failure_prevents_session_creation():
    constructor = Mock(side_effect=RuntimeError('writer login failed'))
    producer = Mock()
    ns = load('snappi_tests/files/icmporch_util.py', {'ICMPOrchUtil', 'REDIS_SOCK_PATH'}, {
        'DBConnector': constructor, 'ProducerStateTable': producer, 'APPL_DB': 0,
    })
    with pytest.raises(RuntimeError, match='writer login failed'):
        ns['ICMPOrchUtil'](verbose=False)
    producer.assert_not_called()


def test_restapi_route_dump_propagates_errors():
    ns = load('restapi/test_restapi_vxlan_ecmp.py', {'VNET_ROUTE_STATE_DUMP_CMD', 'get_vnet_route_states'},
              {'json': json})
    host = Mock()
    host.shell.side_effect = RuntimeError('dump failed')
    with pytest.raises(RuntimeError, match='dump failed'):
        ns['get_vnet_route_states'](host, 'Vnet1')
