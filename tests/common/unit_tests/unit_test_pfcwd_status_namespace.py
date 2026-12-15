"""Check PFC watchdog setup and restoration on the single-ASIC host socket."""

import ast
import json
from pathlib import Path
from unittest.mock import Mock, call

import pytest

ROOT = Path(__file__).resolve().parents[3]


def test_default_status_authenticates_host_updates():
    path = ROOT / 'tests/generic_config_updater/test_pfcwd_status.py'
    tree = ast.parse(path.read_text())
    setup = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name == 'set_default_pfcwd_config')
    setup.decorator_list = []
    namespace = {'json': json}
    exec(compile(ast.Module(body=[setup], type_ignores=[]), str(path), 'exec'), namespace)
    dut = Mock()
    dut.shell.return_value = {'rc': 0, 'stdout': json.dumps({
        'DEVICE_METADATA|localhost': {'value': {'default_pfcwd_status': 'disable'}}})}
    dut.get_asic_ids.return_value = [None]

    fixture = namespace['set_default_pfcwd_config'](dut)
    next(fixture)
    with pytest.raises(StopIteration):
        next(fixture)

    assert dut.shell.call_args_list[1:] == [
        call('sonic-db-cli -s --authenticate CONFIG_DB hset "DEVICE_METADATA|localhost" default_pfcwd_status enable'),
        call('config pfcwd stop'),
        call('sonic-db-cli -s --authenticate CONFIG_DB hset "DEVICE_METADATA|localhost" default_pfcwd_status disable'),
    ]
    dut.asic_instance.assert_not_called()
