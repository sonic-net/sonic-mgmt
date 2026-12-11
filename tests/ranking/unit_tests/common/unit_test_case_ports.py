import ast
from pathlib import Path
from types import SimpleNamespace
from typing import List

import pytest


CASES = Path(__file__).resolve().parents[2] / 'cases' / 'ptf'


def _method(filename, class_name, name, namespace):
    tree = ast.parse((CASES / filename).read_text(encoding='utf-8'))
    cls = next(node for node in tree.body
               if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in cls.body
                  if isinstance(node, ast.FunctionDef) and node.name == name)
    exec(compile(ast.Module(body=[method], type_ignores=[]), filename, 'exec'), namespace)
    return namespace[name]


@pytest.mark.parametrize('platform', ['brcm', 'common'])
def test_logical_port_positions_follow_ptf_interface_order(platform):
    case = SimpleNamespace(dev_port_list=[])
    namespace = {
        'config': {'interfaces': [(0, 18, 'eth18'), (0, 7, 'eth7')]},
        'get_platform': lambda: platform,
    }

    _method('sai_base_test.py', 'SaiHelperBase', 'getSwitchPorts', namespace)(case)

    assert case.dev_port_list == [18, 7]
    assert (case.dev_port0, case.dev_port1, case.tg0, case.tg1) == (18, 7, 18, 7)


def test_lane_mapping_preserves_configuration_order():
    configs = [SimpleNamespace(name='Ethernet40', lanes=[40, 41]),
               SimpleNamespace(name='Ethernet8', lanes=[8, 9])]
    ports = [SimpleNamespace(oid=8, default_lane_list=[8, 9]),
             SimpleNamespace(oid=40, default_lane_list=[40, 41])]
    namespace = {'List': List, 'PortConfig': SimpleNamespace, 'Port': SimpleNamespace}
    method = _method(
        'config/port_configer.py', 'PortConfiger',
        'sort_port_list_by_config', namespace,
    )

    actual = method(None, configs, ports)

    assert [port.oid for port in actual] == [40, 8]
    assert [port.config for port in actual] == configs
