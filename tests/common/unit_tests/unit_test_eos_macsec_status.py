"""Offline checks for converged-peer MACsec status lookups."""

import ast
import logging
from pathlib import Path
import re
import unittest
from unittest.mock import Mock


SOURCE = Path(__file__).parents[1] / "devices/eos.py"
TREE = ast.parse(SOURCE.read_text())
EOS_CLASS = next(node for node in TREE.body if isinstance(node, ast.ClassDef) and node.name == "EosHost")
NODES = [
    node for node in TREE.body
    if (isinstance(node, ast.FunctionDef) and node.name == "_apply_intf_map")
    or (isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "_INTF_TOKEN_RE" for target in node.targets))
]
NODES.extend(
    node for node in EOS_CLASS.body
    if isinstance(node, ast.FunctionDef) and node.name in ("eos_command", "iface_macsec_ok")
)
NAMESPACE = {"re": re, "logger": logging.getLogger(__name__)}
exec(compile(ast.fix_missing_locations(ast.Module(body=NODES, type_ignores=[])), str(SOURCE), "exec"), NAMESPACE)


class Host:
    eos_command = NAMESPACE["eos_command"]
    iface_macsec_ok = NAMESPACE["iface_macsec_ok"]

    def __init__(self, intf_map, interfaces):
        self.intf_map = intf_map
        self.bgp_vrf = None
        self.command = Mock(return_value={"stdout": [{"interfaces": interfaces}]})

    def __getattr__(self, module_name):
        if module_name == "eos_command":
            return self.command
        raise AttributeError(module_name)


class EosMacsecStatusTest(unittest.TestCase):
    def assert_status(self, intf_map, interfaces, physical_name, expected):
        host = Host(intf_map, interfaces)
        self.assertIs(host.iface_macsec_ok("Ethernet1"), expected)
        host.command.assert_called_once_with(
            commands=["show mac security interface {} | json".format(physical_name)])

    def test_stock_and_unmapped_interfaces(self):
        for intf_map in (None, {}, {"Ethernet2": "Ethernet4"}):
            with self.subTest(intf_map=intf_map):
                self.assert_status(intf_map, {"Ethernet1": {"controlledPort": True}}, "Ethernet1", True)

    def test_converged_interface_uses_physical_status(self):
        self.assert_status({"Ethernet1": "Ethernet4"},
                           {"Ethernet4": {"controlledPort": True}}, "Ethernet4", True)

    def test_converged_interface_still_requires_controlled_port(self):
        self.assert_status({"Ethernet1": "Ethernet4"},
                           {"Ethernet4": {"controlledPort": False}}, "Ethernet4", False)

    def test_mapping_is_not_applied_twice(self):
        self.assert_status({"Ethernet1": "Ethernet4", "Ethernet4": "Ethernet8"},
                           {"Ethernet4": {"controlledPort": True}}, "Ethernet4", True)

    def test_logical_status_cannot_replace_missing_physical_status(self):
        self.assert_status({"Ethernet1": "Ethernet4"},
                           {"Ethernet1": {"controlledPort": True}}, "Ethernet4", False)
        self.assert_status({"Ethernet1": "Ethernet4"}, {}, "Ethernet4", False)


if __name__ == "__main__":
    unittest.main()
