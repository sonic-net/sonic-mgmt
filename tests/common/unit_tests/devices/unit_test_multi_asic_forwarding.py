"""Check topology forwarding capabilities without connecting to a DUT."""

import ast
from pathlib import Path

import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[4]
MODULE_PATH = REPO_ROOT / "tests" / "common" / "devices" / "multi_asic.py"


@pytest.fixture
def host_class():
    # Load the actual methods without importing the Ansible/device dependency tree.
    tree = ast.parse(MODULE_PATH.read_text())
    host = next(node for node in tree.body
                if isinstance(node, ast.ClassDef) and node.name == "MultiAsicSonicHost")
    methods = {"has_inter_asic_forwarding", "has_disconnected_asics"}
    host.body = [node for node in host.body
                 if isinstance(node, ast.FunctionDef) and node.name in methods]
    assert {node.name for node in host.body} == methods
    namespace = {}
    exec(compile(ast.Module(body=[host], type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    return namespace["MultiAsicSonicHost"]


@pytest.mark.parametrize("is_multi_asic", [False, True], ids=["single-asic", "multi-asic"])
@pytest.mark.parametrize("properties,forwarding", [
    pytest.param({}, True, id="missing-topology"),
    pytest.param({"topology": {}}, True, id="missing-dut"),
    pytest.param({"topology": {"DUT": {}}}, True, id="missing-key"),
    pytest.param({"topology": {"DUT": {"inter_asic_forwarding": True}}}, True, id="forwarding"),
    pytest.param({"topology": {"DUT": {"inter_asic_forwarding": False}}}, False, id="isolated"),
])
def test_forwarding_capability(host_class, is_multi_asic, properties, forwarding):
    host = host_class()
    host.is_multi_asic = is_multi_asic
    tbinfo = {"topo": {"properties": properties}}

    assert host.has_inter_asic_forwarding(tbinfo) is forwarding
    assert host.has_disconnected_asics(tbinfo) is (is_multi_asic and not forwarding)


def test_checked_in_isolated_topology_is_disconnected(host_class):
    topology = REPO_ROOT / "ansible" / "vars" / "topo_t0-isolated-d960u16s8.yml"
    host = host_class()
    host.is_multi_asic = True
    tbinfo = {"topo": {"properties": yaml.safe_load(topology.read_text())}}

    assert host.has_inter_asic_forwarding(tbinfo) is False
    assert host.has_disconnected_asics(tbinfo) is True
