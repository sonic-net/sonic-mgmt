"""PDU discovery must not depend on unrelated data-plane port-index mapping."""

import ast
import importlib.util
import logging
from pathlib import Path
import sys
import traceback
from unittest.mock import Mock, patch

import pytest


ROOT = Path(__file__).resolve().parents[4]


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_functions(path, names, namespace):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    for function in functions:
        function.decorator_list = []
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


@pytest.fixture
def graph():
    """Model the reported Ethernet128 mismatch with valid, independent PSU wiring."""
    port_utils = _load_module("pdu_graph_port_utils", "ansible/module_utils/port_utils.py")
    with patch.dict(sys.modules, {"ansible.module_utils.port_utils": port_utils}):
        module = _load_module("pdu_graph_utils", "ansible/module_utils/graph_utils.py")
    graph = module.LabGraph.__new__(module.LabGraph)
    graph.csv_files = {"devices": "devices.csv"}
    graph.graph_facts = {name: {} for name in (
        "devices", "links", "port_vlans", "port_vrfs", "vrfs", "console_links",
        "pdu_links", "bmc_links", "from_l1_links", "to_l1_links", "serial_links", "linked_ports")}
    graph.graph_facts["devices"] = {
        "switch": {"Type": "DevSonic", "HwSku": "Arista-7060XE7-64PRS-P128X4"},
        "pdu": {"Type": "Pdu", "ManagementIp": "192.0.2.1", "Protocol": "snmp"},
    }
    graph.graph_facts["port_vlans"] = {"switch": {"Ethernet128": {"vlanlist": [100]}}}
    graph.graph_facts["pdu_links"] = {
        "switch": {"PSU1": {"A": {"peerdevice": "pdu", "peerport": "1", "feed": "A"}}}}
    graph._get_sorted_port_name_list = Mock(return_value=["Ethernet0"])
    return graph


def test_power_lookup_skips_only_vlan_index_mapping(graph):
    """Default lookups still reject the mismatch; power lookups retain complete wiring."""
    success, message = graph.build_results(["switch"])
    assert not success
    assert "Did not find port for 'Ethernet128'" in message

    graph._get_sorted_port_name_list.reset_mock()
    success, facts = graph.build_results(["switch"], skip_vlan_mapping=True)
    assert success
    graph._get_sorted_port_name_list.assert_not_called()
    assert facts["device_pdu_links"] == graph.graph_facts["pdu_links"]
    assert facts["device_pdu_info"]["switch"] == {"pdu": graph.graph_facts["devices"]["pdu"]}
    assert facts["device_port_vlans"] == graph.graph_facts["port_vlans"]
    assert "device_vlan_map_list" not in facts


def test_power_lookup_still_rejects_missing_device(graph):
    """Skipping data-plane maps must not become a general ignore-errors path."""
    success, message = graph.build_results(["missing"], skip_vlan_mapping=True)
    assert not success
    assert "Cannot find device missing" in message


@pytest.mark.parametrize("skip_mapping", [False, True])
def test_module_forwards_vlan_mapping_option(skip_mapping):
    """The Ansible module exposes an opt-in flag and passes it to LabGraph."""
    module = Mock()
    module.params = dict(hosts=["switch"], host=None, anchor=None, filepath=None,
                         group="lab", ignore_errors=False, skip_vlan_mapping=skip_mapping)
    module.exit_json.side_effect = SystemExit
    module.fail_json.side_effect = SystemExit
    graph = Mock()
    graph.build_results.return_value = (True, {"device_pdu_links": {"switch": {}}})
    namespace = _load_functions("ansible/library/conn_graph_facts.py", {"main"}, {
        "AnsibleModule": Mock(return_value=module), "LabGraph": Mock(return_value=graph),
        "LAB_GRAPHFILE_PATH": "files/", "traceback": traceback})
    with pytest.raises(SystemExit):
        namespace["main"]()
    graph.build_results.assert_called_once_with(["switch"], False, skip_vlan_mapping=skip_mapping)
    module.fail_json.assert_not_called()
    module.exit_json.assert_called_once_with(ansible_facts={"device_pdu_links": {"switch": {}}})
    assert namespace["AnsibleModule"].call_args.kwargs["argument_spec"]["skip_vlan_mapping"]["default"] is False


@pytest.mark.parametrize("skip_mapping", [False, True])
def test_graph_fixture_forwards_opt_in_only(monkeypatch, tmp_path, skip_mapping):
    """Existing graph calls keep their arguments; management callers opt in explicitly."""
    monkeypatch.setenv("ANSIBLE_CONFIG", str(tmp_path))
    module = _load_module("pdu_graph_fixture", "tests/common/fixtures/conn_graph_facts.py")
    dut, localhost = Mock(), Mock()
    dut.host.options = {"inventory_manager": Mock(_sources=[])}
    localhost.conn_graph_facts.return_value = {"ansible_facts": {"device_conn": {}}}
    kwargs = {"skip_vlan_mapping": True} if skip_mapping else {}
    assert module.get_graph_facts(dut, localhost, ["switch"], **kwargs) == {"device_conn": {}}
    call_kwargs = localhost.conn_graph_facts.call_args.kwargs
    assert call_kwargs["hosts"] == ["switch"]
    assert call_kwargs.get("skip_vlan_mapping", False) is skip_mapping
    assert ("skip_vlan_mapping" in call_kwargs) is skip_mapping
    assert "ignore_errors" not in call_kwargs


def _pdu_fixture(graph_lookup, controller_factory):
    return _load_functions("tests/common/plugins/pdu_controller/__init__.py",
                           {"get_pdu_controller", "_get_pdu_controller", "_validate_power_graph"}, {
                               "get_graph_facts": graph_lookup, "pdu_manager_factory": controller_factory,
                               "get_pdu_visible_vars": Mock(return_value={}), "logger": logging.getLogger(__name__),
                           })["get_pdu_controller"]


def test_paired_host_pdu_discovery_preserves_validation_cache_and_cleanup(graph):
    """On-demand chassis discovery skips only VLAN mapping and still checks full power coverage."""
    success, facts = graph.build_results(["switch"], skip_vlan_mapping=True)
    assert success
    graph_lookup = Mock(return_value=facts)
    controller_factory = Mock()
    dut, localhost = Mock(hostname="switch"), Mock()
    dut.host.options = {"inventory_manager": Mock(_sources=[])}
    fixture = _pdu_fixture(graph_lookup, controller_factory)({"device_pdu_links": {"bmc": {}}}, localhost)
    lookup = next(fixture)
    controller = lookup(dut, require_complete=True)
    assert lookup(dut, require_complete=True) is controller
    graph_lookup.assert_called_once_with(dut, localhost, ["switch"], skip_vlan_mapping=True)
    controller_factory.assert_called_once_with(
        "switch", facts["device_pdu_links"]["switch"], facts["device_pdu_info"]["switch"], {}, require_complete=True)
    assert controller.require_complete_power_coverage.call_count == 2
    with pytest.raises(StopIteration):
        next(fixture)
    controller.turn_on_outlet.assert_called_once_with()
    controller.close.assert_called_once_with()


@pytest.mark.parametrize("failure", [RuntimeError("Graph lookup failed"), {"failed": True}])
def test_pdu_discovery_does_not_hide_graph_failures(failure):
    """Lookup failures and unsuccessful facts must not become an absent PDU controller."""
    graph_lookup, controller_factory = Mock(), Mock()
    if isinstance(failure, Exception):
        graph_lookup.side_effect = failure
    else:
        graph_lookup.return_value = failure
    fixture = _pdu_fixture(graph_lookup, controller_factory)({"device_pdu_links": {}}, Mock())
    lookup = next(fixture)
    with pytest.raises((RuntimeError, ValueError)):
        lookup(Mock(hostname="switch"), require_complete=True)
    controller_factory.assert_not_called()
    with pytest.raises(StopIteration):
        next(fixture)
