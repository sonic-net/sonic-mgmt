"""Exercise direct-DSCP probing and restoration without testbed dependencies."""

import ast
import copy
import ipaddress
import json
from pathlib import Path
import shlex
from unittest.mock import Mock, call

import pytest


MODULE_PATH = Path(__file__).resolve().parents[2] / "acl/custom_acl_table/test_custom_acl_dscp_rewrite.py"


def _assert(condition, message):
    assert condition, message


@pytest.fixture
def probe_context():
    tree = ast.parse(MODULE_PATH.read_text())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in ("_probe_direct_dscp_support", "dscp_context")]
    for function in functions:
        function.decorator_list = []
    config = json.loads(MODULE_PATH.with_name("custom_acl_dscp_rewrite.json").read_text())
    namespace = {
        "copy": copy, "ipaddress": ipaddress, "json": json, "pytest": pytest,
        "pytest_assert": _assert, "ACL_CONFIG": config, "BACKUP_PATH": "/tmp/dscp_original.json",
        "logger": Mock(),
        "config_reload": Mock(),
        "wait_until": Mock(side_effect=lambda timeout, interval, delay, condition: condition()),
    }
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    dut = Mock(hostname="dut")
    dut.facts = {"router_mac": "00:11:22:33:44:55"}
    dut.get_extended_minigraph_facts.return_value = {
        "minigraph_vlans": {"Vlan1000": {"members": ["Ethernet0"]}},
        "minigraph_ptf_indices": {"Ethernet0": 0, "Ethernet4": 1},
        "minigraph_portchannels": {"PortChannel101": {"members": ["Ethernet4"]}},
        "minigraph_vlan_interfaces": [{"attachto": "Vlan1000", "addr": "192.0.2.1", "prefixlen": 24}],
        "minigraph_portchannel_interfaces": [{"peer_addr": "198.51.100.{}".format(i)} for i in range(1, 5)],
    }
    state = {"probe_status": "Active", "rule_status": "Active", "write_error": False, "collision": False}
    loaded = []

    def shell(command):
        if command.startswith("sonic-cfggen -a"):
            if state["write_error"]:
                raise RuntimeError("CONFIG_DB write failed")
            loaded.append(json.loads(shlex.split(command)[2]))
        if command.startswith("sonic-db-cli STATE_DB"):
            return {"stdout": state["probe_status"] if "_PROBE|" in command else state["rule_status"]}
        if command.startswith("sonic-db-cli CONFIG_DB exists") and "_PROBE" in command:
            return {"stdout": "1" if state["collision"] else "0"}
        return {"stdout": "0"}

    dut.shell.side_effect = shell
    return namespace, dut, state, loaded


def _context(namespace, dut):
    return namespace["dscp_context"](
        ("ingress", "ipv4", False), {"dut": dut}, "dut", {"topo": {"name": "t0"}}, None
    )


def _assert_restored(namespace, dut):
    dut.shell.assert_any_call("cp /tmp/dscp_original.json /etc/sonic/config_db.json")
    dut.file.assert_called_once_with(path="/tmp/dscp_original.json", state="absent")
    assert namespace["config_reload"].call_args_list[-1] == call(
        dut, wait_for_bgp=True, yang_validate=False
    )


@pytest.mark.parametrize("status", ["Inactive", ""])
def test_missing_direct_support_skips_and_restores(probe_context, status):
    namespace, dut, state, loaded = probe_context
    state["probe_status"] = status
    with pytest.raises(pytest.skip.Exception, match="direct DSCP rewrite probe"):
        next(_context(namespace, dut))
    assert len(loaded) == 1
    assert any("CONFIG_DB del" in command.args[0] for command in dut.shell.call_args_list)
    dut.shell.assert_any_call('sonic-db-cli CONFIG_DB del "ACL_RULE|DSCP_REWRITE_TEST_PROBE|PROBE"')
    dut.shell.assert_any_call('sonic-db-cli CONFIG_DB del "ACL_TABLE|DSCP_REWRITE_TEST_PROBE"')
    dut.shell.assert_any_call('sonic-db-cli CONFIG_DB del "ACL_TABLE_TYPE|DSCP_REWRITE_TEST_PROBE"')
    assert call("config save -y") not in dut.shell.call_args_list
    _assert_restored(namespace, dut)


def test_full_rule_activation_failure_is_not_skipped(probe_context):
    namespace, dut, state, loaded = probe_context
    state["rule_status"] = "Inactive"
    with pytest.raises(AssertionError, match="DSCP rewrite rules did not become active"):
        next(_context(namespace, dut))
    assert len(loaded) == 2
    _assert_restored(namespace, dut)


def test_probe_write_failure_cleans_up_and_propagates(probe_context):
    namespace, dut, state, _ = probe_context
    state["write_error"] = True
    with pytest.raises(RuntimeError, match="CONFIG_DB write failed"):
        next(_context(namespace, dut))
    dut.shell.assert_any_call('sonic-db-cli CONFIG_DB del "ACL_TABLE_TYPE|DSCP_REWRITE_TEST_PROBE"')
    _assert_restored(namespace, dut)


def test_probe_is_dscp_only_and_does_not_mutate_test_config(probe_context):
    namespace, dut, _, loaded = probe_context
    config = copy.deepcopy(namespace["ACL_CONFIG"])
    rule = next(iter(config["ACL_RULE"].values()))
    rule.update(TC_ACTION="5", PACKET_ACTION="FORWARD")
    original = copy.deepcopy(config)
    namespace["_probe_direct_dscp_support"](dut, config)
    assert config == original
    probe = loaded[0]
    assert "TC_ACTION" not in next(iter(probe["ACL_TABLE_TYPE"].values()))["ACTIONS"]
    probe_rule = next(iter(probe["ACL_RULE"].values()))
    assert "DSCP_ACTION" in probe_rule
    assert "TC_ACTION" not in probe_rule
    assert "PACKET_ACTION" not in probe_rule
    assert len(probe["ACL_RULE"]) == 1


def test_existing_probe_keys_are_not_overwritten_or_deleted(probe_context):
    namespace, dut, state, loaded = probe_context
    state["collision"] = True
    with pytest.raises(AssertionError, match="probe ACL keys already exist"):
        namespace["_probe_direct_dscp_support"](dut, namespace["ACL_CONFIG"])
    assert loaded == []
    assert not any("CONFIG_DB del" in command.args[0] for command in dut.shell.call_args_list)
