"""Exercise the VRF DHCP relay test setup and cleanup without a testbed.

Run with::

    python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
        tests/common/unit_tests/unit_test_dhcpv4_relay_vrf_cleanup.py -v
"""

import ast
import copy
import fnmatch
import inspect
import json
import logging
import shlex
from pathlib import Path
from unittest.mock import Mock

import pytest


MODULE_PATH = Path(__file__).resolve().parents[2] / "dhcp_relay" / "test_dhcpv4_relay.py"
HELPERS = [
    "_save_interface_ip_entries",
    "_restore_interface_ip_entries",
    "_save_legacy_dhcp_servers",
    "_remove_legacy_dhcp_servers",
    "_restore_legacy_dhcp_servers",
]
TESTS = [
    "test_dhcp_relay_with_non_default_vrf",
    "test_dhcp_relay_with_different_non_default_vrf",
]
SETUP_STEPS = [
    "config interface ip remove",
    "config vrf add",
    "config interface vrf bind",
    "config interface ip add",
    "config route add",
]
INTERFACE_TABLES = {
    "Vlan": "VLAN_INTERFACE",
    "PortChannel": "PORTCHANNEL_INTERFACE",
    "Loopback": "LOOPBACK_INTERFACE",
}
LEGACY_SERVERS = {"dhcp_servers@": "192.0.0.1,192.0.0.2", "dhcpv6_servers@": "fc02:2000::1"}
INITIAL_CONFIG_DB = {
    "VLAN|Vlan1000": dict(vlanid="1000", **LEGACY_SERVERS),
    "VLAN_INTERFACE|Vlan1000": {"NULL": "NULL"},
    "VLAN_INTERFACE|Vlan1000|192.168.0.1/21": {"NULL": "NULL"},
    "VLAN_INTERFACE|Vlan1000|fc02:1000::1/64": {"NULL": "NULL"},
    "PORTCHANNEL_INTERFACE|PortChannel101": {"NULL": "NULL"},
    "PORTCHANNEL_INTERFACE|PortChannel101|10.0.0.56/31": {"NULL": "NULL"},
    "PORTCHANNEL_INTERFACE|PortChannel102": {"NULL": "NULL"},
    "PORTCHANNEL_INTERFACE|PortChannel102|10.0.0.58/31": {"NULL": "NULL"},
    "LOOPBACK_INTERFACE|Loopback0": {"NULL": "NULL"},
    "LOOPBACK_INTERFACE|Loopback0|10.1.0.32/32": {"NULL": "NULL"},
}
DHCP_RELAY_DATA = [{
    "downlink_vlan_iface": {
        "name": "Vlan1000", "addr": "192.168.0.1", "mask": "21", "mac": "00:aa:bb:cc:dd:ee",
        "dhcp_server_addrs": ["192.0.0.1", "192.0.0.2"], "link_selection_ip": "192.168.0.1",
    },
    "portchannels_with_ips": {
        "PortChannel101": {"ip": "10.0.0.56/31", "nexthop": "10.0.0.57"},
        "PortChannel102": {"ip": "10.0.0.58/31", "nexthop": "10.0.0.59"},
    },
    "loopback_iface": "Loopback0",
    "client_iface": {"port_idx": 1, "alias": "etp1"},
    "other_client_ports": [2],
    "uplink_port_indices": [28, 29],
    "switch_loopback_ip": "10.1.0.32",
    "uplink_mac": "00:11:22:33:44:55",
    "portchannels_ip_list": ["10.0.0.56", "10.0.0.58"],
}]


class FakeDut:
    """Applies the CONFIG_DB effects of the commands the VRF tests run."""

    def __init__(self, fail_on=None):
        self.db = copy.deepcopy(INITIAL_CONFIG_DB)
        self.commands = []
        self.fail_on = fail_on
        self.hostname = "dut"
        self.facts = {"router_mac": "00:01:02:03:04:05"}

    def shell(self, cmd, module_ignore_errors=False, **kwargs):
        self.commands.append(cmd)
        if self.fail_on and self.fail_on in cmd and not module_ignore_errors:
            self.fail_on = None
            raise RuntimeError("injected failure: " + cmd)
        args = shlex.split(cmd)
        if args[0] == "sudo":
            args = args[1:]
        stdout = ""
        if args[:2] == ["sonic-db-cli", "CONFIG_DB"]:
            stdout = self._db_command(args[2:])
        elif args[:2] == ["redis-cli", "-n"]:
            stdout = self._redis_command(args[4:])
        elif args[0] == "config":
            self._config_command(args[1:])
        return {"stdout": stdout, "rc": 0}

    def _db_command(self, args):
        op, key = args[0], args[1]
        if op == "HGET":
            return self.db.get(key, {}).get(args[2], "")
        if op == "HDEL":
            self.db.get(key, {}).pop(args[2], None)
        elif op == "HSET":
            self.db.setdefault(key, {})[args[2]] = args[3]
        return ""

    def _redis_command(self, args):
        if args[0] == "HGETALL":
            return json.dumps(self.db.get(args[1], {}))
        return json.dumps([key for key in self.db if fnmatch.fnmatchcase(key, args[1])])

    def _interface_ips(self, interface):
        table = next(t for prefix, t in INTERFACE_TABLES.items() if interface.startswith(prefix))
        return table, [key for key in self.db if key.startswith("{}|{}|".format(table, interface))]

    def _unbind(self, interface):
        table, ip_keys = self._interface_ips(interface)
        for key in ip_keys:
            del self.db[key]
        self.db.get("{}|{}".format(table, interface), {}).pop("vrf_name", None)

    def _config_command(self, args):
        if args[:3] == ["interface", "ip", "remove"]:
            table, _ = self._interface_ips(args[3])
            self.db.pop("{}|{}|{}".format(table, args[3], args[4]), None)
        elif args[:3] == ["interface", "ip", "add"]:
            table, _ = self._interface_ips(args[3])
            self.db["{}|{}|{}".format(table, args[3], args[4])] = {"NULL": "NULL"}
        elif args[:3] == ["interface", "vrf", "bind"]:
            table, _ = self._interface_ips(args[3])
            self._unbind(args[3])
            self.db.setdefault("{}|{}".format(table, args[3]), {})["vrf_name"] = args[4]
        elif args[:3] == ["interface", "vrf", "unbind"]:
            self._unbind(args[3])
        elif args[:2] == ["vrf", "add"]:
            self.db["VRF|{}".format(args[2])] = {"NULL": "NULL"}
        elif args[:2] == ["vrf", "del"]:
            for key, fields in list(self.db.items()):
                if fields.get("vrf_name") == args[2]:
                    self._unbind(key.split("|")[1])
            self.db.pop("VRF|{}".format(args[2]), None)
        elif args[:2] == ["route", "add"]:
            self.db["STATIC_ROUTE|{}|{}".format(args[4], args[5])] = {"nexthop": args[-1]}
        elif args[:2] == ["route", "del"]:
            self.db.pop("STATIC_ROUTE|{}|{}".format(args[4], args[5]), None)

    def index(self, predicate, last=False):
        matches = [i for i, cmd in enumerate(self.commands) if predicate(cmd)]
        return matches[-1] if last else matches[0]


@pytest.fixture(scope="module")
def vrf_tests():
    tree = ast.parse(MODULE_PATH.read_text())
    namespace = {
        "json": json, "logger": logging.getLogger(__name__), "ptf_runner": Mock(),
        "LogAnalyzerError": type("LogAnalyzerError", (Exception,), {}),
    }
    nodes = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and all(isinstance(t, ast.Name) for t in node.targets):
            try:
                ast.literal_eval(node.value)
            except ValueError:
                continue
            nodes.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in HELPERS + TESTS:
            node.decorator_list = []
            nodes.append(node)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    return namespace


def run_vrf_test(namespace, test_name, duthost):
    func = namespace[test_name]
    kwargs = {name: Mock() for name in inspect.signature(func).parameters}
    kwargs.update(dut_dhcp_relay_data=copy.deepcopy(DHCP_RELAY_DATA), testing_config=("single", duthost),
                  relay_agent="sonic-relay-agent")
    if "testcase" in kwargs:
        kwargs["testcase"] = "source_intf"
    func(**kwargs)


def legacy_servers(duthost):
    return {field: value for field, value in duthost.db["VLAN|Vlan1000"].items() if field in LEGACY_SERVERS}


def assert_vlan_ips_before_legacy_servers(duthost):
    last_vlan_ip = duthost.index(lambda cmd: 'HSET "VLAN_INTERFACE|Vlan1000|' in cmd, last=True)
    first_legacy = duthost.index(lambda cmd: 'HSET "VLAN|Vlan1000"' in cmd)
    assert last_vlan_ip < first_legacy


@pytest.mark.parametrize("test_name", TESTS)
def test_success_restores_configuration(vrf_tests, test_name):
    duthost = FakeDut()
    run_vrf_test(vrf_tests, test_name, duthost)
    assert duthost.db == INITIAL_CONFIG_DB
    assert_vlan_ips_before_legacy_servers(duthost)
    assert duthost.commands[-1] == "sudo config save -y"


@pytest.mark.parametrize("failed_step", SETUP_STEPS)
@pytest.mark.parametrize("test_name", TESTS)
def test_setup_failure_restores_configuration(vrf_tests, test_name, failed_step):
    """A failed setup step restores the interface IPs, then the legacy DHCP servers, and
    only undoes the VRF and route steps that ran."""
    duthost = FakeDut(fail_on=failed_step)
    with pytest.raises(RuntimeError, match="injected failure"):
        run_vrf_test(vrf_tests, test_name, duthost)
    assert duthost.db == INITIAL_CONFIG_DB
    assert_vlan_ips_before_legacy_servers(duthost)
    route_added = SETUP_STEPS.index(failed_step) > SETUP_STEPS.index("config route add")
    assert any("config route del" in cmd for cmd in duthost.commands) == route_added
    vrf_added = SETUP_STEPS.index(failed_step) > SETUP_STEPS.index("config vrf add")
    assert any("config vrf del" in cmd for cmd in duthost.commands) == vrf_added
    assert duthost.commands[-1] == "sudo config save -y"


@pytest.mark.parametrize("failed_step", ["config route del", "config vrf del"])
@pytest.mark.parametrize("test_name", TESTS)
def test_cleanup_failure_does_not_restore_legacy_servers(vrf_tests, test_name, failed_step):
    """A failed cleanup step skips the rest of the cleanup, so the legacy DHCP servers are not
    restored on a VLAN whose IPs were not restored, and the config is not saved."""
    duthost = FakeDut(fail_on=failed_step)
    with pytest.raises(RuntimeError, match="injected failure"):
        run_vrf_test(vrf_tests, test_name, duthost)
    assert legacy_servers(duthost) == {}
    assert "sudo config save -y" not in duthost.commands
