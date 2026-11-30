"""Focused regressions for the shared OSPF host APIs and cEOS setup."""

import ast
from pathlib import Path
import re
import shlex
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest


_REPO_ROOT = Path(__file__).resolve().parents[3]
_EOS_PATH = _REPO_ROOT / "tests/common/devices/eos.py"
_SONIC_PATH = _REPO_ROOT / "tests/common/devices/sonic.py"
_CSONIC_PATH = _REPO_ROOT / "tests/common/devices/csonic.py"
_HELPERS_PATH = _REPO_ROOT / "tests/ospf/ospf_helpers.py"
_CONFTEST_PATH = _REPO_ROOT / "tests/ospf/conftest.py"
_TEST_OSPF_PATH = _REPO_ROOT / "tests/ospf/test_ospf.py"
_TEST_BFD_PATH = _REPO_ROOT / "tests/ospf/test_ospf_bfd.py"

INTERFACES = [
    {
        "name": "Port-Channel1",
        "network": "10.0.0.1/31",
        "mtu_ignore": True,
    },
    {
        "name": "Loopback0",
        "network": "10.1.0.1/32",
        "mtu_ignore": False,
    },
]


def _source(path):
    return path.read_text(encoding="utf-8")


def _tree(path):
    return ast.parse(_source(path), filename=str(path))


def _class_methods(path, class_name):
    class_node = next(
        node for node in _tree(path).body
        if isinstance(node, ast.ClassDef) and node.name == class_name
    )
    return {
        node.name: node
        for node in class_node.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _extract_class(path, class_name, method_names, helper_names=()):
    tree = _tree(path)
    helpers = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in helper_names
    ]
    methods = _class_methods(path, class_name)
    extracted = ast.ClassDef(
        name="ExtractedHost",
        bases=[],
        keywords=[],
        decorator_list=[],
        body=[methods[name] for name in method_names],
    )
    module = ast.Module(body=helpers + [extracted], type_ignores=[])
    ast.fix_missing_locations(module)
    namespace = {"re": re, "shlex": shlex}
    exec(compile(module, str(path), "exec"), namespace)
    return namespace["ExtractedHost"]


def _extract_function(path, function_name, namespace=None):
    function = next(
        node for node in _tree(path).body
        if isinstance(node, ast.FunctionDef) and node.name == function_name
    )
    module = ast.Module(body=[function], type_ignores=[])
    ast.fix_missing_locations(module)
    values = dict(namespace or {})
    exec(compile(module, str(path), "exec"), values)
    return values[function_name]


class EosHostStub:
    pass


def _load_helpers():
    tests_package = ModuleType("tests")
    common_package = ModuleType("tests.common")
    devices_package = ModuleType("tests.common.devices")
    eos_module = ModuleType("tests.common.devices.eos")
    utilities_module = ModuleType("tests.common.utilities")
    eos_module.EosHost = EosHostStub
    utilities_module.wait_until = lambda timeout, interval, delay, function, *args: function(*args)
    stubs = {
        "tests": tests_package,
        "tests.common": common_package,
        "tests.common.devices": devices_package,
        "tests.common.devices.eos": eos_module,
        "tests.common.utilities": utilities_module,
    }
    module = ModuleType("ospf_helpers_under_test")
    module.__file__ = str(_HELPERS_PATH)
    with patch.dict(sys.modules, stubs):
        exec(compile(_source(_HELPERS_PATH), str(_HELPERS_PATH), "exec"), module.__dict__)
    return module


def _request(neighbor_type):
    return SimpleNamespace(config=SimpleNamespace(getoption=lambda name: neighbor_type))


def test_host_api_parity():
    required = {
        "add_static_route",
        "remove_static_route",
        "configure_ospf",
        "remove_ospf",
    }
    assert required.issubset(_class_methods(_EOS_PATH, "EosHost"))
    assert required.issubset(_class_methods(_SONIC_PATH, "SonicHost"))
    assert required.issubset(_class_methods(_CSONIC_PATH, "CsonicHost"))


def test_eos_ospf_command_generation_uses_process_bfd():
    host_class = _extract_class(
        _EOS_PATH,
        "EosHost",
        ["configure_ospf"],
        ["_ospf_process_parent", "_ospf_interface_options"],
    )
    host = host_class()
    host.bgp_vrf = None
    calls = []
    host.eos_config = lambda **kwargs: calls.append(kwargs) or {"failed": False}

    result = host.configure_ospf(INTERFACES, router_id="10.1.0.1", bfd=True)

    assert not result["failed"]
    assert calls[0]["parents"] == ["router ospf 1"]
    assert "redistribute static" in calls[0]["lines"]
    assert "bfd default" in calls[0]["lines"]
    assert "bfd adjacency state any" in calls[0]["lines"]
    assert calls[1]["parents"] == ["interface Port-Channel1"]
    assert "ip ospf mtu-ignore" in calls[1]["lines"]
    assert "ip ospf bfd" not in calls[1]["lines"]
    assert not any("peer " in line for call in calls for line in call["lines"])


def test_sonic_ospf_command_generation_preserves_redistribution():
    host_class = _extract_class(
        _SONIC_PATH,
        "SonicHost",
        ["_run_ospf_vtysh", "configure_ospf"],
        ["_ospf_interface_options"],
    )
    host = host_class()
    commands = []
    host.shell = lambda command, **kwargs: commands.append(command) or {
        "rc": 0,
        "failed": False,
        "stdout": "",
    }

    result = host.configure_ospf(INTERFACES, router_id="10.1.0.1", bfd=True)

    assert result["rc"] == 0
    vtysh = commands[-1]
    assert "network 10.0.0.1/31 area 0.0.0.0" in vtysh
    assert "redistribute bgp" in vtysh
    assert "default-information originate" in vtysh
    assert "redistribute static" in vtysh
    assert "interface PortChannel1" in vtysh
    assert "ip ospf mtu-ignore" in vtysh
    assert "ip ospf bfd" in vtysh
    assert "peer 10.0.0.1" not in vtysh


def test_static_route_command_generation_matches_host_apis():
    eos_class = _extract_class(
        _EOS_PATH,
        "EosHost",
        ["add_static_route", "remove_static_route"],
    )
    eos = eos_class()
    eos.bgp_vrf = None
    eos_calls = []
    eos.eos_config = lambda **kwargs: eos_calls.append(kwargs) or {"failed": False}
    eos.add_static_route("192.0.2.1/32", "Null0")
    eos.remove_static_route("192.0.2.1/32", "Null0")
    assert eos_calls[0]["lines"] == ["ip route 192.0.2.1/32 Null0"]
    assert eos_calls[1]["lines"] == ["no ip route 192.0.2.1/32 Null0"]

    sonic_class = _extract_class(
        _SONIC_PATH,
        "SonicHost",
        ["_run_ospf_vtysh", "add_static_route", "remove_static_route"],
    )
    sonic = sonic_class()
    sonic_commands = []
    sonic.shell = lambda command, **kwargs: sonic_commands.append(command) or {
        "rc": 0,
        "failed": False,
    }
    sonic.add_static_route("192.0.2.1/32", "Null0")
    sonic.remove_static_route("192.0.2.1/32", "Null0")
    assert "ip route 192.0.2.1/32 Null0" in sonic_commands[0]
    assert "no ip route 192.0.2.1/32 Null0" in sonic_commands[1]


def test_route_comparisons_are_nonempty_and_real():
    bgp_prefixes = _extract_function(_CONFTEST_PATH, "_route_prefixes", {"re": re})
    ospf_prefixes = _extract_function(_TEST_OSPF_PATH, "_ospf_route_prefixes", {"re": re})
    bgp_output = " B>*10.0.0.0/24 via 192.0.2.1\nB>*10.0.1.0/24 via 192.0.2.1\n"
    ospf_output = "O>*10.0.1.0/24 via 10.0.0.1\n O>*10.0.0.0/24 via 10.0.0.1\n"
    expected = bgp_prefixes(bgp_output, "B")
    actual = ospf_prefixes(ospf_output)
    assert expected == ["10.0.0.0/24", "10.0.1.0/24"]
    assert actual == expected


def test_ceos_expected_routes_use_configured_loopbacks():
    expected_routes = _extract_function(_CONFTEST_PATH, "_expected_ospf_routes")
    configured = [
        {"loopback": "10.1.0.2/32"},
        {"loopback": "10.1.0.1/32"},
    ]
    assert expected_routes(True, ["203.0.113.0/24"], configured) == [
        "10.1.0.1/32",
        "10.1.0.2/32",
    ]
    assert expected_routes(False, ["203.0.113.0/24"], configured) == [
        "203.0.113.0/24"
    ]


def test_bfd_generation_has_no_explicit_peer():
    bfd_commands = _extract_function(_TEST_BFD_PATH, "_dut_bfd_commands")
    commands = bfd_commands("PortChannel1")
    assert "ip ospf bfd" in commands
    assert not any(command.startswith("peer ") for command in commands)


def test_vpp_eos_selection_guard_is_narrow():
    helpers = _load_helpers()
    vpp = SimpleNamespace(facts={"asic_type": "vpp"})
    hw = SimpleNamespace(facts={"asic_type": "broadcom"})
    t0 = {"topo": {"name": "t0"}}
    t1 = {"topo": {"name": "t1"}}

    assert not helpers.is_unsupported_vpp_eos_topology(vpp, _request("eos"), t0)
    assert helpers.is_unsupported_vpp_eos_topology(vpp, _request("eos"), t1)
    assert not helpers.is_unsupported_vpp_eos_topology(vpp, _request("sonic"), t1)
    assert not helpers.is_unsupported_vpp_eos_topology(hw, _request("eos"), t1)


class FakeNeighbor:
    hostname = "neighbor"

    def __init__(self, configure_result=None):
        self.configure_result = configure_result or {"rc": 0, "failed": False}
        self.removed = []

    def add_static_route(self, prefix, nexthop, vrf=None):
        return {"rc": 0, "failed": False}

    def remove_static_route(self, prefix, nexthop, vrf=None):
        return {"rc": 0, "failed": False}

    def configure_ospf(self, interfaces, router_id, area="0.0.0.0", bfd=False):
        return self.configure_result

    def remove_ospf(self, interfaces=None, area="0.0.0.0", bfd=False):
        self.removed.append((interfaces, bfd))
        return {"rc": 0, "failed": False}


def _neighbor_info(host):
    return {
        "host": host,
        "conf": {
            "bgp": {"peers": {"dut": ("10.0.0.0", "fc00::1")}},
            "interfaces": {
                "Port-Channel1": {"ipv4": "10.0.0.1/31"},
                "Loopback0": {"ipv4": "10.1.0.1/32"},
            },
        },
    }


@pytest.mark.parametrize("configure_result,raises", [
    ({"rc": 0, "failed": False}, False),
    ({"rc": 1, "failed": True}, True),
])
def test_neighbor_setup_cleans_owned_ospf_state(configure_result, raises):
    helpers = _load_helpers()
    neighbor = FakeNeighbor(configure_result=configure_result)
    dut = SimpleNamespace(facts={"asic_type": "broadcom"})

    setup = helpers.neighbor_ospf_setup(
        dut,
        {"neighbor": _neighbor_info(neighbor)},
        {"neighbor": "10.0.0.1"},
        _request("sonic"),
        enable_bfd=True,
    )
    if raises:
        with pytest.raises(AssertionError, match="configuring OSPF"):
            with setup:
                pytest.fail("setup should not yield after configuration failure")
    else:
        with setup:
            pass
    assert len(neighbor.removed) == 1
    assert neighbor.removed[0][1] is True


def test_source_has_no_direct_vpp_multicast_mutation():
    source = _source(_HELPERS_PATH)
    assert "vppctl" not in source
    assert "ip mroute" not in source


def test_both_ospf_fixtures_activate_the_sai_trap():
    fixtures = {
        node.name: {argument.arg for argument in node.args.args}
        for node in _tree(_CONFTEST_PATH).body
        if isinstance(node, ast.FunctionDef) and node.name in ("ospf_setup", "ospf_Bfd_setup")
    }
    assert "trap_copp_ospf" in fixtures["ospf_setup"]
    assert "trap_copp_ospf" in fixtures["ospf_Bfd_setup"]
