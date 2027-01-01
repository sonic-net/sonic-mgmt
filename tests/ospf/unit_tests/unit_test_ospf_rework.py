"""Focused regressions for the shared OSPF host APIs and cEOS setup."""

import ast
from collections import UserDict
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
_PIPELINE_PATH = _REPO_ROOT / "azure-pipelines.yml"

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


class SonicHostStub:
    pass


class CsonicHostStub:
    pass


class CiscoHostStub:
    pass


def _load_helpers():
    tests_package = ModuleType("tests")
    common_package = ModuleType("tests.common")
    devices_package = ModuleType("tests.common.devices")
    eos_module = ModuleType("tests.common.devices.eos")
    sonic_module = ModuleType("tests.common.devices.sonic")
    csonic_module = ModuleType("tests.common.devices.csonic")
    utilities_module = ModuleType("tests.common.utilities")
    eos_module.EosHost = EosHostStub
    sonic_module.SonicHost = SonicHostStub
    csonic_module.CsonicHost = CsonicHostStub
    utilities_module.wait_until = lambda timeout, interval, delay, function, *args: function(*args)
    stubs = {
        "tests": tests_package,
        "tests.common": common_package,
        "tests.common.devices": devices_package,
        "tests.common.devices.eos": eos_module,
        "tests.common.devices.sonic": sonic_module,
        "tests.common.devices.csonic": csonic_module,
        "tests.common.utilities": utilities_module,
    }
    module = ModuleType("ospf_helpers_under_test")
    module.__file__ = str(_HELPERS_PATH)
    with patch.dict(sys.modules, stubs):
        exec(compile(_source(_HELPERS_PATH), str(_HELPERS_PATH), "exec"), module.__dict__)
    return module


def _request(neighbor_type):
    return SimpleNamespace(config=SimpleNamespace(getoption=lambda name: neighbor_type))


def test_command_success_accepts_non_dict_ansible_mapping():
    helpers = _load_helpers()
    result = UserDict({"changed": True, "failed": False})

    assert helpers.assert_command_succeeded(result, "successful EOS command") is result


def test_host_api_parity():
    required = {
        "add_static_route",
        "get_static_route_state",
        "remove_static_route",
        "get_ospf_state",
        "configure_ospf",
        "remove_ospf",
    }
    assert required.issubset(_class_methods(_EOS_PATH, "EosHost"))
    assert required.issubset(_class_methods(_SONIC_PATH, "SonicHost"))
    assert required.issubset(_class_methods(_CSONIC_PATH, "CsonicHost"))
    assert "stop_ospf_daemons" in _class_methods(_SONIC_PATH, "SonicHost")
    assert "stop_ospf_daemons" in _class_methods(_CSONIC_PATH, "CsonicHost")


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
    assert "redistribute bgp" in calls[0]["lines"]
    assert "default-information originate" in calls[0]["lines"]
    assert "redistribute static" in calls[0]["lines"]
    assert "bfd default" in calls[0]["lines"]
    assert "bfd adjacency state any" in calls[0]["lines"]
    assert calls[1]["parents"] == ["interface Port-Channel1"]
    assert "ip ospf mtu-ignore" in calls[1]["lines"]
    assert "ip ospf bfd" not in calls[1]["lines"]
    assert not any("peer " in line for call in calls for line in call["lines"])


def test_eos_vrf_ospf_preserves_bgp_redistribution_contract():
    host_class = _extract_class(
        _EOS_PATH,
        "EosHost",
        ["configure_ospf"],
        ["_ospf_process_parent", "_ospf_interface_options"],
    )
    host = host_class()
    host.bgp_vrf = "ARISTA01T1"
    calls = []
    host.eos_config = lambda **kwargs: calls.append(kwargs) or {"failed": False}

    result = host.configure_ospf(INTERFACES, router_id="10.1.0.1")

    assert not result["failed"]
    assert calls[0]["parents"] == ["router ospf 1 vrf ARISTA01T1"]
    assert "redistribute bgp" in calls[0]["lines"]
    assert "default-information originate" in calls[0]["lines"]
    assert "redistribute static" in calls[0]["lines"]


def test_eos_state_api_rejects_process_and_interface_ospf_configuration():
    host_class = _extract_class(
        _EOS_PATH,
        "EosHost",
        ["get_ospf_state"],
        ["_ospf_result_text", "_ospf_configuration_lines"],
    )
    host = host_class()
    host.run_command = lambda command: {
        "failed": False,
        "stdout": [
            "router ospf 1\n router-id 10.1.0.1\ninterface Ethernet1\n ip ospf area 0.0.0.0"
        ],
    }

    state = host.get_ospf_state()

    assert state["configured"] is True
    assert state["configuration"] == ["router ospf 1", "ip ospf area 0.0.0.0"]
    assert state["daemons"] == {}


def test_sonic_ospf_command_generation_preserves_redistribution():
    host_class = _extract_class(
        _SONIC_PATH,
        "SonicHost",
        ["_run_ospf_vtysh", "configure_ospf"],
        ["_ospf_interface_options", "_ospf_vtysh_failed"],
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
    assert "ospf router-id 10.1.0.1" in vtysh
    assert " -c router-id " not in vtysh
    assert "interface PortChannel1" in vtysh
    assert "ip ospf mtu-ignore" in vtysh
    assert "ip ospf bfd" in vtysh
    assert "peer 10.0.0.1" not in vtysh


def test_static_route_command_generation_matches_host_apis():
    eos_class = _extract_class(
        _EOS_PATH,
        "EosHost",
        ["add_static_route", "get_static_route_state", "remove_static_route"],
        ["_ospf_result_text"],
    )
    eos = eos_class()
    eos.bgp_vrf = None
    eos_calls = []
    eos.eos_config = lambda **kwargs: eos_calls.append(kwargs) or {"failed": False}
    eos.run_command = lambda command: {
        "failed": False,
        "stdout": ["ip route 192.0.2.1/32 Null0"],
    }
    assert eos.get_static_route_state("192.0.2.1/32", "Null0")["exists"] is True
    assert eos.get_static_route_state("192.0.2.2/32", "Null0")["exists"] is False
    eos.add_static_route("192.0.2.1/32", "Null0")
    eos.remove_static_route("192.0.2.1/32", "Null0")
    assert eos_calls[0]["lines"] == ["ip route 192.0.2.1/32 Null0"]
    assert eos_calls[1]["lines"] == ["no ip route 192.0.2.1/32 Null0"]

    sonic_class = _extract_class(
        _SONIC_PATH,
        "SonicHost",
        [
            "_run_ospf_vtysh",
            "add_static_route",
            "get_static_route_state",
            "remove_static_route",
        ],
        ["_ospf_vtysh_failed"],
    )
    sonic = sonic_class()
    sonic_commands = []
    sonic.shell = lambda command, **kwargs: sonic_commands.append(command) or {
        "rc": 0,
        "failed": False,
        "stdout": "ip route 192.0.2.1/32 Null0\n",
    }
    assert sonic.get_static_route_state("192.0.2.1/32", "Null0")["exists"] is True
    assert sonic.get_static_route_state("192.0.2.2/32", "Null0")["exists"] is False
    sonic.add_static_route("192.0.2.1/32", "Null0")
    sonic.remove_static_route("192.0.2.1/32", "Null0")
    assert "ip route 192.0.2.1/32 Null0" in sonic_commands[-2]
    assert "no ip route 192.0.2.1/32 Null0" in sonic_commands[-1]


def test_route_comparisons_are_nonempty_and_real():
    bgp_prefixes = _extract_function(_CONFTEST_PATH, "_route_prefixes", {"re": re})
    ospf_prefixes = _extract_function(_TEST_OSPF_PATH, "_ospf_route_prefixes", {"re": re})
    bgp_output = " B>*10.0.0.0/24 via 192.0.2.1\nB>*10.0.1.0/24 via 192.0.2.1\n"
    ospf_output = "O>*10.0.1.0/24 via 10.0.0.1\n O>*10.0.0.0/24 via 10.0.0.1\n"
    expected = bgp_prefixes(bgp_output, "B")
    actual = ospf_prefixes(ospf_output)
    assert expected == ["10.0.0.0/24", "10.0.1.0/24"]
    assert actual == expected


def test_all_backends_expect_preexisting_bgp_prefixes():
    expected_routes = _extract_function(_CONFTEST_PATH, "_expected_ospf_routes")
    bgp_routes = ["0.0.0.0/0", "203.0.113.0/24"]

    assert expected_routes(bgp_routes) == bgp_routes


def test_bfd_generation_has_no_explicit_peer():
    bfd_commands = _extract_function(_TEST_BFD_PATH, "_dut_bfd_commands")
    commands = bfd_commands("PortChannel1")
    assert "ip ospf bfd" in commands
    assert not any(command.startswith("peer ") for command in commands)


@pytest.mark.parametrize("host_type,asic_type,topology,qualified", [
    (EosHostStub, "vpp", "t0", True),
    (EosHostStub, "vpp", "t0-64", False),
    (EosHostStub, "vpp", "t1", False),
    (EosHostStub, "broadcom", "t0", False),
    (SonicHostStub, "vpp", "t0", False),
    (CsonicHostStub, "vpp", "t0", False),
])
def test_actual_eos_backend_qualification_is_exact(host_type, asic_type, topology, qualified):
    helpers = _load_helpers()
    host = host_type()
    neighbors = {"neighbor": {"host": host}}
    dut = SimpleNamespace(facts={"asic_type": asic_type})
    tbinfo = {"topo": {"name": topology}}

    assert helpers.is_qualified_eos_backend(dut, neighbors, tbinfo) is qualified


def test_actual_csonic_backend_wins_over_default_eos_request():
    helpers = _load_helpers()
    request = _request("eos")
    neighbors = {"neighbor": {"host": CsonicHostStub()}}

    assert request.config.getoption("neighbor_type") == "eos"
    assert helpers.neighbor_backend(neighbors) == "csonic"


def test_mixed_actual_neighbor_backends_are_rejected():
    helpers = _load_helpers()
    neighbors = {
        "eos": {"host": EosHostStub()},
        "csonic": {"host": CsonicHostStub()},
    }

    with pytest.raises(AssertionError, match="Mixed OSPF neighbor backends"):
        helpers.neighbor_backend(neighbors)


def test_unsupported_neighbor_host_skips_before_strict_backend_validation():
    helpers = _load_helpers()
    validate_selection = _extract_function(
        _CONFTEST_PATH,
        "_validate_selection",
        {"ospf_helpers": helpers, "pytest": pytest},
    )
    neighbors = {"cisco": {"host": CiscoHostStub()}}
    dut = SimpleNamespace(facts={"asic_type": "broadcom"})

    with pytest.raises(pytest.skip.Exception, match="must support OSPF"):
        validate_selection(dut, neighbors, {"topo": {"name": "t0"}})


def test_selection_still_rejects_mixed_supported_neighbor_backends():
    helpers = _load_helpers()
    validate_selection = _extract_function(
        _CONFTEST_PATH,
        "_validate_selection",
        {"ospf_helpers": helpers, "pytest": pytest},
    )
    neighbors = {
        "eos": {"host": EosHostStub()},
        "csonic": {"host": CsonicHostStub()},
    }
    dut = SimpleNamespace(facts={"asic_type": "vpp"})

    with pytest.raises(AssertionError, match="Mixed OSPF neighbor backends"):
        validate_selection(dut, neighbors, {"topo": {"name": "t0"}})


class FakeNeighbor(SonicHostStub):
    hostname = "neighbor"

    def __init__(self, configure_result=None, ospf_state=None):
        self.configure_result = configure_result or {"rc": 0, "failed": False}
        self.ospf_state = ospf_state or {
            "rc": 0,
            "failed": False,
            "configured": False,
            "configuration": [],
            "daemons": {"ospfd": False, "bfdd": False},
        }
        self.removed = []
        self.configured = []
        self.stopped_daemons = []

    def add_static_route(self, prefix, nexthop, vrf=None):
        return {"rc": 0, "failed": False}

    def get_static_route_state(self, prefix, nexthop, vrf=None):
        return {"rc": 0, "failed": False, "exists": False}

    def remove_static_route(self, prefix, nexthop, vrf=None):
        return {"rc": 0, "failed": False}

    def get_ospf_state(self, bfd=False):
        return self.ospf_state

    def configure_ospf(self, interfaces, router_id, area="0.0.0.0", bfd=False):
        self.configured.append((interfaces, bfd))
        return self.configure_result

    def remove_ospf(self, interfaces=None, area="0.0.0.0", bfd=False):
        self.removed.append((interfaces, bfd))
        return {"rc": 0, "failed": False}

    def stop_ospf_daemons(self, daemons):
        self.stopped_daemons.append(list(daemons))
        return {"rc": 0, "failed": False}


class FakeCsonicNeighbor(FakeNeighbor, CsonicHostStub):
    pass


class FakeEosNeighbor(FakeNeighbor, EosHostStub):
    bgp_vrf = None

    def __init__(self, configure_result=None, ospf_state=None):
        super().__init__(configure_result=configure_result, ospf_state=ospf_state)
        self.ospf_state["daemons"] = {}

    def run_command(self, command):
        return {"rc": 0, "failed": False, "stdout": ""}

    def eos_config(self, **kwargs):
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


def test_dualtor_setup_selects_peer_in_selected_dut_neighbor_subnet():
    helpers = _load_helpers()
    neighbor = FakeNeighbor()
    neighbor_info = {
        "host": neighbor,
        "conf": {
            "bgp": {
                "peers": {
                    "65100": (
                        "10.0.0.56",
                        "fc00::71",
                        "10.0.1.56",
                        "fc00::1:71",
                    )
                }
            },
            "interfaces": {
                "Port-Channel1": {"ipv4": "10.0.0.57/31"},
                "Port-Channel2": {"ipv4": "10.0.1.57/31"},
                "Loopback0": {"ipv4": "100.1.0.29/32"},
            },
        },
    }
    dut = SimpleNamespace(facts={"asic_type": "broadcom"})

    with helpers.neighbor_ospf_setup(
        dut,
        {"neighbor": neighbor_info},
        {"neighbor": "10.0.1.57"},
        {"topo": {"name": "dualtor"}},
    ) as configured:
        assert configured[0]["dut_ip"] == "10.0.1.56"
        assert configured[0]["routed_interface"] == "Port-Channel2"
        assert configured[0]["interfaces"][0] == {
            "name": "Port-Channel2",
            "network": "10.0.1.56/31",
            "mtu_ignore": False,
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
        {"topo": {"name": "t1"}},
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
    assert neighbor.stopped_daemons == [["ospfd", "bfdd"]]


def test_all_neighbors_are_preflighted_before_any_mutation():
    helpers = _load_helpers()
    clean = FakeNeighbor()
    dirty = FakeNeighbor(ospf_state={
        "rc": 0,
        "failed": False,
        "configured": True,
        "configuration": ["router ospf"],
        "daemons": {"ospfd": True},
    })
    dut = SimpleNamespace(facts={"asic_type": "broadcom"})

    with pytest.raises(AssertionError, match="pre-existing OSPF state"):
        with helpers.neighbor_ospf_setup(
            dut,
            {
                "a-clean": _neighbor_info(clean),
                "b-dirty": _neighbor_info(dirty),
            },
            {"a-clean": "10.0.0.1", "b-dirty": "10.0.0.1"},
            {"topo": {"name": "t1"}},
        ):
            pytest.fail("dirty preflight must not yield")

    assert clean.configured == []
    assert dirty.configured == []
    assert clean.removed == []
    assert dirty.removed == []


def test_cleanup_stops_only_daemon_absent_before_setup():
    helpers = _load_helpers()
    neighbor = FakeNeighbor(ospf_state={
        "rc": 0,
        "failed": False,
        "configured": False,
        "configuration": [],
        "daemons": {"ospfd": True, "bfdd": False},
    })
    dut = SimpleNamespace(facts={"asic_type": "broadcom"})

    with helpers.neighbor_ospf_setup(
        dut,
        {"neighbor": _neighbor_info(neighbor)},
        {"neighbor": "10.0.0.1"},
        {"topo": {"name": "t1"}},
        enable_bfd=True,
    ):
        pass

    assert neighbor.stopped_daemons == [["bfdd"]]


def test_neighbor_cleanup_attempts_configuration_agent_and_daemon_restores():
    helpers = _load_helpers()
    calls = []

    class Host:
        hostname = "neighbor"

        @staticmethod
        def remove_ospf(interfaces, bfd=False):
            calls.append("remove_ospf")
            raise RuntimeError("remove failed")

        @staticmethod
        def eos_config(**kwargs):
            calls.append("restore_agent")
            return {"failed": False}

        @staticmethod
        def stop_ospf_daemons(daemons):
            calls.append(("stop_daemons", list(daemons)))
            return {"rc": 0, "failed": False}

    with pytest.raises(AssertionError, match="remove failed"):
        helpers._cleanup_neighbors([{
            "host": Host(),
            "interfaces": INTERFACES,
            "bfd": True,
            "bfd_agent_changed": True,
            "started_daemons": ["ospfd", "bfdd"],
        }])

    assert calls == [
        "remove_ospf",
        "restore_agent",
        ("stop_daemons", ["ospfd", "bfdd"]),
    ]


def test_eos_dut_interface_is_scoped_to_exact_qualified_backend():
    helpers = _load_helpers()
    eos = FakeEosNeighbor()
    dut_commands = []

    def shell(command, **kwargs):
        dut_commands.append(command)
        return {"rc": 0, "stdout": '[{"dev": "Ethernet12"}]'}

    dut = SimpleNamespace(facts={"asic_type": "vpp"}, shell=shell)
    with helpers.neighbor_ospf_setup(
        dut,
        {"neighbor": _neighbor_info(eos)},
        {"neighbor": "10.0.0.1"},
        {"topo": {"name": "t0"}},
    ) as configured:
        assert configured[0]["dut_interface"] == "Ethernet12"

    assert dut_commands == ["ip -j route get 10.0.0.1"]


@pytest.mark.parametrize("neighbor", [FakeNeighbor(), FakeCsonicNeighbor()])
def test_legacy_backends_do_not_use_eos_dut_interface_scope(neighbor):
    helpers = _load_helpers()
    dut = SimpleNamespace(
        facts={"asic_type": "broadcom"},
        shell=lambda *args, **kwargs: pytest.fail("legacy backend used EOS route lookup"),
    )

    with helpers.neighbor_ospf_setup(
        dut,
        {"neighbor": _neighbor_info(neighbor)},
        {"neighbor": "10.0.0.1"},
        {"topo": {"name": "t1"}},
    ) as configured:
        assert configured[0]["dut_interface"] is None


def test_csonic_vrf_ospf_uses_named_vrf_process_for_configure_and_remove():
    host_class = _extract_class(
        _CSONIC_PATH,
        "CsonicHost",
        [
            "_interface_name",
            "_ospf_process",
            "_ospf_interface_options",
            "_run_ospf_vtysh",
            "configure_ospf",
            "remove_ospf",
        ],
        ["_sonic_intf_name", "_ospf_vtysh_failed"],
    )
    host = host_class()
    host.bgp_vrf = "VrfBlue"
    host.intf_map = None
    commands = []
    host._docker_exec = lambda command, **kwargs: commands.append(command) or {
        "rc": 0,
        "failed": False,
        "stdout": "",
        "stderr": "",
    }

    host.configure_ospf(INTERFACES, router_id="10.1.0.1")
    host.remove_ospf(INTERFACES)

    assert "router ospf vrf VrfBlue" in commands[1]
    assert "ospf router-id 10.1.0.1" in commands[1]
    assert "router ospf 1 vrf" not in commands[1]
    assert "no router ospf vrf VrfBlue" in commands[2]


@pytest.mark.parametrize("path,class_name,executor", [
    (_SONIC_PATH, "SonicHost", "shell"),
    (_CSONIC_PATH, "CsonicHost", "_docker_exec"),
])
def test_legacy_backend_state_reports_configuration_and_daemons(
    path, class_name, executor
):
    host_class = _extract_class(
        path,
        class_name,
        ["_run_ospf_vtysh", "_ospf_daemon_state", "get_ospf_state"],
        [
            "_ospf_vtysh_failed",
            "_ospf_configuration_lines",
            "_ospf_daemon_states",
        ],
    )
    host = host_class()

    def execute(command, **kwargs):
        if "show running-config" in command:
            return {
                "rc": 0,
                "failed": False,
                "stdout": "router ospf\n ip ospf bfd\n",
                "stderr": "",
            }
        return {
            "rc": 0,
            "failed": False,
            "stdout": "ospfd=running\nbfdd=stopped\n",
            "stderr": "",
        }

    setattr(host, executor, execute)
    state = host.get_ospf_state(bfd=True)

    assert state["configured"] is True
    assert state["configuration"] == ["router ospf", "ip ospf bfd"]
    assert state["daemons"] == {"ospfd": True, "bfdd": False}


def test_csonic_static_route_state_is_exact_and_vrf_scoped():
    host_class = _extract_class(
        _CSONIC_PATH,
        "CsonicHost",
        ["_run_ospf_vtysh", "get_static_route_state"],
        ["_ospf_vtysh_failed"],
    )
    host = host_class()
    host.bgp_vrf = "VrfBlue"
    host._docker_exec = lambda command, **kwargs: {
        "rc": 0,
        "failed": False,
        "stdout": "ip route 192.0.2.1/32 Null0 vrf VrfBlue\n",
        "stderr": "",
    }

    assert host.get_static_route_state("192.0.2.1/32", "Null0")["exists"] is True
    assert host.get_static_route_state("192.0.2.2/32", "Null0")["exists"] is False


@pytest.mark.parametrize("path,class_name,executor", [
    (_SONIC_PATH, "SonicHost", "shell"),
    (_CSONIC_PATH, "CsonicHost", "_docker_exec"),
])
def test_ospf_vtysh_allows_benign_error_and_invalid_text(path, class_name, executor):
    host_class = _extract_class(
        path,
        class_name,
        ["_run_ospf_vtysh"],
        ["_ospf_vtysh_failed"],
    )
    host = host_class()
    result = {
        "rc": 0,
        "failed": False,
        "stdout": "No error counters; invalid routes: 0",
        "stderr": "",
    }
    setattr(host, executor, lambda command, **kwargs: result)

    assert host._run_ospf_vtysh(["show running-config"])["failed"] is False


@pytest.mark.parametrize("path,class_name,executor", [
    (_SONIC_PATH, "SonicHost", "shell"),
    (_CSONIC_PATH, "CsonicHost", "_docker_exec"),
])
def test_ospf_vtysh_rejects_nonzero_rc(path, class_name, executor):
    host_class = _extract_class(
        path,
        class_name,
        ["_run_ospf_vtysh"],
        ["_ospf_vtysh_failed"],
    )
    host = host_class()
    setattr(host, executor, lambda command, **kwargs: {
        "rc": 1,
        "failed": False,
        "stdout": "",
        "stderr": "transport failure",
    })

    assert host._run_ospf_vtysh(["show running-config"])["failed"] is True


@pytest.mark.parametrize("diagnostic", [
    "% Unknown command: bad",
    "% Invalid input detected at '^' marker.",
    "% Command incomplete",
    "% Ambiguous command: show ip",
])
@pytest.mark.parametrize("path,class_name,executor", [
    (_SONIC_PATH, "SonicHost", "shell"),
    (_CSONIC_PATH, "CsonicHost", "_docker_exec"),
])
def test_ospf_vtysh_rejects_anchored_frr_diagnostics(
    path, class_name, executor, diagnostic
):
    host_class = _extract_class(
        path,
        class_name,
        ["_run_ospf_vtysh"],
        ["_ospf_vtysh_failed"],
    )
    host = host_class()
    setattr(host, executor, lambda command, **kwargs: {
        "rc": 0,
        "failed": False,
        "stdout": diagnostic,
        "stderr": "",
    })

    assert host._run_ospf_vtysh(["bad"])["failed"] is True


@pytest.mark.parametrize("link_status,expected", [
    ("connected", True),
    ("notconnect", False),
])
def test_ceos_interface_status_uses_link_status_json(link_status, expected):
    helpers = _load_helpers()
    host = SimpleNamespace(run_command_json=lambda command: {
        "interfaceStatuses": {
            "Ethernet1": {
                "linkStatus": link_status,
                "lineProtocolStatus": "down",
            }
        }
    })

    assert helpers._ceos_interface_connected(host, "Ethernet1") is expected


class _StatefulBfdFaultHost:
    hostname = "ARISTA01T1"
    bgp_vrf = None

    def __init__(self, fail_stage=None, cleanup_failures=()):
        self.fail_stage = fail_stage
        self.cleanup_failures = set(cleanup_failures)
        self.acl_created = False
        self.acl_attached = False
        self.events = []

    def run_command(self, command):
        if "section ip access-list" in command:
            text = "ip access-list SONIC_MGMT_BFD_10_0_0_1" if self.acl_created else ""
        elif "running-config interfaces" in command:
            text = (
                "ip access-group SONIC_MGMT_BFD_10_0_0_1 out"
                if self.acl_attached else ""
            )
        elif "include SONIC_MGMT_BFD_10_0_0_1" in command:
            text = (
                "SONIC_MGMT_BFD_10_0_0_1"
                if self.acl_created or self.acl_attached else ""
            )
        else:
            text = ""
        return {"failed": False, "stdout": text}

    def run_command_json(self, command):
        if command.startswith("show interfaces"):
            return {
                "interfaceStatuses": {
                    "Ethernet1": {"linkStatus": "connected"},
                }
            }
        return {
            "vrfs": {
                "default": {
                    "ipv4Neighbors": {
                        "10.0.0.0": {
                            "peer": [{
                                "status": "down" if self.acl_attached else "up",
                            }],
                        }
                    }
                }
            }
        }

    def eos_config(self, lines, parents=None, **kwargs):
        parents = parents or []
        if parents and parents[0].startswith("ip access-list"):
            self.events.append("create")
            self.acl_created = True
            return {"failed": self.fail_stage == "create"}
        if lines[0].startswith("ip access-group"):
            self.events.append("attach")
            self.acl_attached = True
            return {"failed": self.fail_stage == "attach"}
        if lines[0].startswith("no ip access-group"):
            self.events.append("detach")
            if "detach" in self.cleanup_failures:
                return {"failed": True}
            self.acl_attached = False
            return {"failed": False}
        if lines[0].startswith("no ip access-list"):
            self.events.append("delete")
            if "delete" in self.cleanup_failures:
                return {"failed": True}
            self.acl_created = False
            return {"failed": False}
        raise AssertionError("Unexpected EOS configuration: {} {}".format(parents, lines))


@pytest.mark.parametrize("fail_stage", ["create", "attach"])
def test_ceos_bfd_fault_rolls_back_ambiguous_partial_setup(fail_stage):
    helpers = _load_helpers()
    host = _StatefulBfdFaultHost(fail_stage=fail_stage)

    with pytest.raises(AssertionError, match="silent BFD-loss ACL"):
        helpers._configure_ceos_bfd_fault(
            host,
            "Ethernet1",
            "10.0.0.0",
            "10.0.0.1",
        )

    assert host.acl_created is False
    assert host.acl_attached is False
    assert host.events[-1] == "delete"
    if fail_stage == "attach":
        assert "detach" in host.events


def test_ceos_bfd_fault_cleanup_reports_failures_and_residue_after_all_attempts():
    helpers = _load_helpers()
    host = _StatefulBfdFaultHost(cleanup_failures=("detach", "delete"))
    host.acl_created = True
    host.acl_attached = True
    fault = {
        "acl_name": "SONIC_MGMT_BFD_10_0_0_1",
        "interface": "Ethernet1",
        "acl_created": True,
        "acl_attached": True,
    }

    with pytest.raises(AssertionError, match="verifying BFD fault ACL removal"):
        helpers._cleanup_ceos_bfd_fault(host, fault)

    assert host.events == ["detach", "delete"]
    assert host.acl_attached is True
    assert host.acl_created is True


def test_verify_bfd_failure_observes_down_withdrawal_cleanup_and_recovery():
    helpers = _load_helpers()
    host = _StatefulBfdFaultHost()

    class Dut:
        @staticmethod
        def shell(command, **kwargs):
            if "show bfd peers json" in command:
                state = "down" if host.acl_attached else "up"
                return {
                    "rc": 0,
                    "stdout": '{{"peer": "10.0.0.1", "status": "{}"}}'.format(state),
                }
            if "show ip route ospf" in command:
                route = "" if host.acl_attached else "O>* 10.1.0.1/32 via 10.0.0.1"
                return {"rc": 0, "stdout": route}
            raise AssertionError("Unexpected DUT command: {}".format(command))

    helpers.verify_bfd_failure(
        {
            "peers": {
                "10.0.0.1": {
                    "host": host,
                    "dut_ip": "10.0.0.0",
                    "routed_interface": "Ethernet1",
                    "loopback": "10.1.0.1/32",
                }
            }
        },
        Dut(),
    )

    assert host.events == ["create", "attach", "detach", "delete"]
    assert host.acl_attached is False
    assert host.acl_created is False


def test_ospf_waits_query_the_selected_asic_namespace():
    helpers = _load_helpers()
    commands = []
    attempts = {"neighbor": 0, "route": 0}

    def wait_until(timeout, interval, delay, function, *args):
        return any(function(*args) for _ in range(3))

    helpers.wait_until = wait_until

    class Asic:
        @staticmethod
        def get_vtysh_cmd_for_namespace(command):
            return "ASIC0 {}".format(command)

    class Dut:
        @staticmethod
        def shell(command):
            commands.append(command)
            if "neighbor" in command:
                attempts["neighbor"] += 1
                state = "Init" if attempts["neighbor"] == 1 else "Full/DR"
                return {
                    "stdout": (
                        "1.1.1.1 1 {} 33.447s 10.0.0.1 "
                        "Ethernet8:10.0.0.0 0 0 0"
                    ).format(state)
                }
            attempts["route"] += 1
            route = (
                "" if attempts["route"] == 1
                else "O>* 10.1.0.1/32 via 10.0.0.1"
            )
            return {"stdout": route}

    helpers.wait_for_ospf_peers(Dut(), ["10.0.0.1"], asic=Asic())
    helpers.wait_for_ospf_routes(Dut(), ["10.1.0.1/32"], asic=Asic())

    assert commands == [
        'ASIC0 vtysh -c "show ip ospf neighbor"',
        'ASIC0 vtysh -c "show ip ospf neighbor"',
        'ASIC0 vtysh -c "show ip route ospf"',
        'ASIC0 vtysh -c "show ip route ospf"',
    ]


def test_legacy_bfd_waits_for_peers_and_routes_before_discovery_and_failure():
    events = []

    class Asic:
        @staticmethod
        def get_vtysh_cmd_for_namespace(command):
            return command

    asic = Asic()

    class Dut:
        asics = [asic]

        @staticmethod
        def shell(command, **kwargs):
            return {"failed": False, "rc": 0, "stdout": ""}

        @staticmethod
        def command(command):
            if "show ip route ospf" in command:
                events.append("route-query")
                route = (
                    "O>* 10.1.0.1/32 via 10.0.0.1"
                    if events.count("route-query") == 1 else "O>* 10.2.0.1/32"
                )
                return {"failed": False, "stdout": route}
            return {"failed": False, "rc": 0, "stdout": ""}

    helper_stub = SimpleNamespace(
        assert_command_succeeded=lambda result, description: result,
        wait_for_ospf_peers=lambda dut, peers, asic=None: events.append("wait-peers"),
        wait_for_ospf_routes=lambda dut, routes, asic=None: events.append("wait-routes"),
        is_eos_setup=lambda setup: False,
    )

    def discover_interfaces(selected_asic):
        assert events == ["wait-peers"]
        events.append("discover")
        return {
            "1.1.1.1": {
                "interface": "Ethernet8",
                "ip": "10.0.0.0",
            }
        }

    def inject_failure(selected_asic, interface):
        assert "wait-routes" in events
        events.append("inject")
        return "10.0.0.1"

    vtysh = _extract_function(_TEST_BFD_PATH, "_vtysh", {"shlex": shlex})
    bfd_test = _extract_function(
        _TEST_BFD_PATH,
        "test_ospf_with_bfd",
        {
            "ospf_helpers": helper_stub,
            "_vtysh": vtysh,
            "_dut_ospf_commands": _extract_function(
                _TEST_BFD_PATH, "_dut_ospf_commands"
            ),
            "_dut_bfd_commands": _extract_function(
                _TEST_BFD_PATH, "_dut_bfd_commands"
            ),
            "get_ospf_dut_interfaces": discover_interfaces,
            "simulate_link_failure": inject_failure,
        },
    )

    bfd_test(
        {
            "eos_neighbors": False,
            "peers": {
                "10.0.0.1": {
                    "asic": asic,
                    "loopback": "10.1.0.1/32",
                    "dut_interface": None,
                }
            },
        },
        {"dut": Dut()},
        "dut",
        None,
        None,
    )

    assert events == [
        "wait-peers",
        "discover",
        "wait-routes",
        "route-query",
        "inject",
        "route-query",
    ]


@pytest.mark.parametrize("output", [
    """\
Neighbor ID Pri State Dead Time Address Interface RXmtL RqstL DBsmL
1.1.1.1 1 Full/DR 33.447s 10.0.0.1 PortChannel1:10.0.0.0 0 0 0
2.2.2.2 1 Full/Backup 31.112s 10.0.0.3 Ethernet8:10.0.0.2 0 0 0
""",
    """\
Neighbor ID Pri State Up Time Dead Time Address Interface RXmtL RqstL DBsmL
1.1.1.1 1 Full/DR 1d02h03m 33.447s 10.0.0.1 PortChannel1:10.0.0.0 0 0 0
2.2.2.2 1 Full/Backup 00:12:34 31.112s 10.0.0.3 Ethernet8:10.0.0.2 0 0 0
""",
])
def test_legacy_frr_neighbor_parsers_support_layouts_with_and_without_uptime(output):

    class Asic:
        @staticmethod
        def get_vtysh_cmd_for_namespace(command):
            return command

        @staticmethod
        def shell(command):
            return {"stdout": output}

    fields = _extract_function(_TEST_BFD_PATH, "_ospf_neighbor_fields")
    namespace = {"_ospf_neighbor_fields": fields}
    get_neighbor_ip = _extract_function(
        _TEST_BFD_PATH, "get_ospf_neighbor_ip", namespace
    )
    get_interfaces = _extract_function(
        _TEST_BFD_PATH, "get_ospf_dut_interfaces", namespace
    )

    assert get_neighbor_ip(Asic(), "PortChannel1") == "10.0.0.1"
    assert get_interfaces(Asic()) == {
        "1.1.1.1": {
            "interface": "PortChannel1",
            "ip": "10.0.0.0",
        },
        "2.2.2.2": {
            "interface": "Ethernet8",
            "ip": "10.0.0.2",
        },
    }


def test_non_bfd_test_waits_before_snapshots_even_with_existing_rows():
    calls = []
    helper_stub = SimpleNamespace(
        wait_for_ospf_peers=lambda dut, peers: calls.append(("peers", list(peers))),
        wait_for_ospf_routes=lambda dut, routes: calls.append(("routes", list(routes))),
    )
    neighbor_rows = _extract_function(_TEST_OSPF_PATH, "_ospf_neighbor_rows")
    route_prefixes = _extract_function(
        _TEST_OSPF_PATH, "_ospf_route_prefixes", {"re": re}
    )
    test_neighborship = _extract_function(
        _TEST_OSPF_PATH,
        "test_ospf_neighborship",
        {
            "ospf_helpers": helper_stub,
            "_configure_dut_ospf": lambda dut, setup: calls.append(("configure", None)),
            "_ospf_neighbor_rows": neighbor_rows,
            "_ospf_route_prefixes": route_prefixes,
        },
    )

    class Dut:
        def shell(self, command):
            if "neighbor" in command:
                return {
                    "stdout": (
                        "1.1.1.1 1 Full/DR 00:00:30 10.0.0.1 "
                        "PortChannel1:10.0.0.0 0 0 0"
                    )
                }
            return {"stdout": "O>* 10.1.0.1/32 via 10.0.0.1"}

    setup = {
        "bgp_routes": ["10.1.0.1/32"],
        "nbr_addr": {"neighbor": "10.0.0.1"},
    }
    test_neighborship(setup, {"dut": Dut()}, "dut")

    assert calls == [
        ("configure", None),
        ("peers", ["10.0.0.1"]),
        ("routes", ["10.1.0.1/32"]),
    ]


def test_dynamic_route_refuses_preexisting_exact_route_before_add_or_ownership():
    calls = []

    class Host:
        hostname = "neighbor"

        @staticmethod
        def get_static_route_state(prefix, nexthop):
            calls.append("preflight")
            return {"rc": 0, "failed": False, "exists": True}

        @staticmethod
        def add_static_route(prefix, nexthop):
            calls.append("add")
            return {"rc": 0, "failed": False}

        @staticmethod
        def remove_static_route(prefix, nexthop):
            calls.append("remove")
            return {"rc": 0, "failed": False}

    helper_stub = SimpleNamespace(
        assert_command_succeeded=lambda result, description: result,
        route_prefixes=lambda dut: [],
    )
    dynamic_test = _extract_function(
        _TEST_OSPF_PATH,
        "test_ospf_dynamic_routing",
        {
            "_configure_dut_ospf": lambda dut, setup: None,
            "ospf_helpers": helper_stub,
            "wait_until": lambda *args: True,
            "sys": sys,
            "logger": SimpleNamespace(error=lambda *args: None),
        },
    )
    setup = {
        "neighbors": {"neighbor": {"host": Host()}},
        "nbr_addr": {"neighbor": "10.0.0.1"},
    }

    with pytest.raises(AssertionError, match="pre-existing static route"):
        dynamic_test(setup, {"dut": object()}, "dut")

    assert calls == ["preflight"]


def test_required_pr_pipeline_routes_relevant_ospf_changes_to_unit_test():
    source = _source(_PIPELINE_PATH)

    assert "job: detect_ospf_rework_changes" in source
    assert "stage: OSPF_Rework_Unit_Tests" in source
    assert "job: run_ospf_rework_unit_tests" in source
    assert "continueOnError: false" in source
    for path in (
        "tests/ospf",
        "tests/common/devices/eos.py",
        "tests/common/devices/sonic.py",
        "tests/common/devices/csonic.py",
    ):
        assert '"{}"'.format(path) in source
    assert "OSPF_REWORK_CHANGED;isOutput=true" in source
    assert "--noconftest" in source
    assert "tests/ospf/unit_tests/unit_test_ospf_rework.py" in source


def test_source_has_no_direct_vpp_multicast_mutation():
    source = _source(_HELPERS_PATH)
    assert "vppctl" not in source
    assert "ip mroute" not in source


def test_ospf_selection_precedes_sai_trap_side_effects():
    fixture_names = ("ospf_setup", "ospf_Bfd_setup", "trap_copp_ospf")
    fixtures = {
        node.name: {argument.arg for argument in node.args.args}
        for node in _tree(_CONFTEST_PATH).body
        if isinstance(node, ast.FunctionDef) and node.name in fixture_names
    }
    assert "trap_copp_ospf" in fixtures["ospf_setup"]
    assert "trap_copp_ospf" in fixtures["ospf_Bfd_setup"]
    assert "ospf_selection" in fixtures["ospf_setup"]
    assert "ospf_selection" in fixtures["ospf_Bfd_setup"]
    assert "ospf_selection" in fixtures["trap_copp_ospf"]
