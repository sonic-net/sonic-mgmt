"""Focused regressions for selected-peer initialization before configuration."""
import ast
import copy
import ipaddress
import json
import logging
from pathlib import Path
import random
import re
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


MODULE = Path(__file__).resolve().parents[1] / "bgp_unnumbered_helpers.py"


def _assert(condition, message):
    if not condition:
        pytest.fail(message)


def _require(condition, message):
    if not condition:
        pytest.skip(message)


@pytest.fixture
def neighbors():
    created = []

    def eos_host(adhoc, hostname, user, password, **kwargs):
        host = SimpleNamespace(
            hostname=hostname,
            eos_command=Mock(return_value={"stdout": ["EOS version"]}),
            eos_config=Mock(),
        )
        created.append(host)
        return host

    def register(devices, name, device, hostname):
        device["inventory_hostname"] = hostname
        devices[name] = device

    names = {"_selected_neighbor_names", "_selected_neighbor_specs", "_ceos_server_name", "unnumbered_neighbors",
             "_open_neighbors"}
    tree = ast.parse(MODULE.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == names
    mapper = Mock()
    namespace = {
        "copy": copy, "re": re, "pytest": pytest,
        "pytest_assert": _assert, "pytest_require": _require,
        "logger": logging.getLogger(__name__), "EosHost": eos_host,
        "NeighborDevice": dict, "register_neighbor_inventory_host": register,
        "MultiServersUtils": SimpleNamespace(get_vms_by_dut_interfaces=mapper),
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    vms = {"unused-{}".format(index): {"vm_offset": index} for index in range(126)}
    vms.update({"peer-a": {"vm_offset": 126}, "peer-b": {"vm_offset": 127}})
    tbinfo = {
        "server": "server", "vm_base": "VM01000",
        "topo": {"properties": {
            "topology": {"VMs": vms},
            "configuration": {name: {"label": name} for name in vms},
        }},
    }
    options = {
        "--bgp-unnumbered-neighbor": "peer-a",
        "--bgp-unnumbered-transit-neighbor": "peer-b",
        "--bgp-unnumbered-configure": False,
        "--bgp-unnumbered-keep-config": False,
        "--bgp-unnumbered-ceos-docker": False,
        "--neighbor_type": "eos",
    }
    marker = Mock(return_value=None)
    request = SimpleNamespace(
        config=SimpleNamespace(getoption=lambda name, default=None: options.get(name, default)),
        node=SimpleNamespace(get_closest_marker=marker),
        getfixturevalue=Mock(return_value={"eos_login": "user", "eos_password": "test-only"}),
    )
    return SimpleNamespace(
        functions=namespace, created=created, tbinfo=tbinfo, options=options,
        request=request, mapper=mapper, marker=marker,
    )


def _initialize(neighbors, scenario="plain"):
    return neighbors.functions["unnumbered_neighbors"].__wrapped__(
        neighbors.request, Mock(), neighbors.tbinfo, None, scenario,
    )


def test_only_two_selected_peers_are_initialized_from_128(neighbors):
    devices = _initialize(neighbors)
    assert list(devices) == ["peer-a", "peer-b"]
    assert [host.hostname for host in neighbors.created] == ["VM01126", "VM01127"]
    assert devices["peer-a"]["inventory_hostname"] == "VM01126"
    for host in neighbors.created:
        host.eos_command.assert_called_once_with(commands=[{"command": "show version", "output": "text"}])
        host.eos_config.assert_not_called()


@pytest.mark.parametrize("invalid", ["missing-selection", "duplicate-selection", "missing-config", "missing-vm"])
def test_invalid_selection_does_not_construct_any_endpoint(neighbors, invalid):
    if invalid == "missing-selection":
        neighbors.options["--bgp-unnumbered-transit-neighbor"] = None
    elif invalid == "duplicate-selection":
        neighbors.options["--bgp-unnumbered-transit-neighbor"] = "peer-a"
    elif invalid == "missing-config":
        del neighbors.tbinfo["topo"]["properties"]["configuration"]["peer-b"]
    else:
        del neighbors.tbinfo["topo"]["properties"]["topology"]["VMs"]["peer-b"]
    with pytest.raises(pytest.fail.Exception):
        _initialize(neighbors)
    assert not neighbors.created


def test_no_selection_skips_without_initializing_neighbors(neighbors):
    neighbors.options["--bgp-unnumbered-neighbor"] = None
    neighbors.options["--bgp-unnumbered-transit-neighbor"] = None
    with pytest.raises(pytest.skip.Exception):
        _initialize(neighbors)
    assert not neighbors.created


@pytest.mark.parametrize("failure", ["failed", "empty", "missing"])
def test_unreachable_or_invalid_cli_response_fails_before_configuration(neighbors, failure):
    original = neighbors.functions["EosHost"]

    def failed_host(*args, **kwargs):
        host = original(*args, **kwargs)
        host.eos_command.return_value = {
            "failed": {"failed": True}, "empty": {"stdout": [""]}, "missing": {},
        }[failure]
        return host

    neighbors.functions["EosHost"] = failed_host
    with pytest.raises(pytest.fail.Exception, match="CLI reachability"):
        _initialize(neighbors)
    assert len(neighbors.created) == 1
    neighbors.created[0].eos_config.assert_not_called()


def test_multi_server_mapping_preserves_global_topology_offsets(neighbors):
    neighbors.tbinfo["servers"] = {
        "first": {"vm_base": "VM10000", "dut_interfaces": "first-ports"},
        "second": {"vm_base": "VM20000", "dut_interfaces": "second-ports"},
    }

    def select(vms, interfaces):
        name = "peer-a" if interfaces == "first-ports" else "peer-b"
        vms[name]["vm_offset"] = 0
        return {name: vms[name]}

    neighbors.mapper.side_effect = select
    _initialize(neighbors)
    assert [host.hostname for host in neighbors.created] == ["VM10000", "VM20000"]
    vms = neighbors.tbinfo["topo"]["properties"]["topology"]["VMs"]
    assert vms["peer-a"]["vm_offset"] == 126
    assert vms["peer-b"]["vm_offset"] == 127


def test_ambiguous_server_mapping_is_rejected_before_initialization(neighbors):
    neighbors.tbinfo["servers"] = {
        "first": {"vm_base": "VM10000"},
        "second": {"vm_base": "VM20000"},
    }
    with pytest.raises(pytest.fail.Exception, match="more than one"):
        _initialize(neighbors)
    assert not neighbors.created


@pytest.mark.parametrize(("mode", "recover"), [
    ("keep-config", "without-configure"),
    ("keep-config", "cli"),
    ("keep-config", "marker"),
    ("no-rollback", "cli"),
    ("no-rollback", "marker"),
])
def test_retention_rejects_incompatible_modes_before_initialization(neighbors, mode, recover):
    neighbors.options[f"--bgp-unnumbered-{mode}"] = True
    neighbors.options["--bgp-unnumbered-configure"] = mode == "keep-config" and recover != "without-configure"
    if recover == "cli":
        neighbors.options["allow_recover"] = True
    elif recover == "marker":
        neighbors.marker.return_value = SimpleNamespace(kwargs={"allow_recover": True})
    with pytest.raises(pytest.fail.Exception, match="requires|allow_recover"):
        _initialize(neighbors)
    assert not neighbors.created


@pytest.fixture
def docker_host_class():
    source = MODULE.with_name("bgp_unnumbered_ceos.py")
    cls = next(node for node in ast.parse(source.read_text()).body if isinstance(node, ast.ClassDef))
    namespace = {"pytest_assert": _assert, "ipaddress": ipaddress, "json": json, "re": re}
    exec(compile(ast.Module(body=[cls], type_ignores=[]), str(source), "exec"), namespace)
    return namespace["CeosDockerHost"]


@pytest.mark.parametrize(("scenario", "configure", "no_rollback", "writable"), [
    ("plain", False, False, [False, False]),
    ("plain", False, True, [False, False]),
    ("confed_internal", True, True, [True, False]),
    ("confed_internal_dual", True, True, [True, True]),
])
def test_docker_transport_uses_inventory_host_with_scoped_writes(
        neighbors, docker_host_class, scenario, configure, no_rollback, writable):
    neighbors.options["--bgp-unnumbered-ceos-docker"] = True
    neighbors.options["--bgp-unnumbered-no-rollback"] = no_rollback
    neighbors.options["--bgp-unnumbered-configure"] = configure
    neighbors.tbinfo["group-name"] = "lab-set"
    mapping = SimpleNamespace(groups={
        "server": SimpleNamespace(get_hosts=lambda: [
            SimpleNamespace(name=name) for name in ("vm-hypervisor", "VM01126", "VM01127")
        ]),
    })
    server = SimpleNamespace(hostname="vm-hypervisor",
                             command=Mock(return_value={"rc": 0, "stdout": "EOS version"}))
    vm_factory = Mock(return_value=server)
    neighbors.functions.update(
        CeosDockerHost=docker_host_class, VMHost=vm_factory, get_inventory_files=Mock(return_value=["inventory"]),
        get_variable_manager=Mock(return_value=SimpleNamespace(_inventory=mapping)),
    )
    devices = _initialize(neighbors, scenario)

    assert list(devices) == ["peer-a", "peer-b"]
    assert [device["host"].allow_config for device in devices.values()] == writable
    assert vm_factory.call_args.args[1] == "vm-hypervisor"
    vm_factory.assert_called_once()
    assert [call.kwargs["argv"] for call in server.command.call_args_list] == [
        ["docker", "exec", f"ceos_lab-set_{vm}", "FastCli", "-p", "15", "-c", "show version"]
        for vm in ("VM01126", "VM01127")
    ]
    neighbors.request.getfixturevalue.assert_not_called()
    assert not neighbors.created


@pytest.mark.parametrize("hosts", [("vm-hypervisor", "VM01127"), ("a", "b", "VM01126")])
def test_docker_transport_refuses_missing_vm_or_ambiguous_host(neighbors, hosts):
    inventory = SimpleNamespace(groups={
        "server": SimpleNamespace(get_hosts=lambda: [SimpleNamespace(name=name) for name in hosts]),
    })
    with pytest.raises(pytest.fail.Exception, match="not in inventory|Expected one VM server"):
        neighbors.functions["_ceos_server_name"](inventory, "server", "VM01126")


def test_docker_transport_rejects_conversion_without_no_rollback(neighbors):
    neighbors.options["--bgp-unnumbered-ceos-docker"] = True
    neighbors.options["--bgp-unnumbered-configure"] = True
    with pytest.raises(pytest.fail.Exception, match="requires --bgp-unnumbered-no-rollback"):
        _initialize(neighbors)
    assert not neighbors.created


def test_docker_transport_parses_route_json_and_rejects_cli_failure(docker_host_class):
    server = SimpleNamespace(hostname="vm-hypervisor", command=Mock(
        side_effect=[{"rc": 0, "stdout": '{"vrfs": {}}'}, {"rc": 0, "stdout": "% Invalid input"}],
    ))
    host = docker_host_class(server, "lab-set", "VM01126")
    assert host.get_route("2001:db8::1/128") == {"vrfs": {}}
    assert server.command.call_args.kwargs["argv"][-1] == "show ipv6 bgp 2001:db8::1/128 | json"
    with pytest.raises(pytest.fail.Exception, match="Invalid input"):
        host.eos_command(["show version"])
    with pytest.raises(pytest.fail.Exception, match="only show"):
        host.eos_command(["show version; configure terminal"])
    assert server.command.call_count == 2


def test_docker_config_stops_on_cli_error_even_when_process_succeeds(docker_host_class):
    server = SimpleNamespace(hostname="vm-hypervisor", command=Mock(
        side_effect=[{"rc": 0, "stdout": ""}, {"rc": 0, "stdout": "% Invalid input"}],
    ))
    host = docker_host_class(server, "lab-set", "VM01126", allow_config=True)
    with pytest.raises(pytest.fail.Exception, match="Invalid input"):
        host.eos_config(["first", "second", "third"], parents=["router bgp 65000", "address-family ipv6"])
    assert [call.kwargs["argv"][-1] for call in server.command.call_args_list] == [
        "configure terminal\nrouter bgp 65000\naddress-family ipv6\nfirst",
        "configure terminal\nrouter bgp 65000\naddress-family ipv6\nsecond",
    ]


def test_docker_candidate_preserves_session_context_and_refuses_commit(docker_host_class):
    server = SimpleNamespace(hostname="vm-hypervisor", command=Mock(return_value={"rc": 0, "stdout": ""}))
    host = docker_host_class(server, "lab-set", "VM01126", allow_config=True)
    start = "configure session SM_CHECK_0123456789abcdef"
    commands = [start, "router bgp 65000", "neighbor NEW weight 30", "end"]
    host.eos_session_commands(commands)
    host.eos_session_commands([start + " abort"])
    assert [call.kwargs["argv"][-1] for call in server.command.call_args_list] == [
        "\n".join(commands), start + " abort",
    ]
    with pytest.raises(pytest.fail.Exception, match="uncommitted"):
        host.eos_session_commands([start, "commit"])
    assert server.command.call_count == 2


@pytest.fixture
def role_workflow():
    source = MODULE.with_name("test_bgp_unnumbered_roles.py")
    nodes = [
        node for node in ast.parse(source.read_text()).body
        if (isinstance(node, ast.FunctionDef) and node.name in (
            "_select_role_peers", "_peer_mode", "_preconfigured_lma_sessions", "test_bgp_unnumbered_by_role",
        ))
        or (isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "ROLE_PEERS" for target in node.targets
        ))
    ]
    namespace = {
        "random": random, "ipaddress": ipaddress, "pytest_assert": _assert,
        "_is_address": lambda value: "." in value or ":" in value,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), namespace)
    return namespace


@pytest.fixture
def role_selection(role_workflow):
    return role_workflow["_select_role_peers"]


@pytest.fixture
def nightly_checks():
    source = MODULE.with_name("test_bgp_unnumbered_nightly.py")
    names = {"_admin_cycle", "_eos_link_local", "_uses_link_local", "_show_neighbor"}
    nodes = [node for node in ast.parse(source.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    namespace = {"json": json, "re": re, "_address": ipaddress.ip_address, "pytest_assert": _assert}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), namespace)
    return namespace


@pytest.mark.parametrize("line", [
    "IPv6 is enabled, link-local is fe80::2/64",
    "IPv6 is enabled, link-local address is fe80::2/64",
    "Link-local address is FE80::2",
])
def test_nightly_parses_eos_link_local_output(nightly_checks, line):
    output = f"Ethernet1 is up, line protocol is up (connected)\n  {line}\n"
    assert nightly_checks["_eos_link_local"](output, "peer") == ipaddress.ip_address("fe80::2")


def test_nightly_rejects_output_without_an_eos_link_local_field(nightly_checks):
    output = "  Global unicast address: 2001:db8::2/64\n  ND neighbor: fe80::2\n"
    with pytest.raises(pytest.fail.Exception, match="no EOS link-local address"):
        nightly_checks["_eos_link_local"](output, "peer")


@pytest.mark.parametrize("address, interface, expected", [
    ("fe80::2", "Ethernet0", True),
    ("fe80::3", "Ethernet0", False),
    ("fe80::2", "Ethernet4", False),
])
def test_nightly_requires_actual_scoped_link_local(nightly_checks, address, interface, expected):
    path = {"peer": {"interface": interface}, "nexthops": [{"ip": address}]}
    assert nightly_checks["_uses_link_local"](path, "Ethernet0", ipaddress.ip_address("fe80::2")) == expected


def test_nightly_show_requires_the_requested_neighbor(nightly_checks):
    info = "BGP neighbor on Ethernet0: fe80::2, remote AS 65001, local AS 65000\n"
    nightly_checks["_command"] = Mock(return_value=info + "  BGP state = Established\n")
    show = nightly_checks["_show_neighbor"]
    show(None, "Ethernet0", 65001, 4)
    nightly_checks["_command"].assert_called_once_with(None, "show", "ip", "bgp", "neighbor", "Ethernet0")
    with pytest.raises(pytest.fail.Exception, match="expected Ethernet4"):
        show(None, "Ethernet4", 65001, 6)


def test_nightly_startup_runs_even_if_withdrawal_fails(nightly_checks):
    flags = '[{"flags":["UP","LOWER_UP"]}]'
    baseline = {4: {"Ethernet0": 65001, "Ethernet4": 65002}, 6: {"Ethernet0": 65001, "Ethernet4": 65002}}
    established = Mock(return_value=baseline)
    command = Mock(return_value=flags)
    recovered = Mock()
    nightly_checks.update(_command=command, _established=established,
                          wait_until=lambda timeout, interval, delay, check: check(), TIMEOUT=1, INTERVAL=1)
    peer = ("peer", "Ethernet0", 65001, ipaddress.ip_address("fe80::2"), {})
    with pytest.raises(pytest.fail.Exception, match="targeted withdrawal failed"):
        nightly_checks["_admin_cycle"](None, peer, baseline, recovered)
    assert [call.args[1:] for call in command.call_args_list] == [
        ("ip", "-j", "link", "show", "dev", "Ethernet0"),
        ("sudo", "config", "bgp", "shutdown", "neighbor", "Ethernet0"),
        ("sudo", "config", "bgp", "startup", "neighbor", "Ethernet0"),
    ]
    recovered.assert_called_once_with()


@pytest.mark.parametrize("topo, numbered, configure, expected_error", [
    ("lma_unnumber", "m3", False, "m3: lma_unnumber requires exactly one interface neighbor"),
    ("lma_unnumber", None, True, "lma_unnumber is verification-only"),
    ("lma_unnumber", None, False, None),
    ("lma", "m2", False, None),
    ("lma", None, False, "The selected transit link must remain numbered"),
])
def test_lma_role_workflow(role_workflow, topo, numbered, configure, expected_error):
    peers = ("uma", "m2", "m3")
    facts = {
        "DEVICE_METADATA": {"localhost": {"type": "LowerMgmtAggregator"}},
        "DEVICE_NEIGHBOR_METADATA": {
            "uma": {"type": "UpperMgmtAggregator"},
            "m2": {"type": "MgmtSpineRouter"}, "m3": {"type": "MgmtSpineRouter"},
        },
        "BGP_NEIGHBOR": {
            "Ethernet{}".format(4 * index): {"name": name, "asn": asn}
            for index, (name, asn) in enumerate(zip(peers, (64588, 65300, 65300)))
            if name != numbered
        },
    }
    if numbered:
        for key in ("192.0.2.1", "2001:db8::1"):
            facts["BGP_NEIGHBOR"][key] = {"name": numbered, "asn": 65300}
    properties = {
        "configuration": dict.fromkeys(peers, {}),
        "topology": {"VMs": dict.fromkeys(peers, {})},
        "bgp_unnumbered_peers": list(peers),
    }
    options = {
        "--bgp-unnumbered-configure": configure, "--bgp-unnumbered-ceos-docker": True,
        "--bgp-unnumbered-seed": 1, "--bgp-unnumbered-transit-neighbor": "m2",
    }
    dut = SimpleNamespace(hostname="dut", is_multi_asic=False, config_facts=Mock(return_value={
        "ansible_facts": facts,
    }))
    checks = ("check_unnumbered_session", "check_confed_as_presentation",
              "check_loopback_reachability", "check_confed_path_propagation")
    view = {"confed": {"identifier": 64582}}
    role_workflow.update(
        {name: Mock() for name in checks},
        logger=logging.getLogger(__name__), wait_until=Mock(return_value=True), TIMEOUT=1, INTERVAL=1,
        _sessions_ready=Mock(), _open_neighbors=Mock(), _read_transit=Mock(return_value=view),
        configure_numbered_link=Mock(),
    )
    run = role_workflow["test_bgp_unnumbered_by_role"]
    args = (SimpleNamespace(config=SimpleNamespace(getoption=options.get)),
            (dut, None, {"topo": {"name": topo, "properties": properties}}))
    if expected_error:
        with pytest.raises(pytest.fail.Exception, match=expected_error):
            run(*args)
        role_workflow["_read_transit"].assert_not_called()
    else:
        run(*args)
        role_workflow["_read_transit"].assert_called_once_with(
            dut, role_workflow["_open_neighbors"].return_value,
            {"uma": True, "m2": numbered != "m2"}, "confed_boundary",
        )
        for name in checks:
            assert role_workflow[name].call_args_list == [((dut, view, 4), {}), ((dut, view, 6), {})]
        if topo == "lma_unnumber":
            waits = [call.args for call in role_workflow["wait_until"].call_args_list]
            assert [args[-1] for args in waits] == [4, 6]
            assert [{peer["name"] for peer in args[-2]} for args in waits] == [set(peers)] * 2
        else:
            role_workflow["wait_until"].assert_not_called()
    role_workflow["configure_numbered_link"].assert_not_called()


def test_role_selection_uses_running_roles_and_selects_one_per_role(role_selection):
    facts = {
        "DEVICE_METADATA": {"localhost": {"type": "LowerSpineRouter"}},
        "DEVICE_NEIGHBOR_METADATA": {
            "a": {"type": "FabricSpineRouter"}, "b": {"type": "FabricSpineRouter"},
            "c": {"type": "UpperSpineRouter"},
        },
        "BGP_NEIGHBOR": {
            "Ethernet0": {"name": "a"}, "Ethernet4": {"name": "b"}, "Ethernet8": {"name": "c"},
            "Ethernet12": {"name": "missing-role"},
        },
    }
    peers = ("c", "b", "a", "missing-role")
    properties = {
        "topology": {"VMs": dict.fromkeys(peers, {})},
        "configuration": {name: {"properties": ["wrong"]} for name in peers},
        "configuration_properties": {"wrong": {"device_type": "FabricSpineRouter"}},
    }
    _, selected = role_selection(facts, properties, [None, None], seed=8)
    assert list(selected)[0] in {"a", "b"}
    assert list(selected)[1:] == ["c"]
    assert role_selection(facts, properties, [None, None], seed=8)[1] == selected
    assert role_selection(facts, properties, ["b", "c"], seed=8)[1] == {"b": True, "c": True}
    with pytest.raises(pytest.fail.Exception, match="no type in running DEVICE_NEIGHBOR_METADATA"):
        role_selection(facts, properties, ["missing-role", "c"], seed=8)
