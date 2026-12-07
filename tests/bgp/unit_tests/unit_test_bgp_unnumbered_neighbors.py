"""Focused regressions for selected-peer initialization before configuration."""
import ast
import copy
import ipaddress
import json
import logging
from pathlib import Path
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

    names = {"_selected_neighbor_names", "_selected_neighbor_specs", "_ceos_server_name", "unnumbered_neighbors"}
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


def _initialize(neighbors):
    return neighbors.functions["unnumbered_neighbors"].__wrapped__(
        neighbors.request, Mock(), neighbors.tbinfo, None,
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


@pytest.mark.parametrize("recover", ["without-configure", "cli", "marker"])
def test_keep_config_rejects_incompatible_modes_before_initialization(neighbors, recover):
    neighbors.options["--bgp-unnumbered-keep-config"] = True
    if recover != "without-configure":
        neighbors.options["--bgp-unnumbered-configure"] = True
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


def test_docker_transport_uses_inventory_host_not_vm_ssh_credentials(neighbors, docker_host_class):
    neighbors.options["--bgp-unnumbered-ceos-docker"] = True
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
    devices = _initialize(neighbors)

    assert list(devices) == ["peer-a", "peer-b"]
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
