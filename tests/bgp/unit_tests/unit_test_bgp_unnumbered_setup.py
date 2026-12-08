"""Host-independent regressions for opt-in conversion and failure recovery."""
import ast
from contextlib import nullcontext
import copy
import ipaddress
import json
import logging
import re
import shlex
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


MODULE = Path(__file__).resolve().parents[1] / "bgp_unnumbered_setup.py"


def _assert(condition, message):
    if not condition:
        pytest.fail(message)


@pytest.fixture
def setup_functions():
    namespace = {
        "copy": copy, "ipaddress": ipaddress, "json": json, "logger": logging.getLogger(__name__),
        "re": re, "shlex": shlex, "uuid": uuid, "pytest_assert": _assert,
        "TIMEOUT": 180, "INTERVAL": 10, "EosHost": SimpleNamespace, "CeosDockerHost": Mock,
        "wait_until": lambda timeout, interval, delay, function, *args: function(*args),
        "_address": ipaddress.ip_address,
        "_is_address": lambda value: re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", value) is not None,
        "_loopback": Mock(return_value=("192.0.2.1", "192.0.2.1/32")),
        "_routes_ready": Mock(return_value=True),
        "_link_addresses": Mock(return_value={ipaddress.ip_address("fe80::2")}),
        "_sessions_ready": Mock(return_value=True),
        "_vtysh_json": Mock(return_value={"ipv4Unicast": {"peers": {}}}),
        "check_loopback_reachability": Mock(),
    }
    tree = ast.parse(MODULE.read_text())
    nodes = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        or isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id in ("LOCK", "SESSION_FIELDS")
            for target in node.targets
        )
    ]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    return namespace


@pytest.fixture
def lab(setup_functions):
    events = []
    setup_functions["time"] = SimpleNamespace(sleep=lambda seconds: events.append(("sleep", seconds)))
    initial_bgp = "router bgp 65200\n neighbor 10.1.0.0 remote-as 65100\n"
    initial_interface = "interface Ethernet1\n no switchport\n ip address 10.1.0.1/31\n"
    fault = {"at": None}

    def eos_command(commands):
        command = commands[0]["command"]
        events.append(("eos-command", command))
        if command.startswith("copy running-config"):
            return {"stdout": ["Copy completed successfully"]}
        if command == "show running-config | section router bgp":
            return {"stdout": [initial_bgp]}
        if command.startswith("show running-config interfaces"):
            return {"stdout": [initial_interface]}
        assert command.startswith("delete flash:")
        return {"stdout": ["Deleted"]}

    def eos_config(lines, **kwargs):
        events.append(("eos-config", lines, kwargs))
        if fault["at"] == "conversion" and lines[0] == "ipv6 enable":
            raise RuntimeError("partial conversion failed")
        if fault["at"] == "eos-restore" and lines[0].startswith("configure replace"):
            raise RuntimeError("EOS restoration failed")
        return {}

    def shell(command, module_ignore_errors):
        events.append(("dut", command))
        if fault["at"] == "dut-restore" and "config reload" in command:
            return {"rc": 1, "stderr": "reload failed"}
        return {"rc": 0, "stdout": "", "stderr": ""}

    eos = SimpleNamespace(eos_command=Mock(side_effect=eos_command), eos_config=Mock(side_effect=eos_config))
    dut = SimpleNamespace(hostname="dut", shell=Mock(side_effect=shell))
    source = {
        "name": "peer-a", "host": eos, "asn": 65200,
        "keys": {4: "10.1.0.1", 6: "2001:db8:1::1"},
        "locals": {4: "10.1.0.0", 6: "2001:db8:1::"},
        "running_bgp": initial_bgp,
    }
    plan = {
        "peers": [source, {"name": "peer-b"}],
        "interface": "Ethernet0",
        "prefixes": [ipaddress.ip_interface("10.1.0.0/31"), ipaddress.ip_interface("2001:db8:1::/64")],
        "eos_interface": "Ethernet1",
        "eos_prefixes": {4: "10.1.0.1/31", 6: "2001:db8:1::1/64"},
        "eos_running_interface": initial_interface, "dut_asn": 65100,
        "session": {"name": "peer-a", "asn": "65200", "admin_status": "up", "address_family": "both"},
    }
    setup_functions["_conversion_plan"] = Mock(return_value=plan)
    setup_functions["_baseline_restored"] = Mock(return_value=True)
    options = {
        "--bgp-unnumbered-allow-disruptive-restore": True,
        "numprocesses": 0,
    }
    finalizers = []
    request = SimpleNamespace(
        config=SimpleNamespace(getoption=lambda name, default=None: options.get(name, default)),
        addfinalizer=finalizers.append,
    )
    return SimpleNamespace(
        functions=setup_functions, request=request, options=options, finalizers=finalizers,
        dut=dut, eos=eos, events=events, fault=fault, plan=plan,
    )


def _convert(lab):
    lab.functions["configure_numbered_link"](lab.request, lab.dut, {}, ["peer-a", "peer-b"])


def _dut_commands(lab):
    return [event[1] for event in lab.events if event[0] == "dut"]


@pytest.mark.parametrize("preserve", [True, False])
def test_framework_health_check_restore_honors_no_rollback(preserve, caplog):
    path = MODULE.parents[1] / "conftest.py"
    node = next(node for node in ast.parse(path.read_text(encoding="utf-8")).body
                if isinstance(node, ast.FunctionDef) and node.name == "restore_config_db_and_config_reload")
    executor = Mock()
    reload = Mock()
    namespace = {
        "logger": logging.getLogger(__name__), "json": json,
        "SafeThreadPoolExecutor": Mock(return_value=nullcontext(executor)), "config_reload": reload,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    options = {"skip_sanity": False}
    if preserve:
        options["--bgp-unnumbered-no-rollback"] = True
    request = SimpleNamespace(config=SimpleNamespace(getoption=lambda name, default=None: options.get(name, default)))
    dut = SimpleNamespace(hostname="dut", is_multi_asic=False, copy=Mock())
    namespace[node.name]({"dut": {"pre_running_config": {None: {}}}}, [dut], request)

    if preserve:
        dut.copy.assert_not_called()
        executor.submit.assert_not_called()
        assert "skipping DUT config restore and reload" in caplog.text
    else:
        dut.copy.assert_called_once_with(content="{}", dest="/etc/sonic/config_db.json", verbose=False)
        executor.submit.assert_called_once_with(
            reload, dut, wait_before_force_reload=300, safe_reload=True,
            check_intf_up_ports=True, wait_for_bgp=True,
        )


def test_conversion_order_and_numbered_restoration(lab):
    lab.plan["prefixes"].reverse()
    _convert(lab)
    commands = _dut_commands(lab)
    deleted = [command for command in commands if "CONFIG_DB DEL" in command]
    assert len(deleted) == 2
    assert any("BGP_NEIGHBOR|10.1.0.1" in command for command in deleted)
    assert any("BGP_NEIGHBOR|2001:db8:1::1" in command for command in deleted)
    enable = next(index for index, command in enumerate(commands) if "enable use-link-local-only" in command)
    removals = [index for index, command in enumerate(commands) if "interface ip remove" in command]
    create = next(index for index, command in enumerate(commands) if "CONFIG_DB HSET" in command)
    assert enable < min(removals) <= max(removals) < create
    link_local = next(index for index, event in enumerate(lab.events)
                      if event[0] == "dut" and "enable use-link-local-only" in event[1])
    assert lab.events[link_local + 1:link_local + 5] == [
        ("sleep", 5),
        ("dut", "sudo config interface ip remove Ethernet0 10.1.0.0/31"),
        ("sleep", 5),
        ("dut", "sudo config interface ip remove Ethernet0 2001:db8:1::/64"),
    ]
    assert all("/etc/sonic/config_db.json" not in command for command in commands)
    assert any("config save -y /tmp/sonic-mgmt-bgp-unnumbered-" in command for command in commands)
    assert any("umask 077; config save -y" in command for command in commands)
    assert not any("-m json.tool" in command for command in commands)

    lab.finalizers[0]()
    commands = _dut_commands(lab)
    assert any("config reload -y /tmp/sonic-mgmt-bgp-unnumbered-" in command for command in commands)
    assert any(event[0] == "eos-config" and event[1][0].startswith("configure replace") for event in lab.events)
    assert lab.functions["check_loopback_reachability"].call_count == 2
    assert "rmdir" in commands[-1]


def test_missing_disruption_acknowledgment_does_not_touch_devices(lab):
    lab.options["--bgp-unnumbered-allow-disruptive-restore"] = False
    with pytest.raises(pytest.fail.Exception, match="requires"):
        _convert(lab)
    assert not lab.events and not lab.finalizers


@pytest.mark.parametrize("workers", [2, "auto"])
def test_parallel_conversion_is_rejected(lab, workers):
    lab.options["numprocesses"] = workers
    with pytest.raises(pytest.fail.Exception, match="serially"):
        _convert(lab)
    assert not lab.events and not lab.finalizers


def test_preflight_failure_releases_lock_without_config_restore(lab):
    lab.functions["_conversion_plan"].side_effect = RuntimeError("not a numbered baseline")
    with pytest.raises(RuntimeError, match="numbered"):
        _convert(lab)
    lab.finalizers[0]()
    commands = _dut_commands(lab)
    assert not any("config reload" in command or "CONFIG_DB DEL" in command for command in commands)
    assert "rmdir" in commands[-1]


@pytest.mark.parametrize("keep_config", [False, True])
def test_partial_setup_failure_still_restores_both_devices(lab, keep_config):
    lab.options["--bgp-unnumbered-keep-config"] = keep_config
    lab.fault["at"] = "conversion"
    with pytest.raises(RuntimeError, match="partial conversion"):
        _convert(lab)
    lab.finalizers[0]()
    assert any("config reload" in command for command in _dut_commands(lab))
    assert any(event[0] == "eos-config" and event[1][0].startswith("configure replace") for event in lab.events)
    assert "rmdir" in _dut_commands(lab)[-1]


@pytest.mark.parametrize("test_failed", [False, True])
def test_keep_config_retains_converted_configuration_and_backups(lab, test_failed, caplog):
    lab.options["--bgp-unnumbered-keep-config"] = True
    _convert(lab)
    if test_failed:
        with pytest.raises(pytest.fail.Exception):
            pytest.fail("verification failed after successful conversion")
    lab.finalizers[0]()
    commands = _dut_commands(lab)
    assert not any("config reload" in command or command.startswith("sudo rm") for command in commands)
    assert not any(event[0] == "eos-config" and event[1][0].startswith("configure replace") for event in lab.events)
    assert not any(event[0] == "eos-command" and event[1].startswith("delete ") for event in lab.events)
    assert "rmdir" in commands[-1]
    assert not lab.functions["_baseline_restored"].called
    assert "Retaining converted running configuration" in caplog.text
    assert "Original backups remain" in caplog.text


@pytest.mark.parametrize("failure", ["sessions", "global-address"])
def test_unready_conversion_rolls_back_even_with_keep_config(lab, failure):
    lab.options["--bgp-unnumbered-keep-config"] = True
    if failure == "sessions":
        lab.functions["_sessions_ready"].return_value = False
    else:
        lab.functions["_link_addresses"].return_value = {
            ipaddress.ip_address("fe80::2"), ipaddress.ip_address("192.0.2.2"),
        }
    with pytest.raises(pytest.fail.Exception, match="did not become ready"):
        _convert(lab)
    lab.finalizers[0]()
    assert any("config reload" in command for command in _dut_commands(lab))
    assert any(event[0] == "eos-config" and event[1][0].startswith("configure replace") for event in lab.events)


@pytest.mark.parametrize("outcome", ["baseline-fails", "partial", "unready", "complete"])
def test_no_rollback_preserves_changed_state_and_backups(lab, outcome, caplog):
    lab.options["--bgp-unnumbered-no-rollback"] = True
    lab.options["--bgp-unnumbered-allow-disruptive-restore"] = False
    if outcome == "baseline-fails":
        lab.functions["_conversion_plan"].side_effect = RuntimeError("baseline failed")
        with pytest.raises(RuntimeError, match="baseline failed"):
            _convert(lab)
    elif outcome == "partial":
        lab.fault["at"] = "conversion"
        with pytest.raises(RuntimeError, match="partial conversion"):
            _convert(lab)
    elif outcome == "unready":
        lab.functions["_sessions_ready"].return_value = False
        with pytest.raises(pytest.fail.Exception, match="did not become ready"):
            _convert(lab)
    else:
        _convert(lab)
    lab.finalizers[0]()

    commands = _dut_commands(lab)
    assert not any("config reload" in cmd or cmd.startswith("sudo rm") for cmd in commands)
    assert not any(event[0] == "eos-config" and event[1][0].startswith("configure replace") for event in lab.events)
    assert not any(event[0] == "eos-command" and event[1].startswith("delete ") for event in lab.events)
    assert any("rmdir" in cmd for cmd in commands) == (outcome == "baseline-fails")
    assert any("CONFIG_DB DEL" in cmd for cmd in commands) == (outcome != "baseline-fails")
    assert ("No rollback: retaining" in caplog.text) == (outcome != "baseline-fails")


@pytest.mark.parametrize("fault", ["eos-restore", "dut-restore"])
def test_restore_failure_attempts_both_devices_and_retains_recovery_material(lab, fault, caplog):
    _convert(lab)
    lab.fault["at"] = fault
    error = RuntimeError if fault == "eos-restore" else pytest.fail.Exception
    with pytest.raises(error):
        lab.finalizers[0]()
    assert any("config reload" in command for command in _dut_commands(lab))
    assert any(event[0] == "eos-config" and event[1][0].startswith("configure replace") for event in lab.events)
    assert not any("rmdir" in command or command.startswith("sudo rm") for command in _dut_commands(lab))
    assert not any(event[0] == "eos-command" and event[1].startswith("delete ") for event in lab.events)
    assert "Recovery incomplete" in caplog.text


def test_unconfirmed_eos_backup_prevents_config_mutation(lab):
    lab.eos.eos_command.side_effect = lambda commands: {"stdout": ["No confirmed backup"]}
    with pytest.raises(pytest.fail.Exception, match="backup was not confirmed"):
        _convert(lab)
    lab.finalizers[0]()
    assert not any("CONFIG_DB DEL" in command or "config reload" in command for command in _dut_commands(lab))


@pytest.mark.parametrize("missing", ["ipv6", "interface", "local_addr"])
def test_numbered_peer_requires_a_real_dual_stack_baseline(setup_functions, missing):
    entries = {
        "10.1.0.1": {"name": "peer-a", "asn": "65200", "local_addr": "10.1.0.0"},
        "2001:db8:1::1": {"name": "peer-a", "asn": "65200", "local_addr": "2001:db8:1::"},
    }
    if missing == "ipv6":
        del entries["2001:db8:1::1"]
    elif missing == "interface":
        entries["Ethernet0"] = entries.pop("2001:db8:1::1")
    else:
        del entries["10.1.0.1"]["local_addr"]
    neighbor = {"host": SimpleNamespace(), "conf": {}}
    with pytest.raises(pytest.fail.Exception):
        setup_functions["_numbered_peer"]({"BGP_NEIGHBOR": entries}, "peer-a", neighbor)


@pytest.mark.parametrize("unsupported", [None, "policy", "extra-address", "inconsistent-session"])
def test_conversion_plan_uses_current_addresses_and_rejects_unsafe_baselines(setup_functions, unsupported):
    facts = {"PORT": {"Ethernet0": {}}, "INTERFACE": {"Ethernet0": {
        "10.1.0.0/31": {}, "2001:db8:1::/64": {},
    }}, "BGP_NEIGHBOR": {}}
    for name, asn, addresses in [
        ("peer-a", "65200", [("10.1.0.1", "10.1.0.0"), ("2001:db8:1::1", "2001:db8:1::")]),
        ("peer-b", "65300", [("10.2.0.1", "10.2.0.0"), ("2001:db8:2::1", "2001:db8:2::")]),
    ]:
        for remote, local in addresses:
            facts["BGP_NEIGHBOR"][remote] = {
                "name": name, "asn": asn, "local_addr": local, "admin_status": "up",
            }
    bgp = (
        "router bgp 65200\n neighbor 10.1.0.0 remote-as 65100\n"
        " neighbor 2001:db8:1:: remote-as 65100\n"
    )
    if unsupported == "policy":
        bgp += " neighbor 10.1.0.0 route-map KEEP_FILTER in\n"
    elif unsupported == "extra-address":
        facts["INTERFACE"]["Ethernet0"]["198.51.100.1/32"] = {}
    elif unsupported == "inconsistent-session":
        facts["BGP_NEIGHBOR"]["2001:db8:1::1"]["keepalive"] = "3"
    interface = (
        "interface Ethernet1\n no switchport\n ip address 10.1.0.1/31\n"
        " ipv6 address 2001:db8:1::1/64\n"
    )
    source = SimpleNamespace(eos_command=Mock(side_effect=lambda commands: {
        "stdout": [interface if "interfaces" in commands[0]["command"] else bgp],
    }))
    second = SimpleNamespace(eos_command=Mock(return_value={"stdout": ["router bgp 65300\n"]}))
    inventory = {
        "peer-a": {"host": source, "conf": {"interfaces": {"Ethernet1": {
            "ipv4": "10.1.0.1/31", "ipv6": "2001:db8:1::1/64",
        }}}},
        "peer-b": {"host": second, "conf": {}},
    }
    dut = SimpleNamespace(
        hostname="dut", is_multi_asic=False,
        config_facts=Mock(return_value={"ansible_facts": facts}),
    )
    setup_functions["_vtysh"] = Mock(return_value="router bgp 65100\n")
    setup_functions["_bgp_config"] = lambda text, device: {
        "member": int(re.search(r"router bgp (\d+)", text).group(1)), "identifier": None,
    }
    if unsupported:
        with pytest.raises(pytest.fail.Exception):
            setup_functions["_conversion_plan"](dut, inventory, ["peer-a", "peer-b"])
    else:
        plan = setup_functions["_conversion_plan"](dut, inventory, ["peer-a", "peer-b"])
        assert plan["interface"] == "Ethernet0"
        assert plan["eos_interface"] == "Ethernet1"
        assert plan["session"] == {
            "name": "peer-a", "asn": "65200", "admin_status": "up", "address_family": "both",
        }
        assert {str(prefix) for prefix in plan["prefixes"]} == {"10.1.0.0/31", "2001:db8:1::/64"}


@pytest.mark.parametrize("state", ["services-down", "frr-down", "config-mismatch", "peer-down", "ready"])
def test_restoration_waits_for_services_configuration_and_original_peers(setup_functions, state):
    facts = {"BGP_NEIGHBOR": {"10.1.0.1": {"asn": "65200"}}, "INTERFACE": {}}
    actual = copy.deepcopy(facts)
    if state == "config-mismatch":
        actual["BGP_NEIGHBOR"] = {}
    summary = {"ipv4Unicast": {"peers": {"10.1.0.1": {
        "state": "Idle" if state == "peer-down" else "Established", "remoteAs": 65200,
    }}}}
    dut = SimpleNamespace(
        hostname="dut",
        critical_services_fully_started=Mock(return_value=state != "services-down"),
        shell=Mock(return_value={"rc": 1 if state == "frr-down" else 0, "stdout": json.dumps(summary)}),
        config_facts=Mock(return_value={"ansible_facts": actual}),
    )
    plan = {"facts": facts, "peers": [], "established": {"ipv4Unicast": {"10.1.0.1": 65200}}}
    assert setup_functions["_baseline_restored"](dut, plan) == (state == "ready")


@pytest.mark.parametrize("scenario", ["confed_internal", "confed_boundary", "confed_internal_dual"])
def test_automatic_conversion_rejects_unimplemented_confed_scenarios(scenario):
    path = MODULE.parent / "bgp_unnumbered_helpers.py"
    tree = ast.parse(path.read_text())
    nodes = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in ("_selected_neighbor_names", "unnumbered_transit")
    ]
    namespace = {"pytest": pytest, "pytest_assert": _assert, "pytest_require": _assert}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    options = {
        "--bgp-unnumbered-neighbor": "peer-a", "--bgp-unnumbered-transit-neighbor": "peer-b",
        "--bgp-unnumbered-configure": True,
        "--bgp-unnumbered-keep-config": False,
    }
    request = SimpleNamespace(config=SimpleNamespace(getoption=lambda name, default=None: options.get(name, default)))
    with pytest.raises(pytest.fail.Exception, match="ordinary scenario only"):
        namespace["unnumbered_transit"].__wrapped__(request, None, {}, scenario)
