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


@pytest.mark.parametrize("asns, valid", [
    ([65002], True), ([65002, 65002], True), ([65002, 65003], False), ([65001, 65001], False),
])
def test_shared_member_scenario_requires_one_common_peer_as(setup_functions, asns, valid):
    dut = {"member": 65001, "identifier": 65000, "peers": {65002, 65003}}
    peers = [{"name": str(index), "asn": asn, "bgp": {"member": asn, "identifier": 65000, "peers": {65001}}}
             for index, asn in enumerate(asns)]
    validate = setup_functions["_validate_scenario"]
    if valid:
        assert validate("confed_shared_member", dut, peers) == dut
    else:
        with pytest.raises((AssertionError, pytest.fail.Exception), match="share one member-AS"):
            validate("confed_shared_member", dut, peers)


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
        "_af": lambda version: f"ipv{version}Unicast",
    }
    tree = ast.parse(MODULE.read_text())
    nodes = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        or isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id in ("LOCK", "SESSION_FIELDS", "CONFED_CASE_PREFIXES")
            for target in node.targets
        )
    ]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    helpers = MODULE.with_name("bgp_unnumbered_helpers.py")
    nodes = [node for node in ast.parse(helpers.read_text()).body
             if isinstance(node, ast.FunctionDef)
             and node.name in ("_parse_as_list", "_bgp_config", "_validate_scenario")]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(helpers), "exec"), namespace)
    return namespace


@pytest.fixture
def lab(setup_functions):
    events = []
    setup_functions["time"] = SimpleNamespace(sleep=lambda seconds: events.append(("sleep", seconds)))
    initial_bgp = (
        "router bgp 65200\n"
        "   neighbor 10.1.0.0 remote-as 65100\n"
        "   neighbor 10.1.0.0 description to DUT\n"
        "   neighbor 10.1.0.0 next-hop-self\n"
        "   neighbor 10.1.0.0 maximum-routes 0\n"
        "   neighbor 10.1.0.0 allowas-in 1\n"
        "   neighbor 2001:db8:1:: remote-as 65100\n"
        "   neighbor 2001:db8:1:: description to DUT\n"
        "   neighbor 2001:db8:1:: next-hop-self\n"
        "   neighbor 2001:db8:1:: maximum-routes 0\n"
        "   neighbor 2001:db8:1:: allowas-in 1\n"
        "   address-family ipv6\n"
        "      neighbor 2001:db8:1:: activate\n"
    )
    initial_interface = "interface Ethernet1\n no switchport\n ip address 10.1.0.1/31\n"
    fault = {"at": None}

    def eos_command(commands):
        if isinstance(commands[0], str):
            events.append(("candidate", commands))
            if fault["at"] == "candidate" and len(commands) > 1:
                return {"stdout": ["% Invalid input"] * len(commands)}
            return {"stdout": [""] * len(commands)}
        command = commands[0]["command"]
        events.append(("eos-command", command))
        if command.startswith("copy running-config"):
            return {"stdout": ["Copy completed successfully"]}
        if command.startswith("dir flash:"):
            return {"stdout": [command.split(":")[1]]}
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
    link = {
        "peer": source,
        "interface": "Ethernet0",
        "prefixes": [ipaddress.ip_interface("10.1.0.0/31"), ipaddress.ip_interface("2001:db8:1::/64")],
        "eos_interface": "Ethernet1",
        "eos_prefixes": {4: "10.1.0.1/31", 6: "2001:db8:1::1/64"},
        "eos_running_interface": initial_interface,
        "eos_settings": setup_functions["_eos_neighbor_migration"](source, 65100),
        "session": {"name": "peer-a", "asn": "65200", "admin_status": "up", "address_family": "both"},
    }
    plan = {"peers": [source, {"name": "peer-b"}], "links": [link], "dut_asn": 65100}
    setup_functions["_conversion_plan"] = Mock(return_value=plan)
    setup_functions["_baseline_restored"] = Mock(return_value=True)
    options = {
        "--bgp-unnumbered-allow-disruptive-restore": True,
        "--bgp-unnumbered-flap-after-conversion": False,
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


def test_conversion_applies_running_settings_before_binding_interface(lab):
    _convert(lab)
    writes = [(event[1], event[2].get("parents")) for event in lab.events if event[0] == "eos-config"]
    maximum = [(i, line, parents) for i, (lines, parents) in enumerate(writes)
               for line in lines if "maximum-routes" in line]
    [(index, line, parents)] = maximum
    group = line.split()[1]
    assert line == f"neighbor {group} maximum-routes 0"
    assert parents == "router bgp 65200"
    assert f"neighbor {group} description to DUT" in writes[index][0]
    assert f"neighbor {group} next-hop-self" in writes[index][0]
    assert f"neighbor {group} allowas-in 1" in writes[index][0]
    bind = next(i for i, (lines, _) in enumerate(writes) if any(
        line == f"neighbor interface Ethernet1 peer-group {group} remote-as 65100" for line in lines
    ))
    assert index < bind
    assert not any("send-community" in line for lines, _ in writes for line in lines)
    candidate, abort = [event[1] for event in lab.events if event[0] == "candidate"]
    assert f"neighbor {group} maximum-routes 0" in candidate
    assert f"neighbor interface Ethernet1 peer-group {group} remote-as 65100" in candidate
    assert abort == [candidate[0] + " abort"]
    assert not any(command.startswith("commit") for command in candidate)


def test_rejected_eos_candidate_stops_before_dut_mutation(lab):
    lab.fault["at"] = "candidate"
    with pytest.raises(pytest.fail.Exception, match="EOS rejected candidate"):
        _convert(lab)
    lab.finalizers[0]()
    candidate, abort = [event[1] for event in lab.events if event[0] == "candidate"]
    assert abort == [candidate[0] + " abort"]
    assert not any("CONFIG_DB DEL" in command or "config save" in command for command in _dut_commands(lab))


@pytest.mark.parametrize(("ipv6_global", "error"), [
    ("maximum-routes 100 warning-only\n   neighbor 2001:DB8::1 allowas-in 1", None),
    ("maximum-routes 200 warning-only\n   neighbor 2001:DB8::1 allowas-in 1", "differing global.*maximum-routes"),
    ("maximum-routes 100 warning-only\n   neighbor 2001:DB8::1 allowas-in 2", "differing global.*allowas-in"),
    ("password value-not-to-be-rendered", "command password"),
])
def test_eos_migration_preserves_scopes_and_rejects_unmergeable_settings(setup_functions, ipv6_global, error):
    source = {
        "asn": 65200, "locals": {4: "192.0.2.1", 6: "2001:db8::1"},
        "running_bgp": (
            "router bgp 65200\n"
            "   neighbor 192.0.2.1 remote-as 65100\n"
            "   neighbor 192.0.2.1 maximum-routes 100 warning-only\n"
            "   neighbor 192.0.2.1 allowas-in 1\n"
            "   neighbor 192.0.2.1 weight 30\n"
            "   neighbor 2001:DB8::1 remote-as 65100\n"
            "   neighbor 2001:DB8::1 weight 30\n"
            f"   neighbor 2001:DB8::1 {ipv6_global}\n"
            "   neighbor 192.0.2.99 maximum-routes 500\n"
            "   !\n"
            "   address-family ipv4\n"
            "      neighbor 192.0.2.1 route-map V4-IN in\n"
            "      neighbor 192.0.2.1 route-map V4-OUT out\n"
            "   !\n"
            "   address-family ipv6\n"
            "      neighbor 2001:DB8::1 route-map V6-IN in\n"
            "      neighbor 2001:DB8::1 allowas-in 3\n"
            "      neighbor 2001:DB8::1 activate\n"
        ),
    }
    migrate = setup_functions["_eos_neighbor_migration"]
    if error:
        with pytest.raises(pytest.fail.Exception, match=error) as failure:
            migrate(source, 65100)
        assert "value-not-to-be-rendered" not in str(failure.value)
    else:
        assert migrate(source, 65100) == {
            None: ["maximum-routes 100 warning-only", "allowas-in 1", "weight 30"],
            4: ["route-map V4-IN in", "route-map V4-OUT out", "activate", "next-hop address-family ipv6 originate"],
            6: ["route-map V6-IN in", "allowas-in 3", "activate"],
        }


@pytest.mark.parametrize("enabled", [None, False, True])
def test_conversion_flaps_by_default_after_creating_peer(lab, enabled):
    if enabled is None:
        del lab.options["--bgp-unnumbered-flap-after-conversion"]
    else:
        lab.options["--bgp-unnumbered-flap-after-conversion"] = enabled
    flags = iter([["UP", "LOWER_UP"], [], ["UP", "LOWER_UP"]])
    shell = lab.dut.shell.side_effect

    def with_link_state(command, module_ignore_errors):
        if command == "ip -j link show dev Ethernet0":
            return {"rc": 0, "stdout": json.dumps([{"flags": next(flags)}])}
        return shell(command, module_ignore_errors)

    lab.dut.shell.side_effect = with_link_state
    _convert(lab)

    commands = _dut_commands(lab)
    flap_commands = [cmd for cmd in commands if "interface shutdown" in cmd or "interface startup" in cmd]
    if enabled is not False:
        assert flap_commands == ["sudo config interface shutdown Ethernet0", "sudo config interface startup Ethernet0"]
        created = next(i for i, cmd in enumerate(commands) if "CONFIG_DB HSET" in cmd)
        assert created < commands.index(flap_commands[0])
    else:
        assert not flap_commands


def test_flap_attempts_startup_when_down_check_fails(setup_functions):
    dut = SimpleNamespace(shell=Mock(return_value={"rc": 0, "stdout": '[{"flags": ["UP", "LOWER_UP"]}]'}))
    with pytest.raises(pytest.fail.Exception, match="did not go down"):
        setup_functions["_flap_converted_interface"](dut, "Ethernet0")
    dut.shell.assert_called_with("sudo config interface startup Ethernet0", module_ignore_errors=True)


def test_role_trial_checks_each_link_before_next_mutation(lab):
    first = lab.plan["links"][0]
    second = dict(first, peer=dict(first["peer"], name="peer-b"), interface="Ethernet4")
    lab.plan["links"].append(second)
    events = []
    lab.functions["_convert_link"] = Mock(side_effect=lambda dut, link, *_: events.append(link["interface"]))
    lab.request.node = object()
    lab.request.session = SimpleNamespace(items=[lab.request.node])
    lab.options.update({"--bgp-unnumbered-no-rollback": True, "--bgp-unnumbered-rollback-on-success": True})

    def verify(name):
        events.append(name)
        raise RuntimeError("First stage failed")

    with pytest.raises(RuntimeError, match="First stage failed"):
        lab.functions["configure_numbered_link"](
            lab.request, lab.dut, {}, [], "confed_internal_dual", role_run={"after_link": verify},
        )
    lab.finalizers[0]()
    assert events == ["Ethernet0", "peer-a"]
    assert not hasattr(lab.request.session, "_bgp_unnumbered_rollback")
    assert not any("config reload" in cmd or "rmdir" in cmd for cmd in _dut_commands(lab))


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
    lab.plan["links"][0]["prefixes"].reverse()
    _convert(lab)
    commands = _dut_commands(lab)
    deleted = [command for command in commands if "CONFIG_DB DEL" in command]
    assert len(deleted) == 2
    assert any("BGP_NEIGHBOR|10.1.0.1" in command for command in deleted)
    assert any("BGP_NEIGHBOR|2001:db8:1::1" in command for command in deleted)
    enable = next(index for index, command in enumerate(commands) if "enable use-link-local-only" in command)
    removals = [index for index, command in enumerate(commands) if "interface ip remove" in command]
    create = next(index for index, command in enumerate(commands) if "CONFIG_DB HSET" in command)
    assert min(removals) < max(removals) < enable < create
    link_local = next(index for index, event in enumerate(lab.events)
                      if event[0] == "dut" and "enable use-link-local-only" in event[1])
    assert lab.events[link_local - 4:link_local] == [
        ("dut", "sudo config interface ip remove Ethernet0 10.1.0.0/31"),
        ("sleep", 5),
        ("dut", "sudo config interface ip remove Ethernet0 2001:db8:1::/64"),
        ("sleep", 5),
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
    original = lab.eos.eos_command.side_effect
    lab.eos.eos_command.side_effect = lambda commands: (
        original(commands) if isinstance(commands[0], str) else {"stdout": ["No confirmed backup"]}
    )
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


@pytest.mark.parametrize(("scenario", "unsupported"), [
    (scenario, unsupported)
    for scenario in ("plain", "confed_boundary")
    for unsupported in (None, "policy", "extra-address", "inconsistent-session")
] + [
    ("confed_boundary", unsupported)
    for unsupported in ("wrong-confed", "wrong-internal-as", "wrong-external-as")
 ] + [
    ("confed_internal", None),
    ("confed_internal_dual", None),
    ("confed_internal_dual", "second-link-policy"),
])
def test_conversion_plan_uses_current_addresses_and_rejects_unsafe_baselines(setup_functions, unsupported, scenario):
    confed = scenario != "plain"
    all_internal = scenario in ("confed_internal", "confed_internal_dual")
    facts = {"PORT": {"Ethernet0": {}}, "INTERFACE": {"Ethernet0": {
        "10.1.0.0/31": {}, "2001:db8:1::/64": {},
    }}, "BGP_NEIGHBOR": {}}
    facts["PORT"]["Ethernet4"] = {}
    facts["INTERFACE"]["Ethernet4"] = {"10.2.0.0/31": {}, "2001:db8:2::/64": {}}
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
        " neighbor 10.1.0.0 maximum-routes 1000\n"
        " neighbor 2001:db8:1:: maximum-routes 1000\n"
    )
    dut_bgp = "router bgp 65100\n"
    downstream_bgp = "router bgp 65300\n"
    if confed:
        bgp += " bgp confederation identifier {}\n bgp confederation peers 65100\n".format(
            64501 if unsupported == "wrong-confed" else 64500,
        )
        dut_bgp += " bgp confederation identifier 64500\n bgp confederation peers 65200\n"
        if all_internal:
            dut_bgp = dut_bgp.replace("peers 65200", "peers 65200 65300")
            downstream_bgp += (
                " bgp confederation identifier 64500\n bgp confederation peers 65100\n"
                " neighbor 10.2.0.0 remote-as 65100\n neighbor 2001:db8:2:: remote-as 65100\n"
                " neighbor 10.2.0.0 maximum-routes 200\n"
                " neighbor 2001:db8:2:: maximum-routes 200\n"
            )
        if unsupported == "second-link-policy":
            downstream_bgp += " neighbor 10.2.0.0 route-map KEEP_FILTER in\n"
        if unsupported == "wrong-internal-as":
            bgp = bgp.replace("remote-as 65100", "remote-as 64500")
        presented_b = 65100 if all_internal or unsupported == "wrong-external-as" else 64500
        setup_functions["_vtysh_json"].return_value = {
            "ipv4Unicast": {"peers": {"10.1.0.1": {"localAs": 65100}, "10.2.0.1": {"localAs": presented_b}}},
            "ipv6Unicast": {"peers": {
                "2001:db8:1::1": {"localAs": 65100}, "2001:db8:2::1": {"localAs": presented_b},
            }},
        }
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
    downstream_interface = interface.replace("10.1.0.", "10.2.0.").replace("db8:1:", "db8:2:")
    second = SimpleNamespace(eos_command=Mock(side_effect=lambda commands: {
        "stdout": [downstream_interface if "interfaces" in commands[0]["command"] else downstream_bgp],
    }))
    inventory = {
        "peer-a": {"host": source, "conf": {"interfaces": {"Ethernet1": {
            "ipv4": "10.1.0.1/31", "ipv6": "2001:db8:1::1/64",
        }}}},
        "peer-b": {"host": second, "conf": {"interfaces": {"Ethernet1": {
            "ipv4": "10.2.0.1/31", "ipv6": "2001:db8:2::1/64",
        }}}},
    }
    dut = SimpleNamespace(
        hostname="dut", is_multi_asic=False,
        config_facts=Mock(return_value={"ansible_facts": facts}),
    )
    setup_functions["_vtysh"] = Mock(return_value=dut_bgp)
    if unsupported:
        with pytest.raises(pytest.fail.Exception):
            setup_functions["_conversion_plan"](dut, inventory, ["peer-a", "peer-b"], scenario)
    else:
        plan = setup_functions["_conversion_plan"](dut, inventory, ["peer-a", "peer-b"], scenario)
        expected_ports = ["Ethernet0", "Ethernet4"] if scenario == "confed_internal_dual" else ["Ethernet0"]
        assert [link["interface"] for link in plan["links"]] == expected_ports
        expected_limits = ["maximum-routes 1000"]
        if scenario == "confed_internal_dual":
            expected_limits.append("maximum-routes 200")
        assert [link["eos_settings"][None] for link in plan["links"]] == [[limit] for limit in expected_limits]
        first = plan["links"][0]
        assert first["eos_interface"] == "Ethernet1"
        assert plan["dut_asn"] == 65100
        assert first["session"] == {
            "name": "peer-a", "asn": "65200", "admin_status": "up", "address_family": "both",
        }
        assert {str(prefix) for prefix in first["prefixes"]} == {"10.1.0.0/31", "2001:db8:1::/64"}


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


@pytest.mark.parametrize(("scenario", "outcome"), [
    ("confed_boundary", outcome)
    for outcome in ("pass", "test-error", "teardown-error", "skipped", "rollback-error", "partial-set")
] + [
    ("confed_internal", "pass"),
    ("confed_internal_dual", "pass"),
    ("confed_internal_dual", "second-backup-error"),
    ("confed_internal_dual", "second-conversion-error"),
])
def test_confed_only_rolls_back_after_complete_success(lab, scenario, outcome):
    module = object()
    cases = lab.functions["_confed_cases"](scenario)
    items = [SimpleNamespace(module=module, name=name, nodeid=name) for name in cases]
    lab.request.module = module
    lab.request.session = session = SimpleNamespace(items=items, exitstatus=0)
    lab.options.update({"--bgp-unnumbered-no-rollback": True, "--bgp-unnumbered-rollback-on-success": True})
    if outcome == "partial-set":
        items.pop()
        with pytest.raises(pytest.fail.Exception, match="Run all ten"):
            lab.functions["configure_numbered_link"](lab.request, lab.dut, {}, [], scenario)
        assert not lab.events
        return
    dual = scenario == "confed_internal_dual"
    if dual:
        def second_command(commands):
            if isinstance(commands[0], str):
                return lab.eos.eos_command(commands=commands)
            command = commands[0]["command"]
            lab.events.append(("second-command", command))
            if command.startswith("copy running-config") and outcome == "second-backup-error":
                return {"stdout": ["Copy failed"]}
            return lab.eos.eos_command(commands=commands)

        def second_config(lines, **kwargs):
            lab.events.append(("second-config", lines))
            if outcome == "second-conversion-error":
                raise RuntimeError("Second link failed")
            return lab.eos.eos_config(lines=lines, **kwargs)

        first = lab.plan["links"][0]
        second = dict(
            first["peer"], name="peer-b",
            keys={4: "10.2.0.1", 6: "2001:db8:2::1"},
            host=SimpleNamespace(eos_command=second_command, eos_config=second_config),
        )
        lab.plan["peers"][1] = second
        lab.plan["links"].append(dict(first, peer=second, interface="Ethernet4"))
    convert = lab.functions["configure_numbered_link"]
    if outcome == "second-backup-error":
        with pytest.raises(pytest.fail.Exception, match="peer-b.*backup"):
            convert(lab.request, lab.dut, {}, [], scenario)
        lab.finalizers[0]()
        assert not any("CONFIG_DB DEL" in cmd for cmd in _dut_commands(lab))
        assert not hasattr(session, "_bgp_unnumbered_rollback")
        return
    if outcome == "second-conversion-error":
        with pytest.raises(RuntimeError, match="Second link failed"):
            convert(lab.request, lab.dut, {}, [], scenario)
        lab.finalizers[0]()
        assert any("BGP_NEIGHBOR|Ethernet0" in cmd and "HSET" in cmd for cmd in _dut_commands(lab))
        assert not any("config reload" in cmd or "rmdir" in cmd for cmd in _dut_commands(lab))
        assert not hasattr(session, "_bgp_unnumbered_rollback")
        return
    convert(lab.request, lab.dut, {}, [], scenario)
    if dual:
        second_backup = next(i for i, event in enumerate(lab.events) if event[0] == "second-command")
        first_delete = next(i for i, event in enumerate(lab.events)
                            if event[0] == "dut" and "CONFIG_DB DEL" in event[1])
        assert second_backup < first_delete
        assert any("BGP_NEIGHBOR|Ethernet4" in cmd and "HSET" in cmd for cmd in _dut_commands(lab))
    lab.finalizers[0]()
    assert not any("config reload" in command for command in _dut_commands(lab))

    path = MODULE.parent / "conftest.py"
    hook_names = {"pytest_runtest_makereport", "pytest_sessionfinish"}
    nodes = [node for node in ast.parse(path.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in hook_names]
    namespace = {"pytest": pytest, "logger": logging.getLogger(__name__)}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    for item in items[1:] if outcome == "skipped" else items:
        item.session = session
        report_hook = namespace["pytest_runtest_makereport"](item, None)
        next(report_hook)
        with pytest.raises(StopIteration):
            report_hook.send(SimpleNamespace(get_result=lambda: SimpleNamespace(when="call", passed=True)))
    if outcome == "rollback-error":
        lab.fault["at"] = "eos-restore"
    finish_hook = namespace["pytest_sessionfinish"](session, 1 if outcome == "test-error" else 0)
    next(finish_hook)
    if outcome == "teardown-error":
        session.exitstatus = 11
    with pytest.raises(StopIteration):
        next(finish_hook)
    assert any("config reload" in command for command in _dut_commands(lab)) == (outcome == "pass")
    assert any("rmdir" in command for command in _dut_commands(lab)) == (outcome == "pass")
    assert not any("sudo rm" in command for command in _dut_commands(lab))
    if dual:
        assert any(event[0] == "second-config" and event[1][0].startswith("configure replace")
                   for event in lab.events)
    if outcome in ("skipped", "rollback-error"):
        assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
