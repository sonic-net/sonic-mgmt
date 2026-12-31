"""Exercise cooling-aware BMC startup assertions without testbed dependencies."""

import ast
from contextlib import contextmanager, ExitStack, nullcontext
import json
from pathlib import Path
import re
import shlex
import sys
from unittest.mock import Mock, call

import pytest


MODULE_PATH = Path(__file__).resolve().parents[2] / "platform_tests" / "daemon" / "test_bmcctld.py"
BMC_UTILS_PATH = Path(__file__).resolve().parents[1] / "platform" / "bmc_utils.py"
ONLINE = "STARTUP: Switch-Host already ONLINE (daemon restart); skipping boot sequence"
IMMEDIATE = "STARTUP: non-liquid-cooled system \u2014 immediate power_on, no additional checks"
DELAYED = "STARTUP: Switch-Host OFFLINE \u2014 issuing power_on"
JOURNAL_COMMAND = "journalctl -b -t bmcctld -o json --no-pager"
JOURNAL_WARNING = ("No current-boot bmcctld journal entries; falling back to /var/log/syslog* "
                   "for startup messages only")


def _assert(condition, message):
    assert condition, message


@pytest.fixture
def startup_namespace():
    """Load the production helpers and integration method through AST."""
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    helpers = [node for node in tree.body if isinstance(node, ast.FunctionDef)
               and node.name in ("_startup_power_on_observed", "_assert_liquid_cooled_power_on_delay",
                                 "_restore_on_exit", "_critical_leak_power_off", "_bmcctld_syslog_messages",
                                 "_bmcctld_journal_entries")]
    test_class = next(node for node in tree.body if isinstance(node, ast.ClassDef)
                      and node.name == "TestBmcctldDaemon")
    methods = [node for node in test_class.body if isinstance(node, ast.FunctionDef)
               and node.name in ("test_bmcctld_power_on_delay", "test_bmc_reboot_does_not_affect_switch_host",
                                 "test_bmcctld_event_trigger", "test_bmcctld_rack_manager_command")]
    namespace = dict(json=json, re=re, pytest_assert=_assert, pytest=pytest,
                     shlex=shlex,
                     sys=sys, contextmanager=contextmanager, ExitStack=ExitStack,
                     logger=Mock(), CAUSE_POWER_LOSS="power loss")
    shared_tree = ast.parse(BMC_UTILS_PATH.read_text(encoding="utf-8"))
    shared_helpers = [node for node in shared_tree.body if isinstance(node, ast.FunctionDef)
                      and node.name in ("power_cycle_via_psu",
                                        "register_psu_power_cycle", "prepare_psu_power_cycle")
                      or isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "PSU_POWER_CYCLE_HANDLERS"
                              for target in node.targets)]
    exec(compile(ast.Module(body=shared_helpers, type_ignores=[]),
                 str(BMC_UTILS_PATH), "exec"), namespace)
    exec(compile(ast.Module(body=helpers + methods, type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    return namespace


@pytest.fixture
def production_assert_namespace(startup_namespace):
    """Exercise cleanup with the real pytest failure type, without importing testbed dependencies."""
    assertion_path = MODULE_PATH.parents[2] / "common" / "helpers" / "assertions.py"
    tree = ast.parse(assertion_path.read_text(encoding="utf-8"))
    assertion = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name == "pytest_assert")
    exec(compile(ast.Module(body=[assertion], type_ignores=[]), str(assertion_path), "exec"), startup_namespace)
    return startup_namespace


def test_arista_handler_preflight_does_not_cycle(startup_namespace, monkeypatch):
    """Only the returned cycle command invokes Arista's full-system power-cycle API."""
    namespace = startup_namespace
    bmc, host = Mock(), Mock()
    bmc.facts = {"hwsku": "Arista-7060XE7-64PRS"}
    host.get_name.return_value = "SWITCH-HOST"
    host.do_system_power_cycle.return_value = True
    platform = Mock()
    platform.Chassis.return_value.get_all_modules.return_value = [host]
    monkeypatch.setitem(sys.modules, "sonic_platform", Mock())
    monkeypatch.setitem(sys.modules, "sonic_platform.chassis", platform)

    command = namespace["PSU_POWER_CYCLE_HANDLERS"][bmc.facts["hwsku"]](bmc)
    bmc.shell.assert_called_once()
    preflight = shlex.split(bmc.shell.call_args.args[0])
    assert preflight[:4] == ["sudo", "-n", "python3", "-c"]
    exec(preflight[-1], {})
    host.do_system_power_cycle.assert_not_called()
    request = shlex.split(command)
    assert request[:5] == ["sudo", "-n", "python3", "-u", "-c"]
    exec(request[-1], {})
    host.do_system_power_cycle.assert_called_once_with()
    host.do_power_cycle.assert_not_called()


@pytest.mark.parametrize("hwsku", [None, "unlisted", "arista-7060xe7-64prs"])
def test_unapproved_psu_handler_cannot_probe_or_cycle(production_assert_namespace, hwsku):
    """Unknown and case-mismatched SKUs log and return without device operations."""
    namespace = production_assert_namespace
    bmc = Mock(facts={"hwsku": hwsku})
    localhost = Mock()
    result = namespace["power_cycle_via_psu"](bmc, localhost, 1200, bmc_ssh_port=22, switch_host_ssh_port=22)
    assert result is None
    namespace["logger"].warning.assert_called_once_with(
        "No approved PSU power-cycle handler for %s; no power cycle requested", hwsku)
    bmc.get_bmc_host.assert_not_called()
    bmc.shell.assert_not_called()
    localhost.wait_for.assert_not_called()


def test_registered_psu_handler_dispatch_and_preflight_failure(production_assert_namespace):
    """Another approved handler supplies its own command and cannot hide preflight errors."""
    namespace = production_assert_namespace
    bmc = Mock(facts={"hwsku": "another-approved-sku"})
    handler = Mock(return_value="platform-specific-system-cycle")
    namespace["register_psu_power_cycle"]("another-approved-sku")(handler)
    namespace.update(
        get_host_boot_id=Mock(side_effect=["bmc-before", "host-before", "bmc-after", "host-after"]),
        wait_for_startup=Mock(),
        wait_until=lambda timeout, interval, delay, condition: condition(),
    )
    bmc.shell.return_value = {"rc": 0}
    localhost = Mock(wait_for=Mock(return_value={"failed": False}))
    namespace["power_cycle_via_psu"](bmc, localhost, 1200, bmc_ssh_port=22, switch_host_ssh_port=22)
    handler.assert_called_once_with(bmc)
    bmc.shell.assert_called_once_with("platform-specific-system-cycle")
    bmc.shell.reset_mock()
    error = RuntimeError("Platform preflight failed")
    handler.side_effect = error
    with pytest.raises(RuntimeError) as failure:
        namespace["power_cycle_via_psu"](bmc, localhost, 1200, bmc_ssh_port=22, switch_host_ssh_port=22)
    assert failure.value is error
    bmc.shell.assert_not_called()


def test_duplicate_psu_handler_registration_preserves_original(startup_namespace):
    """Duplicate registration must fail without replacing an approved handler."""
    namespace = startup_namespace
    replacement = Mock()
    with pytest.raises(ValueError, match="Duplicate PSU power-cycle handler"):
        namespace["register_psu_power_cycle"]("Arista-7060XE7-64PRS")(replacement)
    original = namespace["PSU_POWER_CYCLE_HANDLERS"]["Arista-7060XE7-64PRS"]
    assert original is namespace["prepare_psu_power_cycle"]
    replacement.assert_not_called()


@pytest.mark.parametrize("command_outcome", ["success", "disconnect", "failed"])
@pytest.mark.parametrize("recovery_failure", [None, "shutdown", "host-startup", "bmc-boot-id", "host-boot-id"])
def test_psu_cycle_requires_reboot_evidence_after_command(startup_namespace, command_outcome, recovery_failure):
    """Command completion or disconnect alone never proves that both devices rebooted."""
    namespace = startup_namespace
    bmc, host = Mock(), Mock()
    bmc.get_bmc_host.return_value = host
    bmc.facts = {"hwsku": "Arista-7060XE7-64PRS"}
    outcome = RuntimeError("old SSH disconnected") if command_outcome == "disconnect" else (
        {"rc": 1, "failed": True} if command_outcome == "failed" else {"rc": 0})
    bmc.shell.side_effect = [{"rc": 0}, outcome]
    namespace.update(
        get_host_boot_id=Mock(side_effect=["bmc-before", "host-before", "bmc-after", "host-after"]),
        wait_for_startup=Mock(),
        wait_until=lambda timeout, interval, delay, condition: condition(),
    )
    localhost = Mock(wait_for=Mock(return_value={"failed": False}))
    error = RuntimeError("recovery failed")
    if recovery_failure == "shutdown":
        localhost.wait_for.side_effect = error
    elif recovery_failure == "host-startup":
        namespace["wait_for_startup"].side_effect = [None, error]
    elif recovery_failure == "bmc-boot-id":
        namespace["get_host_boot_id"].side_effect = ["bmc-before", "host-before", "bmc-before"]
    elif recovery_failure == "host-boot-id":
        namespace["get_host_boot_id"].side_effect = ["bmc-before", "host-before", "bmc-after", "host-before"]
    operations = Mock()
    operations.attach_mock(bmc.shell, "shell")
    operations.attach_mock(localhost.wait_for, "shutdown")
    operations.attach_mock(namespace["wait_for_startup"], "startup")
    expected_error = AssertionError if recovery_failure in ("bmc-boot-id", "host-boot-id") else RuntimeError
    with pytest.raises(expected_error) if recovery_failure else nullcontext() as failure:
        namespace["power_cycle_via_psu"](bmc, localhost, 1200,
                                         bmc_ssh_port=2222, switch_host_ssh_port=2200)
    command = bmc.shell.call_args_list[1].args[0]
    assert "assert host.do_system_power_cycle() is True" in shlex.split(command)[-1]
    if recovery_failure in ("shutdown", "host-startup"):
        assert failure.value is error
    calls = operations.mock_calls
    dispatch = calls.index(call.shell(command))
    shutdown = next(i for i, c in enumerate(calls) if c[0] == "shutdown")
    assert dispatch < shutdown
    localhost.wait_for.assert_called_once_with(
        host=bmc.mgmt_ip, port=2222, state="stopped", delay=0, timeout=180, module_ignore_errors=True)
    if command_outcome == "disconnect":
        namespace["logger"].info.assert_called_once()
    if command_outcome == "failed":
        namespace["logger"].error.assert_called_once()
    if not recovery_failure:
        assert namespace["get_host_boot_id"].call_count == 4
        assert namespace["wait_for_startup"].call_args_list == [
            call(bmc, localhost, delay=10, timeout=1200, port=2222),
            call(host, localhost, delay=10, timeout=1200, port=2200),
        ]


@pytest.mark.parametrize("liquid,lines,expected", [
    (False, [ONLINE], True),
    (False, [IMMEDIATE], True),
    (False, [DELAYED], False),
    (True, [DELAYED], True),
    (True, [ONLINE], False),
    (True, [IMMEDIATE], False),
    (False, [], False),
    (True, [], False),
    (False, ["STARTUP: Critical leak or Rack Manager alert detected; NOT powering on Switch-Host"], False),
    (True, ["STARTUP: Rack Manager POWER_ON/POWER_OFF command executed during boot delay"], False),
    (False, ["STARTUP: SWITCH-HOST admin_status='down'; Switch-Host will remain powered off"], False),
    (True, ["Executing action 'power_on'"], False),
    (False, ["Failed issuing power_on"], False),
    (True, ["STARTUP: Switch-Host OFFLINE failed issuing power_on"], False),
    (False, ["STARTUP: non-liquid-cooled system failed immediate power_on, no additional checks"], False),
])
def test_startup_requires_cooling_specific_evidence(startup_namespace, liquid, lines, expected):
    """Missing, blocked, unrelated, and wrong-cooling startup entries cannot pass."""
    assert startup_namespace["_startup_power_on_observed"](lines, liquid) is expected


@pytest.mark.parametrize("stopped", [{"failed": True}, {"msg": "Timeout waiting for port to stop"}])
def test_psu_shutdown_probe_failure_blocks_startup(startup_namespace, stopped):
    """A failed port-aware shutdown probe cannot proceed to startup."""
    namespace = startup_namespace
    bmc, host = Mock(), Mock()
    bmc.get_bmc_host.return_value = host
    bmc.facts = {"hwsku": "Arista-7060XE7-64PRS"}
    bmc.shell.return_value = {"rc": 0}
    namespace.update(get_host_boot_id=Mock(side_effect=["bmc-before", "host-before"]),
                     wait_for_startup=Mock())
    localhost = Mock(wait_for=Mock(return_value=stopped))
    with pytest.raises(AssertionError, match="did not shut down"):
        namespace["power_cycle_via_psu"](bmc, localhost, 1200,
                                         bmc_ssh_port=2222, switch_host_ssh_port=2200)
    namespace["wait_for_startup"].assert_not_called()


@pytest.mark.parametrize("uptime", [29.001, 30, 90])
def test_liquid_delay_uses_boot_uptime(startup_namespace, uptime):
    """Allow only sub-second truncation, and daemon startup after the delay expires."""
    entries = [{"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": str(int(uptime * 1000000))}]
    startup_namespace["_assert_liquid_cooled_power_on_delay"](entries, 30)


@pytest.mark.parametrize("entries", [
    [],
    [{"MESSAGE": ONLINE, "__MONOTONIC_TIMESTAMP": "90000000"}],
    [{"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "29000000"}],
    [{"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "0"}],
    [{"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "10000000"},
     {"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "40000000"}],
    [{"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "40000000"},
     {"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "10000000"}],
])
def test_liquid_delay_rejects_missing_or_early_dispatch(startup_namespace, entries):
    """A later dispatch cannot hide an earlier unsafe startup power-on."""
    with pytest.raises(AssertionError):
        startup_namespace["_assert_liquid_cooled_power_on_delay"](entries, 30)


@pytest.mark.parametrize("entry,error", [
    ({"MESSAGE": DELAYED}, KeyError),
    ({"MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": "unknown"}, ValueError),
])
def test_liquid_delay_does_not_hide_invalid_evidence(startup_namespace, entry, error):
    """Malformed timing evidence must not silently disable the liquid-cooling check."""
    with pytest.raises(error):
        startup_namespace["_assert_liquid_cooled_power_on_delay"]([entry], 30)


def _integration_context(namespace, cooling=False, startup=ONLINE):
    bmc, host, pdu, analyzer = Mock(), Mock(), Mock(), Mock()
    bmc.facts = {"hwsku": "unlisted"}

    def shell(command, **kwargs):
        if command == "true":
            return {"rc": 1}
        if "HGET" in command:
            return {"stdout": "30"}
        if command == "show reboot-cause":
            return {"stdout": "Power Loss"}
        if command == "sudo zcat -f /var/log/syslog*":
            return {"stdout": f"2026 Nov 01 00:00:30 bmc NOTICE pmon#bmcctld: {startup}"}
        if command.startswith("journalctl"):
            return {"stdout": json.dumps({"MESSAGE": startup, "__MONOTONIC_TIMESTAMP": "30000000"})}
        return {"stdout": ""}

    bmc.shell.side_effect = shell
    host.shell.return_value = {"stdout": "Power Loss"}
    pdu.get_outlet_status.return_value = [{"outlet_id": "1"}, {"outlet_id": "2"}]
    pdu.turn_off_outlet.return_value = True
    pdu.turn_on_outlet.return_value = True
    analyzer.analyze.return_value = {"match_messages": {"/host/bmc/event.log": [startup]}}
    namespace.update(
        chassis=Mock(),
        get_switch_host_or_skip_test=Mock(return_value=host),
        get_host_boot_id=Mock(side_effect=["bmc-before", "host-before", "bmc-after", "host-after"]),
        make_bmc_loganalyzer=Mock(return_value=analyzer),
        wait_until=lambda timeout, interval, delay, condition: condition(),
        wait_critical_processes=Mock(),
        wait_host_on=Mock(return_value=True),
        get_ansible_ssh_port=Mock(return_value=None),
        wait_for_startup=Mock(),
        prepare_psu_power_cycle=Mock(),
        power_cycle_via_psu=Mock(),
    )
    namespace["chassis"].is_liquid_cooled.return_value = cooling
    namespace["PSU_POWER_CYCLE_HANDLERS"]["Arista-7060XE7-64PRS"] = namespace["prepare_psu_power_cycle"]
    return Mock(duthost=bmc), host, pdu


def _run_power_cycle(namespace, instance, pdu, conn=None, localhost=None, ansible_adhoc=None):
    localhost = localhost or Mock(wait_for=Mock(return_value={"failed": False}))
    namespace["test_bmcctld_power_on_delay"](
        instance, localhost, Mock(return_value=pdu), conn or Mock(), ansible_adhoc or Mock())


@pytest.mark.parametrize("cooling,startup", [(False, ONLINE), (False, IMMEDIATE), (True, DELAYED)])
def test_integration_keeps_reboot_and_health_checks(startup_namespace, cooling, startup):
    """Execute each accepted path through the real test and require both reboot IDs and health."""
    instance, host, pdu = _integration_context(startup_namespace, cooling, startup)
    conn = Mock()
    _run_power_cycle(startup_namespace, instance, pdu, conn=conn)
    startup_namespace["chassis"].is_liquid_cooled.assert_called_once_with(conn)
    assert startup_namespace["get_host_boot_id"].call_count == 4
    startup_namespace["wait_host_on"].assert_called_once_with(host, timeout=600)
    assert pdu.turn_on_outlet.call_count == 2
    assert instance.duthost.shell.call_args_list.count(call(JOURNAL_COMMAND)) == int(cooling)
    startup_namespace["logger"].warning.assert_not_called()
    startup_namespace["prepare_psu_power_cycle"].assert_not_called()
    startup_namespace["power_cycle_via_psu"].assert_not_called()


@pytest.mark.parametrize("records", [
    "",
    f"Nov  1 00:00:30 bmc NOTICE pmon#bmcctld: {ONLINE}",
    f"Nov  1 00:00:30 bmc INFO ansible-command: Invoked with _raw_params={DELAYED}",
])
def test_liquid_startup_requires_real_syslog(startup_namespace, records):
    """Unrelated messages and command echoes cannot supply startup timing evidence."""
    instance, _, pdu = _integration_context(startup_namespace, cooling=True, startup=DELAYED)
    shell = instance.duthost.shell.side_effect
    instance.duthost.shell.side_effect = lambda command, **kwargs: (
        {"stdout": ""} if command == JOURNAL_COMMAND else
        {"stdout": records} if command == "sudo zcat -f /var/log/syslog*" else shell(command, **kwargs))
    with pytest.raises(AssertionError, match="missing from current-boot BMC syslog"):
        _run_power_cycle(startup_namespace, instance, pdu)
    assert call(JOURNAL_COMMAND) in instance.duthost.shell.call_args_list
    startup_namespace["logger"].warning.assert_called_once_with(JOURNAL_WARNING)


@pytest.mark.parametrize("command", [
    "sudo zcat -f /var/log/syslog*",
    JOURNAL_COMMAND,
])
def test_liquid_timing_read_errors_preserve_configuration_cleanup(startup_namespace, command):
    """Reading journal or fallback syslog must fail explicitly and still restore configuration."""
    instance, _, pdu = _integration_context(startup_namespace, cooling=True, startup=DELAYED)
    shell = instance.duthost.shell.side_effect
    error = RuntimeError("Timing evidence unavailable")

    def failing_shell(cmd, **kwargs):
        if cmd == command:
            raise error
        if cmd == JOURNAL_COMMAND:
            return {"stdout": ""}
        return shell(cmd, **kwargs)

    instance.duthost.shell.side_effect = failing_shell
    with pytest.raises(RuntimeError) as failure:
        _run_power_cycle(startup_namespace, instance, pdu)
    assert failure.value is error
    assert instance.duthost.shell.call_args_list[-2:] == [
        call("config chassis modules power-on-delay SWITCH-HOST 30"), call("sudo config save -y")]


@pytest.mark.parametrize("liquid", [False, True])
@pytest.mark.parametrize("outcome", ["valid", "missing-evidence", "malformed-json", "command-error"])
def test_journal_is_primary_without_masking_errors(startup_namespace, liquid, outcome):
    """Nonempty journal output is authoritative; errors cannot silently select syslog."""
    namespace = startup_namespace
    pdu = None
    if liquid:
        instance, _, pdu = _integration_context(namespace, cooling=True, startup=DELAYED)
    else:
        instance, _ = _cold_reboot_context(namespace, "30")
    shell = instance.duthost.shell.side_effect
    error = RuntimeError("Journal unavailable")

    def logs(command, **kwargs):
        if command == JOURNAL_COMMAND:
            if outcome == "command-error":
                raise error
            message = DELAYED if liquid else ONLINE
            if outcome == "missing-evidence":
                message = "bmcctld starting up"
            journal = json.dumps({"MESSAGE": message, "__MONOTONIC_TIMESTAMP": "30000000"})
            return {"stdout": "not JSON" if outcome == "malformed-json" else journal}
        return shell(command, **kwargs)

    instance.duthost.shell.side_effect = logs
    expected_error = {
        "valid": None, "missing-evidence": AssertionError,
        "malformed-json": json.JSONDecodeError, "command-error": RuntimeError,
    }[outcome]
    with pytest.raises(expected_error) if expected_error else nullcontext():
        if liquid:
            _run_power_cycle(namespace, instance, pdu)
        else:
            namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    namespace["logger"].warning.assert_not_called()
    commands = [c.args[0] for c in instance.duthost.shell.call_args_list]
    assert commands.count(JOURNAL_COMMAND) == 1
    assert "sudo zcat -f /var/log/syslog*" not in commands
    assert not any("/proc/uptime" in command or command.startswith("date ") for command in commands)
    assert commands[-2:] == [
        "config chassis modules power-on-delay SWITCH-HOST 30", "sudo config save -y"]


@pytest.mark.parametrize("liquid", [False, True])
@pytest.mark.parametrize("empty", ["", " \n\t", "-- No entries --\n"])
def test_empty_journal_warns_before_syslog_fallback(startup_namespace, liquid, empty):
    """Both startup tests warn before reading fallback syslog, including whitespace-only journal output."""
    namespace = startup_namespace
    pdu = None
    if liquid:
        instance, _, pdu = _integration_context(namespace, cooling=True, startup=DELAYED)
    else:
        instance, _ = _cold_reboot_context(namespace, "30")
    shell = instance.duthost.shell.side_effect
    instance.duthost.shell.side_effect = lambda command, **kwargs: (
        {"stdout": empty} if command == JOURNAL_COMMAND else shell(command, **kwargs))
    operations = Mock()
    operations.attach_mock(instance.duthost.shell, "shell")
    operations.attach_mock(namespace["logger"].warning, "warning")
    if liquid:
        with pytest.raises(AssertionError, match="syslog cannot establish monotonic dispatch timing"):
            _run_power_cycle(namespace, instance, pdu)
    else:
        namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    calls = operations.mock_calls
    assert calls.index(call.shell(JOURNAL_COMMAND)) < calls.index(call.warning(JOURNAL_WARNING))
    assert calls.index(call.warning(JOURNAL_WARNING)) < calls.index(call.shell("sudo zcat -f /var/log/syslog*"))
    namespace["logger"].warning.assert_called_once_with(JOURNAL_WARNING)
    if liquid:
        assert calls[-2:] == [
            call.shell("config chassis modules power-on-delay SWITCH-HOST 30"), call.shell("sudo config save -y")]


@pytest.mark.parametrize("uptime,wall_time,accepted", [
    (29.001, 29, True),
    (30, 20, True),
    (30, 40, True),
    (90, 90, True),
    (29, 30, False),
    (10, 30, False),
])
def test_liquid_monotonic_timing_ignores_wall_clock_steps_and_rounding(
        startup_namespace, uptime, wall_time, accepted):
    """Clock steps and second-resolution wall time cannot change the strict monotonic result."""
    instance, _, pdu = _integration_context(startup_namespace, cooling=True, startup=DELAYED)
    shell = instance.duthost.shell.side_effect
    journal = json.dumps({
        "MESSAGE": DELAYED, "__MONOTONIC_TIMESTAMP": str(int(uptime * 1000000)),
        "__REALTIME_TIMESTAMP": str(int(wall_time * 1000000)),
    })
    instance.duthost.shell.side_effect = lambda command, **kwargs: (
        {"stdout": journal} if command == JOURNAL_COMMAND else shell(command, **kwargs))
    with nullcontext() if accepted else pytest.raises(AssertionError, match="before configured power_on_delay"):
        _run_power_cycle(startup_namespace, instance, pdu)
    assert not any("/proc/uptime" in c.args[0] for c in instance.duthost.shell.call_args_list)
    startup_namespace["logger"].warning.assert_not_called()


def test_cold_reboot_rejects_delay_in_nonempty_journal(startup_namespace):
    """Preferred journal evidence must still prove that BMC-only reboot bypassed the delay."""
    instance, _ = _cold_reboot_context(startup_namespace, "30")
    shell = instance.duthost.shell.side_effect
    journal = "\n".join(json.dumps({"MESSAGE": message}) for message in (
        ONLINE, "Waiting 300s (SWITCH_HOST_POWER_ON_DELAY)"))
    instance.duthost.shell.side_effect = lambda command: (
        {"stdout": journal} if command == JOURNAL_COMMAND else shell(command))
    with pytest.raises(AssertionError, match="applied power_on_delay"):
        startup_namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    assert call("sudo zcat -f /var/log/syslog*") not in instance.duthost.shell.call_args_list


@pytest.mark.parametrize("failure", ["bmc-id", "host-id", "health", "cause", "logs", "cooling", "pdu", "pdu-on"])
def test_integration_does_not_mask_failures(startup_namespace, failure):
    """Immediate startup is not a fallback for failed reboot evidence or host recovery."""
    instance, host, pdu = _integration_context(startup_namespace)
    if failure == "bmc-id":
        startup_namespace["get_host_boot_id"].side_effect = ["old", "host", "old"]
    elif failure == "host-id":
        startup_namespace["get_host_boot_id"].side_effect = ["old", "host", "new", "host"]
    elif failure == "health":
        startup_namespace["wait_host_on"].return_value = False
    elif failure == "cause":
        host.shell.return_value = {"stdout": "Non-Hardware"}
    elif failure == "logs":
        startup_namespace["make_bmc_loganalyzer"].return_value.analyze.return_value = {"match_messages": {}}
    elif failure == "cooling":
        instance, host, pdu = _integration_context(startup_namespace, cooling="unknown")
    elif failure == "pdu":
        pdu.turn_off_outlet.return_value = False
    elif failure == "pdu-on":
        pdu.turn_on_outlet.return_value = False
    with pytest.raises(AssertionError):
        _run_power_cycle(startup_namespace, instance, pdu)
    if failure in ("pdu", "pdu-on"):
        assert pdu.turn_on_outlet.call_count == 2


@pytest.mark.parametrize("cooling", [True, False, "True", "False", None, 0, 1, [], {}])
def test_cooling_api_preserves_and_validates_boolean_type(startup_namespace, cooling):
    """Execute the existing JSON API wrapper; reject strings, integers, and null."""
    instance, _, pdu = _integration_context(startup_namespace, startup=DELAYED if cooling is True else ONLINE)
    api_path = Path(__file__).resolve().parents[1] / "helpers" / "platform_api" / "chassis.py"
    tree = ast.parse(api_path.read_text(encoding="utf-8"))
    helpers = [node for node in tree.body if isinstance(node, ast.FunctionDef)
               and node.name in ("chassis_api", "is_liquid_cooled")]
    api_namespace = dict(json=json, logger=Mock())
    exec(compile(ast.Module(body=helpers, type_ignores=[]), str(api_path), "exec"), api_namespace)
    startup_namespace["chassis"].is_liquid_cooled = api_namespace["is_liquid_cooled"]
    conn = Mock()
    conn.getresponse.return_value.read.return_value = json.dumps({"res": cooling}).encode()
    if isinstance(cooling, bool):
        _run_power_cycle(startup_namespace, instance, pdu, conn=conn)
    else:
        with pytest.raises(AssertionError, match=r"Chassis.is_liquid_cooled\(\) must return a boolean"):
            _run_power_cycle(startup_namespace, instance, pdu, conn=conn)
        pdu.turn_off_outlet.assert_not_called()
        instance.duthost.shell.assert_not_called()
    conn.request.assert_called_once_with("POST", "/platform/chassis/is_liquid_cooled", json.dumps({"args": []}))


def test_cooling_api_failure_propagates_before_power_cycle(startup_namespace):
    """An API request failure cannot select the relaxed air-cooled policy."""
    instance, _, pdu = _integration_context(startup_namespace)
    startup_namespace["chassis"].is_liquid_cooled.side_effect = RuntimeError("Platform API unavailable")
    with pytest.raises(RuntimeError, match="Platform API unavailable"):
        _run_power_cycle(startup_namespace, instance, pdu)
    pdu.turn_off_outlet.assert_not_called()
    instance.duthost.shell.assert_not_called()


@pytest.mark.parametrize("results", [
    [RuntimeError("PDU connection failed"), True],
    [True, RuntimeError("PDU connection failed")],
    [RuntimeError("PDU connection failed"), False],
    [RuntimeError("PDU connection failed"), RuntimeError("PDU connection failed")],
])
def test_pdu_restoration_attempts_all_outlets_after_exception(startup_namespace, results):
    """Log controller exceptions and fail only after attempting every restoration."""
    instance, _, pdu = _integration_context(startup_namespace)
    startup_namespace["logger"] = Mock()
    pdu.turn_on_outlet.side_effect = results
    outlets = pdu.get_outlet_status.return_value
    failed_outlets = [outlet for outlet, result in zip(outlets, results) if result is not True]
    with pytest.raises(AssertionError) as failure:
        _run_power_cycle(startup_namespace, instance, pdu)
    assert str(failure.value).splitlines()[0] == f"Failed to power on PDU outlets {failed_outlets}"
    assert pdu.turn_on_outlet.call_args_list == [call(outlet) for outlet in outlets]
    assert startup_namespace["logger"].exception.call_args_list[:sum(isinstance(r, Exception) for r in results)] == [
        call("Failed to restore PDU outlet %s", outlet)
        for outlet, result in zip(outlets, results) if isinstance(result, Exception)
    ]
    startup_namespace["wait_critical_processes"].assert_called_once_with(instance.duthost, timeout=600)


def _cold_reboot_context(namespace, original_delay):
    bmc, host, analyzer = Mock(), Mock(), Mock()
    bmc.shell.return_value = {"stdout": f"Nov  1 00:00:00 bmc INFO pmon#bmcctld: {ONLINE}"}
    bmc.critical_services_fully_started.return_value = True
    host.critical_services_fully_started.return_value = True
    analyzer.analyze.return_value = {"total": {"match": 1}}
    namespace.update(
        get_switch_host_or_skip_test=Mock(return_value=host),
        get_host_boot_id=Mock(side_effect=["host", "bmc-before", "bmc-after", "host"]),
        redis_hget=Mock(side_effect=["300", "300"]),
        CONFIG_DB="CONFIG_DB",
        reboot=Mock(),
        REBOOT_TYPE_COLD="cold",
        make_bmc_loganalyzer=Mock(return_value=analyzer),
        wait_until=lambda timeout, interval, delay, condition: condition(),
    )
    default_shell = bmc.shell.return_value

    def shell(command):
        if command == JOURNAL_COMMAND:
            return {"stdout": ""}
        if command.startswith("sonic-db-cli -s CONFIG_DB HGET"):
            return {"stdout": original_delay}
        if command == "show reboot-cause":
            return {"stdout": "User issued reboot command"}
        return default_shell

    bmc.shell.side_effect = shell
    return Mock(duthost=bmc), host


@pytest.mark.parametrize("original_delay", ["30", "0", ""])
def test_cold_reboot_ignores_explicit_delay_and_restores_config(startup_namespace, original_delay):
    """A saved nonzero delay is bypassed with positive evidence and host isolation."""
    instance, host = _cold_reboot_context(startup_namespace, original_delay)
    localhost = Mock()
    startup_namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, localhost)
    startup_namespace["reboot"].assert_called_once_with(
        instance.duthost, localhost, reboot_type="cold", wait_for_ssh=True, safe_reboot=True)
    startup_namespace["make_bmc_loganalyzer"].return_value.analyze.assert_called_once_with(
        startup_namespace["make_bmc_loganalyzer"].return_value.init.return_value, fail=False)
    commands = [args.args[0] for args in instance.duthost.shell.call_args_list]
    assert commands[:2] == [
        "sonic-db-cli -s CONFIG_DB HGET 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay",
        "config chassis modules power-on-delay SWITCH-HOST 300",
    ]
    expected_restore = (f"config chassis modules power-on-delay SWITCH-HOST {original_delay}"
                        if original_delay else
                        "sonic-db-cli -s --authenticate CONFIG_DB HDEL 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay")
    assert commands[-2:] == [expected_restore, "sudo config save -y"]
    assert commands.count("sudo config save -y") == 2
    assert startup_namespace["redis_hget"].call_count == 2
    assert startup_namespace["get_host_boot_id"].call_count == 4
    host.critical_services_fully_started.assert_called_once_with()


@pytest.mark.parametrize("failure", [
    "reboot", "bmc-health", "bmc-id", "host-id", "missing-id", "host-health",
    "not-set", "not-persisted", "power-loss", "event-log", "syslog", "delay-applied",
])
def test_cold_reboot_rejects_bad_evidence_and_restores_delay(startup_namespace, failure):
    """Reboot, persistence, isolation, and delay failures cannot bypass restoration."""
    instance, host = _cold_reboot_context(startup_namespace, "30")
    shell = instance.duthost.shell.side_effect
    if failure == "reboot":
        startup_namespace["reboot"].side_effect = RuntimeError("Reboot failed")
    elif failure == "bmc-health":
        instance.duthost.critical_services_fully_started.return_value = False
    elif failure == "bmc-id":
        startup_namespace["get_host_boot_id"].side_effect = ["host", "bmc", "bmc", "host"]
    elif failure == "host-id":
        startup_namespace["get_host_boot_id"].side_effect = ["host", "bmc", "new-bmc", "new-host"]
    elif failure == "missing-id":
        startup_namespace["get_host_boot_id"].side_effect = ["host", "bmc", "", ""]
    elif failure == "host-health":
        host.critical_services_fully_started.return_value = False
    elif failure == "not-set":
        startup_namespace["redis_hget"].side_effect = ["0"]
    elif failure == "not-persisted":
        startup_namespace["redis_hget"].side_effect = ["300", "0"]
    elif failure == "power-loss":
        instance.duthost.shell.side_effect = lambda command: (
            {"stdout": "Power Loss"} if command == "show reboot-cause" else shell(command))
    elif failure == "event-log":
        startup_namespace["make_bmc_loganalyzer"].return_value.analyze.return_value = {"total": {"match": 0}}
    elif failure == "syslog":
        instance.duthost.shell.side_effect = lambda command: (
            {"stdout": ""} if command.startswith("sudo zcat") else shell(command))
    elif failure == "delay-applied":
        syslog = "\n".join(f"Nov  1 00:00:00 bmc INFO pmon#bmcctld: {message}" for message in (
            ONLINE, "Waiting 300s before initial Switch-Host power-on check (SWITCH_HOST_POWER_ON_DELAY)"))
        instance.duthost.shell.side_effect = lambda command: (
            {"stdout": syslog} if command.startswith("sudo zcat") else shell(command))
    with pytest.raises(RuntimeError if failure == "reboot" else AssertionError):
        startup_namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    assert instance.duthost.shell.call_args_list[-2:] == [
        call("config chassis modules power-on-delay SWITCH-HOST 30"), call("sudo config save -y")
    ]


@pytest.mark.parametrize("snapshot,error", [
    (RuntimeError("Redis snapshot command failed"), RuntimeError),
    ({}, KeyError),
    ({"stdout": "invalid"}, AssertionError),
])
def test_cold_reboot_snapshot_failure_aborts_without_changing_config(startup_namespace, snapshot, error):
    """A failed or malformed snapshot cannot trigger HDEL or config save during cleanup."""
    instance, _ = _cold_reboot_context(startup_namespace, "30")
    instance.duthost.shell.side_effect = [snapshot]
    with pytest.raises(error):
        startup_namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    instance.duthost.shell.assert_called_once_with(
        "sonic-db-cli -s CONFIG_DB HGET 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay")
    startup_namespace["redis_hget"].assert_not_called()
    startup_namespace["reboot"].assert_not_called()
    startup_namespace["make_bmc_loganalyzer"].assert_not_called()


@pytest.mark.parametrize("port", [None, 22, 2222, "2222"])
@pytest.mark.parametrize("probe", [{"failed": False}, {"failed": True, "msg": "Timeout"}, RuntimeError("Probe failed")])
def test_power_cycle_local_probe_and_recovery_order(startup_namespace, port, probe):
    """Probe the inventory endpoint locally, then restore every outlet before SSH/DB cleanup."""
    instance, _, pdu = _integration_context(startup_namespace)
    startup_namespace["get_ansible_ssh_port"].return_value = port
    localhost = Mock()
    if isinstance(probe, Exception):
        localhost.wait_for.side_effect = probe
    else:
        localhost.wait_for.return_value = probe
    events = Mock()
    events.attach_mock(pdu.turn_on_outlet, "power_on")
    events.attach_mock(startup_namespace["wait_for_startup"], "ssh")
    events.attach_mock(startup_namespace["wait_critical_processes"], "critical")
    events.attach_mock(instance.duthost.shell, "shell")
    if isinstance(probe, Exception):
        with pytest.raises(RuntimeError, match="Probe failed"):
            _run_power_cycle(startup_namespace, instance, pdu, localhost=localhost)
    elif probe["failed"]:
        with pytest.raises(AssertionError, match="BMC remained reachable"):
            _run_power_cycle(startup_namespace, instance, pdu, localhost=localhost)
    else:
        _run_power_cycle(startup_namespace, instance, pdu, localhost=localhost)
    localhost.wait_for.assert_called_once_with(
        host=instance.duthost.mgmt_ip, port=port or 22, state="stopped",
        delay=10, timeout=120, module_ignore_errors=True)
    recovery = [
        call.power_on(outlet) for outlet in pdu.get_outlet_status.return_value
    ] + [
        call.ssh(instance.duthost, localhost, delay=10, timeout=600, port=port or 22),
        call.critical(instance.duthost, timeout=600),
    ]
    first_on = events.mock_calls.index(recovery[0])
    assert events.mock_calls[first_on:first_on + len(recovery)] == recovery
    assert events.mock_calls[-2:] == [
        call.shell("config chassis modules power-on-delay SWITCH-HOST 30"), call.shell("sudo config save -y")]
    assert not any(c.args[0] == "true" for c in instance.duthost.shell.call_args_list)


@pytest.mark.parametrize("snapshot,error", [
    (RuntimeError("Snapshot failed"), RuntimeError), ({}, KeyError),
    ({"stdout": "bad"}, AssertionError),
])
def test_power_cycle_requires_valid_snapshot(startup_namespace, snapshot, error):
    """Never change configuration or power when the original delay is unknown."""
    instance, _, pdu = _integration_context(startup_namespace)
    instance.duthost.shell.side_effect = [snapshot]
    with pytest.raises(error):
        _run_power_cycle(startup_namespace, instance, pdu)
    assert instance.duthost.shell.call_count == 1
    pdu.turn_off_outlet.assert_not_called()


@pytest.mark.parametrize("original", ["", "0", "45"])
def test_power_cycle_restores_original_delay(startup_namespace, original):
    """Restore a present numeric delay or remove only the originally absent field."""
    instance, _, pdu = _integration_context(startup_namespace)
    shell = instance.duthost.shell.side_effect
    reads = 0

    def snapshot(command, **kwargs):
        nonlocal reads
        if "HGET" in command:
            reads += 1
            if reads == 1:
                return {"stdout": original}
        return shell(command, **kwargs)

    instance.duthost.shell.side_effect = snapshot
    _run_power_cycle(startup_namespace, instance, pdu)
    restore = (f"config chassis modules power-on-delay SWITCH-HOST {original}" if original else
               "sonic-db-cli -s --authenticate CONFIG_DB HDEL 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay")
    assert instance.duthost.shell.call_args_list[-2:] == [call(restore), call("sudo config save -y")]


@pytest.mark.parametrize("primary", [False, True])
@pytest.mark.parametrize("failure", ["ssh", "critical", "restore", "save"])
def test_power_cycle_cleanup_errors_and_unrecovered_bmc(startup_namespace, primary, failure):
    """Keep the original validation error; fail cleanup alone and avoid DB access before recovery."""
    instance, _, pdu = _integration_context(startup_namespace)
    localhost = Mock(wait_for=Mock(return_value={"failed": primary}))
    if failure in ("ssh", "critical"):
        startup_namespace["wait_for_startup" if failure == "ssh" else "wait_critical_processes"].side_effect = (
            RuntimeError(failure))
    else:
        shell = instance.duthost.shell.side_effect
        saves = 0
        delay_sets = 0

        def cleanup_failure(command, **kwargs):
            nonlocal saves, delay_sets
            if command == "sudo config save -y":
                saves += 1
                if failure == "save" and saves == 2:
                    raise RuntimeError(failure)
            if command.startswith("config chassis modules power-on-delay"):
                delay_sets += 1
                if failure == "restore" and delay_sets == 2:
                    raise RuntimeError(failure)
            return shell(command, **kwargs)

        instance.duthost.shell.side_effect = cleanup_failure
    with pytest.raises(AssertionError if primary else RuntimeError,
                       match="BMC remained reachable" if primary else failure):
        _run_power_cycle(startup_namespace, instance, pdu, localhost=localhost)
    assert pdu.turn_on_outlet.call_count == 2
    startup_namespace["logger"].exception.assert_called()
    if failure in ("ssh", "critical"):
        commands = [c.args[0] for c in instance.duthost.shell.call_args_list]
        assert commands[-1] == "sudo config save -y"
        assert commands.count("sudo config save -y") == 1
        assert any("original power_on_delay='30'" in str(c)
                   for c in startup_namespace["logger"].exception.call_args_list)


def test_power_cycle_primary_failure_survives_outlet_failure(startup_namespace):
    """Both PDU restoration errors are reported without masking the failed shutdown check."""
    instance, _, pdu = _integration_context(startup_namespace)
    pdu.turn_on_outlet.side_effect = [RuntimeError("PDU failed"), False]
    localhost = Mock(wait_for=Mock(return_value={"failed": True}))
    with pytest.raises(AssertionError, match="BMC remained reachable"):
        _run_power_cycle(startup_namespace, instance, pdu, localhost=localhost)
    assert pdu.turn_on_outlet.call_count == 2
    startup_namespace["wait_for_startup"].assert_called_once()
    startup_namespace["wait_critical_processes"].assert_called_once()
    startup_namespace["logger"].error.assert_called_once()


@pytest.mark.parametrize("records,accepted", [
    (f"Nov  1 00:00:00 bmc INFO pmon#bmcctld: {ONLINE}", True),
    (f"2026-11-01T00:00:00+00:00 bmc bmcctld[42]: {ONLINE}", True),
    ("", False),
    (f"Nov  1 bmc ansible-ansible.legacy.shell: Invoked with _raw_params=bmcctld: {ONLINE}", False),
    (f"Nov  1 bmc ansible.builtin.command: Invoked with bmcctld: {ONLINE}", False),
    (f"Nov  1 bmc other-daemon: {ONLINE}", False),
    (f"Nov  1 bmc other-daemon: bmcctld: {ONLINE}", False),
    (f"Nov  1 bmc INFO pmon#bmcctld: {ONLINE}\n"
     "Nov  1 bmc INFO pmon#bmcctld: Waiting 300s (SWITCH_HOST_POWER_ON_DELAY)", False),
])
def test_cold_reboot_uses_real_syslog_without_host_journal(startup_namespace, records, accepted):
    """An empty host journal is harmless, but genuine startup evidence and no delay are mandatory."""
    instance, _ = _cold_reboot_context(startup_namespace, "30")
    shell = instance.duthost.shell.side_effect

    def logs(command):
        if command.startswith("journalctl"):
            return {"stdout": ""}
        if command == "sudo zcat -f /var/log/syslog*":
            return {"stdout": records}
        return shell(command)

    instance.duthost.shell.side_effect = logs
    if accepted:
        startup_namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    else:
        with pytest.raises(AssertionError):
            startup_namespace["test_bmc_reboot_does_not_affect_switch_host"](instance, Mock())
    assert call("sudo zcat -f /var/log/syslog*") in instance.duthost.shell.call_args_list
    assert call(JOURNAL_COMMAND) in instance.duthost.shell.call_args_list
    startup_namespace["logger"].warning.assert_called_once_with(JOURNAL_WARNING)


def _event_context(namespace, present, major_supported=False):
    bmc, host, analyzer = Mock(), Mock(), Mock()
    original = "graceful_shutdown"

    def shell(command, **kwargs):
        if "HEXISTS" in command:
            return {"stdout": "1" if present else "0"}
        if "HGET" in command:
            return {"stdout": original}
        return {"rc": 0, "stdout": "startup shutdown"}

    def analyze(*args, **kwargs):
        messages = {
            "bmcctld_event_trigger_major_leak": ["MAJOR SYSTEM LEAK detected"],
            "bmcctld_event_trigger_rack_mgr_major_alert": ["MAJOR RACK MGR ALERT"],
        }.get(analyzer.marker_prefix, [])
        return {"total": {"match": 1}, "match_messages": {"/host/bmc/event.log": messages}}

    bmc.shell.side_effect = shell
    bmc.get_pmon_daemon_status.return_value = ("RUNNING", 10)
    analyzer.analyze.side_effect = analyze
    BOOT_ID_BEFORE = "11111111-1111-4111-8111-111111111111"
    namespace.update(
        CONFIG_DB="CONFIG_DB", STATE_DB="STATE_DB", SYSTEM_LEAK_STATUS_TABLE="SYSTEM_LEAK_STATUS",
        RACK_MANAGER_ALERT_TABLE="RACK_MANAGER_ALERT", BMC_EVENT_LOG="/host/bmc/event.log",
        CAUSE_POWER_DOWN_FROM_BMC="power down request from bmc",
        redis_hget=Mock(side_effect=lambda dut, db, key, field: {
            "admin_status": "up", "device_leak_status": "None"}[field]),
        redis_hset=Mock(return_value={"rc": 0}), redis_hdel=Mock(return_value={"rc": 0}), redis_del=Mock(),
        make_bmc_loganalyzer=Mock(return_value=analyzer),
        get_switch_host_or_skip_test=Mock(return_value=host),
        get_host_boot_id=Mock(return_value=BOOT_ID_BEFORE),
        is_major_leak_supported=Mock(return_value=major_supported), action_is_syslog_only=Mock(return_value=True),
        pause_pmon_daemon=Mock(side_effect=lambda *args: nullcontext()),
        wait_host_off=Mock(return_value=True), recover_switch_host_after_power_off=Mock(),
        verify_bmc_initiated_reboot=Mock(), verify_host_no_reboot=Mock(), time=Mock(),
    )
    return Mock(duthost=bmc), host, original


def _power_action_context(namespace, scenario, cause,
                          post_boot="22222222-2222-4222-8222-222222222222"):
    from collections import namedtuple
    from collections.abc import Mapping
    instance, host, _ = _event_context(namespace, present=True)
    helper_path = MODULE_PATH.parents[2] / "common" / "platform" / "bmc_utils.py"
    tree = ast.parse(helper_path.read_text(encoding="utf-8"))
    const_names = ("CAUSE_POWER_DOWN_FROM_BMC", "CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC",
                   "CAUSE_POWER_LOSS", "BMC_INITIATED_REBOOT_CAUSES",
                   "BOOT_ID_REGEX", "RebootVerificationResult")
    func_names = ("is_valid_boot_id", "_normalize_expected_causes",
                  "check_host_reboot", "verify_host_reboot",
                  "verify_host_no_reboot", "verify_bmc_initiated_reboot")
    constants = [node for node in tree.body if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Name) and target.id in const_names for target in node.targets)]
    verifiers = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in func_names]
    helper_namespace = dict(
        pytest_assert=_assert,
        re=re,
        Mapping=Mapping,
        namedtuple=namedtuple,
        logger=Mock(),
        get_host_boot_id=Mock(return_value=post_boot),
    )
    exec(compile(ast.Module(body=constants + verifiers, type_ignores=[]), str(helper_path), "exec"),
         helper_namespace)
    namespace.update({name: helper_namespace[name] for name in const_names[:4]})
    host.shell.return_value = {"rc": 0, "stdout": cause}
    namespace["verify_bmc_initiated_reboot"] = Mock(
        side_effect=helper_namespace["verify_bmc_initiated_reboot"])
    if scenario == "rack_manager_command":
        commands = {}

        def hset(dut, db, key, **fields):
            if "command" in fields:
                commands[key] = fields["command"]
            return {"rc": 0}

        def hget(dut, db, key, field):
            if field == "device_leak_status":
                return "None"
            if field == "result":
                return "POWER_DOWN_POLICY_CONFIGURED_EVENT_ACTIVE"
            if commands[key] == "TEST_UNKNOWN_COMMAND" or key.endswith("test_blocked_power_on"):
                return "FAILED"
            return "DONE"

        namespace.update(
            RACK_MANAGER_COMMAND_TABLE="RACK_MANAGER_COMMAND",
            redis_hset=Mock(side_effect=hset), redis_hget=Mock(side_effect=hget),
            wait_host_on=Mock(return_value=True),
            wait_until=lambda timeout, interval, delay, condition: condition(),
        )
    return instance


@pytest.mark.parametrize("scenario", ["event_trigger", "rack_manager_command"])
@pytest.mark.parametrize("cause,post_boot,error", [
    ("Power Loss (PowerLoss, Description: system lost power - busbar)",
     "22222222-2222-4222-8222-222222222222", None),
    ("Power down request from BMC",
     "22222222-2222-4222-8222-222222222222", None),
    ("Watchdog",
     "22222222-2222-4222-8222-222222222222", "reboot-cause"),
    ("Power Loss",
     "11111111-1111-4111-8111-111111111111", "boot_id did not change"),
])
def test_power_actions_require_reboot_with_supported_cause(startup_namespace, scenario, cause, post_boot, error):
    """Accept platform hard-power-loss reporting without accepting other causes or stale boots."""
    instance = _power_action_context(startup_namespace, scenario, cause, post_boot)
    run = startup_namespace[f"test_bmcctld_{scenario}"]
    if error:
        with pytest.raises(AssertionError, match=error):
            run(instance)
    else:
        run(instance)
        assert startup_namespace["verify_bmc_initiated_reboot"].call_count == (
            1 if scenario == "event_trigger" else 3)


@pytest.mark.parametrize("waiter,outcomes,message", [
    ("wait_host_off", [False], "power OFF after POWER_OFF"),
    ("wait_host_on", [False], "power on after POWER_ON"),
    ("wait_host_off", [True, False], "power OFF after GRACEFUL_SHUT"),
    ("wait_host_on", [True, False], "power on after POWER_ON"),
])
def test_rack_commands_require_observed_power_transition(startup_namespace, waiter, outcomes, message):
    """A DONE command and acceptable reboot cause cannot hide a failed power-state wait."""
    instance = _power_action_context(startup_namespace, "rack_manager_command", "Power Loss")
    startup_namespace[waiter].side_effect = outcomes
    with pytest.raises(AssertionError, match=message):
        startup_namespace["test_bmcctld_rack_manager_command"](instance)


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("failure", [
    None, "configure", "stop-thermal", "inject", "validate", "restore-status", "restart-thermal",
    "recover-host", "verify", "restore-policy",
])
def test_event_trigger_restores_only_original_policy_field(startup_namespace, present, failure):
    """The actual trigger restores policy across configuration, injection, validation and cleanup failures."""
    instance, host, original = _event_context(startup_namespace, present)
    if failure == "configure":
        shell = instance.duthost.shell.side_effect

        def configure(command, **kwargs):
            if command == "config liquid-cool leak-action system critical power_off":
                raise RuntimeError("configure")
            return shell(command, **kwargs)

        instance.duthost.shell.side_effect = configure
    elif failure in ("inject", "restore-status"):
        injected = False

        def hset(duthost, db, key, **fields):
            nonlocal injected
            if fields.get("device_leak_status") == "CRITICAL":
                injected = True
                if failure == "inject":
                    return {"rc": 1, "stderr": "injection failed"}
            elif injected and fields.get("device_leak_status") == "None" and failure == "restore-status":
                return {"rc": 1, "stderr": "restoration failed"}
            return {"rc": 0}

        startup_namespace["redis_hset"].side_effect = hset
    elif failure == "validate":
        startup_namespace["wait_host_off"].return_value = False
    elif failure in ("stop-thermal", "restart-thermal"):
        shell = instance.duthost.shell.side_effect

        def thermal_failure(command, **kwargs):
            action = "stop" if failure == "stop-thermal" else "start"
            if command == f"docker exec pmon supervisorctl {action} thermalctld":
                return {"rc": 1, "stderr": failure}
            return shell(command, **kwargs)

        instance.duthost.shell.side_effect = thermal_failure
    elif failure in ("recover-host", "verify"):
        startup_namespace["recover_switch_host_after_power_off" if failure == "recover-host"
                          else "verify_bmc_initiated_reboot"].side_effect = RuntimeError(failure)
    elif failure == "restore-policy":
        if present:
            def policy_failure(duthost, db, key, **fields):
                return {"rc": 1 if key == "LEAK_CONTROL_POLICY|policy" else 0}
            startup_namespace["redis_hset"].side_effect = policy_failure
        else:
            startup_namespace["redis_hdel"].return_value = {"rc": 1}
    if failure:
        error = RuntimeError if failure in ("configure", "recover-host", "verify") else AssertionError
        with pytest.raises(error):
            startup_namespace["test_bmcctld_event_trigger"](instance)
    else:
        startup_namespace["test_bmcctld_event_trigger"](instance)
    if present:
        policy_calls = [c for c in startup_namespace["redis_hset"].call_args_list
                        if c.args[2] == "LEAK_CONTROL_POLICY|policy"]
        assert policy_calls == [call(
            instance.duthost, "CONFIG_DB", "LEAK_CONTROL_POLICY|policy", system_critical_leak_action=original)]
        startup_namespace["redis_hdel"].assert_not_called()
    else:
        startup_namespace["redis_hdel"].assert_called_once_with(
            instance.duthost, "CONFIG_DB", "LEAK_CONTROL_POLICY|policy", "system_critical_leak_action")
    if failure != "configure":
        startup_namespace["recover_switch_host_after_power_off"].assert_called_once_with(
            instance.duthost, host, context="after Trigger 2b")
        assert instance.duthost.shell.call_args_list.count(
            call("docker exec pmon supervisorctl start thermalctld")) == 1
    if failure in ("restore-status", "restart-thermal", "recover-host", "restore-policy"):
        startup_namespace["logger"].exception.assert_called()


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("failure", [False, True])
@pytest.mark.parametrize("major_supported", [False, True])
def test_event_trigger_preserves_cleanup_order(production_assert_namespace, present, failure, major_supported):
    """Clean up leak status, thermalctld and host before verification and policy restoration."""
    namespace = production_assert_namespace
    instance, host, original = _event_context(namespace, present, major_supported=major_supported)
    namespace["wait_host_off"].return_value = not failure
    operations = Mock()
    operations.attach_mock(namespace["redis_hset"], "hset")
    operations.attach_mock(namespace["redis_hdel"], "hdel")
    operations.attach_mock(instance.duthost.shell, "shell")
    operations.attach_mock(namespace["recover_switch_host_after_power_off"], "recover")
    operations.attach_mock(namespace["verify_bmc_initiated_reboot"], "verify")
    with pytest.raises(pytest.fail.Exception, match="Switch-Host did not power OFF") if failure else nullcontext():
        namespace["test_bmcctld_event_trigger"](instance)
    injected = call.hset(instance.duthost, "STATE_DB", "SYSTEM_LEAK_STATUS|system", device_leak_status="CRITICAL")
    restored = (
        call.hset(instance.duthost, "CONFIG_DB", "LEAK_CONTROL_POLICY|policy",
                  system_critical_leak_action=original) if present else
        call.hdel(instance.duthost, "CONFIG_DB", "LEAK_CONTROL_POLICY|policy", "system_critical_leak_action"))
    calls = operations.mock_calls
    expected = [
        call.hset(instance.duthost, "STATE_DB", "SYSTEM_LEAK_STATUS|system", device_leak_status="None"),
        call.shell("docker exec pmon supervisorctl start thermalctld"),
        call.recover(instance.duthost, host, context="after Trigger 2b"),
    ]
    if not failure:
        expected.append(call.verify(
            host, "11111111-1111-4111-8111-111111111111",
            ("power down request from bmc", "power loss"),
        ))
    expected.append(restored)
    assert calls[calls.index(injected) + 1:calls.index(restored) + 1] == expected
    if major_supported:
        assert call.hset(
            instance.duthost, "STATE_DB", "SYSTEM_LEAK_STATUS|system", device_leak_status="MAJOR") in calls
        if not failure:
            assert call.hset(
                instance.duthost, "STATE_DB", "RACK_MANAGER_ALERT|test_trigger_alert", severity="MAJOR") in calls


@pytest.mark.parametrize("exists,present", [
    ("0", False), ("1", True), ("False", False), ("True", True),
    ("false", False), ("true", True), (" False\n", False), (" True\n", True),
])
@pytest.mark.parametrize("failure", [False, True])
def test_leak_policy_snapshot_supports_cli_output_formats(startup_namespace, exists, present, failure):
    """Numeric and boolean HEXISTS output must restore the original field state on success or failure."""
    instance, _, original = _event_context(startup_namespace, present)
    instance.duthost.shell.side_effect = (
        [{"stdout": exists}] + ([{"stdout": original}] if present else []) + [{"rc": 0}])
    trigger = Mock(side_effect=RuntimeError("Trigger failed") if failure else None)
    with pytest.raises(RuntimeError, match="Trigger failed") if failure else nullcontext():
        with startup_namespace["_critical_leak_power_off"](instance.duthost):
            trigger()
    trigger.assert_called_once_with()
    expected_calls = [
        call("sonic-db-cli -s CONFIG_DB HEXISTS 'LEAK_CONTROL_POLICY|policy' system_critical_leak_action")]
    if present:
        expected_calls.append(
            call("sonic-db-cli -s CONFIG_DB HGET 'LEAK_CONTROL_POLICY|policy' system_critical_leak_action"))
        startup_namespace["redis_hset"].assert_called_once_with(
            instance.duthost, "CONFIG_DB", "LEAK_CONTROL_POLICY|policy", system_critical_leak_action=original)
        startup_namespace["redis_hdel"].assert_not_called()
    else:
        startup_namespace["redis_hdel"].assert_called_once_with(
            instance.duthost, "CONFIG_DB", "LEAK_CONTROL_POLICY|policy", "system_critical_leak_action")
        startup_namespace["redis_hset"].assert_not_called()
    expected_calls.append(call("config liquid-cool leak-action system critical power_off"))
    assert instance.duthost.shell.call_args_list == expected_calls


@pytest.mark.parametrize("snapshot,error", [
    (RuntimeError("Snapshot failed"), RuntimeError), ({}, KeyError), ({"stdout": "invalid"}, AssertionError),
    ({"stdout": ""}, AssertionError), ({"stdout": "2"}, AssertionError),
    ({"stdout": "1"}, KeyError), ({"stdout": "True"}, KeyError),
])
def test_leak_policy_snapshot_failure_never_changes_policy(startup_namespace, snapshot, error):
    """Failed existence/value snapshots must not configure or restore an unknown policy."""
    instance, _, _ = _event_context(startup_namespace, True)
    instance.duthost.shell.side_effect = [snapshot, {}]
    with pytest.raises(error):
        with startup_namespace["_critical_leak_power_off"](instance.duthost):
            pytest.fail("Invalid snapshot accepted")
    startup_namespace["redis_hset"].assert_not_called()
    startup_namespace["redis_hdel"].assert_not_called()
    assert not any("config liquid-cool" in c.args[0] for c in instance.duthost.shell.call_args_list)


@pytest.mark.parametrize("present", [False, True])
def test_leak_policy_cleanup_failure_preserves_primary_error(startup_namespace, present):
    """Log failed restoration, but retain the injection/validation failure as the raised error."""
    instance, _, _ = _event_context(startup_namespace, present)
    startup_namespace["redis_hset"].return_value = {"rc": 1}
    startup_namespace["redis_hdel"].side_effect = RuntimeError("Cleanup failed")
    primary_error = RuntimeError("Primary failure")
    trigger_failure = Mock(side_effect=primary_error)
    with pytest.raises(RuntimeError, match="Primary failure") as failure:
        with startup_namespace["_critical_leak_power_off"](instance.duthost):
            trigger_failure()
    assert failure.value is primary_error
    trigger_failure.assert_called_once_with()
    startup_namespace["logger"].exception.assert_called_once()


@pytest.mark.parametrize("failed_step", ["configure", "readback", "save", "pdu-off"])
def test_power_cycle_early_failure_restores_config_and_power(startup_namespace, failed_step):
    """Configuration and PDU exceptions still run the applicable cleanup stages."""
    instance, _, pdu = _integration_context(startup_namespace)
    shell = instance.duthost.shell.side_effect
    commands = {
        "configure": "config chassis modules power-on-delay SWITCH-HOST 30",
        "readback": "sonic-db-cli -s CONFIG_DB HGET 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay",
        "save": "sudo config save -y",
    }
    count = 0

    def fail_once(command, **kwargs):
        nonlocal count
        if command == commands.get(failed_step):
            count += 1
            if count == (2 if failed_step == "readback" else 1):
                raise RuntimeError(failed_step)
        return shell(command, **kwargs)

    instance.duthost.shell.side_effect = fail_once
    if failed_step == "pdu-off":
        pdu.turn_off_outlet.side_effect = RuntimeError("pdu-off")
    with pytest.raises(RuntimeError, match=failed_step):
        _run_power_cycle(startup_namespace, instance, pdu)
    assert instance.duthost.shell.call_args_list[-2:] == [
        call("config chassis modules power-on-delay SWITCH-HOST 30"), call("sudo config save -y")]
    if failed_step == "pdu-off":
        assert pdu.turn_on_outlet.call_count == 2
        startup_namespace["wait_for_startup"].assert_called_once()
        startup_namespace["wait_critical_processes"].assert_called_once()
    else:
        pdu.turn_off_outlet.assert_not_called()


def test_event_trigger_primary_error_survives_all_cleanup_failures(startup_namespace):
    """Run all cleanup layers despite failures and retain the original leak validation assertion."""
    instance, host, _ = _event_context(startup_namespace, False)
    startup_namespace["wait_host_off"].return_value = False
    injected = False

    def hset(duthost, db, key, **fields):
        nonlocal injected
        if fields.get("device_leak_status") == "CRITICAL":
            injected = True
        elif injected and fields.get("device_leak_status") == "None":
            return {"rc": 1}
        return {"rc": 0}

    startup_namespace["redis_hset"].side_effect = hset
    shell = instance.duthost.shell.side_effect

    def restart_failure(command, **kwargs):
        if command == "docker exec pmon supervisorctl start thermalctld":
            return {"rc": 1, "stderr": "restart failed"}
        return shell(command, **kwargs)

    instance.duthost.shell.side_effect = restart_failure
    startup_namespace["recover_switch_host_after_power_off"].side_effect = RuntimeError("recovery failed")
    startup_namespace["redis_hdel"].return_value = {"rc": 1}
    with pytest.raises(AssertionError, match="Switch-Host did not power OFF"):
        startup_namespace["test_bmcctld_event_trigger"](instance)
    assert instance.duthost.shell.call_args_list.count(
        call("docker exec pmon supervisorctl start thermalctld")) == 1
    startup_namespace["recover_switch_host_after_power_off"].assert_called_once_with(
        instance.duthost, host, context="after Trigger 2b")
    startup_namespace["redis_hdel"].assert_called_once()
    assert startup_namespace["logger"].exception.call_count == 4


@pytest.mark.parametrize("primary_type", [None, RuntimeError, pytest.fail.Exception, pytest.skip.Exception])
@pytest.mark.parametrize("cleanup_type", [RuntimeError, pytest.fail.Exception])
def test_cleanup_handles_pytest_failures_without_masking_primary(
        production_assert_namespace, primary_type, cleanup_type):
    """Cleanup failures override skips, but never replace an actual primary test failure."""
    namespace = production_assert_namespace
    primary = primary_type("Primary failure") if primary_type else None
    cleanup = cleanup_type("Cleanup failed")
    trigger_failure = Mock(side_effect=primary)
    restore = Mock(side_effect=cleanup)
    expected = primary if primary is not None and primary_type is not pytest.skip.Exception else cleanup
    with pytest.raises((type(expected), pytest.skip.Exception)) as failure:
        with namespace["_restore_on_exit"](restore, "test cleanup"):
            trigger_failure()
    assert failure.value is expected
    restore.assert_called_once_with()
    namespace["logger"].exception.assert_called_once()


def test_cleanup_preserves_skip_after_successful_restoration(production_assert_namespace):
    """A skip remains a skip when its registered cleanup succeeds."""
    namespace = production_assert_namespace
    skip = pytest.skip.Exception("No PDU controller")
    trigger = Mock(side_effect=skip)
    restore = Mock()
    with pytest.raises(pytest.skip.Exception) as outcome:
        with namespace["_restore_on_exit"](restore, "test cleanup"):
            trigger()
    assert outcome.value is skip
    restore.assert_called_once_with()
    namespace["logger"].exception.assert_not_called()


@pytest.mark.parametrize("hwsku", ["unlisted", "arista-7060xe7-64prs"])
def test_power_cycle_missing_pdu_skips_before_configuration(
        production_assert_namespace, hwsku):
    """Unlisted no-PDU cases skip without reading, mutating, saving, or restoring configuration."""
    namespace = production_assert_namespace
    instance, host, pdu = _integration_context(namespace)
    instance.duthost.facts["hwsku"] = hwsku
    get_pdu = Mock(return_value=None)
    with pytest.raises(pytest.skip.Exception, match="not allowlisted"):
        namespace["test_bmcctld_power_on_delay"](instance, Mock(), get_pdu, Mock(), Mock())
    namespace["logger"].warning.assert_not_called()
    namespace["logger"].exception.assert_not_called()
    get_pdu.assert_called_once_with(host, require_complete=True)
    instance.duthost.shell.assert_not_called()
    pdu.turn_off_outlet.assert_not_called()
    namespace["wait_for_startup"].assert_not_called()
    namespace["prepare_psu_power_cycle"].assert_not_called()
    namespace["power_cycle_via_psu"].assert_not_called()


@pytest.mark.parametrize("hwsku", ["Arista-7060XE7-64PRS", "unlisted", "arista-7060xe7-64prs"])
@pytest.mark.parametrize("error_type", [RuntimeError, ValueError])
def test_pdu_lookup_failure_aborts_before_configuration(production_assert_namespace, hwsku, error_type):
    """Unresolved or incomplete PDU wiring must never select the disruptive PSU fallback."""
    namespace = production_assert_namespace
    instance, host, pdu = _integration_context(namespace)
    instance.duthost.facts["hwsku"] = hwsku
    error = error_type("PDU resolution failed")
    get_pdu = Mock(side_effect=error)
    with pytest.raises(error_type) as failure:
        namespace["test_bmcctld_power_on_delay"](instance, Mock(), get_pdu, Mock(), Mock())
    assert failure.value is error
    get_pdu.assert_called_once_with(host, require_complete=True)
    namespace["logger"].warning.assert_called_once_with(
        "PDU controller lookup failed for %s: %s", host.hostname, error)
    instance.duthost.shell.assert_not_called()
    pdu.turn_off_outlet.assert_not_called()
    pdu.turn_on_outlet.assert_not_called()
    namespace["wait_for_startup"].assert_not_called()
    namespace["prepare_psu_power_cycle"].assert_not_called()
    namespace["power_cycle_via_psu"].assert_not_called()


@pytest.mark.parametrize("hwsku", ["Arista-7060XE7-64PRS", "unlisted", "arista-7060xe7-64prs"])
def test_strict_pdu_lookup_takes_precedence_over_psu_cycle(production_assert_namespace, hwsku):
    """A completely resolved controller remains preferred regardless of PSU allowlist membership."""
    namespace = production_assert_namespace
    instance, host, pdu = _integration_context(namespace)
    instance.duthost.facts["hwsku"] = hwsku
    get_pdu = Mock(return_value=pdu)
    localhost = Mock(wait_for=Mock(return_value={"failed": False}))
    namespace["test_bmcctld_power_on_delay"](instance, localhost, get_pdu, Mock(), Mock())
    get_pdu.assert_called_once_with(host, require_complete=True)
    assert pdu.turn_off_outlet.call_count == 2
    namespace["prepare_psu_power_cycle"].assert_not_called()
    namespace["power_cycle_via_psu"].assert_not_called()


def test_psu_preflight_failure_precedes_configuration(production_assert_namespace):
    """An allowlisted chassis must pass capability preflight before configuration access."""
    namespace = production_assert_namespace
    instance, _, _ = _integration_context(namespace)
    instance.duthost.facts["hwsku"] = "Arista-7060XE7-64PRS"
    error = RuntimeError("Full-system API unavailable")
    namespace["prepare_psu_power_cycle"].side_effect = error
    with pytest.raises(RuntimeError) as failure:
        _run_power_cycle(namespace, instance, None)
    assert failure.value is error
    namespace["prepare_psu_power_cycle"].assert_called_once_with(instance.duthost)
    instance.duthost.shell.assert_not_called()
    namespace["power_cycle_via_psu"].assert_not_called()
    namespace["wait_for_startup"].assert_not_called()


@pytest.mark.parametrize("cycle_error", [False, True])
@pytest.mark.parametrize("bmc_port,host_port", [(None, None), (2222, 2200), (None, 2200), (2222, None)])
def test_allowlisted_psu_cycle_recovers_before_delay_cleanup(
        production_assert_namespace, cycle_error, bmc_port, host_port):
    """The fallback uses the shared cycle helper and recovers before restoring configuration."""
    namespace = production_assert_namespace
    instance, _, _ = _integration_context(namespace)
    instance.duthost.facts["hwsku"] = "Arista-7060XE7-64PRS"
    namespace["get_ansible_ssh_port"].side_effect = [bmc_port, host_port]
    error = RuntimeError("PSU cycle failed")
    if cycle_error:
        namespace["power_cycle_via_psu"].side_effect = error
    operations = Mock()
    for name in ("prepare_psu_power_cycle", "power_cycle_via_psu", "wait_for_startup",
                 "wait_critical_processes"):
        operations.attach_mock(namespace[name], name)
    operations.attach_mock(instance.duthost.shell, "shell")
    localhost = Mock()
    ansible_adhoc = Mock()
    with pytest.raises(RuntimeError) if cycle_error else nullcontext() as failure:
        _run_power_cycle(namespace, instance, None, localhost=localhost, ansible_adhoc=ansible_adhoc)
    if cycle_error:
        assert failure.value is error
    host = namespace["get_switch_host_or_skip_test"].return_value
    namespace["get_ansible_ssh_port"].assert_has_calls([
        call(instance.duthost, ansible_adhoc), call(host, ansible_adhoc)])
    namespace["power_cycle_via_psu"].assert_called_once_with(
        instance.duthost, localhost, startup_timeout=1200,
        bmc_ssh_port=bmc_port or 22, switch_host_ssh_port=host_port or 22)
    namespace["wait_for_startup"].assert_called_once_with(
        instance.duthost, localhost, delay=10, timeout=600, port=bmc_port or 22)
    calls = operations.mock_calls
    assert calls.index(call.prepare_psu_power_cycle(instance.duthost)) < calls.index(
        call.shell("config chassis modules power-on-delay SWITCH-HOST 30"))
    assert calls.index(call.wait_critical_processes(instance.duthost, timeout=600)) < len(calls) - 2
    assert calls[-2:] == [
        call.shell("config chassis modules power-on-delay SWITCH-HOST 30"), call.shell("sudo config save -y")]


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("primary_type", [None, RuntimeError, pytest.fail.Exception])
def test_policy_cleanup_uses_production_pytest_assert(production_assert_namespace, present, primary_type):
    """A failed HSET/HDEL restoration uses the actual assertion helper and preserves primary identity."""
    namespace = production_assert_namespace
    instance, _, _ = _event_context(namespace, present)
    namespace["redis_hset"].return_value = {"rc": 1}
    namespace["redis_hdel"].return_value = {"rc": 1}
    primary = primary_type("Primary failure") if primary_type else None
    trigger_failure = Mock(side_effect=primary)
    with pytest.raises(primary_type or pytest.fail.Exception) as failure:
        with namespace["_critical_leak_power_off"](instance.duthost):
            trigger_failure()
    if primary is not None:
        assert failure.value is primary
    else:
        assert "Failed to restore original system_critical_leak_action" in str(failure.value)
    namespace["logger"].exception.assert_called_once()


@pytest.mark.parametrize("primary", [False, True])
@pytest.mark.parametrize("cleanup_stage", ["restore-status", "restart-thermal", "recover-host", "restore-policy"])
def test_event_cleanup_preserves_real_pytest_failure(production_assert_namespace, primary, cleanup_stage):
    """Actual pytest assertions cannot be masked by status, thermal, host or policy cleanup failures."""
    namespace = production_assert_namespace
    instance, host, _ = _event_context(namespace, False)
    namespace["wait_host_off"].return_value = not primary
    injected = False

    def hset(duthost, db, key, **fields):
        nonlocal injected
        if fields.get("device_leak_status") == "CRITICAL":
            injected = True
        elif injected and fields.get("device_leak_status") == "None" and cleanup_stage == "restore-status":
            return {"rc": 1}
        return {"rc": 0}

    namespace["redis_hset"].side_effect = hset
    shell = instance.duthost.shell.side_effect

    def thermal_failure(command, **kwargs):
        if cleanup_stage == "restart-thermal" and command == "docker exec pmon supervisorctl start thermalctld":
            return {"rc": 1}
        return shell(command, **kwargs)

    instance.duthost.shell.side_effect = thermal_failure
    if cleanup_stage == "recover-host":
        namespace["recover_switch_host_after_power_off"].side_effect = pytest.fail.Exception("Recovery failed")
    elif cleanup_stage == "restore-policy":
        namespace["redis_hdel"].return_value = {"rc": 1}
    message = "Switch-Host did not power OFF" if primary else {
        "restore-status": "Failed to restore original system leak status",
        "restart-thermal": "Failed to start thermalctld",
        "recover-host": "Recovery failed",
        "restore-policy": "Failed to restore original system_critical_leak_action",
    }[cleanup_stage]
    with pytest.raises(pytest.fail.Exception, match=message):
        namespace["test_bmcctld_event_trigger"](instance)
    assert instance.duthost.shell.call_args_list.count(
        call("docker exec pmon supervisorctl start thermalctld")) == 1
    namespace["recover_switch_host_after_power_off"].assert_called_once_with(
        instance.duthost, host, context="after Trigger 2b")
    namespace["redis_hdel"].assert_called_once()
    namespace["logger"].exception.assert_called_once()


def test_checked_thermal_stop_failure_aborts_injection(production_assert_namespace):
    """A nonzero supervisorctl stop must abort injection but still attempt restart, host and policy cleanup."""
    namespace = production_assert_namespace
    instance, _, _ = _event_context(namespace, False)
    shell = instance.duthost.shell.side_effect

    def stop_failure(command, **kwargs):
        if command == "docker exec pmon supervisorctl stop thermalctld":
            return {"rc": 1, "stderr": "stop failed"}
        return shell(command, **kwargs)

    instance.duthost.shell.side_effect = stop_failure
    with pytest.raises(pytest.fail.Exception, match="Failed to stop thermalctld"):
        namespace["test_bmcctld_event_trigger"](instance)
    assert not any(c.kwargs.get("device_leak_status") == "CRITICAL"
                   for c in namespace["redis_hset"].call_args_list)
    assert instance.duthost.shell.call_args_list.count(
        call("docker exec pmon supervisorctl start thermalctld")) == 1
    namespace["recover_switch_host_after_power_off"].assert_called_once()
    namespace["redis_hdel"].assert_called_once()


@pytest.mark.parametrize("primary", [False, True])
def test_power_recovery_reports_real_pytest_failure(production_assert_namespace, primary):
    """Critical-process pytest failures are reported without unsafe database cleanup or lost primary errors."""
    namespace = production_assert_namespace
    instance, _, pdu = _integration_context(namespace)
    recovery_error = pytest.fail.Exception("Critical processes unhealthy")
    namespace["wait_critical_processes"].side_effect = recovery_error
    localhost = Mock(wait_for=Mock(return_value={"failed": primary}))
    with pytest.raises(pytest.fail.Exception) as failure:
        _run_power_cycle(namespace, instance, pdu, localhost=localhost)
    if primary:
        assert "BMC remained reachable" in str(failure.value)
    else:
        assert failure.value is recovery_error
    commands = [c.args[0] for c in instance.duthost.shell.call_args_list]
    assert commands.count("sudo config save -y") == 1
    assert pdu.turn_on_outlet.call_count == 2
    assert call("BMC recovery failed; original power_on_delay=%r", "30") in (
        namespace["logger"].exception.call_args_list)
