"""Offline unit tests for unified boot-ID reboot verification (#29902)."""

import ast
from collections import UserDict, namedtuple
from collections.abc import Mapping
from pathlib import Path
import re
from unittest.mock import Mock, call

import pytest


REPO_TESTS_DIR = Path(__file__).resolve().parents[2]
BMC_UTILS_PATH = REPO_TESTS_DIR / "common" / "platform" / "bmc_utils.py"
SWITCH_HOST_API_PATH = REPO_TESTS_DIR / "platform_tests" / "api" / "test_switch_host_module.py"
SHOW_BMC_CLI_PATH = REPO_TESTS_DIR / "platform_tests" / "cli" / "test_show_bmc.py"
PLATFORM_API_BASE_PATH = REPO_TESTS_DIR / "platform_tests" / "api" / "platform_api_test_base.py"

BOOT_ID_A = "11111111-1111-4111-8111-111111111111"
BOOT_ID_B = "22222222-2222-4222-8222-222222222222"
BOOT_ID_B_UPPER = "22222222-2222-4222-8222-222222222222".upper()
REPEATED_UPTIME = "2026-05-06 00:00:04"
CHANGED_UPTIME = "2026-05-06 00:15:21"


def _assert(condition, message):
    assert condition, message


def _load_bmc_utils_reboot_helpers():
    """Load boot-ID reboot verification helpers from bmc_utils.py via AST."""
    tree = ast.parse(BMC_UTILS_PATH.read_text(encoding="utf-8"))
    const_names = {
        "CAUSE_POWER_DOWN_FROM_BMC",
        "CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC",
        "CAUSE_POWER_LOSS",
        "BMC_INITIATED_REBOOT_CAUSES",
        "BOOT_ID_REGEX",
        "RebootVerificationResult",
    }
    func_names = {
        "is_valid_boot_id",
        "get_host_uptime",
        "get_host_boot_id",
        "_normalize_expected_causes",
        "check_host_reboot",
        "verify_host_reboot",
        "verify_host_no_reboot",
        "verify_bmc_initiated_reboot",
    }
    nodes = [
        node for node in tree.body
        if (isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id in const_names for t in node.targets))
        or (isinstance(node, ast.FunctionDef) and node.name in func_names)
    ]
    ns = {
        "Mapping": Mapping,
        "namedtuple": namedtuple,
        "re": re,
        "logger": Mock(),
        "pytest_assert": _assert,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(BMC_UTILS_PATH), "exec"), ns)
    return ns


def _make_host(boot_ids, uptimes=None, reboot_cause="Power down request from BMC",
               boot_id_rc=0, cause_rc=0):
    """Build a mock Switch-Host returning controlled boot_id, uptime -s, and reboot-cause."""
    boot_iter = iter(boot_ids)
    uptime_iter = iter(uptimes if uptimes is not None else [REPEATED_UPTIME] * 10)
    host = Mock()
    host.critical_services_fully_started.return_value = True

    def shell(cmd, **kwargs):
        if cmd == "cat /proc/sys/kernel/random/boot_id":
            val = next(boot_iter)
            if isinstance(val, Mapping):
                return val
            return {"rc": boot_id_rc, "stdout": val}
        if cmd == "uptime -s":
            return {"rc": 0, "stdout": next(uptime_iter)}
        if cmd == "show reboot-cause":
            if isinstance(reboot_cause, dict):
                return reboot_cause
            return {"rc": cause_rc, "stdout": reboot_cause}
        raise AssertionError(f"Unexpected host.shell command: {cmd!r}")

    host.shell.side_effect = shell
    return host


def _load_switch_host_api_classes(bmc_ns):
    """Load TestSwitchHostModuleApi and TestChassisBmcModuleApi via AST."""
    base_tree = ast.parse(PLATFORM_API_BASE_PATH.read_text(encoding="utf-8"))
    base_cls = next(n for n in base_tree.body if isinstance(n, ast.ClassDef)
                    and n.name == "PlatformApiTestBase")
    api_tree = ast.parse(SWITCH_HOST_API_PATH.read_text(encoding="utf-8"))
    api_classes = [n for n in api_tree.body if isinstance(n, ast.ClassDef)
                   and n.name in ("TestSwitchHostModuleApi", "TestChassisBmcModuleApi")]
    ns = {
        "pytest": pytest,
        "pytest_assert": _assert,
        "logger": Mock(),
        "wait_until": Mock(side_effect=lambda timeout, interval, delay, cond: bool(cond())),
        "chassis": Mock(),
        "module_api": Mock(),
        "get_switch_host_or_skip_test": Mock(),
        "BMC_INITIATED_REBOOT_CAUSES": bmc_ns["BMC_INITIATED_REBOOT_CAUSES"],
        "check_host_reboot": bmc_ns["check_host_reboot"],
        "get_host_boot_id": bmc_ns["get_host_boot_id"],
        "get_host_uptime": bmc_ns["get_host_uptime"],
    }
    exec(compile(ast.Module(body=[base_cls], type_ignores=[]),
                 str(PLATFORM_API_BASE_PATH), "exec"), ns)
    exec(compile(ast.Module(body=api_classes, type_ignores=[]),
                 str(SWITCH_HOST_API_PATH), "exec"), ns)
    return ns


def _load_show_bmc_shutdown_method(bmc_ns):
    """Load test_config_chassis_modules from test_show_bmc.py via AST."""
    tree = ast.parse(SHOW_BMC_CLI_PATH.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef)
               and n.name == "TestBmcCliCommands")
    method = next(n for n in cls.body if isinstance(n, ast.FunctionDef)
                  and n.name == "test_config_chassis_modules")
    ns = {
        "pytest": pytest,
        "pytest_assert": _assert,
        "logger": Mock(),
        "wait_until": Mock(side_effect=lambda timeout, interval, delay, cond: bool(cond())),
        "wait_host_off": Mock(return_value=True),
        "wait_host_on": Mock(return_value=True),
        "get_switch_host_or_skip_test": Mock(),
        "CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC": bmc_ns["CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC"],
        "CAUSE_POWER_DOWN_FROM_BMC": bmc_ns["CAUSE_POWER_DOWN_FROM_BMC"],
        "get_host_boot_id": bmc_ns["get_host_boot_id"],
        "get_host_uptime": bmc_ns["get_host_uptime"],
        "verify_bmc_initiated_reboot": bmc_ns["verify_bmc_initiated_reboot"],
    }
    exec(compile(ast.Module(body=[method], type_ignores=[]),
                 str(SHOW_BMC_CLI_PATH), "exec"), ns)
    return ns


@pytest.mark.parametrize("raw,expected", [
    (BOOT_ID_A, True),
    (BOOT_ID_B_UPPER, True),
    (f"  {BOOT_ID_A}\n", True),
    ("", False),
    ("   ", False),
    ("not-a-uuid", False),
    ("2026-05-06 00:00:04", False),
    ("11111111-1111-4111-8111-11111111111", False),
    (None, False),
    (12345, False),
])
def test_is_valid_boot_id(raw, expected):
    ns = _load_bmc_utils_reboot_helpers()
    assert ns["is_valid_boot_id"](raw) is expected


def test_get_host_boot_id_validates_and_normalizes():
    ns = _load_bmc_utils_reboot_helpers()
    host = _make_host([
        f" {BOOT_ID_B_UPPER}\n",
        {"rc": 1, "stdout": BOOT_ID_A},
        {"rc": 0, "stdout": "corrupted-boot-id"},
        {"rc": 0, "stdout": ""},
    ])
    assert ns["get_host_boot_id"](host) == BOOT_ID_B
    assert ns["get_host_boot_id"](host) == ""
    assert ns["get_host_boot_id"](host) == ""
    assert ns["get_host_boot_id"](host) == ""


def test_changed_boot_id_with_repeated_wall_clock_timestamp_passes():
    """Different boot IDs prove a new kernel boot even when RTC resets uptime -s."""
    ns = _load_bmc_utils_reboot_helpers()
    host = _make_host(
        [BOOT_ID_B],
        uptimes=[REPEATED_UPTIME],
        reboot_cause="Power down request from BMC",
    )
    res = ns["verify_host_reboot"](
        host,
        BOOT_ID_A,
        expected_causes=ns["BMC_INITIATED_REBOOT_CAUSES"],
        pre_uptime=REPEATED_UPTIME,
    )
    assert res.rebooted is True
    assert res.boot_id_before == BOOT_ID_A
    assert res.boot_id_after == BOOT_ID_B
    assert res.cause_checked is True
    assert res.cause_matched is True


def test_unchanged_boot_id_fails_despite_changed_wall_clock():
    """A wall-clock jump must never count as a reboot if kernel boot_id did not change."""
    ns = _load_bmc_utils_reboot_helpers()
    host = _make_host(
        [BOOT_ID_A],
        uptimes=[CHANGED_UPTIME],
        reboot_cause="Power down request from BMC",
    )
    with pytest.raises(AssertionError, match="boot_id did not change"):
        ns["verify_host_reboot"](
            host,
            BOOT_ID_A,
            expected_causes=ns["BMC_INITIATED_REBOOT_CAUSES"],
            pre_uptime=REPEATED_UPTIME,
        )


@pytest.mark.parametrize("pre_id,post_id,match", [
    ("", BOOT_ID_B, "Invalid or missing pre-reboot"),
    ("not-a-uuid", BOOT_ID_B, "Invalid or missing pre-reboot"),
    (None, BOOT_ID_B, "Invalid or missing pre-reboot"),
    (BOOT_ID_A, "", "Invalid or missing post-reboot"),
    (BOOT_ID_A, "garbage", "Invalid or missing post-reboot"),
    (BOOT_ID_A, {"rc": 1, "stdout": BOOT_ID_B}, "Invalid or missing post-reboot"),
])
def test_missing_or_malformed_boot_id_fails(pre_id, post_id, match):
    ns = _load_bmc_utils_reboot_helpers()
    host = _make_host([post_id], reboot_cause="Power down request from BMC")
    with pytest.raises(AssertionError, match=match):
        ns["verify_host_reboot"](host, pre_id, expected_causes=None)


def test_omitted_expected_causes_skips_cause_check_and_logs():
    """expected_causes=None skips show reboot-cause, logs, and still enforces boot_id."""
    ns = _load_bmc_utils_reboot_helpers()
    host = _make_host(
        [BOOT_ID_B],
        reboot_cause="User issued 'reboot' command [User: admin]",
    )
    res = ns["verify_host_reboot"](host, BOOT_ID_A)
    assert res.rebooted is True
    assert res.cause_checked is False
    assert res.cause_matched is None
    assert res.cause is None
    ns["logger"].info.assert_called()
    called_cmds = [c.args[0] for c in host.shell.call_args_list]
    assert "show reboot-cause" not in called_cmds

    # Same boot_id must still fail even when expected_causes=None.
    host_same = _make_host([BOOT_ID_A])
    with pytest.raises(AssertionError, match="boot_id did not change"):
        ns["verify_host_reboot"](host_same, BOOT_ID_A, expected_causes=None)


@pytest.mark.parametrize("expected_causes,actual_cause,cause_rc,should_pass,match", [
    ("power down request from bmc", "Power down request from BMC", 0, True, None),
    (("graceful shutdown from bmc", "power loss"), "Power Loss (busbar)", 0, True, None),
    (("power down request from bmc", "graceful shutdown from bmc"),
     "User issued 'reboot' command [User: admin]", 0, False, "not in expected set"),
    (("power down request from bmc",), "", 0, False, "empty output"),
    (("power down request from bmc",), "Power down request from BMC", 1, False, "rc=1"),
    ((), "Power down request from BMC", 0, False, "empty/invalid"),
    ("", "Power down request from BMC", 0, False, "empty/invalid"),
    (["   "], "Power down request from BMC", 0, False, "empty/invalid"),
])
def test_explicit_expected_causes_is_strict(expected_causes, actual_cause, cause_rc,
                                            should_pass, match):
    ns = _load_bmc_utils_reboot_helpers()
    host = _make_host([BOOT_ID_B], reboot_cause=actual_cause, cause_rc=cause_rc)
    if should_pass:
        res = ns["verify_host_reboot"](host, BOOT_ID_A, expected_causes=expected_causes)
        assert res.rebooted is True
        assert res.cause_checked is True
        assert res.cause_matched is True
    else:
        with pytest.raises(AssertionError, match=match):
            ns["verify_host_reboot"](host, BOOT_ID_A, expected_causes=expected_causes)


def test_verify_host_no_reboot_checks_validity_and_equality():
    ns = _load_bmc_utils_reboot_helpers()
    host_same = _make_host([BOOT_ID_A])
    assert ns["verify_host_no_reboot"](host_same, BOOT_ID_A, context="syslog_only") == BOOT_ID_A

    host_changed = _make_host([BOOT_ID_B])
    with pytest.raises(AssertionError, match="unexpectedly rebooted"):
        ns["verify_host_no_reboot"](host_changed, BOOT_ID_A, context="syslog_only")

    host_bad = _make_host([""])
    with pytest.raises(AssertionError, match="Invalid or missing post-check"):
        ns["verify_host_no_reboot"](host_bad, BOOT_ID_A, context="syslog_only")

    with pytest.raises(AssertionError, match="Invalid or missing pre-check"):
        ns["verify_host_no_reboot"](_make_host([BOOT_ID_A]), "", context="syslog_only")


def _make_status_control_env(bmc_ns, boot_ids, uptimes, reboot_cause,
                             admin_returns=(True, True),
                             cli_oper_seq=("online", "offline", "offline", "online", "online"),
                             oper_seq=("Online", "Offline", "Online")):
    api_ns = _load_switch_host_api_classes(bmc_ns)
    host = _make_host(boot_ids, uptimes=uptimes, reboot_cause=reboot_cause)
    api_ns["get_switch_host_or_skip_test"].return_value = host

    oper_iter = iter(oper_seq)
    api_ns["module_api"].get_oper_status.side_effect = lambda conn, idx: next(oper_iter)
    admin_iter = iter(list(admin_returns) + [True])
    api_ns["module_api"].set_admin_state.side_effect = lambda conn, idx, up: next(admin_iter)

    cli_iter = iter(cli_oper_seq)
    duthost = Mock()
    duthost.show_and_parse.side_effect = lambda cmd: [
        {"name": "SWITCH-HOST", "oper-status": next(cli_iter), "admin-status": "up"}
    ]

    inst = api_ns["TestSwitchHostModuleApi"]()
    inst.sw_idx = 0
    del inst.failed_expectations[:]
    return api_ns, inst, duthost, host


def test_api_status_control_passes_with_changed_boot_id_and_repeated_timestamp():
    bmc_ns = _load_bmc_utils_reboot_helpers()
    api_ns, inst, duthost, host = _make_status_control_env(
        bmc_ns,
        boot_ids=[BOOT_ID_A, BOOT_ID_B],
        uptimes=[REPEATED_UPTIME, REPEATED_UPTIME],
        reboot_cause="Graceful shutdown from BMC",
    )
    inst.test_switch_host_status_control({"bmc": duthost}, "bmc", "conn")
    inst.assert_expectations()
    assert api_ns["module_api"].set_admin_state.call_args_list == [
        call("conn", 0, False),
        call("conn", 0, True),
        call("conn", 0, True),  # finally cleanup
    ]
    host.critical_services_fully_started.assert_called_once()


def test_api_status_control_fails_on_unchanged_boot_id_despite_changed_timestamp():
    bmc_ns = _load_bmc_utils_reboot_helpers()
    _, inst, duthost, _ = _make_status_control_env(
        bmc_ns,
        boot_ids=[BOOT_ID_A, BOOT_ID_A],
        uptimes=[REPEATED_UPTIME, CHANGED_UPTIME],
        reboot_cause="Power down request from BMC",
    )
    inst.test_switch_host_status_control({"bmc": duthost}, "bmc", "conn")
    with pytest.raises(AssertionError, match="boot_id did not change"):
        inst.assert_expectations()


def test_api_status_control_fails_strictly_on_stale_cause_and_preserves_cleanup():
    bmc_ns = _load_bmc_utils_reboot_helpers()
    api_ns, inst, duthost, _ = _make_status_control_env(
        bmc_ns,
        boot_ids=[BOOT_ID_A, BOOT_ID_B],
        uptimes=[REPEATED_UPTIME, REPEATED_UPTIME],
        reboot_cause="User issued 'reboot' command [User: admin]",
    )
    inst.test_switch_host_status_control({"bmc": duthost}, "bmc", "conn")
    with pytest.raises(AssertionError, match="not in expected set"):
        inst.assert_expectations()
    # Finally cleanup must still restore admin_state=True
    assert api_ns["module_api"].set_admin_state.call_args_list[-1] == call("conn", 0, True)


def test_api_status_control_preserves_negative_power_state_and_finally_on_exception():
    bmc_ns = _load_bmc_utils_reboot_helpers()
    api_ns, inst, duthost, _ = _make_status_control_env(
        bmc_ns,
        boot_ids=[BOOT_ID_A, BOOT_ID_B],
        uptimes=[REPEATED_UPTIME, REPEATED_UPTIME],
        reboot_cause="Power down request from BMC",
        admin_returns=(False, True),
        cli_oper_seq=("online", "online", "online", "online", "online"),
    )
    inst.test_switch_host_status_control({"bmc": duthost}, "bmc", "conn")
    with pytest.raises(AssertionError, match="set_admin_state\\(False\\) should return True"):
        inst.assert_expectations()

    # Exception mid-test still runs finally set_admin_state(True)
    api_ns2, inst2, duthost2, _ = _make_status_control_env(
        bmc_ns,
        boot_ids=[BOOT_ID_A],
        uptimes=[REPEATED_UPTIME],
        reboot_cause="Power down request from BMC",
    )
    calls = []

    def boom(conn, idx, up):
        calls.append(up)
        if up is False:
            raise RuntimeError("mid-test failure")
        return True

    api_ns2["module_api"].set_admin_state.side_effect = boom
    with pytest.raises(RuntimeError, match="mid-test failure"):
        inst2.test_switch_host_status_control({"bmc": duthost2}, "bmc", "conn")
    assert calls == [False, True]


def _make_power_cycle_env(bmc_ns, boot_ids, uptimes, reboot_cause, cycle_ret=True):
    api_ns = _load_switch_host_api_classes(bmc_ns)
    host = _make_host(boot_ids, uptimes=uptimes, reboot_cause=reboot_cause)
    api_ns["get_switch_host_or_skip_test"].return_value = host
    api_ns["chassis"].get_num_modules.return_value = 1
    api_ns["chassis"].get_module.return_value = object()
    api_ns["module_api"].get_name.return_value = "SWITCH-HOST"
    api_ns["module_api"].do_power_cycle.return_value = cycle_ret

    inst = api_ns["TestChassisBmcModuleApi"]()
    del inst.failed_expectations[:]
    return api_ns, inst, Mock(), host


def test_api_do_power_cycle_passes_with_changed_boot_id_and_repeated_timestamp():
    bmc_ns = _load_bmc_utils_reboot_helpers()
    _, inst, duthost, host = _make_power_cycle_env(
        bmc_ns,
        boot_ids=[BOOT_ID_A, BOOT_ID_B],
        uptimes=[REPEATED_UPTIME, REPEATED_UPTIME],
        reboot_cause="Power Loss (busbar)",
    )
    inst.test_switch_host_do_power_cycle({"bmc": duthost}, "bmc", "conn")
    inst.assert_expectations()
    host.critical_services_fully_started.assert_called_once()


@pytest.mark.parametrize("boot_ids,uptimes,cause,cycle_ret,match", [
    ([BOOT_ID_A, BOOT_ID_A], [REPEATED_UPTIME, CHANGED_UPTIME],
     "Power down request from BMC", True, "boot_id did not change"),
    ([BOOT_ID_A, BOOT_ID_B], [REPEATED_UPTIME, REPEATED_UPTIME],
     "", True, "empty output"),
    ([BOOT_ID_A, BOOT_ID_B], [REPEATED_UPTIME, REPEATED_UPTIME],
     "Watchdog", True, "not in expected set"),
    ([BOOT_ID_A, BOOT_ID_B], [REPEATED_UPTIME, REPEATED_UPTIME],
     "Power down request from BMC", False, "do_power_cycle\\(\\) should return True"),
])
def test_api_do_power_cycle_negative_cases(boot_ids, uptimes, cause, cycle_ret, match):
    bmc_ns = _load_bmc_utils_reboot_helpers()
    _, inst, duthost, _ = _make_power_cycle_env(
        bmc_ns, boot_ids=boot_ids, uptimes=uptimes, reboot_cause=cause, cycle_ret=cycle_ret
    )
    inst.test_switch_host_do_power_cycle({"bmc": duthost}, "bmc", "conn")
    with pytest.raises(AssertionError, match=match):
        inst.assert_expectations()


def test_cli_shutdown_startup_uses_boot_id_and_preserves_transitions_and_cleanup():
    bmc_ns = _load_bmc_utils_reboot_helpers()
    cli_ns = _load_show_bmc_shutdown_method(bmc_ns)
    host = _make_host(
        [BOOT_ID_A, BOOT_ID_B],
        uptimes=[REPEATED_UPTIME, REPEATED_UPTIME],
        reboot_cause="Graceful shutdown from BMC",
    )
    cli_ns["get_switch_host_or_skip_test"].return_value = host

    status_seq = iter([
        [{"name": "SWITCH-HOST", "oper-status": "online", "admin-status": "up"}],
        [{"name": "SWITCH-HOST", "oper-status": "online", "admin-status": "down"}],
        [{"name": "SWITCH-HOST", "oper-status": "offline", "admin-status": "down"}],
        [{"name": "SWITCH-HOST", "oper-status": "online", "admin-status": "up"}],
    ])

    def _cli_shell(cmd, **kwargs):
        if cmd == "config chassis modules --help":
            return {
                "rc": 0,
                "stdout": "Commands: startup shutdown power-on-delay shutdown-timeout",
                "stderr": "",
            }
        return {"rc": 0, "stdout": "ok", "stderr": ""}

    duthost = Mock()
    duthost.show_and_parse.side_effect = lambda cmd: next(status_seq)
    duthost.shell.side_effect = _cli_shell
    inst = Mock(duthost=duthost)

    cli_ns["test_config_chassis_modules"](inst)
    cli_ns["wait_host_off"].assert_called_once_with(duthost, host, timeout=300)
    cli_ns["wait_host_on"].assert_called_once_with(host)
    assert duthost.shell.call_args_list[-1] == call(
        "config chassis modules startup SWITCH-HOST", module_ignore_errors=True
    )

    # Same boot_id must fail even with valid cause.
    cli_ns_fail = _load_show_bmc_shutdown_method(bmc_ns)
    host_same = _make_host(
        [BOOT_ID_A, BOOT_ID_A],
        uptimes=[REPEATED_UPTIME, CHANGED_UPTIME],
        reboot_cause="Graceful shutdown from BMC",
    )
    cli_ns_fail["get_switch_host_or_skip_test"].return_value = host_same
    status_seq2 = iter([
        [{"name": "SWITCH-HOST", "oper-status": "online", "admin-status": "up"}],
        [{"name": "SWITCH-HOST", "oper-status": "online", "admin-status": "down"}],
        [{"name": "SWITCH-HOST", "oper-status": "offline", "admin-status": "down"}],
        [{"name": "SWITCH-HOST", "oper-status": "online", "admin-status": "up"}],
    ])
    duthost2 = Mock()
    duthost2.show_and_parse.side_effect = lambda cmd: next(status_seq2)
    duthost2.shell.side_effect = _cli_shell
    with pytest.raises(AssertionError, match="boot_id did not change"):
        cli_ns_fail["test_config_chassis_modules"](Mock(duthost=duthost2))
    assert duthost2.shell.call_args_list[-1] == call(
        "config chassis modules startup SWITCH-HOST", module_ignore_errors=True
    )


def test_userdict_module_result_accepted_for_boot_id_and_reboot_cause():
    """pytest-ansible ModuleResult inherits UserDict (Mapping, not dict)."""
    ns = _load_bmc_utils_reboot_helpers()
    host = Mock()

    def _shell(cmd, **kwargs):
        if cmd == "cat /proc/sys/kernel/random/boot_id":
            return UserDict({"rc": 0, "stdout": BOOT_ID_B + "\n"})
        if cmd == "show reboot-cause":
            return UserDict({"rc": 0, "stdout": "Power down request from BMC\n"})
        if cmd == "uptime -s":
            return UserDict({"rc": 0, "stdout": REPEATED_UPTIME + "\n"})
        raise AssertionError(f"Unexpected cmd: {cmd}")

    host.shell.side_effect = _shell

    assert ns["get_host_boot_id"](host) == BOOT_ID_B

    res = ns["check_host_reboot"](
        host,
        BOOT_ID_A,
        expected_causes=ns["BMC_INITIATED_REBOOT_CAUSES"],
        pre_uptime=REPEATED_UPTIME,
    )
    assert res.rebooted is True
    assert res.boot_id_after == BOOT_ID_B
    assert res.reboot_error is None
    assert res.cause_checked is True
    assert res.cause_matched is True
    assert res.cause == "power down request from bmc"
    assert res.cause_error is None

    assert ns["verify_host_no_reboot"](host, BOOT_ID_B, context="UserDict no-reboot") == BOOT_ID_B
