"""Offline regression for the rack manager alert policy gate in redfish_utils.py.

Run from the repository root (no DUT or sonic-mgmt imports required)::

    python3 -m pytest --noconftest --confcutdir=tests/redfish/unit_tests \
        tests/redfish/unit_tests/unit_test_leak_policy_gate.py -v

Only sonic-db-cli is simulated. The gate helpers and the payloads of the alert
tests are loaded from the production files and run as they are.
"""

import ast
import shlex
from pathlib import Path
from unittest.mock import Mock

import pytest


REDFISH = Path(__file__).resolve().parents[1]
GATE_NAMES = (
    "LEAK_CONTROL_POLICY_TABLE", "LEAK_CONTROL_POLICY_KEYS", "RACK_MGR_POLICY_DEFAULTS", "HOST_SAFE_ALERT_ACTION",
    "_config_db_hash", "rack_mgr_alert_policy", "alert_severities", "host_unsafe_alert_actions",
    "require_host_safe_rack_mgr_alerts",
)
PAYLOAD_NAMES = ("FLAT_ALERT_PAYLOAD", "WRAPPED_ALERT_PAYLOAD", "CLEARED_ALERT_PAYLOAD", "MINOR_ONLY_PAYLOAD")
POLICY_ROW = "LEAK_CONTROL_POLICY|policy"


class Skipped(Exception):
    """Stands in for the pytest skip raised by pytest_require."""


def pytest_require(condition, skip_message=""):
    if not condition:
        raise Skipped(skip_message)


def load_names(path, names, namespace):
    """Execute only the named top-level functions and assignments of a production file."""
    nodes = []
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in names for target in node.targets):
            nodes.append(node)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    missing = [name for name in names if name not in namespace]
    assert not missing, "{} no longer defines {}".format(path.name, missing)
    return namespace


@pytest.fixture(scope="module")
def gate():
    # The repository log format needs a conftest this offline run does not load, so nothing is logged.
    namespace = {"ast": ast, "shlex": shlex, "logger": Mock(), "pytest_require": pytest_require}
    return load_names(REDFISH / "redfish_utils.py", GATE_NAMES, namespace)


@pytest.fixture(scope="module")
def payloads():
    return load_names(REDFISH / "test_redfish_rack_manager_alert.py", PAYLOAD_NAMES, {})


class Device:
    """CONFIG_DB as sonic-db-cli shows it: a hash is printed as a dict, an absent key as {}."""

    def __init__(self, config=None, rc=0, stdout=None):
        self.config = config or {}
        self.rc = rc
        self.stdout = stdout
        self.keys_read = []

    def shell(self, command, module_ignore_errors=False):
        words = shlex.split(command)
        assert words[:3] == ["sonic-db-cli", "CONFIG_DB", "HGETALL"] and len(words) == 4, command
        assert module_ignore_errors, "a failed read must reach the gate, not raise"
        self.keys_read.append(words[3])
        stdout = str(self.config.get(words[3], {})) if self.stdout is None else self.stdout
        return {"rc": self.rc, "stdout": stdout if self.rc == 0 else "", "stderr": ""}


def skipped(gate, device, payload):
    try:
        gate["require_host_safe_rack_mgr_alerts"](device, payload)
    except Skipped as reason:
        return str(reason)
    return None


def test_policy_is_read_from_the_row_the_cli_writes(gate):
    device = Device({POLICY_ROW: {"rack_mgr_critical_alert_action": "power_off", "system_leak_policy": "enabled"}})
    policy = gate["rack_mgr_alert_policy"](device)
    assert device.keys_read == [POLICY_ROW]
    assert policy == dict(gate["RACK_MGR_POLICY_DEFAULTS"], rack_mgr_critical_alert_action="power_off")


def test_bare_table_name_is_not_a_policy_row(gate):
    """The key the gate used to read holds nothing bmcctld looks at."""
    device = Device({"LEAK_CONTROL_POLICY": {"rack_mgr_critical_alert_action": "power_off"}})
    assert gate["rack_mgr_alert_policy"](device) == gate["RACK_MGR_POLICY_DEFAULTS"]
    assert "LEAK_CONTROL_POLICY" not in device.keys_read


def test_legacy_rows_follow_the_bmcctld_order(gate):
    legacy = "LEAK_CONTROL_POLICY|LEAK_CONTROL_POLICY"
    device = Device({legacy: {"rack_mgr_minor_alert_action": "graceful_shutdown"},
                     "LEAK_CONTROL_POLICY|": {"rack_mgr_minor_alert_action": "power_off"}})
    assert gate["rack_mgr_alert_policy"](device)["rack_mgr_minor_alert_action"] == "graceful_shutdown"
    assert device.keys_read == [POLICY_ROW, legacy]


def test_unset_policy_takes_the_defaults_and_lets_every_payload_through(gate, payloads):
    for name in PAYLOAD_NAMES:
        assert skipped(gate, Device(), payloads[name]) is None, name


@pytest.mark.parametrize("device", [
    Device(rc=1),
    Device(stdout=""),
    Device(stdout="Could not connect to Redis"),
    Device(stdout="['rack_mgr_leak_policy', 'enabled']"),
], ids=["command_failed", "empty_output", "not_a_dict", "not_a_hash"])
def test_unreadable_policy_skips(gate, payloads, device):
    assert gate["rack_mgr_alert_policy"](device) is None
    assert "could not be read" in skipped(gate, device, payloads["MINOR_ONLY_PAYLOAD"])


def test_payload_severities_are_found_at_any_depth(gate, payloads):
    severities = gate["alert_severities"]
    assert severities(payloads["FLAT_ALERT_PAYLOAD"]) == {"minor", "major", "critical"}
    assert severities(payloads["WRAPPED_ALERT_PAYLOAD"]) == {"major", "critical"}
    assert severities(payloads["CLEARED_ALERT_PAYLOAD"]) == {"normal"}
    assert severities(payloads["MINOR_ONLY_PAYLOAD"]) == {"minor"}


@pytest.mark.parametrize("action", ["power_off", "graceful_shutdown", "", "not_an_action"])
@pytest.mark.parametrize("severity, blocked", [
    ("critical", ("FLAT_ALERT_PAYLOAD", "WRAPPED_ALERT_PAYLOAD")),
    ("major", ("FLAT_ALERT_PAYLOAD", "WRAPPED_ALERT_PAYLOAD")),
    ("minor", ("FLAT_ALERT_PAYLOAD", "MINOR_ONLY_PAYLOAD")),
])
def test_each_severity_is_gated_by_its_own_action(gate, payloads, severity, blocked, action):
    field = "rack_mgr_{}_alert_action".format(severity)
    for name in PAYLOAD_NAMES:
        reason = skipped(gate, Device({POLICY_ROW: {field: action}}), payloads[name])
        if name in blocked:
            assert reason and field in reason, "{} must skip on {}={!r}".format(name, field, action)
        else:
            assert reason is None, "{} carries no {} alert, got: {}".format(name, severity, reason)


def test_disabled_policy_lets_every_payload_through(gate, payloads):
    row = {"rack_mgr_leak_policy": "disabled", "rack_mgr_critical_alert_action": "power_off",
           "rack_mgr_major_alert_action": "power_off", "rack_mgr_minor_alert_action": "power_off"}
    for name in PAYLOAD_NAMES:
        assert skipped(gate, Device({POLICY_ROW: row}), payloads[name]) is None, name


def test_system_leak_actions_do_not_gate_rack_manager_alerts(gate, payloads):
    """system_critical_leak_action defaults to power_off and belongs to the leak sensors."""
    device = Device({POLICY_ROW: {"system_critical_leak_action": "power_off"}})
    assert skipped(gate, device, payloads["FLAT_ALERT_PAYLOAD"]) is None
