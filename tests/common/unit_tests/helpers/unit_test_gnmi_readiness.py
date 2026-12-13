"""Offline regressions for the gNMI readiness poll (sonic-mgmt#26737), not DUT tests.

Run with python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
    tests/common/unit_tests/helpers/unit_test_gnmi_readiness.py -v
"""

import ast
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


COMMON_DIR = Path(__file__).resolve().parents[2]
GNMI_UTILS = COMMON_DIR / "helpers" / "gnmi_utils.py"
DIAL_ERROR = "Dialer(10.0.0.1:50052, 30s): context deadline exceeded"


def _load(path, names, namespace):
    tree = ast.parse(path.read_text())
    nodes = [node for node in tree.body
             if (isinstance(node, ast.FunctionDef) and node.name in names)
             or (isinstance(node, ast.Assign) and any(getattr(t, "id", None) in names for t in node.targets))]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)


@pytest.fixture
def gnmi():
    # Run the real wait_until and gnmi_utils helpers with a clock that charges
    # each gnmi_cli probe its latency: a failed dial blocks for the full 30s.
    clock = SimpleNamespace(now=0.0)

    def advance(seconds):
        clock.now += seconds

    state = SimpleNamespace(clock=clock, ready_at=None, stage_rc=0, commands=[], probe_times=[])
    env = SimpleNamespace(gnmi_container="gnmi", gnmi_port=50052)
    namespace = {
        "logger": Mock(), "pytest": pytest, "sys": sys, "traceback": traceback,
        "time": SimpleNamespace(time=lambda: clock.now, sleep=advance),
        "GNMIEnvironment": Mock(return_value=env),
        "dump_gnmi_log": Mock(), "dump_system_status": Mock(), "verify_tcp_port": Mock(),
    }
    _load(COMMON_DIR / "utilities.py", ["wait_until"], namespace)
    _load(GNMI_UTILS, ["GNMI_DIAL_TIMEOUT_SECONDS", "GNMI_READINESS_POLL_INTERVAL", "GNMI_READINESS_POLL_TIMEOUT",
                       "GNMI_CLI_HOST_PATH", "gnmi_capabilities", "wait_for_gnmi_ready"], namespace)

    def shell(command, **kwargs):
        state.commands.append(command)
        if "docker cp" in command:
            return {"rc": state.stage_rc, "stdout": "", "stderr": "no such container" if state.stage_rc else ""}
        if "-capabilities" not in command:
            return {"rc": 0, "stdout": "", "stderr": ""}
        state.probe_times.append(clock.now)
        if state.ready_at is not None and clock.now >= state.ready_at:
            advance(1)
            return {"stdout": "gNMI version: 0.7.0", "stderr": ""}
        advance(namespace["GNMI_DIAL_TIMEOUT_SECONDS"])
        return {"stdout": "", "stderr": DIAL_ERROR}

    state.dut = Mock()
    state.dut.shell.side_effect = shell
    state.dut.get_mgmt_ip.return_value = {"mgmt_ip": "10.0.0.1", "version": "v4"}
    state.ns = namespace
    return state


def test_second_probe_succeeds_after_first_probe_dial_timeout(gnmi):
    gnmi.ready_at = 1

    assert gnmi.ns["wait_for_gnmi_ready"](gnmi.dut)
    assert gnmi.probe_times == [0, 35]
    gnmi.ns["dump_gnmi_log"].assert_not_called()
    gnmi.ns["dump_system_status"].assert_not_called()
    gnmi.ns["verify_tcp_port"].assert_not_called()


def test_budget_shorter_than_dial_timeout_plus_interval_never_retries(gnmi):
    gnmi.ready_at = 1

    assert not gnmi.ns["wait_for_gnmi_ready"](gnmi.dut, timeout=30)
    assert gnmi.probe_times == [0]


def test_never_ready_dumps_logs_once_and_reports_last_error(gnmi):
    assert not gnmi.ns["wait_for_gnmi_ready"](gnmi.dut)
    assert gnmi.probe_times == [0, 35]
    gnmi.ns["dump_gnmi_log"].assert_called_once_with(gnmi.dut)
    gnmi.ns["dump_system_status"].assert_called_once_with(gnmi.dut)
    gnmi.ns["verify_tcp_port"].assert_not_called()
    assert DIAL_ERROR in gnmi.ns["logger"].warning.call_args.args


def test_non_default_vrf_stages_fresh_binary_and_probes_from_host_in_vrf(gnmi):
    gnmi.ready_at = 0

    assert gnmi.ns["wait_for_gnmi_ready"](gnmi.dut, vrf_name="mgmt")
    stage, probe = gnmi.commands
    assert stage == ("sudo docker cp gnmi:/usr/sbin/gnmi_cli /usr/local/bin/gnmi_cli"
                     " && sudo chmod 755 /usr/local/bin/gnmi_cli")
    assert probe.startswith("sudo ip vrf exec mgmt /usr/local/bin/gnmi_cli ")
    assert "-a 10.0.0.1:50052 " in probe


def test_non_default_vrf_staging_failure_is_reported_without_probing(gnmi):
    gnmi.stage_rc = 1

    ret, error = gnmi.ns["gnmi_capabilities"](gnmi.dut, None, "mgmt", dump_on_failure=False)
    assert ret == -1
    assert error == "failed to stage gnmi_cli on the DUT host: no such container"
    assert gnmi.probe_times == []


def test_default_vrf_probes_from_gnmi_container(gnmi):
    gnmi.ready_at = 0

    assert gnmi.ns["wait_for_gnmi_ready"](gnmi.dut, vrf_name="default")
    assert gnmi.commands == [
        "docker exec gnmi gnmi_cli -client_types=gnmi -a 10.0.0.1:50052 "
        "-client_crt /etc/sonic/telemetry/gnmiclient.crt -client_key /etc/sonic/telemetry/gnmiclient.key "
        "-ca_crt /etc/sonic/telemetry/gnmiCA.pem -logtostderr -capabilities"
    ]


def test_gnmi_capabilities_still_dumps_on_failure_by_default(gnmi):
    localhost = Mock()

    assert gnmi.ns["gnmi_capabilities"](gnmi.dut, localhost) == (-1, DIAL_ERROR)
    gnmi.ns["dump_gnmi_log"].assert_called_once_with(gnmi.dut)
    gnmi.ns["dump_system_status"].assert_called_once_with(gnmi.dut)
    gnmi.ns["verify_tcp_port"].assert_called_once_with(localhost, "10.0.0.1", 50052)
