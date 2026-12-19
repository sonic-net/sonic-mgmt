"""Unit tests for OOM reboot timeout and teardown recovery in test_memory_exhaustion."""

from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tests.platform_tests import test_memory_exhaustion as mod


pytestmark = [
    pytest.mark.topology("any"),
]


def test_wait_until_reboot_asserts_on_timeout(monkeypatch):
    monkeypatch.setattr(mod, "wait_until", lambda *args, **kwargs: False)
    duthost = SimpleNamespace(hostname="dut-1")
    test_obj = mod.TestMemoryExhaustion()

    with pytest.raises(pytest.fail.Exception, match="dut-1 did not reboot after memory exhaustion within 1200s"):
        test_obj.wait_until_reboot(duthost, datetime(2026, 12, 12, 21, 52, 57))


def test_wait_until_reboot_handles_connection_errors_until_rebooted(monkeypatch):
    before = datetime(2026, 12, 12, 21, 52, 57)
    after = before + timedelta(minutes=14)
    responses = iter([
        mod.PytestAnsibleConnectionFailure("Host unreachable in the inventory"),
        mod.AnsibleConnectionFailure("ssh timeout"),
        mod.RunAnsibleModuleFail("command failed"),
        before - timedelta(hours=1),
        after,
    ])

    def fake_get_up_time():
        item = next(responses)
        if isinstance(item, Exception):
            raise item
        return item

    captured = {}

    def fake_wait_until(timeout, interval, delay, condition, *args):
        captured["timeout"] = timeout
        while True:
            if condition(*args):
                return True

    monkeypatch.setattr(mod, "wait_until", fake_wait_until)
    duthost = SimpleNamespace(hostname="dut-1", get_up_time=fake_get_up_time)
    test_obj = mod.TestMemoryExhaustion()

    test_obj.wait_until_reboot(duthost, before)
    assert captured["timeout"] == mod.OOM_REBOOT_TIMEOUT


def test_teardown_recovers_via_pdu_when_dut_unreachable(monkeypatch):
    duthost = MagicMock()
    duthost.hostname = "dut-1"
    duthost.get_facts.return_value = {"modular_chassis": False}
    duthost.is_supervisor_node.return_value = False
    duthosts = {"dut-1": duthost}
    localhost = object()
    pdu_controller = MagicMock(dut_hostname="dut-1")

    monkeypatch.setattr(
        mod,
        "get_critical_processes_status",
        MagicMock(side_effect=mod.PytestAnsibleConnectionFailure("Host unreachable")),
    )
    wait_startup_mock = MagicMock()
    wait_procs_mock = MagicMock()
    monkeypatch.setattr(mod, "wait_for_startup", wait_startup_mock)
    monkeypatch.setattr(mod, "wait_critical_processes", wait_procs_mock)
    monkeypatch.setattr(mod, "is_vs_device", lambda _: False)

    test_obj = mod.TestMemoryExhaustion()
    pdu_reboot_mock = MagicMock()
    monkeypatch.setattr(test_obj, "pdu_reboot", pdu_reboot_mock)

    gen = mod.TestMemoryExhaustion.tearDown.__wrapped__(
        test_obj, duthosts, "dut-1", localhost, pdu_controller
    )
    next(gen)
    with pytest.raises(StopIteration):
        next(gen)

    pdu_reboot_mock.assert_called_once_with(pdu_controller)
    wait_startup_mock.assert_called_once_with(duthost, localhost, delay=10, timeout=600)
    wait_procs_mock.assert_called_once_with(duthost)


def test_teardown_returns_cleanly_without_pdu_when_dut_unreachable(monkeypatch):
    duthost = MagicMock()
    duthost.hostname = "dut-1"
    duthosts = {"dut-1": duthost}
    localhost = object()

    monkeypatch.setattr(
        mod,
        "get_critical_processes_status",
        MagicMock(side_effect=mod.PytestAnsibleConnectionFailure("Host unreachable")),
    )
    wait_procs_mock = MagicMock()
    monkeypatch.setattr(mod, "wait_critical_processes", wait_procs_mock)

    test_obj = mod.TestMemoryExhaustion()
    gen = mod.TestMemoryExhaustion.tearDown.__wrapped__(
        test_obj, duthosts, "dut-1", localhost, None
    )
    next(gen)
    with pytest.raises(StopIteration):
        next(gen)

    wait_procs_mock.assert_not_called()
