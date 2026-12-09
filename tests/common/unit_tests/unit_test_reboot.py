"""Reboot validation regressions; run with pytest --noconftest -c /dev/null."""

import importlib
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

reboot_module = importlib.import_module("tests.common.reboot")


@pytest.fixture
def reboot_env(monkeypatch):
    host = MagicMock()
    host.hostname = "dut"
    host.get_facts.return_value = {}
    host.facts = {"asic_type": "broadcom"}
    host.dut_basic_facts.return_value = {"ansible_facts": {"dut_basic_facts": {}}}
    host.stat.return_value = {"stat": {"exists": False}}
    host.get_now_time.return_value = datetime(2026, 12, 7, 16, 32, 49)
    host.get_up_time.return_value = datetime(2026, 12, 7, 16, 29, 19)
    host.get_uptime.return_value = timedelta(seconds=180)
    pool = MagicMock()
    pool.apply_async.return_value.get.return_value = None
    clock = SimpleNamespace(monotonic=MagicMock(side_effect=[1000, 1300]), sleep=MagicMock())
    monkeypatch.setattr(reboot_module, "ThreadPool", lambda: pool)
    monkeypatch.setattr(reboot_module, "time", clock)
    monkeypatch.setattr(reboot_module, "get_plt_reboot_ctrl", lambda *args: None)
    monkeypatch.setattr(reboot_module, "ignore_t2_syslog_msgs", lambda *args: None)
    monkeypatch.setattr(reboot_module, "wait_for_shutdown", MagicMock())
    monkeypatch.setattr(reboot_module, "wait_for_startup", MagicMock())
    monkeypatch.setattr(reboot_module, "wait_until", MagicMock(return_value=True))
    monkeypatch.setattr(reboot_module, "wait_critical_processes", MagicMock())
    monkeypatch.setattr(reboot_module, "DUT_ACTIVE", MagicMock())
    monkeypatch.setattr(reboot_module, "power_on_event", MagicMock())
    return SimpleNamespace(host=host, clock=clock)


@pytest.mark.parametrize("smartswitch", [False, True])
def test_reboot_accepts_backward_clock(reboot_env, smartswitch):
    """Accept a real reboot even when the DUT's wall clock goes backwards."""
    reboot_env.host.dut_basic_facts.return_value["ansible_facts"]["dut_basic_facts"] = {
        "is_smartswitch": smartswitch,
    }

    reboot_module.reboot(reboot_env.host, MagicMock())


def test_reboot_uses_elapsed_time_after_safe_waits(reboot_env):
    """Allow long readiness waits instead of assuming a static timeout budget."""
    reboot_env.clock.monotonic.side_effect = [1000, 6000]
    reboot_env.host.get_uptime.return_value = timedelta(seconds=4900)

    reboot_module.reboot(reboot_env.host, MagicMock(), safe_reboot=True, check_intf_up_ports=True)


@pytest.mark.parametrize("uptime", [360, 86400])
def test_reboot_rejects_old_uptime(reboot_env, uptime):
    """Reject an unchanged boot even if the DUT's wall clock moves forwards."""
    reboot_env.host.get_up_time.return_value = datetime(2026, 12, 7, 16, 40)
    reboot_env.host.get_uptime.return_value = timedelta(seconds=uptime)

    with pytest.raises(pytest.fail.Exception, match="did not reboot"):
        reboot_module.reboot(reboot_env.host, MagicMock())


def test_reboot_rejects_surviving_tmpfs_marker(reboot_env):
    """Keep the tmpfs guard even when reported uptime is short."""
    reboot_env.host.stat.return_value = {"stat": {"exists": True}}

    with pytest.raises(Exception, match="did not reboot"):
        reboot_module.reboot(reboot_env.host, MagicMock())


@pytest.mark.parametrize("history_changed", [False, True])
def test_modular_poweroff_keeps_history_check(reboot_env, history_changed):
    """Keep reboot-cause-history validation for modular chassis power cycles."""
    reboot_env.host.get_facts.return_value = {"modular_chassis": True}
    previous_history = [{"cause": "reboot"}]
    current_history = [{"cause": "Power Loss"}] if history_changed else previous_history
    reboot_env.host.show_and_parse.side_effect = [previous_history, current_history]

    if history_changed:
        reboot_module.reboot(reboot_env.host, MagicMock(), reboot_type="power off", reboot_helper=MagicMock())
    else:
        with pytest.raises(pytest.fail.Exception, match="No new input into history-queue"):
            reboot_module.reboot(reboot_env.host, MagicMock(), reboot_type="power off", reboot_helper=MagicMock())
