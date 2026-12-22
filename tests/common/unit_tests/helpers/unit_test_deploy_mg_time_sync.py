"""Check deploy-mg time synchronization ordering and failure handling offline."""

from pathlib import Path
import shlex

import yaml


PLAYBOOK = (
    Path(__file__).resolve().parents[4] / "ansible" / "config_sonic_basedon_testbed.yml"
)


def _find_task(tasks, name):
    for task in tasks:
        if task.get("name") == name:
            return task
        for section in ("block", "rescue", "always"):
            found = _find_task(task.get(section, []), name)
            if found:
                return found
    return None


def _sync_block(daemon):
    tasks = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))[0]["tasks"]
    return _find_task(tasks, "Sync DUT system time with NTP server with " + daemon)


def test_ntpd_failure_is_fatal_and_service_is_restored():
    """Do not hide failed/timed-out sync or leave the NTP daemon stopped."""
    task = _sync_block("ntpd")
    sync = _find_task(task["block"], "Sync DUT system time with NTP server")
    assert sync["command"] == "ntpd -gq"
    assert not sync.get("ignore_errors", False)
    assert sync["async"] > 0
    assert sync["poll"] > 0
    assert not task.get("ignore_errors", False)
    assert not task.get("rescue")

    restart = _find_task(task.get("always", []), "Start ntp.service on DUT")
    assert restart is not None
    assert restart["service"] == "name=ntp state=restarted enabled=true"


def test_chrony_steps_new_measurement_before_waiting_for_sync():
    """Permit a large offset to step on a fresh NTP sample, then verify sync."""
    task = _sync_block("chrony")
    commands = [
        shlex.split(item["command"]) for item in task["block"] if "command" in item
    ]
    step = next(command for command in commands if command[:2] == ["chronyc", "makestep"])
    burst = next(command for command in commands if command[:2] == ["chronyc", "burst"])
    wait = next(command for command in commands if command[:2] == ["chronyc", "waitsync"])

    assert len(step) == 4, "Arm stepping for a future sample, not just a pending correction"
    assert 0 < float(step[2]) <= float(wait[3])
    assert int(step[3]) == 1, "Do not permanently change automatic stepping policy"
    assert commands.index(step) < commands.index(burst) < commands.index(wait)
    assert 0 < int(wait[2]) and 0 < float(wait[5]), "Synchronization must be bounded"
    assert 0 < float(wait[3]) <= 0.5


def test_chrony_sync_failure_is_fatal():
    """Successful command submission must not mask failed synchronization."""
    task = _sync_block("chrony")
    wait = next(
        item for item in task["block"]
        if item.get("command", "").startswith("chronyc waitsync ")
    )
    assert not wait.get("ignore_errors", False)
    assert wait.get("failed_when") is not False
    assert not task.get("ignore_errors", False)
    assert not task.get("rescue")
