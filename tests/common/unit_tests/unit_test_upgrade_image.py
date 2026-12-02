"""Mock-based upgrade and clock synchronization tests without Ansible/SNMP dependencies.

Run with::

    python -m pytest --noconftest --confcutdir=tests/common/unit_tests \
        -o 'log_format=%(levelname)s %(message)s' tests/common/unit_tests/unit_test_upgrade_image.py -v
"""

import ast
import logging
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest


ROOT = Path(__file__).resolve().parents[3]


def load_definitions(path, namespace, names=None):
    """Load production definitions only, avoiding testbed-dependent imports."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = [
        node for node in tree.body
        if (
            isinstance(node, (ast.FunctionDef, ast.ClassDef))
            and (names is None or node.name in names)
        ) or (
            isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id.startswith("RC_") for target in node.targets)
        )
    ]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)


@pytest.fixture
def environment():
    localhost = Mock()
    hosts = Mock()
    hosts.hostnames = ["dut-pdu", "dut-no-pdu"]
    hosts.sonic_version = {name: {"build_version": "mock-image"} for name in hosts.hostnames}
    pdu = Mock()
    namespace = {
        "logger": logging.getLogger("upgrade_image_test"),
        "sys": sys,
        "os": os,
        "time": time,
        "ansible_path": str(ROOT / "ansible"),
        "init_localhost": Mock(return_value=localhost),
        "init_testbed_sonichosts": Mock(return_value=hosts),
        "get_pdu_managers": Mock(return_value={"dut-pdu": pdu, "dut-no-pdu": None}),
        "check_reachability": Mock(return_value=dict.fromkeys(hosts.hostnames, True)),
        "upgrade_image": Mock(return_value=True),
    }
    load_definitions(
        ROOT / "ansible" / "devutil" / "devices" / "ansible_hosts.py",
        namespace, {"HostsUnreachable", "RunAnsibleModuleFailed"}
    )
    load_definitions(ROOT / ".azure-pipelines" / "upgrade_image.py", namespace)
    sync_dut_time = namespace["sync_dut_time"]
    namespace["sync_dut_time"] = Mock()
    namespace["validate_args"] = Mock()
    args = SimpleNamespace(
        inventory=["inventory"], testbed_name="mock", tbfile="testbed.yaml", verbosity=0,
        always_power_cycle=True, power_cycle_unreachable=True,
        image_url="target-image", skip_prev_image=True, upgrade_type="sonic", onie_pause_time=30,
        dpu_image_url=None, enable_fips=False, docker_folder_size=""
    )
    localhost.conn_graph_facts.return_value = {"ansible_facts": {}}
    return SimpleNamespace(
        ns=namespace, localhost=localhost, hosts=hosts, pdu=pdu, args=args, sync_dut_time=sync_dut_time
    )


def test_sync_dut_time_uses_fresh_container_utc_for_each_host(environment, monkeypatch):
    """Wait for SSH and set every DUT clock with privilege escalation and fresh UTC time."""
    env = environment
    timestamps = [1796241600, 1796241605]
    monkeypatch.setitem(env.ns, "time", SimpleNamespace(
        strftime=time.strftime,
        gmtime=Mock(side_effect=[time.gmtime(value) for value in timestamps])
    ))
    events = Mock()
    events.attach_mock(env.hosts.wait_for_connection, "ready")
    events.attach_mock(env.hosts.command, "set_time")

    env.sync_dut_time(env.hosts)

    assert events.mock_calls == [
        call.ready(timeout=300),
        call.set_time('date -u -s "2026-12-02 20:00:00"',
                      target_hosts=["dut-pdu"], module_attrs={"become": True}),
        call.set_time('date -u -s "2026-12-02 20:00:05"',
                      target_hosts=["dut-no-pdu"], module_attrs={"become": True}),
    ]


@pytest.mark.parametrize("force_reboot", [False, True])
def test_sync_runs_after_upgrade_and_optional_reboot(environment, force_reboot):
    """Synchronize clocks only after the target upgrade and final reboot complete."""
    env = environment
    env.args.always_power_cycle = False
    env.args.enable_fips = force_reboot
    events = Mock()
    events.attach_mock(env.ns["upgrade_image"], "upgrade")
    events.attach_mock(env.localhost.pause, "pause")
    events.attach_mock(env.ns["sync_dut_time"], "sync")

    env.ns["main"](env.args)

    assert events.mock_calls[0][0] == "upgrade"
    assert events.mock_calls[-1] == call.sync(env.hosts)
    if force_reboot:
        assert events.mock_calls[-2] == call.pause(seconds=180, prompt="Pause after force reboot")


@pytest.mark.parametrize("error", ["HostsUnreachable", "RunAnsibleModuleFailed"])
@pytest.mark.parametrize("operation", ["wait_for_connection", "command"])
def test_sync_failure_aborts_upgrade(environment, error, operation, caplog):
    """Do not report upgrade success if SSH readiness or the date command fails."""
    env = environment
    env.args.always_power_cycle = False
    env.ns["sync_dut_time"] = env.sync_dut_time
    getattr(env.hosts, operation).side_effect = env.ns[error]("clock synchronization failed")

    with pytest.raises(SystemExit) as exc:
        env.ns["main"](env.args)

    assert exc.value.code == env.ns["RC_TIME_SYNC_FAILED"]
    assert "Failed to synchronize DUT clocks" in caplog.text


def test_failed_upgrade_does_not_sync_time(environment):
    """Leave clocks untouched when the image upgrade itself fails."""
    env = environment
    env.ns["upgrade_image"].return_value = False

    with pytest.raises(SystemExit) as exc:
        env.ns["main"](env.args)

    assert exc.value.code == env.ns["RC_UPGRADE_FAILED"]
    env.ns["sync_dut_time"].assert_not_called()


def assert_targeted_reboot(hosts):
    hosts.command.assert_called_once_with(
        "/sbin/reboot", target_hosts=["dut-no-pdu"], module_attrs={"become": True, "async": 300, "poll": 0}
    )


def test_always_mode_reboots_only_host_without_pdu(environment):
    """Keep PDU cycling and request a host-targeted asynchronous SSH reboot."""
    env = environment
    env.ns["main"](env.args)
    assert_targeted_reboot(env.hosts)
    env.pdu.turn_off_outlet.assert_called_once_with()
    env.pdu.turn_on_outlet.assert_called_once_with()
    assert [c.kwargs["seconds"] for c in env.localhost.pause.call_args_list] == [30, 180]
    env.ns["check_reachability"].assert_called_once_with(env.localhost, env.hosts)
    env.ns["upgrade_image"].assert_called_once()


@pytest.mark.parametrize("error", ["HostsUnreachable", "RunAnsibleModuleFailed"])
def test_always_failure_restores_pdu_before_aborting(environment, error, caplog):
    """Power on other DUTs before aborting when the SSH fallback fails."""
    env = environment
    events = Mock()
    events.attach_mock(env.pdu.turn_off_outlet, "off")
    events.attach_mock(env.hosts.command, "reboot")
    events.attach_mock(env.pdu.turn_on_outlet, "on")
    env.hosts.command.side_effect = env.ns[error]("SSH reboot failed")
    with pytest.raises(SystemExit) as exc:
        env.ns["main"](env.args)
    assert exc.value.code == env.ns["RC_SHUTDOWN_FAILED"]
    assert [c[0] for c in events.mock_calls] == ["off", "reboot", "on"]
    assert_targeted_reboot(env.hosts)
    env.ns["upgrade_image"].assert_not_called()
    assert "SSH reboot failed" in caplog.text
    if error == "HostsUnreachable":
        assert "SSH-unreachable; manual recovery required" in caplog.text


@pytest.mark.parametrize("with_pdu", [False, True])
def test_unreachable_fallback_success_waits_before_final_check(environment, with_pdu):
    """Reboot ICMP-unreachable hosts with working SSH, leaving healthy hosts alone."""
    env = environment
    env.args.always_power_cycle = False
    env.ns["check_reachability"].side_effect = [
        {"dut-pdu": not with_pdu, "dut-no-pdu": False},
        dict.fromkeys(env.hosts.hostnames, True),
    ]
    events = Mock()
    events.attach_mock(env.localhost.pause, "pause")
    events.attach_mock(env.ns["check_reachability"], "check")
    env.ns["main"](env.args)
    assert_targeted_reboot(env.hosts)
    assert [c.kwargs["seconds"] for c in env.localhost.pause.call_args_list] == (
        [30, 180] if with_pdu else [180]
    )
    assert events.mock_calls[-2] == call.pause(
        seconds=180, prompt="Add some sleep to allow power cycled DUTs to come back"
    )
    assert events.mock_calls[-1] == call.check(env.localhost, env.hosts)
    assert env.pdu.turn_off_outlet.call_count == int(with_pdu)
    assert env.pdu.turn_on_outlet.call_count == int(with_pdu)
    env.ns["upgrade_image"].assert_called_once()


@pytest.mark.parametrize("error", ["HostsUnreachable", "RunAnsibleModuleFailed"])
@pytest.mark.parametrize("with_pdu", [False, True])
def test_unreachable_failure_keeps_final_reachability_gate(environment, error, with_pdu, caplog):
    """Log SSH failure and rely on the existing final gate after restoring PDU power."""
    env = environment
    env.args.always_power_cycle = False
    env.hosts.command.side_effect = env.ns[error]("cannot SSH reboot")
    env.ns["check_reachability"].side_effect = [
        {"dut-pdu": not with_pdu, "dut-no-pdu": False},
        {"dut-pdu": True, "dut-no-pdu": False},
    ]
    with pytest.raises(SystemExit) as exc:
        env.ns["main"](env.args)
    assert exc.value.code == env.ns["RC_HOSTS_UNREACHABLE"]
    assert_targeted_reboot(env.hosts)
    assert env.ns["check_reachability"].call_count == 2
    assert env.pdu.turn_on_outlet.call_count == int(with_pdu)
    assert [c.kwargs["seconds"] for c in env.localhost.pause.call_args_list] == (
        [30, 180] if with_pdu else []
    )
    env.ns["upgrade_image"].assert_not_called()
    assert "cannot SSH reboot" in caplog.text


@pytest.mark.parametrize("always", [False, True])
def test_successful_reboot_does_not_bypass_final_gate(environment, always):
    """Do not upgrade if a reboot was dispatched but the host remains unreachable."""
    env = environment
    env.args.always_power_cycle = always
    env.ns["check_reachability"].return_value = {"dut-pdu": True, "dut-no-pdu": False}
    with pytest.raises(SystemExit) as exc:
        env.ns["main"](env.args)
    assert exc.value.code == env.ns["RC_HOSTS_UNREACHABLE"]
    assert_targeted_reboot(env.hosts)
    env.ns["upgrade_image"].assert_not_called()


def test_unreachable_mode_only_cycles_pdu_for_unreachable_host(environment):
    """Preserve PDU-only recovery without rebooting the healthy host lacking a PDU."""
    env = environment
    env.args.always_power_cycle = False
    env.ns["check_reachability"].side_effect = [
        {"dut-pdu": False, "dut-no-pdu": True},
        dict.fromkeys(env.hosts.hostnames, True),
    ]
    env.ns["main"](env.args)
    env.hosts.command.assert_not_called()
    env.pdu.turn_off_outlet.assert_called_once_with()
    env.pdu.turn_on_outlet.assert_called_once_with()
    assert [c.kwargs["seconds"] for c in env.localhost.pause.call_args_list] == [30, 180]
    env.ns["upgrade_image"].assert_called_once()


def test_unreachable_mode_failed_fallback_allows_later_recovery(environment):
    """A failed fallback does not replace the unreachable-only mode's final reachability decision."""
    env = environment
    env.args.always_power_cycle = False
    env.hosts.command.side_effect = env.ns["HostsUnreachable"]("SSH temporarily unavailable")
    env.ns["check_reachability"].side_effect = [
        {"dut-pdu": True, "dut-no-pdu": False},
        dict.fromkeys(env.hosts.hostnames, True),
    ]
    env.ns["main"](env.args)
    env.localhost.pause.assert_not_called()
    env.ns["upgrade_image"].assert_called_once()


@pytest.mark.parametrize("power_cycle_unreachable", [False, True])
def test_healthy_hosts_are_not_rebooted(environment, power_cycle_unreachable):
    """Neither disabled recovery nor unreachable-only recovery should reboot healthy hosts."""
    env = environment
    env.args.always_power_cycle = False
    env.args.power_cycle_unreachable = power_cycle_unreachable
    env.ns["main"](env.args)
    env.hosts.command.assert_not_called()
    env.pdu.turn_off_outlet.assert_not_called()
    env.pdu.turn_on_outlet.assert_not_called()
    env.localhost.pause.assert_not_called()
    assert env.ns["get_pdu_managers"].call_count == int(power_cycle_unreachable)


@pytest.mark.parametrize("graph", [{}, {"device_pdu_links": {}, "device_pdu_info": {}}])
def test_missing_graph_entries_reach_fallback(environment, graph):
    """Missing global or per-host PDU entries yield None via the real factory."""
    env = environment
    namespace = {"logger": env.ns["logger"], "PduManager": Mock(return_value=SimpleNamespace(PSUs={}))}
    load_definitions(
        ROOT / "tests" / "common" / "plugins" / "pdu_controller" / "pdu_manager.py",
        namespace, {"_build_pdu_manager", "pdu_manager_factory"}
    )
    load_definitions(ROOT / ".azure-pipelines" / "common.py", namespace, {"get_pdu_managers"})
    env.ns["get_pdu_managers"] = namespace["get_pdu_managers"]
    env.localhost.conn_graph_facts.return_value = {"ansible_facts": graph}
    env.ns["main"](env.args)
    assert env.hosts.command.call_args_list == [
        call("/sbin/reboot", target_hosts=[name], module_attrs={"become": True, "async": 300, "poll": 0})
        for name in env.hosts.hostnames
    ]
    env.hosts.get_host_visible_vars.assert_not_called()


def test_configured_pdu_lookup_is_unchanged(environment):
    """Pass configured PDU links, metadata, and inventory variables to the factory."""
    env = environment
    namespace = {"pdu_manager_factory": Mock(return_value=env.pdu)}
    load_definitions(ROOT / ".azure-pipelines" / "common.py", namespace, {"get_pdu_managers"})
    links = {"PSU1": {"A": {"peerdevice": "pdu1", "peerport": "1"}}}
    info = {"pdu1": {"ManagementIp": "192.0.2.1", "Protocol": "snmp"}}
    result = namespace["get_pdu_managers"](env.hosts, {
        "device_pdu_links": {"dut-pdu": links}, "device_pdu_info": {"dut-pdu": info}
    })
    assert result == dict.fromkeys(env.hosts.hostnames, env.pdu)
    env.hosts.get_host_visible_vars.assert_called_once_with("pdu1")
    assert namespace["pdu_manager_factory"].call_args_list == [
        call("dut-pdu", links, info, {"pdu1": env.hosts.get_host_visible_vars.return_value}),
        call("dut-no-pdu", {}, {}, {}),
    ]


@pytest.mark.parametrize("rel_path", [
    ".azure-pipelines/bgp_startup.py",
    ".azure-pipelines/collect_dump.py",
    ".azure-pipelines/common.py",
    ".azure-pipelines/get_dut_version.py",
    ".azure-pipelines/sonic_l1_cli.py",
    ".azure-pipelines/testbed_health_check.py",
    ".azure-pipelines/upgrade_image.py",
    ".azure-pipelines/recover_testbed/common.py",
    ".azure-pipelines/recover_testbed/dut_connection.py",
    ".azure-pipelines/recover_testbed/recover_testbed.py",
])
def test_pipeline_scripts_prepend_repo_paths_before_site_packages(rel_path, tmp_path, monkeypatch):
    """Prepend repo root and ansible paths before site-packages so top-level tests/ is not shadowed."""
    import importlib.util

    script = ROOT / rel_path
    tree = ast.parse(script.read_text(encoding="utf-8"))

    # Locate the sys.path bootstrap statements and ensure they precede any repo-local imports.
    first_local_import_line = None
    bootstrap_nodes = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module and (
            node.module.startswith("tests.") or node.module.startswith("devutil.")
        ):
            if first_local_import_line is None:
                first_local_import_line = node.lineno
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in {"_self_dir", "base_path", "ansible_path"}
            for t in node.targets
        ):
            bootstrap_nodes.append(node)
        elif isinstance(node, ast.If) and "sys.path" in ast.unparse(node):
            bootstrap_nodes.append(node)

    assert bootstrap_nodes, f"{rel_path} should configure sys.path"
    if first_local_import_line is not None:
        assert max(n.lineno for n in bootstrap_nodes) < first_local_import_line

    # Simulate a third-party package (e.g. textfsm 2.1.1) shipping site-packages/tests/.
    fake_site_packages = tmp_path / "site-packages"
    (fake_site_packages / "tests").mkdir(parents=True)
    (fake_site_packages / "tests" / "__init__.py").write_text("", encoding="utf-8")

    fake_sys_path = [str(script.parent), str(fake_site_packages)]
    monkeypatch.setattr(sys, "path", fake_sys_path)
    monkeypatch.delitem(sys.modules, "tests", raising=False)

    ns = {"__file__": str(script), "os": os, "sys": sys}
    exec(compile(ast.Module(body=bootstrap_nodes, type_ignores=[]), str(script), "exec"), ns)

    expected_root = os.path.realpath(str(ROOT))
    expected_ansible = os.path.realpath(str(ROOT / "ansible"))
    assert fake_sys_path.index(expected_root) < fake_sys_path.index(str(fake_site_packages))
    assert fake_sys_path.index(expected_ansible) < fake_sys_path.index(str(fake_site_packages))

    spec = importlib.util.find_spec("tests")
    assert spec is not None and spec.origin is not None
    assert os.path.realpath(spec.origin) == os.path.realpath(str(ROOT / "tests" / "__init__.py"))
