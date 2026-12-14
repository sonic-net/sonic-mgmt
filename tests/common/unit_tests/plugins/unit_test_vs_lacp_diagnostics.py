import ast
import copy
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


_SANITY = Path(__file__).resolve().parents[2] / "plugins" / "sanity_check"
_TBINFO = {"topo": {"name": "t1-8-lag"}}
_BGP_FAILED = [{"failed": True, "check_item": "bgp"}]


class _AnsibleError(Exception):
    pass


class _EosHost:
    def __init__(self, hostname, stdout):
        self.hostname = hostname
        self.eos_command = Mock(return_value={"stdout": stdout})


def _load_probe():
    path = _SANITY / "lacp_diagnostics.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    # Keep the actual helper; only replace imports requiring the testbed environment.
    tree.body = [
        node for node in tree.body
        if not (isinstance(node, ast.ImportFrom) and node.module.startswith(("ansible.", "tests.common.")))
    ]
    scope = {
        "__name__": "lacp_diagnostics",
        "AnsibleError": _AnsibleError,
        "UnsupportedAnsibleModule": type("UnsupportedAnsibleModule", (Exception,), {}),
        "EosHost": _EosHost,
    }
    exec(compile(tree, str(path), "exec"), scope)
    scope["logger"] = Mock()
    return scope["start_vs_lacp_diagnostics"], scope["logger"]


def _assert(condition, message):
    assert condition, message


@pytest.fixture
def runner():
    facts = {
        "minigraph_portchannels": {
            "PortChannel201": {"namespace": "asic1", "members": ["Ethernet12"]},
            "PortChannel204": {"namespace": "asic3", "members": ["Ethernet28", "Ethernet32"]},
        },
        "minigraph_neighbors": {
            "Ethernet12": {"name": "peer-a", "port": "Ethernet1"},
            "Ethernet28": {"name": "peer-b", "port": "Ethernet2"},
            "Ethernet32": {"name": "peer-b", "port": "Ethernet3"},
        },
    }
    dut = Mock(hostname="vs", facts={"asic_type": "vs"})
    dut.num_asics.return_value = 4
    dut.get_extended_minigraph_facts.return_value = facts
    dut.asic_instance_from_namespace.side_effect = lambda name: Mock(
        get_docker_name=Mock(return_value=f"teamd{name[-1]}")
    )
    dut.shell_cmds.return_value = {"results": [
        {"rc": 0, "stdout": json.dumps({"ports": {"Ethernet12": {"link": {"up": True}}}})},
        {"rc": 0, "stdout": json.dumps({"ports": {"Ethernet28": {"runner": {"state": "current"}}}})},
    ]}
    a = _EosHost("a", [{"portChannels": {}}])
    b = _EosHost("b", [{"portChannels": {"Port-Channel9": {"ports": {}}}}, {"portChannels": {}}])
    neighbors = {"peer-a": {"host": a}, "peer-b": {"host": b}}
    values = {"--vs_lacp_diagnostics": True}
    request = SimpleNamespace(
        fixturenames=[],
        node=SimpleNamespace(iter_markers=lambda: []),
        config=SimpleNamespace(
            getoption=lambda key, default=False: values.get(key, default),
            option=SimpleNamespace(skip_pre_sanity=False, enable_pre_sanity=True, allow_recover=True,
                                   recover_method="adaptive", post_check=False, skip_post_check=False,
                                   enable_macsec=False),
            cache=Mock(),
        ),
        getfixturevalue=Mock(side_effect=lambda name: neighbors if name == "nbrhosts" else None),
    )
    start, probe_logger = _load_probe()
    scope = {
        "logger": Mock(),
        "copy": copy,
        "json": json,
        "SUPPORTED_CHECKS": ["check_bgp", "check_neighbor_macsec_empty"],
        "STAGE_PRE_TEST": "pre",
        "STAGE_POST_TEST": "post",
        "DUT_CHECK_NAMESPACE": "dut",
        "start_vs_lacp_diagnostics": start,
        "filter_check_items": lambda tb, hosts, checks: checks,
        "fallback_serializer": str,
        "print_logs": Mock(),
        "add_custom_msg": Mock(),
        "pt_assert": _assert,
        "do_checks": Mock(return_value=_BGP_FAILED),
        "recover_on_sanity_check_failure": Mock(),
    }
    path = _SANITY / "__init__.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fixture = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "sanity_check_full")
    fixture.decorator_list = []
    exec(compile(ast.Module(body=[fixture], type_ignores=[]), str(path), "exec"), scope)
    return SimpleNamespace(
        start=start, request=request, values=values, dut=dut, a=a, b=b, scope=scope,
        sanity=lambda: scope["sanity_check_full"](None, False, None, [dut], request, None, _TBINFO),
        log_text=lambda: "\n".join(call.args[0] % call.args[1:] for call in probe_logger.mock_calls),
    )


def test_records_endpoints_only_before_tests_and_first_bgp_recovery(runner):
    """Keep the original pre/post recovery order and snapshot only the first BGP failure."""
    events = Mock()
    events.attach_mock(runner.dut.shell_cmds, "dut")
    events.attach_mock(runner.scope["recover_on_sanity_check_failure"], "recover")
    events.attach_mock(runner.scope["do_checks"], "check")
    fixture = runner.sanity()

    next(fixture)
    with pytest.raises(StopIteration):
        next(fixture)

    assert [call[0] for call in events.mock_calls] == ["dut", "check", "dut", "recover", "check", "recover"]
    runner.dut.shell_cmds.assert_called_with(
        cmds=["docker exec teamd1 teamdctl PortChannel201 state dump",
              "docker exec teamd3 teamdctl PortChannel204 state dump"],
        timeout=5, continue_on_fail=True, module_ignore_errors=True, verbose=False,
    )
    assert runner.a.eos_command.call_count == runner.b.eos_command.call_count == 2
    runner.b.eos_command.assert_called_with(
        commands=["show lacp interface Ethernet2 | json", "show lacp interface Ethernet3 | json"],
        module_ignore_errors=True, verbose=False,
    )
    logs = runner.log_text()
    assert "phase=before_test endpoint=asic1/PortChannel201 state=" in logs
    assert "phase=bgp_failed_pre endpoint=asic3/PortChannel204/Ethernet32->peer-b/Ethernet3" in logs
    assert "phase=bgp_failed_post" not in logs


@pytest.mark.parametrize("enabled, topo", [(False, "t1-8-lag"), (True, "t1-lag")])
def test_no_endpoint_queries_without_opt_in_or_on_another_topology(runner, enabled, topo):
    """Do not resolve peers or run commands on default or non-target runs."""
    runner.values["--vs_lacp_diagnostics"] = enabled
    assert runner.start(runner.request, [runner.dut], {"topo": {"name": topo}}) is None
    runner.dut.get_extended_minigraph_facts.assert_not_called()
    runner.request.getfixturevalue.assert_not_called()


def test_failed_probes_preserve_the_original_sanity_error(runner):
    """Record failed transport and commands without masking the original failure."""
    runner.request.config.option.allow_recover = False
    runner.request.config.option.enable_pre_sanity = False
    runner.dut.shell_cmds.return_value["results"][0] = {"rc": 124}
    runner.a.eos_command.side_effect = _AnsibleError("unavailable")
    fixture = runner.sanity()

    next(fixture)
    with pytest.raises(AssertionError, match="Post-test sanity check failed"):
        next(fixture)

    logs = runner.log_text()
    assert "phase=bgp_failed_post endpoint=asic1/PortChannel201 teamdctl rc=124" in logs
    assert "phase=bgp_failed_post peer=peer-a probe failed" in logs
    assert "phase=bgp_failed_post endpoint=asic3/PortChannel204/Ethernet32->peer-b/Ethernet3" in logs
    runner.scope["recover_on_sanity_check_failure"].assert_not_called()


def test_unrelated_sanity_failure_does_not_take_a_failure_snapshot(runner):
    """Keep normal recovery on other checks without issuing extra LACP commands."""
    runner.scope["do_checks"].return_value = [{"failed": True, "check_item": "processes"}]
    fixture = runner.sanity()
    next(fixture)
    with pytest.raises(StopIteration):
        next(fixture)
    runner.dut.shell_cmds.assert_called_once()
    assert runner.scope["recover_on_sanity_check_failure"].call_count == 2
