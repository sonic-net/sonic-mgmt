"""Exercise configlet minigraph readiness without testbed dependencies."""

import ast
from pathlib import Path
from unittest.mock import Mock, call

import pytest


MODULE_PATH = Path(__file__).resolve().parents[2] / "configlet" / "util" / "base_test.py"


@pytest.fixture
def minigraph_namespace():
    tree = ast.parse(MODULE_PATH.read_text())
    names = {"_critical_services_started_without_dhcp", "load_minigraph"}
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    namespace = {
        "log_info": Mock(),
        "log_debug": Mock(),
        "config_reload": Mock(),
        "RELOAD_WAIT_TIME": 60,
        "chk_for_pfc_wd": Mock(return_value=True),
        "wait_until": Mock(side_effect=lambda timeout, interval, delay, condition, *args: condition(*args)),
    }
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    return namespace


def make_duthost(is_smartswitch, status):
    duthost = Mock()
    duthost.dut_basic_facts.return_value = {
        "ansible_facts": {"dut_basic_facts": {"is_smartswitch": is_smartswitch}}
    }
    duthost.critical_services_status.return_value = status
    duthost.critical_services_fully_started.return_value = all(status.values())
    return duthost


@pytest.mark.parametrize("status", [
    {"swss": True, "dhcp_relay": False, "dhcp_server": False},
    {"swss": True, "dhcp_relay": True, "dhcp_server": False},
    {"swss": True},
])
def test_smartswitch_ignores_only_dhcp_services(minigraph_namespace, status):
    """SmartSwitch readiness ignores missing or stopped DHCP services after reload."""
    duthost = make_duthost(True, status)
    original_status = status.copy()

    minigraph_namespace["load_minigraph"](duthost)

    minigraph_namespace["config_reload"].assert_called_once_with(
        duthost, config_source="minigraph", wait=60, start_bgp=True)
    assert status == original_status
    duthost.critical_services_fully_started.assert_not_called()
    assert minigraph_namespace["wait_until"].call_args_list == [
        call(300, 20, 0, minigraph_namespace["_critical_services_started_without_dhcp"], duthost),
        call(300, 20, 0, minigraph_namespace["chk_for_pfc_wd"], duthost),
    ]


def test_smartswitch_detected_before_minigraph_reload(minigraph_namespace):
    """Use platform facts captured before minigraph changes the configuration."""
    duthost = make_duthost(True, {"swss": True, "dhcp_relay": False})
    minigraph_namespace["config_reload"].side_effect = lambda *args, **kwargs: setattr(
        duthost.dut_basic_facts, "return_value", {"ansible_facts": {"dut_basic_facts": {"is_smartswitch": False}}})

    minigraph_namespace["load_minigraph"](duthost)

    duthost.critical_services_fully_started.assert_not_called()
    duthost.critical_services_status.assert_called_once_with()


@pytest.mark.parametrize("service", ["swss", "database", "pmon"])
def test_smartswitch_still_requires_other_critical_services(minigraph_namespace, service):
    """An unrelated stopped critical service must still fail readiness."""
    duthost = make_duthost(True, {service: False, "dhcp_relay": False, "dhcp_server": False})

    with pytest.raises(AssertionError, match="All critical services should fully started"):
        minigraph_namespace["load_minigraph"](duthost)
    minigraph_namespace["chk_for_pfc_wd"].assert_not_called()


def test_non_smartswitch_still_requires_dhcp(minigraph_namespace):
    """Ordinary T1 devices retain the original critical-service check."""
    duthost = make_duthost(False, {"swss": True, "dhcp_relay": False, "dhcp_server": True})

    with pytest.raises(AssertionError, match="All critical services should fully started"):
        minigraph_namespace["load_minigraph"](duthost)
    duthost.critical_services_fully_started.assert_called_once_with()
    duthost.critical_services_status.assert_not_called()


def test_standalone_host_without_basic_facts_uses_original_check(minigraph_namespace):
    """The standalone configlet host remains compatible without DUT basic facts."""
    duthost = Mock(spec=["critical_services_fully_started"])
    duthost.critical_services_fully_started.return_value = True

    minigraph_namespace["load_minigraph"](duthost)

    duthost.critical_services_fully_started.assert_called_once_with()


def test_pfc_watchdog_check_is_still_required(minigraph_namespace):
    """Successful service readiness must not bypass the PFC watchdog check."""
    duthost = make_duthost(True, {"swss": True, "dhcp_relay": False})
    minigraph_namespace["chk_for_pfc_wd"].return_value = False

    with pytest.raises(AssertionError, match="PFC_WD is missing in CONFIG-DB"):
        minigraph_namespace["load_minigraph"](duthost)
