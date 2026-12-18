"""Exercise critical-service tracking without testbed dependencies."""

import ast
from pathlib import Path
from unittest.mock import Mock

import pytest


MODULE_PATH = Path(__file__).resolve().parents[1] / "devices" / "multi_asic.py"


@pytest.fixture(scope="module")
def critical_services_tracking_list():
    # Load the real method without importing the Ansible device stack.
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    host = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "MultiAsicSonicHost")
    method = next(
        node for node in host.body
        if isinstance(node, ast.FunctionDef) and node.name == "critical_services_tracking_list"
    )
    namespace = {}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    return namespace[method.name]


@pytest.mark.parametrize(
    ("lldp_state", "expected_lldp"),
    [
        ("enabled", {"lldp", "lldp0"}),
        ("disabled", set()),
        ("always_disabled", set()),
        (None, {"lldp"}),
    ],
    ids=["enabled", "disabled", "always_disabled", "missing"],
)
def test_critical_services_tracking_list(critical_services_tracking_list, lldp_state, expected_lldp):
    """Track host and per-ASIC LLDP independently of other service states."""
    features = {
        "bgp": {"has_per_asic_scope": "True", "state": "enabled"},
        "swss": {"has_per_asic_scope": "True", "state": "always_disabled"},
    }
    if lldp_state is not None:
        features["lldp"] = {"has_per_asic_scope": "True", "state": lldp_state}

    sonichost = Mock(DEFAULT_ASIC_SERVICES=["bgp", "lldp", "swss"])
    sonichost.is_supervisor_node.return_value = False
    asic = Mock()
    asic.get_critical_services.side_effect = lambda: [f"{service}0" for service in sonichost.DEFAULT_ASIC_SERVICES]
    duthost = Mock(sonichost=sonichost, asics=[asic], facts={}, hostname="dut", topo_type="t0")
    duthost._DEFAULT_SERVICES = ["pmon", "snmp", "database"]
    duthost.config_facts.return_value = {
        "ansible_facts": {"DEVICE_METADATA": {"localhost": {}}, "FEATURE": features},
    }

    critical_services_tracking_list(duthost)

    sonichost.reset_critical_services_tracking_list.assert_called_once()
    tracked_services = sonichost.reset_critical_services_tracking_list.call_args.args[0]
    assert set(tracked_services) == {"pmon", "snmp", "database", "bgp0"} | expected_lldp
