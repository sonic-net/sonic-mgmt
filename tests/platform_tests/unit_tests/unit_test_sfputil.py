"""Offline regression tests for DOM handling during sfputil reset."""

import importlib.util
from pathlib import Path
import sys
from unittest.mock import Mock, patch

import pytest


@pytest.fixture
def sfputil():
    # Keep the Ansible and Linux-only testbed imports out of this unit test.
    path = Path(__file__).parents[1] / "sfp" / "test_sfputil.py"
    spec = importlib.util.spec_from_file_location("sfp.test_sfputil", path)
    module = importlib.util.module_from_spec(spec)
    dependencies = ("sfp.util", "tests.common.utilities", "tests.common.fixtures.duthost_utils",
                    "tests.common.port_toggle", "tests.common.platform.transceiver_utils",
                    "tests.common.platform.interface_utils", "tests.common.mellanox_data")
    with patch.dict(sys.modules, {name: Mock() for name in dependencies}):
        spec.loader.exec_module(module)
    module.time = Mock()
    module.check_interface_status = Mock(return_value=(True, ""))
    return module


@pytest.mark.parametrize("primary,original", [
    ("disconnected", "enabled"), ("skipped", ""), ("down", "disabled"), ("up", "enabled"),
])
def test_reset_uses_primary_for_dom_and_toggles_only_selected_up_ports(sfputil, primary, original):
    ports = {
        "Ethernet426": {"index": "54", "subport": "2"},
        "Ethernet428": {"index": "54", "subport": "2"},
        "Ethernet424": {"index": "54", "subport": "1"},
        "Ethernet0": {"index": "1"},
    }
    connected = ["Ethernet428", "Ethernet426"]
    if primary != "disconnected":
        connected.append("Ethernet424")
    skipped = ["Ethernet424"] if primary == "skipped" else []
    sfputil.get_dev_conn.return_value = dict.fromkeys(ports), dict.fromkeys(connected)
    sfputil.get_physical_port_indices.side_effect = lambda dut, logical_intfs: {
        port: int(ports[port]["index"]) for port in logical_intfs
    }
    dut = Mock(hostname="dut", facts={"asic_type": "mellanox"})
    dut.get_namespace_from_asic_id.return_value = "asic1"
    status = {port: {"admin_state": "up"} for port in connected}
    if primary == "down":
        status["Ethernet424"]["admin_state"] = "down"
    dut.show_interface.return_value = {"ansible_facts": {"int_status": status}}
    dut.command.return_value = {"rc": 0, "stdout": original, "stdout_lines": []}
    reset_port = "Ethernet424" if primary in ("up", "down") else "Ethernet426"
    toggled = "Ethernet424,Ethernet426,Ethernet428" if primary == "up" else "Ethernet426,Ethernet428"
    sfputil.is_cmis_module = Mock(return_value=True)
    sfputil.parse_output.return_value = {reset_port: "Present"}

    sfputil.test_check_sfputil_reset({"dut": dut}, "dut", 1, {}, {}, {"dut": skipped}, None, False)

    commands = [call.args[0].strip() for call in dut.command.call_args_list]
    restore = ("HSET 'PORT|Ethernet424' 'dom_polling' " + original if original
               else "HDEL 'PORT|Ethernet424' 'dom_polling'")
    assert commands == [
        "sonic-db-cli -s -n asic1 CONFIG_DB HGET 'PORT|Ethernet424' 'dom_polling'",
        "config interface -n asic1 transceiver dom Ethernet424 disable",
        "config interface -n asic1 shutdown " + toggled,
        "sudo sfputil reset " + reset_port,
        "sudo sfputil show presence -p " + reset_port,
        "config interface -n asic1 startup " + toggled,
        "sonic-db-cli -s --authenticate -n asic1 CONFIG_DB " + restore,
    ]
