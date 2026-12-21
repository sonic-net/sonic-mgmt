"""Check Generic port recovery without a DUT."""

import importlib.util
import json
from pathlib import Path
from unittest.mock import Mock

import jinja2
import pytest
import yaml


SOURCE = Path(__file__).resolve().parents[3] / "ansible" / "module_utils" / "generic_config_db.py"
SPEC = importlib.util.spec_from_file_location("generic_config_db", SOURCE)
generic = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(generic)


@pytest.fixture
def dut(monkeypatch):
    """Model a stale advertisement and a correctly programmed port with no peer."""
    monkeypatch.setattr(generic, "time", Mock())
    module = Mock(check_mode=False)
    module.fail_json.side_effect = AssertionError("Unexpected module failure")
    config = {table: {} for table in ("CABLE_LENGTH", "BREAKOUT_CFG", "INTERFACE", "STATIC_ROUTE",
                                      "VLAN", "VLAN_INTERFACE", "VLAN_MEMBER")}
    oids = {"Ethernet0": "oid:0x1", "Ethernet4": "oid:0x2"}
    config["PORT"] = {name: dict(admin_status="up", autoneg="on", adv_speeds="100000") for name in oids}
    layout = {"profile": "generic", "hwsku": "test", "config": config}
    db = generic.GenericConfigDB(module, layout, "test")
    db.oids = oids
    db.state = {"PORT_TABLE|" + name: {"value": {"netdev_oper_status": "down"}} for name in oids}
    db.asic = {name: {"SAI_PORT_ATTR_AUTO_NEG_MODE": "true"} for name in oids}
    db.asic["Ethernet4"]["SAI_PORT_ATTR_ADVERTISED_SPEED"] = "1:100000"
    db.writes = []
    db.stuck = None
    db.fail_enable = {}

    def run(cmd, **kwargs):
        if cmd[0] == "config":
            name, mode = cmd[-2:]
            db.writes.append((name, mode))
            if mode == "enabled" and name in db.fail_enable:
                failure = db.fail_enable[name]
                if isinstance(failure, OSError):
                    raise failure
                return 1, "", failure
            if mode != db.stuck:
                db.asic[name]["SAI_PORT_ATTR_AUTO_NEG_MODE"] = "true" if mode == "enabled" else "false"
        elif cmd[2] == "COUNTERS_DB":
            return 0, json.dumps({"COUNTERS_PORT_NAME_MAP": {"value": oids}}), ""
        elif cmd[2] == "ASIC_DB":
            ports = {"ASIC_STATE:SAI_OBJECT_TYPE_PORT:" + oid: {"value": db.asic[name]}
                     for name, oid in oids.items()}
            return 0, json.dumps(ports), ""
        elif cmd[2] == "STATE_DB":
            return 0, json.dumps(db.state), ""
        else:
            pytest.fail(str(cmd))
        return 0, "", ""

    module.run_command.side_effect = run
    return db


@pytest.mark.parametrize("mode", ["disabled", "enabled"])
def test_transition_timeout(dut, mode):
    """An unacknowledged transition fails even when the CLI succeeded."""
    dut.stuck = mode
    with pytest.raises(ValueError, match="Timed out.*Ethernet0"):
        dut.reconcile_generic_autoneg_ports(dut.port_config, dut.state)
    assert dut.writes[-1] == ("Ethernet0", "enabled")


def test_restore_all_ports(dut):
    """An enable error must not leave the next port disabled."""
    dut.fail_enable = {"Ethernet0": "enable failed", "Ethernet4": OSError("command unavailable")}
    with pytest.raises(ValueError, match="Ethernet0.*enable failed.*Ethernet4.*command unavailable"):
        dut._toggle_ports_autoneg(list(dut.oids), dut.oids)
    assert ("Ethernet4", "enabled") in dut.writes


@pytest.mark.parametrize("advertisement", [None, "0:null"])
def test_missing_advertisement_after_retry(dut, advertisement):
    """An exhausted recovery must fail without restarting the toggle loop in Ansible."""
    if advertisement is not None:
        dut.asic["Ethernet0"]["SAI_PORT_ATTR_ADVERTISED_SPEED"] = advertisement
    dut.module.fail_json.side_effect = SystemExit(1)
    with pytest.raises(SystemExit):
        dut.reconcile_generic_autoneg_ports(dut.port_config, dut.state)
    failure = dut.module.fail_json.call_args.kwargs
    assert "Ethernet0" in failure["msg"]
    assert dut.writes == [("Ethernet0", "disabled"), ("Ethernet0", "enabled")] * 3

    playbook = SOURCE.parents[1] / "config_sonic_basedon_testbed.yml"
    play = yaml.safe_load(playbook.read_text(encoding="utf-8"))[0]
    task = next(task for block in play["tasks"] for task in block.get("block", [])
                if task.get("generate_golden_config_db", {}).get("finalize_generic_buffers"))
    env = jinja2.Environment()
    env.tests["succeeded"] = lambda result: not result["failed"]
    stop = env.compile_expression(task["until"])
    assert stop(**{task["register"]: dict(failure, failed=True)})
    assert not stop(**{task["register"]: {"failed": True, "msg": "Failed to re-enable autoneg"}})
    assert stop(**{task["register"]: {"failed": False}})


@pytest.mark.parametrize("single_port", [False, True])
def test_recovered_without_peer(dut, single_port):
    """Fresh ASIC evidence is sufficient even if the link remains down."""
    if single_port:
        del dut.port_config["PORT"]["Ethernet4"]
        del dut.oids["Ethernet4"]
        del dut.state["PORT_TABLE|Ethernet4"]

    def advertise(_):
        if ("Ethernet0", "enabled") in dut.writes:
            dut.asic["Ethernet0"]["SAI_PORT_ATTR_ADVERTISED_SPEED"] = "1:100000"

    generic.time.sleep.side_effect = advertise
    assert dut.reconcile_generic_autoneg_ports(dut.port_config, dut.state)
    assert dut.writes == [("Ethernet0", "disabled"), ("Ethernet0", "enabled")]


def test_unknown_autoneg_state(dut):
    """Don't mutate ports if the ASIC cannot report autoneg transitions."""
    del dut.asic["Ethernet0"]["SAI_PORT_ATTR_AUTO_NEG_MODE"]
    with pytest.raises(ValueError, match="autoneg mode.*Ethernet0"):
        dut.reconcile_generic_autoneg_ports(dut.port_config, dut.state)
    assert not dut.writes


@pytest.mark.parametrize("oper_status", ["down", "up"])
def test_retry_after_enable_timeout(dut, oper_status):
    """A speed advertisement must not hide disabled autoneg on a later playbook attempt."""
    dut.stuck = "enabled"
    with pytest.raises(ValueError, match="Timed out.*true.*Ethernet0"):
        dut.reconcile_generic_autoneg_ports(dut.port_config, dut.state)
    dut.asic["Ethernet0"]["SAI_PORT_ATTR_ADVERTISED_SPEED"] = "1:100000"
    dut.state["PORT_TABLE|Ethernet0"]["value"]["netdev_oper_status"] = oper_status
    dut.stuck = None
    assert dut.reconcile_generic_autoneg_ports(dut.port_config, dut.state)
    assert dut.asic["Ethernet0"]["SAI_PORT_ATTR_AUTO_NEG_MODE"] == "true"
