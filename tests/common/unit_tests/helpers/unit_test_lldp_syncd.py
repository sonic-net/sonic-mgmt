"""LLDP neighbor regressions; run with pytest --noconftest -c /dev/null."""

import copy
import importlib
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


lldp = importlib.import_module("tests.lldp.test_lldp_syncd")
FLAP_TESTS = [
    "test_lldp_entry_table_after_cont_flap",
    "test_lldp_entry_table_after_all_batched_flap",
]


def make_neighbor(name, chassis_id, port_id):
    return {
        "chassis": {name: {"id": {"value": chassis_id}, "descr": "switch", "mgmt-ip": "192.0.2.1"}},
        "port": {"id": {"value": port_id}, "descr": "uplink"},
    }


@pytest.fixture
def lldp_env(monkeypatch):
    fanout = make_neighbor("fanout", "00:11:22:33:44:55", "Ethernet8")
    peer = make_neighbor("peer", "00:11:22:33:44:66", "Ethernet1")
    entry = {
        "lldp_rem_sys_name": "fanout",
        "lldp_rem_chassis_id": "00:11:22:33:44:55",
        "lldp_rem_port_id": "Ethernet8",
        "lldp_rem_sys_desc": "switch",
        "lldp_rem_port_desc": "uplink",
        "lldp_rem_man_addr": "192.0.2.1",
        "lldp_rem_sys_cap_supported": "28 00",
        "lldp_rem_sys_cap_enabled": "28 00",
    }
    env = SimpleNamespace(host=Mock(), fanout=fanout, peer=peer, entry=entry)
    env.interfaces = [{"Ethernet0": fanout}, {"Ethernet0": peer}]
    env.initial_interfaces = env.interfaces
    env.read_lldp = Mock(side_effect=lambda host: {"lldp": {"interface": env.interfaces}})
    env.read_db = Mock(side_effect=lambda db, interface: env.entry)
    env.flap = Mock()

    def poll(timeout, interval, delay, condition, *args):
        return any(condition(*args) for _ in range(3))

    monkeypatch.setattr(lldp, "wait_until", poll)
    monkeypatch.setattr(lldp, "get_lldpctl_output", env.read_lldp)
    monkeypatch.setattr(lldp, "get_lldp_entry_content", env.read_db)
    monkeypatch.setattr(lldp, "get_lldp_data", lambda *args: (
        ["Ethernet0"], ["Ethernet0"], {"lldp": {"interface": env.initial_interfaces}}))
    monkeypatch.setattr(lldp, "group_interfaces_by_asic", lambda *args: {"": ["Ethernet0"]})
    monkeypatch.setattr(lldp, "_shutdown_startup_interface", env.flap)
    return env


def run_flap(env, testcase):
    getattr(lldp, testcase)({"dut": env.host}, "dut", [], None)


@pytest.mark.parametrize("testcase", FLAP_TESTS)
@pytest.mark.parametrize("reverse", [False, True])
def test_flap_retains_both_neighbors(lldp_env, testcase, reverse):
    """Validate the DB-selected fanout regardless of lldpctl neighbor order."""
    if reverse:
        lldp_env.interfaces.reverse()

    run_flap(lldp_env, testcase)

    lldp_env.flap.assert_called_once_with(lldp_env.host, "Ethernet0", "")


@pytest.mark.parametrize("testcase", FLAP_TESTS)
def test_flap_refreshes_pre_flap_snapshot(lldp_env, testcase):
    """Accept a neighbor learned after the pre-flap snapshot was captured."""
    lldp_env.initial_interfaces = [{"Ethernet0": lldp_env.peer}]

    run_flap(lldp_env, testcase)

    lldp_env.read_lldp.assert_called()


@pytest.mark.parametrize("changed_field", ["chassis_id", "port_id"])
def test_match_uses_full_neighbor_identity(lldp_env, changed_field):
    """Distinguish neighbors sharing a system name by chassis and remote port."""
    wrong = copy.deepcopy(lldp_env.fanout)
    if changed_field == "chassis_id":
        wrong["chassis"]["fanout"]["id"]["value"] = "00:11:22:33:44:77"
    else:
        wrong["port"]["id"]["value"] = "Ethernet12"
    interfaces = [{"Ethernet0": wrong}, {"Ethernet0": lldp_env.fanout}]

    lldp.verify_each_interface_lldp_content([], "Ethernet0", interfaces)


@pytest.mark.parametrize("source", ["lldp", "db"])
def test_recovery_retries_fresh_sources(lldp_env, source):
    """Retry an inconsistent sample without retaining stale DB or LLDP data."""
    if source == "lldp":
        lldp_env.read_lldp.side_effect = [
            {"lldp": {"interface": [{"Ethernet0": lldp_env.peer}]}},
            {"lldp": {"interface": lldp_env.interfaces}},
        ]
    else:
        lldp_env.read_db.side_effect = [{}, lldp_env.entry]

    run_flap(lldp_env, FLAP_TESTS[0])

    assert lldp_env.read_lldp.call_count == 2
    assert lldp_env.read_db.call_count == 2


@pytest.mark.parametrize("field,value", [
    ("lldp_rem_chassis_id", "00:11:22:33:44:99"),
    ("lldp_rem_sys_desc", "incorrect description"),
])
def test_recovery_rejects_persistent_mismatch(lldp_env, field, value):
    """Fail bounded recovery if identity or content never agrees."""
    lldp_env.entry[field] = value

    with pytest.raises(pytest.fail.Exception, match="entries not recovered for: Ethernet0"):
        run_flap(lldp_env, FLAP_TESTS[0])

    assert lldp_env.read_db.call_count == 3


def test_recovery_accepts_single_neighbor_dict(lldp_env):
    """Keep dict-shaped single-neighbor LLDP output working after a flap."""
    lldp_env.interfaces = {"Ethernet0": lldp_env.fanout}
    lldp_env.initial_interfaces = lldp_env.interfaces

    run_flap(lldp_env, FLAP_TESTS[0])


def test_batch_rechecks_previously_recovered_ports(lldp_env, monkeypatch):
    """Reject a batch whose ports never have matching data in the same poll."""
    second_neighbor = copy.deepcopy(lldp_env.fanout)
    second_neighbor["port"]["id"]["value"] = "Ethernet12"
    second_entry = dict(lldp_env.entry, lldp_rem_port_id="Ethernet12")
    lldp_env.interfaces = [{"Ethernet0": lldp_env.fanout}, {"Ethernet4": second_neighbor}]
    lldp_env.read_db.side_effect = [lldp_env.entry, {}, {}, second_entry, {}, second_entry]
    monkeypatch.setattr(lldp, "get_lldp_data", lambda *args: (
        ["Ethernet0", "Ethernet4"], ["Ethernet0", "Ethernet4"],
        {"lldp": {"interface": lldp_env.interfaces}}))
    monkeypatch.setattr(lldp, "group_interfaces_by_asic", lambda *args: {"": ["Ethernet0", "Ethernet4"]})

    with pytest.raises(pytest.fail.Exception, match="entries not recovered for: Ethernet0"):
        run_flap(lldp_env, FLAP_TESTS[1])
