"""CMIS verification on fresh module telemetry and logical-port software state."""
from datetime import datetime
from unittest.mock import Mock, patch

import pytest

from tests.transceiver.common import verification as v


BOOT = "120b03af-658f-4778-9d95-6c8f987f1b3d"
PREVIOUS_BOOT = "3313ee2c-2ca1-46b3-8b6a-272407ea62ad"
MARKER = "cmis_default_adopted_boot_id"
LINK_UP = "Thu Dec 10 12:00:00 2026"
FRESH = "Thu Dec 10 12:00:02 2026"


def telemetry(*configs):
    row = {"last_update_time": FRESH}
    for lane, config in enumerate(configs, 1):
        row[f"DP{lane}State"] = "DataPathActivated"
        row[f"config_state_hostlane{lane}"] = config
    return row


def verify(status, software, *, boot=BOOT, strict=False, deadline=0, software_error=None, on_proof_read=None):
    dut = Mock()
    dut.shell.return_value = {"rc": int(boot is None), "stdout": boot}
    attrs = {"Ethernet2": {v.BASE_ATTRIBUTES_KEY: {"host_lane_mask": "0xc"}}}
    dumps = []

    def snapshot(_dut, table, namespace):
        dumps.append((table, namespace))
        if table == "TRANSCEIVER_STATUS":
            return {"Ethernet0": status}, None
        assert table == "TRANSCEIVER_STATUS_SW"
        if on_proof_read:
            on_proof_read()
        return software, software_error

    with patch.object(v.db_helpers, "get_state_db_table", side_effect=snapshot):
        results = v.check_cmis_state(dut, list(attrs), {"Ethernet2": "Ethernet0"}, {"Ethernet2": "asic1"},
                                     port_attributes_dict=attrs, timeout_sec=deadline,
                                     not_before_utc=datetime(2026, 12, 10, 12, 0, 1),
                                     link_up_times={"Ethernet2": LINK_UP}, require_config_success=strict)
    return results["Ethernet2"], dut, dumps


@pytest.mark.parametrize("configs,dp,strict,passed,need_proof", [
    (["ConfigSuccess"] * 2, "DataPathActivated", False, True, False),
    (["ConfigSuccess"] * 2, "DataPathActivated", True, True, False),
    (["ConfigUndefined"] * 2, "DataPathActivated", False, True, True),
    (["ConfigUndefined"] * 2, "DataPathActivated", True, False, False),
    (["ConfigSuccess", "ConfigUndefined"], "DataPathActivated", False, False, False),
    (["ConfigUndefined", "ConfigRejected"], "DataPathActivated", False, False, False),
    (["ConfigUndefined"], "DataPathActivated", False, False, False),
    (["ConfigUndefined"] * 2, "DataPathDeactivated", False, False, False),
])
def test_selected_lanes_and_strict_apply(configs, dp, strict, passed, need_proof):
    """Ignore sibling lanes; never accept missing, mixed, rejected or inactive selected lanes."""
    status = telemetry("ConfigRejected", "ConfigInProgress", *configs)
    status["DP3State"] = dp
    result, dut, dumps = verify(status, {"Ethernet2": {"cmis_state": "READY", MARKER: BOOT}}, strict=strict)
    assert result["passed"] is passed
    assert dut.shell.call_count == int(need_proof)
    assert dumps == [("TRANSCEIVER_STATUS", "asic1")] + ([("TRANSCEIVER_STATUS_SW", "asic1")] if need_proof else [])


@pytest.mark.parametrize("boot,row,port,error", [
    (BOOT, {}, "Ethernet2", None),
    (BOOT, None, "Ethernet2", None),
    (BOOT, {"cmis_state": "READY", MARKER: ""}, "Ethernet2", None),
    (BOOT, {"cmis_state": "READY", MARKER: PREVIOUS_BOOT}, "Ethernet2", None),
    (BOOT, {"cmis_state": "DP_INIT", MARKER: BOOT}, "Ethernet2", None),
    (BOOT, {"cmis_state": "READY", MARKER: BOOT}, "Ethernet0", None),
    (BOOT, {"cmis_state": "READY", MARKER: BOOT}, "Ethernet2", "namespace read failed"),
    (None, {}, "Ethernet2", None),
    ("", {"cmis_state": "READY", MARKER: ""}, "Ethernet2", None),
    ("not-a-uuid", {"cmis_state": "READY", MARKER: "not-a-uuid"}, "Ethernet2", None),
    ("00000000-0000-0000-0000-000000000000",
     {"cmis_state": "READY", MARKER: "00000000-0000-0000-0000-000000000000"}, "Ethernet2", None),
])
def test_unproven_reset_status(boot, row, port, error):
    """Only the current canonical kernel boot ID on the exact READY logical row is proof."""
    result, _, _ = verify(telemetry(*["ConfigUndefined"] * 4), {port: row}, boot=boot, software_error=error)
    assert result["passed"] is False
    assert "adoption proof" in result["details"]


def test_freshness_still_required():
    """A retained proof cannot make a pre-operation status publication current."""
    status = telemetry(*["ConfigUndefined"] * 4)
    status["last_update_time"] = LINK_UP
    result, dut, _ = verify(status, {"Ethernet2": {"cmis_state": "READY", MARKER: BOOT}})
    assert result["passed"] is False
    assert "freshness" in result["details"]
    dut.shell.assert_not_called()


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = 0.0

        def monotonic(self):
            return self.now

        def sleep(self, seconds):
            self.now += seconds

    timer = Clock()
    monkeypatch.setattr(v, "time", timer)
    return timer


def test_late_proof_fails(clock):
    """The extra software evidence must arrive within the existing freshness deadline."""
    result, _, _ = verify(telemetry(*["ConfigUndefined"] * 4),
                          {"Ethernet2": {"cmis_state": "READY", MARKER: BOOT}}, deadline=1,
                          on_proof_read=lambda: clock.sleep(2))
    assert result["passed"] is False
    assert "deadline" in result["details"]


@pytest.mark.parametrize("stale_namespace", ["asic0", "asic1"])
@pytest.mark.parametrize("second_proof_late", [False, True])
def test_stale_peer_does_not_delay_adoption_proof(clock, stale_namespace, second_proof_late):
    """Verify each fresh batch immediately, including a candidate arriving on the next poll."""
    namespaces = {"Ethernet0": "asic0", "Ethernet4": stale_namespace, "Ethernet8": "asic0"}
    dut = Mock()
    dut.shell.return_value = {"rc": 0, "stdout": BOOT}
    proof_times = []
    attrs = {p: {v.BASE_ATTRIBUTES_KEY: {"host_lane_mask": "1"}} for p in namespaces}

    def snapshot(_dut, table, namespace):
        clock.sleep(0.1)
        if table == "TRANSCEIVER_STATUS":
            fresh = telemetry("ConfigUndefined")
            stale = dict(fresh, last_update_time=LINK_UP)
            rows = {"Ethernet0": fresh, "Ethernet4": stale, "Ethernet8": fresh if clock.now >= 3 else stale}
            return {p: r for p, r in rows.items() if namespaces[p] == namespace}, None
        assert table == "TRANSCEIVER_STATUS_SW" and namespace == "asic0"
        proof_times.append(clock.now)
        if second_proof_late and len(proof_times) == 2:
            clock.sleep(7)
        return {p: {"cmis_state": "READY", MARKER: BOOT} for p in ("Ethernet0", "Ethernet8")}, None

    with patch.object(v.db_helpers, "get_state_db_table", side_effect=snapshot):
        results = v.check_cmis_state(dut, list(namespaces), {p: p for p in namespaces}, namespaces,
                                     port_attributes_dict=attrs, timeout_sec=7,
                                     link_up_times=dict.fromkeys(namespaces, LINK_UP))
    assert results["Ethernet0"]["passed"]
    assert results["Ethernet8"]["passed"] is (not second_proof_late)
    if second_proof_late:
        assert "deadline" in results["Ethernet8"]["details"]
    assert not results["Ethernet4"]["passed"] and "freshness" in results["Ethernet4"]["details"]
    assert len(proof_times) == 2 and proof_times[0] < 3 <= proof_times[1] < 7
    dut.shell.assert_called_once()


def test_proof_is_batched_and_scoped_by_namespace():
    """A missing proof on another ASIC must not borrow a matching marker from this ASIC."""
    namespaces = {"Ethernet0": "asic0", "Ethernet2": "asic0", "Ethernet8": "asic1"}
    parents = {"Ethernet0": "Ethernet0", "Ethernet2": "Ethernet0", "Ethernet8": "Ethernet8"}
    attrs = {p: {v.BASE_ATTRIBUTES_KEY: {"host_lane_mask": "c" if p == "Ethernet2" else "3"}} for p in parents}
    dut = Mock()
    dut.shell.return_value = {"rc": 0, "stdout": BOOT}
    proof = {"cmis_state": "READY", MARKER: BOOT}
    dumps = []

    def snapshot(_dut, table, namespace):
        dumps.append((table, namespace))
        if table == "TRANSCEIVER_STATUS":
            parent = "Ethernet0" if namespace == "asic0" else "Ethernet8"
            return {parent: telemetry(*["ConfigUndefined"] * 4)}, None
        return ({p: proof for p in parents} if namespace == "asic0" else {}), None

    with patch.object(v.db_helpers, "get_state_db_table", side_effect=snapshot):
        results = v.check_cmis_state(dut, list(parents), parents, namespaces, port_attributes_dict=attrs,
                                     timeout_sec=0, link_up_times=dict.fromkeys(parents, LINK_UP))
    assert {p: row["passed"] for p, row in results.items()} == {
        "Ethernet0": True, "Ethernet2": True, "Ethernet8": False,
    }
    assert dumps.count(("TRANSCEIVER_STATUS_SW", "asic0")) == dumps.count(("TRANSCEIVER_STATUS_SW", "asic1")) == 1
    dut.shell.assert_called_once()
