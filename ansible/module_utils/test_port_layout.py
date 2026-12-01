"""Offline regressions for port calculation and its existing deployment callers."""

import ast
import copy
import contextlib
import importlib.util
import ipaddress
import io
import itertools
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined


ROOT = Path(os.environ.get("SONIC_PORT_CONFIG_ROOT", Path(__file__).resolve().parents[2]))
SPEC = importlib.util.spec_from_file_location("port_layout_under_test", ROOT / "ansible/module_utils/port_layout.py")
layout = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(layout)


def row(name, lanes, speed, index="1", **extra):
    return dict(alias="alias-" + name, lanes=lanes, speed=str(speed), index=index, **extra)


@pytest.fixture
def inputs():
    base = {"Ethernet0": row("Ethernet0", "0", 25000),
            "Ethernet1": row("Ethernet1", "1", 25000),
            "Ethernet2": row("Ethernet2", "3,2", 50000, index="2")}
    cages = {}
    for offset in (0, 2):
        first, second = "Ethernet{}".format(offset), "Ethernet{}".format(offset + 1)
        cages[first] = [
            {"mode": "1x50G", "ports": {first: row(first, "{},{}".format(offset + 1, offset), 50000)}},
            {"mode": "2x25G", "ports": {
                first: row(first, str(offset), 25000, subport="1"),
                second: row(second, str(offset + 1), 25000, subport="2")}},
        ]
    connections = {name: {"speed": "50000" if name == "Ethernet2" else "25000"} for name in base}
    return cages, "25000 5m\n25000 10m\n50000 5m\n", base, connections, {index: 200 + index for index in range(3)}


def test_counts_cables_and_ptf_mapping_use_one_layout(inputs):
    original = copy.deepcopy(inputs)
    result = layout.generate_port_config(*inputs)
    ports = result["config"]["PORT"]
    assert set(ports) == {"Ethernet0", "Ethernet1", "Ethernet2"}
    assert ports["Ethernet2"]["lanes"] == "3,2"
    assert ports["Ethernet1"]["subport"] == "2"
    assert result["port_vlan_map"] == {0: 200, 1: 201, 2: 202}
    assert {result["config"]["CABLE_LENGTH"]["AZURE"][port] for port in ("Ethernet0", "Ethernet1")} == {"5m", "10m"}
    assert layout.generate_port_config(*inputs) == result
    assert inputs == original


def test_uniform_baseline_can_cover_all_breakouts_without_inventing_ptf_links():
    cages = {}
    base = {}
    for offset in (0, 4, 8, 12):
        cage = "Ethernet{}".format(offset)
        choices = []
        for mode, count, speed in (("1x400G", 1, 400000), ("2x200G", 2, 200000), ("4x100G", 4, 100000)):
            width = 4 // count
            ports = {
                "Ethernet{}".format(offset + child * width): row(
                    "Ethernet{}".format(offset + child * width),
                    ",".join(str(lane) for lane in range(offset + child * width, offset + (child + 1) * width)),
                    speed)
                for child in range(count)
            }
            choices.append({"mode": mode, "ports": ports})
        cages[cage] = choices
        base.update(choices[0]["ports"])
    connections = {name: {"speed": "400000"} for name in base}
    lookup = "\n".join("{} {}".format(speed, cable)
                       for speed in (100000, 200000, 400000) for cable in ("5m", "30m"))
    inputs = cages, lookup, base, connections, {index: 200 + index for index in range(4)}
    original = copy.deepcopy(inputs)
    result = layout.generate_port_config(*inputs)
    ports = result["config"]["PORT"]
    counts = defaultdict(int)
    for port in ports.values():
        counts[int(port["speed"])] += 1
    assert dict(counts) == {400000: 2, 200000: 2, 100000: 4}
    assert {mode["brkout_mode"] for mode in result["config"]["BREAKOUT_CFG"].values()} == {
        "1x400G", "2x200G", "4x100G"}
    assert len(result["port_vlan_map"]) == 2
    for name, port in ports.items():
        index = sorted(ports, key=layout.natural_key).index(name)
        assert port["admin_status"] == "up"
        if port["speed"] != "400000":
            assert index not in result["port_vlan_map"]
    for speed in (100000, 200000, 400000):
        assert {result["config"]["CABLE_LENGTH"]["AZURE"][name]
                for name, port in ports.items() if int(port["speed"]) == speed} == {"5m", "30m"}
    assert layout.generate_port_config(*inputs) == result
    assert inputs == original


@pytest.mark.parametrize("autoneg", ["on", "off"])
def test_auxiliary_port_keeps_running_policy_even_without_a_ptf_vlan(inputs, autoneg):
    cages, lookup, base, connections, vlans = copy.deepcopy(inputs)
    base["Ethernet9"] = row("Ethernet9", "9", 25000)
    cages["Ethernet9"] = [
        {"mode": "1x25G[10G]", "ports": {"Ethernet9": row("Ethernet9", "9", speed)}}
        for speed in (10000, 25000)
    ]
    current = copy.deepcopy(base)
    current["Ethernet9"].update(
        speed="10000", admin_status="up", autoneg=autoneg, fec="none", adv_speeds="10000", link_training="off")
    connections["Ethernet9"] = {"speed": "10000"}
    result = layout.generate_port_config(
        cages, lookup + "\n10000 5m", base, connections, vlans, current_ports=current)
    assert result["config"]["PORT"]["Ethernet9"] == current["Ethernet9"]
    assert result["service_ports"] == ["Ethernet9"]
    assert len(result["port_vlan_map"]) == 3


def test_routed_upstreams_use_mapped_data_ports_without_consuming_the_downlink(inputs):
    result = layout.generate_port_config(*inputs)
    names = sorted(result["config"]["PORT"], key=layout.natural_key)
    upstreams = result["routed_port_indices"]
    assert upstreams == [1, 2]
    assert set(upstreams) < set(result["port_vlan_map"])
    assert {names[index] for index in upstreams} == {"Ethernet1", "Ethernet2"}
    assert result["config"]["INTERFACE"] == {
        "Ethernet1": {}, "Ethernet1|198.18.0.0/31": {}, "Ethernet1|fc00:0:1::1/126": {},
        "Ethernet2": {}, "Ethernet2|198.18.0.2/31": {}, "Ethernet2|fc00:0:1::5/126": {},
    }


def test_physical_link_metadata_does_not_require_a_ptf_vlan(inputs):
    cages, lookup, base, connections, vlans = copy.deepcopy(inputs)
    del vlans[1]
    result = layout.generate_port_config(cages, lookup, base, connections, vlans)
    assert result["physical_ports"] == ["Ethernet0", "Ethernet1", "Ethernet2"]
    assert result["port_vlan_map"] == {0: 200, 2: 202}
    assert result["routed_port_indices"] == [2]


@pytest.fixture
def paired_inputs():
    """Provide complete cage wiring with different DUT and peer port names."""
    cages, base, connections, peer_cages, peer_base, peer_connections, peer_vlans = {}, {}, {}, {}, {}, {}, {}
    for offset in (0, 2, 4):
        names = ["Ethernet{}".format(offset + index) for index in (0, 1)]
        peer_names = ["Ethernet{}".format(offset + 100 + index) for index in (0, 1)]
        split = {name: row(name, str(offset + index), 25000) for index, name in enumerate(names)}
        peer_split = {name: row(name, str(offset + 100 + index), 25000)
                      for index, name in enumerate(peer_names)}
        cages[names[0]] = [
            {"mode": "1x50G", "ports": {names[0]: row(names[0], "{},{}".format(offset + 1, offset), 50000)}},
            {"mode": "2x25G", "ports": split},
        ]
        peer_cages[peer_names[0]] = [
            {"mode": "1x50G[25G]", "ports": {
                peer_names[0]: row(peer_names[0], "{},{}".format(offset + 101, offset + 100), 50000)}},
            {"mode": "2x25G", "ports": peer_split},
        ]
        base.update(split)
        peer_base.update(peer_split)
        for index, name in enumerate(names):
            connections[name] = {"peerdevice": "leaf", "peerport": peer_names[index], "speed": "25000",
                                 "autoneg": "on"}
            peer_connections[peer_names[index]] = {
                "peerdevice": "dut", "peerport": name, "speed": "25000", "autoneg": "on"}
            peer_vlans[peer_names[index]] = {"mode": "Access", "vlanids": str(200 + offset) if index == 0 else ""}
    peer_cages["Ethernet108"] = [
        {"mode": "1x25G", "ports": {"Ethernet108": row("Ethernet108", "108", 25000)}}]
    peer_connections["Ethernet108"] = {"peerdevice": "root", "peerport": "Ethernet20", "speed": "25000"}
    fanouts = {"leaf": {"hwsku": "Peer", "cages": peer_cages, "base_ports": peer_base,
                        "connections": peer_connections, "port_vlans": peer_vlans}}
    return cages, "25000 5m\n25000 10m\n50000 5m\n", base, connections, {i: 200 + i for i in (0, 2, 4)}, fanouts


def test_fanout_pairing_builds_wide_physical_links_and_keeps_root_uplink_outside_scope(paired_inputs):
    """Generate paired native layouts without assuming matching port or mode names."""
    cages, lookup, base, connections, vlans, fanouts = paired_inputs
    original = copy.deepcopy(paired_inputs)
    result = layout.generate_port_config(
        cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
    assert result["config"]["PORT"]["Ethernet0"]["lanes"] == "1,0"
    assert result["device_conn"]["Ethernet0"]["peerport"] == "Ethernet100"
    assert result["device_conn"]["Ethernet0"]["lanes"] == "1,0"
    assert result["fanout_config"]["leaf"]["ports"]["Ethernet100"]["lanes"] == "101,100"
    assert result["fanout_config"]["leaf"]["cages"]["Ethernet100"] == "1x50G[25G]"
    assert set(result["physical_ports"]) == set(result["config"]["PORT"])
    assert result["port_vlan_map"][0] == 200
    assert result["fanout_config"]["leaf"]["port_vlans"]["Ethernet100"]["vlanids"] == "200"
    assert "Ethernet108" not in result["fanout_config"]["leaf"]["cages"]
    assert "Ethernet108" not in result["fanout_config"]["leaf"]["ports"]
    assert layout.generate_port_config(
        cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut") == result
    assert paired_inputs == original


@pytest.mark.parametrize("autoneg", ["on", "off", None])
def test_generic_advertisements_follow_selected_speeds_without_changing_service(paired_inputs, autoneg):
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    for links in (connections, fanouts["leaf"]["connections"]):
        for link in links.values():
            link.pop("autoneg", None)
            if autoneg is not None:
                link["autoneg"] = autoneg
    base["Ethernet9"] = row("Ethernet9", "9", 25000)
    cages["Ethernet9"] = [
        {"mode": "1x25G[10G]", "ports": {"Ethernet9": row("Ethernet9", "9", speed)}}
        for speed in (10000, 25000)]
    current = copy.deepcopy(base)
    current["Ethernet9"].update(speed="10000", autoneg="on", adv_speeds="10000", admin_status="up")
    peer = fanouts["leaf"]
    peer["base_ports"]["Ethernet109"] = row("Ethernet109", "109", 25000)
    peer["cages"]["Ethernet109"] = [
        {"mode": "1x25G[10G]", "ports": {"Ethernet109": row("Ethernet109", "109", speed)}}
        for speed in (10000, 25000)]
    peer["current_ports"] = copy.deepcopy(peer["base_ports"])
    peer["current_ports"]["Ethernet109"].update(speed="10000", autoneg="on", adv_speeds=["10000", "25000"])
    connections["Ethernet9"] = {
        "peerdevice": "leaf", "peerport": "Ethernet109", "speed": "10000", "autoneg": "on"}
    peer["connections"]["Ethernet109"] = {
        "peerdevice": "dut", "peerport": "Ethernet9", "speed": "10000", "autoneg": "on"}
    original = copy.deepcopy((cages, base, connections, current, fanouts))
    result = layout.generate_port_config(
        cages, lookup + "10000 5m\n", base, connections, vlans, current_ports=current,
        fanouts=fanouts, dut_name="dut")
    assert result["service_ports"] == ["Ethernet9"]
    assert result["config"]["PORT"]["Ethernet9"] == current["Ethernet9"]
    paired = result["fanout_config"]["leaf"]["ports"]
    for name, port in result["config"]["PORT"].items():
        if name == "Ethernet9":
            continue
        peer_port = paired[result["device_conn"][name]["peerport"]]
        if autoneg == "on":
            assert port["adv_speeds"] == peer_port["adv_speeds"] == port["speed"]
        else:
            assert "adv_speeds" not in port and "adv_speeds" not in peer_port
    assert paired["Ethernet109"]["adv_speeds"] == ["10000", "25000"]
    assert (cages, base, connections, current, fanouts) == original


def test_fanout_wiring_resolves_dut_graph_geometry_instead_of_hwsku_defaults(paired_inputs):
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    connections.pop("Ethernet1")
    connections["Ethernet0"].update(speed="50000")
    fanouts["leaf"]["connections"].pop("Ethernet101")
    fanouts["leaf"]["connections"]["Ethernet100"].update(speed="50000")
    inputs = copy.deepcopy((cages, base, connections, fanouts))

    baseline = layout.generate_fanout_baseline(cages, base, connections, fanouts, "dut")
    assert baseline["leaf"]["cages"]["Ethernet100"] == "1x50G[25G]"
    assert baseline["leaf"]["ports"]["Ethernet100"]["lanes"] == "101,100"
    assert "Ethernet101" not in baseline["leaf"]["ports"]

    result = layout.generate_port_config(
        cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
    assert result["config"]["PORT"]["Ethernet0"]["lanes"] == "1,0"
    assert result["device_conn"]["Ethernet0"]["peerport"] == "Ethernet100"
    assert (cages, base, connections, fanouts) == inputs


def test_fanout_wiring_rejects_unadvertised_dut_graph_speed(paired_inputs):
    cages, _, base, connections, _, fanouts = copy.deepcopy(paired_inputs)
    connections["Ethernet0"]["speed"] = "100000"
    with pytest.raises(ValueError, match="Cannot resolve original fanout lane geometry for dut:Ethernet0"):
        layout.generate_fanout_baseline(cages, base, connections, fanouts, "dut")


def test_fanout_neighbors_follow_lane_pairing_and_keep_original_metadata(paired_inputs):
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    fanouts["leaf"]["device_neighbors"] = {
        name: {"name": link["peerdevice"], "port": link["peerport"]}
        for name, link in fanouts["leaf"]["connections"].items()}
    original = copy.deepcopy(fanouts["leaf"]["device_neighbors"])
    generated = layout.generate_port_config(
        cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
    peer = generated["fanout_config"]["leaf"]
    expected = {link["peerport"]: {"name": "dut", "port": name}
                for name, link in generated["device_conn"].items()}
    assert peer["device_neighbors"] == expected
    assert peer["baseline"]["device_neighbors"] == {
        name: row for name, row in original.items() if name != "Ethernet108"}
    fanouts["leaf"]["device_neighbors"] = expected
    fanouts["leaf"]["baseline_device_neighbors"] = peer["baseline"]["device_neighbors"]
    restored = layout.generate_fanout_baseline(cages, base, connections, fanouts, "dut")["leaf"]
    assert restored["device_neighbors"] == peer["baseline"]["device_neighbors"]
    assert fanouts["leaf"]["baseline_device_neighbors"] == peer["baseline"]["device_neighbors"]


@pytest.mark.parametrize("field,value", [("name", "another-dut"), ("port", "Ethernet99")])
def test_fanout_neighbor_snapshot_rejects_foreign_physical_endpoints(paired_inputs, field, value):
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    fanouts["leaf"]["device_neighbors"] = {"Ethernet100": {"name": "dut", "port": "Ethernet0", field: value}}
    with pytest.raises(ValueError, match="differs from owned physical wiring"):
        layout.generate_port_config(cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")


def test_fanout_intersection_does_not_silently_drop_required_dut_modes(paired_inputs):
    """Keep advertised DUT coverage requirements when no peer can provide one mode."""
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    cages["Ethernet0"].append({
        "mode": "1x100G", "ports": {"Ethernet0": row("Ethernet0", "1,0", 100000)}})
    with pytest.raises(ValueError, match="DUT mode/speed counts cannot fit"):
        layout.generate_port_config(
            cages, lookup + "100000 5m\n", base, connections, vlans, fanouts=fanouts, dut_name="dut")


def test_fanout_pairing_rejects_shared_cages_and_missing_capabilities(paired_inputs):
    """Reject unsafe peer scopes and missing facts before generating any configuration."""
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    fanouts["leaf"]["connections"]["Ethernet101"]["peerdevice"] = "another-dut"
    with pytest.raises(ValueError, match="shared or unrelated connections"):
        layout.generate_port_config(
            cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
    with pytest.raises(ValueError, match="Missing native fanout capabilities"):
        layout.generate_port_config(cages, lookup, base, connections, vlans, fanouts={}, dut_name="dut")
    with pytest.raises(ValueError, match="DUT name is required"):
        layout.generate_port_config(cages, lookup, base, connections, vlans, fanouts=fanouts)

    fanouts["leaf"]["connections"]["Ethernet101"]["peerdevice"] = "dut"
    fanouts["leaf"]["linked_ports"] = {"Ethernet100": [connections["Ethernet0"], connections["Ethernet1"]]}
    with pytest.raises(ValueError, match="shared or unrelated connections"):
        layout.generate_port_config(cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")


@pytest.mark.parametrize("adv_speeds", [None, "25000", ["25000", "50000"]])
def test_original_fanout_phy_defaults_survive_generic_and_ordinary_regeneration(paired_inputs, adv_speeds):
    """Restore original PHY/admin fields, not the current Generic peer state or a stale graph."""
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    current = copy.deepcopy(fanouts["leaf"]["base_ports"])
    for port in current.values():
        port.update(admin_status="up", fec="rs", mtu="9100", tpid="0x9100")
        if adv_speeds is not None:
            port["adv_speeds"] = copy.deepcopy(adv_speeds)
    current["Ethernet101"]["admin_status"] = "down"
    fanouts["leaf"]["current_ports"] = current
    generic = layout.generate_port_config(
        cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
    assert generic["fanout_config"]["leaf"]["ports"]["Ethernet100"]["tpid"] == "0x9100"
    fanouts["leaf"]["current_ports"] = generic["fanout_config"]["leaf"]["ports"]
    restored = layout.generate_fanout_baseline(cages, base, connections, fanouts, "dut")
    restored = layout.preserve_fanout_baseline(restored, generic["fanout_config"])
    assert set(restored["leaf"]["ports"]) == set(current)
    assert restored["leaf"]["ports"]["Ethernet101"]["admin_status"] == "down"
    assert restored["leaf"]["ports"]["Ethernet100"]["fec"] == "rs"
    assert restored["leaf"]["ports"]["Ethernet100"]["tpid"] == "0x9100"
    assert all(port["adv_speeds"] == ("all" if adv_speeds is None else adv_speeds)
               for port in restored["leaf"]["ports"].values())
    assert "Ethernet108" not in restored["leaf"]["ports"]
    stale = copy.deepcopy(generic["fanout_config"])
    stale["leaf"]["baseline"]["ports"]["Ethernet100"]["lanes"] = "108"
    with pytest.raises(ValueError, match="no longer matches native wiring"):
        layout.preserve_fanout_baseline(restored, stale)


@pytest.mark.parametrize("policy", ["autoneg", "mtu"])
@pytest.mark.parametrize("all_cages", [False, True])
def test_fanout_policy_conflicts_reject_candidates_without_reducing_coverage(paired_inputs, policy, all_cages):
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    fanouts["leaf"]["current_ports"] = copy.deepcopy(fanouts["leaf"]["base_ports"])
    for offset in ((0, 2, 4) if all_cages else (0,)):
        if policy == "autoneg":
            connections["Ethernet{}".format(offset + 1)]["autoneg"] = "off"
            fanouts["leaf"]["connections"]["Ethernet{}".format(offset + 101)]["autoneg"] = "off"
        else:
            for index, mtu in enumerate(("9100", "9216")):
                fanouts["leaf"]["current_ports"]["Ethernet{}".format(offset + 100 + index)]["mtu"] = mtu
    if all_cages:
        with pytest.raises(ValueError, match="DUT mode/speed counts cannot fit"):
            layout.generate_port_config(cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
        return
    generated = layout.generate_port_config(cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")
    assert generated["config"]["BREAKOUT_CFG"]["Ethernet0"]["brkout_mode"] == "2x25G"
    assert {row["brkout_mode"] for row in generated["config"]["BREAKOUT_CFG"].values()} == {"1x50G", "2x25G"}
    for speed in (25000, 50000):
        assert {generated["config"]["CABLE_LENGTH"]["AZURE"][name]
                for name, port in generated["config"]["PORT"].items() if int(port["speed"]) == speed} == \
            set(layout.read_lookup(lookup)[speed])


@pytest.mark.parametrize("variant", ["ordinary", "active", "drift", "stale-ini", "legacy", "invalid"])
def test_generic_native_profile_detection(tmp_path, inputs, variant):
    """Distinguish active/partial Generic, ordinary custom ports and unreferenced legacy files."""
    state_reader = load_source_node("ansible/library/port_alias.py", "generic_port_config_state")
    state_reader["GENERIC_PORT_CONFIG_FILE"] = str(tmp_path / "generic.json")
    state_reader["GENERIC_PORT_CONFIG_INI"] = str(tmp_path / "generic.ini")
    generated = layout.generate_port_config(*inputs)
    current = copy.deepcopy(generated["config"]["PORT"])
    metadata = dict(generated, profile="generic", hwsku="Example", dut_name="dut", deployment="active")
    if variant in ("active", "drift", "invalid"):
        if variant == "invalid":
            metadata["hwsku"] = "Unrelated"
        (tmp_path / "generic.json").write_text(json.dumps(metadata), encoding="utf-8")
    if variant in ("stale-ini", "legacy"):
        (tmp_path / "generic.ini").write_text(generated["port_config_ini"], encoding="utf-8")
    if variant in ("drift", "stale-ini"):
        current["Ethernet0"]["speed"] = "10000"
    read = state_reader["generic_port_config_state"]
    if variant == "invalid":
        with pytest.raises(ValueError, match="Invalid Generic"):
            read("Example", current, "dut")
        return
    result = read("Example", current, "dut")
    assert result["needs_restore"] is (variant in ("active", "drift", "legacy"))
    assert result["active"] is (variant in ("active", "legacy"))
    assert result["legacy"] is (variant == "legacy")


@pytest.fixture
def native_fanout_operation(tmp_path, monkeypatch, paired_inputs):
    """Run the actual module around an in-memory native DB/ASIC boundary."""
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    target = layout.generate_port_config(
        cages, lookup, base, connections, vlans, fanouts=fanouts, dut_name="dut")["fanout_config"]["leaf"]
    namespace = load_source_node("ansible/library/fanout_port_config.py", "FanoutPortConfig", {
        "_port_signature": layout._port_signature, "expand_modes": layout.expand_modes,
        "time": time, "remap_cable_lengths": layout.remap_cable_lengths,
    })
    tree = ast.parse((ROOT / "ansible/library/fanout_port_config.py").read_text(encoding="utf-8"))
    assignment = next(node for node in tree.body if isinstance(node, ast.Assign)
                      and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "CONFIG_TABLES")
    namespace["CONFIG_TABLES"] = eval(compile(ast.Expression(assignment.value), "<tables>", "eval"), namespace)
    operation_class = namespace["FanoutPortConfig"]
    tables = {name: {} for name in namespace["CONFIG_TABLES"]}
    tables["PORT"] = copy.deepcopy(fanouts["leaf"]["base_ports"])
    for port in tables["PORT"].values():
        port.update(admin_status="up", autoneg="on")
    tables["PORT"]["Ethernet108"] = row("Ethernet108", "108", 25000, admin_status="up")
    tables["MGMT_PORT"] = {"eth0": {"admin_status": "up", "alias": "eth0"}}
    tables["MGMT_INTERFACE"] = {"eth0|192.0.2.1/24": {}}
    tables["VLAN"] = {"Vlan{}".format(vid): {"vlanid": str(vid)} for vid in (200, 202, 204)}
    tables["VLAN_MEMBER"] = operation_class.vlan_members(target["baseline"])
    tables["VLAN_MEMBER"]["Vlan200|Ethernet108"] = {"tagging_mode": "tagged"}
    tables["BUFFER_PG"] = {port + "|0-7": {"profile": "lossy"} for port in tables["PORT"]}
    tables["BUFFER_PROFILE"] = {"lossy": {"size": "0", "pool": "ingress"}}
    tables["BUFFER_POOL"] = {"ingress": {"size": "1000000", "type": "ingress"}}
    tables["CABLE_LENGTH"] = {"AZURE": {port: "300m" for port in tables["PORT"]}}
    tables["PORT_QOS_MAP"] = {port: {"pfc_enable": ""} for port in tables["PORT"]}
    startup = tmp_path / "config_db.json"
    startup.write_text(json.dumps(tables), encoding="utf-8")
    calls, overrides, appl_overrides = [], {}, {}
    absent_lane_ports = set()
    native_maps = {key: {} for key in ("LANES", "VIDTORID", "RIDTOVID")}

    class Module:
        check_mode = False
        params = {"layout": target, "config_file": str(startup)}

        def run_command(self, args, **kwargs):
            calls.append(args)
            if args[:3] == ["sonic-cfggen", "-d", "--var-json"]:
                return 0, json.dumps(tables.get(args[3], {})), ""
            if args[:2] == ["sonic-cfggen", "-j"]:
                updates = json.loads(Path(args[2]).read_text(encoding="utf-8"))
                for table, values in updates.items():
                    for key, value in values.items():
                        tables[table].setdefault(key, {}).update(value)
                return 0, "", ""
            if args[0] == "sonic-db-dump":
                database = args[2]
                names = {name: "oid:" + name for name in tables["PORT"]}
                if database == "COUNTERS_DB":
                    return 0, json.dumps({"COUNTERS_PORT_NAME_MAP": {"value": names}}), ""
                if database == "ASIC_DB":
                    if args[4] in native_maps:
                        return 0, json.dumps({args[4]: {"value": native_maps[args[4]]}}), ""
                    result = {}
                    for name, port in tables["PORT"].items():
                        value = {
                            "SAI_PORT_ATTR_HW_LANE_LIST": str(len(port["lanes"].split(","))) + ":" + port["lanes"],
                            "SAI_PORT_ATTR_SPEED": port["speed"],
                            "SAI_PORT_ATTR_ADMIN_STATE": str(port.get("admin_status") == "up").lower(),
                            "SAI_PORT_ATTR_AUTO_NEG_MODE": str(port.get("autoneg") == "on").lower(),
                        }
                        if name in absent_lane_ports:
                            del value["SAI_PORT_ATTR_HW_LANE_LIST"]
                        if "adv_speeds" in port:
                            speeds = port["adv_speeds"]
                            speeds = [str(speed) for speed in speeds] if isinstance(speeds, list) else speeds.split(",")
                            value["SAI_PORT_ATTR_ADVERTISED_SPEED"] = (
                                "0:null" if speeds == ["all"] else str(len(speeds)) + ":" + ",".join(speeds))
                        value.update(overrides.get(name, {}))
                        result["ASIC_STATE:SAI_OBJECT_TYPE_PORT:" + names[name]] = {"value": value}
                    return 0, json.dumps(result), ""
                if database == "APPL_DB":
                    return 0, json.dumps({"PORT_TABLE:" + name: {"value": dict(port, **appl_overrides.get(name, {}))}
                                          for name, port in tables["PORT"].items()}), ""
                return 0, json.dumps({
                    "PORT_TABLE|" + name: {"value": {"netdev_oper_status": "up", "speed": port["speed"]}}
                    for name, port in tables["PORT"].items()}), ""
            if args[:4] == ["config", "vlan", "member", "del"]:
                del tables["VLAN_MEMBER"]["Vlan{}|{}".format(args[4], args[5])]
                return 0, "", ""
            if args[:4] == ["config", "vlan", "member", "add"]:
                tables["VLAN_MEMBER"]["Vlan{}|{}".format(args[-2], args[-1])] = {
                    "tagging_mode": "untagged" if "--untagged" in args else "tagged"}
                return 0, "", ""
            if args[:3] == ["sonic-db-cli", "CONFIG_DB", "DEL"]:
                table, name = args[3].split("|", 1)
                assert table == "DEVICE_NEIGHBOR"
                tables[table].pop(name, None)
                return 0, "1", ""
            if args[:3] == ["sonic-db-cli", "CONFIG_DB", "HDEL"]:
                assert args[3].startswith("PORT|")
                assert args[4] in ("adv_speeds", "adv_speeds@")
                return 0, "0", ""
            raise AssertionError("Unexpected native command: " + str(args))

        def atomic_move(self, source, destination):
            os.replace(source, destination)

        def fail_json(self, **kwargs):
            raise ValueError(kwargs["msg"])

    def breakout(current, expected=None):
        calls.append(["native-breakout", sorted(current), expected is not None])
        if expected is None:
            return
        for name in current:
            tables["PORT"].pop(name)
        for table in namespace["PORT_TABLES"]:
            if table == "CABLE_LENGTH":
                for values in tables[table].values():
                    for name in current:
                        values.pop(name, None)
            else:
                tables[table] = {
                    key: value for key, value in tables[table].items()
                    if key.split("|", 1)[0] not in current}
        tables["VLAN_MEMBER"] = {
            key: value for key, value in tables["VLAN_MEMBER"].items()
            if key.split("|", 1)[1] not in current}
        tables["PORT"].update(copy.deepcopy(expected))

    monkeypatch.setattr(operation_class, "native_cages", lambda self: fanouts["leaf"]["cages"])
    monkeypatch.setattr(operation_class, "native_breakout", staticmethod(breakout))
    module = Module()
    return types.SimpleNamespace(
        operation=lambda: operation_class(module, str(tmp_path)), tables=tables, target=target,
        calls=calls, module=module, startup=startup, overrides=overrides, appl_overrides=appl_overrides,
        absent_lane_ports=absent_lane_ports, native_maps=native_maps,
    )


def test_native_fanout_generic_normal_roundtrip_preserves_root_and_unsaved_rows(native_fanout_operation):
    """Apply/restore owned children without BREAKOUT_CFG, root changes or unrelated startup adoption."""
    case = native_fanout_operation
    saved_root = copy.deepcopy(case.tables["PORT"]["Ethernet108"])
    saved_vlan = copy.deepcopy(case.tables["VLAN"]["Vlan200"])
    saved_management = copy.deepcopy(case.tables["MGMT_INTERFACE"])
    case.tables["QUEUE"]["Ethernet108|3"] = {"scheduler": "unrelated-unsaved"}
    case.tables["VLAN"]["Vlan200"]["dhcp_servers"] = ["192.0.2.99"]
    assert case.tables["BREAKOUT_CFG"] == {}
    assert case.operation().apply() is True
    assert case.tables["PORT"]["Ethernet108"] == saved_root
    assert case.tables["VLAN_MEMBER"]["Vlan200|Ethernet108"] == {"tagging_mode": "tagged"}
    saved = json.loads(case.startup.read_text(encoding="utf-8"))
    assert "Ethernet108|3" not in saved["QUEUE"]
    assert saved["VLAN"]["Vlan200"] == saved_vlan
    assert saved["PORT"]["Ethernet108"] == saved_root
    assert saved["MGMT_INTERFACE"] == case.tables["MGMT_INTERFACE"] == saved_management
    assert "Ethernet101" not in saved["PORT"]
    assert case.operation().apply() is False
    case.module.params["layout"] = dict(case.target["baseline"], hwsku="Peer")
    assert case.operation().apply() is True
    assert "Ethernet101" in case.tables["PORT"]
    assert case.operation().apply() is False
    assert all(command[0] != "config" or "reload" not in command for command in case.calls)


def test_native_fanout_advertisements_apply_persist_and_restore(native_fanout_operation):
    case = native_fanout_operation
    for name, port in case.target["baseline"]["ports"].items():
        port["adv_speeds"] = ["25000", "50000"]
        case.tables["PORT"][name]["adv_speeds"] = ["25000", "50000"]
    case.tables["PORT"]["Ethernet108"]["adv_speeds"] = "all"
    case.startup.write_text(json.dumps(case.tables), encoding="utf-8")
    original_root = copy.deepcopy(case.tables["PORT"]["Ethernet108"])
    assert case.operation().apply() is True
    saved = json.loads(case.startup.read_text())
    for name, port in case.target["ports"].items():
        assert case.tables["PORT"][name]["adv_speeds"] == saved["PORT"][name]["adv_speeds"] == port["speed"]
        assert ["sonic-db-cli", "CONFIG_DB", "HDEL", "PORT|" + name, "adv_speeds@"] in case.calls
        case.tables["PORT"][name]["adv_speeds"] = [port["speed"]]
    assert not case.operation().health_errors()
    assert case.operation().apply() is False
    case.module.params["layout"] = dict(case.target["baseline"], hwsku="Peer")
    assert case.operation().apply() is True
    restored = json.loads(case.startup.read_text())
    for name in case.target["baseline"]["ports"]:
        assert case.tables["PORT"][name]["adv_speeds"] == restored["PORT"][name]["adv_speeds"] == ["25000", "50000"]
        assert ["sonic-db-cli", "CONFIG_DB", "HDEL", "PORT|" + name, "adv_speeds"] in case.calls
    assert case.tables["PORT"]["Ethernet108"] == restored["PORT"]["Ethernet108"] == original_root


@pytest.mark.parametrize("fault", ["config", "startup", "appl", "asic", "missing-asic", "malformed-asic"])
def test_native_fanout_rejects_advertisement_drift(native_fanout_operation, fault):
    case = native_fanout_operation
    case.operation().apply()
    name = "Ethernet100"
    if fault == "config":
        case.tables["PORT"][name]["adv_speeds"] = "25000,50000"
    elif fault == "startup":
        saved = json.loads(case.startup.read_text())
        saved["PORT"][name]["adv_speeds"] = "all"
        case.startup.write_text(json.dumps(saved), encoding="utf-8")
    elif fault == "appl":
        case.appl_overrides[name] = {"adv_speeds": "25000,50000"}
    else:
        case.overrides[name] = {"SAI_PORT_ATTR_ADVERTISED_SPEED": {
            "asic": "2:25000,50000", "missing-asic": "", "malformed-asic": "2:50000"}[fault]}
    assert any("Ethernet100" in error and ("adv_speeds" in error or "advertised speeds" in error)
               for error in case.operation().health_errors())


def test_native_fanout_advertisement_write_failure_is_reported(native_fanout_operation, monkeypatch):
    case = native_fanout_operation
    run = case.module.run_command

    def fail_cleanup(arguments, **kwargs):
        if arguments[:3] == ["sonic-db-cli", "CONFIG_DB", "HDEL"]:
            return 1, "", "advertisement update rejected"
        return run(arguments, **kwargs)

    monkeypatch.setattr(case.module, "run_command", fail_cleanup)
    with pytest.raises(ValueError, match="Native port operation failed"):
        case.operation().apply()
    assert not any(command[:2] == ["sonic-cfggen", "-j"] for command in case.calls)


@pytest.mark.parametrize("adv_speeds", ["all", ["25000"]])
def test_native_fanout_unchanged_advertisements_keep_encoding(native_fanout_operation, adv_speeds):
    case = native_fanout_operation
    case.tables["PORT"]["Ethernet101"]["adv_speeds"] = adv_speeds
    case.operation().write_db({"PORT": {"Ethernet101": {"adv_speeds": adv_speeds}}})
    assert case.tables["PORT"]["Ethernet101"]["adv_speeds"] == adv_speeds
    assert not any(command[:3] == ["sonic-db-cli", "CONFIG_DB", "HDEL"] for command in case.calls)


def test_native_fanout_persistence_adds_only_missing_transport_vlan(native_fanout_operation):
    case = native_fanout_operation
    saved = json.loads(case.startup.read_text(encoding="utf-8"))
    del saved["VLAN"]["Vlan202"]
    saved["VLAN_MEMBER"].pop("Vlan202|Ethernet102")
    case.startup.write_text(json.dumps(saved), encoding="utf-8")
    case.tables["VLAN"]["Vlan202"]["dhcp_servers"] = ["192.0.2.99"]
    assert case.operation().apply() is True
    saved = json.loads(case.startup.read_text(encoding="utf-8"))
    assert saved["VLAN"]["Vlan202"] == {"vlanid": "202"}
    assert "Vlan202|Ethernet102" in saved["VLAN_MEMBER"]


def test_native_fanout_projects_and_restores_only_owned_neighbors(native_fanout_operation):
    case = native_fanout_operation
    original = {name: {"name": "dut", "port": "Ethernet" + str(int(name[8:]) - 100)}
                for name in case.target["baseline"]["ports"]}
    foreign = {"Ethernet108": {"name": "root", "port": "Ethernet20"}}
    case.tables["DEVICE_NEIGHBOR"].update(original | foreign)
    case.target["dut_name"] = "dut"
    case.target["baseline"]["device_neighbors"] = original
    case.target["device_neighbors"] = {
        name: original[name] for name in case.target["ports"]}
    case.startup.write_text(json.dumps(case.tables), encoding="utf-8")
    assert case.operation().apply() is True
    expected = case.target["device_neighbors"] | foreign
    assert case.tables["DEVICE_NEIGHBOR"] == expected
    assert json.loads(case.startup.read_text())["DEVICE_NEIGHBOR"] == expected
    assert case.operation().apply() is False
    case.module.params["layout"] = dict(case.target["baseline"], hwsku="Peer", dut_name="dut")
    assert case.operation().apply() is True
    assert case.tables["DEVICE_NEIGHBOR"] == original | foreign
    assert json.loads(case.startup.read_text())["DEVICE_NEIGHBOR"] == original | foreign


def test_native_fanout_cables_merge_by_lane_and_restore_original_annotations(native_fanout_operation):
    case = native_fanout_operation
    case.tables["CABLE_LENGTH"]["AZURE"].update(Ethernet100="5m", Ethernet101="300m")
    original = copy.deepcopy(case.tables["CABLE_LENGTH"])
    case.target["cable_lengths"] = layout.remap_cable_lengths(
        case.tables["PORT"], case.target["ports"], original)
    case.target["baseline"]["cable_lengths"] = {
        group: {name: value for name, value in rows.items() if name in case.target["baseline"]["ports"]}
        for group, rows in original.items()}
    case.startup.write_text(json.dumps(case.tables), encoding="utf-8")
    assert case.operation().apply() is True
    assert case.tables["CABLE_LENGTH"]["AZURE"]["Ethernet100"] == "300m"
    assert case.tables["CABLE_LENGTH"]["AZURE"]["Ethernet108"] == original["AZURE"]["Ethernet108"]
    case.module.params["layout"] = dict(case.target["baseline"], hwsku="Peer")
    assert case.operation().apply() is True
    assert case.tables["CABLE_LENGTH"] == original
    assert json.loads(case.startup.read_text())["CABLE_LENGTH"] == original


@pytest.mark.parametrize("lengths", [
    {"Ethernet100": "5m"},
    {"Ethernet100": "5m", "Ethernet101": "invalid"},
])
def test_fanout_cable_mapping_rejects_missing_or_invalid_parent_annotations(lengths):
    current = {"Ethernet100": row("Ethernet100", "100", 25000),
               "Ethernet101": row("Ethernet101", "101", 25000)}
    target = {"Ethernet100": row("Ethernet100", "100,101", 50000)}
    with pytest.raises(ValueError, match="Incomplete or invalid"):
        layout.remap_cable_lengths(current, target, {"AZURE": lengths})


@pytest.mark.parametrize("field,value", [("name", "another-dut"), ("port", "Ethernet99")])
def test_native_fanout_rejects_changed_neighbor_before_any_write(native_fanout_operation, field, value):
    case = native_fanout_operation
    case.target["dut_name"] = "dut"
    case.target["baseline"]["device_neighbors"] = {"Ethernet100": {"name": "dut", "port": "Ethernet0"}}
    case.target["device_neighbors"] = {"Ethernet100": {"name": "dut", "port": "Ethernet0"}}
    case.tables["DEVICE_NEIGHBOR"] = {"Ethernet100": {"name": "dut", "port": "Ethernet0", field: value}}
    with pytest.raises(ValueError, match="unverified fanout neighbor"):
        case.operation().apply()
    assert not any(command[0] in ("native-breakout", "sonic-db-cli")
                   or command[:2] == ["sonic-cfggen", "-j"] for command in case.calls)


@pytest.mark.parametrize("before,after,expected", [
    (["100000"], "100000", "100000"),
    (["all"], "all", "all"),
    (["100000", "200000"], ["100000", "200000"], ["100000", "200000"]),
])
def test_native_fanout_diff_preserves_speed_union_semantics(monkeypatch, tmp_path, before, after, expected):
    received = []
    original = {"PORT": {"Ethernet108": {"adv_speeds": before}}}
    output = {"PORT": {"Ethernet108": {"adv_speeds": after}}}

    class Native:
        def __init__(self, debug):
            self._createConfigToLoad({}, original, output)
            self.configdbJsonIn = {}
            self.sy = types.SimpleNamespace(
                findXpathPortLeaf=lambda port: port, find_data_dependencies=lambda path: [])

        def _createConfigToLoad(self, diff, source, target):
            received.append(source["PORT"]["Ethernet108"]["adv_speeds"])
            return {}

        def tablesWithOutYang(self):
            return {}

        def configWithKeys(self, **kwargs):
            return {}

    module = types.ModuleType("config.main")
    module.ConfigMgmtDPB = Native
    monkeypatch.setitem(sys.modules, "config", types.ModuleType("config"))
    monkeypatch.setitem(sys.modules, "config.main", module)
    cls = load_source_node("ansible/library/fanout_port_config.py", "FanoutPortConfig", {
        "contextlib": contextlib, "io": io,
    })["FanoutPortConfig"]
    operation = cls.__new__(cls)
    operation.workdir = str(tmp_path)
    operation.native_breakout({"Ethernet100": {}}, None)
    assert received == [expected]
    assert original["PORT"]["Ethernet108"]["adv_speeds"] == before


@pytest.mark.parametrize("outcome", [
    "success", "unmodeled", "modeled", "failure", "invalid-port", "management-port", "undeclared-management",
    "cable-deletion", "cable-group-deletion", "foreign-cable-field", "foreign-cable-group", "invalid-cable",
    "cable-delete-error", "asic-delete-timeout",
])
def test_native_fanout_uses_scoped_config_mgmt_api_without_breakout_cfg(monkeypatch, tmp_path, outcome):
    """Use the verified native API, avoid interactive prompts, and surface unsupported consumers/failures."""
    calls, writes, commands = [], [], []
    running = {
        "PORT": {"Ethernet100": {"speed": "50000"}, "Ethernet101": {"speed": "25000"},
                 "Ethernet108": {"speed": "25000"}},
        "MGMT_PORT": {"eth0": {"admin_status": "up"}},
        "MGMT_INTERFACE": {"eth0|192.0.2.1/24": {}},
        "MIRROR_SESSION": {"shared-root-span": {"dst_port": "Ethernet108"}},
        "CABLE_LENGTH": {"AZURE": {port: "300m" for port in ("Ethernet100", "Ethernet101", "Ethernet108")}},
    }
    if outcome == "invalid-port":
        running["PORT"]["Ethernet100"]["speed"] = "invalid-speed"
    elif outcome == "management-port":
        running["MGMT_PORT"]["Ethernet100"] = {}
        running["MGMT_INTERFACE"] = {"Ethernet100|192.0.2.1/24": {}}
    elif outcome == "undeclared-management":
        running["MGMT_INTERFACE"] = {"eth9|192.0.2.1/24": {}}
    elif outcome == "invalid-cable":
        running["CABLE_LENGTH"]["AZURE"]["Ethernet100"] = "None"
    elif outcome in ("cable-group-deletion", "foreign-cable-field"):
        running["CABLE_LENGTH"]["ROOT"] = {"Ethernet108": running["CABLE_LENGTH"]["AZURE"].pop("Ethernet108")}
    original = copy.deepcopy(running)

    class Native:
        def __init__(self, debug):
            assert debug is False
            self.readConfigDB()
            if "MGMT_INTERFACE" in self.configdbJsonIn:
                raise ValueError("Native management ip_prefix/gwaddr YANG condition failed")
            if self.configdbJsonIn["PORT"]["Ethernet100"]["speed"] == "invalid-speed":
                raise ValueError("Native PORT YANG validation failed")
            if any(not re.fullmatch(r"[0-9]+m", value)
                   for ports in self.configdbJsonIn["CABLE_LENGTH"].values() for value in ports.values()):
                raise ValueError("Native CABLE_LENGTH YANG validation failed")
            assert self.configdbJsonIn["MGMT_PORT"] == running["MGMT_PORT"]
            assert self.configdbJsonIn["MIRROR_SESSION"] == running["MIRROR_SESSION"]
            dependencies = [
                "/sonic-vlan:sonic-vlan/VLAN_MEMBER/VLAN_MEMBER_LIST[name='Vlan200'][ifname='Ethernet100']/ifname",
                "/sonic-buffer:sonic-buffer/BUFFER_PG/BUFFER_PG_LIST[port='Ethernet100'][pg_num='0']/port",
            ]
            if outcome == "modeled":
                dependencies.append(
                    "/sonic-mirror-session:sonic-mirror-session/MIRROR_SESSION/"
                    "MIRROR_SESSION_LIST[name='shared-root-span']/dst_port")
            self.sy = types.SimpleNamespace(
                findXpathPortLeaf=lambda port: "/sonic-port:sonic-port/PORT/PORT_LIST[name='{}']/name".format(port),
                find_data_dependencies=lambda path: dependencies,
            )

        def readConfigDB(self):
            self.configdbJsonIn = copy.deepcopy(running)

        def tablesWithOutYang(self):
            return {}

        def configWithKeys(self, **kwargs):
            return {"foreign": {}} if outcome == "unmodeled" else {}

        def breakOutPort(self, **kwargs):
            calls.append(kwargs)
            if outcome == "asic-delete-timeout":
                print("Ports are present in ASIC DB after 60 secs")
                return None, False
            if outcome in ("cable-deletion", "cable-group-deletion", "foreign-cable-field", "foreign-cable-group",
                           "cable-delete-error"):
                cable = {"AZURE": {"Ethernet100": None, "Ethernet101": None}}
                if outcome == "foreign-cable-field":
                    cable["ROOT"] = {"Ethernet108": None}
                elif outcome in ("cable-group-deletion", "foreign-cable-group"):
                    cable["AZURE"] = None
                try:
                    self.writeConfigDB({
                        "CABLE_LENGTH": cable, "PORT": {"Ethernet100": None, "Ethernet101": None}})
                except ValueError:
                    return None, False
                self.writeConfigDB({"PORT": kwargs["portJson"]["PORT"]})
            return None, outcome != "failure"

        def writeConfigDB(self, changes):
            writes.append(copy.deepcopy(changes))
            for table, entries in changes.items():
                for key, values in entries.items():
                    if values is None:
                        running[table].pop(key, None)
                    elif table == "CABLE_LENGTH":
                        running[table].setdefault(key, {}).update({
                            port: str(length) for port, length in values.items()})
                    else:
                        running[table].setdefault(key, {}).update(values)

    native_module = types.ModuleType("config.main")
    native_module.ConfigMgmtDPB = Native
    monkeypatch.setitem(sys.modules, "config", types.ModuleType("config"))
    monkeypatch.setitem(sys.modules, "config.main", native_module)
    cls = load_source_node("ansible/library/fanout_port_config.py", "FanoutPortConfig", {
        "contextlib": contextlib, "io": io,
    })["FanoutPortConfig"]
    operation = cls.__new__(cls)
    operation.workdir = str(tmp_path)

    def run(arguments, cwd):
        commands.append(arguments)
        assert cwd == operation.workdir
        assert arguments[:3] == ["sonic-db-cli", "CONFIG_DB", "HDEL"]
        if outcome == "cable-delete-error":
            return 1, "", "injected delete failure"
        group = arguments[3].split("|", 1)[1]
        for port in arguments[4:]:
            running["CABLE_LENGTH"][group].pop(port, None)
        return 0, str(len(arguments[4:])), ""

    operation.module = types.SimpleNamespace(run_command=run)
    expected = {"Ethernet100": row("Ethernet100", "101,100", 50000)}
    if outcome == "success":
        operation.native_breakout({"Ethernet100": {}, "Ethernet101": {}}, expected)
        assert calls == [{"delPorts": ["Ethernet100", "Ethernet101"], "portJson": {"PORT": expected},
                          "force": True, "loadDefConfig": False}]
    elif outcome in ("cable-deletion", "cable-group-deletion"):
        operation.native_breakout({"Ethernet100": {}, "Ethernet101": {}}, expected)
        operation.native_breakout({"Ethernet100": {}}, None)
        root_group = "ROOT" if outcome == "cable-group-deletion" else "AZURE"
        assert running["CABLE_LENGTH"] == {root_group: {"Ethernet108": "300m"}}
        if outcome == "cable-deletion":
            assert commands == [
                ["sonic-db-cli", "CONFIG_DB", "HDEL", "CABLE_LENGTH|AZURE", "Ethernet100", "Ethernet101"]]
            assert writes == [
                {"PORT": {"Ethernet100": None, "Ethernet101": None}},
                {"PORT": expected},
            ]
        else:
            assert not commands
            assert writes == [
                {"CABLE_LENGTH": {"AZURE": None}, "PORT": {"Ethernet100": None, "Ethernet101": None}},
                {"PORT": expected},
            ]
        assert running["MGMT_INTERFACE"] == original["MGMT_INTERFACE"]
        assert running["PORT"]["Ethernet108"] == original["PORT"]["Ethernet108"]
    else:
        if outcome == "failure":
            message = "Native dynamic port breakout failed for Ethernet100, Ethernet101: Native API returned failure"
        elif outcome == "asic-delete-timeout":
            message = "Native dynamic port breakout failed for Ethernet100, Ethernet101: Ports are present in ASIC DB"
        elif outcome == "invalid-port":
            message = "Native PORT YANG validation failed"
        elif outcome == "invalid-cable":
            message = "Native CABLE_LENGTH YANG validation failed"
        elif outcome in ("foreign-cable-field", "foreign-cable-group"):
            message = "Unrelated native cable"
        elif outcome == "cable-delete-error":
            message = r"Native cable field deletion failed \(rc 1\): injected delete failure"
        elif outcome in ("management-port", "undeclared-management"):
            message = "Refusing to omit management"
        else:
            message = "Unmodeled"
        with pytest.raises(ValueError, match=message):
            operation.native_breakout({"Ethernet100": {}, "Ethernet101": {}}, expected)
        assert bool(calls) is (outcome in (
            "failure", "foreign-cable-field", "foreign-cable-group", "cable-delete-error", "asic-delete-timeout"))
        assert not writes
        if outcome == "cable-delete-error":
            assert len(commands) == 1
        else:
            assert not commands
    if outcome not in ("cable-deletion", "cable-group-deletion"):
        assert running == original


@pytest.mark.parametrize("dependency", ["interface", "acl", "vlan", "pfc", "nonuniform"])
def test_native_fanout_unsafe_dependencies_fail_before_any_cage_changes(native_fanout_operation, dependency):
    """Reject foreign consumers and nonnative policies before the first destructive native call."""
    case = native_fanout_operation
    if dependency == "interface":
        case.tables["INTERFACE"]["Ethernet100"] = {}
    elif dependency == "acl":
        case.tables["ACL_TABLE"]["shared"] = {"ports": ["Ethernet100", "Ethernet108"]}
    elif dependency == "vlan":
        case.tables["VLAN_MEMBER"]["Vlan999|Ethernet100"] = {"tagging_mode": "tagged"}
    elif dependency == "pfc":
        for qos in case.tables["PORT_QOS_MAP"].values():
            qos["pfc_enable"] = "3,4"
    else:
        case.tables["PORT_QOS_MAP"]["Ethernet101"]["tc_to_queue_map"] = "foreign"
    with pytest.raises(ValueError, match="Refusing|unrelated|lossy|nonuniform"):
        case.operation().apply()
    assert not any(command[0] == "native-breakout" for command in case.calls)


@pytest.mark.parametrize("fault", ["missing", "admin", "speed", "asic-lanes", "asic-an", "startup"])
def test_native_generic_health_rejects_expected_port_drift(native_fanout_operation, fault):
    """Report expected missing/down/incorrect ports even when actual admin-up filtering would hide them."""
    case = native_fanout_operation
    case.operation().apply()
    if fault == "missing":
        del case.tables["PORT"]["Ethernet100"]
    elif fault == "admin":
        case.tables["PORT"]["Ethernet100"]["admin_status"] = "down"
    elif fault == "speed":
        case.tables["PORT"]["Ethernet100"]["speed"] = "25000"
    elif fault == "asic-lanes":
        case.overrides["Ethernet100"] = {"SAI_PORT_ATTR_HW_LANE_LIST": "2:100,101"}
    elif fault == "asic-an":
        case.overrides["Ethernet100"] = {"SAI_PORT_ATTR_AUTO_NEG_MODE": "false"}
    else:
        saved = json.loads(case.startup.read_text(encoding="utf-8"))
        saved["PORT"]["Ethernet100"]["speed"] = "25000"
        case.startup.write_text(json.dumps(saved), encoding="utf-8")
    assert any("Ethernet100" in error for error in case.operation().health_errors())


def test_native_health_uses_single_lane_sdk_identity(native_fanout_operation):
    case = native_fanout_operation
    case.operation().apply()
    for index, (name, port) in enumerate(case.target["ports"].items()):
        if "," in port["lanes"]:
            continue
        rid = "oid:0x{:x}".format(1000 + index)
        case.absent_lane_ports.add(name)
        case.native_maps["LANES"][port["lanes"]] = rid
        case.native_maps["VIDTORID"]["oid:" + name] = rid
        case.native_maps["RIDTOVID"][rid] = "oid:" + name
    assert not case.operation().health_errors()


@pytest.mark.parametrize("fault", [
    "missing-lane", "wrong-lane", "extra-lane", "missing-vid", "missing-reverse",
    "wrong-reverse", "wrong-attribute", "malformed-attribute",
])
def test_native_health_rejects_unproven_single_lane_identity(native_fanout_operation, fault):
    case = native_fanout_operation
    case.operation().apply()
    name, port = next((name, port) for name, port in case.target["ports"].items() if "," not in port["lanes"])
    rid = "oid:0x1234"
    case.absent_lane_ports.add(name)
    case.native_maps["LANES"][port["lanes"]] = rid
    case.native_maps["VIDTORID"]["oid:" + name] = rid
    case.native_maps["RIDTOVID"][rid] = "oid:" + name
    if fault == "missing-lane":
        case.native_maps["LANES"].clear()
    elif fault == "wrong-lane":
        case.native_maps["LANES"] = {"999": rid}
    elif fault == "extra-lane":
        case.native_maps["LANES"]["999"] = rid
    elif fault == "missing-vid":
        case.native_maps["VIDTORID"].clear()
    elif fault == "missing-reverse":
        case.native_maps["RIDTOVID"].clear()
    elif fault == "wrong-reverse":
        case.native_maps["RIDTOVID"][rid] = "oid:unrelated"
    else:
        case.absent_lane_ports.remove(name)
        case.overrides[name] = {
            "SAI_PORT_ATTR_HW_LANE_LIST": "1:999" if fault == "wrong-attribute" else None}
    assert any("ASIC" in error and name in error for error in case.operation().health_errors())


def test_native_health_requires_ordered_multilane_evidence(native_fanout_operation):
    case = native_fanout_operation
    case.operation().apply()
    name, port = next((name, port) for name, port in case.target["ports"].items() if "," in port["lanes"])
    rid = "oid:0x1234"
    case.absent_lane_ports.add(name)
    case.native_maps["LANES"].update({lane: rid for lane in port["lanes"].split(",")})
    case.native_maps["VIDTORID"]["oid:" + name] = rid
    case.native_maps["RIDTOVID"][rid] = "oid:" + name
    assert any("ASIC" in error and name in error for error in case.operation().health_errors())


@pytest.mark.parametrize("generic", [False, True])
def test_health_checker_generic_ports_do_not_disappear_when_admin_disabled(generic):
    """Keep the ordinary inactive-port policy while Generic uses its declared expected up ports."""
    unhealthy = type("TestbedUnhealthy", (Exception,), {})
    namespace = load_source_node(".azure-pipelines/testbed_health_check.py", "TestbedHealthChecker", {
        "logger": types.SimpleNamespace(info=lambda *args: None), "TestbedUnhealthy": unhealthy,
    })
    checker = namespace["TestbedHealthChecker"].__new__(namespace["TestbedHealthChecker"])
    for flag in ("is_snappi_testbed", "is_bmc_testbed", "is_ocs_testbed", "is_chassis", "is_multi_asic"):
        setattr(checker, flag, False)
    observed = []
    host = types.SimpleNamespace(
        hostname="dut",
        config_facts=lambda **kwargs: {"ansible_facts": {"PORT": {"Ethernet0": {"admin_status": "down"}}}},
        interface_facts=lambda up_ports: observed.append(up_ports) or {
            "ansible_facts": {"ansible_interface_link_down_ports": up_ports}},
    )
    checker.sonichosts = [host]
    checker.generic_layouts = {"dut": {"config": {"config": {"PORT": {
        "Ethernet0": {"admin_status": "up"}}}}}} if generic else {}
    checker.check_generic_port_layout = lambda _: {"health_errors": []}
    checker.check_result = types.SimpleNamespace(data={}, errmsg=[])
    if generic:
        with pytest.raises(unhealthy):
            checker.check_interface_status_of_up_ports()
        assert observed == [["Ethernet0"]]
    else:
        checker.check_interface_status_of_up_ports()
        assert observed == [[]]


def test_generic_acceptance_rejects_stale_pg_identity():
    def check(condition, message):
        assert condition, message

    validate = load_source_node(
        "tests/platform_tests/test_generic_config.py", "_asic_pg", {"pytest_assert": check})["_asic_pg"]
    state = {
        "counters": {"PORT_NAME": {"Ethernet8": "port-8"}, "PG_NAME": {"Ethernet8:4": "pg-4"},
                     "PG_PORT": {"pg-4": "old-port"}, "PG_INDEX": {"pg-4": "4"}},
        "asic": {"INGRESS_PRIORITY_GROUP": {"pg-4": {"profile": "native-profile"}}},
    }
    with pytest.raises(AssertionError, match="stale ASIC PG"):
        validate(state, "Ethernet8", 4)
    state["counters"]["PG_PORT"]["pg-4"] = "port-8"
    assert validate(state, "Ethernet8", 4) == {"profile": "native-profile"}
    del state["counters"]["PG_NAME"]["Ethernet8:4"]
    with pytest.raises(AssertionError, match="missing or stale ASIC PG"):
        validate(state, "Ethernet8", 4)


@pytest.mark.parametrize("variant", [
    "native-default", "scalar-list", "golden-drift", "startup-drift",
    "planned-autoneg", "planned-advertisement", "planned-fec",
])
def test_generic_layout_checks_declared_fields_without_rejecting_native_defaults(variant):
    source = "tests/platform_tests/test_generic_config.py"
    tree = ast.parse((ROOT / source).read_text())
    tables = ast.literal_eval(next(
        node.value for node in tree.body if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "CONFIG_TABLES" for target in node.targets)))

    def check(condition, message):
        assert condition, message

    namespace = load_source_node(source, "_port_field_value")
    validate = load_source_node(source, "test_generic_layout_phy_and_persistence", {
        "pytest_assert": check, "CONFIG_TABLES": tables,
        "_port_field_value": namespace["_port_field_value"],
    })["test_generic_layout_phy_and_persistence"]
    expected = row("Ethernet0", "0", 100000, admin_status="up", autoneg="on", adv_speeds="100000", fec="none")
    config = {table: {} for table in tables}
    config["PORT"] = {"Ethernet0": dict(expected, dhcp_rate_limit="300")}
    golden = copy.deepcopy(config)
    del golden["PORT"]["Ethernet0"]["dhcp_rate_limit"]
    if variant == "scalar-list":
        config["PORT"]["Ethernet0"]["adv_speeds"] = ["100000"]
    if variant.startswith("planned-"):
        field, value = {
            "planned-autoneg": ("autoneg", "off"),
            "planned-advertisement": ("adv_speeds", "200000"),
            "planned-fec": ("fec", "rs"),
        }[variant]
        config["PORT"]["Ethernet0"][field] = value
        golden["PORT"]["Ethernet0"][field] = value
    state = {
        "layout": {"config": {table: {} for table in ("PORT", "BREAKOUT_CFG", "CABLE_LENGTH", "INTERFACE")},
                   "service_ports": [], "physical_ports": []},
        "config": config, "startup": copy.deepcopy(config), "golden": golden,
    }
    state["layout"]["config"]["PORT"] = {"Ethernet0": expected}
    if variant == "golden-drift":
        golden["PORT"]["Ethernet0"]["dhcp_rate_limit"] = "400"
    elif variant == "startup-drift":
        state["startup"]["PORT"]["Ethernet0"]["adv_speeds"] = "200000"
    if variant in ("native-default", "scalar-list"):
        validate(state)
    else:
        with pytest.raises(AssertionError, match="changed|differs"):
            validate(state)


def test_generic_acceptance_rejects_unqualified_high_speed_links():
    def check(condition, message):
        assert condition, message

    validate = load_source_node(
        "tests/platform_tests/test_generic_config.py", "test_generic_link_readiness",
        {"pytest_assert": check})["test_generic_link_readiness"]
    state = {
        "config": {"PORT": {"Ethernet0": {"speed": "400000"}, "Ethernet8": {"speed": "100000"}}},
        "layout": {"service_ports": []},
        "ports": {"Ethernet0": {"netdev_oper_status": "down"},
                  "Ethernet8": {"netdev_oper_status": "up", "speed": "100000"}},
    }
    with pytest.raises(AssertionError, match="configured 400000, oper down"):
        validate(state)
    state["ports"]["Ethernet0"].update(netdev_oper_status="up", speed="100000")
    with pytest.raises(AssertionError, match="configured 400000, oper up/100000"):
        validate(state)
    state["ports"]["Ethernet0"]["speed"] = "400000"
    validate(state)


def test_existing_peer_speed_is_not_silently_changed(inputs):
    inputs[3]["Ethernet2"]["speed"] = "25000"
    result = layout.generate_port_config(*inputs)
    assert result["config"]["PORT"]["Ethernet2"]["speed"] == "50000"
    assert result["config"]["PORT"]["Ethernet2"]["admin_status"] == "up"
    assert result["port_vlan_map"] == {0: 200, 1: 201}
    assert result["physical_ports"] == ["Ethernet0", "Ethernet1"]


@pytest.mark.parametrize("base_lanes", [None, "0,1,2,3", "1,0"])
def test_same_name_and_speed_cannot_hide_unknown_or_changed_lane_mapping(base_lanes):
    base = {"Ethernet0": row("Ethernet0", base_lanes, 100000)}
    cages = {"Ethernet0": [{"mode": "1x100G", "ports": {"Ethernet0": row("Ethernet0", "0,1", 100000)}}]}
    result = layout.generate_port_config(cages, "100000 5m", base, {"Ethernet0": {"speed": "100000"}}, {0: 200})
    assert result["port_vlan_map"] == {}
    assert result["physical_ports"] == []
    assert result["config"]["PORT"]["Ethernet0"]["admin_status"] == "up"


def test_target_speed_comes_from_graph_not_obsolete_base_speed(inputs):
    inputs[2]["Ethernet2"]["speed"] = "25000"
    assert layout.generate_port_config(*inputs)["config"]["PORT"]["Ethernet2"]["speed"] == "50000"


def test_each_mode_gets_all_cables_when_same_speed_ports_are_interleaved():
    cages = {
        "first": [{"mode": "1x100G", "ports": {"Ethernet0": row("Ethernet0", "0,1", 100000)}}],
        "second": [{"mode": "1x100G", "ports": {"Ethernet4": row("Ethernet4", "4,5", 100000)}}],
        "split": [{"mode": "2x100G", "ports": {
            "Ethernet2": row("Ethernet2", "2", 100000), "Ethernet6": row("Ethernet6", "3", 100000)}}],
    }
    base = {name: copy.deepcopy(port) for choices in cages.values() for name, port in choices[0]["ports"].items()}
    connections = {name: {"speed": "100000"} for name in base}
    result = layout.generate_port_config(cages, "100000 5m\n100000 10m", base, connections, dict(enumerate(range(4))))
    lengths = result["config"]["CABLE_LENGTH"]["AZURE"]
    assert {lengths[name] for name in ("Ethernet0", "Ethernet4")} == {"5m", "10m"}
    assert {lengths[name] for name in ("Ethernet2", "Ethernet6")} == {"5m", "10m"}


def test_minimum_count_cannot_be_reduced_to_fit(inputs):
    with pytest.raises(ValueError, match="available data cages"):
        layout.generate_port_config(*inputs, min_subports=3)


def test_sparse_base_indices_are_remapped_to_generated_port_order():
    base = {name: row(name, str(index), 25000) for index, name in enumerate(
        ["Ethernet0", "Ethernet4", "Ethernet10", "Ethernet11"])}
    base["Ethernet0"]["lanes"] = "8,3"
    base["Ethernet10"]["lanes"] = "1,7"
    cages = {
        "Ethernet0": [{"mode": "1x50G", "ports": {"Ethernet0": row("Ethernet0", "8,3", 50000)}}],
        "Ethernet10": [{"mode": "1x50G", "ports": {"Ethernet10": row("Ethernet10", "1,7", 50000)}}],
    }
    connections = {name: {"speed": "50000"} for name in ("Ethernet0", "Ethernet10")}
    result = layout.generate_port_config(cages, "50000 5m\n50000 10m", base, connections, {"0": 221, "2": 332})
    assert result["port_vlan_map"] == {0: 221, 1: 332}
    assert result["config"]["PORT"]["Ethernet10"]["lanes"] == "1,7"
    namespace = load_source_node("ansible/library/port_alias.py", "SonicPortAliasMap", {"PORT_STR": "Ethernet"})
    mapper = namespace["SonicPortAliasMap"].__new__(namespace["SonicPortAliasMap"])
    mapper.ports = dict(reversed(list(result["config"]["PORT"].items())))
    maps = mapper.get_portmap()
    assert [maps[4][alias] for alias, _ in maps[0]] == ["Ethernet0", "Ethernet10"]


def test_search_backtracks_without_lowering_coverage():
    domains = [["a-flex", "b", "c"], ["b", "c"], ["a-flex", "d"], ["d", "e"], ["d", "e"]]
    base = {"Ethernet{}".format(index): row("Ethernet{}".format(index), str(index), 100000)
            for index in range(5)}
    cages = {name: [{"mode": mode, "ports": {name: base[name]}} for mode in domains[index]]
             for index, name in enumerate(base)}
    connections = {name: {"speed": "100000"} for name in base}
    selected = layout.select_modes(cages, {100000: ["5m"]}, connections, base, dict(enumerate(range(200, 205))))
    assert {choice["mode"] for choice in selected.values()} == {"a-flex", "b", "c", "d", "e"}
    assert selected["Ethernet2"]["mode"] == "a-flex"
    with pytest.raises(ValueError, match="budget exceeded"):
        layout.select_modes(cages, {100000: ["5m"]}, connections, base, dict(enumerate(range(5))), max_nodes=1)


def test_single_lane_auxiliary_ports_do_not_inflate_data_port_demands(inputs):
    cages, lookup, base, connections, vlans = copy.deepcopy(inputs)
    base["Ethernet9"] = row("Ethernet9", "9", 10000)
    cages["Ethernet9"] = [{"mode": "1x10G", "ports": {"Ethernet9": base["Ethernet9"]}}]
    connections["Ethernet9"] = {"speed": "10000"}
    vlans[3] = 900
    result = layout.generate_port_config(cages, lookup + "10000 5m\n10000 10m\n", base, connections, vlans)
    assert result["config"]["PORT"]["Ethernet9"]["speed"] == "10000"
    assert result["port_vlan_map"][3] == 900


@pytest.mark.parametrize("lookup", ["", "not-a-speed 5m", "0 5m", "100000"])
def test_invalid_lookup_does_not_produce_configuration(lookup):
    with pytest.raises(ValueError):
        layout.read_lookup(lookup)


def test_canonical_parser_owns_alternate_speeds_and_optional_attributes():
    class Parser:
        def __init__(self, cage, mode, properties):
            self._breakout_mode_entry = [types.SimpleNamespace(supported_speed={10000, 25000}, default_speed=25000)]

        def get_config(self):
            return {"Ethernet37": row("Ethernet37", "91,4", self._breakout_mode_entry[0].default_speed, subport="2")}

    platform = {"interfaces": {"cage-with-no-number": {"breakout_modes": {"opaque-mode": []}}}}
    variants = layout.expand_modes(platform, Parser)
    assert [choice["ports"]["Ethernet37"]["speed"] for choice in variants["cage-with-no-number"]] == ["10000", "25000"]
    assert all(choice["ports"]["Ethernet37"]["lanes"] == "91,4" for choice in variants["cage-with-no-number"])
    assert all(choice["ports"]["Ethernet37"]["subport"] == "2" for choice in variants["cage-with-no-number"])
    with pytest.raises(ValueError, match="no interface capabilities"):
        layout.expand_modes({"interfaces": {}}, Parser)


def load_source_node(path, name, extra=None):
    """Run actual source bodies without importing POSIX-only Ansible/SONiC modules."""
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    namespace = dict(os=os, re=re, sys=sys, json=json, yaml=yaml, ipaddress=ipaddress,
                     itertools=itertools, defaultdict=defaultdict, deepcopy=copy.deepcopy, copy=copy,
                     SafeLoader=yaml.SafeLoader, tempfile=tempfile)
    for item in tree.body:
        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
            try:
                namespace[item.targets[0].id] = ast.literal_eval(item.value)
            except ValueError:
                pass
    namespace.update(extra or {})
    node = next(item for item in tree.body if isinstance(item, (ast.ClassDef, ast.FunctionDef)) and item.name == name)
    helpers = [item for item in tree.body if isinstance(item, ast.FunctionDef)
               and item.name in ("parse_vm_vlan_port", "parse_host_interfaces", "parse_console_interface")]
    exec(compile(ast.Module(body=helpers + [node], type_ignores=[]), str(ROOT / path), "exec"), namespace)
    return namespace


@pytest.mark.parametrize("returncode,current", [(0, {"Ethernet9": {"speed": "10000"}}), (1, {}), (0, {})])
def test_generic_alias_entry_reads_running_ports_before_calculation(returncode, current):
    observed = {}

    def fail_json(**kwargs):
        raise ValueError(kwargs["msg"])

    def run_command(command):
        assert command == ["sonic-cfggen", "-d", "--var-json", "PORT"]
        return returncode, json.dumps(current), "read failed" if returncode else ""

    class Alias:
        def __init__(self, hwsku):
            assert hwsku == "Example"

        def generate_config(self, connections, vlans, minimum, current_ports):
            observed["current"] = current_ports
            return {"service_ports": ["Ethernet9"]}

    module = types.SimpleNamespace(
        params={"generate_config": True, "hwsku": "Example", "device_conn": {}, "vlan_map": {}, "min_subports": 0},
        run_command=run_command, fail_json=fail_json,
        exit_json=lambda **kwargs: observed.update(kwargs))
    namespace = load_source_node("ansible/library/port_alias.py", "main", {
        "AnsibleModule": lambda **kwargs: module, "SonicPortAliasMap": Alias})
    if returncode or not current:
        with pytest.raises(ValueError, match="running ports|Running PORT"):
            namespace["main"]()
        assert "current" not in observed
    else:
        namespace["main"]()
        assert observed["current"] == current
        assert observed["ansible_facts"]["port_config"]["service_ports"] == ["Ethernet9"]


def test_supplied_port_table_uses_the_existing_alias_module(inputs):
    result = layout.generate_port_config(*inputs)
    namespace = load_source_node("ansible/library/port_alias.py", "SonicPortAliasMap")
    supplied = namespace["SonicPortAliasMap"]("Example", result["config"]["PORT"])
    aliases, _, _, names, _, speeds, *_ = supplied.get_portmap()
    assert [alias for alias, _ in aliases] == ["alias-Ethernet0", "alias-Ethernet1", "alias-Ethernet2"]
    assert names["Ethernet2"] == "alias-Ethernet2"
    assert speeds["alias-Ethernet2"] == "50000"
    assert supplied.speed_is_platform_default is False


def test_ordinary_json_alias_lookup_keeps_platform_default_speed_flag():
    ports = {"Ethernet6": row("Ethernet6", "19,2", 50000)}
    namespace = load_source_node("ansible/library/port_alias.py", "SonicPortAliasMap",
                                 {"parse_platform_json_file": lambda *args: (ports, {}, {})})
    ordinary = namespace["SonicPortAliasMap"]("Example")
    result = ordinary._get_portmap_from_json("platform.json")
    assert result[3] == {"Ethernet6": "alias-Ethernet6"}
    assert ordinary.speed_is_platform_default is True


@pytest.mark.parametrize("json_hwsku", [False, True])
def test_existing_alias_module_generates_from_explicit_installed_sources(tmp_path, monkeypatch, inputs, json_hwsku):
    cages, lookup, base, connections, vlans = inputs
    capabilities = {"interfaces": {cage: {"breakout_modes": {
        choice["mode"]: choice["ports"] for choice in choices}} for cage, choices in cages.items()}}
    namespace = load_source_node("ansible/library/port_alias.py", "SonicPortAliasMap", {
        "expand_modes": layout.expand_modes, "generate_port_config": layout.generate_port_config,
        "parse_platform_json_file": object(),
    })
    namespace["FILE_PATH"] = str(tmp_path)
    namespace["MACHINE_CONF"] = str(tmp_path / "no-machine-conf")
    platform_dir = tmp_path / namespace["KVM_PLATFORM"]
    hwsku_dir = platform_dir / "Example"
    hwsku_dir.mkdir(parents=True)
    (platform_dir / "platform.json").write_text(json.dumps(capabilities), encoding="utf-8")
    (hwsku_dir / "pg_profile_lookup.ini").write_text(lookup, encoding="utf-8")
    (hwsku_dir / "port_config.ini").write_text(layout.render_port_config(base), encoding="utf-8")
    if json_hwsku:
        (hwsku_dir / "hwsku.json").write_text('{"interfaces": {}}', encoding="utf-8")
    observed = {}

    class Parser:
        def __init__(self, cage, mode, properties):
            self.ports = properties["breakout_modes"][mode]
            self._breakout_mode_entry = [types.SimpleNamespace(
                supported_speed={int(next(iter(self.ports.values()))["speed"])}, default_speed=0)]

        def get_config(self):
            return self.ports

    def get_port_config(**kwargs):
        observed.update(kwargs)
        return base, {}, {}

    parser_module = types.ModuleType("portconfig")
    parser_module.BreakoutCfg = Parser
    parser_module.get_port_config = get_port_config
    monkeypatch.setitem(sys.modules, "portconfig", parser_module)
    result = namespace["SonicPortAliasMap"]("Example").generate_config(connections, vlans, 0)
    expected_path = platform_dir / "platform.json" if json_hwsku else hwsku_dir / "port_config.ini"
    assert observed["port_config_file"] == str(expected_path)
    assert observed["hwsku"] == "Example"
    assert result["config"] == layout.generate_port_config(*inputs)["config"]
    assert result["hwsku"] == "Example"


@pytest.mark.parametrize("document_format", ["yaml", "json"])
def test_generated_topology_is_consumed_by_existing_readers(tmp_path, inputs, document_format):
    result = layout.generate_port_config(*inputs)
    vars_dir = tmp_path / "vars"
    vars_dir.mkdir()
    template = yaml.safe_load((ROOT / "ansible/vars/topo_generic.yml").read_text(encoding="utf-8"))
    (vars_dir / "topo_generic.yml").write_text(yaml.safe_dump(template), encoding="utf-8")
    generated = copy.deepcopy(template)
    generated["topology"]["host_interfaces"] = [0, 2]
    generated["topology"]["DUT"]["port_config"] = result
    generated["topology"]["DUT"]["vlan_configs"]["one_vlan_a"]["Vlan1000"]["intfs"] = [0, 2]
    contents = yaml.safe_dump(generated) if document_format == "yaml" else json.dumps(generated)
    (vars_dir / "topo_generic_example.yml").write_text(contents, encoding="utf-8")
    (vars_dir / "topo_t0.yml").write_text("topology:\n  host_interfaces: [1]\n", encoding="utf-8")
    namespace = load_source_node("ansible/library/topo_facts.py", "ParseTestbedTopoinfo")
    namespace["VARS_PATH"] = str(vars_dir) + os.sep
    parsed, _ = namespace["ParseTestbedTopoinfo"]().get_topo_config("generic", "Example", "example", [], "fixed")
    assert parsed["host_interfaces_by_dut"] == [[0, 2]]
    assert parsed["dut_type"] == "ToRRouter"
    assert parsed["DUT"]["port_config"]["config"] == result["config"]

    namespace = load_source_node("tests/common/testbed.py", "TestbedInfo")
    reader = namespace["TestbedInfo"].__new__(namespace["TestbedInfo"])
    reader.TOPOLOGY_FILEPATH = "vars"
    reader.testbed_filename = str(tmp_path / "testbed.yaml")
    reader.testbed_topo = {
        name: {"topo": topo} for name, topo in
        [("example", "generic"), ("unprepared", "generic"), ("ordinary", "t0")]}
    reader.parse_topo()
    assert reader.testbed_topo["example"]["topo"]["ptf_map"] == {"0": {"0": 0, "2": 2}}
    assert reader.testbed_topo["unprepared"]["topo"]["ptf_map"] == {}
    assert reader.testbed_topo["ordinary"]["topo"]["ptf_map"] == {"0": {"1": 1}}

    missing = object()
    cached = types.SimpleNamespace(testbed_topo={
        "example": {"topo": {"type": "generic", "ptf_map": {"0": {"999": 999}}}}})
    writes = []
    constructions = []

    def construct(filename):
        constructions.append(filename)
        return reader

    cached_data = types.SimpleNamespace(
        NOTEXIST=missing, read=lambda *args: cached, write=lambda *args: writes.append(args))
    namespace = load_source_node("tests/conftest.py", "get_tbinfo", {
        "cache": cached_data, "TestbedInfo": construct})
    options = {"--testbed": "example", "--testbed_file": str(tmp_path / "testbed.yaml")}
    request = types.SimpleNamespace(config=types.SimpleNamespace(getoption=lambda name: options[name]))
    _, selected = namespace["get_tbinfo"](request)
    assert selected["topo"]["ptf_map"] == {"0": {"0": 0, "2": 2}}
    assert len(constructions) == 1 and not writes
    (vars_dir / "topo_generic_example.yml").unlink()
    with pytest.raises(ValueError, match="run add-topo first"):
        namespace["get_tbinfo"](request)
    options["--testbed"] = "ordinary"
    cached_data.read = lambda *args: missing
    _, selected = namespace["get_tbinfo"](request)
    assert selected["topo"]["ptf_map"] == {"0": {"1": 1}}
    assert len(writes) == 1


@pytest.mark.parametrize("alias_collision", [False, True])
def test_generic_routed_interfaces_reach_minigraph_with_correct_names(inputs, alias_collision):
    config = layout.generate_port_config(*inputs)
    template = (ROOT / "ansible/templates/minigraph_dpg.j2").read_text(encoding="utf-8")
    start = template.index("{% if topo == 'generic' %}")
    end = template.index("{% for index in range(vms_number) %}", start)
    snippet = template[start:end]
    aliases = {name: row["alias"] for name, row in config["config"]["PORT"].items()}
    rendered = Environment(undefined=StrictUndefined).from_string(
        '<root xmlns:i="http://www.w3.org/2001/XMLSchema-instance">' + snippet + "</root>").render(
            topo="generic", port_config=config, port_name_map=aliases,
            hwsku_has_alias_name_collision=alias_collision)
    document = ET.fromstring(rendered)
    observed = {(node.find("AttachTo").text, node.find("Prefix").text)
                for node in document.findall("IPInterface")}
    expected = {(aliases[name] if alias_collision else name, prefix)
                for name, prefix in (key.split("|", 1) for key in config["config"]["INTERFACE"] if "|" in key)}
    assert observed == expected and len(observed) == 4


@pytest.fixture
def native_qos(tmp_path):
    platform = tmp_path / "device"
    platform.mkdir()
    buffers = """
{%- if cable_length is not defined %}
{%- macro cable_length(port) %}0m{% endmacro %}
{%- endif %}
{%- set full_lossy = DEVICE_METADATA is defined and
    DEVICE_METADATA.localhost.hwsku | default('') == 'Mellanox-SN5640-C512S2' %}
{
  "CABLE_LENGTH": {"AZURE": {
    {% for port in PORT %}"{{ port }}": "{{ cable_length(port) }}"{% if not loop.last %},{% endif %}{% endfor %}
  }},
  "BUFFER_POOL": {
    "ingress_lossless_pool": {"size": "1000000", "type": "ingress", "mode": "dynamic"},
    "egress_lossless_pool": {"size": "2000000", "type": "egress", "mode": "dynamic"},
    "egress_lossy_pool": {"size": "1000000", "type": "egress", "mode": "dynamic"}
  },
  "BUFFER_PROFILE": {
    "ingress_lossy_profile": {"pool": "ingress_lossless_pool", "size": "0", "dynamic_th": "7"},
    "egress_lossy_profile": {"pool": "egress_lossy_pool", "size": "9216", "dynamic_th": "7"}
    {% if not full_lossy %},
    "egress_lossless_profile": {"pool": "egress_lossless_pool", "size": "0", "dynamic_th": "7"},
    {% for port in PORT %}
    "{{ port }}_{{ cable_length(port) }}": {
      "pool": "ingress_lossless_pool", "size": "{{ 2560 if PORT[port].speed == '50000' else 1536 }}",
      "xon": "512", "xoff": "{{ 2048 if PORT[port].speed == '50000' else 1024 }}", "dynamic_th": "0"
    }{% if not loop.last %},{% endif %}
    {% endfor %}
    {% endif %}
  },
  "BUFFER_PG": {
    {% for port in PORT %}
    "{{ port }}|0": {"profile": "ingress_lossy_profile"}
    {% if not full_lossy %},
    "{{ port }}|3-4": {"profile": "{{ port }}_{{ cable_length(port) }}"}
    {% endif %}
    {% if not loop.last %},{% endif %}
    {% endfor %}
  },
  "BUFFER_QUEUE": {
    {% for port in PORT %}
    "{{ port }}|0-7": {"profile": "egress_lossy_profile"}{% if not loop.last %},{% endif %}
    {% endfor %}
  }
}
"""
    qos = """
{
  "TC_TO_PRIORITY_GROUP_MAP": {"AZURE": {
    {% for index in range(8) %}"{{ index }}": "0"{% if not loop.last %},{% endif %}{% endfor %}
  }},
  "PFC_PRIORITY_TO_PRIORITY_GROUP_MAP": {"AZURE": {"3": "3", "4": "4"}},
  "TC_TO_QUEUE_MAP": {"AZURE": {
    {% for index in range(8) %}"{{ index }}": "{{ index }}"{% if not loop.last %},{% endif %}{% endfor %}
  }},
  "MAP_PFC_PRIORITY_TO_QUEUE": {"AZURE": {
    {% for index in range(8) %}"{{ index }}": "{{ index }}"{% if not loop.last %},{% endif %}{% endfor %}
  }},
  "PORT_QOS_MAP": {
    {% for port in PORT %}
    "{{ port }}": {"dscp_to_tc_map": "AZURE", "tc_to_pg_map": "AZURE",
                  "tc_to_queue_map": "AZURE", "pfc_enable": ""}
    {% if not loop.last %},{% endif %}
    {% endfor %}
  }
}
"""
    for hwsku in ("Example", "Mellanox-SN5640-C512S2"):
        folder = platform / hwsku
        folder.mkdir()
        (folder / "buffers.json.j2").write_text(buffers, encoding="utf-8")
        (folder / "qos.json.j2").write_text(qos, encoding="utf-8")
        (folder / "pg_profile_lookup.ini").write_text(
            "25000 5m 1024 512 1024 0\n25000 10m 1024 512 1024 0\n50000 5m 1024 512 2048 0\n",
            encoding="utf-8")
    version = tmp_path / "sonic_version.yml"
    version.write_text("asic_type: mellanox\n", encoding="utf-8")

    def render(command):
        assert command[0] == "sonic-cfggen" and "-d" not in command
        source = Path(command[command.index("-j") + 1])
        config = json.loads(source.read_text(encoding="utf-8"))
        assert "DEVICE_NEIGHBOR" not in config
        environment = Environment(
            loader=FileSystemLoader([command[command.index("-T") + 1], str(source.parent)]),
            undefined=StrictUndefined)
        for index, value in enumerate(command):
            if value == "-t":
                template, destination = command[index + 1].rsplit(",", 1)
                rendered = environment.from_string(Path(template).read_text(encoding="utf-8")).render(config)
                Path(destination).write_text(rendered, encoding="utf-8")
        return 0, "", ""

    return types.SimpleNamespace(
        render=render, platform=platform, version=version,
        device_info=types.SimpleNamespace(
            is_supervisor=lambda: False,
            get_paths_to_platform_and_hwsku_dirs=lambda: (str(platform), None),
            get_sonic_version_file=lambda: str(version)))


@pytest.mark.parametrize("generic,full_lossy,preserve_service", [
    (False, False, False), (True, False, False), (True, True, False), (True, False, True)])
def test_golden_generation_merges_ports_before_native_port_updates(
        tmp_path, inputs, generic, full_lossy, preserve_service, native_qos):
    result = layout.generate_port_config(*inputs)
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule", {
        "is_full_lossy_hwsku": lambda hwsku: hwsku == "Mellanox-SN5640-C512S2",
        "multi_asic": types.SimpleNamespace(is_multi_asic=lambda: False),
        "device_info": native_qos.device_info,
    })
    namespace["GOLDEN_CONFIG_DB_PATH"] = str(tmp_path / "golden.json")
    namespace["GOLDEN_CONFIG_DB_PATH_ORI"] = str(tmp_path / "original.json")
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.topo_name = "generic" if generic else "t0"
    generator.hwsku = "Mellanox-SN5640-C512S2" if full_lossy else "Example"
    generator.port_config = result["config"] if generic else {}
    generator.port_config_file = str(tmp_path / "generated ports.ini") if generic else None
    generator.service_ports = ["Ethernet0"] if preserve_service else []
    generator.port_override_from_links = False
    generator.mx_upgrade = False
    generator.is_lit_mode = True
    generator.macsec_profile = None
    original_config = copy.deepcopy(generator.port_config)
    if generic:
        generator.port_config["PORT"]["Ethernet0"]["fec"] = "rs"
        if preserve_service:
            generator.port_config["PORT"]["Ethernet0"].update(autoneg="on", adv_speeds="25000", link_training="off")
        original_config = copy.deepcopy(generator.port_config)
    native_ports = {
        "Ethernet0": {"autoneg": "off", "fec": "none", "speed": "123", "lanes": "obsolete"},
        "Ethernet2": {"autoneg": "on"},
        "Ethernet9999": {"autoneg": "on", "fec": "rs"},
    }

    def update_ports(config):
        parsed = json.loads(config)
        if generic:
            expected = copy.deepcopy(result["config"]["PORT"])
            if not preserve_service:
                expected["Ethernet0"].update(autoneg="off", fec="none")
            expected["Ethernet2"]["autoneg"] = "on"
            assert parsed["PORT"] == expected
            parsed["PORT"]["Ethernet0"]["link_training"] = "on"
        return json.dumps(parsed)

    generator.apply_link_training_from_device_conn = update_ports
    for name in ("update_dns_config", "update_zebra_nexthop_config",
                 "update_swss_zmq_config", "update_ip_decap_config"):
        setattr(generator, name, lambda config: config)
    generator.check_version_for_bmp = lambda: False
    generator.has_otel_image = lambda: False
    generator.is_bmc_device = lambda: False
    native_config = {
        "DEVICE_METADATA": {"localhost": {"hwsku": generator.hwsku, "default_pfcwd_status": "enable"}},
        "DEVICE_NEIGHBOR": {},
        "PORT": native_ports,
        "VLAN": {"Vlan1000": {"vlanid": "1000"}},
        "VLAN_MEMBER": {"Vlan1000|Ethernet0": {"tagging_mode": "untagged"}},
        "VLAN_INTERFACE": {"Vlan1000|192.168.0.1/21": {}},
    }
    commands = []

    def run_command(command):
        commands.append(command)
        if "-T" in command:
            return native_qos.render(command)
        return 0, json.dumps(native_config), ""

    generator.module = types.SimpleNamespace(
        exit_json=lambda **kwargs: None,
        run_command=run_command)
    generator.generate()
    written = json.loads((tmp_path / "golden.json").read_text(encoding="utf-8"))
    assert written["DEVICE_METADATA"]["localhost"]["hwsku"] == generator.hwsku
    if generic:
        assert commands[0][-2:] == ["-p", generator.port_config_file]
        assert all(written[table] == native_config[table] for table in ("VLAN", "VLAN_MEMBER", "VLAN_INTERFACE"))
        assert written["DEVICE_NEIGHBOR"] == {}
        assert written["INTERFACE"] == result["config"]["INTERFACE"]
        if preserve_service:
            assert written["PORT"]["Ethernet0"] == original_config["PORT"]["Ethernet0"]
        else:
            assert written["PORT"]["Ethernet0"]["link_training"] == "on"
        assert written["CABLE_LENGTH"] == result["config"]["CABLE_LENGTH"]
        for port, length in result["config"]["CABLE_LENGTH"]["AZURE"].items():
            if port in generator.service_ports:
                continue
            profile = "pg_lossless_{}_{}_profile".format(result["config"]["PORT"][port]["speed"], length)
            assert profile in written["BUFFER_PROFILE"]
            assert port + "|3-4" not in written["BUFFER_PG"]
            assert written["PORT_QOS_MAP"][port]["pfc_enable"] == ""
        assert written["PORT_QOS_MAP"]
        assert generator.port_config == original_config
        assert written["DEVICE_METADATA"]["localhost"]["default_pfcwd_status"] == (
            "disable" if full_lossy else "enable")
    else:
        assert "PORT" not in written
        assert "VLAN" not in written
        assert len(commands) == 1


@pytest.fixture
def native_lossy_config(inputs):
    config = copy.deepcopy(layout.generate_port_config(*inputs)["config"])
    config["PORT"]["Ethernet9"] = row("Ethernet9", "9", 10000, admin_status="up", autoneg="off")
    config["CABLE_LENGTH"]["AZURE"]["Ethernet9"] = "5m"
    config["BUFFER_POOL"] = {
        "ingress_lossless_pool": {"size": "2000000", "mode": "dynamic", "type": "ingress"},
        "egress_lossless_pool": {"size": "2000000", "mode": "dynamic", "type": "egress"},
        "egress_lossy_pool": {"size": "2000000", "mode": "dynamic", "type": "egress"},
    }
    config["BUFFER_PROFILE"] = {
        "ingress_lossy_profile": {"size": "0", "pool": "ingress_lossless_pool", "dynamic_th": "7"},
        "egress_lossy_profile": {"size": "9216", "pool": "egress_lossy_pool", "dynamic_th": "7"},
    }
    config["BUFFER_PG"] = {
        name + "|0-7": {"profile": "ingress_lossy_profile"} for name in config["PORT"]
    }
    config["BUFFER_QUEUE"] = {
        name + "|0-7": {"profile": "egress_lossy_profile"} for name in config["PORT"]
    }
    config["TC_TO_PRIORITY_GROUP_MAP"] = {"AZURE": {str(index): "0" for index in range(8)}}
    config["PFC_PRIORITY_TO_PRIORITY_GROUP_MAP"] = {"AZURE": {"3": "3", "4": "4"}}
    config["TC_TO_QUEUE_MAP"] = {"AZURE": {str(index): str(index) for index in range(8)}}
    config["MAP_PFC_PRIORITY_TO_QUEUE"] = copy.deepcopy(config["TC_TO_QUEUE_MAP"])
    config["PORT_QOS_MAP"] = {
        name: {"tc_to_pg_map": "AZURE", "tc_to_queue_map": "AZURE", "pfc_enable": ""}
        for name in config["PORT"]
    }
    lookup = ("25000 5m 1024 512 1024 0\n25000 10m 1024 512 1024 0\n"
              "50000 5m 1024 512 2048 0\n10000 5m 1024 512 1024 0 128\n")
    return config, lookup


@pytest.fixture
def lossless_generator(native_lossy_config):
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule")
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.service_ports = ["Ethernet9"]
    generator.generic_headroom_limits = {name: 0 for name in native_lossy_config[0]["PORT"]}
    return generator


def test_generic_lossless_uses_actual_per_port_limits_and_distributes_single_pgs(
        native_lossy_config, lossless_generator):
    native, _ = native_lossy_config
    examples = ([(100000, "1000m", 258432)] * 54
                + [(200000, "1000m", 517056), (200000, "1000m", 1034112)]
                + [(400000, "1000m", 1034112)] * 4
                + [(100000, "5m", 258432)])
    for table in ("PORT", "BUFFER_PG", "BUFFER_QUEUE", "PORT_QOS_MAP"):
        native[table] = {key: value for key, value in native[table].items()
                         if key.split("|", 1)[0] == "Ethernet9"}
    native["CABLE_LENGTH"]["AZURE"] = {"Ethernet9": "5m"}
    limits = {}
    for index, (speed, cable, limit) in enumerate(examples):
        name = "Ethernet" + str(1000 + index)
        native["PORT"][name] = row(name, str(index), speed)
        native["CABLE_LENGTH"]["AZURE"][name] = cable
        native["BUFFER_PG"][name + "|0"] = {"profile": "ingress_lossy_profile"}
        native["BUFFER_QUEUE"][name + "|0-7"] = {"profile": "egress_lossy_profile"}
        native["PORT_QOS_MAP"][name] = copy.deepcopy(native["PORT_QOS_MAP"]["Ethernet9"])
        limits[name] = limit
    native["BUFFER_POOL"]["ingress_lossless_pool"]["size"] = "103732224"
    lookup = ("100000 1000m 19456 19456 177152 0\n"
              "200000 1000m 19456 19456 317440 0\n"
              "400000 1000m 19456 19456 619520 0\n"
              "100000 5m 19456 19456 31744 0\n10000 5m 1024 512 1024 0\n")
    original = copy.deepcopy(native)
    lossless_generator.generic_headroom_limits = limits
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    single, dual, reserved, classes = [], [], 0, {}
    for name in sorted(limits):
        qos = configured["PORT_QOS_MAP"][name]
        selected = qos["pfc_enable"].split(",")
        selector = "-".join(selected)
        profile = configured["BUFFER_PROFILE"][configured["BUFFER_PG"][name + "|" + selector]["profile"]]
        required = len(selected) * int(profile["size"])
        assert required <= limits[name]
        assert (selected == ["3", "4"]) == (2 * int(profile["size"]) <= limits[name])
        (dual if len(selected) == 2 else single).append(name)
        reserved += required
        key = (native["PORT"][name]["speed"], native["CABLE_LENGTH"]["AZURE"][name])
        classes.setdefault(key, set()).update(selected)
        for priority in ("3", "4"):
            expected = priority if priority in selected else "0"
            assert configured["TC_TO_PRIORITY_GROUP_MAP"][qos["tc_to_pg_map"]][priority] == expected
            assert configured["PFC_PRIORITY_TO_PRIORITY_GROUP_MAP"][qos["pfc_to_pg_map"]][priority] == expected
        assert configured["BUFFER_QUEUE"][name + "|3-4"]["profile"] == "generic_egress_lossless_profile"
    assert len(single) == 59 and len(dual) == 2
    assert sum(configured["PORT_QOS_MAP"][name]["pfc_enable"] == "3" for name in single) == 30
    assert all(selected == {"3", "4"} for selected in classes.values())
    assert int(configured["BUFFER_POOL"]["ingress_lossless_pool"]["size"]) + reserved == 103732224
    assert configured["PORT_QOS_MAP"]["Ethernet9"] == native["PORT_QOS_MAP"]["Ethernet9"]
    assert lossless_generator.configure_generic_lossless(configured, lookup) == configured
    assert native == original


@pytest.mark.parametrize("limit,message", [
    (None, "Missing.*headroom.*Ethernet0"),
    (-1, "Invalid.*headroom.*Ethernet0"),
    (1535, "cannot fit.*Ethernet0"),
    (1536, "PG3.*PG4.*25000.*5m"),
])
def test_generic_lossless_rejects_unproven_or_uncoverable_allocations(
        native_lossy_config, lossless_generator, limit, message):
    native, lookup = native_lossy_config
    if limit is None:
        del lossless_generator.generic_headroom_limits["Ethernet0"]
    else:
        lossless_generator.generic_headroom_limits["Ethernet0"] = limit
    with pytest.raises(ValueError, match=message):
        lossless_generator.configure_generic_lossless(native, lookup)


def test_generic_lossless_accounts_for_retained_pg_headroom(native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    native["PORT"]["Ethernet2"]["speed"] = "25000"
    native["CABLE_LENGTH"]["AZURE"]["Ethernet2"] = "5m"
    native["BUFFER_PROFILE"]["retained"] = {
        "size": "512", "xon": "256", "xoff": "256", "pool": "ingress_lossless_pool", "dynamic_th": "0"}
    native["BUFFER_PG"]["Ethernet0|1"] = {"profile": "retained"}
    lossless_generator.generic_headroom_limits["Ethernet0"] = 3072
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    assert configured["PORT_QOS_MAP"]["Ethernet0"]["pfc_enable"] == "3"
    assert configured["PORT_QOS_MAP"]["Ethernet2"]["pfc_enable"] == "3,4"
    assert configured["BUFFER_PG"]["Ethernet0|1"] == {"profile": "retained"}


def test_generic_lossless_bootstrap_does_not_bind_unbudgeted_pgs(native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    lossless_generator.generic_headroom_limits = None
    initialized = lossless_generator.configure_generic_lossless(native, lookup)
    for name in set(native["PORT"]) - {"Ethernet9"}:
        assert initialized["PORT_QOS_MAP"][name]["pfc_enable"] == ""
        assert not any(key.startswith(name + "|") and key.rsplit("|", 1)[1] in ("3", "4", "3-4")
                       for key in initialized["BUFFER_PG"])
        qos = initialized["PORT_QOS_MAP"][name]
        assert initialized["TC_TO_PRIORITY_GROUP_MAP"][qos["tc_to_pg_map"]]["3"] == "0"
    assert initialized["BUFFER_POOL"]["ingress_lossless_pool"] == native["BUFFER_POOL"]["ingress_lossless_pool"]
    lossless_generator.generic_headroom_limits = {name: 0 for name in native["PORT"]}
    finalized = lossless_generator.configure_generic_lossless(initialized, lookup)
    assert all(finalized["PORT_QOS_MAP"][name]["pfc_enable"] == "3,4"
               for name in set(native["PORT"]) - {"Ethernet9"})
    assert lossless_generator.configure_generic_lossless(finalized, lookup) == finalized


@pytest.mark.parametrize("failure", [None, "stale-layout", "missing-limit", "port-not-ready", "write"])
def test_generic_native_lossless_finalization_and_failures(
        tmp_path, native_lossy_config, native_qos, failure):
    native, lookup = native_lossy_config
    golden, original = tmp_path / "golden.json", tmp_path / "original.json"
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule", {
        "device_info": native_qos.device_info,
        "GOLDEN_CONFIG_DB_PATH": str(golden), "GOLDEN_CONFIG_DB_PATH_ORI": str(original),
    })
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.service_ports = ["Ethernet9"]
    generator.hwsku = "Example"
    initialized = generator.configure_generic_lossless(native, lookup)
    for path in (golden, original):
        path.write_text(json.dumps(initialized), encoding="utf-8")
    (native_qos.platform / "Example/pg_profile_lookup.ini").write_text(lookup, encoding="utf-8")
    running = copy.deepcopy(initialized["PORT"])
    ports = set(running) - {"Ethernet9"}
    ready = {"PORT_TABLE|" + name: {"value": {"state": "ok"}} for name in ports}
    limits = {"BUFFER_MAX_PARAM_TABLE|" + name: {"value": {"max_headroom_size": "0"}} for name in ports}
    if failure == "stale-layout":
        running["Ethernet0"]["lanes"] = "obsolete"
    if failure == "missing-limit":
        del limits["BUFFER_MAX_PARAM_TABLE|Ethernet0"]
    if failure == "port-not-ready":
        ready["PORT_TABLE|Ethernet0"]["value"]["state"] = "initializing"
    applied = []

    def run_command(command):
        if command[:4] == ["sonic-cfggen", "-d", "--var-json", "PORT"]:
            return 0, json.dumps(running), ""
        if command[0] == "sonic-db-dump":
            return 0, json.dumps(ready if command[-1] == "PORT_TABLE|*" else limits), ""
        assert command[0] == "sonic-cfggen" and command[-1] == "--write-to-db"
        applied.append(json.loads(Path(command[command.index("-j") + 1]).read_text(encoding="utf-8")))
        return (7, "", "native write failed") if failure == "write" else (0, "", "")

    def fail_json(**kwargs):
        raise ValueError(kwargs["msg"])

    result = {}
    generator.module = types.SimpleNamespace(
        run_command=run_command, fail_json=fail_json,
        exit_json=lambda **kwargs: result.update(kwargs), check_mode=False)
    if failure:
        expected = {"stale-layout": "layout does not match", "missing-limit": "Missing native headroom",
                    "port-not-ready": "not initialized", "write": "native write failed"}[failure]
        with pytest.raises(ValueError, match=expected):
            generator.finalize_generic_lossless()
        assert json.loads(golden.read_text(encoding="utf-8")) == initialized
        assert golden.read_bytes() == original.read_bytes()
        assert not any("BUFFER_PG" in delta or "PORT_QOS_MAP" in delta for delta in applied)
    else:
        generator.finalize_generic_lossless()
        completed = json.loads(golden.read_text(encoding="utf-8"))
        assert golden.read_bytes() == original.read_bytes()
        assert result["changed"] is True
        order = [next(iter(delta)) for delta in applied]
        assert order.index("BUFFER_POOL") < order.index("BUFFER_PG") < order.index("PORT_QOS_MAP")
        for name in ports:
            assert completed["PORT_QOS_MAP"][name]["pfc_enable"] == "3,4"
            assert name + "|3-4" in completed["BUFFER_PG"]
        count = len(applied)
        generator.finalize_generic_lossless()
        assert result["changed"] is False and len(applied) == count


@pytest.mark.parametrize("shared_headroom", [False, True])
def test_traditional_lossless_profiles_close_native_cache_without_changing_service_policy(
        native_lossy_config, lossless_generator, shared_headroom):
    native, lookup = native_lossy_config
    if shared_headroom:
        native["BUFFER_POOL"]["ingress_lossless_pool"]["xoff"] = "65536"
    original = copy.deepcopy(native)
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    reserved = 0
    for name in set(native["PORT"]) - {"Ethernet9"}:
        cable = native["CABLE_LENGTH"]["AZURE"][name]
        profile_name = "pg_lossless_{}_{}_profile".format(native["PORT"][name]["speed"], cable)
        assert configured["BUFFER_PG"][name + "|3-4"]["profile"] == profile_name
        reserved += 2 * int(configured["BUFFER_PROFILE"][profile_name]["size"])
    auxiliary = configured["BUFFER_PROFILE"]["pg_lossless_10000_5m_profile"]
    assert auxiliary["size"] == ("1024" if shared_headroom else "1536")
    assert auxiliary["xon_offset"] == "128"
    assert configured["BUFFER_PG"]["Ethernet9|0-7"] == native["BUFFER_PG"]["Ethernet9|0-7"]
    assert configured["PORT_QOS_MAP"]["Ethernet9"] == native["PORT_QOS_MAP"]["Ethernet9"]
    assert int(configured["BUFFER_POOL"]["ingress_lossless_pool"]["size"]) + reserved == 2000000
    assert configured["BUFFER_POOL"]["ingress_lossless_pool"].get("xoff") == (
        "65536" if shared_headroom else None)
    assert native == original
    assert lossless_generator.configure_generic_lossless(configured, lookup) == configured


def test_traditional_lossless_profiles_repair_existing_unbound_native_cache(
        native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    profile_name = "pg_lossless_25000_5m_profile"
    native["BUFFER_PROFILE"][profile_name] = {
        "pool": "ingress_lossless_pool", "size": "1024",
        "xon": "512", "xoff": "1024", "dynamic_th": "0", "xon_offset": "64",
    }
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    assert configured["BUFFER_PROFILE"][profile_name]["size"] == "1536"
    assert configured["BUFFER_PROFILE"][profile_name]["xon_offset"] == "64"
    assert configured["BUFFER_PG"]["Ethernet0|3-4"]["profile"] == profile_name


@pytest.mark.parametrize("consumer", ["BUFFER_PG", "BUFFER_QUEUE", "BUFFER_PORT_INGRESS_PROFILE_LIST"])
def test_traditional_lossless_profiles_reject_changes_to_retained_native_consumers(
        native_lossy_config, lossless_generator, consumer):
    native, lookup = native_lossy_config
    profile_name = "pg_lossless_25000_5m_profile"
    native["BUFFER_PROFILE"][profile_name] = {
        "pool": "ingress_lossless_pool", "size": "1024",
        "xon": "512", "xoff": "1024", "dynamic_th": "0",
    }
    if consumer == "BUFFER_PORT_INGRESS_PROFILE_LIST":
        native[consumer] = {"Ethernet9": {"profile_list": profile_name}}
    else:
        native[consumer]["Ethernet9|3-4"] = {"profile": "[BUFFER_PROFILE|{}]".format(profile_name)}
    original = copy.deepcopy(native)
    with pytest.raises(ValueError, match="retained native.*" + profile_name):
        lossless_generator.configure_generic_lossless(native, lookup)
    assert native == original


def test_traditional_lossless_profiles_preserve_compatible_retained_native_definition(
        native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    profile_name = "pg_lossless_25000_5m_profile"
    native["BUFFER_PROFILE"][profile_name] = {
        "pool": "[BUFFER_POOL|ingress_lossless_pool]", "size": "1536",
        "xon": "512", "xoff": "1024", "dynamic_th": "0",
    }
    native["BUFFER_PG"]["Ethernet9|3-4"] = {"profile": profile_name}
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    assert configured["BUFFER_PROFILE"][profile_name] == native["BUFFER_PROFILE"][profile_name]
    assert configured["BUFFER_PG"]["Ethernet9|3-4"] == native["BUFFER_PG"]["Ethernet9|3-4"]
    assert configured["PORT_QOS_MAP"]["Ethernet9"] == native["PORT_QOS_MAP"]["Ethernet9"]


def test_traditional_lossless_profiles_close_each_configured_cable_row(
        native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    native["CABLE_LENGTH"]["SECONDARY"] = {"Ethernet9": "30m"}
    lookup += "10000 30m 1024 512 2048 0\n"
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    assert configured["BUFFER_PROFILE"]["pg_lossless_10000_30m_profile"]["size"] == "2560"
    assert configured["BUFFER_PROFILE"]["pg_lossless_10000_5m_profile"]["size"] == "1536"
    assert configured["CABLE_LENGTH"] == native["CABLE_LENGTH"]
    assert configured["BUFFER_PG"]["Ethernet9|0-7"] == native["BUFFER_PG"]["Ethernet9|0-7"]


def test_dynamic_lossless_profiles_keep_explicit_generic_policy_without_native_cache(
        native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    native["DEVICE_METADATA"] = {"localhost": {"buffer_model": "dynamic"}}
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    assert configured["BUFFER_PG"]["Ethernet0|3-4"]["profile"] == "generic_pg_25000_5m_profile"
    assert not any(name.startswith("pg_lossless_") for name in configured["BUFFER_PROFILE"])
    assert configured["PORT_QOS_MAP"]["Ethernet9"] == native["PORT_QOS_MAP"]["Ethernet9"]


def test_traditional_lossless_profiles_reject_missing_auxiliary_cache_lookup(
        native_lossy_config, lossless_generator):
    native, lookup = native_lossy_config
    lookup = "\n".join(line for line in lookup.splitlines() if not line.startswith("10000"))
    with pytest.raises(ValueError, match="Missing lossless buffer lookup for 10000 5m"):
        lossless_generator.configure_generic_lossless(native, lookup)


@pytest.mark.parametrize("cable", ["0m", "None"])
def test_traditional_lossless_profiles_do_not_invent_disabled_auxiliary_cables(
        native_lossy_config, lossless_generator, cable):
    native, lookup = native_lossy_config
    native["CABLE_LENGTH"]["AZURE"]["Ethernet9"] = cable
    configured = lossless_generator.configure_generic_lossless(native, lookup)
    assert not any(name.startswith("pg_lossless_10000_") for name in configured["BUFFER_PROFILE"])
    assert configured["BUFFER_PG"]["Ethernet9|0-7"] == native["BUFFER_PG"]["Ethernet9|0-7"]
    assert configured["PORT_QOS_MAP"]["Ethernet9"] == native["PORT_QOS_MAP"]["Ethernet9"]


def test_generic_lossless_policy_binds_lookup_profiles_and_preserves_auxiliary(native_lossy_config):
    native, lookup = native_lossy_config
    original = copy.deepcopy(native)
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule")
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.service_ports = ["Ethernet9"]
    generator.generic_headroom_limits = {name: 0 for name in native["PORT"]}
    configured = generator.configure_generic_lossless(native, lookup)
    assert native == original
    reserved = 0
    for name in set(native["PORT"]) - {"Ethernet9"}:
        cable = native["CABLE_LENGTH"]["AZURE"][name]
        profile_name = "pg_lossless_{}_{}_profile".format(native["PORT"][name]["speed"], cable)
        assert configured["BUFFER_PG"][name + "|3-4"]["profile"] == profile_name
        profile = configured["BUFFER_PROFILE"][profile_name]
        assert int(profile["size"]) >= int(profile["xon"]) + int(profile["xoff"])
        reserved += 2 * int(profile["size"])
        qos = configured["PORT_QOS_MAP"][name]
        assert qos["pfc_enable"] == "3,4"
        assert configured["TC_TO_PRIORITY_GROUP_MAP"][qos["tc_to_pg_map"]]["3"] == "3"
        assert configured["PFC_PRIORITY_TO_PRIORITY_GROUP_MAP"][qos["pfc_to_pg_map"]]["4"] == "4"
        assert configured["BUFFER_QUEUE"][name + "|3-4"]["profile"] == "generic_egress_lossless_profile"
    assert int(configured["BUFFER_POOL"]["ingress_lossless_pool"]["size"]) + reserved == 2000000
    assert int(configured["BUFFER_POOL"]["egress_lossless_pool"]["size"]) + 2 * 3 * 9216 == 2000000
    assert configured["PORT"]["Ethernet9"] == native["PORT"]["Ethernet9"]
    assert configured["PORT_QOS_MAP"]["Ethernet9"] == native["PORT_QOS_MAP"]["Ethernet9"]
    assert configured["BUFFER_PG"]["Ethernet9|0-7"] == native["BUFFER_PG"]["Ethernet9|0-7"]
    assert configured["BUFFER_QUEUE"]["Ethernet9|0-7"] == native["BUFFER_QUEUE"]["Ethernet9|0-7"]


def test_generic_lossless_policy_rejects_insufficient_native_budget(native_lossy_config):
    native, lookup = native_lossy_config
    native["BUFFER_POOL"]["ingress_lossless_pool"]["size"] = "1"
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule")
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.service_ports = ["Ethernet9"]
    generator.generic_headroom_limits = {name: 0 for name in native["PORT"]}
    with pytest.raises(ValueError, match="ingress_lossless_pool.*budget"):
        generator.configure_generic_lossless(native, lookup)


def test_generic_lossless_policy_repeated_composition_does_not_double_reserve(native_lossy_config):
    native, lookup = native_lossy_config
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule")
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.service_ports = ["Ethernet9"]
    generator.generic_headroom_limits = {name: 0 for name in native["PORT"]}
    first = generator.configure_generic_lossless(native, lookup)
    assert generator.configure_generic_lossless(first, lookup) == first


@pytest.mark.parametrize("port_config_file,override,message", [
    (None, False, "port_config requires port_config_file"),
    ("/etc/sonic/port_config_generic.ini", True,
     "port_config cannot be combined with port_override_from_links"),
])
def test_golden_generation_rejects_ambiguous_port_sources(inputs, port_config_file, override, message):
    def fail_json(**kwargs):
        raise ValueError(kwargs["msg"])

    def module_factory(argument_spec, **kwargs):
        params = {name: spec.get("default") for name, spec in argument_spec.items()}
        params.update(topo_name="generic", port_config=layout.generate_port_config(*inputs)["config"],
                      port_config_file=port_config_file, port_override_from_links=override)
        return types.SimpleNamespace(params=params, fail_json=fail_json)

    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule", {
        "AnsibleModule": module_factory,
        "device_info": types.SimpleNamespace(get_platform_and_hwsku=lambda: ("platform", "Example")),
    })
    with pytest.raises(ValueError, match=message):
        namespace["GenerateGoldenConfigDBModule"]()


def test_ordinary_golden_generation_accepts_an_absent_port_configuration():
    def module_factory(argument_spec, **kwargs):
        params = {name: spec.get("default") for name, spec in argument_spec.items()}
        params.update(topo_name="t0", port_config=None)
        return types.SimpleNamespace(params=params)

    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule", {
        "AnsibleModule": module_factory,
        "device_info": types.SimpleNamespace(get_platform_and_hwsku=lambda: ("platform", "Example")),
    })
    generator = namespace["GenerateGoldenConfigDBModule"]()
    assert generator.port_config is None
    assert generator.service_ports == []


@pytest.mark.parametrize("failure", ["command", "cable-override"])
def test_generic_native_qos_failures_are_reported(tmp_path, inputs, native_qos, failure):
    namespace = load_source_node("ansible/library/generate_golden_config_db.py", "GenerateGoldenConfigDBModule", {
        "device_info": native_qos.device_info,
    })
    generator = namespace["GenerateGoldenConfigDBModule"].__new__(namespace["GenerateGoldenConfigDBModule"])
    generator.hwsku = "Example"
    generator.port_config = layout.generate_port_config(*inputs)["config"]
    generator.service_ports = []
    if failure == "cable-override":
        template = native_qos.platform / "Example/buffers.json.j2"
        template.write_text(
            '{% macro cable_length(port) %}0m{% endmacro %}\n'
            + template.read_text(encoding="utf-8"), encoding="utf-8")

    def fail_json(**kwargs):
        raise ValueError(kwargs["msg"])

    def run_command(command):
        if failure == "command":
            return 7, "", "native render failed"
        return native_qos.render(command)

    generator.module = types.SimpleNamespace(run_command=run_command, fail_json=fail_json)
    expected = "native render failed" if failure == "command" else "replaced generated cable lengths"
    with pytest.raises(ValueError, match=expected):
        generator.generate_generic_qos_config(json.dumps(generator.port_config))


@pytest.mark.parametrize("ipv6", [False, True])
def test_generic_reload_preserves_startup_and_ipv6_transition(ipv6):
    play = yaml.safe_load((ROOT / "ansible/config_sonic_basedon_testbed.yml").read_text(encoding="utf-8"))[0]

    def all_tasks(items):
        for item in items:
            yield item
            yield from all_tasks(item.get("block", []))

    tasks = {task["name"]: task for task in all_tasks(play["tasks"]) if "name" in task}
    environment = Environment(undefined=StrictUndefined)
    environment.filters["bool"] = bool
    context = {"topo": "generic", "deploy": True, "save": False, "use_ipv6_mgmt": ipv6,
               "ansible_host": "192.0.2.1", "ansible_hostv6": "2001:db8::1"}
    reload = tasks["Load generated Generic configuration without changing startup"]
    assert environment.compile_expression(reload["when"])(**context)
    assert reload["command"] == "config reload -y /etc/sonic/golden_config_db.json"
    assert int(environment.from_string(reload["async"]).render(context)) == (300 if ipv6 else 0)
    assert int(environment.from_string(reload["poll"]).render(context)) == (0 if ipv6 else 15)
    copies = [task["copy"] for task in tasks.values() if isinstance(task.get("copy"), dict)]
    assert not any(action.get("dest") == "/etc/sonic/config_db.json" for action in copies)
    assert all(task.get("command") != "config qos reload --no-dynamic-buffer --no-delay"
               for task in tasks.values())
    save = tasks['execute cli "config save -y" to save current minigraph as startup-config']
    assert not environment.compile_expression(save["when"])(**context)
    context["save"] = True
    assert environment.compile_expression(save["when"])(**context)
    for name in ("Use IPv6 management after Generic reload", "Reconnect after Generic IPv6 management transition",
                 "Wait for generated Generic reload to complete"):
        assert bool(environment.compile_expression(tasks[name]["when"])(**context)) is ipv6
    address = tasks["Use IPv6 management after Generic reload"]["set_fact"]["ansible_host"]
    assert environment.from_string(address).render(context) == "2001:db8::1"


@pytest.mark.parametrize("topo,metadata,expected", [
    ("generic", {"default_pfcwd_status": "enable"}, True),
    ("generic", {"default_pfcwd_status": "disable"}, False),
    ("generic", {}, True),
    ("t0", {"default_pfcwd_status": "enable"}, False),
])
def test_generic_reload_starts_pfcwd_from_the_loaded_policy(topo, metadata, expected):
    play = yaml.safe_load((ROOT / "ansible/config_sonic_basedon_testbed.yml").read_text(encoding="utf-8"))[0]

    def all_tasks(items):
        for item in items:
            yield item
            yield from all_tasks(item.get("block", []))

    tasks = {task["name"]: task for task in all_tasks(play["tasks"]) if "name" in task}
    policy = tasks["Read loaded Generic default PFC watchdog policy"]
    finalize = tasks["Finalize Generic PG allocation using native port headroom limits"]
    start = tasks["Start default PFC watchdog for Generic topology"]
    names = list(tasks)
    assert names.index("Wait for generated Generic reload to complete") < names.index(finalize["name"])
    assert names.index(finalize["name"]) < names.index(policy["name"])
    assert names.index(policy["name"]) < names.index(start["name"])
    assert names.index(start["name"]) < names.index(
        'execute cli "config save -y" to save current minigraph as startup-config')
    environment = Environment(undefined=StrictUndefined)
    context = {"topo": topo}

    def selected(task):
        conditions = task["when"] if isinstance(task["when"], list) else [task["when"]]
        return all(environment.compile_expression(condition)(**context) for condition in conditions)

    if selected(policy):
        command = policy["command"]["argv"]
        assert command[:2] == ["sonic-cfggen", "-d"]
        status = environment.compile_expression(command[command.index("-v") + 1])(
            DEVICE_METADATA={"localhost": metadata})
        context[policy["register"]] = {"stdout": status + "\n"}
    assert bool(selected(finalize)) is (topo == "generic")
    assert bool(selected(start)) is expected
    assert start["command"] == "pfcwd start_default"


@pytest.mark.parametrize("topo,changed,expected", [
    ("generic", False, False), ("generic", True, True), ("t0", False, True), ("t0", True, True),
])
def test_proxy_restart_and_wait_follow_actual_template_change(topo, changed, expected):
    play = yaml.safe_load((ROOT / "ansible/config_sonic_basedon_testbed.yml").read_text(encoding="utf-8"))[0]
    block = next(task["block"] for task in play["tasks"] if task.get("name") == "Set docker proxy")
    render = next(task for task in block if task.get("name") == "Render docker proxy config")
    context = {"topo": topo, render.get("register", "docker_proxy_config"): {"changed": changed}}
    environment = Environment(undefined=StrictUndefined)
    for task in block:
        if "systemd" in task or "pause" in task:
            conditions = task.get("when", [])
            if isinstance(conditions, str):
                conditions = [conditions]
            selected = all(environment.compile_expression(condition)(**context) for condition in conditions)
            assert selected is expected


@pytest.mark.parametrize("topo,broken", [
    pytest.param("generic", False, id="generic-mixed-ports"),
    pytest.param("generic", True, id="render-failure-preserves-files"),
    pytest.param("t0", False, id="ordinary-graph-unchanged"),
])
def test_native_minigraph_connections_and_original_backup(tmp_path, topo, broken):
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    templates = tmp_path / "templates"
    templates.mkdir()
    sonic = tmp_path / "sonic"
    sonic.mkdir()
    minigraph = sonic / "minigraph.xml"
    original = sonic / "minigraph.xml.orig"
    minigraph.write_text("previous minigraph\n", encoding="utf-8")
    original.write_text("previous original backup\n", encoding="utf-8")
    for name in ("minigraph_template.j2", "minigraph_device.j2", "minigraph_link_meta.j2"):
        shutil.copyfile(ROOT / "ansible/templates" / name, templates / name)
    # Keep unrelated BGP/DPG rendering inert while exercising the real parent, device and link templates.
    for name in ("minigraph_cpg.j2", "minigraph_dpg.j2", "minigraph_png.j2", "minigraph_meta.j2"):
        (templates / name).write_text("", encoding="utf-8")
    if broken:
        (templates / "minigraph_template.j2").write_text("{{ undefined_minigraph_fact }}", encoding="utf-8")
    play = yaml.safe_load((ROOT / "ansible/config_sonic_basedon_testbed.yml").read_text(encoding="utf-8"))[0]

    def all_tasks(items):
        for item in items:
            yield item
            yield from all_tasks(item.get("block", []))

    def private_paths(value):
        if isinstance(value, str):
            return value.replace("/etc/sonic/", str(sonic) + "/")
        if isinstance(value, dict):
            return {key: private_paths(item) for key, item in value.items()}
        if isinstance(value, list):
            return [private_paths(item) for item in value]
        return value

    names = {
        "Use generated Generic minigraph connection view",
        "saved original minigraph file in SONiC DUT(ignore errors when file does not exist)",
        "create new minigraph file for SONiC device",
        "Preserve the previous minigraph as the original backup",
        "Remove the preserved Generic minigraph timestamped backup",
    }
    tasks = [private_paths(copy.deepcopy(task)) for task in all_tasks(play["tasks"])
             if task.get("name") in names]
    for task in tasks:
        task["become"] = False
    port_names = ["Ethernet0", "Ethernet8", "Ethernet9", "Ethernet512"]
    if topo != "generic":
        port_names.insert(1, "Ethernet1")
    ports = {
        name: row(name, "0,1,2,3,4,5,6,7" if topo == "generic" and name == "Ethernet0" else name[8:],
                  400000 if topo == "generic" and name == "Ethernet0" else 10000 if name == "Ethernet512" else 100000)
        for name in reversed(port_names)
    }
    graph = {
        "example-dut": {
            name: {"peerdevice": "fanout", "peerport": name, "autoneg": "on", "fec_disable": False,
                   "speed": "10000" if name == "Ethernet512" else "100000"}
            for name in ("Ethernet0", "Ethernet1", "Ethernet8", "Ethernet9", "Ethernet512")
        },
        "other-dut": {"Ethernet99": {"speed": "100000"}},
    }
    variables = {
        "topo": topo, "hwsku": "Example", "num_asics": 1, "card_type": "fixed",
        "is_bmc_topo": False, "dut_index": 0, "vm_topo_config": {"DUT": {}}, "device_conn": graph,
        "port_alias": [ports[name]["alias"] for name in port_names], "port_name": port_names,
        "port_alias_map": {port["alias"]: name for name, port in ports.items()},
        "port_name_map": {name: port["alias"] for name, port in ports.items()},
        "port_speed": {port["alias"]: port["speed"] for port in ports.values()},
        "port_speed_is_platform_default": topo != "generic",
        "ansible_python_interpreter": sys.executable,
    }
    graph["example-dut"]["Ethernet9"]["autoneg"] = "off"
    if topo == "generic":
        variables["port_config"] = {
            "config": {"PORT": ports}, "port_vlan_map": {"1": 201, "3": 202},
            "physical_ports": ["Ethernet8", "Ethernet9", "Ethernet512"],
        }
    snapshot = tmp_path / "snapshot.json"
    golden = next(task["generate_golden_config_db"] for task in all_tasks(play["tasks"])
                  if task.get("name") == "Generate golden_config_db.json")
    tasks.append({
        "copy": {"content": "{{ snapshot | to_json }}", "dest": str(snapshot)},
        "vars": {"snapshot": {"original_graph": "{{ device_conn }}",
                              "generic_graph": "{{ generic_minigraph_device_conn | default(None) }}",
                              "golden_graph": golden["device_conn"]}}})
    (tmp_path / "validate.yml").write_text(yaml.safe_dump([{
        "hosts": "example-dut", "connection": "local", "gather_facts": False,
        "vars": variables, "tasks": tasks,
    }], sort_keys=False), encoding="utf-8")
    (tmp_path / "inventory").write_text("example-dut ansible_connection=local\n", encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"),
                       ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
    for _ in range(1 if broken else 2):
        previous = minigraph.read_text(encoding="utf-8")
        completed = subprocess.run([executable, "-i", "inventory", "validate.yml"], cwd=tmp_path,
                                   env=environment, text=True, capture_output=True, timeout=60)
        if broken:
            assert completed.returncode != 0
            assert minigraph.read_text(encoding="utf-8") == "previous minigraph\n"
            assert original.read_text(encoding="utf-8") == "previous original backup\n"
            return
        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert original.read_text(encoding="utf-8") == ("previous minigraph\n" if topo == "generic" else previous)
        assert len(list(sonic.glob("minigraph.xml.*"))) == 1
        document = ET.fromstring(minigraph.read_text(encoding="utf-8"))
        keys = {element.text for element in document.iter() if element.tag.rsplit("}", 1)[-1] == "Key"}
        expected = {"fanout:{};example-dut:{}".format(name, ports[name]["alias"])
                    for name in (("Ethernet8", "Ethernet9", "Ethernet512") if topo == "generic" else port_names)}
        assert keys == expected
        interface = next(element for element in document.iter()
                         if element.tag.rsplit("}", 1)[-1] == "EthernetInterface"
                         and element.find("{*}InterfaceName").text == "Ethernet0")
        assert interface.find("{*}Speed").text == ("400000" if topo == "generic" else "100000")
        saved = json.loads(snapshot.read_text(encoding="utf-8"))
        assert saved["original_graph"] == graph
        if topo == "generic":
            assert set(saved["generic_graph"]["example-dut"]) == {"Ethernet8", "Ethernet9", "Ethernet512"}
            assert saved["generic_graph"]["example-dut"]["Ethernet9"]["autoneg"] == "off"
            assert saved["generic_graph"]["other-dut"] == graph["other-dut"]
            assert saved["golden_graph"] == saved["generic_graph"]["example-dut"]
        else:
            assert saved["golden_graph"] == graph["example-dut"]


def bash_path():
    if os.name == "nt":
        path = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/bin/bash.exe"
        if path.is_file():
            return str(path)
    else:
        path = shutil.which("bash")
        if path:
            return path
    pytest.skip("Git Bash/native Bash is unavailable")


def run_bash(script, *args):
    return subprocess.run(
        [bash_path(), *args], input=script, text=True, capture_output=True, timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)


def test_normal_testbed_cli_shell_syntax():
    source = (ROOT / "ansible/testbed-cli.sh").read_text(encoding="utf-8")
    completed = run_bash(source, "-n")
    assert completed.returncode == 0, completed.stderr


def test_yaml_reader_accepts_ptf_testbed_without_neighbor_vm_base(tmp_path):
    source = (ROOT / "ansible/testbed-cli.sh").read_text(encoding="utf-8")
    reader = re.search(r"^function read_yaml[^{]*\{.*?^\}", source, re.M | re.S).group()
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text(yaml.safe_dump([{
        "conf-name": "example", "group-name": "ptf-existing", "topo": "generic",
        "ptf_image_name": "docker-ptf", "ptf": "ptf-existing", "server": "example-server",
        "dut": ["example-dut"], "inv_name": "example",
    }]), encoding="utf-8")
    environment = dict(os.environ, TESTBED_PATH=str(testbed).replace("\\", "\\\\"), TEST_PYTHON=sys.executable)
    script = """
python() { "$TEST_PYTHON" "$@"; }
converge_topo_if_needed() { :; }
tbfile="$TESTBED_PATH"
""" + reader + """
read_yaml example
[[ "$vm_base" == "" && "$vm_set_name" == ptf-existing && "$ptf" == ptf-existing && "$topo" == generic ]]
"""
    completed = subprocess.run(
        [bash_path()], input=script, text=True, capture_output=True, timeout=30, env=environment,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    assert completed.returncode == 0, completed.stdout + completed.stderr


@pytest.mark.parametrize("legacy", [False, True])
def test_testbed_export_keeps_vm_base_optional_for_ptf_only_records(legacy):
    namespace = load_source_node("tests/common/testbed.py", "TestbedInfo")
    reader = namespace["TestbedInfo"].__new__(namespace["TestbedInfo"])
    reader.testbed_fields = reader.TESTBED_FIELDS_DEPRECATED if legacy else reader.TESTBED_FIELDS_RECOMMENDED
    fields = reader._generate_testbed_fields_from_info({
        "group-name": "ptf-existing", "ptf": "ptf-existing", "ptf_ip": None, "ptf_ipv6": None,
        "server": "example-server", "duts": ["example-dut"], "inv_name": "example",
        "auto_recover": False, "comment": "PTF only",
    }, "example", "generic", "docker-ptf")
    assert fields[8] is None
    assert fields[9] == ["example-dut"]


@pytest.mark.parametrize("topo,failure,expected", [
    ("generic", "", 0), ("t0", "", 0), ("generic", "prepare", 23), ("generic", "fanout", 31)])
def test_add_topo_uses_normal_ansible_and_propagates_failures(topo, failure, expected):
    source = (ROOT / "ansible/testbed-cli.sh").read_text(encoding="utf-8")
    functions = "\n".join(re.search(r"^function " + name + r"[^{]*\{.*?^\}", source, re.M | re.S).group()
                          for name in ("wait_parallel_processes", "add_topo"))
    script = """
read_file() {
  topo=TOPO; duts=example-dut; dut=example-dut; server=example-server
  vmfile=veos; inv_name=example; vm_type=ceos; ptf_imagename=docker-ptf
}
parse_parallel_args() { parallel_execution=false; }
is_cache_exist() { :; }
ip() { :; }
ansible-playbook() {
  echo "ANSIBLE:$*"
  if [[ "FAILURE" == "prepare" && "$*" == *testbed_add_vm_topology* ]]; then return 23; fi
  if [[ "FAILURE" == "fanout" && "$*" == *fanout_connect* ]]; then return 31; fi
}
""".replace("TOPO", topo).replace("FAILURE", failure)
    completed = run_bash(script + "\n" + functions + "\nadd_topo example vault\n")
    assert completed.returncode == expected, completed.stdout + completed.stderr
    assert "testbed_add_vm_topology.yml" in completed.stdout
    assert ("fanout_connect.yml" in completed.stdout) == (failure != "prepare")
    assert "generic_hwsku_lifecycle" not in completed.stdout


@pytest.mark.parametrize("topo, expected", [
    ("t0", "vars/topo_t0.yml"),
    ("generic", "vars/topo_generic_example.yml"),
])
def test_topology_include_keeps_filename_intact_through_ansible_argument_parsing(topo, expected):
    splitter = pytest.importorskip("ansible.parsing.splitter")
    jinja = pytest.importorskip("jinja2")
    play = yaml.safe_load((ROOT / "ansible/testbed_remove_vm_topology.yml").read_text(encoding="utf-8"))[0]
    include = next(task["include_vars"] for task in play["pre_tasks"]
                   if task.get("name") == "Load topo variables")
    arguments = splitter.parse_kv(include) if isinstance(include, str) else include
    assert set(arguments) <= {"file", "_raw_params"}
    filename = arguments.get("file", arguments.get("_raw_params"))
    assert jinja.Environment(undefined=jinja.StrictUndefined).from_string(filename).render(
        topo=topo, testbed_name="example") == expected


@pytest.mark.parametrize("from_module", [False, True], ids=["yaml-vars", "module-facts"])
def test_native_generated_topology_serialization_preserves_fact_values(tmp_path, inputs, from_module):
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    for folder in ("vars", "library"):
        (tmp_path / folder).mkdir()
    template = yaml.safe_load((ROOT / "ansible/vars/topo_generic.yml").read_text(encoding="utf-8"))
    template["configuration_properties"]["common"].update(
        enabled=False, optional=None, values=["on", "off", "100000"])
    wire = json.loads(json.dumps(layout.generate_port_config(*inputs)))
    fixture = tmp_path / "calculated.json"
    fixture.write_text(json.dumps(wire), encoding="utf-8")
    (tmp_path / "library/calculated_ports.py").write_text(
        "import json\n"
        "from ansible.module_utils.basic import AnsibleModule\n"
        "module = AnsibleModule(argument_spec=dict(path=dict(type='path', required=True)))\n"
        "with open(module.params['path']) as source:\n"
        "    module.exit_json(ansible_facts={'port_config': json.load(source)})\n", encoding="utf-8")
    add = yaml.safe_load((ROOT / "ansible/testbed_add_vm_topology.yml").read_text(encoding="utf-8"))[0]
    block = next(task["block"] for task in add["pre_tasks"]
                 if task.get("name") == "Generate DUT ports and PTF mapping for Generic topology")
    tasks = [copy.deepcopy(task) for task in block if task.get("name") in (
        "Use calculated PTF interfaces in the standard vm_set role",
        "Save generated topology for deploy-mg and pytest",
    )]
    assert len(tasks) == 2
    source = ({"calculated_ports": {"path": str(fixture)}} if from_module else
              {"set_fact": {"port_config": "{{ calculated }}"}})
    generated = tmp_path / "vars/topo_generic_example.yml"
    playbook = [{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {**template, "calculated": wire, "device_vlan_map_list": {"dut": {}},
                 "duts_name": "dut", "testbed_name": "example", "ansible_python_interpreter": sys.executable},
        "tasks": [
            source, *tasks,
            {"include_vars": {"file": str(generated), "name": "saved_generic"}},
            {"assert": {"that": [
                "saved_generic.topology == topology",
                "saved_generic.configuration_properties == configuration_properties",
            ]}},
        ],
    }]
    (tmp_path / "validate.yml").write_text(yaml.safe_dump(playbook, sort_keys=False), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LIBRARY=str(tmp_path / "library"),
                       ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"), ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
    completed = subprocess.run([executable, "-i", "localhost,", "validate.yml"], cwd=tmp_path, env=environment,
                               text=True, capture_output=True, timeout=45)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    saved = yaml.safe_load(generated.read_text(encoding="utf-8"))
    assert saved["topology"]["DUT"]["port_config"] == wire
    assert saved["topology"]["host_interfaces"] == sorted(map(int, wire["port_vlan_map"]))
    assert saved["configuration_properties"] == template["configuration_properties"]


@pytest.mark.parametrize("variant", ["sparse", "ordinary", "empty", "update-failure"])
def test_native_generic_ptf_agent_initializes_sparse_interfaces(tmp_path, variant):
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    ansible_dir = tmp_path / "ansible"
    ansible_dir.mkdir()
    template = "tests/common/plugins/ptfadapter/templates/ptf_nn_agent.conf.ptf.j2"
    destination = tmp_path / template
    destination.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / template, destination)
    role = yaml.safe_load((ROOT / "ansible/roles/vm_set/tasks/add_topo.yml").read_text(encoding="utf-8"))
    block = next(task["block"] for task in role if task.get("name") == "Start PTF container")
    include = copy.deepcopy(next(
        task for task in block if task.get("name") == "Initialize Generic PTF packet agent for mapped interfaces"))
    assert block.index(include) > next(index for index, task in enumerate(block)
                                       if task.get("include_tasks") == "ptf_change_mac.yml")
    tasks = yaml.safe_load((ROOT / "ansible/roles/vm_set/tasks" / include["include_tasks"]).read_text(
        encoding="utf-8"))
    config = tmp_path / "ptf_nn_agent.conf"
    calls = tmp_path / "supervisor-calls"
    binary = tmp_path / "bin"
    binary.mkdir()
    supervisor = binary / "supervisorctl"
    supervisor.write_text(
        "#!{}\nimport pathlib,sys\n"
        "with pathlib.Path({!r}).open('a') as target: target.write(' '.join(sys.argv[1:])+'\\n')\n"
        "sys.exit(1 if {!r} and sys.argv[1:]==['update','ptf_nn_agent'] else 0)\n".format(
            sys.executable, str(calls), variant == "update-failure"), encoding="utf-8")
    supervisor.chmod(0o755)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        for task in tasks:
            if "template" in task:
                task["template"]["dest"] = str(config)
            if "wait_for" in task:
                task["wait_for"]["port"] = listener.getsockname()[1]
                task["wait_for"]["timeout"] = 2
        (ansible_dir / include["include_tasks"]).write_text(yaml.safe_dump(tasks, sort_keys=False), encoding="utf-8")
        play = [{
            "hosts": "localhost", "connection": "local", "gather_facts": False,
            "environment": {"PATH": str(binary) + os.pathsep + os.environ["PATH"]},
            "vars": {"topo": "t0" if variant == "ordinary" else "generic",
                     "ptf_ip": "127.0.0.1/32",
                     "topology": {"host_interfaces": [] if variant == "empty" else [0, 5, 358]},
                     "ansible_python_interpreter": sys.executable},
            "tasks": [include],
        }]
        (ansible_dir / "validate.yml").write_text(yaml.safe_dump(play, sort_keys=False), encoding="utf-8")
        (ansible_dir / "inventory").write_text(
            "localhost ansible_connection=local\n127.0.0.1 ansible_connection=local\n", encoding="utf-8")
        settings = ansible_dir / "ansible.cfg"
        settings.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
        env = dict(os.environ, ANSIBLE_CONFIG=str(settings), ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"),
                   ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
        for _ in range(2 if variant == "sparse" else 1):
            completed = subprocess.run(
                [executable, "-i", "inventory", "validate.yml"], cwd=ansible_dir, env=env,
                capture_output=True, text=True, timeout=60)
            assert (completed.returncode == 0) is (variant in ("sparse", "ordinary")), \
                completed.stdout + completed.stderr
    if variant in ("empty", "ordinary"):
        assert not config.exists() and not calls.exists()
        if variant == "empty":
            assert "Generic PTF packet agent requires mapped data interfaces" in completed.stdout
    else:
        content = config.read_text(encoding="utf-8")
        assert all("0-{}@eth{}".format(index, index) in content for index in (0, 5, 358))
        assert "0-3@eth3 " not in content
        assert calls.read_text(encoding="utf-8").splitlines() == ["reread", "update ptf_nn_agent"]
        if variant == "update-failure":
            assert "Update only the Generic PTF packet agent" in completed.stdout


@pytest.mark.parametrize("enable_async", [False, True])
@pytest.mark.parametrize("vm_hosts", [[], ["VM0001"]], ids=["empty-pool", "populated-pool"])
@pytest.mark.parametrize("pfcwd_policy", ["enable", "disable"])
def test_native_ansible_port_generation_and_dut_configuration(tmp_path, inputs, enable_async, vm_hosts, pfcwd_policy):
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    ansible_dir = tmp_path / "ansible"
    for folder in ("vars", "library", "module_utils", "fake_sdk/sonic_py_common"):
        (ansible_dir / folder).mkdir(parents=True)
    for filename in ("port_alias.py", "topo_facts.py", "vlan_config.py"):
        shutil.copyfile(ROOT / "ansible/library" / filename, ansible_dir / "library" / filename)
    shutil.copyfile(ROOT / "ansible/module_utils/port_layout.py", ansible_dir / "module_utils/port_layout.py")
    sdk = ansible_dir / "fake_sdk"
    (sdk / "sonic_py_common/__init__.py").write_text("", encoding="utf-8")
    (sdk / "sonic_py_common/multi_asic.py").write_text("def get_num_asics():\n    return 1\n", encoding="utf-8")
    result = layout.generate_port_config(*inputs)
    result.update(hwsku="Example", platform="fake-platform")
    device_dir = tmp_path / "device"
    sonic_dir = tmp_path / "sonic"
    sonic_dir.mkdir()
    full_config = dict(result["config"], DEVICE_METADATA={"localhost": {"hwsku": "Example"}},
                       VLAN={"Vlan1000": {"vlanid": "1000"}})
    (sonic_dir / "golden_config_db.json").write_text(json.dumps(full_config), encoding="utf-8")
    base_dir = device_dir / "fake-platform/Example"
    base_dir.mkdir(parents=True)
    assets = {"hwsku.json": '{"interfaces": {}}', "port_config.ini": "original\n",
              "pg_profile_lookup.ini": inputs[1], "sai.profile": "native-profile\n"}
    for filename, contents in assets.items():
        (base_dir / filename).write_text(contents, encoding="utf-8")
    add_plays = yaml.safe_load((ROOT / "ansible/testbed_add_vm_topology.yml").read_text(encoding="utf-8"))
    add_play = add_plays[0]
    remove_play = yaml.safe_load((ROOT / "ansible/testbed_remove_vm_topology.yml").read_text(encoding="utf-8"))[0]
    remove_load = copy.deepcopy(next(
        task for task in remove_play["pre_tasks"] if task.get("name") == "Load topo variables"))
    template = yaml.safe_load((ROOT / "ansible/vars/topo_generic.yml").read_text(encoding="utf-8"))
    add_task = copy.deepcopy(next(
        task for task in add_play["pre_tasks"]
        if task.get("name") == "Generate DUT ports and PTF mapping for Generic topology"))
    # Supply the hardware calculation at its boundary; run the real alias module and remaining Ansible glue.
    add_task["block"] = [task for task in add_task["block"] if task.get("name") in (
        "Calculate canonical port configuration using existing lab connections",
        "Require mapped data ports for Generic routed and VLAN interfaces",
        "Use calculated PTF interfaces in the standard vm_set role",
        "Save generated topology for deploy-mg and pytest",
    )]
    add_task["block"][0]["port_alias"].update(generate_config=False, port_config=result["config"]["PORT"])
    for key in ("fanout_facts", "fanout_baseline", "dut_name"):
        add_task["block"][0]["port_alias"].pop(key, None)
    config_play = yaml.safe_load((ROOT / "ansible/config_sonic_basedon_testbed.yml").read_text(encoding="utf-8"))[0]
    selected_names = {"Use the generated Generic DUT configuration", "Install generated Generic port configuration",
                      "find interface name mapping and individual interface speed if defined from dut"}
    config_tasks = [copy.deepcopy(task) for task in config_play["tasks"] if task.get("name") in selected_names]
    assert len(config_tasks) == 3

    def private_paths(value):
        if isinstance(value, str):
            return value.replace("/usr/share/sonic/device/", str(device_dir) + "/").replace(
                "/etc/sonic/", str(sonic_dir) + "/")
        if isinstance(value, dict):
            return {key: private_paths(item) for key, item in value.items()}
        if isinstance(value, list):
            return [private_paths(item) for item in value]
        return value

    config_tasks = private_paths(config_tasks)
    config_tasks[1]["become"] = False
    generated = ansible_dir / "vars/topo_generic_example.yml"
    snapshot = tmp_path / "snapshot.json"

    def all_tasks(items):
        for item in items:
            yield item
            yield from all_tasks(item.get("block", []))

    golden_block = next(task for task in all_tasks(config_play["tasks"])
                        if task.get("name") == "Generate golden_config_db.json")
    minigraph_task = copy.deepcopy(next(
        task for task in all_tasks(config_play["tasks"]) if task.get("name") == "Use minigraph case"))
    minigraph_task["block"] = [{"fail": {"msg": "Generic must not reload the base SKU port map"}}]
    reload_task = copy.deepcopy(next(
        task for task in all_tasks(config_play["tasks"])
        if task.get("name") == "Load generated Generic configuration without changing startup"))
    assert reload_task.pop("command") == "config reload -y /etc/sonic/golden_config_db.json"
    reload_task["become"] = False
    startup = sonic_dir / "config_db.json"
    startup.write_text('{"startup": "unchanged"}\n', encoding="utf-8")
    reloaded = tmp_path / "reloaded.json"
    reload_task["command"] = {"argv": [
        sys.executable, "-c",
        "from pathlib import Path; Path({!r}).write_bytes(Path({!r}).read_bytes())".format(
            str(reloaded), str(sonic_dir / "golden_config_db.json"))]}
    policy_task = copy.deepcopy(next(
        task for task in all_tasks(config_play["tasks"])
        if task.get("name") == "Read loaded Generic default PFC watchdog policy"))
    assert policy_task.pop("command")["argv"][:2] == ["sonic-cfggen", "-d"]
    policy_task.update(become=False, command={"argv": [
        sys.executable, "-c", "print({!r})".format(pfcwd_policy)]})
    pfcwd_task = copy.deepcopy(next(
        task for task in all_tasks(config_play["tasks"])
        if task.get("name") == "Start default PFC watchdog for Generic topology"))
    assert pfcwd_task.pop("command") == "pfcwd start_default"
    watchdog = tmp_path / "pfcwd-started"
    pfcwd_task.update(become=False, command={"argv": [
        sys.executable, "-c", "from pathlib import Path; Path({!r}).touch()".format(str(watchdog))]})
    vm_topo_task = next(task for task in config_play["tasks"] if "VM_topo" in task.get("set_fact", {}))
    vlan_task = next(task for task in config_play["tasks"]
                     if task.get("name") == "find all vlan configurations for T0 topology")
    default_base = [copy.deepcopy(task) for task in add_play["pre_tasks"]
                    if task.get("name") in ("Default unused VM base for Generic topology",
                                            "Check that variable VM_base is defined")]
    assert len(default_base) == 2
    guarded_includes = {"add_ceos_list.yml", "add_csonic_list.yml", "patch_exabgp.yml", "announce_routes.yml",
                        "remove_ceos_list.yml", "remove_csonic_list.yml"}
    vm_guards = []
    binding_probes = []
    binding_markers = []
    for name in ("add_topo.yml", "remove_topo.yml"):
        role = yaml.safe_load((ROOT / "ansible/roles/vm_set/tasks" / name).read_text(encoding="utf-8"))
        vm_guards.extend(copy.deepcopy(task) for task in all_tasks(role)
                         if isinstance(task.get("include_tasks"), str)
                         and task["include_tasks"] in guarded_includes)
        for task in all_tasks(role):
            if task.get("name") in ("Wait for bind tasks to complete", "Wait for unbind tasks to complete"):
                probe = copy.deepcopy(task)
                probe.update(become=False, delay=1, retries=10)
                binding_probes.append(probe)
                continue
            if task.get("vm_topology", {}).get("vm_type") != "{{ vm_type }}":
                continue
            probe = copy.deepcopy(task)
            operation = probe.pop("vm_topology")["cmd"]
            asynchronous = "async" in probe
            marker = tmp_path / "{}-{}".format(operation, "async" if asynchronous else "sync")
            probe.pop("become", None)
            # Observe native bind selection without changing real interfaces or containers.
            probe["command"] = {"argv": [
                sys.executable, "-c", "from pathlib import Path; Path({!r}).touch()".format(str(marker))]}
            binding_probes.append(probe)
            binding_markers.append((marker, not asynchronous))
    assert len(vm_guards) == 6
    assert len(binding_probes) == 6
    for filename in guarded_includes:
        (ansible_dir / filename).write_text(
            "- fail:\n    msg: Unused neighbor VM setup must not execute\n", encoding="utf-8")
    tasks = [
        *default_base,
        add_task,
        remove_load,
        {"topo_facts": {"topo": "generic", "hwsku": "Example", "testbed_name": "example",
                        "asics_present": [], "card_type": "fixed"}},
        *config_tasks,
        vlan_task,
        vm_topo_task,
        minigraph_task,
        reload_task,
        policy_task,
        pfcwd_task,
        *vm_guards,
        *binding_probes,
        {"copy": {"content": "{{ snapshot | to_json }}", "dest": str(snapshot)},
         "vars": {"snapshot": {"port_alias": "{{ port_alias }}", "hwsku": "{{ hwsku }}",
                               "VM_topo": "{{ VM_topo | bool }}", "neighbors": "{{ neighbor_eosvm_mgmt }}",
                               "VM_base": "{{ VM_base }}", "vlan_configs": "{{ vlan_configs }}",
                               "port_config": golden_block["generate_golden_config_db"]["port_config"],
                               "service_ports": golden_block["generate_golden_config_db"]["service_ports"],
                               "port_config_file": golden_block["generate_golden_config_db"]["port_config_file"]}}},
    ]
    playbook = [{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "environment": {"PYTHONPATH": str(sdk)},
        "vars": {"topo": "generic", "hwsku": "Example", "testbed_name": "example",
                 "duts_name": "example-dut", "deploy": True, "save": False,
                 "port_config": result, "configuration_properties": template["configuration_properties"],
                 "topology": template["topology"], "VM_targets": [], "VM_hosts": vm_hosts,
                 "enable_async": enable_async, "ansible_async_dir": str(tmp_path / "async"),
                 "vm_type": "ceos", "is_tor_dut": True,
                 "device_conn": {"example-dut": inputs[3]}, "device_vlan_map_list": {"example-dut": inputs[4]},
                 "num_asics": 1, "is_bmc_topo": False, "ansible_ssh_host": "192.0.2.1",
                 "ansible_python_interpreter": sys.executable},
        "tasks": tasks,
    }]
    neighbor_play = copy.deepcopy(add_plays[1])
    neighbor_play.pop("roles")
    neighbor_play["hosts"] = "localhost"
    neighbor_play["vars"] = {"topo": "generic", "topologies": ["t0"]}
    neighbor_play["tasks"] = [{"fail": {"msg": "Generic must not enter neighbor configuration"}}]
    playbook.append(neighbor_play)
    (ansible_dir / "validate.yml").write_text(yaml.safe_dump(playbook, sort_keys=False), encoding="utf-8")
    (ansible_dir / "inventory").write_text(
        "localhost ansible_connection=local\nexample-dut ansible_connection=local hwsku=Example\n", encoding="utf-8")
    config_path = ansible_dir / "ansible.cfg"
    config_path.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config_path),
                       ANSIBLE_LIBRARY=str(ansible_dir / "library"),
                       ANSIBLE_MODULE_UTILS=str(ansible_dir / "module_utils"),
                       ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"), ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
    for _ in range(2):
        if watchdog.exists():
            watchdog.unlink()
        for marker, _ in binding_markers:
            if marker.exists():
                marker.unlink()
        completed = subprocess.run(
            [executable, "-i", "inventory", "validate.yml"], cwd=ansible_dir, env=environment,
            text=True, capture_output=True, timeout=120)
        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert all(marker.exists() == expected for marker, expected in binding_markers)
        assert watchdog.exists() is (pfcwd_policy == "enable")
        parsed = json.loads(snapshot.read_text(encoding="utf-8"))
        assert parsed["hwsku"] == "Example"
        assert parsed["VM_topo"] is False
        assert parsed["neighbors"] == {}
        assert parsed["VM_base"] == ""
        assert parsed["vlan_configs"]["Vlan1000"]["intfs"] == [
            alias for index, alias in enumerate(parsed["port_alias"]) if index not in result["routed_port_indices"]]
        assert all(result["config"]["PORT"][name]["alias"] not in parsed["vlan_configs"]["Vlan1000"]["intfs"]
                   for name in result["config"]["INTERFACE"] if "|" not in name)
        assert parsed["vlan_configs"]["Vlan1000"]["prefix"] == "192.168.0.1/21"
        assert parsed["port_config"] == result["config"]
        assert parsed["service_ports"] == result["service_ports"]
        assert parsed["port_config_file"] == str(sonic_dir) + "/port_config_generic.ini"
        assert json.loads(reloaded.read_text(encoding="utf-8")) == full_config
        assert json.loads(startup.read_text(encoding="utf-8")) == {"startup": "unchanged"}
        assert parsed["port_alias"] == ["alias-Ethernet0", "alias-Ethernet1", "alias-Ethernet2"]
        assert yaml.safe_load(generated.read_text(encoding="utf-8"))["topology"]["host_interfaces"] == [0, 1, 2]
        assert (sonic_dir / "port_config_generic.ini").read_text(encoding="utf-8") == result["port_config_ini"]
        assert not (device_dir / "fake-platform/Example_Generic").exists()
        assert all((base_dir / name).read_text(encoding="utf-8") == content for name, content in assets.items())


@pytest.mark.parametrize("mode", ["apply", "check", "failure"])
def test_native_fanout_tasks_keep_peer_interpreters_during_async_poll(tmp_path, mode):
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    role = tmp_path / "roles/fanout/tasks"
    (role / "sonic").mkdir(parents=True)
    for name in ("port_layout_peer.yml", "sonic/login.yml"):
        tasks = yaml.safe_load((ROOT / "ansible/roles/fanout/tasks" / name).read_text(encoding="utf-8"))
        for task in tasks:
            task.pop("become", None)
            if "async" in task:
                task["async"] = "{{ 0 if ansible_check_mode else 12 }}"
                if task.get("poll", 0):
                    task["poll"] = 1
            if "async_status" in task:
                task.update(retries=12, delay=1)
        (role / name).write_text(yaml.safe_dump(tasks, sort_keys=False), encoding="utf-8")
    library = tmp_path / "library"
    library.mkdir()
    (library / "port_alias.py").write_text(r'''
from ansible.module_utils.basic import AnsibleModule
m=AnsibleModule(argument_spec=dict(hwsku=dict(type="str"),collect_config=dict(type="bool")),
                supports_check_mode=True)
m.exit_json(ansible_facts={"port_config_facts":{"hwsku":m.params["hwsku"]}})
''', encoding="utf-8")
    (library / "fanout_port_config.py").write_text(r'''
import json,os,pathlib
from ansible.module_utils.basic import AnsibleModule
m=AnsibleModule(argument_spec=dict(layout=dict(type="dict",required=True)),supports_check_mode=True)
if m.check_mode:
    m.exit_json(changed=True)
path=pathlib.Path(os.environ["PEER_APPLY_STATE"])
applied=json.loads(path.read_text()) if path.exists() else []
applied.append(m.params["layout"]["peer"])
path.write_text(json.dumps(applied))
if m.params["layout"]["fail"]:
    m.fail_json(msg="expected native peer failure")
m.exit_json(changed=True)
''', encoding="utf-8")
    peers = ("leaf_one", "leaf_two")
    inventory = ["dut ansible_connection=local ansible_python_interpreter=/nonexistent/dut-python3.13"]
    interpreter_logs = []
    for peer in peers:
        log = tmp_path / (peer + "-python.log")
        interpreter_logs.append(log)
        wrapper = tmp_path / (peer + "-python")
        wrapper.write_text(
            "#!{}\nimport os,sys\nwith open({!r},'a') as log:\n    log.write('called\\n')\n"
            "os.execv({!r}, [{!r}] + sys.argv[1:])\n".format(
                sys.executable, str(log), sys.executable, sys.executable), encoding="utf-8")
        wrapper.chmod(0o755)
        inventory.append("{} ansible_connection=local ansible_python_interpreter={} "
                         "fanout_sonic_user=fixture-user fanout_sonic_password=fixture-only".format(peer, wrapper))
    (tmp_path / "inventory").write_text("\n".join(inventory) + "\n", encoding="utf-8")
    graph = {
        "device_info": {peer: {"HwSku": peer} for peer in peers},
        "device_conn": {peer: {} for peer in peers},
        "device_port_vlans": {peer: {} for peer in peers},
        "device_linked_ports": {peer: {} for peer in peers},
    }
    state = tmp_path / "applied.json"
    playbook = [{
        "hosts": "dut", "connection": "local", "gather_facts": False,
        "environment": {"PEER_APPLY_STATE": str(state)},
        "vars": {"fanout_layout_graph": {"ansible_facts": graph}, "fanout_port_config_facts": {},
                 "ansible_async_dir": str(tmp_path / "async"),
                 "fanout_layout": {peer: {"peer": peer, "fail": mode == "failure"} for peer in peers}},
        "tasks": [{
            "include_tasks": "roles/fanout/tasks/port_layout_peer.yml",
            "vars": {"fanout_layout_operation": operation},
            "loop": list(peers), "loop_control": {"loop_var": "fanout_layout_peer"},
        } for operation in ("collect", "apply")],
    }]
    (tmp_path / "validate.yml").write_text(yaml.safe_dump(playbook, sort_keys=False), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LIBRARY=str(library),
                       ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"), ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"),
                       ANSIBLE_ASYNC_DIR=str(tmp_path / "async"), ANSIBLE_NOCOLOR="1")
    arguments = [executable, "-i", "inventory", "validate.yml"]
    if mode == "check":
        arguments.append("--check")
    completed = subprocess.run(arguments, cwd=tmp_path, env=environment, text=True, capture_output=True, timeout=45)
    output = completed.stdout + completed.stderr
    if mode == "failure":
        assert completed.returncode != 0
        assert "expected native peer failure" in output, output
        assert json.loads(state.read_text()) == [peers[0]]
    else:
        assert completed.returncode == 0, output
        if mode == "check":
            assert not state.exists()
        else:
            assert json.loads(state.read_text()) == list(peers)
    assert all(log.exists() for log in interpreter_logs)


def test_native_ansible_paired_add_and_standard_deploy_roundtrip(tmp_path, paired_inputs):
    """Run the real add/deploy/restore hooks and fanout role with native device modules at their boundary."""
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    ansible_dir = tmp_path / "ansible"
    for folder in ("vars", "library", "module_utils"):
        (ansible_dir / folder).mkdir(parents=True)
    role = ansible_dir / "roles/fanout/tasks"
    role.mkdir(parents=True)
    for name in ("port_layout_facts.yml", "port_layout_peer.yml", "port_layout_apply.yml", "sonic/login.yml"):
        destination = role / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "ansible/roles/fanout/tasks" / name, destination)
    shutil.copyfile(ROOT / "ansible/module_utils/port_layout.py", ansible_dir / "module_utils/port_layout.py")
    cages, lookup, base, connections, vlans, fanouts = copy.deepcopy(paired_inputs)
    peer_ports = copy.deepcopy(fanouts["leaf"]["base_ports"])
    for port in peer_ports.values():
        port["admin_status"] = "up"
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({
        "cages": cages, "lookup": lookup, "base": base, "connections": connections,
        "vlans": vlans, "fanouts": fanouts,
    }), encoding="utf-8")
    state = tmp_path / "peer-state.json"
    state.write_text(json.dumps({"ports": peer_ports, "applied": []}), encoding="utf-8")
    sonic_dir = tmp_path / "sonic"
    sonic_dir.mkdir()
    graph = {
        "device_info": {"dut": {"HwSku": "Example", "Os": "sonic", "Type": "DevSonic"},
                        "leaf": {"HwSku": "Peer", "Os": "sonic", "Type": "FanoutLeaf"}},
        "device_conn": {"dut": connections, "leaf": fanouts["leaf"]["connections"]},
        "device_linked_ports": {"leaf": {name: [link] for name, link in fanouts["leaf"]["connections"].items()}},
        "device_port_vlans": {"leaf": fanouts["leaf"]["port_vlans"]},
    }
    (ansible_dir / "library/conn_graph_facts.py").write_text(
        "from ansible.module_utils.basic import AnsibleModule\n"
        "m=AnsibleModule(argument_spec=dict(anchor=dict(type='list'),group=dict(type='str')))\n"
        "m.exit_json(ansible_facts=" + repr(graph) + ")\n", encoding="utf-8")
    (ansible_dir / "library/port_alias.py").write_text(r'''
import json,os,pathlib
from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.port_layout import generate_port_config,generate_fanout_baseline,preserve_fanout_baseline
m=AnsibleModule(argument_spec=dict(
    hwsku=dict(type="str"),collect_config=dict(type="bool",default=False),
    inspect_config=dict(type="bool",default=False),generate_config=dict(type="bool",default=False),
    restore_fanout=dict(type="bool",default=False),device_conn=dict(type="dict"),
    fanout_facts=dict(type="dict"),fanout_baseline=dict(type="dict"),dut_name=dict(type="str"),
    vlan_map=dict(type="dict"),min_subports=dict(type="int",default=0)))
data=json.loads(pathlib.Path(os.environ["PAIRED_FIXTURE"]).read_text())
peer=json.loads(pathlib.Path(os.environ["PAIRED_STATE"]).read_text())
metadata=pathlib.Path(os.environ["PAIRED_SONIC_DIR"])/"port_config_generic.json"
if m.params["collect_config"]:
    facts=dict(data["fanouts"]["leaf"],current_ports=peer["ports"])
    m.exit_json(ansible_facts={"port_config_facts":facts})
elif m.params["inspect_config"]:
    config=json.loads(metadata.read_text()) if metadata.exists() else None
    m.exit_json(ansible_facts={"generic_port_config_state":{
        "config":config,"active":bool(config),"needs_restore":bool(config),"legacy":False}})
elif m.params["restore_fanout"]:
    restored=generate_fanout_baseline(data["cages"],data["base"],m.params["device_conn"],
                                    m.params["fanout_facts"],m.params["dut_name"])
    m.exit_json(ansible_facts={"fanout_restore_config":
        preserve_fanout_baseline(restored,m.params["fanout_baseline"])})
else:
    generated=generate_port_config(data["cages"],data["lookup"],data["base"],m.params["device_conn"],
        m.params["vlan_map"],m.params["min_subports"],fanouts=m.params["fanout_facts"],dut_name=m.params["dut_name"])
    generated.update(hwsku="Example",platform="fixture",profile="generic")
    preserve_fanout_baseline(generated["fanout_config"],m.params["fanout_baseline"])
    m.exit_json(ansible_facts={"port_config":generated})
''', encoding="utf-8")
    (ansible_dir / "library/fanout_port_config.py").write_text(r'''
import json,os,pathlib
from ansible.module_utils.basic import AnsibleModule
m=AnsibleModule(argument_spec=dict(layout=dict(type="dict",required=True)),supports_check_mode=True)
state=pathlib.Path(os.environ["PAIRED_STATE"])
metadata=pathlib.Path(os.environ["PAIRED_SONIC_DIR"])/"port_config_generic.json"
if not metadata.exists(): m.fail_json(msg="Paired metadata must precede fanout changes")
current=json.loads(state.read_text())
expected=m.params["layout"]
changed=current.get("layout")!=expected
current.update(layout=expected,ports=expected["ports"])
current["applied"].append({"layout":expected,"changed":changed})
state.write_text(json.dumps(current))
m.exit_json(changed=changed)
''', encoding="utf-8")
    template = yaml.safe_load((ROOT / "ansible/vars/topo_generic.yml").read_text(encoding="utf-8"))
    add = yaml.safe_load((ROOT / "ansible/testbed_add_vm_topology.yml").read_text(encoding="utf-8"))[0]
    add_block = copy.deepcopy(next(task for task in add["pre_tasks"]
                                   if task.get("name") == "Generate DUT ports and PTF mapping for Generic topology"))
    deploy = yaml.safe_load((ROOT / "ansible/config_sonic_basedon_testbed.yml").read_text(encoding="utf-8"))[0]

    def find_task(name, tasks):
        for task in tasks:
            if task.get("name") == name:
                return copy.deepcopy(task)
            found = find_task(name, task.get("block", []))
            if found:
                return found

    def private_paths(value):
        if isinstance(value, dict):
            return {key: private_paths(item) for key, item in value.items() if key != "become"}
        if isinstance(value, list):
            return [private_paths(item) for item in value]
        if isinstance(value, str):
            return value.replace("/etc/sonic/", str(sonic_dir) + "/")
        return value

    for name in ("port_layout_peer.yml", "sonic/login.yml"):
        path = role / name
        path.write_text(yaml.safe_dump(private_paths(yaml.safe_load(path.read_text(encoding="utf-8"))),
                                       sort_keys=False), encoding="utf-8")
    inspect = find_task("Inspect native Generic state before standard deployment", deploy["tasks"])
    synchronize = find_task("Synchronize Generic or previously Generic fanouts in standard deploy-mg", deploy["tasks"])
    active = find_task("Publish active Generic layout after the native reload and save", deploy["tasks"])
    cleanup = find_task("Remove Generic layout inputs only after successful ordinary restoration", deploy["tasks"])
    install = find_task("Install generated Generic port configuration", deploy["tasks"])
    tasks = [
        add_block,
        {"include_vars": {"file": "{{ playbook_dir }}/vars/topo_generic_example.yml"}},
        {"set_fact": {"vm_topo_config": {"DUT": "{{ topology.DUT }}"}}},
        find_task("Use the generated Generic DUT configuration", deploy["tasks"]),
        inspect, synchronize, install, active,
        {"set_fact": {"topo": "t0"}},
        inspect, synchronize, cleanup,
    ]
    playbook = [{
        "hosts": "dut", "connection": "local", "gather_facts": False,
        "environment": {"PAIRED_FIXTURE": str(fixture), "PAIRED_STATE": str(state),
                        "PAIRED_SONIC_DIR": str(sonic_dir)},
        "vars": {
            **template, "duts_name": "dut", "testbed_name": "example", "topo": "generic",
            "hwsku": "Example", "num_asics": 1, "is_bmc_topo": False,
            "deploy": True, "save": True, "device_vlan_map_list": {"dut": vlans},
            "ansible_python_interpreter": sys.executable,
        },
        "tasks": private_paths(tasks),
    }]
    (ansible_dir / "validate.yml").write_text(yaml.safe_dump(playbook, sort_keys=False), encoding="utf-8")
    (ansible_dir / "inventory").write_text(
        "dut ansible_connection=local hwsku=Example\n"
        "leaf ansible_connection=local fanout_sonic_user=fixture-user fanout_sonic_password=fixture-only\n",
        encoding="utf-8")
    config = ansible_dir / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LIBRARY=str(ansible_dir / "library"),
                       ANSIBLE_MODULE_UTILS=str(ansible_dir / "module_utils"),
                       ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"), ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
    completed = subprocess.run([executable, "-i", "inventory", "validate.yml"], cwd=ansible_dir, env=environment,
                               text=True, capture_output=True, timeout=240)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads(state.read_text(encoding="utf-8"))
    assert len(result["applied"]) == 3
    assert result["applied"][0]["changed"] is True
    assert result["applied"][1]["changed"] is False
    assert set(result["ports"]) == set(peer_ports)
    assert all(str(port["speed"]) == "25000" for port in result["ports"].values())
    assert not (sonic_dir / "port_config_generic.json").exists()
    assert not (sonic_dir / "port_config_generic.ini").exists()


@pytest.mark.parametrize("topo,virtual_dut", [
    pytest.param("generic", False, id="generic-physical"),
    pytest.param("generic", True, id="generic-virtual-dut"),
    pytest.param("t0", False, id="ordinary-neighbor-topology"),
])
def test_generic_skips_neighbor_vm_host_initialization(tmp_path, topo, virtual_dut):
    if os.name == "nt":
        pytest.skip("Ansible controller requires POSIX")
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.skip("Native Ansible controller is not installed")
    role = yaml.safe_load((ROOT / "ansible/roles/vm_set/tasks/main.yml").read_text(encoding="utf-8"))
    probes = []
    markers = {}

    def marker_task(task, label):
        probe = copy.deepcopy(task)
        for action in ("virt", "user", "acl", "block"):
            probe.pop(action, None)
        marker = tmp_path / label
        probe["command"] = {"argv": [
            sys.executable, "-c", "from pathlib import Path; Path({!r}).touch()".format(str(marker))]}
        probe["become"] = False
        markers[label] = marker
        return probe

    def select_tasks(tasks):
        for task in tasks:
            if task.get("name") in ("Require veos or SONiC or cisco VMs by default",
                                    "Initialize Generic PTF-only context"):
                probes.append(copy.deepcopy(task))
            elif "virt" in task:
                probes.append(marker_task(task, task["register"]))
            elif task.get("user", {}).get("groups") == "libvirt":
                probes.append(marker_task(task, "libvirt-group"))
            elif task.get("acl", {}).get("entity") == "libvirt-qemu":
                probes.append(marker_task(task, "qemu-acl"))
            elif task.get("when") == "vm_required is defined and vm_required == True":
                probes.append(marker_task(task, "neighbor-inventory"))
            else:
                select_tasks(task.get("block", []))

    select_tasks(role)
    add_role = yaml.safe_load((ROOT / "ansible/roles/vm_set/tasks/add_topo.yml").read_text(encoding="utf-8"))
    export = next(task for task in add_role if task.get("name") == "Save PTF image")
    probes.append(marker_task(export, "neighbor-ptf-image"))
    assert len(markers) == 7
    snapshot = tmp_path / "vm-context.json"
    probes.append({"copy": {"content": "{{ context | to_json }}", "dest": str(snapshot)},
                   "vars": {"context": {"vm_required": "{{ vm_required }}", "VM_hosts": "{{ VM_hosts }}",
                                        "VM_targets": "{{ VM_targets }}", "vm_properties": "{{ vm_properties }}"}}})
    playbook = tmp_path / "validate.yml"
    playbook.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"topo": topo, "is_vs_testbed": virtual_dut, "ansible_user": "offline-user",
                 "package_installation": True, "vm_state_string": "paused",
                 "vm_type": "vsonic", "ptf_on_neighbor": True,
                 "VM_hosts": ["VM0001"], "VM_targets": ["VM0001"],
                 "vm_properties": {"previous-neighbor": {}}, "ansible_python_interpreter": sys.executable},
        "tasks": probes,
    }], sort_keys=False), encoding="utf-8")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback=default\nretry_files_enabled=False\n", encoding="utf-8")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"),
                       ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
    completed = subprocess.run([executable, "-i", "localhost,", str(playbook)], cwd=tmp_path,
                               env=environment, text=True, capture_output=True, timeout=120)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    for label, marker in markers.items():
        expected = topo != "generic" if label in ("neighbor-inventory", "neighbor-ptf-image") \
            else topo != "generic" or virtual_dut
        assert marker.exists() == expected, label
    context = json.loads(snapshot.read_text(encoding="utf-8"))
    assert context["vm_required"] is (topo != "generic")
    assert context["VM_hosts"] == ([] if topo == "generic" else ["VM0001"])
    assert context["VM_targets"] == ([] if topo == "generic" else ["VM0001"])
    assert context["vm_properties"] == ({} if topo == "generic" else {"previous-neighbor": {}})
