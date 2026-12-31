"""Offline tests for generating expected facts from a synthetic assignment, topology and port table."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest
import yaml


pytestmark = pytest.mark.topology("any")
GENERATOR = Path(__file__).resolve().parents[1] / "topology_facts_generator.py"
spec = importlib.util.spec_from_file_location("topology_facts_generator", GENERATOR)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)

PORT_CONFIG = "# name lanes alias index speed\n" + "".join(
    f"Ethernet{i * 4} {i} Ethernet{i + 1}/1 {i + 1} 100000\n" for i in range(6))
EXPECTED_FIELDS = {
    "inventory_hostname", "minigraph_hostname", "minigraph_hwsku", "minigraph_device_metadata", "deployment_id",
    "minigraph_devices", "minigraph_neighbors", "minigraph_ports", "minigraph_port_indices",
    "minigraph_port_alias_to_name_map", "minigraph_port_name_to_alias_map", "minigraph_bgp", "minigraph_bgp_asn",
    "minigraph_bgp_peers_with_range", "minigraph_portchannels", "minigraph_vlans", "minigraph_vlan_interfaces",
    "minigraph_portchannel_interfaces", "minigraph_interfaces", "minigraph_lo_interfaces", "minigraph_mgmt_interface",
    "minigraph_acls", "minigraph_mgmt", "minigraph_console", "minigraph_underlay_neighbors",
    "minigraph_underlay_devices", "ntp_servers", "syslog_servers", "forced_mgmt_routes",
    "dhcp_servers", "dhcpv6_servers",
}


@pytest.fixture
def inputs():
    peer = "R01T1"
    links = {f"Ethernet{i * 4}": {"peer": "fanout", "port": f"p{i}", "speed": 100000} for i in range(4)}
    assignment = {
        "testbed": "demo", "dut": "leaf", "topology": "t0", "asic_count": 1, "hwsku": "Arista-7050CX3-32S-C32",
        "physical_links": links, "mgmt_prefix": "192.0.2.3/24", "vm_management": {peer: "192.0.2.4"},
        "policy": {
            "loopback": {"ipv4": ["192.0.2.60/32"], "ipv6": ["2001:db8:1::1/128"]},
            "passive_peers": [{"name": "passive", "ip_range": ["198.51.100.0/25"]}],
            "ntp_servers": [], "syslog_servers": [], "forced_mgmt_routes": [],
            "dhcp_servers": ["192.0.2.11"], "dhcpv6_servers": ["2001:db8::11"],
            "deployment_id": "1", "zebra_nexthop": "disabled", "data_plane_acl": True,
        },
    }
    topology = {
        "topology": {
            "host_interfaces": [0, 1], "disabled_host_interfaces": [0],
            "VMs": {peer: {"vm_offset": 0, "vlans": [2, 3]}},
            "DUT": {"vlan_configs": {"default_vlan_config": "access", "access": {
                "Vlan20": {"id": 20, "intfs": [1], "prefix": "198.51.100.1/25"}}}},
        },
        "configuration_properties": {"common": {"dut_type": "ToRRouter", "dut_asn": 64512}},
        "configuration": {peer: {
            "interfaces": {"Ethernet1": {"lacp": 1}, "Ethernet2": {"lacp": 1},
                           "Port-Channel1": {"ipv4": "203.0.113.1/31", "ipv6": "2001:db8::2/126"}},
            "bgp": {"asn": 64513, "peers": {64512: ["203.0.113.0", "2001:db8::1"]}},
        }},
    }
    return assignment, topology


def test_expected_ports_peers_and_bindings(inputs):
    """Logical peer ports come from the topology, not the fanout labels or platform aliases."""
    bundle = generator.build_bundle(*inputs, PORT_CONFIG)
    assert bundle["metadata"] == {"testbed": "demo", "duts": ["leaf"], "ptf_map": {str(i): i for i in range(4)}}
    facts = bundle["hosts"]["leaf"]["default"]["ansible_facts"]
    assert set(facts) == EXPECTED_FIELDS
    assert facts["minigraph_portchannels"]["PortChannel101"]["members"] == ["Ethernet8", "Ethernet12"]
    assert facts["minigraph_neighbors"]["Ethernet12"] == {"name": "R01T1", "port": "Ethernet2", "namespace": ""}
    assert facts["minigraph_port_alias_to_name_map"]["Ethernet4/1"] == "Ethernet12"
    assert facts["minigraph_port_indices"]["Ethernet12"] == 3
    assert facts["minigraph_port_indices"]["Ethernet20"] == 5 and "5" not in bundle["metadata"]["ptf_map"]
    assert facts["minigraph_vlans"]["Vlan20"]["members"] == ["Ethernet4"]
    assert facts["minigraph_vlan_interfaces"][0]["peer_addr"] == "198.51.100.2"
    assert "Ethernet0" not in facts["minigraph_neighbors"]
    assert {(p["addr"], p["peer_addr"]) for p in facts["minigraph_bgp"]} == {
        ("203.0.113.1", "203.0.113.0"), ("2001:DB8::2", "2001:DB8::1")}
    assert facts["dhcp_servers"] == ["192.0.2.11"]


def test_disabled_host_cable_does_not_change_logical_facts(inputs):
    assignment, topology = inputs
    wired = generator.build_bundle(assignment, topology, PORT_CONFIG)
    del assignment["physical_links"]["Ethernet0"]
    assert generator.build_bundle(assignment, topology, PORT_CONFIG) == wired


@pytest.mark.parametrize("label,groups,expected", [
    ("R01T1", ["leaf", "missing", "spine", "common"], "SpineRouter"),
    ("peer-a", ["spine", "leaf"], "LeafRouter"),
    ("R01T1A", ["common"], "LeafRouter"),
    ("R01LT2", [], "LowerSpineRouter"),
    ("R01FT2", [], "FabricSpineRouter"),
    ("R01UT2", [], "UpperSpineRouter"),
])
def test_neighbor_type_uses_properties_before_name(inputs, label, groups, expected):
    assignment, topology = inputs
    for mapping in (assignment["vm_management"], topology["topology"]["VMs"], topology["configuration"]):
        mapping[label] = mapping.pop("R01T1")
    topology["configuration_properties"].update(leaf={"device_type": "LeafRouter"},
                                                spine={"device_type": "SpineRouter"})
    topology["configuration"][label]["properties"] = groups
    facts = generator.build_bundle(assignment, topology, PORT_CONFIG)["hosts"]["leaf"]["default"]["ansible_facts"]
    assert facts["minigraph_devices"][label]["type"] == expected


@pytest.mark.parametrize("routed,fact", [
    ("Ethernet1", "minigraph_interfaces"),
    ("Port-Channel1", "minigraph_portchannel_interfaces"),
])
def test_routed_peer_is_the_configured_neighbor(inputs, routed, fact):
    """A routed interface and its BGP session must identify the same configured neighbor."""
    assignment, topology = inputs
    neighbor = topology["configuration"]["R01T1"]
    if routed == "Ethernet1":
        topology["topology"]["VMs"]["R01T1"]["vlans"] = [2]
        neighbor["interfaces"] = {}
    neighbor["interfaces"][routed] = {"ipv4": "203.0.113.5/29", "ipv6": "2001:db8::3/126"}
    neighbor["bgp"]["peers"][64512] = ["203.0.113.1", "2001:db8::1"]

    facts = generator.build_bundle(assignment, topology, PORT_CONFIG)["hosts"]["leaf"]["default"]["ansible_facts"]
    expected = {"203.0.113.1": "203.0.113.5", "2001:db8::1": "2001:db8::3"}
    assert {row["addr"]: row["peer_addr"] for row in facts[fact]} == expected
    assert {row["peer_addr"].lower(): row["addr"].lower() for row in facts["minigraph_bgp"]} == expected


@pytest.mark.parametrize("notation", ["prefixes", "quoted-asns"])
def test_bgp_input_notation_preserves_routed_facts(inputs, notation):
    assignment, topology = inputs
    expected = generator.build_bundle(assignment, topology, PORT_CONFIG)
    bgp = topology["configuration"]["R01T1"]["bgp"]
    if notation == "prefixes":
        bgp["peers"][64512] = ["203.0.113.0/31", "2001:db8::1/126"]
    else:
        topology["configuration_properties"]["common"]["dut_asn"] = "64512"
        bgp["peers"]["64512"] = bgp["peers"].pop(64512)
        bgp["asn"] = "64513"
    assert generator.build_bundle(assignment, topology, PORT_CONFIG) == expected


def test_t1_lag_with_routed_and_bundled_ports(inputs):
    """T1-LAG keeps routed interfaces distinct from LAGs and does not inherit T0 VLAN services."""
    assignment, topology = inputs
    assignment.update(topology="t1-lag", vm_management={"R01T0": "192.0.2.4", "R02T2": "192.0.2.5"})
    assignment["policy"]["passive_peers"] = []
    topology["configuration_properties"]["common"]["dut_type"] = "LeafRouter"
    topology["topology"] = {"VMs": {"R01T0": {"vlans": [3, 2], "vm_offset": 1},
                                    "R02T2": {"vlans": [0], "vm_offset": 0}}}
    topology["configuration"]["R01T0"] = topology["configuration"].pop("R01T1")
    topology["configuration"]["R02T2"] = {
        "interfaces": {"Ethernet1": {"ipv4": "203.0.113.3/31", "ipv6": "2001:db8:2::1/127"}},
        "bgp": {"asn": 64514, "peers": {64512: ["203.0.113.2", "2001:db8:2::"]}},
    }
    facts = generator.build_bundle(assignment, topology, PORT_CONFIG)["hosts"]["leaf"]["default"]["ansible_facts"]
    assert [ip["attachto"] for ip in facts["minigraph_interfaces"]] == ["Ethernet0"] * 2
    assert [ip["attachto"] for ip in facts["minigraph_portchannel_interfaces"]] == ["PortChannel101"] * 2
    assert facts["minigraph_portchannels"]["PortChannel101"]["members"] == ["Ethernet12", "Ethernet8"]
    assert facts["minigraph_acls"] == {"DataAcl": ["Ethernet12", "Ethernet8", "Ethernet0"]}
    assert [facts["minigraph_neighbors"][p]["port"] for p in ("Ethernet8", "Ethernet12")] == ["Ethernet1", "Ethernet2"]
    assert not facts["minigraph_vlans"] and not facts["dhcp_servers"] and not facts["dhcpv6_servers"]


def test_management_profile_changes_only_management_facts(inputs):
    """A change of management profile preserves data-plane addressing, DHCP, and the PTF map."""
    assignment, topology = inputs
    plain = generator.build_bundle(assignment, topology, PORT_CONFIG)
    assignment["management_profile"] = "plain"
    assert generator.build_bundle(assignment, topology, PORT_CONFIG) == plain
    assignment.update(management_profile="ipv6-only", mgmt_prefix="2001:db8:7::23/120")
    services = {"ntp_servers": ["2001:db8::9", "2001:db8::4"], "syslog_servers": ["2001:db8::a"],
                "forced_mgmt_routes": ["2001:db8:2::1/64", "2001:db8:1::/64"]}
    assignment["policy"].update(services)
    actual = generator.build_bundle(assignment, topology, PORT_CONFIG)
    assert actual["metadata"] == plain["metadata"]
    before = plain["hosts"]["leaf"]["default"]["ansible_facts"]
    after = actual["hosts"]["leaf"]["default"]["ansible_facts"]
    assert before.keys() == after.keys()
    assert {k for k in before if before[k] != after[k]} == set(services) | {
        "minigraph_devices", "minigraph_mgmt_interface"}
    assert {k: after[k] for k in services} == services
    assert after["minigraph_mgmt_interface"] == {
        "alias": "eth0", "addr": "2001:db8:7::23", "prefixlen": "120", "mask": "120", "gwaddr": "2001:db8:7::1"}
    assert after["minigraph_devices"] == {
        **before["minigraph_devices"], "leaf": dict(before["minigraph_devices"]["leaf"], mgmt_addr=None)}


@pytest.mark.parametrize("profile,prefix,policy,reason", [
    ("auto", "192.0.2.3/24", {}, "management profile"),
    ("plain", "192.0.2.3", {}, "management prefix"),
    ("plain", "2001:db8::2/64", {}, "management prefix"),
    ("ipv6-only", "192.0.2.3/24", {}, "management prefix"),
    ("ipv6-only", "2001:db8::2", {}, "management prefix"),
    ("ipv6-only", "2001:db8::2/64", {"ntp_servers": ["192.0.2.3"]}, "ntp_servers"),
    ("ipv6-only", "2001:db8::2/64", {"syslog_servers": ["192.0.2.3"]}, "syslog_servers"),
    ("ipv6-only", "2001:db8::2/64", {"forced_mgmt_routes": ["192.0.2.0/24"]}, "forced_mgmt_routes"),
])
def test_inconsistent_management_assignment_is_rejected(inputs, profile, prefix, policy, reason):
    """Do not guess the prefix, address family, or service policy."""
    assignment, topology = inputs
    assignment.update(management_profile=profile, mgmt_prefix=prefix)
    assignment["policy"].update(policy)
    with pytest.raises(ValueError, match=reason):
        generator.build_bundle(assignment, topology, PORT_CONFIG)


@pytest.mark.parametrize("bad_input,reason", [
    ("wire", "Missing intended cabling"), ("peer", "local peer"), ("binding", "assigned neighbor set"),
    ("alias", "Ambiguous port order"), ("missing-index", "Missing platform port index"),
    ("multi-asic", "single-ASIC"), ("peer-group", "BGP peer group"),
    ("active-wire", "Missing intended cabling"), ("disabled-vm", "Overlapping"), ("disabled-index", "port index"),
    ("delegated", "init_cfg_profile"), ("foreign-dut", "dut_index"), ("confederation", "confederation"),
    ("boolean-asn", "ASN"),
])
def test_incomplete_or_unsupported_intent_fails(inputs, bad_input, reason):
    """Ambiguous identity, ports, or BGP intent must not produce expected facts."""
    assignment, topology = inputs
    table = PORT_CONFIG
    neighbor = topology["configuration"]["R01T1"]
    if bad_input == "wire":
        del assignment["physical_links"]["Ethernet12"]
    elif bad_input == "active-wire":
        topology["topology"]["host_interfaces"].append(4)
    elif bad_input in ("disabled-vm", "disabled-index"):
        index = 2 if bad_input == "disabled-vm" else 6
        topology["topology"]["host_interfaces"].append(index)
        topology["topology"]["disabled_host_interfaces"].append(index)
    elif bad_input == "delegated":
        neighbor["init_cfg_profile"] = "external"
    elif bad_input == "foreign-dut":
        neighbor["interfaces"]["Ethernet1"]["dut_index"] = 1
    elif bad_input == "confederation":
        neighbor["bgp"]["peer_in_bgp_confed"] = True
    elif bad_input == "boolean-asn":
        neighbor["bgp"]["asn"] = True
    elif bad_input == "peer":
        neighbor["bgp"]["peers"][64512][1] = "2001:db8:ffff::1"
    elif bad_input == "binding":
        assignment["vm_management"].clear()
    elif bad_input == "multi-asic":
        assignment["asic_count"] = 2
    elif bad_input == "peer-group":
        neighbor["bgp"]["peers"][64514] = ["203.0.113.9"]
    elif bad_input == "missing-index":
        table = "\n".join(row for row in table.splitlines() if not row.startswith("Ethernet4 "))
    else:
        table = table.replace("2 Ethernet3/1", "2 Ethernet2/1")
    with pytest.raises(ValueError, match=reason):
        generator.build_bundle(assignment, topology, table)


def test_cli_writes_repeatable_new_file(inputs, tmp_path):
    """The file interface matches the Python API and refuses to overwrite an existing result."""
    assignment, topology = inputs
    (tmp_path / "assignment.json").write_text(json.dumps(assignment), encoding="utf-8")
    (tmp_path / "topology.yml").write_text(yaml.safe_dump(topology), encoding="utf-8")
    (tmp_path / "port_config.ini").write_text(PORT_CONFIG, encoding="utf-8")
    cmd = [sys.executable, str(GENERATOR), "--assignment", "assignment.json", "--topology", "topology.yml",
           "--port-config", "port_config.ini", "--output"]
    for output in ("a.json", "b.json"):
        subprocess.run(cmd + [output], cwd=tmp_path, check=True)
    expected = generator.encoded(generator.build_bundle(assignment, topology, PORT_CONFIG))
    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes() == expected
    (tmp_path / "a.json").write_bytes(b"keep")
    assert subprocess.run(cmd + ["a.json"], cwd=tmp_path, capture_output=True).returncode != 0
    assert (tmp_path / "a.json").read_bytes() == b"keep"
