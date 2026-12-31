"""Regressions for numbered and interface-based FRR neighbor text."""
import ast
from pathlib import Path
import re
from types import SimpleNamespace

import pytest


MODULE = Path(__file__).resolve().parents[3] / "ansible" / "library" / "bgp_facts.py"


@pytest.fixture
def parse_facts():
    tree = ast.parse(MODULE.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "BgpModule"]
    assert len(nodes) == 1
    namespace = {"re": re}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    cls = namespace["BgpModule"]

    def fail_json(**kwargs):
        raise AssertionError(kwargs["msg"])

    def parse(output):
        module = cls.__new__(cls)
        module.module = SimpleNamespace(fail_json=fail_json)
        module.out = output
        module.facts = {"bgp_neighbors": {}}
        module.parse_neighbors()
        module.get_statistics()
        return module.facts

    return parse


def neighbor(header, state="Established", description="peer", router_id="192.0.2.2"):
    return (
        f"BGP neighbor {header}, remote AS 64513, local AS 64512, external link\n"
        f" Description: {description}\n"
        " Member of peer-group TEST_PEERS for session parameters\n"
        f"  BGP version 4, remote router ID {router_id}, local router ID 192.0.2.1\n"
        f"  BGP state = {state}\n"
        " For address family: IPv4 Unicast\n"
        "  2 accepted prefixes\n"
        " For address family: IPv6 Unicast\n"
        "  3 accepted prefixes\n"
        "  Connections established 1; dropped 0\n"
    )


def test_interface_neighbor_is_keyed_by_interface(parse_facts):
    facts = parse_facts(neighbor("on Ethernet0: fe80::2"))
    assert set(facts["bgp_neighbors"]) == {"Ethernet0"}
    peer = facts["bgp_neighbors"]["Ethernet0"]
    assert peer["ip_version"] == 6
    assert peer["state"] == "established"
    assert peer["remote AS"] == 64513
    assert peer["local AS"] == 64512
    assert peer["remote routerid"] == "192.0.2.2"
    assert peer["peer group"] == "TEST_PEERS"
    assert peer["accepted prefixes"] == 5
    assert facts["bgp_statistics"]["ipv6"] == 1


@pytest.mark.parametrize("order", [
    ("v4", "interface", "v6"),
    ("interface", "v4", "v6"),
    ("v4", "v6", "interface"),
])
def test_interface_block_cannot_overwrite_adjacent_numbered_peer(parse_facts, order):
    blocks = {
        "v4": neighbor("is 192.0.2.3", state="Active", description="numbered-v4"),
        "interface": neighbor("on Ethernet0: fe80::2", description="unnumbered"),
        "v6": neighbor("is 2001:DB8::3", description="numbered-v6", router_id="192.0.2.3"),
    }
    expected = {}
    for block in blocks.values():
        expected.update(parse_facts(block)["bgp_neighbors"])
    combined = parse_facts("BGP session diagnostics\n" + "".join(blocks[name] for name in order))
    assert set(combined["bgp_neighbors"]) == {"192.0.2.3", "Ethernet0", "2001:db8::3"}
    assert combined["bgp_neighbors"] == expected
    assert combined["bgp_statistics"]["ipv4_idle"] == 1


def test_same_link_local_address_on_distinct_interfaces_is_not_collapsed(parse_facts):
    facts = parse_facts(
        neighbor("on Ethernet0: fe80::2")
        + neighbor("on Ethernet4: fe80::2", state="Active")
    )
    assert set(facts["bgp_neighbors"]) == {"Ethernet0", "Ethernet4"}
    assert facts["bgp_neighbors"]["Ethernet0"]["state"] == "established"
    assert facts["bgp_neighbors"]["Ethernet4"]["state"] == "active"
    assert facts["bgp_statistics"]["ipv6"] == 2
    assert facts["bgp_statistics"]["ipv6_idle"] == 1


@pytest.mark.parametrize("link_type", ["internal", "external"])
def test_interface_confederation_membership_is_retained(parse_facts, link_type):
    block = neighbor("on Ethernet0: fe80::2").replace("external link", f"confed-{link_type} link")
    peer = parse_facts(block)["bgp_neighbors"]["Ethernet0"]
    assert peer["confed_peer"] is True
    assert peer["confed_peer_type"] == link_type


def test_shutdown_interface_is_included_in_admin_down_statistics(parse_facts):
    block = neighbor("on Ethernet0: fe80::2", state="Idle")
    facts = parse_facts(block + "  Administratively shut down\n")
    assert facts["bgp_neighbors"]["Ethernet0"]["admin"] == "down"
    assert facts["bgp_statistics"]["ipv6_admin_down"] == 1
    assert facts["bgp_statistics"]["ipv6_idle"] == 0


@pytest.mark.parametrize("address,version", [("192.0.2.3", 4), ("2001:DB8::3", 6)])
def test_numbered_dynamic_neighbor_format_is_preserved(parse_facts, address, version):
    facts = parse_facts(neighbor(f"is *{address}"))
    assert set(facts["bgp_neighbors"]) == {address.lower()}
    peer = facts["bgp_neighbors"][address.lower()]
    assert peer["ip_version"] == version
    assert peer["state"] == "established"
    assert peer["accepted prefixes"] == 5
