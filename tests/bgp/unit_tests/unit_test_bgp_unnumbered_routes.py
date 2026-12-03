"""Regressions for FRR's two explicit interface locations in BGP route JSON."""
import ast
import ipaddress
from pathlib import Path

import pytest


MODULE = Path(__file__).resolve().parents[1] / "bgp_unnumbered_helpers.py"


@pytest.fixture
def route_uses_peer():
    names = {"_address", "_best_paths", "_route_uses_peer"}
    tree = ast.parse(MODULE.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == names
    namespace = {"ipaddress": ipaddress}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    return namespace["_route_uses_peer"]


@pytest.fixture
def route():
    return {"paths": [{
        "valid": True,
        "bestpath": {"overall": True, "selectionReason": "First path received"},
        "fibInstalled": True,
        "nexthops": [
            {"ip": "fe80::2", "afi": "ipv6", "scope": "link-local", "accessible": True},
            {"ip": "fe80::2", "afi": "ipv6", "scope": "link-local", "accessible": True, "used": True},
        ],
        "peer": {"peerId": "fe80::2", "routerId": "192.0.2.1", "interface": "Ethernet0", "type": "external"},
    }]}


@pytest.fixture
def peer():
    return {"unnumbered": True, "keys": {4: "Ethernet0", 6: "Ethernet0"}}


def test_frr_peer_interface_without_nexthop_interface(route_uses_peer, route, peer):
    assert route_uses_peer(route, peer)


def test_explicit_nexthop_interface_remains_supported(route_uses_peer, route, peer):
    del route["paths"][0]["peer"]["interface"]
    for nexthop in route["paths"][0]["nexthops"]:
        nexthop["interfaceName"] = "Ethernet0"
    assert route_uses_peer(route, peer)


def test_missing_interface_evidence_is_rejected(route_uses_peer, route, peer):
    del route["paths"][0]["peer"]["interface"]
    assert not route_uses_peer(route, peer)


def test_conflicting_peer_interface_is_rejected(route_uses_peer, route, peer):
    route["paths"][0]["peer"]["interface"] = "Ethernet4"
    for nexthop in route["paths"][0]["nexthops"]:
        nexthop["interfaceName"] = "Ethernet0"
    assert not route_uses_peer(route, peer)


def test_conflicting_nexthop_interface_is_rejected(route_uses_peer, route, peer):
    for nexthop in route["paths"][0]["nexthops"]:
        nexthop["interfaceName"] = "Ethernet4"
    assert not route_uses_peer(route, peer)


@pytest.mark.parametrize("address", ["2001:db8::2", "192.0.2.2"])
def test_non_link_local_nexthop_is_rejected(route_uses_peer, route, peer, address):
    for nexthop in route["paths"][0]["nexthops"]:
        nexthop["ip"] = address
    assert not route_uses_peer(route, peer)


@pytest.mark.parametrize("state", ["invalid", "not-best"])
def test_non_selected_bgp_path_is_rejected(route_uses_peer, route, peer, state):
    if state == "invalid":
        route["paths"][0]["valid"] = False
    else:
        route["paths"][0]["bestpath"]["overall"] = False
    assert not route_uses_peer(route, peer)


def test_identical_link_local_on_other_interface_is_rejected(route_uses_peer, route, peer):
    peer["keys"] = {4: "Ethernet4", 6: "Ethernet4"}
    assert not route_uses_peer(route, peer)
    route["paths"][0]["peer"]["interface"] = "Ethernet4"
    assert route_uses_peer(route, peer)
