"""Regressions for FRR's two explicit interface locations in BGP route JSON."""
import ast
import ipaddress
from pathlib import Path
import re
from unittest.mock import Mock

import pytest


MODULE = Path(__file__).resolve().parents[1] / "bgp_unnumbered_helpers.py"


@pytest.mark.parametrize("peers", [
    "4200200000 4200400000", "4200200000,4200400000", "4200200000, 4200400000", "4200200000-4200200001,4200400000",
])
def test_confed_peers_accepts_frr_and_eos_list_formats(peers):
    nodes = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in ("_parse_as_list", "_bgp_config")]
    namespace = {"re": re, "pytest_assert": Mock()}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    config = f"router bgp 4200300000\n bgp confederation identifier 4200100000\n bgp confederation peers {peers}\n"
    expected = {4200200000, 4200400000} | ({4200200001} if "-" in peers else set())
    assert namespace["_bgp_config"](config, "peer") == {
        "member": 4200300000, "identifier": 4200100000, "peers": expected,
    }


def _fail(condition, message):
    if not condition:
        pytest.fail(message)


@pytest.mark.parametrize("asns, valid", [
    ([65002], True), ([65002, 65002], True), ([65002, 65003], False), ([65001, 65001], False),
])
def test_shared_member_scenario_requires_one_common_peer_as(asns, valid):
    node, = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name == "_validate_scenario"]
    namespace = {"pytest_assert": _fail}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(MODULE), "exec"), namespace)
    dut = {"member": 65001, "identifier": 65000, "peers": {65002, 65003}}
    peers = [{"name": str(index), "asn": asn, "bgp": {"member": asn, "identifier": 65000, "peers": {65001}}}
             for index, asn in enumerate(asns)]
    if valid:
        assert namespace["_validate_scenario"]("confed_shared_member", dut, peers) == dut
    else:
        with pytest.raises(pytest.fail.Exception, match="share one member-AS"):
            namespace["_validate_scenario"]("confed_shared_member", dut, peers)


@pytest.mark.parametrize("fault", [
    None, "not-selected", "not-advertised", "not-received", "dut-loss", "peer-loss", "dut-unreachable",
])
def test_direct_check_covers_routes_and_ping_in_both_directions(fault):
    names = {"check_direct_reachability", "_check_eos_ping", "_check_ping"}
    nodes = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in names]

    def ping(count, loss):
        received = 0 if fault == "dut-unreachable" else count - (loss and count > 1)
        return f"{count} packets transmitted, {received} received"

    advertised = {} if fault == "not-advertised" else {"fc00:1::/64": {}}
    export = Mock()
    namespace = {
        "re": re, "logger": Mock(), "pytest_assert": _fail, "TIMEOUT": 1, "INTERVAL": 1, "PING_COUNT": 20,
        "wait_until": lambda timeout, interval, delay, check: check(),
        "_vtysh_json": Mock(return_value={"advertisedRoutes": advertised}),
        "_route_uses_peer": Mock(return_value=fault != "not-selected"),
        "_eos_uses_dut": Mock(return_value=fault != "not-received"), "_check_confed_export": export,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    host = Mock(eos_command=Mock(side_effect=lambda commands: {
        "stdout": [ping(int(commands[0].split()[-1]), fault == "peer-loss")]}))
    dut = Mock(command=Mock(side_effect=lambda argv, **_: {
        "stdout": ping(int(argv[argv.index("-c") + 1]), fault == "dut-loss")}))
    peer = {"name": "peer", "host": host, "keys": {6: "Ethernet0"},
            "loopbacks": {6: ("2001:db8::1", "2001:db8::1/128")}}
    view = {"peers": [peer], "confed": {"member": 65001}}

    def check():
        namespace["check_direct_reachability"](dut, view, ("fc00:1::32", "fc00:1::/64"), 6)

    if fault is None:
        check()
        assert [call.kwargs["commands"] for call in host.eos_command.call_args_list] == [
            [f"ping ipv6 fc00:1::32 source 2001:db8::1 repeat {count}"] for count in (1, 20)]
        export.assert_called_once_with(view["confed"], peer, "fc00:1::/64")
        return
    message = {"dut-loss": "DUT -> peer failed", "peer-loss": "peer -> DUT failed",
               "dut-unreachable": "DUT -> peer never replied"}.get(fault, "not exchanged")
    with pytest.raises(pytest.fail.Exception, match=message):
        check()


@pytest.mark.parametrize("version, knob, expected", [
    (4, None, ("10.1.0.32", "10.1.0.32/32")),
    (6, None, ("fc00:1::32", "fc00:1::/64")),
    (6, "false", ("fc00:1::32", "fc00:1::/64")),
    (6, "true", ("fc00:1::32", "fc00:1::32/128")),
])
def test_dut_loopback_uses_the_advertised_prefix(version, knob, expected):
    node, = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name == "_dut_loopback"]
    addresses = {ipaddress.ip_address(value) for value in ("10.1.0.32", "fc00:1::32", "fe80::1")}
    namespace = {"ipaddress": ipaddress, "pytest_assert": Mock(), "_link_addresses": Mock(return_value=addresses)}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(MODULE), "exec"), namespace)
    localhost = {} if knob is None else {"bgp_adv_lo_prefix_as_128": knob}
    assert namespace["_dut_loopback"](None, {"DEVICE_METADATA": {"localhost": localhost}}, version) == expected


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
        nexthop["interface"] = "Ethernet0"
    assert route_uses_peer(route, peer)


def test_missing_interface_evidence_is_rejected(route_uses_peer, route, peer):
    del route["paths"][0]["peer"]["interface"]
    assert not route_uses_peer(route, peer)


def test_conflicting_peer_interface_is_rejected(route_uses_peer, route, peer):
    route["paths"][0]["peer"]["interface"] = "Ethernet4"
    for nexthop in route["paths"][0]["nexthops"]:
        nexthop["interface"] = "Ethernet0"
    assert not route_uses_peer(route, peer)


def test_conflicting_nexthop_interface_is_rejected(route_uses_peer, route, peer):
    for nexthop in route["paths"][0]["nexthops"]:
        nexthop["interface"] = "Ethernet4"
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


@pytest.mark.parametrize("policy, permitted, withheld", [
    (None, None, False),
    ("TO_PEER", {"0.0.0.0/0": [], "192.0.2.9/32": []}, True),
    ("TO_PEER", {"0.0.0.0/0": [], "198.51.100.1/32": []}, False),
])
def test_export_is_withheld_only_by_the_outbound_policy(policy, permitted, withheld):
    nodes = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in ("_af", "_export_withheld")]
    family = {} if policy is None else {"routeMapForOutgoingAdvertisements": policy}
    replies = {
        "show bgp neighbors Ethernet0 json": {"Ethernet0": {"addressFamilyInfo": {"ipv4Unicast": family}}},
        "show bgp ipv4 unicast route-map TO_PEER json": {"routes": permitted},
    }
    namespace = {"pytest_assert": _fail, "_vtysh_json": lambda _, command: replies[command]}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    recipient = {"name": "peer", "keys": {4: "Ethernet0"}}
    assert namespace["_export_withheld"](None, recipient, "198.51.100.1/32", 4) is withheld


@pytest.mark.parametrize(("scenario", "missing", "ready"), [
    ("confed_boundary", "external-export", True),
    ("confed_boundary", "external-default", False),
    ("confed_boundary", "external-exact-next-hop", False),
    ("confed_boundary", "external-export-not-withheld", False),
    ("confed_boundary", "internal-export", True),
    ("confed_boundary", "both-exports", True),
    ("confed_boundary", "both-exports-wrong-internal-default", False),
    ("confed_boundary", "dut-path", False),
    ("plain", "external-export", False),
])
def test_boundary_exact_export_takes_precedence_over_default(scenario, missing, ready):
    names = {"_routes_ready"}
    nodes = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    internal, external = [
        {"name": name, "keys": {4: key}, "loopbacks": {4: (prefix.split("/")[0], prefix)}, "unnumbered": False}
        for name, key, prefix in [
            ("internal", "192.0.2.1", "198.51.100.1/32"),
            ("external", "192.0.2.2", "198.51.100.2/32"),
        ]
    ]
    internal["unnumbered"] = True
    no_internal_export = missing in ("internal-export", "both-exports", "both-exports-wrong-internal-default")
    no_external_export = missing in (
        "external-export", "external-default", "external-export-not-withheld",
        "both-exports", "both-exports-wrong-internal-default",
    )

    def vtysh(_, command):
        if command.endswith("advertised-routes json"):
            if internal["keys"][4] in command.split():
                return {"advertisedRoutes": {} if no_internal_export else {"198.51.100.2/32": {}}}
            advertised = {} if no_external_export else {"198.51.100.1/32": {}}
            return {"advertisedRoutes": advertised}
        return {"paths": []} if missing == "dut-path" and "198.51.100.1/32" in command else {"paths": [{}]}

    eos_uses_dut = Mock(side_effect=lambda peer, _: peer is internal or missing != "external-exact-next-hop")
    default_uses_dut = Mock(side_effect=lambda peer, _: missing != "external-default"
                            and (peer is external or missing != "both-exports-wrong-internal-default"))
    namespace = {
        "_sessions_ready": Mock(return_value=True), "_vtysh_json": Mock(side_effect=vtysh),
        "_route_uses_peer": lambda route, peer: bool(route["paths"]), "_eos_uses_dut": eos_uses_dut,
        "_export_withheld": Mock(return_value=missing != "external-export-not-withheld"),
        "_eos_default_uses_dut": default_uses_dut,
        "logger": Mock(),
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    assert namespace["_routes_ready"](None, [internal, external], 4, scenario) is ready
    if ready and missing == "external-export":
        eos_uses_dut.assert_called_once_with(internal, "198.51.100.2/32")
    if missing.startswith("both-exports"):
        assert [call.args for call in default_uses_dut.call_args_list] == [
            (external, "198.51.100.1/32"), (internal, "198.51.100.2/32"),
        ]


@pytest.mark.parametrize(("prefix", "default", "dut_ip", "other_ip"), [
    ("198.51.100.1/32", "0.0.0.0/0", "192.0.2.1", "192.0.2.2"),
    ("2001:db8:1::1/128", "::/0", "2001:db8::1", "2001:db8::2"),
])
@pytest.mark.parametrize("unnumbered", [False, True])
def test_default_must_be_effective_and_use_dut_next_hops(prefix, default, dut_ip, other_ip, unnumbered):
    names = {"_eos_default_uses_dut", "_eos_vias_use_dut", "_dut_next_hops", "_eos_interface_name"}
    nodes = [node for node in ast.parse(MODULE.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    if unnumbered:
        dut_ip, other_ip = "fe80::1", "fe80::2"
    namespace = {"ipaddress": ipaddress, "re": re, "_address": ipaddress.ip_address, "pytest_assert": Mock()}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE), "exec"), namespace)
    uses_dut = namespace["_eos_default_uses_dut"]
    via = {"nexthopAddr": dut_ip, "interface": "Ethernet1"}
    routes = {default: {"vias": [via]}}
    cli = Mock(return_value={"stdout": [{"vrfs": {"default": {"routes": routes}}}]})
    peer = {"host": Mock(eos_command=cli), "dut_addresses": {ipaddress.ip_address(dut_ip)},
            "unnumbered": unnumbered, "eos_interface": "Et1"}
    assert uses_dut(peer, prefix)
    destination = ipaddress.ip_network(prefix).network_address
    command = f"show {'ip' if destination.version == 4 else 'ipv6'} route {destination}"
    cli.assert_called_once_with(commands=[{"command": command, "output": "json"}])
    routes[default]["vias"].append({"nexthopAddr": other_ip, "interface": "Ethernet1"})
    assert not uses_dut(peer, prefix)
    routes[default]["vias"].pop()
    if unnumbered:
        via["interface"] = "Ethernet2"
        assert not uses_dut(peer, prefix)
        via["interface"] = "Ethernet1"
    routes[prefix] = {"vias": [{"nexthopAddr": dut_ip}]}
    assert not uses_dut(peer, prefix)
