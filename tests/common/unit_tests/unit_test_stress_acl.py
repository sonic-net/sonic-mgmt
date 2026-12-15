"""Check ACL scale traffic against the real upstream route generator."""

import ast
import ipaddress
import math
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def helpers():
    namespace = {"ipaddress": ipaddress, "math": math}
    for path, names in [
        (ROOT / "tests/acl/test_stress_acl.py", {"generate_ipv4_addresses", "generate_acl_rules"}),
        (ROOT / "ansible/library/announce_routes.py", {"generate_routes"}),
    ]:
        tree = ast.parse(path.read_text())
        definitions = [
            node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in names)
            or (isinstance(node, ast.Assign)
                and all(isinstance(target, ast.Name) and target.id.isupper() for target in node.targets))
        ]
        exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


@pytest.mark.parametrize("topology,router_type,topo_type", [
    ("t1-lag-vpp", "spine", "t1"),
    ("t1-lag", "spine", "t1"),
    ("t0-vpp", "leaf", "t0"),
    ("t0", "leaf", "t0"),
    ("t0-backend", "leaf", "t0"),
])
def test_scale_destinations_are_announced_upstream(helpers, topology, router_type, topo_type):
    """Keep every scale destination upstream-reachable, including without a default route."""
    with (ROOT / "ansible/vars" / f"topo_{topology}.yml").open() as stream:
        common = yaml.safe_load(stream)["configuration_properties"]["common"]
    parameters = {
        name: common.get(name, helpers[name.upper()])
        for name in (
            "podset_number", "tor_number", "tor_subnet_number", "spine_asn",
            "leaf_asn_start", "tor_asn_start", "tor_subnet_size", "max_tor_subnet_number",
        )
    }
    routes, _ = helpers["generate_routes"](
        family="v4", nexthop=common["nhipv4"], nexthop_v6=common["nhipv6"],
        topo=topo_type, router_type=router_type, no_default_route=True, **parameters)
    upstream_subnets = {ipaddress.ip_network(prefix) for prefix, _, _ in routes}
    rules = helpers["generate_acl_rules"]("STRESS_ACL_MANY", 767)["ACL_RULE"]
    for rule in rules.values():
        destination = ipaddress.ip_address(rule["DST_IP"])
        assert any(destination in subnet for subnet in upstream_subnets), (
            f"{destination} is not advertised by {topology} upstream neighbors")


@pytest.mark.parametrize("count", [200, 767])
def test_scale_rules_keep_distinct_matches_and_alternate_actions(helpers, count):
    """Preserve distinct ACL matches and both packet actions at debug and maximum scale."""
    rules = helpers["generate_acl_rules"]("STRESS_ACL_MANY", count)["ACL_RULE"]
    assert len(rules) == count
    assert len({rule["DST_IP"] for rule in rules.values()}) == count
    assert [rule["PACKET_ACTION"] for rule in rules.values()] == [
        "FORWARD" if index % 2 == 0 else "DROP" for index in range(count)
    ]
