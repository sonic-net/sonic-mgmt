import ast
import ipaddress
from pathlib import Path
import re
from runpy import run_path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader


ANSIBLE = Path(__file__).resolve().parents[3] / "ansible"
render_eos = run_path(str(ANSIBLE / "plugins" / "filter" / "bgp_unnumbered.py"))["render_unnumbered_eos"]
render_sonic = run_path(str(ANSIBLE / "module_utils" / "bgp_unnumbered.py"))["unnumbered_tables"]


@pytest.mark.parametrize(
    "base, suffixes, counts",
    [
        ("ft2-64", ("LT2",), (31,)),
        ("lt2-p32o64", ("UT2", "FT2"), (4, 12)),
        ("lma", ("UMA", "M2", "M3"), (1, 1, 1)),
        ("m1-128", ("MA",), (2,)),
    ],
)
def test_unnumbered_profile_renders_both_endpoints(base, suffixes, counts):
    variables = ANSIBLE / "vars"
    original = yaml.safe_load((variables / f"topo_{base}.yml").read_text())
    variant = yaml.safe_load((variables / f"topo_{base}_unnumber.yml").read_text())
    peers = variant.pop("bgp_unnumbered_peers")
    assert variant == original
    selected = set()
    for suffix in suffixes:
        group = [name for name in variant["topology"]["VMs"] if name.endswith(suffix)]
        selected.update(group[:len(group) // 2])
    expected = [name for name in variant["topology"]["VMs"] if name in selected]
    assert peers == expected
    assert tuple(sum(name.endswith(suffix) for name in peers) for suffix in suffixes) == counts

    templates = ANSIBLE / "roles" / "eos" / "templates"
    env = Environment(loader=FileSystemLoader(templates), trim_blocks=True, keep_trailing_newline=True)
    env.filters.update({
        "bool": bool,
        "ansible.utils.ipaddr": lambda value, _: str(ipaddress.ip_interface(value).ip),
        "ansible.utils.ipv6": lambda value: ipaddress.ip_interface(value).version == 6,
        # This filter is referenced only in the inactive converged/VRF branch.
        "get_first_loopback": lambda _: pytest.fail("Unexpected VRF template"),
    })
    sonic = {"BGP_NEIGHBOR": {}, "INTERFACE": {}, "PORT": {}}
    for index, name in enumerate(peers):
        host = variant["configuration"][name]
        props = {}
        for prop in host["properties"]:
            props.update(variant["configuration_properties"][prop])
        template = templates / f"{base}-{props['swrole']}.j2"
        # Git for Windows can check out a symlink as a file containing its target.
        while not template.is_symlink() and (target := template.read_text().strip()).endswith(".j2") \
                and "\n" not in target:
            template = templates / target
        stock = env.get_template(template.name).render(
            hostname=name, configuration=variant["configuration"], props=props,
            vm_type="ceos", bp_ifname="Ethernet2", mgmt_ip="192.0.2.1",
            mgmt_prefixlen=24, mgmt_if_index=0, snmp_rocommunity="test",
        )
        asn, = host["bgp"]["peers"]
        result = render_eos(stock, host)
        assert f"neighbor interface Ethernet1 peer-group SONIC_UNNUMBERED remote-as {asn}" in result
        assert result.count("neighbor SONIC_UNNUMBERED activate") == 2
        assert "neighbor SONIC_UNNUMBERED next-hop address-family ipv6 originate" in result
        for addr in host["bgp"]["peers"][asn]:
            assert f"neighbor {addr} " not in result
        for family in ("ipv4", "ipv6"):
            assert host["interfaces"]["Ethernet1"][family] not in result
        confed = [line for line in stock.splitlines() if "bgp confederation " in line]
        assert [line for line in result.splitlines() if "bgp confederation " in line] == confed

        # Simulate the minigraph-generated DUT Config DB for these same links.
        dut_port = f"Ethernet{index * 4}"
        sonic["PORT"][dut_port] = {}
        for dut_addr in host["bgp"]["peers"][asn]:
            remote = ipaddress.ip_address(dut_addr)
            vm_prefix = host["interfaces"]["Ethernet1"][f"ipv{remote.version}"]
            vm_intf = ipaddress.ip_interface(vm_prefix)
            sonic["BGP_NEIGHBOR"][str(vm_intf.ip)] = {
                "name": name, "asn": str(host["bgp"]["asn"]), "local_addr": dut_addr,
            }
            sonic["INTERFACE"][f"{dut_port}|{dut_addr}/{vm_intf.network.prefixlen}"] = {}
    neighbor = {"name": "unselected", "asn": "65000", "local_addr": "192.0.2.0"}
    sonic["BGP_NEIGHBOR"]["192.0.2.1"] = neighbor
    sonic["INTERFACE"]["Ethernet1000|192.0.2.0/31"] = {}
    sonic["PORT"]["Ethernet1000"] = {"admin_status": "up"}
    result = render_sonic(sonic, peers)
    assert result["PORT"] == sonic["PORT"]
    assert len(result["BGP_NEIGHBOR"]) == len(peers) + 1
    assert result["BGP_NEIGHBOR"]["192.0.2.1"] == neighbor
    assert result["INTERFACE"]["Ethernet1000|192.0.2.0/31"] == {}
    for index, name in enumerate(peers):
        dut_port = f"Ethernet{index * 4}"
        assert result["BGP_NEIGHBOR"][dut_port] == {
            "name": name, "asn": str(variant["configuration"][name]["bgp"]["asn"]),
        }
        assert result["INTERFACE"][dut_port] == {"ipv6_use_link_local_only": "enable"}
        assert not any(key.startswith(f"{dut_port}|") for key in result["INTERFACE"])


def test_reject_inconsistent_numbered_neighbor_attributes():
    sonic = {"BGP_NEIGHBOR": {
        "192.0.2.1": {"name": "peer", "local_addr": "192.0.2.0", "asn": "65000"},
        "2001:db8::1": {"name": "peer", "local_addr": "2001:db8::", "asn": "65001"},
    }, "INTERFACE": {}, "PORT": {}}
    with pytest.raises(ValueError, match="incompatible IPv4 and IPv6"):
        render_sonic(sonic, ["peer"])


def test_unnumbered_override_preserves_existing_ports_and_rejects_missing_references():
    sonic = {
        "BGP_NEIGHBOR": {},
        "INTERFACE": {"Ethernet0": {}, "Ethernet0|192.0.2.0/31": {}},
        "PORT": {"Ethernet0": {"admin_status": "down"}},
    }
    configured_ports = {"Ethernet0": {"admin_status": "up"}}
    assert render_sonic(sonic, [], configured_ports)["PORT"] == configured_ports
    with pytest.raises(ValueError, match="missing PORT entries: Ethernet0"):
        render_sonic(sonic, [], {})


@pytest.mark.parametrize("base, expected", [
    ("m1-128", {("MA", "M0"): {(True, False)}}),
    ("lma", {("UMA", "M2"): {(True, False), (False, True), (True, True)},
             ("UMA", "M3"): {(True, False), (False, True), (True, True)}}),
    ("lt2-p32o64", {("FT2", "UT2"): {(True, False), (False, True), (True, True)}}),
    ("ft2-64", {("LT2",): {(True,), (False,)}}),
])
def test_nightly_ping_matrix_uses_deployed_peer_modes(base, expected):
    profile = f"{base}_unnumber"
    topology = yaml.safe_load((ANSIBLE / "vars" / f"topo_{profile}.yml").read_text())
    source = ANSIBLE.parent / "tests" / "bgp" / "test_bgp_unnumbered_nightly.py"
    nodes = [node for node in ast.parse(source.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name == "_nightly_paths"
             or isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == "PROFILES" for target in node.targets)]
    namespace = {"pytest_assert": lambda condition, message: None if condition else pytest.fail(message)}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), namespace)
    paths = namespace["_nightly_paths"](topology, namespace["PROFILES"][profile][1])
    modes = set(topology["bgp_unnumbered_peers"])
    observed = {}
    for path in paths:
        roles = tuple(re.sub(r"^(?:ARISTA|VM)\d+", "", name) for name in path)
        observed.setdefault(roles, set()).add(tuple(name in modes for name in path))
    assert observed == expected

    if base == "lma":
        numbered_m2, = [name for name in topology["topology"]["VMs"] if name.endswith("M2") and name not in modes]
        other_roles = {name for name in modes if not name.endswith("M2")}
        topology["bgp_unnumbered_peers"] = list(other_roles | {numbered_m2})
        paths = namespace["_nightly_paths"](topology, namespace["PROFILES"][profile][1])
        assert any(path[-1] == numbered_m2 and path[0] in modes for path in paths)
        topology["bgp_unnumbered_peers"] = list(other_roles)
        with pytest.raises(pytest.fail.Exception, match="No unnumbered peer for nightly role m2"):
            namespace["_nightly_paths"](topology, namespace["PROFILES"][profile][1])
