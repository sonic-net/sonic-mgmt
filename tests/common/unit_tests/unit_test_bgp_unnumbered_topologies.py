import ast
import ipaddress
from pathlib import Path
import re
from runpy import run_path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader, select_autoescape


ANSIBLE = Path(__file__).resolve().parents[3] / "ansible"
render_eos = run_path(str(ANSIBLE / "plugins" / "filter" / "bgp_unnumbered.py"))["render_unnumbered_eos"]
render_sonic = run_path(str(ANSIBLE / "module_utils" / "bgp_unnumbered.py"))["unnumbered_tables"]


def _render_eos_template(base, profile, topology, name, **lab_vars):
    templates = ANSIBLE / "roles" / "eos" / "templates"
    env = Environment(loader=FileSystemLoader(templates), autoescape=select_autoescape(),
                      trim_blocks=True, keep_trailing_newline=True)
    env.filters.update({
        "bool": bool,
        "ansible.utils.ipaddr": lambda value, _: str(ipaddress.ip_interface(value).ip),
        "ansible.utils.ipv6": lambda value: ipaddress.ip_interface(value).version == 6,
        # This filter is referenced only in the inactive converged/VRF branch.
        "get_first_loopback": lambda _: pytest.fail("Unexpected VRF template"),
    })
    host = topology["configuration"][name]
    props = {}
    for prop in host["properties"]:
        props.update(topology["configuration_properties"][prop])
    template = templates / f"{base}-{props['swrole']}.j2"
    # Git for Windows can check out a symlink as a file containing its target.
    while not template.is_symlink() and (target := template.read_text().strip()).endswith(".j2") \
            and "\n" not in target:
        template = templates / target
    return env.get_template(template.name).render(
        topo=profile, hostname=name, configuration=topology["configuration"], props=props,
        vm_type="ceos", bp_ifname="Ethernet2", mgmt_ip="192.0.2.1",
        mgmt_prefixlen=24, mgmt_if_index=0, snmp_rocommunity="test", **lab_vars,
    )


@pytest.mark.parametrize(
    "base, suffixes, counts",
    [
        ("ft2-cpo-16", ("LT2",), (8,)),
        ("lma", ("UMA", "M2", "M3"), (1, 1, 1)),
        ("uma", ("LMA",), (2,)),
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

    sonic = {"BGP_NEIGHBOR": {}, "INTERFACE": {}, "PORT": {}}
    for index, name in enumerate(peers):
        host = variant["configuration"][name]
        stock = _render_eos_template(base, f"{base}_unnumber", variant, name)
        asn, = host["bgp"]["peers"]
        result = render_eos(stock, host)
        assert f"neighbor interface Ethernet1 peer-group SONIC_UNNUMBERED remote-as {asn}" in result
        assert result.splitlines().count(" no ipv6 nd ra disabled") == 1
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


@pytest.mark.parametrize("community", [None, "64512:100"])
@pytest.mark.parametrize("name, prefixes, recipients", [
    ("VM01UMA", ("100.1.0.1/32", "2064:100::1/128"), ("SONIC_UNNUMBERED",)),
    ("VM02UMA", ("100.1.0.2/32", "2064:100::2/128"), ("10.0.0.2", "fc00::5")),
])
def test_mixed_lma_uma_advertises_loopbacks_and_defaults(name, prefixes, recipients, community):
    variant = yaml.safe_load((ANSIBLE / "vars" / "topo_lma_unnumber.yml").read_text())
    host = variant["configuration"][name]
    lab_vars = {"uma_loopback_community": community} if community else {}
    config = _render_eos_template("lma", "lma_unnumber", variant, name, **lab_vars)
    if name in variant["bgp_unnumbered_peers"]:
        config = render_eos(config, host)

    assert "\nip route 0.0.0.0/0 Null0\nipv6 route ::/0 Null0\n" in config
    assert re.search(r"^router bgp 64588\n(?: [^\n]*\n)* redistribute static$", config, re.MULTILINE)
    if community:
        assert f"\nroute-map ADD_COMMUNITY permit 10\n set community {community} additive\n" in config
        assert set(re.findall(r"^ neighbor (\S+) send-community$", config, re.MULTILINE)) == set(recipients)
        for family, prefix in zip(("ipv4", "ipv6"), prefixes):
            assert f"\n address-family {family}\n  network {prefix} route-map ADD_COMMUNITY\n exit\n" in config
    else:
        assert "community" not in re.sub(r"(?m)^snmp-server .*$", "", config).lower()
        assert all(f"\n network {prefix}\n" in config for prefix in prefixes)
    if name not in variant["bgp_unnumbered_peers"]:
        assert "SONIC_UNNUMBERED" not in config
        assert all(f"\n neighbor {address} remote-as 64589\n" in config for address in recipients)


@pytest.mark.parametrize("profile, name", [("lma", "VM01UMA"), ("lma_unnumber", "VM03M2")])
def test_uma_advertisement_policy_is_scoped_to_mixed_lma_core(profile, name):
    topology = yaml.safe_load((ANSIBLE / "vars" / f"topo_{profile}.yml").read_text())
    config = _render_eos_template("lma", profile, topology, name, uma_loopback_community="64512:100")
    assert not any(token in config for token in ("ADD_COMMUNITY", "send-community", "Null0", "redistribute static"))


@pytest.mark.parametrize("profile, name, asn, ipv4_peer, ipv6_peer", [
    ("uma_unnumber", "VM01RWA", 65200, "10.0.0.0", "fc00::1"),
    ("uma_unnumber", "VM07MB", 65400, "10.0.0.146", "fc00::125"),
    ("uma", "VM01RWA", None, None, None),
    ("uma", "VM07MB", None, None, None),
    ("uma_unnumber", "VM02LMA", None, None, None),
    ("uma_unnumber", "VM06M1", None, None, None),
])
def test_mixed_uma_rwa_and_mb_redistribute_static_defaults(profile, name, asn, ipv4_peer, ipv6_peer):
    topology = yaml.safe_load((ANSIBLE / "vars" / f"topo_{profile}.yml").read_text())
    config = _render_eos_template("uma", profile, topology, name)
    expected = asn is not None
    for command, prefix in (("ip", "0.0.0.0/0"), ("ipv6", "::/0")):
        assert (f"\n{command} route {prefix} Null0\n" in config) == expected
        assert not re.search(rf"^\s+network {re.escape(prefix)}$", config, re.MULTILINE)
    assert ("redistribute static" in config) == expected
    if expected:
        assert re.search(rf"^router bgp {asn}\n(?: [^\n]*\n)* redistribute static$", config, re.MULTILINE)
        assert f" neighbor {ipv4_peer} remote-as 64582\n" in config
        assert f"  neighbor {ipv6_peer} activate\n" in config


def test_mixed_ft2_lt2_peers_accept_their_shared_member_as():
    base, profile = "ft2-cpo-16", "ft2-cpo-16_unnumber"
    variant = yaml.safe_load((ANSIBLE / "vars" / f"topo_{profile}.yml").read_text())
    for name, host in variant["configuration"].items():
        config = _render_eos_template(base, profile, variant, name)
        addresses, = host["bgp"]["peers"].values()
        recipients = set(addresses)
        if name in variant["bgp_unnumbered_peers"]:
            config = render_eos(config, host)
            recipients = {"SONIC_UNNUMBERED"}
        assert set(re.findall(r"^ neighbor (\S+) allowas-in 1$", config, re.MULTILINE)) == recipients
        assert config.count("allowas-in") == len(recipients)
        # Accepting the synthetic prefixes back from FT2 makes LT2 peers withdraw their own copies and oscillate.
        dut_asn, = host["bgp"]["peers"]
        assert config.count(
            f"\nip as-path access-list FT2_LT2_ORIGIN permit _{host['bgp']['asn']}_$\n"
            f"ip as-path access-list FT2_LT2_ORIGIN permit _{dut_asn}_$\n!\n"
            "route-map FROM_FT2 permit 10\n match as-path FT2_LT2_ORIGIN\n!\nrouter bgp "
        ) == 1
        assert set(re.findall(r"^ neighbor (\S+) route-map FROM_FT2 in$", config, re.MULTILINE)) == recipients


@pytest.mark.parametrize("base, profile", [("ft2-cpo-16", "ft2-cpo-16"), ("m1-128", "m1-128_unnumber")])
def test_allowas_in_is_scoped_to_mixed_ft2(base, profile):
    topology = yaml.safe_load((ANSIBLE / "vars" / f"topo_{profile}.yml").read_text())
    for name in topology["topology"]["VMs"]:
        config = _render_eos_template(base, profile, topology, name)
        assert not any(token in config for token in ("allowas-in", "FROM_FT2"))


@pytest.mark.parametrize("ra_config", ["ipv6 nd ra disabled", "ipv6 nd ra suppress", "no ipv6 nd ra disabled"])
def test_cEOS_enables_ra_only_on_the_selected_interface(ra_config):
    host = {
        "bgp": {"asn": 65001, "peers": {65000: ["192.0.2.0", "2001:db8::"]}},
        "interfaces": {"Ethernet1": {"ipv4": "192.0.2.1/31", "ipv6": "2001:db8::1/127"}},
    }
    backplane = "interface Ethernet2\n ipv6 enable\n ipv6 nd ra suppress\n!\n"
    stock = (
        "interface Ethernet1\n ip address 192.0.2.1/31\n ipv6 address 2001:db8::1/127\n"
        f" ipv6 enable\n {ra_config}\n!\n{backplane}"
        "router bgp 65001\n neighbor 192.0.2.0 remote-as 65000\n"
        " neighbor 2001:db8:: remote-as 65000\n!\n"
    )
    result = render_eos(stock, host)
    assert result.startswith("interface Ethernet1\n ipv6 enable\n no ipv6 nd ra disabled\n!\n" + backplane)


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
    ("uma", {("LMA", "M1"): {(True, False), (False, False)}}),
    ("ft2-cpo-16", {("LT2",): {(True,), (False,)}, ("LT2", "LT2"): {(True, True), (True, False)}}),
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
    assert all(len(set(path)) == len(path) for path in paths)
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
