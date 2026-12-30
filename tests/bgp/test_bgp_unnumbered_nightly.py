"""Verify deployed interface BGP and exercise the per-neighbor admin CLI."""
import json
import re

import pytest

from tests.bgp.bgp_unnumbered_helpers import (
    INTERVAL, TIMEOUT, _address, _best_paths, _is_address, _link_addresses, _loopback,
    _open_neighbors, _read_transit, _vtysh_json, check_confed_as_presentation,
    check_confed_path_propagation, check_loopback_reachability,
)
from tests.bgp.test_bgp_unnumbered_roles import _verify_direct
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until


pytestmark = [pytest.mark.topology("m1", "lma", "uma", "lt2", "ft2")]
# Every LT2 has the same member AS, so LT2-to-LT2 transit relies on allowas-in at the LT2 peers.
FT2_PATHS = ("confed_shared_member", (
    (("LT2", True),), (("LT2", False),),
    (("LT2", True), ("LT2", True)), (("LT2", True), ("LT2", False)),
))
PROFILES = {
    "m1-128_unnumber": ("plain", ((("ma", True), ("m0", False)),)),
    "lma_unnumber": ("confed_boundary", tuple(
        (("core", upstream), (role, downstream))
        for role in ("m2", "m3") for upstream, downstream in ((True, False), (False, True), (True, True))
    )),
    "uma_unnumber": ("confed_boundary", ((("lma", True), ("m1", False)), (("lma", False), ("m1", False)))),
    "lt2-p32o64_unnumber": ("confed_internal", tuple(
        (("FT2", downstream), ("UT2", upstream))
        for upstream, downstream in ((True, False), (False, True), (True, True))
    )),
    "ft2-64_unnumber": FT2_PATHS,
    "ft2-cpo-16_unnumber": FT2_PATHS,
}


def _nightly_paths(properties, groups):
    names = set(properties["bgp_unnumbered_peers"])
    paths = []
    for group in groups:
        path = []
        for role, unnumbered in group:
            candidates = sorted(name for name, cfg in properties["configuration"].items()
                                if name in properties["topology"]["VMs"] and name not in path
                                and (role in cfg["properties"] or name.endswith(role))
                                and (name in names) == unnumbered)
            mode = "unnumbered" if unnumbered else "numbered"
            pytest_assert(candidates, f"No {mode} peer for nightly role {role}")
            path.append(candidates[0])
        paths.append(path)
    return paths


def _command(dut, *argv):
    result = dut.command(argv=list(argv), module_ignore_errors=True)
    pytest_assert(result["rc"] == 0, "{} failed: {}".format(" ".join(argv), result))
    return result["stdout"]


def _established(dut):
    summary = _vtysh_json(dut, "show bgp summary json")
    return {
        version: {key: int(peer["remoteAs"]) for key, peer in summary.get(f"ipv{version}Unicast", {})
                  .get("peers", {}).items() if peer.get("state") == "Established"}
        for version in (4, 6)
    }


def _eos_link_local(output, name):
    match = re.search(
        r"^[ \t]*(?:IPv6 is enabled,[ \t]*)?link-local(?: address)? is[ \t]+"
        r"(fe80:[0-9a-f:]+)(?:/\d+)?[ \t]*\r?$",
        output, re.IGNORECASE | re.MULTILINE,
    )
    pytest_assert(match, f"{name}: no EOS link-local address on Ethernet1")
    return _address(match[1])


def _uses_link_local(path, interface, address):
    peer_interface = path.get("peer", {}).get("interface")
    return peer_interface in (None, interface) and any(
        hop.get("ip") and _address(hop["ip"]) == address
        and hop.get("interfaceName", peer_interface) == interface
        for hop in path.get("nexthops", [])
    )


def _has_scoped_path(route, interface, address, best_only):
    paths = _best_paths(route) if best_only else [path for path in route.get("paths", []) if path.get("valid")]
    matches = [_uses_link_local(path, interface, address) for path in paths]
    return (bool(matches) and all(matches)) if best_only else any(matches)


def _show_neighbor(dut, interface, asn, version):
    family = "ip" if version == 4 else "ipv6"
    output = _command(dut, "show", family, "bgp", "neighbor", interface)
    headers = re.findall(r"^BGP neighbor on (Ethernet\d+):[^\n]*\bremote AS (\d+)", output, re.MULTILINE)
    neighbor_count = len(re.findall(r"^BGP neighbor (?:on |is )", output, re.MULTILINE))
    pytest_assert(neighbor_count == 1 and headers == [(interface, str(asn))]
                  and re.search(r"BGP state\s*=\s*Established\b", output),
                  f"IPv{version}: expected {interface}, remote AS {asn}, Established; got {output}")


def _show_unknown_neighbor(dut, version):
    family = "ip" if version == 4 else "ipv6"
    result = dut.command(argv=["show", family, "bgp", "neighbor", "Ethernet999999"],
                         module_ignore_errors=True)
    pytest_assert(not re.search(r"^BGP neighbor (?:on |is )", result["stdout"], re.MULTILINE),
                  f"IPv{version}: an unknown interface incorrectly returned a BGP neighbor")


def _route(dut, version, prefix):
    return _vtysh_json(dut, f"show bgp ipv{version} unicast {prefix} json")


def _admin_cycle(dut, peer, baseline, verify):
    _, interface, _, address, prefixes = peer

    def withdrawn():
        expected = {version: {key: asn for key, asn in peers.items() if key != interface}
                    for version, peers in baseline.items()}
        return _established(dut) == expected and all(
            not _has_scoped_path(_route(dut, version, prefix), interface, address, best_only=False)
            for version, prefix in prefixes.items()
        )

    def link_up():
        flags = json.loads(_command(dut, "ip", "-j", "link", "show", "dev", interface))[0]["flags"]
        return {"UP", "LOWER_UP"} <= set(flags)

    pytest_assert(link_up(), f"{interface} is not up before the BGP CLI test")
    try:
        _command(dut, "sudo", "config", "bgp", "shutdown", "neighbor", interface)
        pytest_assert(wait_until(TIMEOUT, INTERVAL, 0, withdrawn),
                      f"{interface}: targeted withdrawal failed or unrelated sessions changed")
        pytest_assert(link_up(), f"BGP shutdown also brought down {interface}")
    finally:
        _command(dut, "sudo", "config", "bgp", "startup", "neighbor", interface)
        pytest_assert(wait_until(TIMEOUT, INTERVAL, 0, lambda: _established(dut) == baseline),
                      f"{interface}: BGP startup did not restore the original established sessions")
        verify()


def test_bgp_unnumbered_nightly(request):
    tbinfo = request.getfixturevalue("tbinfo")
    topo = tbinfo["topo"]
    if topo["name"] not in PROFILES:
        pytest.skip("Requires a preconfigured BGP unnumbered nightly topology")
    pytest_assert(not request.config.getoption("numprocesses", default=0),
                  "Schedule this test serially on an exclusive testbed (-n 0)")
    pytest_assert(not request.config.getoption("--bgp-unnumbered-configure"),
                  "Nightly requires an already deployed topology")
    dut = request.getfixturevalue("duthost")
    pytest_assert(not dut.is_multi_asic, "Nightly unnumbered profiles require a single ASIC")
    properties = topo["properties"]
    names = properties["bgp_unnumbered_peers"]
    pytest_assert(names and len(set(names)) == len(names), "Expected a unique, nonempty interface peer list")
    scenario, groups = PROFILES[topo["name"]]
    pairs = _nightly_paths(properties, groups)

    facts = dut.config_facts(host=dut.hostname, source="running")["ansible_facts"]
    request.getfixturevalue("enhance_inventory")
    docker = request.config.getoption("--bgp-unnumbered-ceos-docker")
    creds = None if docker else request.getfixturevalue("creds")
    neighbors = _open_neighbors(request, request.getfixturevalue("ansible_adhoc"), tbinfo,
                                sorted(set(names).union(*pairs)), [], creds)
    entries = {}
    for key, row in facts["BGP_NEIGHBOR"].items():
        entries.setdefault(row["name"], []).append((key, row))
    peers = []
    for name in names:
        rows = entries.get(name, [])
        pytest_assert(len(rows) == 1 and re.fullmatch(r"Ethernet\d+", rows[0][0]),
                      f"{name}: expected exactly one physical interface BGP neighbor")
        interface, entry = rows[0]
        host = neighbors[name]["host"]
        result = host.eos_command(commands=["show ipv6 interface Ethernet1"])
        pytest_assert(not result.get("failed"), f"{name}: cannot read peer IPv6 interface")
        address = _eos_link_local(result["stdout"][0], name)
        peers.append((name, interface, int(entry["asn"]), address,
                      {version: _loopback(neighbors[name], version)[1] for version in (4, 6)}))

    # Check all topology-backed numbered sessions as well, not just the transit sample.
    expected = {version: {interface: asn for _, interface, asn, _, _ in peers} for version in (4, 6)}
    for name in properties["topology"]["VMs"]:
        if name in names:
            continue
        rows = entries.get(name, [])
        pytest_assert(len(rows) == 2 and all(_is_address(key) for key, _ in rows)
                      and {_address(key).version for key, _ in rows} == {4, 6},
                      f"{name}: expected the unchanged numbered session in each address family")
        for key, row in rows:
            expected[_address(key).version][key] = int(row["asn"])

    def verify():
        established = _established(dut)
        for version in (4, 6):
            pytest_assert(expected[version].items() <= established[version].items(),
                          f"IPv{version}: missing or incorrect BGP sessions: "
                          f"{expected[version].items() - established[version].items()}")
        for name, interface, asn, address, prefixes in peers:
            for version, prefix in prefixes.items():
                _show_neighbor(dut, interface, asn, version)
                pytest_assert(wait_until(
                    TIMEOUT, INTERVAL, 0,
                    lambda: _has_scoped_path(_route(dut, version, prefix), interface, address, best_only=True),
                ),
                              f"{name}: {prefix} does not use {address}%{interface}")
        for pair in pairs:
            view = _read_transit(dut, neighbors, {name: name in names for name in pair}, scenario)
            for version in (4, 6):
                if view["confed"]:
                    check_confed_as_presentation(dut, view, version)
                if len(pair) == 1:
                    loopback, = [addr for addr in _link_addresses(dut, "Loopback0")
                                 if addr.version == version and not addr.is_link_local]
                    loopbacks = {version: (str(loopback), f"{loopback}/{loopback.max_prefixlen}")}
                    _verify_direct(dut, view, loopbacks, version)
                else:
                    check_loopback_reachability(dut, view, version)
                    if view["confed"]:
                        check_confed_path_propagation(dut, view, version)

    def sessions_ready():
        observed = _established(dut)
        return all(expected[version].items() <= observed[version].items() for version in (4, 6))

    pytest_assert(wait_until(TIMEOUT, INTERVAL, 0, sessions_ready), "Nightly BGP sessions did not converge")
    verify()
    for version in (4, 6):
        _show_unknown_neighbor(dut, version)
    representative = next(peer for name in pairs[0] for peer in peers if peer[0] == name)
    _admin_cycle(dut, representative, _established(dut), verify)
