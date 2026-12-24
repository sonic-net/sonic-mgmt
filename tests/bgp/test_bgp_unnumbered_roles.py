"""Run one role-driven verification or staged conversion against selected peers."""
import ipaddress
import logging
import random
import secrets

import pytest

from tests.bgp.bgp_unnumbered_helpers import (
    INTERVAL, PING_COUNT, TIMEOUT, _assert_ping_statistics, _bgp_config, _check_confed_export, _eos_uses_dut,
    _is_address, _link_addresses, _open_neighbors, _read_transit, _route_uses_peer, _sessions_ready,
    _vtysh, _vtysh_json, check_confed_as_presentation, check_confed_path_propagation,
    check_loopback_reachability, check_unnumbered_session,
)
from tests.bgp.bgp_unnumbered_setup import configure_numbered_link
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until


logger = logging.getLogger(__name__)
pytestmark = [pytest.mark.topology("m1", "lma", "uma", "lt2", "ft2")]
ROLE_PEERS = {
    "mgmtleafrouter": ("mgmtspinerouter", "mgmttorrouter"),
    "lowermgmtaggregator": ("uppermgmtaggregator", "mgmtspinerouter"),
    "uppermgmtaggregator": ("lowermgmtaggregator",),
    "lowerspinerouter": ("fabricspinerouter", "upperspinerouter"),
    "fabricspinerouter": ("lowerspinerouter",),
}


def _peer_mode(keys):
    if len(keys) == 1 and not _is_address(keys[0]):
        return "unnumbered"
    if len(keys) == 2 and all(_is_address(key) for key in keys):
        if {ipaddress.ip_address(key).version for key in keys} == {4, 6}:
            return "numbered"
    return None


def _preconfigured_lma_sessions(facts, properties):
    names = properties.get("bgp_unnumbered_peers")
    pytest_assert(names, "lma_unnumber topology has no unnumbered peer list")
    by_name = {name: [] for name in names}
    for key, entry in facts.get("BGP_NEIGHBOR", {}).items():
        if entry.get("name") in by_name:
            by_name[entry["name"]].append((key, entry))
    sessions = []
    for name in names:
        rows = by_name[name]
        pytest_assert(_peer_mode([key for key, _ in rows]) == "unnumbered",
                      "{}: lma_unnumber requires exactly one interface neighbor".format(name))
        key, entry = rows[0]
        sessions.append({"name": name, "keys": {4: key, 6: key}, "asn": int(entry["asn"])})
    return sessions


def _select_role_peers(facts, properties, overrides, seed, eligible=None):
    role = facts.get("DEVICE_METADATA", {}).get("localhost", {}).get("type", "").lower()
    pytest_assert(role in ROLE_PEERS, "Unsupported or missing DUT role: {!r}".format(role))
    slots = ROLE_PEERS[role]
    if role == "uppermgmtaggregator" and overrides[1]:
        slots += (None,)
    pytest_assert(len(slots) == 2 or not overrides[1], "This DUT role does not accept a transit peer")

    metadata = facts.get("DEVICE_NEIGHBOR_METADATA", {})
    inventory = properties["configuration"]
    vms = properties["topology"].get("VMs", {})
    entries = {}
    for key, entry in facts.get("BGP_NEIGHBOR", {}).items():
        entries.setdefault(entry.get("name"), []).append(key)
    modes = {name: _peer_mode(keys) for name, keys in entries.items() if name in inventory and name in vms}
    if eligible is not None:
        modes = {name: mode for name, mode in modes.items() if name in eligible}

    def peer_role(name):
        return (metadata.get(name, {}).get("type") or "").strip().lower()

    rng = random.Random(seed)
    selected = {}
    for index, expected in enumerate(slots):
        override = overrides[index]
        if override:
            pytest_assert(modes.get(override) and override not in selected, "Invalid or duplicate peer: " + override)
            actual = peer_role(override)
            pytest_assert(actual, "{} has no type in running DEVICE_NEIGHBOR_METADATA".format(override))
            pytest_assert(expected is None or actual == expected,
                          "{} has running role {}, expected {}".format(override, actual, expected))
            name = override
        else:
            candidates = sorted(name for name, mode in modes.items()
                                if mode and name not in selected and peer_role(name) == expected)
            pytest_assert(candidates, "No eligible peer with running DEVICE_NEIGHBOR_METADATA type {}".format(expected))
            name = rng.choice(candidates)
        selected[name] = modes[name] == "unnumbered"
    return role, selected


def _verify_direct(dut, view, loopbacks, version):
    peer, = view["peers"]
    peer_ip, peer_prefix = peer["loopbacks"][version]
    dut_ip, dut_prefix = loopbacks[version]

    def routes_ready():
        route = _vtysh_json(dut, "show bgp ipv{} unicast {} json".format(version, peer_prefix))
        if not _route_uses_peer(route, dict(peer, version=version)):
            return False
        advertised = _vtysh_json(
            dut, "show bgp ipv{} unicast neighbors {} advertised-routes json".format(version, peer["keys"][version]),
        ).get("advertisedRoutes", {})
        return dut_prefix in advertised and _eos_uses_dut(peer, dut_prefix)

    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, routes_ready),
        "Direct IPv{} Loopback routes missing".format(version),
    )
    result = dut.command(
        argv=["ping", "-{}".format(version), "-I", dut_ip, "-c", str(PING_COUNT), "-W", "1", peer_ip],
        module_ignore_errors=True,
    )
    pytest_assert(result["rc"] == 0, "DUT IPv{} Loopback ping failed: {}".format(version, result.get("stdout")))
    reply = peer["host"].eos_command(commands=[
        "ping {}{} source {} repeat {}".format("ipv6 " if version == 6 else "", dut_ip, peer_ip, PING_COUNT),
    ])
    _assert_ping_statistics(result["stdout"], "DUT to {}".format(peer["name"]))
    pytest_assert(not reply.get("failed"), "Endpoint ping command failed")
    _assert_ping_statistics(reply["stdout"][0], "{} to DUT".format(peer["name"]))
    _check_confed_export(view["confed"], peer, dut_prefix)


@pytest.fixture(scope="module")
def role_bgp_trial(request):
    if not request.config.getoption("--bgp-unnumbered-by-role"):
        pytest.skip("Role workflow requires --bgp-unnumbered-by-role")
    request.getfixturevalue("enhance_inventory")
    return tuple(request.getfixturevalue(name) for name in ("duthost", "ansible_adhoc", "tbinfo"))


def test_bgp_unnumbered_by_role(request, role_bgp_trial):
    dut, ansible_adhoc, tbinfo = role_bgp_trial
    option = request.config.getoption
    configure = option("--bgp-unnumbered-configure")
    pytest_assert(not dut.is_multi_asic, "Role workflow requires a single-ASIC DUT")
    docker = option("--bgp-unnumbered-ceos-docker")
    pytest_assert(docker or option("--neighbor_type") == "eos", "Select the EOS or cEOS Docker transport")
    facts = dut.config_facts(host=dut.hostname, source="running")["ansible_facts"]
    seed = option("--bgp-unnumbered-seed")
    seed = secrets.randbits(32) if seed is None else seed
    overrides = [option("--bgp-unnumbered-neighbor"), option("--bgp-unnumbered-transit-neighbor")]
    topo = tbinfo["topo"]
    preconfigured_lma = topo["name"] == "lma_unnumber"
    eligible = None
    if preconfigured_lma:
        pytest_assert(not configure, "lma_unnumber is verification-only; deploy the topology before running pytest")
        sessions = _preconfigured_lma_sessions(facts, topo["properties"])
        eligible = {peer["name"] for peer in sessions}
        eligible.update(name for name, entry in facts.get("DEVICE_NEIGHBOR_METADATA", {}).items()
                        if (entry.get("type") or "").strip().lower() == "mgmtspinerouter")
    role, modes = _select_role_peers(facts, topo["properties"], overrides, seed, eligible=eligible)
    if preconfigured_lma:
        pytest_assert(role == "lowermgmtaggregator", "lma_unnumber requires a LowerMgmtAggregator DUT")
        for version in (4, 6):
            pytest_assert(wait_until(TIMEOUT, INTERVAL, 0, _sessions_ready, dut, sessions, version),
                          "Not all lma_unnumber IPv{} sessions established".format(version))
    targets = list(modes) if role == "lowerspinerouter" else list(modes)[:1]
    logger.info("BGP role workflow: role=%s seed=%s peer modes=%s targets=%s", role, seed, modes, targets)
    mutations = [name for name in targets if not modes[name]] if configure else []
    if not configure:
        pytest_assert(all(modes[name] for name in targets), "Selected target is numbered; enable conversion explicitly")

    neighbors = _open_neighbors(request, ansible_adhoc, tbinfo, list(modes), mutations,
                                None if docker else request.getfixturevalue("creds"))
    scenario = {
        "mgmtleafrouter": "plain",
        "lowermgmtaggregator": "confed_boundary",
    }.get(role, "confed_internal")
    if role == "uppermgmtaggregator" and len(modes) == 2:
        running = _vtysh(dut, "show running-config bgpd")
        transit_as = {
            int(entry["asn"]) for entry in facts["BGP_NEIGHBOR"].values() if entry.get("name") == overrides[1]
        }
        if not transit_as.intersection(_bgp_config(running, "DUT")["peers"]):
            scenario = "confed_boundary"
    if role == "mgmtleafrouter" or (role == "lowermgmtaggregator" and not preconfigured_lma):
        pytest_assert(not modes[list(modes)[1]], "The selected transit link must remain numbered")
    loopbacks = {}
    if len(modes) == 1:
        addresses = _link_addresses(dut, "Loopback0")
        for version in (4, 6):
            matches = [address for address in addresses if address.version == version and not address.is_link_local]
            pytest_assert(len(matches) == 1, "Direct verification requires one DUT Loopback0 address per AF")
            ip = matches[0]
            loopbacks[version] = str(ip), "{}/{}".format(ip, ip.max_prefixlen)

    original = modes.copy()

    def verify():
        view = _read_transit(dut, neighbors, modes, scenario)
        logger.info("Verifying selected links: %s", modes)
        for version in (4, 6):
            check_unnumbered_session(dut, view, version)
            if view["confed"]:
                check_confed_as_presentation(dut, view, version)
            if len(modes) == 1:
                _verify_direct(dut, view, loopbacks, version)
            else:
                check_loopback_reachability(dut, view, version)
                if view["confed"]:
                    check_confed_path_propagation(dut, view, version)

    def after_link(name):
        modes[name] = True
        verify()

    def verify_restored():
        modes.update(original)
        verify()

    if mutations:
        configure_numbered_link(request, dut, neighbors, list(modes), scenario, role_run={
            "targets": mutations,
            "read": lambda current: _read_transit(dut, neighbors, modes, scenario, facts=current),
            "verify": verify,
            "after_link": after_link,
            "verify_restored": verify_restored,
        })
    else:
        verify()
