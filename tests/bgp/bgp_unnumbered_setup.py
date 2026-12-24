"""Opt-in numbered-to-unnumbered conversion for single-DUT transit tests.

Full running-config restoration affects all DUT sessions and requires an
exclusive lab reservation. No device is changed by importing this module.
"""
import copy
import ipaddress
import json
import logging
import re
import shlex
import time
import uuid

from tests.bgp.bgp_unnumbered_helpers import (
    INTERVAL,
    TIMEOUT,
    _address,
    _af,
    _bgp_config,
    _is_address,
    _link_addresses,
    _loopback,
    _routes_ready,
    _sessions_ready,
    _validate_scenario,
    _vtysh,
    _vtysh_json,
    check_loopback_reachability,
)
from tests.bgp.bgp_unnumbered_ceos import CeosDockerHost
from tests.common.devices.eos import EosHost
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until


logger = logging.getLogger(__name__)
LOCK = "/tmp/sonic-mgmt-bgp-unnumbered.lock"
CONFED_CASE_PREFIXES = {
    "confed_boundary": ("test_unnumbered_boundary_", "session"),
    "confed_internal": ("test_unnumbered_confed_", "session"),
    "confed_internal_dual": ("test_dual_unnumbered_", "sessions"),
}
SESSION_FIELDS = {
    "name", "asn", "local_addr", "rrclient", "nhopself",
    "keepalive", "holdtime", "admin_status", "address_family",
}


def _dut(duthost, arguments):
    command = " ".join(shlex.quote(str(value)) for value in arguments)
    result = duthost.shell(command, module_ignore_errors=True)
    pytest_assert(result["rc"] == 0, "Command failed: {}: {}".format(command, result.get("stderr", "")))
    return result


def _eos_text(host, command):
    result = host.eos_command(commands=[{"command": command, "output": "text"}])
    pytest_assert(not result.get("failed"), "EOS command failed: {}".format(command))
    return result["stdout"][0]


def _eos_config(host, lines, parents=None):
    result = host.eos_config(lines=lines, **({"parents": parents} if parents else {}))
    pytest_assert(not result.get("failed"), "EOS configuration command failed")


def _canonical_config(text):
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("!")]


def _numbered_peer(facts, name, neighbor):
    pytest_assert(isinstance(neighbor["host"], (EosHost, CeosDockerHost)), "Conversion requires EOS/cEOS peers")
    pytest_assert(not neighbor.get("is_multi_vrf_peer", False), "Conversion does not support converged/multi-VRF peers")
    entries = {
        key: entry for key, entry in facts.get("BGP_NEIGHBOR", {}).items()
        if isinstance(key, str) and entry.get("name") == name
    }
    pytest_assert(
        len(entries) == 2 and all(_is_address(key) for key in entries),
        "{} must start with exactly two numbered neighbors, not an already-converted link".format(name),
    )
    keys, local = {}, {}
    for version in (4, 6):
        matching = [(key, entry) for key, entry in entries.items() if _address(key).version == version]
        pytest_assert(len(matching) == 1, "{} requires one numbered neighbor per AF".format(name))
        key, entry = matching[0]
        pytest_assert(entry.get("local_addr"), "{} requires local_addr".format(name))
        pytest_assert(_address(entry["local_addr"]).version == version, "Incorrect local_addr family")
        keys[version], local[version] = key, str(_address(entry["local_addr"]))
    asns = {int(entry["asn"]) for entry in entries.values()}
    pytest_assert(len(asns) == 1, "{} has inconsistent remote ASNs".format(name))
    return {
        "name": name, "host": neighbor["host"], "keys": keys, "locals": local,
        "asn": asns.pop(), "unnumbered": False, "dut_addresses": {_address(value) for value in local.values()},
        "loopbacks": {version: _loopback(neighbor, version) for version in (4, 6)},
        "entries": entries,
    }


def _eos_neighbor_migration(source, dut_asn):
    numbered = {ipaddress.ip_address(value): version for version, value in source["locals"].items()}
    settings = {af: {4: [], 6: []} for af in (None, 4, 6)}
    # These settings are tied to the old transport, inheritance, or credentials.
    nonportable = {
        "peer", "peer-group", "peer-filter", "inherit", "password", "authentication", "key-chain", "tcp-ao",
        "update-source", "local-as", "ebgp-multihop", "ttl-security", "transport",
        "disable-connected-check", "shutdown", "listen", "dynamic", "bfd",
    }
    problems = []
    scope = []
    for raw in source["running_bgp"].splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        indent = len(raw) - len(raw.lstrip())
        while scope and scope[-1][0] >= indent:
            scope.pop()
        match = re.fullmatch(r"(no\s+)?neighbor\s+(\S+)\s+(.+)", line)
        if match and _is_address(match[2]) and _address(match[2]) in numbered:
            version = numbered[_address(match[2])]
            parents = [parent for _, parent in scope]
            router = "router bgp {}".format(source["asn"])
            af = None
            if parents == [router, "address-family ipv4"]:
                af = 4
            elif parents == [router, "address-family ipv6"]:
                af = 6
            elif parents != [router]:
                problems.append(f"IPv{version}: unsupported configuration scope")
                continue
            body = match[3]
            keyword = body.split()[0]
            label = f"IPv{version} in {'global' if af is None else f'IPv{af}'} scope"
            structural_conflict = (
                keyword == "remote-as" and af is not None
                or keyword == "activate" and (body != "activate" or af != version)
                or body.startswith("next-hop address-family") and (
                    body != "next-hop address-family ipv6 originate" or af != 4 or version != 4
                )
            )
            if match[1] or keyword in nonportable or structural_conflict or re.search(r"[\x00-\x1f\x7f;|]", body):
                problems.append(f"{label}: cannot migrate neighbor command {keyword}")
                continue
            settings[af][version].append(body)
        scope.append((indent, line))

    def by_keyword(commands):
        grouped = {}
        for body in commands:
            grouped.setdefault(body.split()[0], []).append(body)
        return grouped

    for version in (4, 6):
        commands = settings[None][version]
        remote_as = [body.split() for body in commands if body.split()[0] == "remote-as"]
        if remote_as != [["remote-as", str(dut_asn)]]:
            problems.append(f"IPv{version}: neighbor must explicitly use the DUT AS {dut_asn}")
        settings[None][version] = [body for body in commands if body.split()[0] != "remote-as"]
    ipv4, ipv6 = (by_keyword(settings[None][version]) for version in (4, 6))
    conflicts = sorted(key for key in ipv4.keys() | ipv6.keys() if ipv4.get(key) != ipv6.get(key))
    if conflicts:
        problems.append("Cannot merge differing global EOS neighbor settings: " + ", ".join(conflicts))
    migrated = {None: settings[None][4]}
    for version in (4, 6):
        configured = by_keyword(settings[version][version])
        other = by_keyword(settings[version][6 if version == 4 else 4])
        conflicts = sorted(key for key, value in other.items() if configured.get(key) != value)
        if conflicts:
            problems.append(f"Cannot merge EOS settings on the other session in IPv{version}: {', '.join(conflicts)}")
        commands = list(settings[version][version])
        if "activate" not in commands:
            commands.append("activate")
        if version == 4 and "next-hop address-family ipv6 originate" not in commands:
            commands.append("next-hop address-family ipv6 originate")
        migrated[version] = commands
    pytest_assert(not problems, "EOS neighbor migration preflight failed:\n" + "\n".join(problems))
    return migrated


def _link_plan(facts, source, neighbor, dut_asn):
    candidates = []
    for interface, attributes in facts.get("INTERFACE", {}).items():
        prefixes = [ipaddress.ip_interface(key) for key in attributes if "/" in key]
        if all(any(prefix.ip == _address(value) for prefix in prefixes) for value in source["locals"].values()):
            candidates.append((interface, prefixes))
    pytest_assert(len(candidates) == 1, "Cannot identify one DUT interface for both target local_addr values")
    interface, prefixes = candidates[0]
    pytest_assert(
        re.fullmatch(r"Ethernet\d+", interface) and interface in facts.get("PORT", {}),
        "First-stage conversion requires a physical Ethernet interface, not a LAG/VLAN/subinterface",
    )
    pytest_assert(len(prefixes) == 2, "Target interface must carry only the two test link addresses")
    pytest_assert(interface not in facts.get("BGP_NEIGHBOR", {}), "Target interface neighbor already exists")
    for version in (4, 6):
        prefix = next(prefix for prefix in prefixes if prefix.version == version)
        pytest_assert(_address(source["keys"][version]) in prefix.network, "Numbered peers are not on the same link")

    remote_interfaces = []
    for name, addresses in neighbor["conf"]["interfaces"].items():
        if all(
            addresses.get("ipv{}".format(version))
            and ipaddress.ip_interface(addresses["ipv{}".format(version)]).ip == _address(source["keys"][version])
            for version in (4, 6)
        ):
            remote_interfaces.append(name)
    pytest_assert(len(remote_interfaces) == 1, "Inventory must identify one EOS interface carrying both peer addresses")
    eos_interface = remote_interfaces[0]
    pytest_assert(re.fullmatch(r"Ethernet\d+(?:/\d+)*", eos_interface), "Conversion requires an EOS Ethernet interface")
    eos_running_interface = _eos_text(source["host"], "show running-config interfaces " + eos_interface)
    pytest_assert(
        "no switchport" in _canonical_config(eos_running_interface),
        "EOS test interface must already be routed",
    )
    eos_prefixes = {}
    for version, pattern in [(4, r"^\s*ip address (\S+)\s*$"), (6, r"^\s*ipv6 address (\S+)\s*$")]:
        values = [ipaddress.ip_interface(value) for value in re.findall(pattern, eos_running_interface, re.MULTILINE)]
        pytest_assert(len(values) == 1 and values[0].ip == _address(source["keys"][version]),
                      "EOS running interface addresses must match inventory and DUT peers")
        eos_prefixes[version] = str(values[0])

    pytest_assert(
        not re.search(r"^\s*neighbor interface ", source["running_bgp"], re.MULTILINE),
        "The selected EOS endpoint must not already have interface BGP peers",
    )
    eos_settings = _eos_neighbor_migration(source, dut_asn)
    normalized_entries = []
    for entry in source["entries"].values():
        pytest_assert(not (set(entry) - SESSION_FIELDS), "Unsupported numbered neighbor attributes; review migration")
        normalized = {key: value for key, value in entry.items() if key != "local_addr"}
        normalized.setdefault("address_family", "both")
        normalized_entries.append(normalized)
    pytest_assert(normalized_entries[0] == normalized_entries[1], "Cannot merge differing IPv4/IPv6 session attributes")
    session = copy.deepcopy(normalized_entries[0])
    session.update(admin_status="up", address_family="both")
    return {
        "peer": source, "interface": interface, "prefixes": prefixes, "session": session,
        "eos_interface": eos_interface, "eos_prefixes": eos_prefixes, "eos_running_interface": eos_running_interface,
        "eos_settings": eos_settings,
    }


def _conversion_plan(duthost, nbrhosts, names, scenario="plain", role_run=None):
    pytest_assert(not duthost.is_multi_asic, "Conversion requires a single-ASIC DUT")
    pytest_assert(all(name in nbrhosts for name in names), "Both selected peers must exist in inventory")
    facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    dut_bgp = _bgp_config(_vtysh(duthost, "show running-config bgpd"), "DUT")
    if role_run is None:
        peers = [_numbered_peer(facts, name, nbrhosts[name]) for name in names]
        targets = peers if scenario == "confed_internal_dual" else peers[:1]
    else:
        peers = role_run["read"](facts)["peers"]
        targets = [_numbered_peer(facts, name, nbrhosts[name]) for name in role_run["targets"]]
    for peer in peers if role_run is None else targets:
        running = _eos_text(peer["host"], "show running-config | section router bgp")
        peer["bgp"] = _bgp_config(running, peer["name"])
        peer["running_bgp"] = running
    confed = _validate_scenario(scenario, dut_bgp, peers)
    links = [_link_plan(facts, peer, nbrhosts[peer["name"]], dut_bgp["member"]) for peer in targets]
    pytest_assert(len({link["interface"] for link in links}) == len(links),
                  "Each selected link must use a distinct DUT interface")
    if role_run is not None:
        role_run["verify"]()
    else:
        for version in (4, 6):
            pytest_assert(
                wait_until(TIMEOUT, INTERVAL, 0, _routes_ready, duthost, peers, version, scenario),
                "Healthy numbered forward/return routes are required before conversion",
            )
            check_loopback_reachability(duthost, {"peers": peers, "scenario": scenario}, version)
    summary = _vtysh_json(duthost, "show bgp summary json")
    if confed:
        for version in (4, 6):
            family = summary.get(_af(version), {}).get("peers", {})
            for peer in peers:
                presented_as = confed["member"] if peer["asn"] in confed["peers"] else confed["identifier"]
                actual = family.get(peer["keys"][version], {}).get("localAs")
                pytest_assert(str(actual) == str(presented_as),
                              "Unexpected numbered local AS toward {} in IPv{}".format(peer["name"], version))
    established = {
        af: {key: int(peer["remoteAs"]) for key, peer in family.get("peers", {}).items()
             if peer.get("state") == "Established"}
        for af, family in summary.items() if isinstance(family, dict) and "peers" in family
    }
    return {
        "facts": facts, "peers": peers, "links": links, "dut_asn": dut_bgp["member"], "established": established,
        "scenario": scenario,
    }


def _baseline_restored(duthost, plan):
    if not duthost.critical_services_fully_started():
        logger.info("Waiting for critical services after restoring numbered configuration")
        return False
    result = duthost.shell("vtysh -c 'show bgp summary json'", module_ignore_errors=True)
    if result["rc"] != 0:
        logger.info("Waiting for FRR after restoring numbered configuration: %s", result.get("stderr"))
        return False
    summary = json.loads(result["stdout"])
    facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    for table in ("BGP_NEIGHBOR", "INTERFACE"):
        if facts.get(table, {}) != plan["facts"].get(table, {}):
            logger.info("Waiting for restored %s contents", table)
            return False
    for af, expected in plan["established"].items():
        peers = summary.get(af, {}).get("peers", {})
        if any(peers.get(key, {}).get("state") != "Established"
               or int(peers[key].get("remoteAs", 0)) != asn for key, asn in expected.items()):
            logger.info("Waiting for original established %s peers after restoration", af)
            return False
    return plan.get("role_run") is not None or all(
        _routes_ready(duthost, plan["peers"], version, plan.get("scenario", "plain")) for version in (4, 6)
    )


def _confed_cases(scenario):
    prefix, session_case = CONFED_CASE_PREFIXES[scenario]
    return {
        "{}{}[{}]".format(prefix, name, version)
        for name in (session_case, "route_exchange", "loopback_reachability", "as_presentation", "as_path")
        for version in (4, 6)
    }


def configure_numbered_link(request, duthost, nbrhosts, names, scenario="plain", role_run=None):
    """Convert only the scenario's selected links after preflight and backups."""
    pytest_assert(scenario == "plain" or scenario in CONFED_CASE_PREFIXES, "Unknown conversion scenario")
    no_rollback = request.config.getoption("--bgp-unnumbered-no-rollback", default=False)
    pytest_assert(
        no_rollback or request.config.getoption("--bgp-unnumbered-allow-disruptive-restore"),
        "Conversion requires --bgp-unnumbered-allow-disruptive-restore and an exclusive test window",
    )
    workers = request.config.getoption("numprocesses", default=0)
    pytest_assert(workers in (None, 0, 1), "Run conversion serially; disable pytest-xdist with -n 0")
    keep_config = request.config.getoption("--bgp-unnumbered-keep-config")
    rollback_on_success = request.config.getoption("--bgp-unnumbered-rollback-on-success", default=False)
    if role_run is not None:
        pytest_assert(no_rollback and rollback_on_success and not keep_config and workers in (None, 0),
                      "Role conversion requires serial rollback-on-success with framework recovery disabled")
        pytest_assert(request.session.items == [request.node], "Run the role workflow alone")
    elif scenario in CONFED_CASE_PREFIXES:
        pytest_assert(no_rollback and rollback_on_success and workers in (None, 0),
                      "Confed conversion requires no-rollback, rollback-on-success and -n 0")
        expected_cases = _confed_cases(scenario)
        cases = [item.name for item in request.session.items if getattr(item, "module", None) is request.module]
        pytest_assert(len(cases) == len(request.session.items) == len(expected_cases)
                      and set(cases) == expected_cases, "Run all ten cases for the selected confed module alone")
    token = uuid.uuid4().hex
    backup = "/tmp/sonic-mgmt-bgp-unnumbered-{}.json".format(token)
    eos_backup = "flash:sonic-mgmt-bgp-unnumbered-{}.cfg".format(token)
    group = "SM_UNNUMBERED_" + token[:8]
    state = {"dut_backup": False, "eos_backups": [], "modified": False, "converted": False}
    lock_command = "umask 077; mkdir {0} && printf %s {1} > {0}/owner".format(LOCK, shlex.quote(token))
    result = duthost.shell(lock_command, module_ignore_errors=True)
    pytest_assert(result["rc"] == 0, "Cannot reserve DUT; inspect existing lock " + LOCK)

    def release():
        command = "test \"$(cat {0}/owner)\" = {1} && rm -- {0}/owner && rmdir {0}".format(
            LOCK, shlex.quote(token),
        )
        result = duthost.shell(command, module_ignore_errors=True)
        pytest_assert(result["rc"] == 0, "Could not release owned lab lock " + LOCK)

    def restore_devices(plan):
        logger.warning("Restoring full EOS and SONiC configurations; all DUT BGP sessions may be interrupted")
        eos_restored = False
        try:
            for link in plan["links"]:
                _eos_config(link["peer"]["host"], ["configure replace " + eos_backup])
            eos_restored = True
        finally:
            if eos_restored or not rollback_on_success:
                _dut(duthost, ["sudo", "config", "reload", "-y", backup])
        pytest_assert(
            wait_until(600, INTERVAL, 0, _baseline_restored, duthost, plan),
            "Numbered configuration/sessions/routes did not recover; retain backups and inspect " + LOCK,
        )
        for link in plan["links"]:
            peer = link["peer"]
            host = peer["host"]
            pytest_assert(
                _canonical_config(_eos_text(host, "show running-config | section router bgp"))
                == _canonical_config(peer["running_bgp"]),
                "{}: EOS BGP configuration was not fully restored".format(peer["name"]),
            )
            pytest_assert(
                _canonical_config(_eos_text(host, "show running-config interfaces " + link["eos_interface"]))
                == _canonical_config(link["eos_running_interface"]),
                "{}: EOS interface configuration was not fully restored".format(peer["name"]),
            )
        if role_run is not None:
            role_run["verify_restored"]()
        else:
            for version in (4, 6):
                check_loopback_reachability(duthost, {"peers": plan["peers"], "scenario": scenario}, version)

    def restore():
        complete = False
        try:
            if no_rollback:
                complete = not state["modified"]
                if not complete:
                    logger.warning(
                        "No rollback: retaining %s configuration, lock %s and backups %s / %s",
                        "converted" if state["converted"] else "partially converted",
                        LOCK, backup, eos_backup,
                    )
                elif state["dut_backup"] or state["eos_backups"]:
                    logger.warning("No conversion started; retaining any snapshots at %s / %s", backup, eos_backup)
                return
            if keep_config and state["converted"]:
                logger.warning(
                    "Retaining converted running configuration for inspection: %s on DUT %s / EOS %s. "
                    "Tests may have failed. Original backups remain at %s and %s; startup configuration is unchanged.",
                    plan["links"][0]["interface"], duthost.hostname,
                    plan["links"][0]["eos_interface"], backup, eos_backup,
                )
                complete = True
                return
            if state["modified"]:
                restore_devices(plan)
            for peer in state["eos_backups"]:
                _eos_text(peer["host"], "delete " + eos_backup)
            if state["dut_backup"]:
                _dut(duthost, ["sudo", "rm", "--", backup])
            complete = True
        finally:
            if complete:
                release()
            elif not no_rollback:
                logger.error("Recovery incomplete. Preserve lock %s and backups %s / %s", LOCK, backup, eos_backup)

    request.addfinalizer(restore)
    logger.info("Validating numbered baseline for selected peers %s before configuration changes", names)
    plan = _conversion_plan(duthost, nbrhosts, names, scenario, role_run)
    plan["role_run"] = role_run
    for link in plan["links"]:
        batches = _eos_conversion_batches(link, plan["dut_asn"], group)
        _validate_eos_candidate(link["peer"], batches, "SM_CHECK_" + token[:16])
    _dut(duthost, ["sudo", "sh", "-c", "umask 077; config save -y " + shlex.quote(backup)])
    state["dut_backup"] = True
    _dut(duthost, ["sudo", "chmod", "600", backup])
    _dut(duthost, ["sudo", "python3", "-c", "import json,sys; json.load(open(sys.argv[1]))", backup])
    for link in plan["links"]:
        peer = link["peer"]
        copied = _eos_text(peer["host"], "copy running-config " + eos_backup)
        state["eos_backups"].append(peer)
        pytest_assert("Copy completed successfully" in copied,
                      "{}: EOS running-config backup was not confirmed".format(peer["name"]))
        logger.info("Backed up EOS peer %s to %s", peer["name"], eos_backup)
    logger.info("Original running configurations backed up to DUT %s and EOS %s", backup, eos_backup)
    state["modified"] = True
    for link in plan["links"]:
        _convert_link(duthost, link, plan["dut_asn"], group)
        if request.config.getoption("--bgp-unnumbered-flap-after-conversion", default=True):
            _flap_converted_interface(duthost, link["interface"])
        if role_run is not None:
            role_run["after_link"](link["peer"]["name"])

    def conversion_ready():
        for link in plan["links"]:
            addresses = _link_addresses(duthost, link["interface"])
            if not addresses or any(address.version != 6 or not address.is_link_local for address in addresses):
                logger.info("Waiting for a link-local-only interface on %s", link["interface"])
                return False
        return all(_sessions_ready(duthost, converted_peers, version) for version in (4, 6))

    interfaces = {link["peer"]["name"]: link["interface"] for link in plan["links"]}
    converted_peers = [
        dict(peer, keys=dict.fromkeys((4, 6), interfaces[peer["name"]]), unnumbered=True)
        if peer["name"] in interfaces else peer for peer in plan["peers"]
    ]
    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, conversion_ready),
        "Converted interfaces and both selected dual-stack sessions did not become ready",
    )
    state["converted"] = True
    if rollback_on_success:
        def restore_after_success():
            _dut(duthost, ["sudo", "sh", "-ec", 'test "$(cat "$1/owner")" = "$2" && test -s "$3"',
                           "sh", LOCK, token, backup])
            for peer in state["eos_backups"]:
                listing = _eos_text(peer["host"], "dir " + eos_backup)
                pytest_assert(eos_backup.split(":", 1)[1] in listing,
                              "{}: original EOS running-config backup not found".format(peer["name"]))
            restore_devices(plan)
            release()
            logger.info("Verified numbered rollback after all tests passed; backups retained")

        request.session._bgp_unnumbered_rollback = restore_after_success
        request.session._bgp_unnumbered_passed = set()
    for link in plan["links"]:
        logger.info(
            "Conversion completed on %s / %s; %s after verification",
            link["interface"], link["eos_interface"],
            "restore original running configuration on success" if rollback_on_success else
            "retain running configuration and backups" if keep_config or no_rollback else
            "restore original running configuration",
        )


def _flap_converted_interface(duthost, interface):
    def link_flags():
        result = _dut(duthost, ["ip", "-j", "link", "show", "dev", interface])
        return set(json.loads(result["stdout"])[0]["flags"])

    pytest_assert("UP" in link_flags(), "{} is already administratively down; not flapping".format(interface))
    logger.warning("Applying IPv6 neighbor-sync workaround: shutdown/startup on %s", interface)
    try:
        _dut(duthost, ["sudo", "config", "interface", "shutdown", interface])
        pytest_assert(
            wait_until(TIMEOUT, INTERVAL, 0, lambda: not {"UP", "LOWER_UP"}.intersection(link_flags())),
            "{} did not go down after shutdown".format(interface),
        )
    finally:
        _dut(duthost, ["sudo", "config", "interface", "startup", interface])
    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, lambda: {"UP", "LOWER_UP"} <= link_flags()),
        "{} did not come up after startup".format(interface),
    )


def _validate_eos_candidate(peer, batches, session):
    host = peer["host"]
    start = f"configure session {session}"
    abort = f"{start} abort"
    commands = [start]
    for parents, lines in batches:
        commands.extend(parents)
        commands.extend(lines)
        commands.extend(["exit"] * len(parents))
    commands.append("end")

    def run(commands):
        if isinstance(host, CeosDockerHost):
            return host.eos_session_commands(commands)
        result = host.eos_command(commands=commands)
        output = result.get("stdout", [])
        pytest_assert(
            not result.get("failed") and len(output) == len(commands)
            and all(isinstance(text, str) and not re.search(r"(?m)^\s*%", text) for text in output),
            "{}: EOS rejected candidate session command(s)".format(peer["name"]),
        )

    logger.info("Checking uncommitted EOS migration candidate %s on %s", session, peer["name"])
    try:
        run(commands)
    finally:
        run([abort])


def _eos_conversion_batches(link, dut_asn, group):
    source = link["peer"]
    router = "router bgp " + str(source["asn"])
    settings = link["eos_settings"]
    batches = [
        ([router], ["no neighbor " + value for value in source["locals"].values()]),
        ([], ["ip routing ipv6 interfaces", "ipv6 unicast-routing"]),
        (["interface " + link["eos_interface"]], [
            "ipv6 enable", "no ipv6 nd ra disabled",
            "no ip address " + link["eos_prefixes"][4],
            "no ipv6 address " + link["eos_prefixes"][6],
        ]),
        ([router], [f"neighbor {group} peer group"] + [
            f"neighbor {group} {command}" for command in settings[None]
        ]),
    ]
    for version in (4, 6):
        batches.append(([router, f"address-family ipv{version}"], [
            f"neighbor {group} {command}" for command in settings[version]
        ]))
    batches.append(([router], [
        "neighbor interface {} peer-group {} remote-as {}".format(link["eos_interface"], group, dut_asn),
    ]))
    return batches


def _convert_link(duthost, link, dut_asn, group):
    source = link["peer"]
    for key in source["keys"].values():
        _dut(duthost, ["sudo", "sonic-db-cli", "CONFIG_DB", "DEL", "BGP_NEIGHBOR|" + key])

    def old_peers_removed():
        summary = _vtysh_json(duthost, "show bgp summary json")
        return all(not (set(source["keys"].values()) & set(family.get("peers", {})))
                   for family in summary.values() if isinstance(family, dict))

    pytest_assert(wait_until(TIMEOUT, INTERVAL, 0, old_peers_removed),
                  "bgpcfgd did not remove the old numbered peers")
    for prefix in sorted(link["prefixes"], key=lambda prefix: prefix.version):
        _dut(duthost, ["sudo", "config", "interface", "ip", "remove", link["interface"], str(prefix)])
        logger.info("Waiting 5 seconds after removing %s from %s", prefix, link["interface"])
        time.sleep(5)
    _dut(duthost, ["sudo", "config", "interface", "ipv6", "enable", "use-link-local-only", link["interface"]])
    for parents, lines in _eos_conversion_batches(link, dut_asn, group):
        _eos_config(source["host"], lines, parents=parents[0] if len(parents) == 1 else parents)
    arguments = ["sudo", "sonic-db-cli", "CONFIG_DB", "HSET", "BGP_NEIGHBOR|" + link["interface"]]
    for key, value in sorted(link["session"].items()):
        arguments.extend([key, value])
    _dut(duthost, arguments)
