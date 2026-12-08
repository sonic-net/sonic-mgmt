"""Opt-in numbered-to-unnumbered conversion for the ordinary, single-DUT test.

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
    _bgp_config,
    _is_address,
    _link_addresses,
    _loopback,
    _routes_ready,
    _sessions_ready,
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


def _conversion_plan(duthost, nbrhosts, names):
    pytest_assert(not duthost.is_multi_asic, "Conversion requires a single-ASIC DUT")
    pytest_assert(all(name in nbrhosts for name in names), "Both selected peers must exist in inventory")
    facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    dut_bgp = _bgp_config(_vtysh(duthost, "show running-config bgpd"), "DUT")
    pytest_assert(dut_bgp["identifier"] is None, "First-stage conversion supports ordinary BGP only")
    peers = [_numbered_peer(facts, name, nbrhosts[name]) for name in names]
    source = peers[0]
    for peer in peers:
        running = _eos_text(peer["host"], "show running-config | section router bgp")
        bgp = _bgp_config(running, peer["name"])
        pytest_assert(bgp["identifier"] is None, "First-stage conversion does not change confederation membership")
        pytest_assert(bgp["member"] == peer["asn"], "Endpoint ASN differs from DUT CONFIG_DB")
        peer["running_bgp"] = running
    pytest_assert(
        len({dut_bgp["member"]} | {peer["asn"] for peer in peers}) == 3,
        "Ordinary conversion requires three distinct ASNs",
    )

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
    for name, addresses in nbrhosts[names[0]]["conf"]["interfaces"].items():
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
    for value in source["locals"].values():
        commands = re.findall(r"^\s*neighbor " + re.escape(value) + r" (.+)$", source["running_bgp"], re.MULTILINE)
        pytest_assert(commands, "EOS numbered neighbor is missing from running configuration")
        pytest_assert(
            all(command.split()[0] in {
                "remote-as", "description", "next-hop-self", "send-community", "activate", "timers",
            } for command in commands),
            "Automatic migration of EOS neighbor policy/authentication/peer-group inheritance is not supported",
        )
    normalized_entries = []
    for entry in source["entries"].values():
        pytest_assert(not (set(entry) - SESSION_FIELDS), "Unsupported numbered neighbor attributes; review migration")
        normalized = {key: value for key, value in entry.items() if key != "local_addr"}
        normalized.setdefault("address_family", "both")
        normalized_entries.append(normalized)
    pytest_assert(normalized_entries[0] == normalized_entries[1], "Cannot merge differing IPv4/IPv6 session attributes")
    session = copy.deepcopy(normalized_entries[0])
    session.update(admin_status="up", address_family="both")
    for version in (4, 6):
        pytest_assert(
            wait_until(TIMEOUT, INTERVAL, 0, _routes_ready, duthost, peers, version),
            "Healthy numbered forward/return routes are required before conversion",
        )
        check_loopback_reachability(duthost, {"peers": peers}, version)
    summary = _vtysh_json(duthost, "show bgp summary json")
    established = {
        af: {key: int(peer["remoteAs"]) for key, peer in family.get("peers", {}).items()
             if peer.get("state") == "Established"}
        for af, family in summary.items() if isinstance(family, dict) and "peers" in family
    }
    return {
        "facts": facts, "peers": peers, "interface": interface, "prefixes": prefixes,
        "eos_interface": eos_interface, "eos_prefixes": eos_prefixes,
        "eos_running_interface": eos_running_interface, "dut_asn": dut_bgp["member"],
        "session": session, "established": established,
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
    return all(_routes_ready(duthost, plan["peers"], version) for version in (4, 6))


def configure_numbered_link(request, duthost, nbrhosts, names):
    """Convert peer A only; register cleanup before any live config mutation."""
    no_rollback = request.config.getoption("--bgp-unnumbered-no-rollback", default=False)
    pytest_assert(
        no_rollback or request.config.getoption("--bgp-unnumbered-allow-disruptive-restore"),
        "Conversion requires --bgp-unnumbered-allow-disruptive-restore and an exclusive test window",
    )
    workers = request.config.getoption("numprocesses", default=0)
    pytest_assert(workers in (None, 0, 1), "Run conversion serially; disable pytest-xdist with -n 0")
    keep_config = request.config.getoption("--bgp-unnumbered-keep-config")
    token = uuid.uuid4().hex
    backup = "/tmp/sonic-mgmt-bgp-unnumbered-{}.json".format(token)
    eos_backup = "flash:sonic-mgmt-bgp-unnumbered-{}.cfg".format(token)
    group = "SM_UNNUMBERED_" + token[:8]
    state = {"plan": None, "dut_backup": False, "eos_backup": False, "modified": False, "converted": False}
    lock_command = "umask 077; mkdir {0} && printf %s {1} > {0}/owner".format(LOCK, shlex.quote(token))
    result = duthost.shell(lock_command, module_ignore_errors=True)
    pytest_assert(result["rc"] == 0, "Cannot reserve DUT; inspect existing lock " + LOCK)

    def restore():
        complete = False
        try:
            plan = state["plan"]
            if no_rollback:
                complete = not state["modified"]
                if not complete:
                    logger.warning(
                        "No rollback: retaining %s configuration, lock %s and backups %s / %s",
                        "converted" if state["converted"] else "partially converted",
                        LOCK, backup, eos_backup,
                    )
                elif state["dut_backup"] or state["eos_backup"]:
                    logger.warning("No conversion started; retaining any snapshots at %s / %s", backup, eos_backup)
                return
            if keep_config and state["converted"]:
                logger.warning(
                    "Retaining converted running configuration for inspection: %s on DUT %s / EOS %s. "
                    "Tests may have failed. Original backups remain at %s and %s; startup configuration is unchanged.",
                    plan["interface"], duthost.hostname, plan["eos_interface"], backup, eos_backup,
                )
                complete = True
                return
            if state["modified"]:
                logger.warning("Restoring full EOS and SONiC configurations; all DUT BGP sessions may be interrupted")
                try:
                    _eos_config(plan["peers"][0]["host"], ["configure replace " + eos_backup])
                finally:
                    _dut(duthost, ["sudo", "config", "reload", "-y", backup])
                pytest_assert(
                    wait_until(600, INTERVAL, 0, _baseline_restored, duthost, plan),
                    "Numbered configuration/sessions/routes did not recover; retain backups and inspect " + LOCK,
                )
                host = plan["peers"][0]["host"]
                pytest_assert(
                    _canonical_config(_eos_text(host, "show running-config | section router bgp"))
                    == _canonical_config(plan["peers"][0]["running_bgp"]),
                    "EOS BGP configuration was not fully restored",
                )
                pytest_assert(
                    _canonical_config(_eos_text(host, "show running-config interfaces " + plan["eos_interface"]))
                    == _canonical_config(plan["eos_running_interface"]),
                    "EOS interface configuration was not fully restored",
                )
                for version in (4, 6):
                    check_loopback_reachability(duthost, {"peers": plan["peers"]}, version)
            if state["eos_backup"]:
                _eos_text(state["plan"]["peers"][0]["host"], "delete " + eos_backup)
            if state["dut_backup"]:
                _dut(duthost, ["sudo", "rm", "--", backup])
            complete = True
        finally:
            if complete:
                release = "test \"$(cat {0}/owner)\" = {1} && rm -- {0}/owner && rmdir {0}".format(
                    LOCK, shlex.quote(token),
                )
                result = duthost.shell(release, module_ignore_errors=True)
                pytest_assert(result["rc"] == 0, "Could not release owned lab lock " + LOCK)
            elif not no_rollback:
                logger.error("Recovery incomplete. Preserve lock %s and backups %s / %s", LOCK, backup, eos_backup)

    request.addfinalizer(restore)
    logger.info("Validating numbered baseline for selected peers %s before configuration changes", names)
    state["plan"] = plan = _conversion_plan(duthost, nbrhosts, names)
    _dut(duthost, ["sudo", "sh", "-c", "umask 077; config save -y " + shlex.quote(backup)])
    state["dut_backup"] = True
    _dut(duthost, ["sudo", "chmod", "600", backup])
    _dut(duthost, ["sudo", "python3", "-c", "import json,sys; json.load(open(sys.argv[1]))", backup])
    source = plan["peers"][0]
    copied = _eos_text(source["host"], "copy running-config " + eos_backup)
    state["eos_backup"] = True
    pytest_assert("Copy completed successfully" in copied, "EOS running-config backup was not confirmed")
    logger.info("Original running configurations backed up to DUT %s and EOS %s", backup, eos_backup)
    state["modified"] = True

    for key in source["keys"].values():
        _dut(duthost, ["sudo", "sonic-db-cli", "CONFIG_DB", "DEL", "BGP_NEIGHBOR|" + key])

    def old_peers_removed():
        summary = _vtysh_json(duthost, "show bgp summary json")
        return all(not (set(source["keys"].values()) & set(family.get("peers", {})))
                   for family in summary.values() if isinstance(family, dict))

    pytest_assert(wait_until(TIMEOUT, INTERVAL, 0, old_peers_removed),
                  "bgpcfgd did not remove the old numbered peers")
    _dut(duthost, ["sudo", "config", "interface", "ipv6", "enable", "use-link-local-only", plan["interface"]])
    # Separate the interface updates to test whether their timing affects route programming.
    for prefix in sorted(plan["prefixes"], key=lambda prefix: prefix.version):
        logger.info("Waiting 5 seconds before removing %s from %s", prefix, plan["interface"])
        time.sleep(5)
        _dut(duthost, ["sudo", "config", "interface", "ip", "remove", plan["interface"], str(prefix)])
    _eos_config(source["host"], ["no neighbor " + value for value in source["locals"].values()],
                parents="router bgp " + str(source["asn"]))
    _eos_config(source["host"], ["ip routing ipv6 interfaces", "ipv6 unicast-routing"])
    _eos_config(source["host"], [
        "ipv6 enable", "no ipv6 nd ra disabled",
        "no ip address " + plan["eos_prefixes"][4],
        "no ipv6 address " + plan["eos_prefixes"][6],
    ], parents="interface " + plan["eos_interface"])
    _eos_config(source["host"], [
        "neighbor {} peer group".format(group),
        "neighbor {} send-community".format(group),
        "neighbor {} next-hop-self".format(group),
        "neighbor interface {} peer-group {} remote-as {}".format(plan["eos_interface"], group, plan["dut_asn"]),
    ], parents="router bgp " + str(source["asn"]))
    for version in (4, 6):
        lines = ["neighbor {} activate".format(group)]
        if version == 4:
            lines.append("neighbor {} next-hop address-family ipv6 originate".format(group))
        _eos_config(source["host"], lines, parents=[
            "router bgp " + str(source["asn"]), "address-family ipv" + str(version),
        ])
    arguments = ["sudo", "sonic-db-cli", "CONFIG_DB", "HSET", "BGP_NEIGHBOR|" + plan["interface"]]
    for key, value in sorted(plan["session"].items()):
        arguments.extend([key, value])
    _dut(duthost, arguments)

    def conversion_ready():
        addresses = _link_addresses(duthost, plan["interface"])
        if not any(address.version == 6 and address.is_link_local for address in addresses) or any(
            not address.is_link_local for address in addresses
        ):
            logger.info("Waiting for a link-local-only interface on %s", plan["interface"])
            return False
        converted = dict(source, keys={4: plan["interface"], 6: plan["interface"]}, unnumbered=True)
        return all(
            _sessions_ready(duthost, [converted, plan["peers"][1]], version)
            for version in (4, 6)
        )

    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, conversion_ready),
        "Converted interface and both selected dual-stack sessions did not become ready",
    )
    state["converted"] = True
    logger.info(
        "Conversion completed on %s / %s; %s after verification",
        plan["interface"], plan["eos_interface"],
        "retain running configuration and backups"
        if keep_config or no_rollback else "restore original running configuration",
    )
