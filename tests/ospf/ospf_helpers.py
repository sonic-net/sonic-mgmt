"""Shared OSPF setup and verification helpers for SONiC and cEOS peers."""

from collections.abc import Mapping
from contextlib import contextmanager
import ipaddress
import json
import logging
import re
import shlex
import sys

from tests.common.devices.csonic import CsonicHost
from tests.common.devices.eos import EosHost
from tests.common.devices.sonic import SonicHost
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

_BFD_FIREWALL_RULE = "! -i eth0 -p udp -m multiport --dports 3784,4784 -j ACCEPT"
_BFD_FAULT_ACL_PREFIX = "SONIC_MGMT_BFD_"
_SUPPORTED_NEIGHBOR_BACKENDS = (
    (EosHost, "eos"),
    (CsonicHost, "csonic"),
    (SonicHost, "sonic"),
)


def is_standard_t0(tbinfo):
    return tbinfo["topo"]["name"] == "t0"


def is_supported_neighbor_host(host):
    return any(
        isinstance(host, host_type)
        for host_type, _ in _SUPPORTED_NEIGHBOR_BACKENDS
    )


def neighbor_backend(nbrhosts):
    """Return the one backend implemented by the resolved neighbor host objects."""
    assert nbrhosts, "OSPF requires at least one neighbor"
    backends = set()
    for info in nbrhosts.values():
        host = info["host"]
        backend = next(
            (
                name
                for host_type, name in _SUPPORTED_NEIGHBOR_BACKENDS
                if isinstance(host, host_type)
            ),
            None,
        )
        assert backend is not None, "Unsupported OSPF neighbor host class: {}".format(
            type(host).__name__
        )
        backends.add(backend)
    assert len(backends) == 1, "Mixed OSPF neighbor backends are unsupported: {}".format(
        ", ".join(sorted(backends))
    )
    return next(iter(backends))


def is_qualified_eos_backend(duthost, nbrhosts, tbinfo):
    """The new cEOS path is qualified only for exact normalized t0 on VPP."""
    return (
        neighbor_backend(nbrhosts) == "eos"
        and duthost.facts.get("asic_type") == "vpp"
        and is_standard_t0(tbinfo)
    )


def is_eos_setup(setup_info):
    return isinstance(setup_info, dict) and setup_info.get("eos_neighbors") is True


def assert_command_succeeded(result, description):
    # Ansible can return Mapping implementations that are not literal dicts.
    failed = not isinstance(result, Mapping) or result.get("failed", False)
    if isinstance(result, Mapping) and result.get("rc", 0) != 0:
        failed = True
    if failed:
        raise AssertionError("{} failed: {}".format(description, result))
    return result


def _command_text(result):
    stdout = result.get("stdout", [])
    if isinstance(stdout, str):
        return stdout
    return "\n".join(str(item) for item in stdout)


def _handle_cleanup_errors(primary_error, errors):
    if not errors:
        return
    if primary_error is not None:
        for description, error in errors:
            logger.error(
                "Cleanup failed during primary failure %r (%s): %s",
                primary_error,
                description,
                error,
            )
        return
    raise AssertionError("; ".join("{}: {}".format(*error) for error in errors))


def _ipv4(values):
    for value in values:
        address = str(value).split("/", 1)[0]
        if ipaddress.ip_address(address).version == 4:
            return str(value)
    return None


def _interface_ipv4(interface):
    value = interface.get("ipv4") if isinstance(interface, dict) else None
    if isinstance(value, (list, tuple)):
        return _ipv4(value)
    if value:
        return str(value)
    return None


def _routed_interface(nbr_info, dut_ip):
    interfaces = nbr_info["conf"]["interfaces"]
    peer = ipaddress.ip_address(str(dut_ip).split("/", 1)[0])
    for name, facts in interfaces.items():
        if name.startswith("Loopback"):
            continue
        address = _interface_ipv4(facts)
        if address and peer in ipaddress.ip_interface(address).network:
            return name

    for prefix in ("Port-Channel", "PortChannel", "Ethernet"):
        for name in interfaces:
            if name.startswith(prefix):
                return name
    raise AssertionError("No routed interface contains DUT peer {}".format(dut_ip))


def _dut_ipv4_for_neighbor(nbr_info, neighbor_ip):
    """Select the DUT-side BGP peer in the selected neighbor link's subnet."""
    neighbor_address = ipaddress.ip_address(str(neighbor_ip).split("/", 1)[0])
    link_networks = []
    for name, facts in nbr_info["conf"]["interfaces"].items():
        if name.startswith("Loopback"):
            continue
        address = _interface_ipv4(facts)
        if not address:
            continue
        interface = ipaddress.ip_interface(address)
        if neighbor_address in interface.network:
            link_networks.append(interface.network)

    assert link_networks, "No neighbor interface contains selected peer {}".format(
        neighbor_ip
    )

    peer_values = []
    for values in nbr_info["conf"]["bgp"]["peers"].values():
        if isinstance(values, (list, tuple, set)):
            peer_values.extend(values)
        else:
            peer_values.append(values)

    candidates = set()
    for value in peer_values:
        try:
            address = ipaddress.ip_address(str(value).split("/", 1)[0])
        except ValueError:
            continue
        if address.version == 4 and any(address in network for network in link_networks):
            candidates.add(str(address))

    assert len(candidates) == 1, (
        "Expected one DUT IPv4 peer in the selected neighbor subnet for {}, found {}"
    ).format(neighbor_ip, sorted(candidates))
    return next(iter(candidates))


def _linux_interface_for_peer(duthost, peer_ip):
    result = duthost.shell("ip -j route get {}".format(shlex.quote(str(peer_ip))))
    routes = json.loads(result["stdout"])
    assert routes and routes[0].get("dev"), "No Linux interface for {}".format(peer_ip)
    return routes[0]["dev"]


def collect_ospf_peers(duthost, nbrhosts, tbinfo):
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    peers = {}
    for neighbor in mg_facts["minigraph_bgp"]:
        if neighbor["name"] not in nbrhosts:
            continue
        if ipaddress.ip_address(neighbor["addr"]).version == 4:
            peers[neighbor["name"]] = neighbor["addr"]
    assert peers, "No IPv4 neighbors found for OSPF"
    return mg_facts, peers


def _validate_neighbor_hosts(nbrhosts):
    backend = neighbor_backend(nbrhosts)
    required = (
        "add_static_route",
        "get_static_route_state",
        "remove_static_route",
        "get_ospf_state",
        "configure_ospf",
        "remove_ospf",
    )
    if backend != "eos":
        required += ("stop_ospf_daemons",)
    for info in nbrhosts.values():
        missing = [name for name in required if not callable(getattr(info["host"], name, None))]
        assert not missing, "{} lacks OSPF host APIs: {}".format(
            info["host"].hostname, ", ".join(missing)
        )
    return backend


def _ceos_bfd_agent_is_shutdown(host):
    result = host.run_command("show running-config | include ^agent Bfd")
    text = _command_text(result)
    return any(line.strip() == "agent Bfd shutdown" for line in text.splitlines())


def _eos_config_or_raise(host, description, **kwargs):
    result = host.eos_config(module_ignore_errors=True, **kwargs)
    assert_command_succeeded(result, description)
    return result


def _allow_bfd_in_host_firewall(duthost):
    inserted = []
    try:
        for command in ("iptables", "ip6tables"):
            check = duthost.shell(
                "sudo {} -C INPUT {}".format(command, _BFD_FIREWALL_RULE),
                module_ignore_errors=True,
            )
            if check.get("rc") == 0:
                continue
            inserted.append(command)
            result = duthost.shell(
                "sudo {} -I INPUT 2 {}".format(command, _BFD_FIREWALL_RULE),
                module_ignore_errors=True,
            )
            assert_command_succeeded(result, "inserting {} BFD firewall rule".format(command))
    except Exception as original_error:
        try:
            _restore_bfd_host_firewall(duthost, inserted)
        except Exception as cleanup_error:
            logger.error(
                "Failed to roll back partial BFD firewall setup after %r: %s",
                original_error,
                cleanup_error,
            )
        raise
    return inserted


def _restore_bfd_host_firewall(duthost, inserted):
    errors = []
    for command in reversed(inserted):
        try:
            result = duthost.shell(
                "sudo {} -D INPUT {}".format(command, _BFD_FIREWALL_RULE),
                module_ignore_errors=True,
            )
            if result.get("rc") != 0:
                errors.append(str(result.get("stderr", result)))
        except Exception as error:
            errors.append(str(error))
    if errors:
        raise AssertionError("; ".join(errors))


def _cleanup_neighbors(configured):
    errors = []

    # Remove all configuration before stopping any shared-container daemon.
    # Each phase keeps going after failures so one cleanup error cannot strand
    # an independent piece of fixture-owned state.
    for details in reversed(configured):
        host = details["host"]
        try:
            result = host.remove_ospf(
                details["interfaces"],
                bfd=details["bfd"],
            )
            assert_command_succeeded(result, "removing OSPF from {}".format(host.hostname))
        except Exception as error:
            errors.append(("removing OSPF from {}".format(host.hostname), error))

    for details in reversed(configured):
        host = details["host"]
        if details.get("bfd_agent_changed"):
            try:
                _eos_config_or_raise(
                    host,
                    "restoring the BFD agent on {}".format(host.hostname),
                    lines=["agent Bfd shutdown"],
                )
            except Exception as error:
                errors.append(("restoring BFD agent on {}".format(host.hostname), error))

    for details in reversed(configured):
        host = details["host"]
        daemons = details.get("started_daemons", [])
        if not daemons:
            continue
        try:
            result = host.stop_ospf_daemons(daemons)
            assert_command_succeeded(
                result,
                "stopping fixture-started FRR daemons on {}".format(host.hostname),
            )
        except Exception as error:
            errors.append(("restoring FRR daemon state on {}".format(host.hostname), error))
    if errors:
        raise AssertionError("; ".join("{}: {}".format(*error) for error in errors))


@contextmanager
def neighbor_ospf_setup(duthost, nbrhosts, peers, tbinfo, enable_bfd=False):
    """Configure neighbors through duck-typed host APIs and own every cleanup."""
    backend = _validate_neighbor_hosts(nbrhosts)
    eos_neighbors = backend == "eos"
    if eos_neighbors:
        assert is_qualified_eos_backend(duthost, nbrhosts, tbinfo), \
            "cEOS OSPF is qualified only on exact t0 with a VPP DUT"
    planned = []
    configured = []
    inserted_firewall = []
    try:
        # Build every neighbor's plan and preflight all state before the first
        # mutation. Cleanup removes whole OSPF processes, so accepting any
        # pre-existing OSPF configuration would destroy state the fixture does
        # not own.
        for name in sorted(peers):
            nbr_info = nbrhosts[name]
            host = nbr_info["host"]
            dut_ip = _dut_ipv4_for_neighbor(nbr_info, peers[name])
            loopback = nbr_info["conf"]["interfaces"]["Loopback0"]["ipv4"]
            assert dut_ip, "No IPv4 DUT peer address for {}".format(host.hostname)
            routed_interface = _routed_interface(nbr_info, dut_ip)

            # Measured on t0-vpp: SONiC's LAG MTU is 9100 while cEOS uses 9214.
            # Ignore only that DBD mismatch; packet MTUs are not changed.
            mtu_ignore = eos_neighbors
            interfaces = [
                {
                    "name": routed_interface,
                    "network": "{}/31".format(dut_ip.split("/", 1)[0]),
                    "mtu_ignore": mtu_ignore,
                },
                {
                    "name": "Loopback0",
                    "network": loopback,
                    "mtu_ignore": False,
                },
            ]
            details = {
                "host": host,
                "neighbor_name": name,
                "peer_ip": peers[name],
                "dut_ip": dut_ip.split("/", 1)[0],
                "loopback": loopback,
                "routed_interface": routed_interface,
                "interfaces": interfaces,
                "bfd": enable_bfd,
                "bfd_agent_changed": False,
                "dut_interface": None,
                "started_daemons": [],
            }
            # Platform-side interface lookup belongs only to the exact t0/VPP
            # cEOS qualification. Legacy SONiC/cSONiC keeps discovering the
            # DUT interface from the established OSPF neighbor rows.
            if eos_neighbors:
                details["dut_interface"] = _linux_interface_for_peer(duthost, peers[name])

            planned.append(details)

        fixture_daemons = ["ospfd"] + (["bfdd"] if enable_bfd else [])
        for details in planned:
            host = details["host"]
            state = host.get_ospf_state(bfd=enable_bfd)
            assert_command_succeeded(
                state,
                "preflighting OSPF state on {}".format(host.hostname),
            )
            assert "configured" in state, \
                "OSPF state from {} lacks configured status: {}".format(host.hostname, state)
            assert not state["configured"], (
                "Refusing to overwrite pre-existing OSPF state on {}: {}"
            ).format(host.hostname, state.get("configuration", state))

            daemon_states = state.get("daemons", {})
            if not eos_neighbors:
                assert all(daemon in daemon_states for daemon in fixture_daemons), (
                    "OSPF state from {} lacks FRR daemon status: {}"
                ).format(host.hostname, state)
                details["started_daemons"] = [
                    daemon for daemon in fixture_daemons if not daemon_states[daemon]
                ]

        for details in planned:
            host = details["host"]

            # Register ownership before writes because a remote module can apply
            # configuration and still return an ambiguous failure.
            configured.append(details)
            if enable_bfd and eos_neighbors and _ceos_bfd_agent_is_shutdown(host):
                details["bfd_agent_changed"] = True
                _eos_config_or_raise(
                    host,
                    "enabling the BFD agent on {}".format(host.hostname),
                    lines=["no agent Bfd shutdown"],
                )

            result = host.configure_ospf(
                details["interfaces"],
                router_id=details["loopback"].split("/", 1)[0],
                bfd=enable_bfd,
            )
            assert_command_succeeded(result, "configuring OSPF on {}".format(host.hostname))

        if enable_bfd and eos_neighbors:
            # These temporary host rules are needed only by the qualified
            # cEOS silent-BFD-loss flow. The legacy SONiC/cSONiC flow injects
            # failure by shutting the DUT interface instead.
            inserted_firewall = _allow_bfd_in_host_firewall(duthost)
        yield configured
    finally:
        primary_error = sys.exc_info()[1]
        errors = []
        try:
            _restore_bfd_host_firewall(duthost, inserted_firewall)
        except Exception as error:
            errors.append(("restoring DUT BFD firewall rules", error))
        try:
            _cleanup_neighbors(configured)
        except Exception as error:
            errors.append(("cleaning neighbor OSPF configuration", error))
        _handle_cleanup_errors(primary_error, errors)


def route_prefixes(duthost, asic=None):
    command = "show ip route ospf"
    if asic is not None:
        command = asic.get_vtysh_cmd_for_namespace(
            'vtysh -c "show ip route ospf"'
        )
    output = duthost.shell(command)["stdout"]
    pattern = re.compile(r"^\s*O[^\n]*?([0-9]+(?:\.[0-9]+){3}/[0-9]+)", re.MULTILINE)
    return sorted(set(pattern.findall(output)))


def _ospf_peers_full(duthost, peer_ips, asic=None):
    command = 'vtysh -c "show ip ospf neighbor"'
    if asic is not None:
        command = asic.get_vtysh_cmd_for_namespace(command)
    output = duthost.shell(command)["stdout"]
    lines = [line.split() for line in output.splitlines()]
    return all(
        any(str(peer_ip) in columns and any(item.startswith("Full") for item in columns)
            for columns in lines)
        for peer_ip in peer_ips
    )


def wait_for_ospf_peers(duthost, peer_ips, asic=None):
    peer_ips = list(peer_ips)
    assert peer_ips, "No OSPF peers were supplied"
    assert wait_until(180, 5, 0, _ospf_peers_full, duthost, peer_ips, asic), \
        "OSPF peers did not all reach Full: {}".format(peer_ips)


def _ospf_routes_present(duthost, prefixes, asic=None):
    return set(prefixes).issubset(set(route_prefixes(duthost, asic)))


def wait_for_ospf_routes(duthost, prefixes, asic=None):
    prefixes = list(prefixes)
    assert prefixes, "No expected OSPF routes were supplied"
    assert wait_until(90, 5, 0, _ospf_routes_present, duthost, prefixes, asic), \
        "OSPF routes do not contain expected prefixes: {}".format(prefixes)


def _json_objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _json_objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_objects(child)


def bfd_peer_state(duthost, peer_ip):
    result = duthost.shell('vtysh -c "show bfd peers json"', module_ignore_errors=True)
    if result.get("rc") != 0:
        return None
    try:
        data = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError):
        return None

    for entry in _json_objects(data):
        peer = entry.get("peer") or entry.get("peerAddress") or entry.get("remote")
        state = entry.get("status") or entry.get("state") or entry.get("sessionState")
        if str(peer) == str(peer_ip) and state is not None:
            return str(state).lower()
    return None


def _ceos_bfd_peer_state(host, dut_ip):
    vrf = host.bgp_vrf or "default"
    command = "show bfd peers"
    if host.bgp_vrf:
        command = "{} vrf {}".format(command, host.bgp_vrf)
    try:
        data = host.run_command_json(command)
    except Exception:
        return None

    neighbor = (
        data.get("vrfs", {})
        .get(vrf, {})
        .get("ipv4Neighbors", {})
        .get(str(dut_ip))
    )
    if not isinstance(neighbor, dict):
        return None
    for entry in _json_objects(neighbor):
        if entry.get("status") is not None:
            return str(entry["status"]).lower()
    return None


def wait_for_bfd_peers(duthost, peers):
    peer_ips = list(peers)
    assert peer_ips, "No BFD peers were supplied"
    assert wait_until(
        90,
        3,
        0,
        lambda: all(bfd_peer_state(duthost, peer_ip) == "up" for peer_ip in peer_ips),
    ), "DUT BFD peers did not all reach Up: {}".format(peer_ips)
    assert wait_until(
        90,
        3,
        0,
        lambda: all(
            _ceos_bfd_peer_state(peers[peer_ip]["host"], peers[peer_ip]["dut_ip"]) == "up"
            for peer_ip in peer_ips
        ),
    ), "cEOS BFD peers did not all reach Up: {}".format(peer_ips)


def _bfd_fault_acl_name(peer_ip):
    return "{}{}".format(_BFD_FAULT_ACL_PREFIX, str(peer_ip).replace(".", "_"))


def _ceos_interface_connected(host, interface):
    output = host.run_command_json("show interfaces {} status".format(interface))
    status = output.get("interfaceStatuses", {}).get(interface, {})
    return status.get("linkStatus") == "connected"


def _cleanup_ceos_bfd_fault(host, fault):
    errors = []

    def cleanup(description, **kwargs):
        try:
            result = host.eos_config(module_ignore_errors=True, **kwargs)
            if result.get("failed"):
                errors.append((description, result))
        except Exception as error:
            errors.append((description, error))

    acl_name = fault["acl_name"]
    if fault.get("acl_attached"):
        cleanup(
            "detaching BFD fault ACL",
            lines=["no ip access-group {} out".format(acl_name)],
            parents=["interface {}".format(fault["interface"])],
        )
    if fault.get("acl_created"):
        cleanup("deleting BFD fault ACL", lines=["no ip access-list {}".format(acl_name)])

    try:
        residue = _command_text(
            host.run_command("show running-config | include {}".format(acl_name))
        )
        if acl_name in residue:
            errors.append(("verifying BFD fault ACL removal", residue))
    except Exception as error:
        errors.append(("verifying BFD fault ACL removal", error))

    if errors:
        raise AssertionError("; ".join("{}: {}".format(*error) for error in errors))


def _assert_ceos_bfd_fault_available(host, interface, acl_name):
    acl_config = _command_text(
        host.run_command("show running-config section ip access-list {}".format(acl_name))
    )
    assert not re.search(
        r"^\s*ip access-list\s+{}\s*$".format(re.escape(acl_name)),
        acl_config,
        re.MULTILINE,
    ), "Refusing to overwrite existing cEOS ACL {}".format(acl_name)

    interface_config = _command_text(
        host.run_command("show running-config interfaces {}".format(interface))
    )
    outbound_acls = re.findall(
        r"^\s*ip access-group\s+(\S+)\s+out\s*$",
        interface_config,
        re.MULTILINE,
    )
    assert not outbound_acls, "Refusing to replace outbound cEOS ACL(s) {} on {}".format(
        outbound_acls, interface
    )


def _configure_ceos_bfd_fault(host, interface, dut_ip, peer_ip):
    fault = {
        "acl_name": _bfd_fault_acl_name(peer_ip),
        "interface": interface,
        "acl_created": False,
        "acl_attached": False,
    }
    _assert_ceos_bfd_fault_available(host, interface, fault["acl_name"])
    try:
        fault["acl_created"] = True
        _eos_config_or_raise(
            host,
            "creating silent BFD-loss ACL",
            lines=[
                "10 deny udp any host {} eq 3784".format(dut_ip),
                "20 deny udp any host {} eq 4784".format(dut_ip),
                "30 permit ip any any",
            ],
            parents=["ip access-list {}".format(fault["acl_name"])],
        )
        fault["acl_attached"] = True
        _eos_config_or_raise(
            host,
            "attaching silent BFD-loss ACL",
            lines=["ip access-group {} out".format(fault["acl_name"])],
            parents=["interface {}".format(interface)],
        )
    except Exception as original_error:
        try:
            _cleanup_ceos_bfd_fault(host, fault)
        except Exception as cleanup_error:
            logger.error(
                "Failed to roll back partial BFD fault injection after %r: %s",
                original_error,
                cleanup_error,
            )
        raise
    return fault


def verify_bfd_failure(setup_info, duthost):
    peers = setup_info["peers"]
    peer_ip = sorted(peers)[0]
    peer = peers[peer_ip]
    host = peer["host"]
    interface = peer["routed_interface"]
    loopback = peer["loopback"]

    assert bfd_peer_state(duthost, peer_ip) == "up", \
        "DUT BFD peer {} is not explicitly Up".format(peer_ip)
    assert _ceos_bfd_peer_state(host, peer["dut_ip"]) == "up", \
        "cEOS BFD peer {} is not explicitly Up".format(peer["dut_ip"])
    assert loopback in route_prefixes(duthost), \
        "OSPF route {} is absent before BFD failure injection".format(loopback)
    assert _ceos_interface_connected(host, interface), \
        "cEOS interface {} is not connected before BFD failure injection".format(interface)

    fault = _configure_ceos_bfd_fault(host, interface, peer["dut_ip"], peer_ip)
    try:
        assert _ceos_interface_connected(host, interface), \
            "cEOS interface {} lost carrier during BFD fault injection".format(interface)
        assert wait_until(
            20,
            1,
            0,
            lambda: bfd_peer_state(duthost, peer_ip) == "down",
        ), "DUT BFD peer {} did not explicitly reach Down after silent loss".format(peer_ip)
        assert wait_until(
            20,
            1,
            0,
            lambda: _ceos_bfd_peer_state(host, peer["dut_ip"]) in ("down", "init"),
        ), "cEOS BFD peer {} did not explicitly leave Up after silent loss".format(
            peer["dut_ip"]
        )
        assert wait_until(20, 1, 0, lambda: loopback not in route_prefixes(duthost)), \
            "OSPF route {} was not withdrawn after BFD failure".format(loopback)
        assert _ceos_interface_connected(host, interface), \
            "cEOS interface {} lost carrier during BFD failure".format(interface)
    finally:
        primary_error = sys.exc_info()[1]
        try:
            _cleanup_ceos_bfd_fault(host, fault)
        except Exception as cleanup_error:
            if primary_error is None:
                raise
            logger.error(
                "Failed to remove BFD fault after test failure %r: %s",
                primary_error,
                cleanup_error,
            )

    assert wait_until(60, 2, 0, lambda: bfd_peer_state(duthost, peer_ip) == "up"), \
        "DUT BFD peer {} did not recover to Up".format(peer_ip)
    assert wait_until(
        60,
        2,
        0,
        lambda: _ceos_bfd_peer_state(host, peer["dut_ip"]) == "up",
    ), "cEOS BFD peer {} did not recover to Up".format(peer["dut_ip"])
    assert wait_until(60, 2, 0, lambda: loopback in route_prefixes(duthost)), \
        "OSPF route {} did not recover after removing BFD fault".format(loopback)
    assert _ceos_interface_connected(host, interface), \
        "cEOS interface {} is not connected after BFD recovery".format(interface)
