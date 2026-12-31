"""Shared checks for deployed mixed numbered/unnumbered BGP topologies.

EOS peers originate dual-stack Loopback0 routes. The checks verify route
provenance, advertisements, endpoint next hops, confederation behavior, and
source-specific ping in both directions, either between two peers through the
SONiC DUT or directly between the DUT and one peer.
"""
import copy
import ipaddress
import json
import logging
import re
import shlex

from tests.bgp.bgp_unnumbered_ceos import CeosDockerHost
from tests.common.devices.base import NeighborDevice
from tests.common.devices.eos import EosHost
from tests.common.devices.vmhost import VMHost
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.multi_servers_utils import MultiServersUtils
from tests.common.sonic_inventory import register_neighbor_inventory_host
from tests.common.utilities import get_inventory_files, get_variable_manager, wait_until


logger = logging.getLogger(__name__)
TIMEOUT = 180
INTERVAL = 10
PING_COUNT = 20


def _address(value):
    return ipaddress.ip_address(value.split("%", 1)[0])


def _is_address(value):
    try:
        _address(value)
    except ValueError:
        return False
    return True


def _vtysh(duthost, command):
    result = duthost.shell(
        "vtysh -c {}".format(shlex.quote(command)), module_ignore_errors=True,
    )
    pytest_assert(
        result["rc"] == 0,
        "{} failed: {}".format(command, result.get("stderr", "")),
    )
    return result["stdout"]


def _vtysh_json(duthost, command):
    return json.loads(_vtysh(duthost, command))


def _loopback(neighbor, version):
    value = neighbor["conf"]["interfaces"]["Loopback0"]["ipv{}".format(version)]
    interface = ipaddress.ip_interface(value)
    pytest_assert(interface.version == version, "Incorrect Loopback0 family: {}".format(value))
    pytest_assert(
        interface.network.prefixlen == interface.max_prefixlen,
        "Use a host-route Loopback0 for exact-prefix verification: {}".format(value),
    )
    return str(interface.ip), str(interface.network)


def _link_addresses(duthost, interface):
    result = duthost.shell(
        "ip -j address show dev {}".format(shlex.quote(interface)), module_ignore_errors=True,
    )
    pytest_assert(result["rc"] == 0, "Cannot read interface {}: {}".format(interface, result.get("stderr")))
    return {
        _address(address["local"])
        for link in json.loads(result["stdout"])
        for address in link.get("addr_info", [])
        if address["family"] in ("inet", "inet6")
    }


def _dut_loopback(duthost, facts, version):
    """Return the DUT Loopback0 address and the prefix that bgpcfgd advertises for it."""
    matches = [address for address in _link_addresses(duthost, "Loopback0")
               if address.version == version and not address.is_link_local]
    pytest_assert(len(matches) == 1, "Direct verification requires one DUT Loopback0 address per AF")
    ip = matches[0]
    metadata = facts.get("DEVICE_METADATA", {}).get("localhost", {})
    # SONiC advertises IPv6 Loopback0 as /64 unless this knob requests the host route.
    host_route = version == 4 or metadata.get("bgp_adv_lo_prefix_as_128") == "true"
    prefix = ipaddress.ip_network("{}/{}".format(ip, ip.max_prefixlen if host_route else 64), strict=False)
    return str(ip), str(prefix)


def _best_paths(route):
    return [
        path for path in route.get("paths", [])
        if path.get("valid") and path.get("bestpath", {}).get("overall")
    ]


def _route_uses_peer(route, peer):
    paths = _best_paths(route)
    if not paths:
        return False
    if peer["unnumbered"]:
        interface = peer["keys"][4]
        for path in paths:
            peer_interface = path.get("peer", {}).get("interface")
            if peer_interface is not None and peer_interface != interface:
                return False
            matches = any(
                hop.get("ip") and _address(hop["ip"]).version == 6
                and _address(hop["ip"]).is_link_local
                and (
                    hop.get("interface") == interface
                    or hop.get("interface") is None and peer_interface == interface
                )
                for hop in path.get("nexthops", [])
            )
            if not matches:
                return False
        return True
    return all(
        path.get("peer", {}).get("peerId")
        and _address(path["peer"]["peerId"]) == _address(peer["keys"][peer["version"]])
        for path in paths
    )


def _eos_route_entry(peer, prefix):
    result = peer["host"].get_route(prefix)
    entries = result.get("vrfs", {}).get("default", {}).get("bgpRouteEntries", {})
    return entries.get(prefix)


def _eos_paths(peer, prefix):
    return [
        path for path in (_eos_route_entry(peer, prefix) or {}).get("bgpRoutePaths", [])
        if path.get("routeType", {}).get("active")
        and path.get("routeType", {}).get("valid")
    ]


def _eos_interface_name(name):
    return re.sub(r"^Ethernet", "Et", re.sub(r"^Port-?Channel", "Po", name))


def _dut_next_hops(peer, version):
    if peer["unnumbered"]:
        return {
            address for address in peer["dut_addresses"] if address.version == 6 and address.is_link_local
        }
    return {address for address in peer["dut_addresses"] if address.version == version}


def _eos_vias_use_dut(peer, vias, expected):
    return bool(vias) and all(
        via.get("nexthopAddr") and _address(via["nexthopAddr"]) in expected
        and (not peer["unnumbered"] or (
            via.get("interface") and _eos_interface_name(via["interface"]) == peer["eos_interface"]
        ))
        for via in vias
    )


def _eos_uses_dut(peer, prefix):
    paths = _eos_paths(peer, prefix)
    version = ipaddress.ip_network(prefix).version
    expected = _dut_next_hops(peer, version)
    if not paths or not all(
        path.get("nextHop") and _address(path["nextHop"]) in expected
        for path in paths
    ):
        return False
    if not peer["unnumbered"]:
        return True
    for path in paths:
        nexthop = path["nextHop"]
        if "%" in nexthop and _eos_interface_name(nexthop.split("%", 1)[1]) != peer["eos_interface"]:
            return False
    command = "show {} route {}".format("ip" if version == 4 else "ipv6", prefix)
    result = peer["host"].eos_command(commands=[{"command": command, "output": "json"}])
    pytest_assert(not result.get("failed"), "Cannot read endpoint route: {}".format(command))
    routes = result["stdout"][0].get("vrfs", {}).get("default", {}).get("routes", {})
    return _eos_vias_use_dut(peer, routes.get(prefix, {}).get("vias", []), expected)


def _af(version):
    return "ipv{}Unicast".format(version)


def _sessions_ready(duthost, peers, version):
    summary = _vtysh_json(duthost, "show bgp summary json").get(_af(version), {}).get("peers", {})
    for peer in peers:
        state = summary.get(peer["keys"][version], {})
        if state.get("state") != "Established" or int(state.get("remoteAs", 0)) != peer["asn"]:
            logger.info("Waiting for %s IPv%s: %s", peer["name"], version, state)
            return False
    return True


def _eos_default_uses_dut(peer, prefix):
    destination = ipaddress.ip_network(prefix).network_address
    version = destination.version
    command = "show {} route {}".format("ip" if version == 4 else "ipv6", destination)
    result = peer["host"].eos_command(commands=[{"command": command, "output": "json"}])
    pytest_assert(not result.get("failed"), "Cannot read endpoint route: {}".format(command))
    routes = result["stdout"][0].get("vrfs", {}).get("default", {}).get("routes", {})
    # Look up the destination, not just /0: a more-specific route can override /0.
    covering = [(ipaddress.ip_network(key), route) for key, route in routes.items()]
    best = max(((network.prefixlen, route) for network, route in covering if destination in network),
               key=lambda item: item[0], default=None)
    vias = best[1].get("vias", []) if best and best[0] == 0 else []
    return _eos_vias_use_dut(peer, vias, _dut_next_hops(peer, version))


def _export_withheld(duthost, recipient, prefix, version):
    """Return whether the DUT's outbound policy, rather than a fault, keeps a selected prefix from a peer."""
    key = recipient["keys"][version]
    neighbor = _vtysh_json(duthost, "show bgp neighbors {} json".format(key))
    pytest_assert(key in neighbor, "Cannot read the outbound policy toward {}".format(recipient["name"]))
    policy = neighbor[key].get("addressFamilyInfo", {}).get(_af(version), {}).get("routeMapForOutgoingAdvertisements")
    if not policy:
        return False
    permitted = _vtysh_json(duthost, "show bgp ipv{} unicast route-map {} json".format(version, policy))
    pytest_assert("routes" in permitted, "Cannot evaluate route-map {}: {}".format(policy, permitted))
    return prefix not in permitted["routes"]


def _routes_ready(duthost, peers, version, scenario="plain"):
    if not _sessions_ready(duthost, peers, version):
        return False
    for origin, recipient in (peers, peers[::-1]):
        prefix = origin["loopbacks"][version][1]
        route = _vtysh_json(duthost, "show bgp ipv{} unicast {} json".format(version, prefix))
        origin = dict(origin, version=version)
        if not _route_uses_peer(route, origin):
            logger.info("Prefix %s is not selected through %s: %s", prefix, origin["name"], route)
            return False
        advertised = _vtysh_json(
            duthost, "show bgp ipv{} unicast neighbors {} advertised-routes json".format(
                version, recipient["keys"][version],
            ),
        ).get("advertisedRoutes", {})
        # A default route alone cannot tell a policy decision from a broken export, so check the policy first.
        if (prefix not in advertised and scenario == "confed_boundary"
                and _export_withheld(duthost, recipient, prefix, version)):
            if not _eos_default_uses_dut(recipient, prefix):
                logger.info("%s has no default route through DUT for %s", recipient["name"], prefix)
                return False
            logger.info("DUT policy withholds %s from %s, which uses a default route through DUT",
                        prefix, recipient["name"])
            continue
        if prefix not in advertised or not _eos_uses_dut(recipient, prefix):
            logger.info("Prefix %s has not propagated through DUT to %s", prefix, recipient["name"])
            return False
    return True


def _split_as_path(path):
    confed = {
        int(asn) for segment in re.findall(r"[\(\[]([0-9 ,]+)[\)\]]", path)
        for asn in re.findall(r"\d+", segment)
    }
    normal = {int(asn) for asn in re.findall(r"\d+", re.sub(r"[\(\[].*?[\)\]]", "", path))}
    return confed, normal


def _parse_as_list(text):
    """Expand AS lists separated by spaces or commas, including EOS ranges."""
    asns = set()
    for first, last in re.findall(r"(\d+)(?:-(\d+))?", text):
        asns.update(range(int(first), int(last or first) + 1))
    return asns


def _bgp_config(text, device):
    member = re.search(r"^router bgp (\d+)\b", text, re.MULTILINE)
    pytest_assert(member, "Cannot identify {} local ASN".format(device))
    identifier = re.search(r"^\s*bgp confederation identifier (\d+)\s*$", text, re.MULTILINE)
    members = re.search(r"^\s*bgp confederation peers (\d[\d ,-]*)\s*$", text, re.MULTILINE)
    return {
        "member": int(member.group(1)),
        "identifier": int(identifier.group(1)) if identifier else None,
        "peers": _parse_as_list(members.group(1)) if members else set(),
    }


def _validate_scenario(scenario, dut, peers):
    pytest_assert(
        scenario in ("plain", "confed_boundary", "confed_shared_member"),
        "Unknown unnumbered test scenario: {}".format(scenario),
    )
    for peer in peers:
        pytest_assert(
            peer["asn"] == peer["bgp"]["member"],
            "{}: CONFIG_DB remote ASN does not match endpoint router ASN".format(peer["name"]),
        )
    selected_asns = {peer["asn"] for peer in peers}
    if scenario == "confed_shared_member":
        pytest_assert(
            len(selected_asns) == 1 and dut["member"] not in selected_asns,
            "Selected peers must share one member-AS that differs from the DUT member-AS",
        )
    else:
        pytest_assert(
            len(selected_asns | {dut["member"]}) == len(peers) + 1,
            "Selected devices must have distinct ASNs (member-ASes inside a confederation)",
        )
    if scenario == "plain":
        pytest_assert(
            dut["identifier"] is None and all(peer["bgp"]["identifier"] is None for peer in peers),
            "The plain scenario requires the DUT and peers to be outside confederations",
        )
        return None

    pytest_assert(dut["identifier"] is not None, "Confed scenario requires a DUT confederation identifier")
    internal_peers = peers[:1] if scenario == "confed_boundary" else peers
    for peer in internal_peers:
        pytest_assert(
            peer["bgp"]["identifier"] == dut["identifier"],
            "{} must belong to the same confederation as DUT".format(peer["name"]),
        )
        pytest_assert(
            peer["asn"] in dut["peers"] and dut["member"] in peer["bgp"]["peers"],
            "{} and DUT must list each other's member-AS as confederation peers".format(peer["name"]),
        )
    if scenario == "confed_boundary":
        external = peers[1]
        pytest_assert(
            external["bgp"]["identifier"] is None and external["asn"] not in dut["peers"],
            "Peer B must be an ordinary external AS, not a confederation member",
        )
        pytest_assert(
            external["asn"] != dut["identifier"],
            "External peer ASN must differ from the confederation identifier",
        )
    return dut


def _selected_neighbor_specs(tbinfo, names):
    properties = tbinfo["topo"]["properties"]
    pytest_require(
        not properties.get("topo_is_multi_vrf", False),
        "Converged/multi-VRF neighbor support is not covered by this test",
    )
    pytest_assert("VMs" in properties["topology"], "Selected peers require a VM topology")
    configuration = properties["configuration"]
    pytest_assert(all(name in configuration for name in names), "Selected peer configuration is missing")
    if "servers" in tbinfo:
        servers = tbinfo["servers"].items()
    else:
        pytest_assert("server" in tbinfo, "Cannot resolve the selected peers without testbed server information")
        servers = [(tbinfo["server"], tbinfo)]
    specs = {}
    for server_group, server in servers:
        vm_base = server.get("vm_base")
        pytest_assert(
            isinstance(vm_base, str) and re.fullmatch(r"VM\d+", vm_base),
            "Testbed server requires a valid VM base",
        )
        vms = properties["topology"]["VMs"]
        if "dut_interfaces" in server:
            vms = MultiServersUtils.get_vms_by_dut_interfaces(copy.deepcopy(vms), server["dut_interfaces"])
        for name in names:
            if name not in vms:
                continue
            pytest_assert(name not in specs, "{} maps to more than one testbed server".format(name))
            offset = vms[name].get("vm_offset")
            pytest_assert(isinstance(offset, int), "{} requires a VM offset".format(name))
            vm_name = "VM{0:0{1}d}".format(int(vm_base[2:]) + offset, len(vm_base) - 2)
            specs[name] = (vm_name, configuration[name], server_group)
    pytest_assert(all(name in specs for name in names), "Selected peer is missing from the VM topology")
    pytest_assert(len({(spec[0], spec[2]) for spec in specs.values()}) == len(names),
                  "Selected peers must resolve to distinct VMs")
    return [(name, *specs[name]) for name in names]


def _ceos_server_name(inventory, server_group, vm_name):
    group = inventory.groups.get(server_group)
    names = {host.name for host in group.get_hosts()} if group else set()
    pytest_assert(vm_name in names, "{} is not in inventory server group {}".format(vm_name, server_group))
    servers = sorted(name for name in names if not re.fullmatch(r"VM\d+", name))
    pytest_assert(len(servers) == 1, "Expected one VM server in {}, found {}".format(server_group, servers))
    return servers[0]


def _open_neighbors(request, ansible_adhoc, tbinfo, names, creds):
    docker = request.config.getoption("--bgp-unnumbered-ceos-docker")
    specs = _selected_neighbor_specs(tbinfo, names)
    if docker:
        inventory = get_variable_manager(get_inventory_files(request))._inventory
        server_names = {
            name: _ceos_server_name(inventory, group, vm_name) for name, vm_name, _, group in specs
        }
        servers = {name: VMHost(ansible_adhoc, name) for name in sorted(set(server_names.values()))}
    devices = {}
    for name, vm_name, configuration, _ in specs:
        if docker:
            host = CeosDockerHost(servers[server_names[name]], tbinfo.get("group-name"), vm_name)
            logger.info("Initializing %s via %s / %s", name, host.server.hostname, host.container)
        else:
            logger.info("Initializing selected neighbor %s (%s)", name, vm_name)
            host = EosHost(
                ansible_adhoc, vm_name, creds["eos_login"], creds["eos_password"],
                shell_user=creds.get("eos_root_user"), shell_passwd=creds.get("eos_root_password"),
            )
        result = host.eos_command(commands=[{"command": "show version", "output": "text"}])
        output = result.get("stdout")
        pytest_assert(
            not result.get("failed") and isinstance(output, list) and output
            and isinstance(output[0], str) and output[0].strip(),
            "Cannot verify EOS CLI reachability for {} ({})".format(name, vm_name),
        )
        device = NeighborDevice({"host": host, "conf": configuration, "is_multi_vrf_peer": False})
        register_neighbor_inventory_host(devices, name, device, vm_name)
    return devices


def _read_transit(duthost, neighbors, modes, scenario):
    pytest_require(not duthost.is_multi_asic, "This test currently supports single-ASIC DUTs only")
    facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    peers = []
    for name, unnumbered in modes.items():
        pytest_assert(name in neighbors, "{} is not in the neighbor inventory".format(name))
        neighbor = neighbors[name]
        pytest_require(isinstance(neighbor["host"], (EosHost, CeosDockerHost)), "This test requires EOS/cEOS peers")
        pytest_require(
            not neighbor.get("is_multi_vrf_peer", False),
            "Converged/multi-VRF neighbor support is not covered by this test",
        )
        entries = [
            (key, entry) for key, entry in facts.get("BGP_NEIGHBOR", {}).items()
            if entry.get("name") == name and isinstance(key, str)
        ]
        keys = {}
        addresses = set()
        if unnumbered:
            interfaces = [key for key, _ in entries if not _is_address(key)]
            pytest_assert(len(entries) == len(interfaces) == 1,
                          "Expected exactly one interface neighbor for {}".format(name))
            keys = {4: interfaces[0], 6: interfaces[0]}
            addresses = _link_addresses(duthost, interfaces[0])
            pytest_assert(
                any(address.version == 6 and address.is_link_local for address in addresses),
                "Unnumbered interface has no IPv6 link-local address",
            )
            pytest_assert(
                not any(not address.is_link_local for address in addresses),
                "Use a link-local-only interconnect to exclude numbered transport",
            )
        else:
            pytest_assert(len(entries) == 2, "Expected exactly two numbered neighbors for {}".format(name))
            for version in (4, 6):
                matches = [(key, entry) for key, entry in entries if _is_address(key)
                           and _address(key).version == version]
                pytest_assert(len(matches) == 1, "Expected one numbered IPv{} neighbor for {}".format(version, name))
                keys[version], entry = matches[0]
                pytest_assert(entry.get("local_addr"), "Numbered neighbor requires local_addr for path verification")
                addresses.add(_address(entry["local_addr"]))
        selected = [entry for key, entry in entries if key in keys.values()]
        asns = {int(entry["asn"]) for entry in selected}
        pytest_assert(len(asns) == 1, "Inconsistent remote ASNs for {}".format(name))
        pytest_assert(
            all(entry.get("address_family", "both") == "both" for entry in selected),
            "Baseline test requires both AFs enabled",
        )
        running = neighbor["host"].eos_command(commands=[{
            "command": "show running-config | section router bgp", "output": "text",
        }])
        pytest_assert(not running.get("failed"), "Cannot read BGP configuration on {}".format(name))
        peer_bgp = _bgp_config(running["stdout"][0], name)
        eos_interface = None
        if unnumbered:
            interfaces = re.findall(
                r"^\s*neighbor interface (\S+) peer-group \S+ remote-as \S+\s*$",
                running["stdout"][0], re.MULTILINE,
            )
            pytest_assert(
                len(interfaces) == 1,
                "{} requires exactly one EOS interface BGP peer for scoped next-hop checks".format(name),
            )
            eos_interface = _eos_interface_name(interfaces[0])
        peers.append({
            "name": name, "host": neighbor["host"], "keys": keys,
            "asn": asns.pop(), "unnumbered": unnumbered, "dut_addresses": addresses,
            "loopbacks": {version: _loopback(neighbor, version) for version in (4, 6)},
            "bgp": peer_bgp, "eos_interface": eos_interface,
        })
    running = _vtysh(duthost, "show running-config bgpd")
    confed = _validate_scenario(scenario, _bgp_config(running, "DUT"), peers)
    for version in (4, 6):
        pytest_assert(
            wait_until(TIMEOUT, INTERVAL, 0, _sessions_ready, duthost, peers, version),
            "Selected IPv{} BGP sessions did not establish: {}".format(version, list(modes)),
        )
    return {"peers": peers, "confed": confed, "scenario": scenario}


def check_loopback_reachability(duthost, unnumbered_transit, ip_version):
    peers = unnumbered_transit["peers"]
    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, _routes_ready, duthost, peers,
                   ip_version, unnumbered_transit.get("scenario", "plain")),
        "Required Loopback routes or next hops were not ready before testing traffic",
    )
    for source, destination in (peers, peers[::-1]):
        _check_eos_ping(
            source, destination["loopbacks"][ip_version][0], ip_version,
            "{} -> {}".format(source["name"], destination["name"]),
        )


def check_direct_reachability(duthost, view, dut_loopback, version):
    """Verify Loopback routes and forwarding between the DUT and one peer."""
    peer, = view["peers"]
    peer_ip, peer_prefix = peer["loopbacks"][version]
    dut_ip, dut_prefix = dut_loopback

    def routes_ready():
        route = _vtysh_json(duthost, "show bgp ipv{} unicast {} json".format(version, peer_prefix))
        if not _route_uses_peer(route, dict(peer, version=version)):
            logger.info("DUT does not select %s through %s: %s", peer_prefix, peer["name"], route)
            return False
        advertised = _vtysh_json(
            duthost, "show bgp ipv{} unicast neighbors {} advertised-routes json".format(
                version, peer["keys"][version],
            ),
        ).get("advertisedRoutes", {})
        if dut_prefix not in advertised:
            logger.info("DUT does not advertise its Loopback0 prefix %s to %s", dut_prefix, peer["name"])
            return False
        if not _eos_uses_dut(peer, dut_prefix):
            logger.info("%s does not reach the DUT Loopback0 prefix %s through the DUT", peer["name"], dut_prefix)
            return False
        return True

    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, routes_ready),
        "{}: IPv{} Loopback routes {} and {} are not exchanged with the DUT; see the log for the failed check".format(
            peer["name"], version, peer_prefix, dut_prefix,
        ),
    )

    def ping_from_dut(count):
        return duthost.command(
            argv=["ping", "-{}".format(version), "-I", dut_ip, "-c", str(count), "-W", "1", peer_ip],
            module_ignore_errors=True,
        ).get("stdout", "")

    _check_ping(ping_from_dut, "DUT -> {}".format(peer["name"]))
    _check_eos_ping(peer, dut_ip, version, "{} -> DUT".format(peer["name"]))
    if view["confed"]:
        _check_confed_export(view["confed"], peer, dut_prefix)


def _check_eos_ping(source, destination_ip, version, direction):
    def ping(count):
        result = source["host"].eos_command(commands=["ping {}{} source {} repeat {}".format(
            "ipv6 " if version == 6 else "", destination_ip, source["loopbacks"][version][0], count,
        )])
        pytest_assert(not result.get("failed"), "Ping command failed: {}".format(result))
        return result["stdout"][0]

    _check_ping(ping, direction)


def _check_ping(ping, direction):
    """Wait for one reply, because BGP can be ready before the FIB, then require every reply."""
    def complete(output, count):
        statistics = re.search(r"(\d+) packets transmitted,\s*(\d+)(?: packets)? received", output)
        return bool(statistics) and statistics.groups() == (str(count), str(count))

    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, lambda: complete(ping(1), 1)),
        "{} never replied to a source-specific ping".format(direction),
    )
    output = ping(PING_COUNT)
    pytest_assert(complete(output, PING_COUNT), "{} failed source-specific ping: {}".format(direction, output))


def check_confed_as_presentation(duthost, unnumbered_transit, ip_version):
    confed = unnumbered_transit["confed"]
    pytest_assert(confed, "Confederation mode was not initialized")
    summary = _vtysh_json(duthost, "show bgp summary json")[_af(ip_version)]["peers"]
    for peer in unnumbered_transit["peers"]:
        expected = confed["member"] if peer["asn"] in confed["peers"] else confed["identifier"]
        actual = summary[peer["keys"][ip_version]].get("localAs")
        pytest_assert(actual == expected, "{}: expected localAs {}, got {}".format(peer["name"], expected, actual))


def check_confed_path_propagation(duthost, unnumbered_transit, ip_version):
    confed = unnumbered_transit["confed"]
    pytest_assert(confed, "Confederation mode was not initialized")
    peers = unnumbered_transit["peers"]
    scenario = unnumbered_transit.get("scenario", "plain")
    pytest_assert(
        wait_until(TIMEOUT, INTERVAL, 0, _routes_ready, duthost, peers, ip_version, scenario),
        "Confederation routes did not propagate",
    )
    for origin, recipient in (peers, peers[::-1]):
        prefix = origin["loopbacks"][ip_version][1]
        if scenario == "confed_boundary" and _export_withheld(duthost, recipient, prefix, ip_version):
            continue
        _check_confed_export(confed, recipient, prefix)


def _check_confed_export(confed, recipient, prefix):
    paths = _eos_paths(recipient, prefix)
    pytest_assert(paths, "{} has no active route for {}".format(recipient["name"], prefix))
    for path in paths:
        path_string = path["asPathEntry"]["asPath"]
        segments, normal = _split_as_path(path_string)
        members = confed["peers"] | {confed["member"]}
        pytest_assert(not members.intersection(normal), "Member AS leaked: {}".format(path_string))
        if recipient["asn"] in confed["peers"]:
            pytest_assert(confed["member"] in segments, "Missing DUT confed segment: {}".format(path_string))
            pytest_assert(
                confed["identifier"] not in normal | segments,
                "Confed ID leaked internally: {}".format(path_string),
            )
        else:
            pytest_assert(
                not segments and confed["identifier"] in normal,
                "Incorrect external confed path: {}".format(path_string),
            )
