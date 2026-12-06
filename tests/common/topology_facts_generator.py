r"""Generate single-ASIC compatibility facts from authored lab inputs, without contacting a DUT.

    python3 tests/common/topology_facts_generator.py --assignment assignment.json \
        --topology topo_t0.yml --port-config port_config.ini --output expected.json

The CLI takes an unmodified topology YAML, the selected HWSKU's port_config.ini, and a
JSON assignment from the lab controller. The supported HWSKU is Arista-7050CX3-32S-C32.
The assignment selects testbed, dut, topology, hwsku, asic_count, mgmt_prefix,
vm_management (by logical neighbor name), physical_links
(by canonical port, with peer, port and speed), and policy (loopback, passive_peers,
dhcp_servers, dhcpv6_servers, ntp_servers, syslog_servers, forced_mgmt_routes,
deployment_id, zebra_nexthop and data_plane_acl). The job selects management_profile:
plain (the default for existing IPv4 assignments) or ipv6-only. Supply the selected
management prefix and service lists, not the address used to reach the DUT.
The result contains metadata.ptf_map and hosts[dut].default.ansible_facts. The
minigraph_* keys are compatibility names; minigraph_as_xml is intentionally absent.
For routed links, peer_addr is the configured neighbor, not an assumed adjacent address.
Only inline BGP for one DUT is supported. Disabled host ports retain their logical
PTF indices even when uncabled; active host ports and VM links require cabling.
No live CONFIG_DB, captured facts or XML is an input. The CLI creates a new file
and never overwrites an existing output.
"""

import argparse
import ipaddress
import json
import re
from pathlib import Path

import yaml


MANAGEMENT_PROFILES = ("plain", "ipv6-only")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def one(items, description):
    items = list(items)
    require(len(items) == 1, f"Expected exactly one {description}, found {len(items)}")
    return items[0]


def neighbor_type(label, refs, groups):
    require(isinstance(refs, list) and all(isinstance(ref, str) for ref in refs), f"Invalid property list for {label}")
    properties = {}
    for ref in refs:
        group = groups.get(ref, {})
        require(isinstance(group, dict), f"Invalid property group {ref} for {label}")
        properties.update(group)
    if "device_type" in properties:
        kind = properties["device_type"]
    else:
        # Keep minigraph_png.j2 precedence; unsupported roles must not fall through to a generic T2 or T0.
        markers = (("T1", "LeafRouter"), ("LT2", "LowerSpineRouter"), ("FT2", "FabricSpineRouter"),
                   ("UT2", "UpperSpineRouter"), ("LRH", None), ("FRH", None), ("URH", None), ("RWA", None),
                   ("T2", "SpineRouter"), ("T3", None), ("T0", "ToRRouter"))
        kind = next((value for marker, value in markers if marker in label), None)
    require(isinstance(kind, str) and kind.strip(), f"Unsupported neighbor role for {label}")
    return kind


def bgp_asn(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        value = int(value)
    require(type(value) is int and 0 < value <= 0xFFFFFFFF, f"Invalid BGP ASN: {value}")
    return value


def port_maps(port_config):
    raw = port_config.splitlines()
    require(raw and raw[0].startswith("#"), "Missing platform port header")
    header = raw[0].lstrip("#").split()
    require(len(header) == len(set(header)) and {"name", "index", "alias", "speed"} <= set(header),
            "Incomplete or ambiguous platform port table")
    rows = []
    for line in raw[1:]:
        if line.strip() and not line.lstrip().startswith("#"):
            fields = line.split()
            require(len(fields) == len(header), "Incomplete platform port row")
            rows.append(dict(zip(header, fields)))
    require(all(re.fullmatch(r"Ethernet\d+", row["name"]) for row in rows), "Non-front-panel port profile")
    rows.sort(key=lambda row: int(row["index"]))
    names = [row["name"] for row in rows]
    indices = [int(row["index"]) for row in rows]
    ordered = sorted(names, key=lambda s: int(s[8:]))
    aliases = {row["name"]: row["alias"] for row in rows}
    require(rows and len(set(names)) == len(set(aliases.values())) == len(set(indices)) == len(rows)
            and names == ordered, "Ambiguous port order or alias/index collision")
    require(indices[0] in (0, 1) and indices == list(range(indices[0], indices[0] + len(rows))),
            "Missing platform port index")
    return names, aliases


def interface(name, prefix, peer_addr=None):
    addr = ipaddress.ip_interface(prefix)
    length = addr.network.prefixlen
    if peer_addr is None:
        # VLAN interfaces have no single configured neighbor; preserve the legacy peer value.
        bits, value = addr.max_prefixlen, int(addr.ip)
        if length == bits - 2:
            peer = value + (1 if value % 4 == 1 else -1)
        elif length == bits - 1:
            peer = value ^ 1
        else:
            peer = value + 1
        peer_addr = type(addr.ip)(peer)
    return {"attachto": name, "addr": str(addr.ip), "prefixlen": length, "subnet": str(addr.network),
            "mask": str(addr.netmask) if addr.version == 4 else str(length), "peer_addr": str(peer_addr)}


def management_intent(assignment):
    profile = assignment.get("management_profile", "plain")
    require(profile in MANAGEMENT_PROFILES, "Unknown management profile")
    ipv6_only = profile == "ipv6-only"
    prefix = assignment["mgmt_prefix"]
    require(isinstance(prefix, str) and "/" in prefix, "Expected an explicit management prefix")
    mgmt = ipaddress.ip_interface(prefix)
    require(mgmt.version == (6 if ipv6_only else 4), "Address family of management prefix disagrees with profile")
    services = assignment["policy"]
    for key in ("dhcp_servers", "dhcpv6_servers", "ntp_servers", "syslog_servers", "forced_mgmt_routes"):
        require(isinstance(services[key], list) and all(isinstance(s, str) for s in services[key]),
                f"Expected an explicit list for {key}")
    if ipv6_only:
        # Validate the address family without rewriting service order or route strings containing host bits.
        for key, parse in (("ntp_servers", ipaddress.IPv6Address), ("syslog_servers", ipaddress.IPv6Address),
                           ("forced_mgmt_routes", ipaddress.IPv6Interface)):
            try:
                for value in services[key]:
                    parse(value)
            except ValueError as exc:
                raise ValueError(f"Expected IPv6 entries for {key}") from exc
    return mgmt, ipv6_only


def build_bundle(assignment, doc, port_config):
    """Render a fixed-box t0/t1-lag with integer port indices and dual-stack data-plane neighbors."""
    host, bed_name, role = (assignment[k] for k in ("dut", "testbed", "topology"))
    require(all(isinstance(v, str) and v for v in (host, bed_name)), "Missing DUT or testbed")
    require(role in ("t0", "t1-lag"), "Only t0 and t1-lag are supported")
    sku = assignment["hwsku"]
    require(type(assignment["asic_count"]) is int and assignment["asic_count"] == 1
            and sku == "Arista-7050CX3-32S-C32", "Unsupported single-ASIC platform profile")
    names, aliases = port_maps(port_config)
    mgmt, ipv6_only = management_intent(assignment)
    wires, endpoints = assignment["physical_links"], set()
    require(isinstance(wires, dict), "Expected a map of physical links")
    for port, wire in wires.items():
        endpoint = wire["peer"], wire["port"]
        require(port in names and all(isinstance(s, str) and s for s in endpoint)
                and endpoint not in endpoints, f"Ambiguous or unknown physical link at {port}")
        require(type(wire["speed"]) is int and wire["speed"] > 0, f"Missing link speed at {port}")
        endpoints.add(endpoint)
    topo, common = doc["topology"], doc["configuration_properties"]["common"]
    dut = topo.get("DUT", {})
    require(set(topo) <= {"host_interfaces", "disabled_host_interfaces", "VMs", "DUT"}
            and set(dut) <= {"autoneg_interfaces", "vlan_configs", "loopback"}, "Unsupported topology overrides")
    require(topo["VMs"] and set(topo["VMs"]) == set(doc["configuration"]) == set(assignment["vm_management"]),
            "Topology and assigned neighbor set disagree")
    services = assignment["policy"]
    passive = services["passive_peers"]
    require(isinstance(passive, list) and all(isinstance(p["name"], str) and isinstance(p["ip_range"], list)
            for p in passive) and (bool(passive) == (role == "t0")), "Missing or incompatible passive BGP policy")
    for p in passive:
        require(p["ip_range"], "Missing passive BGP range")
        for prefix in p["ip_range"]:
            ipaddress.ip_network(prefix)
    require(type(services["data_plane_acl"]) is bool and isinstance(services["deployment_id"], str)
            and services["zebra_nexthop"] in ("enabled", "disabled"), "Incomplete device policy")
    dut_asn, dut_type = bgp_asn(common["dut_asn"]), common["dut_type"]
    require(dut_type == ("ToRRouter" if role == "t0" else "LeafRouter"), "Role disagrees with topology")
    # The stock device record exposes ManagementAddress, not ManagementAddressV6.
    device = {"lo_addr": None, "mgmt_addr": None if ipv6_only else str(mgmt.ip), "type": dut_type, "hwsku": sku}
    devices, neighbors, channels, ports, vlans = {host: device}, {}, {}, {}, {}
    bgp, channel_ips, phy_ips, vlan_ips, acl_members = [], [], [], [], []
    seen_addrs, used_vms, vm_addresses = set(), set(), set()

    def index_port(index):
        require(type(index) is int and 0 <= index < len(names), f"Invalid topology port index: {index}")
        return names[index]

    def add_neighbor(port, label, remote):
        require(port in wires, f"Missing intended cabling for {host}:{port}")
        require(port not in neighbors, f"Topology reuses DUT port {port}")
        neighbors[port] = {"name": label, "port": remote, "namespace": ""}

    for ordinal, label in enumerate(sorted(topo["VMs"]), 1):
        vm, conf = topo["VMs"][label], doc["configuration"][label]
        require(set(vm) == {"vm_offset", "vlans"}, f"Unsupported VM topology override for {label}")
        offset = vm["vm_offset"]
        require(type(offset) is int and offset >= 0 and offset not in used_vms, "Duplicate or invalid VM offset")
        used_vms.add(offset)
        require(label != host, "DUT cannot be its own neighbor")
        kind = neighbor_type(label, conf.get("properties", []), doc["configuration_properties"])
        require("init_cfg_profile" not in conf, f"Unsupported init_cfg_profile for {label}")
        interfaces = conf["interfaces"]
        require(isinstance(interfaces, dict) and all(isinstance(n, str) and isinstance(p, dict)
                for n, p in interfaces.items()), f"Invalid interface definitions for {label}")
        for params in interfaces.values():
            dut_index = params.get("dut_index", 0)
            require(type(dut_index) is int and dut_index == 0, f"Invalid single-DUT dut_index for {label}")
        addr = ipaddress.ip_address(assignment["vm_management"][label])
        require(addr not in vm_addresses and addr != mgmt.ip, "Duplicate management address")
        vm_addresses.add(addr)
        devices[label] = {"lo_addr": None, "type": kind, "mgmt_addr": str(addr), "hwsku": "Arista-VM"}
        remote = sorted(n for n in interfaces if n.startswith("Ethernet"))
        member_ports = [index_port(i) for i in vm["vlans"]]
        require(remote and len(remote) == len(member_ports), f"Neighbor endpoint count mismatch for {label}")
        # Neighbor links pair sorted endpoints; PortChannel and DataAcl lists keep the authored member order.
        for index, intf in zip(sorted(vm["vlans"]), remote):
            port = names[index]
            add_neighbor(port, label, intf)
            ports[port] = {"name": port, "alias": aliases[port]}
        routed, cfg = one(((n, a) for n, a in interfaces.items() if not n.startswith("Loopback")
                           and ("ipv4" in a or "ipv6" in a)), "routed neighbor interface")
        is_lag = routed.startswith("Port-Channel")
        if is_lag:
            require(all(str(interfaces[n].get("lacp")) == routed[len("Port-Channel"):] for n in remote),
                    "LAG members do not match routed interface")
            attach = f"PortChannel{100 + ordinal}"
            channels[attach] = {"name": attach, "members": member_ports, "namespace": ""}
        else:
            require(remote == [routed], "Unsupported multiple physical routed interfaces")
            attach = member_ports[0]
        acl_members.append((is_lag, member_ports))
        neighbor_bgp = conf["bgp"]
        require(isinstance(neighbor_bgp, dict) and isinstance(neighbor_bgp.get("peers"), dict),
                f"Expected BGP peer groups for {label}")
        require(not neighbor_bgp.get("peer_in_bgp_confed"), f"Unsupported BGP confederation for {label}")
        group, peers = one(neighbor_bgp["peers"].items(), f"BGP peer group for {label}")
        require(type(group) is type(common["dut_asn"]) and group == common["dut_asn"],
                f"Unexpected BGP peer group for {label}")
        peer_asn = bgp_asn(neighbor_bgp["asn"])
        require(isinstance(peers, list) and len(peers) == 2 and all(isinstance(p, str) for p in peers),
                "Profile requires one peer per address family")
        local_peers = [ipaddress.ip_interface(p).ip for p in peers]
        for family in (4, 6):
            neighbor = ipaddress.ip_interface(cfg[f"ipv{family}"])
            require(neighbor.version == family, f"Wrong address family for {label} {routed}")
            local = one((ip for ip in local_peers if ip.version == family and ip in neighbor.network), "local peer")
            require(local != neighbor.ip and not {local, neighbor.ip} & seen_addrs, "Duplicate or self BGP peer")
            seen_addrs.update((local, neighbor.ip))
            bgp.append({"name": label, "addr": str(neighbor.ip).upper(), "peer_addr": str(local).upper(),
                        "asn": peer_asn})
            (channel_ips if is_lag else phy_ips).append(
                interface(attach, f"{local}/{neighbor.network.prefixlen}", peer_addr=neighbor.ip))

    all_host = topo.get("host_interfaces", [])
    disabled = topo.get("disabled_host_interfaces", [])
    require(all(type(i) is int for i in disabled) and len(set(disabled)) == len(disabled)
            and len(set(all_host)) == len(all_host) and all_host == sorted(all_host) and set(disabled) <= set(all_host)
            and not {index_port(i) for i in all_host} & neighbors.keys(), "Overlapping or invalid host interfaces")
    for number, index in enumerate(i for i in all_host if i not in disabled):
        add_neighbor(index_port(index), f"Servers{number}", "eth0")
    if role == "t0":
        configs = dut["vlan_configs"]
        selected = configs[configs["default_vlan_config"]]
        require(selected, "Empty T0 VLAN definition")
        for name, cfg in selected.items():
            require(all(type(i) is int for i in cfg["intfs"]) and set(cfg["intfs"]) <= set(all_host) - set(disabled)
                    and not cfg.get("portchannels"),
                    "Unsupported or disabled VLAN member")
            members = [index_port(i) for i in cfg["intfs"]]
            require(members and len(set(members)) == len(members), "Empty or duplicate VLAN member")
            vlans[name] = {"name": name, "members": members, "vlanid": str(cfg["id"])}
            if "type" in cfg:
                vlans[name]["type"] = "Tagged" if cfg["type"].lower() == "tagged" else None
            for port in members:
                ports[port] = {"name": port, "alias": aliases[port]}
            vlan_ips.extend(interface(name, cfg[k]) for k in ("prefix", "secondary_subnet", "prefix_v6") if k in cfg)

    else:
        require(not all_host and "vlan_configs" not in dut, "Unexpected host/VLAN intent for t1-lag")
    loops = dut["loopback"] if "loopback" in dut else services["loopback"]
    loopbacks = []
    for family in (4, 6):
        addr = ipaddress.ip_interface(one(loops[f"ipv{family}"], "loopback for one DUT"))
        require(addr.version == family, "Loopback address family mismatch")
        loopbacks.append({"name": "Loopback0", "addr": str(addr.ip), "prefixlen": addr.network.prefixlen,
                          "mask": str(addr.netmask) if family == 4 else str(addr.network.prefixlen)})
    facts = {
        "inventory_hostname": host, "minigraph_hostname": host, "minigraph_hwsku": sku,
        "minigraph_bgp": sorted(bgp, key=lambda r: r["addr"]), "minigraph_bgp_asn": dut_asn,
        "minigraph_bgp_peers_with_range": passive,
        "minigraph_port_indices": {p: i for i, p in enumerate(names)},
        "minigraph_port_alias_to_name_map": {v: k for k, v in aliases.items()},
        "minigraph_port_name_to_alias_map": aliases, "minigraph_ports": ports,
        "minigraph_portchannels": channels, "minigraph_vlans": vlans,
        "minigraph_neighbors": neighbors, "minigraph_devices": devices,
        "minigraph_vlan_interfaces": sorted(vlan_ips, key=lambda r: r["attachto"]),
        "minigraph_portchannel_interfaces": sorted(channel_ips, key=lambda r: r["attachto"]),
        "minigraph_interfaces": sorted(phy_ips, key=lambda r: r["attachto"]),
        "minigraph_lo_interfaces": loopbacks, "deployment_id": services["deployment_id"],
        "minigraph_mgmt_interface": {
            "alias": "eth0", "addr": str(mgmt.ip), "prefixlen": str(mgmt.network.prefixlen),
            "mask": str(mgmt.network.prefixlen) if ipv6_only else str(mgmt.netmask),
            "gwaddr": str(mgmt.network.network_address + 1),
        },
        "minigraph_acls": {"DataAcl": [p for is_lag in (True, False) for lag, members in acl_members
                                       if lag == is_lag for p in members]} if services["data_plane_acl"] else {},
        "minigraph_device_metadata": {
            "hostname": host, "hwsku": sku, "device_type": dut_type, "deployment_id": services["deployment_id"],
            "bgp_asn": dut_asn, "zebra_nexthop": services["zebra_nexthop"],
        },
        "minigraph_mgmt": {}, "minigraph_console": {}, "minigraph_underlay_neighbors": None,
        "minigraph_underlay_devices": None, "ntp_servers": services["ntp_servers"],
        "syslog_servers": services["syslog_servers"], "forced_mgmt_routes": services["forced_mgmt_routes"],
        "dhcp_servers": services["dhcp_servers"] if vlans else [],
        "dhcpv6_servers": services["dhcpv6_servers"] if vlans else [],
    }
    # This profile admits only integer topology indices, not multi-DUT or remapped "dut.port@ptf" entries.
    assigned = set(all_host).union(*(vm["vlans"] for vm in topo["VMs"].values()))
    return {"schema_version": 1, "metadata": {"testbed": bed_name, "duts": [host],
                                              "ptf_map": {str(i): i for i in assigned}},
            "hosts": {host: {"default": {"ansible_facts": facts}}}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for key in ("assignment", "topology", "port-config", "output"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    try:
        bundle = build_bundle(json.loads(args.assignment.read_bytes()), yaml.safe_load(args.topology.read_bytes()),
                              args.port_config.read_text(encoding="utf-8"))
        payload = encoded(bundle)
        with args.output.open("xb") as target:
            target.write(payload)
    except (ValueError, KeyError, TypeError, OSError, yaml.YAMLError) as error:
        parser.exit(1, f"Topology generation rejected: {error}\n")


if __name__ == "__main__":
    main()
