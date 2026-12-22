"""Calculate DUT port configuration and PTF indices from canonical breakout data."""

import copy
import itertools
import re
from collections import Counter, defaultdict


def natural_key(name):
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]


def expand_modes(platform, breakout_parser):
    """Leave names, aliases, lane ordering and speed variants to SONiC's parser."""
    cages = {}
    for cage, properties in sorted(platform["interfaces"].items(), key=lambda item: natural_key(item[0])):
        choices = []
        for mode in sorted(properties["breakout_modes"]):
            parsed = breakout_parser(cage, mode, properties)
            entries = parsed._breakout_mode_entry
            for speeds in itertools.product(*(sorted(entry.supported_speed) for entry in entries)):
                variant = breakout_parser(cage, mode, properties)
                for entry, speed in zip(variant._breakout_mode_entry, speeds):
                    entry.default_speed = speed
                choices.append({"mode": mode, "ports": variant.get_config()})
        if not choices:
            raise ValueError("No breakout configuration for " + cage)
        cages[cage] = choices
    if not cages:
        raise ValueError("platform.json contains no interface capabilities")
    return cages


def read_lookup(text):
    cables = defaultdict(set)
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) < 2 or not fields[0].isdigit() or int(fields[0]) <= 0:
            raise ValueError("Invalid pg_profile_lookup row {}".format(number))
        cables[int(fields[0])].add(fields[1])
    if not cables:
        raise ValueError("pg_profile_lookup contains no speed/cable entries")
    return {speed: sorted(lengths, key=natural_key) for speed, lengths in cables.items()}


def _lanes(row):
    return frozenset(row["lanes"].split(","))


def _data_cages(cages):
    widths = {cage: len(set().union(*(_lanes(row) for row in choices[0]["ports"].values())))
              for cage, choices in cages.items()}
    return {cage for cage, width in widths.items() if width > 1 or max(widths.values()) == 1}


def _matches_ports(choice, reference):
    return all(
        name in reference and all(str(row[key]) == str(reference[name].get(key)) for key in ("lanes", "speed"))
        for name, row in choice["ports"].items())


def _physical_port(name, row, connections, base_ports):
    reference = connections.get(name, {})
    lanes = reference.get("lanes", base_ports.get(name, {}).get("lanes"))
    return (bool(lanes) and name in connections
            and row["lanes"].split(",") == lanes.split(",")
            and str(reference["speed"]) == str(row["speed"]))


def _connected(name, row, connections, base_ports, base_indices, vlans):
    return (name in base_indices and base_indices[name] in vlans
            and _physical_port(name, row, connections, base_ports))


def _port_signature(ports):
    return tuple((name, row["lanes"], str(row["speed"]))
                 for name, row in sorted(ports.items(), key=lambda item: natural_key(item[0])))


def _cage_lanes(choices):
    return set().union(*(_lanes(row) for row in choices[0]["ports"].values()))


def _baseline_fanout_choice(name, cage, choices, connections, base_ports):
    port_names = set().union(*(set(choice["ports"]) for choice in choices))
    declared = {port: link for port, link in connections.items() if port in port_names}
    matches = [
        choice for choice in choices
        if declared and all(port in choice["ports"]
                            and str(choice["ports"][port]["speed"]) == str(link["speed"])
                            for port, link in declared.items())
    ]
    unique = {_port_signature(choice["ports"]): choice for choice in matches}
    if len(unique) > 1:
        defaults = [choice for choice in unique.values() if _matches_ports(choice, base_ports)]
        if len(defaults) == 1:
            return defaults[0]
    if len(unique) != 1:
        raise ValueError("Cannot resolve original fanout lane geometry for {}:{}".format(name, cage))
    return next(iter(unique.values()))


def _fanout_wiring(cage, choices, base_ports, connections, fanouts, dut_name):
    lanes = _cage_lanes(choices)
    original = _baseline_fanout_choice(dut_name, cage, choices, connections, base_ports)["ports"]
    if not original or set().union(*(_lanes(row) for row in original.values())) != lanes:
        raise ValueError("Incomplete original DUT lane reference for " + cage)
    links = {}
    for name in original:
        link = connections.get(name, {})
        if not link.get("peerdevice") or not link.get("peerport"):
            raise ValueError("Missing physical fanout connection for " + name)
        links[name] = link
    peer_names = {link["peerdevice"] for link in links.values()}
    if len(peer_names) != 1:
        raise ValueError("Generic cage {} must have a complete, exclusive peer cage".format(cage))
    peer_name = next(iter(peer_names))
    if peer_name not in fanouts:
        raise ValueError("Missing native fanout capabilities for " + peer_name)
    peer = fanouts[peer_name]
    peer_ports = {link["peerport"] for link in links.values()}
    peer_cages = [
        (name, candidates) for name, candidates in peer["cages"].items()
        if peer_ports <= set().union(*(set(choice["ports"]) for choice in candidates))
    ]
    if len(peer_cages) != 1:
        raise ValueError("Cannot resolve fanout cage for {}:{}".format(peer_name, sorted(peer_ports)))
    peer_cage, candidates = peer_cages[0]
    baseline = _baseline_fanout_choice(
        peer_name, peer_cage, candidates, peer["connections"], peer["base_ports"])
    connected = {name: link for name, link in peer["connections"].items() if name in baseline["ports"]}
    if (set(connected) != peer_ports
            or any(link.get("peerdevice") != dut_name or link.get("peerport") not in original
                   for link in connected.values())):
        raise ValueError("Fanout cage {}:{} contains shared or unrelated connections".format(peer_name, peer_cage))
    lane_map = {}
    for name, row in original.items():
        peer_port = links[name]["peerport"]
        peer_row = baseline["ports"][peer_port]
        dut_lanes, peer_lanes = row["lanes"].split(","), peer_row["lanes"].split(",")
        if len(dut_lanes) != len(peer_lanes):
            raise ValueError("Unproven physical lane mapping for {} -> {}:{}".format(name, peer_name, peer_port))
        for dut_lane, peer_lane in zip(dut_lanes, peer_lanes):
            if dut_lane in lane_map:
                raise ValueError("Overlapping original DUT lanes in " + cage)
            lane_map[dut_lane] = peer_lane
    if set(lane_map.values()) != _cage_lanes(candidates):
        raise ValueError("Incomplete physical fanout lane mapping for {}:{}".format(peer_name, peer_cage))
    return peer_name, peer_cage, candidates, baseline, lane_map, original


def _pair_fanout_choice(choice, wiring, connections, fanouts):
    peer_name, peer_cage, candidates, baseline, lane_map, original = wiring
    expected = {
        name: (tuple(lane_map[lane] for lane in row["lanes"].split(",")), str(row["speed"]))
        for name, row in choice["ports"].items()
    }
    for candidate in candidates:
        available = {(tuple(row["lanes"].split(",")), str(row["speed"])): name
                     for name, row in candidate["ports"].items()}
        if len(available) != len(expected) or set(available) != set(expected.values()):
            continue
        links = {}
        peer_rows = copy.deepcopy(candidate["ports"])
        for name, row in choice["ports"].items():
            source_names = [port for port, source in original.items() if _lanes(source) & _lanes(row)]
            source_links = [connections[port] for port in source_names]
            for key in ("autoneg", "fec_disable", "linktraining"):
                if len({str(link.get(key)) for link in source_links}) > 1:
                    return None
            link = copy.deepcopy(source_links[0])
            if choice.get("retained"):
                for field, key in (("autoneg", "autoneg"), ("link_training", "linktraining")):
                    if field in row:
                        link[key] = row[field]
                if row.get("fec") == "none":
                    link["fec_disable"] = True
            peer_port = available[expected[name]]
            link.update(peerdevice=peer_name, peerport=peer_port, speed=str(row["speed"]), lanes=row["lanes"])
            links[name] = link
            peer_rows[peer_port]["admin_status"] = row.get("admin_status", "up") if choice.get("retained") else "up"
            if link.get("autoneg"):
                peer_rows[peer_port]["autoneg"] = link["autoneg"]
            if link.get("linktraining"):
                peer_rows[peer_port]["link_training"] = link["linktraining"]
            current = fanouts[peer_name].get("current_ports", {}).get(peer_port, {})
            if choice.get("retained"):
                if "adv_speeds" in current:
                    peer_rows[peer_port]["adv_speeds"] = copy.deepcopy(current["adv_speeds"])
            elif peer_rows[peer_port].get("autoneg") == "on":
                peer_rows[peer_port]["adv_speeds"] = str(row["speed"])
            references = [
                value for value in fanouts[peer_name].get("current_ports", {}).values()
                if _lanes(value) & _lanes(peer_rows[peer_port])]
            for key in ("mtu", "tpid", "pfc_asym"):
                values = {str(value[key]) for value in references if key in value}
                if len(values) > 1:
                    return None
                if values:
                    peer_rows[peer_port][key] = next(iter(values))
            if str(link.get("fec_disable", "")).lower() == "true":
                peer_rows[peer_port]["fec"] = "none"
            elif choice.get("retained") and row.get("fec"):
                peer_rows[peer_port]["fec"] = row["fec"]
            elif ("fec" not in peer_rows[peer_port] and current.get("fec")
                  and all(str(current.get(key)) == str(peer_rows[peer_port][key]) for key in ("lanes", "speed"))):
                peer_rows[peer_port]["fec"] = current["fec"]
        return {
            "name": peer_name, "cage": peer_cage, "mode": candidate["mode"],
            "ports": peer_rows, "device_conn": links,
        }
    return None


def _fanout_baseline_ports(fanout, baseline, manage_adv_speeds=False):
    ports = copy.deepcopy(baseline["ports"])
    for name, row in ports.items():
        for reference in (fanout["base_ports"], fanout.get("current_ports", {})):
            defaults = reference.get(name, {})
            if all(str(defaults.get(key)) == str(row[key]) for key in ("lanes", "speed")):
                for key in ("mtu", "tpid", "fec", "autoneg", "adv_speeds", "link_training", "pfc_asym", "admin_status"):
                    if key in defaults:
                        row[key] = copy.deepcopy(defaults[key])
        link = fanout["connections"].get(name, {})
        if link.get("autoneg"):
            row["autoneg"] = link["autoneg"]
        if link.get("linktraining"):
            row["link_training"] = link["linktraining"]
        if link.get("fec_disable") in (True, "true", "True"):
            row["fec"] = "none"
        if manage_adv_speeds and row.get("autoneg") == "on":
            # Explicitly restore unrestricted AN when the original had no speed restriction.
            row.setdefault("adv_speeds", "all")
        policy = fanout.get("port_vlans", {}).get(name, {})
        row.setdefault("admin_status", "up" if policy.get("vlanids") else "down")
    return ports


def build_csv_fanout_layout(peer_name, hwsku, dut_name, cages, base_ports, connections, port_vlans):
    """Build expected native fanout layout directly from static CSV wiring."""
    dut_links = {port: link for port, link in connections.items() if link.get("peerdevice") == dut_name}
    if not dut_links:
        raise ValueError("No physical fanout connections found for " + dut_name)
    data_cages = _data_cages(cages)
    cage_modes, out_ports, out_vlans, port_peers = {}, {}, {}, {}
    covered = set()
    for cage, candidates in cages.items():
        cage_ports = set().union(*(set(choice["ports"]) for choice in candidates))
        if not (cage_ports & set(dut_links)):
            continue
        baseline = _baseline_fanout_choice(peer_name, cage, candidates, dut_links, base_ports)
        if any(link.get("peerdevice") != dut_name for name, link in connections.items() if name in cage_ports):
            raise ValueError("Fanout cage {}:{} contains shared or unrelated connections".format(peer_name, cage))
        cage_modes[cage] = baseline["mode"]
        out_ports.update(_fanout_baseline_ports(
            {"base_ports": base_ports, "connections": dut_links, "port_vlans": port_vlans},
            baseline, cage in data_cages))
        for port in baseline["ports"]:
            out_vlans[port] = copy.deepcopy(port_vlans.get(port, {}))
            if port in dut_links and dut_links[port].get("peerport"):
                port_peers[port] = dut_links[port]["peerport"]
        covered.update(cage_ports & set(dut_links))
    if covered != set(dut_links):
        raise ValueError("Cannot resolve fanout cage for {}:{}".format(
            peer_name, sorted(set(dut_links) - covered)))
    return {
        "hwsku": hwsku, "dut_name": dut_name, "cages": cage_modes,
        "ports": out_ports, "port_vlans": out_vlans, "port_peers": port_peers, "restore": True,
    }


def remap_cable_lengths(current, expected, cables):
    """Keep lane-local cable annotations; merged lanes use their longest existing cable."""
    result = {}
    for group, lengths in cables.items():
        mapped = {}
        for name, row in expected.items():
            parents = {port for port, current_row in current.items() if _lanes(row) & _lanes(current_row)}
            values = [lengths[port] for port in parents if port in lengths]
            if not values:
                continue
            if any(
                    not isinstance(value, str) or not value.endswith("m") or not value[:-1].isdigit()
                    for value in values):
                raise ValueError("Incomplete or invalid native fanout cable annotations in " + group)
            mapped[name] = max(values, key=lambda value: (int(value[:-1]), value))
        if mapped:
            result[group] = mapped
    return result


def select_modes(cages, cables, connections, base_ports, vlans, min_subports=0, max_nodes=100000,
                 current_ports=None, fanouts=None, dut_name=None):
    """Cover configured data-port modes independently of compatible PTF links.

    Single-lane auxiliary cages retain their current mode. On an entirely
    single-lane platform they are the data cages and participate in coverage.
    """
    if min_subports < 0:
        raise ValueError("min_subports must not be negative")
    if fanouts is not None and not dut_name:
        raise ValueError("DUT name is required for physical fanout ownership")
    base_indices = {name: index for index, name in enumerate(sorted(base_ports, key=natural_key))}
    data_cages = _data_cages(cages)
    retained_ports = base_ports if current_ports is None else current_ports
    required = Counter()
    options = {}
    for cage, choices in cages.items():
        wiring = (_fanout_wiring(cage, choices, base_ports, connections, fanouts, dut_name)
                  if fanouts is not None else None)
        if cage not in data_cages:
            choices = [choice for choice in choices if _matches_ports(choice, retained_ports)]
            if not choices:
                raise ValueError("Cannot preserve the running port configuration for auxiliary cage " + cage)
            choices = [dict(choice, retained=True, ports={
                name: copy.deepcopy(retained_ports[name]) for name in choice["ports"]}) for choice in choices]
        options[cage] = []
        for choice in choices:
            counts = Counter(int(row["speed"]) for row in choice["ports"].values())
            if cage in data_cages:
                for speed, count in counts.items():
                    if speed not in cables:
                        raise ValueError("No buffer lookup for advertised speed {}".format(speed))
                    demand = (choice["mode"], speed)
                    required[demand] = max(required[demand], count, len(cables[speed]), min_subports)
            if wiring:
                paired = _pair_fanout_choice(choice, wiring, connections, fanouts)
                if paired is None:
                    continue
                choice = dict(choice, fanout=paired)
            contribution = Counter((choice["mode"], int(row["speed"])) for row in choice["ports"].values())
            options[cage].append((choice, contribution))
        if not options[cage]:
            raise ValueError("No compatible fanout breakout for DUT cage " + cage)

    def preference(choice):
        connected = sum(_connected(name, row, connections, base_ports, base_indices, vlans)
                        for name, row in choice["ports"].items())
        return (-connected, not _matches_ports(choice, base_ports), len(choice["ports"]))

    nodes = 0

    def search(selected, covered):
        nonlocal nodes
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("Port layout search budget exceeded; no configuration was generated")
        unmet = [demand for demand, count in required.items() if covered[demand] < count]
        if not unmet:
            return selected
        remaining = {cage: choices for cage, choices in options.items()
                     if cage not in selected and cage in data_cages}
        candidates = {}
        for demand in unmet:
            upper = covered[demand] + sum(
                max(counts[demand] for _, counts in choices) for choices in remaining.values())
            if upper < required[demand]:
                return None
            candidates[demand] = [
                (cage, choice, counts) for cage, choices in remaining.items()
                for choice, counts in choices if counts[demand]]
        demand = min(unmet, key=lambda item: (len(candidates[item]), item))
        for cage, choice, counts in sorted(
                candidates[demand], key=lambda item: (preference(item[1]), natural_key(item[0]))):
            result = search(dict(selected, **{cage: choice}), covered + counts)
            if result is not None:
                return result
        return None

    selected = search({}, Counter())
    if selected is None:
        raise ValueError("DUT mode/speed counts cannot fit the available data cages")

    for cage, choices in options.items():
        if cage in selected:
            continue

        selected[cage] = min(choices, key=lambda option: preference(option[0]))[0]
        if cage not in data_cages:
            selected[cage] = dict(
                selected[cage], ports={name: copy.deepcopy(retained_ports[name]) for name in selected[cage]["ports"]})
    return selected


def generate_port_config(cages, lookup, base_ports, connections, vlan_map, min_subports=0, current_ports=None,
                         fanouts=None, dut_name=None, vlan_config=None):
    """Return ordinary PORT/CABLE_LENGTH/BREAKOUT_CFG data and PTF VLAN indices."""
    if lookup is None:
        # Full-lossy ports need no headroom, but the native templates still expect a cable length.
        cables = {int(port["speed"]): ["0m"] for choices in cages.values()
                  for choice in choices for port in choice["ports"].values()}
    else:
        cables = read_lookup(lookup)
    vlans = {int(index): vlan for index, vlan in vlan_map.items()}
    base_indices = {name: index for index, name in enumerate(sorted(base_ports, key=natural_key))}
    selected = select_modes(cages, cables, connections, base_ports, vlans, min_subports,
                            current_ports=current_ports, fanouts=fanouts, dut_name=dut_name)
    effective_connections = {
        name: link for choice in selected.values()
        for name, link in choice.get("fanout", {}).get("device_conn", {}).items()
    } if fanouts is not None else connections
    data_cages = _data_cages(cages)
    service_ports = {name for cage, choice in selected.items() if cage not in data_cages for name in choice["ports"]}
    ports = {}
    port_modes = {}
    for choice in selected.values():
        for name, row in choice["ports"].items():
            if name in ports:
                raise ValueError("Breakout configurations share port " + name)
            ports[name] = copy.deepcopy(row)
            port_modes[name] = choice["mode"]

    # Breakout subports inherit platform-default fec/autoneg from BreakoutCfg,
    # overridden only by explicit CSV link attributes.
    port_vlans = {}
    by_mode_speed = defaultdict(list)
    port_names = sorted(ports, key=natural_key)
    for index, name in enumerate(port_names):
        row = ports[name]
        connected = _connected(name, row, effective_connections, base_ports, base_indices, vlans)
        if fanouts is not None:
            link = effective_connections[name]
            if link.get("autoneg") and name not in service_ports:
                row["autoneg"] = link["autoneg"]
            if link.get("linktraining") and name not in service_ports:
                row["link_training"] = link["linktraining"]
        if name not in service_ports:
            row["admin_status"] = "up"
            if str(effective_connections.get(name, {}).get("fec_disable", "")).lower() == "true":
                row["fec"] = "none"
            if row.get("autoneg") == "on":
                row["adv_speeds"] = str(row["speed"])
        if connected and name not in service_ports:
            port_vlans[index] = vlans[base_indices[name]]
        by_mode_speed[(port_modes[name], int(row["speed"]))].append((not connected, name))
    lengths = {}
    for (_, speed), names in by_mode_speed.items():
        if speed not in cables:
            raise ValueError("No buffer lookup for selected speed {}".format(speed))
        for index, (_, name) in enumerate(sorted(names, key=lambda item: (item[0], natural_key(item[1])))):
            lengths[name] = cables[speed][index % len(cables[speed])]

    mapped_data = [index for index in port_vlans if port_names[index] not in service_ports]
    routed_indices = mapped_data[-min(2, len(mapped_data) - 1):] if len(mapped_data) > 1 else []
    interfaces = {}
    routed_ifnames = []
    nexthops_v4 = []
    nexthops_v6 = []
    for index, port_index in enumerate(routed_indices):
        name = port_names[port_index]
        interfaces[name] = {}
        interfaces[name + "|198.18.0.{}/31".format(index * 2)] = {}
        interfaces[name + "|fc00:0:1::{:x}/126".format(index * 4 + 1)] = {}
        routed_ifnames.append(name)
        nexthops_v4.append("198.18.0.{}".format(index * 2 + 1))
        nexthops_v6.append("fc00:0:1::{:x}".format(index * 4 + 2))
    static_routes = {}
    if routed_ifnames:
        ifname_list = ",".join(routed_ifnames)
        static_routes = {
            "0.0.0.0/0": {"nexthop": ",".join(nexthops_v4), "ifname": ifname_list},
            "::/0": {"nexthop": ",".join(nexthops_v6), "ifname": ifname_list},
        }

    result = {
        "config": {
            "PORT": ports,
            "CABLE_LENGTH": {"AZURE": lengths},
            "BREAKOUT_CFG": {cage: {"brkout_mode": choice["mode"]} for cage, choice in selected.items()},
            "INTERFACE": interfaces,
            "STATIC_ROUTE": static_routes,
        },
        "min_subports": min_subports,
        "port_vlan_map": port_vlans,
        "service_ports": sorted(service_ports, key=natural_key),
        "routed_port_indices": routed_indices,
    }
    if vlan_config is not None:
        if len(vlan_config) != 1:
            raise ValueError("Generic requires one downlink VLAN")
        vlan, properties = next(iter(vlan_config.items()))
        result["config"]["VLAN"] = {vlan: {"vlanid": str(properties["id"])}}
        for field in ("dhcp_servers", "dhcpv6_servers"):
            if properties.get(field):
                result["config"]["VLAN"][vlan][field] = copy.deepcopy(properties[field])
        result["config"]["VLAN_INTERFACE"] = {vlan: {}}
        for field in ("prefix", "prefix_v6"):
            if field in properties:
                result["config"]["VLAN_INTERFACE"][vlan + "|" + properties[field]] = {}
        result["config"]["VLAN_MEMBER"] = {
            vlan + "|" + port_names[index]: {"tagging_mode": "untagged"}
            for index in mapped_data if index not in routed_indices
        }
    if fanouts is not None:
        peers = {}
        for choice in selected.values():
            pair = choice["fanout"]
            fanout = fanouts[pair["name"]]
            allowed_vlans = sorted({
                key.split("|")[0] for key in fanout_vlan_members({"port_vlans": fanout.get("port_vlans", {})})
            })
            peer = peers.setdefault(pair["name"], {
                "hwsku": fanout["hwsku"], "dut_name": dut_name,
                "cages": {}, "ports": {}, "port_vlans": {}, "port_peers": {},
                "allowed_vlans": allowed_vlans,
            })
            if pair["cage"] in peer["cages"]:
                raise ValueError("Multiple DUT cages share fanout cage " + pair["cage"])
            peer["cages"][pair["cage"]] = pair["mode"]
            peer["ports"].update(pair["ports"])
            for name, link in pair["device_conn"].items():
                peer["port_peers"][link["peerport"]] = name
                if name in service_ports:
                    if link["peerport"] in fanout.get("port_vlans", {}):
                        peer["port_vlans"][link["peerport"]] = copy.deepcopy(fanout["port_vlans"][link["peerport"]])
                    continue
                index = port_names.index(name)
                peer["port_vlans"][link["peerport"]] = {
                    "mode": "Access", "vlanids": str(port_vlans[index]) if index in port_vlans else "",
                }
        for name, peer in peers.items():
            if "cable_lengths" in fanouts[name]:
                current = fanouts[name].get("current_ports", fanouts[name]["base_ports"])
                peer["cable_lengths"] = remap_cable_lengths(current, peer["ports"], fanouts[name]["cable_lengths"])
        result.update(dut_name=dut_name, device_conn=effective_connections, fanout_config=peers)
    return result


def port_field_value(key, value):
    if key == "adv_speeds" and value is not None:
        values = value if isinstance(value, list) else str(value).split(",")
        return tuple(sorted(str(item).lower() for item in values))
    return str(value)


def fanout_vlan_members(layout):
    members = {}
    for port, policy in layout.get("port_vlans", {}).items():
        mode = policy.get("mode", "Access").lower()
        if mode not in ("access", "trunk"):
            raise ValueError("Unsupported fanout VLAN mode for " + port)
        ids = policy.get("vlanlist")
        if ids is None:
            ids = []
            for part in str(policy.get("vlanids", "")).split(","):
                if not part:
                    continue
                bounds = [int(value) for value in part.split("-")]
                if len(bounds) not in (1, 2) or bounds[0] > bounds[-1]:
                    raise ValueError("Invalid fanout VLAN range")
                ids.extend(range(bounds[0], bounds[-1] + 1))
        if any(not 1 <= int(vid) <= 4094 for vid in ids) or mode == "access" and len(ids) > 1:
            raise ValueError("Invalid fanout transport VLAN for " + port)
        for vid in ids:
            members["Vlan{}|{}".format(vid, port)] = {
                "tagging_mode": "untagged" if mode == "access" else "tagged"}
    return members


def generate_fanout_config(config, layout, cages):
    """Override owned cage rows in a complete native configuration for config reload."""
    if config.get("DEVICE_METADATA", {}).get("localhost", {}).get("hwsku") != layout.get("hwsku"):
        raise ValueError("Fanout configuration does not match the actual HWSKU")
    expected = layout.get("ports", {})
    if not expected or not layout.get("cages") or not config.get("PORT"):
        raise ValueError("Native fanout port layout is empty")
    owned, covered = set(), set()
    for cage, mode in layout["cages"].items():
        if cage not in cages:
            raise ValueError("Unknown native fanout cage " + cage)
        lanes = _cage_lanes(cages[cage])
        selected = {name: row for name, row in expected.items() if _lanes(row) <= lanes}
        candidates = [choice for choice in cages[cage] if choice["mode"] == mode
                      and _port_signature(choice["ports"]) == _port_signature(selected)]
        if not candidates:
            raise ValueError("Noncanonical native fanout layout for " + cage)
        covered.update(selected)
        owned.update(name for choice in cages[cage] for name in choice["ports"])
    if covered != set(expected) or set(layout.get("port_vlans", {})) - covered:
        raise ValueError("Fanout layout contains ports outside its native cages")
    lanes = set().union(*(_lanes(row) for row in expected.values()))
    if any(_lanes(row) & lanes and (not _lanes(row) <= lanes or name not in owned)
           for name, row in config["PORT"].items()):
        raise ValueError("Fanout layout overlaps an unrelated current port")
    bindings = (
        "PORT_QOS_MAP", "BUFFER_PG", "BUFFER_QUEUE", "BUFFER_PORT_INGRESS_PROFILE_LIST",
        "BUFFER_PORT_EGRESS_PROFILE_LIST", "QUEUE", "PFC_WD",
    )
    managed = set(bindings) | {"PORT", "BREAKOUT_CFG", "VLAN_MEMBER", "DEVICE_NEIGHBOR", "CABLE_LENGTH"}
    for table, rows in config.items():
        if table in managed or not isinstance(rows, dict):
            continue
        if any(set(key.replace("|", ",").split(",")) & owned for key in rows):
            raise ValueError("Unsupported native fanout port dependency in " + table)
        for row in rows.values():
            if isinstance(row, dict) and any(
                    set(row[f] if isinstance(row[f], list) else str(row[f]).split(",")) & owned
                    for f in ("port", "ports", "members", "ifname", "interface", "src_port", "dst_port")
                    if f in row):
                raise ValueError("Unsupported native fanout port dependency in " + table)
    desired_members = fanout_vlan_members(layout)
    allowed_vlans = (
        set(layout["allowed_vlans"]) if "allowed_vlans" in layout
        else {key.split("|")[0] for key in desired_members}
    )
    if ({key.split("|")[0] for key in desired_members} - allowed_vlans
            or any(key.split("|")[0] not in config.get("VLAN", {}) for key in desired_members)):
        raise ValueError("Generated fanout VLANs are absent from the original wiring")
    for name, row in config.get("DEVICE_NEIGHBOR", {}).items():
        if name in owned and (not isinstance(row, dict) or row.get("name") != layout.get("dut_name")):
            raise ValueError("Fanout neighbor for owned port belongs to another device: " + name)
    if "device_neighbors" in layout:
        desired_neighbors = layout["device_neighbors"]
        if (set(desired_neighbors) - owned
                or any(row.get("name") != layout.get("dut_name") or not row.get("port")
                       for row in desired_neighbors.values())):
            raise ValueError("Fanout neighbor belongs to an unrelated DUT")
    else:
        owned_neighbors = [row for name, row in config.get("DEVICE_NEIGHBOR", {}).items() if name in owned]
        if owned_neighbors and layout.get("port_peers"):
            samples = [{key: value for key, value in row.items() if key not in ("name", "port")}
                       for row in owned_neighbors]
            if any(sample != samples[0] for sample in samples[1:]):
                raise ValueError("Cannot safely expand nonuniform native fanout neighbor metadata")
            desired_neighbors = {
                peer_port: dict(samples[0], name=layout["dut_name"], port=dut_port)
                for peer_port, dut_port in layout["port_peers"].items()
            }
        else:
            desired_neighbors = {}

    generated = copy.deepcopy(config)
    for cage, mode in layout["cages"].items():
        cage_lanes = _cage_lanes(cages[cage])
        current = {name: row for name, row in config["PORT"].items() if _lanes(row) <= cage_lanes}
        selected = {name: row for name, row in expected.items() if _lanes(row) <= cage_lanes}
        if not current or set().union(*(_lanes(row) for row in current.values())) != cage_lanes:
            raise ValueError("Incomplete current native fanout cage " + cage)
        if _port_signature(current) != _port_signature(selected):
            for table in bindings:
                if table not in config:
                    continue
                samples = [
                    {key.partition("|")[2]: value for key, value in config[table].items()
                     if name in key.split("|", 1)[0].split(",")}
                    for name in current
                ]
                samples = [sample for sample in samples if sample] or [{}]
                if any(sample != samples[0] for sample in samples[1:]):
                    raise ValueError("Cannot expand nonuniform native fanout policy in " + table)
                if table == "PORT_QOS_MAP" and str(samples[0].get("", {}).get("pfc_enable", "")) != "":
                    raise ValueError("Generic breakout requires native lossy fanout policy")
                if table in ("BUFFER_PG", "BUFFER_QUEUE"):
                    for row in samples[0].values():
                        profile = str(row["profile"]).strip("[]").split("|")[-1]
                        if profile not in config.get("BUFFER_PROFILE", {}) or int(
                                config["BUFFER_PROFILE"][profile].get("xoff", "0")):
                            raise ValueError("Generic breakout requires native lossy buffer bindings")
                rows = {}
                for key, row in generated[table].items():
                    names, separator, suffix = key.partition("|")
                    retained = [name for name in names.split(",") if name not in current]
                    if retained:
                        rows[",".join(retained) + separator + suffix] = row
                rows.update({name + ("|" + suffix if suffix else ""): copy.deepcopy(row)
                             for name in selected for suffix, row in samples[0].items()})
                generated[table] = rows
        canonical = [choice for choice in cages[cage] if choice["mode"] == mode
                     and _port_signature(choice["ports"]) == _port_signature(selected)][0]["ports"]
        for name in current:
            del generated["PORT"][name]
        for name, row in selected.items():
            previous = current.get(name, {})
            same_port = _matches_ports({"ports": {name: row}}, current)
            target = copy.deepcopy(canonical[name])
            if same_port:
                for key, value in previous.items():
                    if key not in ("alias", "index", "subport"):
                        target[key] = copy.deepcopy(value)
            if layout.get("restore") and row.get("autoneg") != "on" and "adv_speeds" not in row:
                target.pop("adv_speeds", None)
            references = [value for value in current.values() if _lanes(value) & _lanes(row)]
            for key in ("mtu", "tpid", "pfc_asym"):
                if key in row:
                    continue
                values = {str(value[key]) for value in references if key in value}
                if len(values) > 1:
                    raise ValueError("Nonuniform native fanout {} in {}".format(key, cage))
                if values:
                    target[key] = copy.deepcopy(next(value[key] for value in references if key in value))
            if not same_port and "fec" not in target and "fec" not in row:
                lane_speed = int(row["speed"]) // len(_lanes(row))
                speed_peers = [p.get("fec") for n, p in config["PORT"].items()
                               if n not in owned and str(p.get("speed")) == str(row["speed"])
                               and p.get("lanes") and int(p["speed"]) // len(_lanes(p)) == lane_speed
                               and p.get("fec") != "none"]
                if lane_speed >= 50000 and speed_peers and len(set(speed_peers)) == 1:
                    if speed_peers[0] is not None:
                        target["fec"] = copy.deepcopy(speed_peers[0])
            for field, value in row.items():
                if field in ("alias", "index", "subport"):
                    continue
                target[field] = copy.deepcopy(
                    previous[field] if field in previous
                    and port_field_value(field, previous[field]) == port_field_value(field, value) else value)
            generated["PORT"][name] = target
        if _port_signature(current) != _port_signature(selected) or cage in config.get("BREAKOUT_CFG", {}):
            generated.setdefault("BREAKOUT_CFG", {}).setdefault(cage, {})["brkout_mode"] = mode
    for table, replacement in (("VLAN_MEMBER", desired_members), ("DEVICE_NEIGHBOR", desired_neighbors)):
        rows = {key: value for key, value in config.get(table, {}).items()
                if (key.split("|")[-1] if table == "VLAN_MEMBER" else key) not in owned}
        rows.update(copy.deepcopy(replacement))
        if rows:
            generated[table] = rows
        else:
            generated.pop(table, None)
    cables = layout.get("cable_lengths")
    if cables is None:
        cables = remap_cable_lengths(config["PORT"], expected, config.get("CABLE_LENGTH", {}))
    if "CABLE_LENGTH" in config or cables:
        generated["CABLE_LENGTH"] = {
            group: {name: length for name, length in rows.items() if name not in owned}
            for group, rows in config.get("CABLE_LENGTH", {}).items()}
        for group, rows in cables.items():
            if set(rows) - set(expected) or any(
                    not isinstance(value, str) or not value.endswith("m") or not value[:-1].isdigit()
                    for value in rows.values()):
                raise ValueError("Fanout cable annotations contain unrelated ports")
            generated["CABLE_LENGTH"].setdefault(group, {}).update(rows)
    return generated


def fanout_running_matches(running, desired, layout, cages):
    """Return True when the fanout's running CONFIG_DB already matches the owned cage layout."""
    if not isinstance(running, dict) or not isinstance(running.get("PORT"), dict):
        return False
    if ({k: v for k, v in running.get("BREAKOUT_CFG", {}).items() if k in layout["cages"]}
            != {k: v for k, v in desired.get("BREAKOUT_CFG", {}).items() if k in layout["cages"]}):
        return False
    owned = {name for cage in layout["cages"] for choice in cages[cage] for name in choice["ports"]}
    running_ports = {name: row for name, row in running["PORT"].items() if name in owned}
    if set(running_ports) != set(layout["ports"]):
        return False
    for name, row in layout["ports"].items():
        current = running_ports[name]
        expected_port = desired["PORT"][name]
        if layout.get("restore") and "adv_speeds" not in expected_port and "adv_speeds" in current:
            return False
        if any(field not in current or port_field_value(field, current[field]) != port_field_value(field, value)
               for field, value in row.items() if field not in ("alias", "index", "subport")):
            return False
        if any(field not in current
               or port_field_value(field, current[field]) != port_field_value(field, expected_port[field])
               for field in ("alias", "index", "subport", "mtu", "tpid", "pfc_asym", "fec", "adv_speeds")
               if field in expected_port):
            return False
    for table in ("VLAN_MEMBER", "DEVICE_NEIGHBOR"):
        port_key = (lambda k: k.split("|")[-1]) if table == "VLAN_MEMBER" else (lambda k: k)
        if ({k: v for k, v in running.get(table, {}).items() if port_key(k) in owned}
                != {k: v for k, v in desired.get(table, {}).items() if port_key(k) in owned}):
            return False
    for group, rows in desired.get("CABLE_LENGTH", {}).items():
        if ({k: v for k, v in running.get("CABLE_LENGTH", {}).get(group, {}).items() if k in owned}
                != {k: v for k, v in rows.items() if k in owned}):
            return False
    bindings = (
        "PORT_QOS_MAP", "BUFFER_PG", "BUFFER_QUEUE", "BUFFER_PORT_INGRESS_PROFILE_LIST",
        "BUFFER_PORT_EGRESS_PROFILE_LIST", "QUEUE", "PFC_WD",
    )
    for table in bindings:
        cur_rows = {(p, k.partition("|")[2]): v for k, v in running.get(table, {}).items()
                    for p in k.split("|", 1)[0].split(",") if p in owned}
        exp_rows = {(p, k.partition("|")[2]): v for k, v in desired.get(table, {}).items()
                    for p in k.split("|", 1)[0].split(",") if p in owned}
        if cur_rows != exp_rows:
            return False
    return True
