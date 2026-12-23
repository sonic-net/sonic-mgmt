import ipaddress
import re


def unnumbered_tables(config, names, port_table=None):
    """Render complete override tables, including the PORT references used by YANG."""
    port_table = config["PORT"] if port_table is None else port_table
    peers = dict(config["BGP_NEIGHBOR"])
    interfaces = dict(config["INTERFACE"])
    missing = {key.split("|", 1)[0] for key in interfaces} - port_table.keys()
    if missing:
        raise ValueError("INTERFACE references missing PORT entries: " + ", ".join(sorted(missing)))
    for name in names:
        rows = [(key, row) for key, row in peers.items() if row.get("name") == name]
        if len(rows) != 2 or {ipaddress.ip_address(key).version for key, _ in rows} != {4, 6}:
            raise ValueError(f"{name}: expected exactly one numbered BGP peer per address family")
        attrs = [{k: v for k, v in row.items() if k != "local_addr"} for _, row in rows]
        if attrs[0] != attrs[1]:
            raise ValueError(f"{name}: incompatible IPv4 and IPv6 neighbor settings")
        addresses = {ipaddress.ip_address(row.get("local_addr")) for _, row in rows}
        prefixes = {}
        for key in interfaces:
            if "|" in key:
                port, prefix = key.split("|", 1)
                prefixes.setdefault(port, []).append((key, ipaddress.ip_interface(prefix).ip))
        ports = [port for port, entries in prefixes.items()
                 if len(entries) == 2 and {addr for _, addr in entries} == addresses]
        if len(ports) != 1 or not re.fullmatch(r"Ethernet\d+", ports[0]) or ports[0] not in port_table:
            raise ValueError(f"{name}: expected one routed Ethernet port with exactly the two BGP addresses")
        port = ports[0]
        if port in peers or interfaces.get(port, {}).get("vrf_name"):
            raise ValueError(f"{name}: {port} already has an interface peer or belongs to a VRF")
        for key, _ in rows:
            del peers[key]
        for key, _ in prefixes[port]:
            del interfaces[key]
        interfaces[port] = dict(interfaces.get(port, {}), ipv6_use_link_local_only="enable")
        peers[port] = attrs[0]
    return {"PORT": port_table, "BGP_NEIGHBOR": peers, "INTERFACE": interfaces}
