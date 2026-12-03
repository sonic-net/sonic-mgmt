"""Count IPv4 VXLAN routes with the expected forwarding rewrite."""

import json
import re
import subprocess
import sys
from collections import defaultdict


TABLE = re.compile(r"^\S.*,\s*fib_index:\s*(\d+),")
PREFIX = re.compile(r"^\d+\.\d+\.\d+\.\d+/\d+$")
BUCKET = re.compile(r"^\s+\[0\] \[@\d+\]: (.*)$")
REWRITE = re.compile(
    r"^\S+(?: \[features\])? via (\S+) vxlan_tunnel(\d+): .*?flags:\[[^\]]*\]\s+"
    r"([0-9a-f]{12})[0-9a-f]{12}0800(?:\s|$)",
    re.IGNORECASE,
)
TUNNEL = re.compile(r"^\[\d+\] instance (\d+) src (\S+) dst (\S+) .*?\bvni (\d+)(?:\s|$)")


def vppctl(*args):
    result = subprocess.run(
        ["docker", "exec", "syncd", "vppctl", *args],
        text=True, capture_output=True, check=True, timeout=20,
    )
    return result.stdout


def check_routes(manifest, fib_output, tunnel_output):
    routes = manifest["routes"]
    vnet_prefixes = manifest["vnet_prefixes"]
    prefixes = {key.split("|", 1)[1] for key in routes}
    tables = defaultdict(set)
    paths = {}
    table, prefix = None, None
    for line in fib_output.splitlines():
        header = TABLE.match(line)
        if header:
            table, prefix = header[1], None
        elif PREFIX.fullmatch(line):
            prefix = line
            if prefix in vnet_prefixes:
                tables[vnet_prefixes[prefix]].add(table)
            if prefix in prefixes:
                paths[table, prefix] = ""
        elif (table, prefix) in paths and not paths[table, prefix]:
            bucket = BUCKET.match(line)
            if bucket:
                paths[table, prefix] = bucket[1]

    tunnels = {}
    for line in tunnel_output.splitlines():
        tunnel = TUNNEL.match(line)
        if tunnel:
            tunnels[tunnel[1]] = (tunnel[2], tunnel[3], int(tunnel[4]))

    matched = 0
    for key, route in routes.items():
        vnet, prefix = key.split("|", 1)
        route_tables = tables[vnet]
        if len(route_tables) != 1:
            continue
        rewrite = REWRITE.match(paths.get((next(iter(route_tables)), prefix), ""))
        if not rewrite or rewrite[1] != route["endpoint"]:
            continue
        expected_tunnel = (manifest["dut_vtep"], route["endpoint"], int(route["vni"]))
        inner_mac = bytes.fromhex(rewrite[3]).hex(":")
        if tunnels.get(rewrite[2]) == expected_tunnel and inner_mac == route["mac_address"].lower():
            matched += 1
    return matched


if __name__ == "__main__":
    with open(sys.argv[1]) as manifest:
        expected_routes = json.load(manifest)
    print(check_routes(expected_routes, vppctl("show", "ip", "fib"), vppctl("show", "vxlan", "tunnel")))
