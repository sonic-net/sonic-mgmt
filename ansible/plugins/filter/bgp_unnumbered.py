import ipaddress
import re

from ansible.errors import AnsibleFilterError


def render_unnumbered_eos(config, host):
    """Render a stock single-link EOS peer as a dual-stack interface peer."""
    peers, = host["bgp"]["peers"].values()
    asn, = host["bgp"]["peers"]
    addresses = {ipaddress.ip_address(peer) for peer in peers}
    if len(peers) != 2 or {address.version for address in addresses} != {4, 6}:
        raise AnsibleFilterError("Expected one pair of numbered DUT BGP addresses")
    port, = [name for name, iface in host["interfaces"].items()
             if re.fullmatch(r"Ethernet\d+", name) and "ipv4" in iface and "ipv6" in iface]
    lines = config.splitlines()
    ports = [index for index, line in enumerate(lines) if line.strip() == f"interface {port}"]
    if len(ports) != 1:
        raise AnsibleFilterError(f"{port}: expected exactly one link interface stanza")
    port_start = ports[0]
    port_end = next((i for i in range(port_start + 1, len(lines))
                     if lines[i].strip() == "!" or lines[i].lstrip().startswith("interface ")), len(lines))
    interface = lines[port_start + 1:port_end]
    for token in ("ip address ", "ipv6 address "):
        matching = [line for line in interface if line.lstrip().startswith(token)]
        if len(matching) != 1:
            raise AnsibleFilterError(f"{port}: expected exactly one {token.strip()} directive")
        interface.remove(matching[0])
    if not any(line.strip() == "ipv6 enable" for line in interface):
        interface.append(" ipv6 enable")
    interface = [line for line in interface if line.strip() not in {
        "ipv6 nd ra disabled", "ipv6 nd ra suppress", "no ipv6 nd ra disabled",
    }]
    interface.append(" no ipv6 nd ra disabled")
    lines[port_start + 1:port_end] = interface

    router = f"router bgp {host['bgp']['asn']}"
    if lines.count(router) != 1:
        raise AnsibleFilterError("Expected one default VRF BGP stanza")
    router_start = lines.index(router)
    global_commands = {4: [], 6: []}
    family_commands = {4: [], 6: []}
    remove = []
    af = None
    in_vrf = False
    for index in range(router_start + 1, len(lines)):
        raw = lines[index]
        if raw and not raw.startswith((" ", "!")):
            break
        line = raw.strip()
        if line.startswith("vrf "):
            in_vrf = True
            continue
        if in_vrf and line == "exit" and not raw.startswith("  "):
            in_vrf = False
            continue
        if line.startswith("address-family "):
            af = {"address-family ipv4": 4, "address-family ipv6": 6}.get(line, "unsupported")
        elif line == "exit" or not raw.startswith("  "):
            af = None
        match = re.fullmatch(r"neighbor (\S+) (.+)", line)
        if not match or match[1] not in peers:
            continue
        if in_vrf:
            raise AnsibleFilterError(f"{port}: selected neighbor is not in the default VRF")
        version = ipaddress.ip_address(match[1]).version
        if af is not None and af != version:
            raise AnsibleFilterError(f"{port}: neighbor directive is in an incompatible address family")
        commands = global_commands if af is None else family_commands
        commands[version].append(match[2])
        remove.append(index)

    for version, commands in global_commands.items():
        if [cmd for cmd in commands if cmd.startswith("remote-as ")] != [f"remote-as {asn}"]:
            raise AnsibleFilterError(f"{port}: missing or incorrect IPv{version} remote AS")
        commands.remove(f"remote-as {asn}")
    if global_commands[4] != global_commands[6]:
        raise AnsibleFilterError(f"{port}: numbered peers have different global settings")

    group = "SONIC_UNNUMBERED"
    if any(re.match(rf"\s*neighbor {group}\b", line) for line in lines):
        raise AnsibleFilterError(f"{port}: EOS peer group {group} already exists")
    stanza = [f" neighbor {group} peer group"]
    stanza.extend(f" neighbor {group} {command}" for command in global_commands[4])
    for version, commands in family_commands.items():
        if "activate" not in commands:
            commands.append("activate")
        if version == 4 and "next-hop address-family ipv6 originate" not in commands:
            commands.append("next-hop address-family ipv6 originate")
        stanza.append(f" address-family ipv{version}")
        stanza.extend(f"  neighbor {group} {command}" for command in commands)
        stanza.append(" exit")
    stanza.append(f" neighbor interface {port} peer-group {group} remote-as {asn}")
    for index in reversed(remove):
        del lines[index]
    lines[remove[0]:remove[0]] = stanza
    return "\n".join(lines) + "\n"


class FilterModule:
    def filters(self):
        return {"render_unnumbered_eos": render_unnumbered_eos}
