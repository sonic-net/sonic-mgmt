"""DUT-side probe; only Python's standard library and iproute2 are needed."""

import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys


def ip_json(*args):
    return json.loads(subprocess.check_output(["ip", "-j"] + list(args)))


def nameservers():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            parts = line.split("#", 1)[0].split(";", 1)[0].split()
            if len(parts) == 2 and parts[0] == "nameserver":
                addr = ipaddress.ip_address(parts[1].split("%")[0])
                if (addr.version == 6 and not addr.is_loopback and
                        not addr.is_multicast and not addr.is_unspecified and
                        not addr.ipv4_mapped):
                    yield parts[1]


def exchange(server, iface, sources, wire):
    address, _, zone = server.partition("%")
    link_local = ipaddress.IPv6Address(address).is_link_local
    index = socket.if_nametoindex(iface)
    if zone and zone not in (iface, str(index)):
        raise ValueError("nameserver scope is not the management interface")
    path, = ip_json("-6", "route", "get", address,
                    *(["oif", iface] if link_local else []))
    src = path.get("prefsrc") or path.get("src")
    if path.get("dev") != iface or src not in sources:
        raise ValueError("resolver route/source is not on " + iface)
    peer = (address, 53, 0, index if link_local else 0)
    local = (src, 0, 0, index if ipaddress.IPv6Address(src).is_link_local else 0)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.bind(local)
        sock.connect(peer)
        sock.send(wire)
        reply = sock.recv(4096)
    if len(reply) >= 12 and reply[:2] == wire[:2] and reply[2] & 2:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            sock.bind(local)
            sock.connect(peer)
            sock.sendall(struct.pack("!H", len(wire)) + wire)
            with sock.makefile("rb") as stream:
                header = stream.read(2)
                if len(header) != 2:
                    raise ValueError("short DNS TCP frame header")
                length, = struct.unpack("!H", header)
                reply = stream.read(length)
                if len(reply) != length:
                    raise ValueError("short DNS TCP reply")
    return reply.hex()


def timed_out(signum, frame):
    raise TimeoutError("DNS lookup timed out")


def probe(fqdn, wire, iface, dut_netns=None):
    if dut_netns is not None and os.readlink("/proc/self/ns/net") != dut_netns:
        raise ValueError("workload does not share the DUT management network namespace")
    link, = ip_json("address", "show", "dev", iface)
    addrs = link["addr_info"]
    if any(a["family"] == "inet" for a in addrs):
        raise ValueError(iface + " still has IPv4 management")
    if not any(a["family"] == "inet6" and a["scope"] == "global" for a in addrs):
        raise ValueError(iface + " has no global-scope IPv6 address")
    sources = {a["local"] for a in addrs if a["family"] == "inet6"}
    servers = list(dict.fromkeys(nameservers()))
    if not servers:
        raise ValueError("no non-loopback IPv6 nameserver in this context's resolv.conf")

    signal.signal(signal.SIGALRM, timed_out)
    result = {"replies": []}
    try:
        signal.alarm(10)
        rows = socket.getaddrinfo(fqdn, None, socket.AF_INET, socket.SOCK_STREAM)
        result["native"] = sorted({r[4][0] for r in rows})
    except (socket.gaierror, TimeoutError) as err:
        result["native_error"] = str(err)
    finally:
        signal.alarm(0)
    for server in servers:
        try:
            signal.alarm(10)
            result["replies"].append({"wire": exchange(server, iface, sources, wire)})
        except (OSError, ValueError, subprocess.CalledProcessError) as err:
            result["replies"].append({"error": str(err)})
        finally:
            signal.alarm(0)
    return result


if __name__ == "__main__":
    name, query, interface, *dut_netns = sys.argv[1:]
    print(json.dumps(probe(name, bytes.fromhex(query), interface, *dut_netns)))
