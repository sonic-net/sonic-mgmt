"""Demo dataplane traffic test for the Generic HWSKU topology."""

import ipaddress
import json
import logging
import re

import ptf.mask as mask
import ptf.packet as packet
import ptf.testutils as testutils
import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology("generic"),
]

logger = logging.getLogger(__name__)


def _natural_key(name):
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]


def _default_route_ready(duthost, cmd):
    result = duthost.shell(cmd, module_ignore_errors=True, verbose=False)
    if result["rc"] != 0 or not result["stdout"].strip():
        return False
    try:
        routes = json.loads(result["stdout"])
    except ValueError:
        return False
    if not isinstance(routes, dict):
        return False
    for entries in routes.values():
        for entry in entries:
            if any(nh.get("active") for nh in entry.get("nexthops", [])):
                return True
    return False


def _neighbors_resolved(duthost, peer_v4, peer_v6):
    for peer in peer_v4:
        duthost.shell("ping -c 1 -W 1 {}".format(peer), module_ignore_errors=True, verbose=False)
        out = duthost.shell("ip -4 neigh show {}".format(peer), module_ignore_errors=True, verbose=False)["stdout"]
        if "lladdr" not in out:
            return False
    for peer in peer_v6:
        duthost.shell("ping -6 -c 1 -W 1 {}".format(peer), module_ignore_errors=True, verbose=False)
        out = duthost.shell("ip -6 neigh show {}".format(peer), module_ignore_errors=True, verbose=False)["stdout"]
        if "lladdr" not in out:
            return False
    return True


@pytest.fixture(scope="module")
def generic_routing_context(duthosts, rand_one_dut_hostname, ptfhost, ptfadapter, tbinfo):
    """Configure upstream PTF peer addresses and verify DUT default routes."""
    if tbinfo["topo"]["type"] != "generic":
        pytest.skip("Generic demo traffic test requires 'generic' topology")

    duthost = duthosts[rand_one_dut_hostname]
    raw_cfg = duthost.shell("sonic-cfggen -d --print-data", verbose=False)["stdout"]
    config = json.loads(raw_cfg)

    static_routes = config.get("STATIC_ROUTE", {})
    pytest_assert("0.0.0.0/0" in static_routes, "Missing IPv4 default route in Generic CONFIG_DB")
    pytest_assert("::/0" in static_routes, "Missing IPv6 default route in Generic CONFIG_DB")

    ports = config.get("PORT", {})
    port_names = sorted(ports, key=_natural_key)
    port_to_ptf = {name: idx for idx, name in enumerate(port_names)}
    mapped_ptf = {int(idx) for idx in tbinfo["topo"]["properties"]["topology"]["host_interfaces"]}
    router_mac = config["DEVICE_METADATA"]["localhost"]["mac"]

    vlan_name = next(iter(config["VLAN"]))
    vlan_ports = []
    mapped_dut_ports = []
    for key in sorted(config.get("VLAN_MEMBER", {}), key=_natural_key):
        vlan, sep, ifname = key.partition("|")
        if sep and vlan == vlan_name and ifname in port_to_ptf and port_to_ptf[ifname] in mapped_ptf:
            vlan_ports.append(port_to_ptf[ifname])
            mapped_dut_ports.append(ifname)
    pytest_assert(vlan_ports, "No mapped downlink VLAN ports found in Generic CONFIG_DB")

    upstream_ports = []
    peer_v4 = []
    peer_v6 = []
    configured_ptf_addrs = []
    for key in sorted(config.get("INTERFACE", {}), key=_natural_key):
        if "|" not in key:
            continue
        ifname, prefix_str = key.split("|", 1)
        pytest_assert(ifname in port_to_ptf and port_to_ptf[ifname] in mapped_ptf,
                      "Routed interface {} is not mapped to PTF".format(ifname))
        ptf_idx = port_to_ptf[ifname]
        if ptf_idx not in upstream_ports:
            upstream_ports.append(ptf_idx)
            mapped_dut_ports.append(ifname)
        dut_if = ipaddress.ip_interface(prefix_str)
        peer_ip = next(host for host in dut_if.network.hosts() if host != dut_if.ip)
        peer_cidr = "{}/{}".format(peer_ip, dut_if.network.prefixlen)
        configured_ptf_addrs.append((ptf_idx, peer_cidr, peer_ip.version))
        if peer_ip.version == 4:
            peer_v4.append(str(peer_ip))
        else:
            peer_v6.append(str(peer_ip))

    pytest_assert(upstream_ports and peer_v4 and peer_v6, "Missing upstream routed PTF interfaces")

    int_status = duthost.show_interface(command="status")["ansible_facts"]["int_status"]
    down_ports = [p for p in mapped_dut_ports if int_status.get(p, {}).get("oper_state") != "up"]
    pytest_assert(not down_ports, "Mapped Generic ports are not oper-up: {}".format(down_ports))

    try:
        for ptf_idx, peer_cidr, version in configured_ptf_addrs:
            if version == 6:
                ptfhost.shell("sysctl -w net.ipv6.conf.eth{}.disable_ipv6=0".format(ptf_idx))
                ptfhost.shell("ip -6 addr replace {} dev eth{} nodad".format(peer_cidr, ptf_idx))
            else:
                ptfhost.shell("ip addr replace {} dev eth{}".format(peer_cidr, ptf_idx))

        pytest_assert(
            wait_until(15, 1, 0, _neighbors_resolved, duthost, peer_v4, peer_v6),
            "Upstream PTF ARP/NDP neighbors did not resolve on {}".format(duthost.hostname),
        )
        pytest_assert(
            wait_until(15, 1, 0, _default_route_ready, duthost, "vtysh -c 'show ip route 0.0.0.0/0 json'"),
            "IPv4 default route is not active on {}".format(duthost.hostname),
        )
        pytest_assert(
            wait_until(15, 1, 0, _default_route_ready, duthost, "vtysh -c 'show ipv6 route ::/0 json'"),
            "IPv6 default route is not active on {}".format(duthost.hostname),
        )

        upstream_macs = {
            ptf_idx: ptfadapter.dataplane.get_mac(0, ptf_idx).decode().lower()
            for ptf_idx in upstream_ports
        }
        ptfadapter.dataplane.flush()
        yield {
            "router_mac": router_mac,
            "vlan_ports": sorted(vlan_ports),
            "upstream_ports": sorted(upstream_ports),
            "upstream_macs": upstream_macs,
        }
    finally:
        for ptf_idx, peer_cidr, version in configured_ptf_addrs:
            flag = "-6 " if version == 6 else ""
            ptfhost.shell(
                "ip {}addr del {} dev eth{}".format(flag, peer_cidr, ptf_idx),
                module_ignore_errors=True,
            )


def test_generic_vlan_to_upstream_ipv4_traffic(generic_routing_context, ptfadapter):
    """Send IPv4 packets from all mapped downlink VLAN ports and capture routed packets on upstream ports."""
    router_mac = generic_routing_context["router_mac"]
    upstream_ports = generic_routing_context["upstream_ports"]
    upstream_macs = generic_routing_context["upstream_macs"]

    for seq, vlan_port in enumerate(generic_routing_context["vlan_ports"], 1):
        src_mac = ptfadapter.dataplane.get_mac(0, vlan_port).decode()
        src_ip = str(ipaddress.IPv4Address("192.168.0.10") + seq)
        dst_ip = str(ipaddress.IPv4Address("203.0.113.1") + ((seq - 1) % 250))

        pkt = testutils.simple_udp_packet(
            eth_dst=router_mac,
            eth_src=src_mac,
            ip_src=src_ip,
            ip_dst=dst_ip,
            ip_ttl=64,
            udp_sport=12000 + seq,
            udp_dport=8080,
        )
        exp_pkt = testutils.simple_udp_packet(
            eth_dst="00:00:00:00:00:00",
            eth_src=router_mac,
            ip_src=src_ip,
            ip_dst=dst_ip,
            ip_ttl=63,
            udp_sport=12000 + seq,
            udp_dport=8080,
        )
        masked_exp = mask.Mask(exp_pkt)
        masked_exp.set_do_not_care_packet(packet.Ether, "dst")
        masked_exp.set_do_not_care_packet(packet.IP, "chksum")

        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, vlan_port, pkt)
        rx_port_idx, raw_pkt = testutils.verify_packet_any_port(ptfadapter, masked_exp, ports=upstream_ports)
        rx_port = upstream_ports[rx_port_idx]
        rx_eth = packet.Ether(raw_pkt)
        pytest_assert(
            rx_eth.dst.lower() == upstream_macs[rx_port],
            "Unexpected destination MAC {} on upstream port {}".format(rx_eth.dst, rx_port),
        )
        logger.info("Verified IPv4 default-route forwarding eth%d -> eth%d", vlan_port, rx_port)


def test_generic_vlan_to_upstream_ipv6_traffic(generic_routing_context, ptfadapter):
    """Send IPv6 packets from all mapped downlink VLAN ports and capture routed packets on upstream ports."""
    router_mac = generic_routing_context["router_mac"]
    upstream_ports = generic_routing_context["upstream_ports"]
    upstream_macs = generic_routing_context["upstream_macs"]

    for seq, vlan_port in enumerate(generic_routing_context["vlan_ports"], 1):
        src_mac = ptfadapter.dataplane.get_mac(0, vlan_port).decode()
        src_ipv6 = "fc02:1000::{:x}".format(0x10 + seq)
        dst_ipv6 = "2001:db8:200::{:x}".format(seq)

        pkt = testutils.simple_udpv6_packet(
            eth_dst=router_mac,
            eth_src=src_mac,
            ipv6_src=src_ipv6,
            ipv6_dst=dst_ipv6,
            ipv6_hlim=64,
            udp_sport=13000 + seq,
            udp_dport=8080,
        )
        exp_pkt = testutils.simple_udpv6_packet(
            eth_dst="00:00:00:00:00:00",
            eth_src=router_mac,
            ipv6_src=src_ipv6,
            ipv6_dst=dst_ipv6,
            ipv6_hlim=63,
            udp_sport=13000 + seq,
            udp_dport=8080,
        )
        masked_exp = mask.Mask(exp_pkt)
        masked_exp.set_do_not_care_packet(packet.Ether, "dst")

        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, vlan_port, pkt)
        rx_port_idx, raw_pkt = testutils.verify_packet_any_port(ptfadapter, masked_exp, ports=upstream_ports)
        rx_port = upstream_ports[rx_port_idx]
        rx_eth = packet.Ether(raw_pkt)
        pytest_assert(
            rx_eth.dst.lower() == upstream_macs[rx_port],
            "Unexpected IPv6 destination MAC {} on upstream port {}".format(rx_eth.dst, rx_port),
        )
        logger.info("Verified IPv6 default-route forwarding eth%d -> eth%d", vlan_port, rx_port)
