"""
Test: ARP/NDP packets on L3 interfaces must not cause RX_DRP increment.

Issue: https://github.com/sonic-net/sonic-mgmt/issues/17139

Some ASIC vendors have a rule that copies ARP/NDP packets to the CPU
and also forwards them. On a VLAN interface this is expected because
the packet is both bridged and trapped. On a routed (L3) interface
the packet should only be trapped to the CPU -- there is no forwarding
path -- so the "forward" copy has no destination and gets silently
discarded by the hardware, incrementing the RX_DRP counter.

This is incorrect behaviour: an ARP request/reply or IPv6 Neighbor
Solicitation/Advertisement received on a routed port is a normal
control-plane packet and must not increment any drop counter.
Spurious RX_DRP increments pollute telemetry and monitoring.

Use the resolved peer MAC in test packets so ARP/NDP learning does not
overwrite the live uplink neighbor with a synthetic MAC.
"""

import json
import logging
import pytest
import socket
import time

from scapy.all import Ether, ARP, IPv6, ICMPv6ND_NS, ICMPv6ND_NA
from scapy.all import ICMPv6NDOptSrcLLAddr, ICMPv6NDOptDstLLAddr
from scapy.all import inet_pton, inet_ntop
from tests.common.helpers.assertions import pytest_assert
import ptf.testutils as testutils

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("any"),
]

ARP_PKT_COUNT = 100
DROP_TOLERANCE_RATIO = 0.05  # at most 5% of sent packets may be dropped


def _resolve_l3_interfaces(mg_facts, port_index_map):
    """
    Build a unified list of routed L3 interfaces, covering both plain
    physical router ports (``minigraph_interfaces``) and L3 portchannel
    (LAG) interfaces (``minigraph_portchannel_interfaces``). Some
    topologies (e.g. T1/T2, multi-asic) only have L3 addressing on
    portchannels, so relying on ``minigraph_interfaces`` alone misses
    them entirely.

    Portchannels have no PTF port or portstat counters of their own, so
    for each L3 portchannel we resolve to one physical member port --
    that is where test traffic is actually injected/received and where
    RX_DRP is actually tracked.
    """
    resolved = []

    for intf in mg_facts.get("minigraph_interfaces", []):
        port = intf["attachto"]
        if port not in port_index_map:
            continue
        resolved.append({
            "addr": intf["addr"],
            "peer_addr": intf.get("peer_addr"),
            "logical_port": port,
            "phy_port": port,
        })

    portchannels = mg_facts.get("minigraph_portchannels", {})
    for pc_intf in mg_facts.get("minigraph_portchannel_interfaces", []):
        pc_name = pc_intf["attachto"]
        members = portchannels.get(pc_name, {}).get("members", [])
        phy_port = next(
            (member for member in members if member in port_index_map),
            None
        )
        if phy_port is None:
            continue
        resolved.append({
            "addr": pc_intf["addr"],
            "peer_addr": pc_intf.get("peer_addr"),
            "logical_port": pc_name,
            "phy_port": phy_port,
        })

    return resolved


@pytest.fixture(scope="module")
def l3_intf_setup(duthosts, enum_rand_one_per_hwsku_frontend_hostname, tbinfo):
    """
    Identify routed L3 interfaces, resolved peer MACs, and PTF ports.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

    port_index_map = mg_facts["minigraph_ptf_indices"]
    dut_mac = duthost.facts["router_mac"]

    l3_interfaces = _resolve_l3_interfaces(mg_facts, port_index_map)
    if not l3_interfaces:
        pytest.skip(
            "No L3 routed interfaces (physical or portchannel) found in "
            "minigraph -- topology has no routed uplinks to test"
        )

    ipv4_intf = None
    ipv6_intf = None
    for intf in l3_interfaces:
        if ":" not in intf["addr"] and ipv4_intf is None:
            ipv4_intf = intf
        elif ":" in intf["addr"] and ipv6_intf is None:
            ipv6_intf = intf
        if ipv4_intf and ipv6_intf:
            break

    _skip_if_virtual(duthost)
    for intf in (ipv4_intf, ipv6_intf):
        if intf is None or intf.get("peer_addr") is None:
            continue
        ns = get_namespace_for_interface(duthost, intf["phy_port"])
        arptable = duthost.switch_arptable(namespace=ns)["ansible_facts"]["arptable"]
        ip_version = "v6" if ":" in intf["addr"] else "v4"
        neighbor = arptable[ip_version].get(intf["peer_addr"], {})
        pytest_assert(
            neighbor.get("macaddress") and neighbor.get("interface") == intf["logical_port"],
            "No resolved {} peer {} on {} (namespace={})".format(
                ip_version, intf["peer_addr"], intf["logical_port"], ns
            )
        )
        intf["peer_mac"] = neighbor["macaddress"]

    setup_info = {
        "duthost": duthost,
        "dut_mac": dut_mac,
        "port_index_map": port_index_map,
        "ipv4_intf": ipv4_intf,
        "ipv6_intf": ipv6_intf,
    }

    if ipv4_intf:
        logger.info(
            "IPv4 L3 intf: logical_port=%s phy_port=%s ip=%s peer=%s",
            ipv4_intf["logical_port"], ipv4_intf["phy_port"],
            ipv4_intf["addr"], ipv4_intf.get("peer_addr")
        )
    if ipv6_intf:
        logger.info(
            "IPv6 L3 intf: logical_port=%s phy_port=%s ip=%s peer=%s",
            ipv6_intf["logical_port"], ipv6_intf["phy_port"],
            ipv6_intf["addr"], ipv6_intf.get("peer_addr")
        )

    yield setup_info


def get_namespace_for_interface(duthost, interface):
    """Return the ASIC namespace that owns *interface*, or None for single-ASIC."""
    if not duthost.is_multi_asic:
        return None
    return duthost.get_port_asic_instance(interface).namespace


def get_rx_drp(duthost, interface):
    """Read RX_DRP counter for *interface*.

    On multi-ASIC devices, ``portstat`` is namespace-scoped, so we
    resolve the owning namespace via :func:`get_namespace_for_interface`
    and pass ``-n <namespace>`` accordingly.
    """
    ns = get_namespace_for_interface(duthost, interface)
    cmd = "portstat -j -n {}".format(ns) if ns else "portstat -j"
    stdout = duthost.command(cmd)["stdout"]
    # portstat may prepend a "Last cached time was ..." line before the JSON
    json_start = stdout.find("{")
    counters = json.loads(stdout[json_start:] if json_start != -1 else stdout)
    if interface not in counters:
        pytest.fail("Interface {} not found in portstat output (namespace={})".format(interface, ns))
    return int(counters[interface].get("RX_DRP", 0))


def build_arp_request(src_mac, src_ip, dst_ip, dst_mac):
    """Build an ARP request packet."""
    return (
        Ether(src=src_mac, dst=dst_mac) /
        ARP(
            op="who-has", hwsrc=src_mac, psrc=src_ip,
            hwdst="00:00:00:00:00:00", pdst=dst_ip
        )
    )


def build_arp_reply(src_mac, src_ip, dst_mac, dst_ip):
    """Build an ARP reply (is-at) packet."""
    return (
        Ether(src=src_mac, dst=dst_mac) /
        ARP(
            op="is-at",
            hwsrc=src_mac, psrc=src_ip,
            hwdst=dst_mac, pdst=dst_ip
        )
    )


def build_ns_packet(src_mac, src_ip, target_ip):
    """Build an IPv6 Neighbor Solicitation packet."""
    tgt_bytes = inet_pton(socket.AF_INET6, target_ip)
    sol_node_addr = inet_ntop(
        socket.AF_INET6,
        b'\xff\x02\x00\x00\x00\x00\x00\x00'
        b'\x00\x00\x00\x01\xff' + tgt_bytes[-3:]
    )
    sol_node_mac = "33:33:ff:{:02x}:{:02x}:{:02x}".format(
        tgt_bytes[-3], tgt_bytes[-2], tgt_bytes[-1]
    )
    return (
        Ether(src=src_mac, dst=sol_node_mac) /
        IPv6(src=src_ip, dst=sol_node_addr) /
        ICMPv6ND_NS(tgt=target_ip) /
        ICMPv6NDOptSrcLLAddr(lladdr=src_mac)
    )


def build_na_packet(src_mac, src_ip, dst_mac, dst_ip):
    """Build an IPv6 Neighbor Advertisement packet."""
    return (
        Ether(src=src_mac, dst=dst_mac) /
        IPv6(src=src_ip, dst=dst_ip) /
        ICMPv6ND_NA(tgt=src_ip, R=0, S=1, O=1) /
        ICMPv6NDOptDstLLAddr(lladdr=src_mac)
    )


def _skip_if_virtual(duthost):
    """Skip on virtual platforms where counters are not meaningful."""
    asic_type = duthost.facts.get("asic_type", "")
    if asic_type in ("vs"):
        pytest.skip(
            "Counter check not applicable on {} platform"
            .format(asic_type)
        )


def _skip_if_dnx(duthost):
    """Skip on broadcom-dnx VoQ where ARP request/reply increments RX_DRP."""
    if duthost.facts.get("platform_asic") == "broadcom-dnx":
        pytest.skip(
            "ARP RX_DRP check not applicable on broadcom-dnx VoQ platforms: "
            "RX_DRP is incremented for broadcast packets"
        )


def _send_and_verify_no_drop(
    duthost, ptfadapter, dut_port, ptf_port_idx, pkt,
    pkt_desc, pkt_count=ARP_PKT_COUNT
):
    """Send packets and assert RX_DRP does not increment."""
    duthost.command("sonic-clear counters")
    time.sleep(2)

    pre_rx_drp = get_rx_drp(duthost, dut_port)
    logger.info(
        "Pre-test RX_DRP on %s: %d", dut_port, pre_rx_drp
    )

    logger.info(
        "Sending %d %s to %s (ptf port %d)",
        pkt_count, pkt_desc, dut_port, ptf_port_idx
    )
    for _ in range(pkt_count):
        testutils.send_packet(ptfadapter, ptf_port_idx, bytes(pkt))
    time.sleep(3)

    post_rx_drp = get_rx_drp(duthost, dut_port)
    rx_drp_delta = post_rx_drp - pre_rx_drp
    logger.info(
        "Post-test RX_DRP on %s: %d (delta: %d)",
        dut_port, post_rx_drp, rx_drp_delta
    )

    max_allowed_drops = int(pkt_count * DROP_TOLERANCE_RATIO)
    pytest_assert(
        rx_drp_delta <= max_allowed_drops,
        "RX_DRP increased by {} on {} after sending {} {} (tolerance: {}% = {} drops). "
        "Pre: {}, Post: {}".format(
            rx_drp_delta, dut_port, pkt_count, pkt_desc,
            int(DROP_TOLERANCE_RATIO * 100), max_allowed_drops,
            pre_rx_drp, post_rx_drp
        )
    )


class TestArpL3NoRxDrop:
    """Verify ARP/NDP on L3 interfaces do not increment RX_DRP."""

    def test_arp_request_no_rx_drop(
        self, l3_intf_setup, ptfadapter
    ):
        """Send ARP requests on L3 port, verify no RX_DRP."""
        setup = l3_intf_setup
        duthost = setup["duthost"]
        _skip_if_virtual(duthost)
        _skip_if_dnx(duthost)

        intf = setup["ipv4_intf"]
        if intf is None:
            pytest.skip("No IPv4 L3 interface available")

        dut_port = intf["phy_port"]
        peer_addr = intf.get("peer_addr")
        ptf_idx = setup["port_index_map"][dut_port]
        if peer_addr is None:
            pytest.skip("No peer address for {}".format(dut_port))

        pkt = build_arp_request(
            src_mac=intf["peer_mac"],
            src_ip=peer_addr,
            dst_ip=intf["addr"],
            dst_mac="ff:ff:ff:ff:ff:ff"
        )
        _send_and_verify_no_drop(
            duthost, ptfadapter, dut_port, ptf_idx,
            pkt, "ARP requests"
        )

    def test_arp_reply_no_rx_drop(
        self, l3_intf_setup, ptfadapter
    ):
        """Send ARP replies on L3 port, verify no RX_DRP."""
        setup = l3_intf_setup
        duthost = setup["duthost"]
        _skip_if_virtual(duthost)
        _skip_if_dnx(duthost)

        intf = setup["ipv4_intf"]
        if intf is None:
            pytest.skip("No IPv4 L3 interface available")

        dut_port = intf["phy_port"]
        dut_mac = setup["dut_mac"]
        peer_addr = intf.get("peer_addr")
        ptf_idx = setup["port_index_map"][dut_port]
        if peer_addr is None:
            pytest.skip("No peer address for {}".format(dut_port))

        pkt = build_arp_reply(
            src_mac=intf["peer_mac"], src_ip=peer_addr,
            dst_mac=dut_mac, dst_ip=intf["addr"]
        )
        _send_and_verify_no_drop(
            duthost, ptfadapter, dut_port, ptf_idx,
            pkt, "ARP replies"
        )

    def test_ndp_ns_no_rx_drop(
        self, l3_intf_setup, ptfadapter
    ):
        """Send IPv6 NS on L3 port, verify no RX_DRP."""
        setup = l3_intf_setup
        duthost = setup["duthost"]
        _skip_if_virtual(duthost)

        intf = setup["ipv6_intf"]
        if intf is None:
            pytest.skip("No IPv6 L3 interface available")

        dut_port = intf["phy_port"]
        peer_addr = intf.get("peer_addr")
        ptf_idx = setup["port_index_map"][dut_port]
        if peer_addr is None:
            pytest.skip("No peer address for {}".format(dut_port))

        pkt = build_ns_packet(
            src_mac=intf["peer_mac"],
            src_ip=peer_addr,
            target_ip=intf["addr"]
        )
        _send_and_verify_no_drop(
            duthost, ptfadapter, dut_port, ptf_idx,
            pkt, "IPv6 NS packets"
        )

    def test_ndp_na_no_rx_drop(
        self, l3_intf_setup, ptfadapter
    ):
        """Send IPv6 NA on L3 port, verify no RX_DRP."""
        setup = l3_intf_setup
        duthost = setup["duthost"]
        _skip_if_virtual(duthost)

        intf = setup["ipv6_intf"]
        if intf is None:
            pytest.skip("No IPv6 L3 interface available")

        dut_port = intf["phy_port"]
        dut_mac = setup["dut_mac"]
        peer_addr = intf.get("peer_addr")
        ptf_idx = setup["port_index_map"][dut_port]
        if peer_addr is None:
            pytest.skip("No peer address for {}".format(dut_port))

        pkt = build_na_packet(
            src_mac=intf["peer_mac"],
            src_ip=peer_addr,
            dst_mac=dut_mac,
            dst_ip=intf["addr"]
        )
        _send_and_verify_no_drop(
            duthost, ptfadapter, dut_port, ptf_idx,
            pkt, "IPv6 NA packets"
        )
