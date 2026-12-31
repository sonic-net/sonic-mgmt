import time
import logging

import ipaddress
import ptf.testutils as testutils
import pytest
from ptf import mask, packet

from collections import defaultdict
from tests.common.helpers.assertions import pytest_assert
from tests.common.portstat_utilities import parse_portstat, counter_value, sum_ifaces_counts
from tests.common.helpers.dut_utils import is_mellanox_fanout, get_dut_ports_with_checksum_modifying_fanouts
from tests.common.utilities import parse_rif_counters, wait_until
from tests.ip.ip_util import parse_interfaces, random_mac


pytestmark = [
    pytest.mark.topology('any')
]

logger = logging.getLogger(__name__)


def assert_counters_published(**counters):
    """Fail naming the counters the poller has not published, instead of comparing None."""
    unpublished = sorted(name for name, value in counters.items() if value is None)
    pytest_assert(not unpublished,
                  "Counters not published yet: {}".format(", ".join(unpublished)))


class TestIPPacket(object):
    PKT_NUM = 1000
    PKT_NUM_MIN = PKT_NUM * 0.9
    # in dualtor PKT_NUM_MAX should be larger
    PKT_NUM_MAX = PKT_NUM * 1.5
    # a number <= PKT_NUM * 0.1 can be considered as 0
    PKT_NUM_ZERO = PKT_NUM * 0.1

    # Chunk size for VPP on KVM: virtio without indirect descriptors uses
    # 2 vring descriptors per packet; with tx_queue_size=1024 the effective
    # capacity is ~512 packets.  Sending in 200-packet chunks with a short
    # inter-chunk delay keeps the vring from overflowing.
    VPP_KVM_CHUNK_SIZE = 200
    VPP_KVM_CHUNK_DELAY = 0.02   # seconds between chunks

    @staticmethod
    def check_rx_ok(duthost, ingress_iface, pkt_num_min):
        """Check if the ingress port has received enough packets."""
        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        # An unpublished counter means "not ready yet", so the wait_until caller keeps polling.
        rx_ok = counter_value(portstat_out, ingress_iface, "rx_ok")
        return rx_ok is not None and rx_ok >= pkt_num_min

    @staticmethod
    def check_rx_drop(duthost, ingress_iface, rif_support, rif_rx_ifaces, pkt_num_min):
        """Check if the ingress drop counter (rx_drp / rif rx_err) has caught up.
        On some ASICs the drop counter updates a few seconds after rx_ok, so reading
        it immediately yields a flaky 0. Poll until it settles."""
        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        rx_drp = counter_value(portstat_out, ingress_iface, "rx_drp")
        if rx_drp is None:
            return False
        rx_err = 0
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])
            rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err")
            if rx_err is None:
                return False
        return max(rx_drp, rx_err) >= pkt_num_min

    @staticmethod
    def send_packets(duthost, ptfadapter, ptf_port_idx, pkt, count):
        """Send packets, using chunked sends on VPP/KVM to avoid virtio TX ring overflow."""
        platform = duthost.facts.get("platform", "")
        asic_type = duthost.facts.get("asic_type", "")
        if asic_type == "vpp" and "kvm" in platform:
            sent = 0
            while sent < count:
                chunk = min(TestIPPacket.VPP_KVM_CHUNK_SIZE, count - sent)
                testutils.send(ptfadapter, ptf_port_idx, pkt, chunk)
                sent += chunk
                if sent < count:
                    time.sleep(TestIPPacket.VPP_KVM_CHUNK_DELAY)
        else:
            testutils.send(ptfadapter, ptf_port_idx, pkt, count)

    @staticmethod
    def _select_checksum_safe_ingress(duthost, localhost, common_param, mg_facts):
        """
        Picks an ingress (PTF port idx, DUT iface) pair connected to a fanout that
        preserves packet checksums. If the original ingress from common_param is
        already safe, returns it unchanged; otherwise picks an alternate port in the
        same namespace and recomputes the ASIC router MAC. Resolves the matching RIF
        interface (portchannel when the ingress is a member of one, else the physical
        port). Calls pytest.skip() if no safe ingress exists in the namespace.

        Returns: (ptf_port_idx, ingress_iface, ingress_router_mac, rif_rx_ifaces,
                  unsupported_ptf_ports)
        """
        (peer_ip_ifaces_pair, _, _, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param

        unsupported_dut_ports = get_dut_ports_with_checksum_modifying_fanouts(duthost, localhost)
        unsupported_ptf_ports = {ptf_indices[p] for p in unsupported_dut_ports if p in ptf_indices}

        ingress_namespace = peer_ip_ifaces_pair[0][2]
        ingress_iface = next((iface for iface, idx in ptf_indices.items() if idx == ptf_port_idx), None)
        if ingress_iface is None:
            pytest.skip("Failed to resolve DUT interface for the specified PTF port index")

        if ptf_port_idx in unsupported_ptf_ports:
            # Only routed ports and port-channel members have a router interface (RIF).
            # Restrict candidates to those so the RIF counter lookup below can't KeyError
            # on a plain L2 port.
            l3_ingress_ports = {intf["attachto"] for intf in mg_facts["minigraph_interfaces"]}
            for members in pc_ports_map.values():
                l3_ingress_ports.update(members)
            supported_ingress_ptf_ports = [
                idx for iface, idx in ptf_indices.items()
                if idx not in unsupported_ptf_ports
                and iface in l3_ingress_ports
                and mg_facts["minigraph_neighbors"].get(iface, {}).get("namespace") == ingress_namespace]
            if not supported_ingress_ptf_ports:
                pytest.skip("All ingress ports in namespace '{}' connect to fanouts"
                            " that modify the checksum".format(ingress_namespace))
            ptf_port_idx = supported_ingress_ptf_ports[0]
            ingress_iface = next(
                (iface for iface, idx in ptf_indices.items() if idx == ptf_port_idx), ingress_iface)
            logger.info("Switched ingress to %s (PTF %d)", ingress_iface, ptf_port_idx)

            asic_id = duthost.get_asic_id_from_namespace(ingress_namespace)
            ingress_router_mac = duthost.asic_instance(asic_id).get_router_mac()

        # When the ingress physical port is a portchannel member, RIF counters
        # are tracked against the portchannel; otherwise against the physical port.
        rif_rx_ifaces = next(
            (pc for pc, members in pc_ports_map.items() if ingress_iface in members),
            ingress_iface,
        )

        return ptf_port_idx, ingress_iface, ingress_router_mac, rif_rx_ifaces, unsupported_ptf_ports

    @pytest.fixture(scope="class")
    def common_param(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname, tbinfo):
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

        # generate peer_ip and port channel pair, be like:[("10.0.0.57", "PortChannel0001")]
        peer_ip_pc_pair = [(pc["peer_addr"], pc["attachto"]) for pc in mg_facts["minigraph_portchannel_interfaces"]
                           if ipaddress.ip_address(pc['peer_addr']).version == 4]
        # generate port channel and member ports pair, be like:{"PortChannel0001": ["Ethernet48", "Ethernet56"]}
        pc_ports_map = {pair[1]: mg_facts["minigraph_portchannels"][pair[1]]["members"] for pair in
                        peer_ip_pc_pair}

        # generate peer_ip and interfaces pair,
        # be like:[("10.0.0.57", ["Ethernet48"])]
        router_port_peer_ip_ifaces_pair = \
            [(intf["peer_addr"], [intf["attachto"]], mg_facts["minigraph_neighbors"][intf["attachto"]]['namespace'])
             for intf in mg_facts["minigraph_interfaces"] if ipaddress.ip_address(intf['peer_addr']).version == 4]
        # generate peer_ip and interfaces(port channel members) pair,
        # be like:[("10.0.0.57", ["Ethernet48", "Ethernet52"])]
        port_channel_peer_ip_ifaces_pair = \
            [(pair[0], mg_facts["minigraph_portchannels"][pair[1]]["members"],
              mg_facts["minigraph_neighbors"][mg_facts["minigraph_portchannels"][pair[1]]["members"][0]]['namespace'])
             for pair in peer_ip_pc_pair]

        namespace_with_min_two_ip_interface = None
        peer_ip_ifaces_pair_list = [router_port_peer_ip_ifaces_pair, port_channel_peer_ip_ifaces_pair]
        namespace_neigh_cnt_map = defaultdict(list)
        for idx, peer_ip_ifaces in enumerate(peer_ip_ifaces_pair_list):
            for peer_idx, peer_info in enumerate(peer_ip_ifaces):
                namespace_neigh_cnt_map[peer_info[2]].append((idx, peer_idx))
                if len(namespace_neigh_cnt_map[peer_info[2]]) == 2:
                    namespace_with_min_two_ip_interface = peer_info[2]
                    break
            if namespace_with_min_two_ip_interface is not None:
                break

        selected_peer_ip_ifaces_pairs = []
        rif_rx_ifaces = None
        if namespace_with_min_two_ip_interface is not None:
            for v in namespace_neigh_cnt_map[namespace_with_min_two_ip_interface]:
                selected_peer_ip_ifaces_pairs.append(peer_ip_ifaces_pair_list[v[0]][v[1]])
                if not rif_rx_ifaces:
                    if v[0]:
                        rif_rx_ifaces = \
                            list(pc_ports_map.keys())[list(pc_ports_map.values())
                                                      .index(selected_peer_ip_ifaces_pairs[0][1])]
                    else:
                        rif_rx_ifaces = selected_peer_ip_ifaces_pairs[0][1][0]
        else:
            pytest.skip("Skip test as not enough neighbors/ports.")

        # use first port of first peer_ip_ifaces pair as input port
        # all ports in second peer_ip_ifaces pair will be output/forward port
        ptf_port_idx = mg_facts["minigraph_ptf_indices"][selected_peer_ip_ifaces_pairs[0][1][0]]
        ptf_port_idx_namespace = namespace_with_min_two_ip_interface
        asic_id = duthost.get_asic_id_from_namespace(ptf_port_idx_namespace)
        ingress_router_mac = duthost.asic_instance(asic_id).get_router_mac()

        # Some platforms do not support rif counters.
        # Check via the interfaces and fields the test actually uses (rx_err, tx_err)
        try:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])
            rif_iface_data = rif_counter_out.get(rif_rx_ifaces, {})
            rif_support = (rif_iface_data.get('rx_err') not in (None, 'N/A')
                           and rif_iface_data.get('tx_err') not in (None, 'N/A'))
        except Exception as e:
            logger.info("Show rif counters failed with exception: {}".format(repr(e)))
            rif_support = False

        for prefix in ["10.156.94.34/32", "10.156.190.188/32"]:
            duthost.shell(duthost.get_vtysh_cmd_for_namespace(
                "vtysh -c \"configure terminal\" -c \"ip route {} {} tag 1\""
                .format(prefix, selected_peer_ip_ifaces_pairs[1][0]), ptf_port_idx_namespace))
        yield selected_peer_ip_ifaces_pairs, rif_rx_ifaces, rif_support, \
            ptf_port_idx, pc_ports_map, mg_facts["minigraph_ptf_indices"], ingress_router_mac

        for prefix in ["10.156.94.34/32", "10.156.190.188/32"]:
            duthost.shell(duthost.get_vtysh_cmd_for_namespace(
                "vtysh -c \"configure terminal\" -c \"no ip route {} {} tag 1\""
                .format(prefix, selected_peer_ip_ifaces_pairs[1][0]), ptf_port_idx_namespace))

    def test_forward_ip_packet_with_0x0000_chksum(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                  ptfadapter, common_param):
        # GIVEN a ip packet with checksum 0x0000(compute from scratch)
        # WHEN send the packet to DUT
        # THEN DUT should forward it as normal ip packet
        # NOTE: ip_src and ip_ttl are chosen so that the input checksum is 0x0000 and the
        #   output checksum (after TTL decrement) is 0x0100.  TTL=2 ensures the peer drops
        #   the forwarded packet (TTL=1) instead of routing it back, preventing a loop.

        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param
        pkt = testutils.simple_gre_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            pktlen=1246,
            ip_src="10.250.255.195",
            ip_dst="10.156.94.34",
            ip_tos=0x84,
            ip_id=0,
            ip_ihl=5,
            ip_ttl=2,
        )
        pkt.payload.flags = 2
        exp_pkt = pkt.copy()
        exp_pkt.payload.ttl = 1
        exp_pkt.payload.chksum = 0x0100
        exp_pkt = mask.Mask(exp_pkt)
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'dst')
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'src')

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route 10.156.94.34")["stdout_lines"], pc_ports_map)
        logger.info("out_rif_ifaces: {}, out_ifaces: {}".format(out_rif_ifaces, out_ifaces))
        out_ptf_indices = [ptf_indices[iface] for iface in out_ifaces]

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Wait for port counters to update (non-asserting, real checks follow below)
        if not wait_until(30, 1, 0, self.check_rx_ok, duthost, peer_ip_ifaces_pair[0][1][0], self.PKT_NUM_MIN):
            logger.warning("Port counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])
        match_cnt = testutils.count_matched_packets_all_ports(ptfadapter, exp_pkt, ports=list(out_ptf_indices))

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type == "vs":
            logger.info("Skipping packet count check on VS platform")
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(tx_ok >= self.PKT_NUM_MIN,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(rx_drp, rx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in rx, not in expected range".format(rx_err))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))
        pytest_assert(match_cnt >= self.PKT_NUM_MIN,
                      "DUT forwarded {} packets, but {} packets matched expected format, not in expected range"
                      .format(tx_ok, match_cnt))

    def test_forward_ip_packet_with_0xffff_chksum_tolerant(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                           ptfadapter, common_param):
        # GIVEN a ip packet with checksum 0x0000(compute from scratch)
        # WHEN manually set checksum as 0xffff and send the packet to DUT
        # THEN DUT should tolerant packet with 0xffff, forward it as normal packet
        # NOTE: TTL=2 prevents routing loop (peer receives TTL=1 and drops).

        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param
        pkt = testutils.simple_gre_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            pktlen=1246,
            ip_src="10.250.255.195",
            ip_dst="10.156.94.34",
            ip_tos=0x84,
            ip_id=0,
            ip_ihl=5,
            ip_ttl=2,
        )
        pkt.payload.flags = 2
        pkt.payload.chksum = 0xffff
        exp_pkt = pkt.copy()
        exp_pkt.payload.ttl = 1
        exp_pkt.payload.chksum = 0x0100
        exp_pkt = mask.Mask(exp_pkt)
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'dst')
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'src')

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route 10.156.94.34")["stdout_lines"], pc_ports_map)
        out_ptf_indices = [ptf_indices[iface] for iface in out_ifaces]

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Wait for port counters to update (non-asserting, real checks follow below)
        if not wait_until(30, 1, 0, self.check_rx_ok, duthost, peer_ip_ifaces_pair[0][1][0], self.PKT_NUM_MIN):
            logger.warning("Port counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])
        match_cnt = testutils.count_matched_packets_all_ports(ptfadapter, exp_pkt, ports=list(out_ptf_indices))

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type == "vs":
            logger.info("Skipping packet count check on VS platform")
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(tx_ok >= self.PKT_NUM_MIN,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(rx_drp, rx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in rx, not in expected range".format(rx_err))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))
        pytest_assert(match_cnt >= self.PKT_NUM_MIN,
                      "DUT forwarded {} packets, but {} packets matched expected format, not in expected range"
                      .format(tx_ok, match_cnt))

    def test_forward_ip_packet_with_0xffff_chksum_drop(self, duthosts, localhost,
                                                       enum_rand_one_per_hwsku_frontend_hostname, ptfadapter,
                                                       common_param, tbinfo):

        # GIVEN a ip packet with checksum 0x0000(compute from scratch)
        # WHEN manually set checksum as 0xffff and send the packet to DUT
        # THEN DUT should drop packet with 0xffff and add drop count

        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        if is_mellanox_fanout(duthost, localhost):
            pytest.skip("Not supported at Mellanox fanout")
        (_, _, rif_support, _,
         pc_ports_map, ptf_indices, _) = common_param

        mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
        ptf_port_idx, ingress_iface, ingress_router_mac, rif_rx_ifaces, unsupported_ptf_ports = \
            self._select_checksum_safe_ingress(duthost, localhost, common_param, mg_facts)

        rx_port = ingress_iface

        pkt = testutils.simple_ip_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            pktlen=1246,
            ip_src="10.250.255.195",
            ip_dst="10.156.94.34",
            ip_proto=47,
            ip_tos=0x84,
            ip_id=0,
            ip_ihl=5,
            ip_ttl=2,
        )
        pkt.payload.flags = 2
        pkt.payload.chksum = 0xffff
        exp_pkt = pkt.copy()
        exp_pkt.payload.ttl = 1
        exp_pkt.payload.chksum = 0x0100
        exp_pkt = mask.Mask(exp_pkt)
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'dst')
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'src')

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route 10.156.94.34")["stdout_lines"], pc_ports_map)
        egress_ptf_ports_all = [ptf_indices[i] for i in out_ifaces if i in ptf_indices]
        egress_ptf_ports_supported = [
            ptf_indices[i] for i in out_ifaces
            if i in ptf_indices and ptf_indices[i] not in unsupported_ptf_ports]

        out_ptf_indices = egress_ptf_ports_supported or egress_ptf_ports_all
        if not out_ptf_indices:
            pytest.skip("No egress PTF port indices are mapped to DUT interfaces")
        if not egress_ptf_ports_supported:
            logger.warning("All egress ports are on fanouts that modify checksums. "
                           "Proceeding because packet should be dropped before egress.")

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Drop test: on some platforms packets are dropped at L2 so rx_ok never reaches PKT_NUM_MIN.
        # Use a short fixed sleep instead of wait_until to avoid a 30s timeout regression.
        time.sleep(5)
        match_cnt = testutils.count_matched_packets_all_ports(ptfadapter, exp_pkt, ports=list(out_ptf_indices))

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, rx_port, "rx_ok")
        rx_drp = counter_value(portstat_out, rx_port, "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        # For t2 max topology, increase the tolerance value from 0.1 to 0.4
        # Set the tolerance value to 0.4 if the topology is T2 max, PKT_NUM_ZERO would be set to 400
        vms_num = len(tbinfo['topo']['properties']['topology']['VMs'])
        if tbinfo['topo']['type'] == "t2" and vms_num > 8:
            logger.info("Setting PKT_NUM_ZERO for t2 max topology with 0.2 tolerance")
            self.PKT_NUM_ZERO = self.PKT_NUM * 0.4

        if asic_type == "vs":
            logger.info("Skipping packet count check on VS platform")
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(max(rx_drp, rx_err) >= self.PKT_NUM_MIN,
                      "Dropped {} packets in rx, not in expected range".format(rx_err))
        pytest_assert(tx_ok <= self.PKT_NUM_ZERO,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))
        pytest_assert(match_cnt == 0,
                      "DUT shouldn't forward packets, but forwarded {} packets, not in expected range"
                      .format(match_cnt))

    def test_forward_ip_packet_recomputed_0xffff_chksum(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                        ptfadapter, common_param):
        # GIVEN a ip packet, after forwarded(ttl-1) by DUT,
        #   it's checksum will be 0xffff after wrongly incrementally recomputed
        #   ref to https://datatracker.ietf.org/doc/html/rfc1624
        #   HC' = HC(0xff00) + m(0x022f) + ~m'(~0x012f)
        #   ip_src and ip_ttl chosen so that HC=0xFF00, output checksum=0x0001.
        #   TTL=2 prevents routing loop (peer receives TTL=1 and drops).
        # WHEN send the packet to DUT
        # THEN DUT recompute new checksum correctly and forward packet as expected.

        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param
        pkt = testutils.simple_gre_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            pktlen=1246,
            ip_src="10.250.160.40",
            ip_dst="10.156.190.188",
            ip_tos=0x84,
            ip_id=0,
            ip_ihl=5,
            ip_ttl=2,
        )
        pkt.payload.flags = 2
        exp_pkt = pkt.copy()
        exp_pkt.payload.ttl = 1
        exp_pkt.payload.chksum = 0x0001
        exp_pkt = mask.Mask(exp_pkt)
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'dst')
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'src')

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route 10.156.190.188")["stdout_lines"], pc_ports_map)
        out_ptf_indices = [ptf_indices[iface] for iface in out_ifaces]

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Wait for port counters to update (non-asserting, real checks follow below)
        if not wait_until(30, 1, 0, self.check_rx_ok, duthost, peer_ip_ifaces_pair[0][1][0], self.PKT_NUM_MIN):
            logger.warning("Port counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])
        match_cnt = testutils.count_matched_packets_all_ports(ptfadapter, exp_pkt, ports=list(out_ptf_indices))

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type == "vs":
            logger.info("Skipping packet count check on VS platform")
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(tx_ok >= self.PKT_NUM_MIN,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(rx_drp, rx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in rx, not in expected range".format(rx_err))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))
        pytest_assert(match_cnt >= self.PKT_NUM_MIN,
                      "DUT forwarded {} packets, but {} packets matched expected format, not in expected range"
                      .format(tx_ok, match_cnt))

    def test_forward_ip_packet_recomputed_0x0000_chksum(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                        ptfadapter, common_param):
        # GIVEN a ip packet, after forwarded(ttl-1) by DUT, it's checksum will be 0x0000 after recompute from scratch
        # WHEN send the packet to DUT
        # THEN DUT recompute new checksum as 0x0000 and forward packet as expected.
        # NOTE: ip_src and ip_ttl chosen so output checksum=0x0000.
        #   TTL=2 prevents routing loop (peer receives TTL=1 and drops).

        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param
        pkt = testutils.simple_gre_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            pktlen=1246,
            ip_src="130.250.136.195",
            ip_dst="10.156.94.34",
            ip_tos=0x84,
            ip_id=0,
            ip_ihl=5,
            ip_ttl=2,
        )
        pkt.payload.flags = 2
        exp_pkt = pkt.copy()
        exp_pkt.payload.ttl = 1
        exp_pkt.payload.chksum = 0x0000
        exp_pkt = mask.Mask(exp_pkt)
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'dst')
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'src')

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route 10.156.94.34")["stdout_lines"], pc_ports_map)
        out_ptf_indices = [ptf_indices[iface] for iface in out_ifaces]

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Wait for port counters to update (non-asserting, real checks follow below)
        if not wait_until(30, 1, 0, self.check_rx_ok, duthost, peer_ip_ifaces_pair[0][1][0], self.PKT_NUM_MIN):
            logger.warning("Port counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])
        match_cnt = testutils.count_matched_packets_all_ports(ptfadapter, exp_pkt, ports=list(out_ptf_indices))

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type == "vs":
            logger.info("Skipping packet count check on VS platform")
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(tx_ok >= self.PKT_NUM_MIN,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(rx_drp, rx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in rx, not in expected range".format(rx_err))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))
        pytest_assert(match_cnt >= self.PKT_NUM_MIN,
                      "DUT forwarded {} packets, but {} packets matched expected format, not in expected range"
                      .format(tx_ok, match_cnt))

    def test_forward_normal_ip_packet(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                      ptfadapter, common_param):
        # GIVEN a random normal ip packet
        # WHEN send the packet to DUT
        # THEN DUT should forward it as normal ip packet, nothing change but ttl-1
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param
        pkt = testutils.simple_ip_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            ip_src=peer_ip_ifaces_pair[0][0],
            ip_dst=peer_ip_ifaces_pair[1][0])

        exp_pkt = pkt.copy()
        exp_pkt.payload.ttl = pkt.payload.ttl - 1
        exp_pkt = mask.Mask(exp_pkt)

        exp_pkt.set_do_not_care_scapy(packet.Ether, 'dst')
        exp_pkt.set_do_not_care_scapy(packet.Ether, 'src')

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route %s" % peer_ip_ifaces_pair[1][0])["stdout_lines"],
            pc_ports_map)
        out_ptf_indices = [ptf_indices[iface] for iface in out_ifaces]

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Wait for port counters to update (non-asserting, real checks follow below)
        if not wait_until(30, 1, 0, self.check_rx_ok, duthost, peer_ip_ifaces_pair[0][1][0], self.PKT_NUM_MIN):
            logger.warning("Port counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])
        match_cnt = testutils.count_matched_packets_all_ports(ptfadapter, exp_pkt, ports=list(out_ptf_indices))

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type == "vs":
            logger.info("Skipping packet count check on VS platform")
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(tx_ok >= self.PKT_NUM_MIN,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(rx_drp, rx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in rx, not in expected range".format(rx_err))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))
        pytest_assert(match_cnt >= self.PKT_NUM_MIN,
                      "DUT forwarded {} packets, but {} packets matched expected format, not in expected range"
                      .format(tx_ok, match_cnt))

    def test_drop_ip_packet_with_wrong_0xffff_chksum(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                     ptfadapter, common_param):
        # GIVEN a random normal ip packet, and manually modify checksum to 0xffff
        # WHEN send the packet to DUT
        # THEN DUT should drop it and add drop count
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, ptf_indices, ingress_router_mac) = common_param
        pkt = testutils.simple_ip_packet(
            eth_dst=ingress_router_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            ip_src=peer_ip_ifaces_pair[0][0],
            ip_dst=peer_ip_ifaces_pair[1][0])

        pkt.payload.chksum = 0xffff

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route %s" % peer_ip_ifaces_pair[1][0])["stdout_lines"], pc_ports_map)

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Wait for port counters to update (non-asserting, real checks follow below)
        if not wait_until(30, 1, 0, self.check_rx_ok, duthost, peer_ip_ifaces_pair[0][1][0], self.PKT_NUM_MIN):
            logger.warning("Port counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])

        # The drop counter (rx_drp / rif rx_err) can lag rx_ok by a few seconds on some
        # ASICs, producing a flaky 0 read. Wait for it to settle before asserting.
        # Platforms that tolerate/forward the packet (marvell) never drop it, so they
        # are excluded to avoid an unnecessary 30s timeout.
        if asic_type not in ["marvell", "marvell-prestera"]:
            if not wait_until(30, 1, 0, self.check_rx_drop, duthost, peer_ip_ifaces_pair[0][1][0],
                              rif_support, rif_rx_ifaces, self.PKT_NUM_MIN):
                logger.warning("Drop counter polling timed out for %s", peer_ip_ifaces_pair[0][1][0])

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(
                duthost.command("show interfaces counters rif")["stdout_lines"])

        # In different platforms, IP packets with specific checksum will be dropped in different layer
        # We use both layer 2 counter and layer 3 counter to check where packet are dropped
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        rx_err = counter_value(rif_counter_out, rif_rx_ifaces, "rx_err") if rif_support else 0
        # RIF TX_OK reflects routed forwarding; member-port TX_OK can include background traffic.
        tx_ok = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_ok") if rif_support else \
            sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type in ["vs", "nokia-vs", "micas-vs"]:
            logger.info("Skipping packet count check on {} platform".format(asic_type))
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, rx_err=rx_err, tx_ok=tx_ok, tx_drp=tx_drp, tx_err=tx_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        pytest_assert(
                max(rx_drp, rx_err) >= self.PKT_NUM_MIN if asic_type not in ["marvell", "marvell-prestera"] else True,
                "Dropped {} packets in rx, not in expected range".format(rx_err)
        )
        pytest_assert(tx_ok <= self.PKT_NUM_ZERO,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(tx_drp, tx_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, not in expected range".format(tx_err))

    def test_drop_l3_ip_packet_non_dut_mac(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                           ptfadapter, common_param):
        # GIVEN a random normal ip packet, and random dest mac address
        # WHEN send the packet to DUT with dst_mac != ingress_router_mac to a layer 3 interface
        # THEN DUT should drop it and add drop count
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        asic_type = duthost.facts["asic_type"]
        (peer_ip_ifaces_pair, rif_rx_ifaces, rif_support, ptf_port_idx,
         pc_ports_map, _, ingress_router_mac) = common_param

        dst_mac = random_mac()
        while dst_mac == ingress_router_mac:
            dst_mac = random_mac()

        pkt = testutils.simple_ip_packet(
            eth_dst=dst_mac,
            eth_src=ptfadapter.dataplane.get_mac(0, ptf_port_idx),
            ip_src=peer_ip_ifaces_pair[0][0],
            ip_dst=peer_ip_ifaces_pair[1][0])

        out_rif_ifaces, out_ifaces = parse_interfaces(
            duthost.command("show ip route %s" % peer_ip_ifaces_pair[1][0])["stdout_lines"], pc_ports_map)

        duthost.command("portstat -c")
        if rif_support:
            duthost.command("sonic-clear rifcounters")
        ptfadapter.dataplane.flush()

        self.send_packets(duthost, ptfadapter, ptf_port_idx, pkt, self.PKT_NUM)
        # Drop test: on some platforms packets are dropped at L2 so rx_ok never reaches PKT_NUM_MIN.
        # Use a short fixed sleep instead of wait_until to avoid a 30s timeout regression.
        time.sleep(5)

        portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
        if rif_support:
            rif_counter_out = parse_rif_counters(duthost.command("show interfaces counters rif")["stdout_lines"])

        # rx_ok counter to increase to show packets are being received correctly at layer 2
        # rx_drp counter to increase to show packets are being dropped
        # tx_ok, tx_drop, tx_err counter to zero to show no packets are being forwarded
        rx_ok = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_ok")
        rx_drp = counter_value(portstat_out, peer_ip_ifaces_pair[0][1][0], "rx_drp")
        tx_ok = sum_ifaces_counts(portstat_out, out_ifaces, "tx_ok")
        tx_drp = sum_ifaces_counts(portstat_out, out_ifaces, "tx_drp")
        tx_rif_err = sum_ifaces_counts(rif_counter_out, out_rif_ifaces, "tx_err") if rif_support else 0

        if asic_type in ["vs", "nokia-vs", "micas-vs"]:
            logger.info("Skipping packet count check on {} platform".format(asic_type))
            return
        assert_counters_published(rx_ok=rx_ok, rx_drp=rx_drp, tx_ok=tx_ok, tx_drp=tx_drp, tx_rif_err=tx_rif_err)
        pytest_assert(rx_ok >= self.PKT_NUM_MIN,
                      "Received {} packets in rx, not in expected range".format(rx_ok))
        asic_type = duthost.facts["asic_type"]
        # Packet is dropped silently on Mellanox platform if the destination MAC address is not the router MAC
        if asic_type not in ["mellanox", "marvell", "marvell-prestera"]:
            pytest_assert(rx_drp >= self.PKT_NUM_MIN,
                          "Dropped {} packets in rx, not in expected range".format(rx_drp))
        pytest_assert(tx_ok <= self.PKT_NUM_ZERO,
                      "Forwarded {} packets in tx, not in expected range".format(tx_ok))
        pytest_assert(max(tx_drp, tx_rif_err) <= self.PKT_NUM_ZERO,
                      "Dropped {} packets in tx, tx_rif_err {}, not in expected range".format(tx_drp, tx_rif_err))
