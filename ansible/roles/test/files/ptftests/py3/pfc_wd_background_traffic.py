import ipaddress
import json
import ptf
import logging
import random
from ptf.base_tests import BaseTest
import time
# macsec must be imported before any `from ptf.testutils import ...` that pulls
# in send_packet/dp_poll: it monkeypatches those functions in ptf.testutils to
# MACsec-encrypt injected frames / decrypt sniffed frames on macsec-enabled
# ports. A from-import binds the original object if it runs first.
import macsec  # noqa F401
from ptf.testutils import test_params_get, simple_udp_packet, simple_udpv6_packet, send_packet


class PfcWdBackgroundTrafficTest(BaseTest):
    def __init__(self):
        BaseTest.__init__(self)
        self.test_params = test_params_get()

    def setUp(self):
        self.dataplane = ptf.dataplane_instance
        self.router_mac = self.test_params.get('router_mac')
        self.ptf_test_port_map = {}
        try:
            with open(self.test_params['ptf_test_port_map']) as port_map_file:
                self.ptf_test_port_map = json.load(port_map_file)
        except (KeyError, OSError):
            if not self.router_mac:
                raise
            logging.warning("PTF test port map is unavailable; using router_mac for destination packets")
        self.pkt_count = int(self.test_params['pkt_count'])
        self.src_ports = self.test_params['src_ports']
        self.dst_ports = self.test_params['dst_ports']
        self.src_ips = self.test_params['src_ips']
        self.dst_ips = self.test_params['dst_ips']
        self.queues = self.test_params['queues'] if 'queues' in self.test_params else [3, 4]
        self.bidirection = self.test_params['bidirection'] if 'bidirection' in self.test_params else True

    @staticmethod
    def _is_ipv6(addr):
        """Return True if addr is an IPv6 address string."""
        try:
            return ipaddress.ip_address(str(addr)).version == 6
        except ValueError:
            return False

    @staticmethod
    def _build_udp_pkt(eth_src, eth_dst, ip_src, ip_dst, dscp, ttl, is_ipv6, ip_ecn=0):
        """Build a UDP packet, choosing IPv4 or IPv6 based on is_ipv6 flag."""
        if is_ipv6:
            return simple_udpv6_packet(
                eth_src=eth_src,
                eth_dst=eth_dst,
                ipv6_src=ip_src,
                ipv6_dst=ip_dst,
                ipv6_tc=dscp << 2,
                ipv6_hlim=ttl
            )
        else:
            return simple_udp_packet(
                eth_src=eth_src,
                eth_dst=eth_dst,
                ip_src=ip_src,
                ip_dst=ip_dst,
                ip_dscp=dscp,
                ip_ecn=ip_ecn,
                ip_ttl=ttl
            )

    def _get_target_dest_mac(self, port):
        target_dest_mac = self.ptf_test_port_map.get(str(port), {}).get('target_dest_mac')
        if target_dest_mac:
            return target_dest_mac
        if self.router_mac:
            return self.router_mac
        raise KeyError("No destination MAC found for PTF port {}".format(port))

    def runTest(self):
        ttl = 64
        pkts_dict = {}
        if len(self.dst_ports) > len(self.src_ports):
            self.src_ports.append(self.src_ports[0])
            self.src_ips.append(self.src_ips[0])
        for i in range(len(self.src_ports)):
            src_port = int(self.src_ports[i])
            dst_port = int(self.dst_ports[i])
            if src_port not in pkts_dict:
                pkts_dict[src_port] = []
            if dst_port not in pkts_dict:
                pkts_dict[dst_port] = []
            src_mac = self.dataplane.get_mac(0, src_port)
            dst_mac = self.dataplane.get_mac(0, dst_port)
            forward_dst_mac = self._get_target_dest_mac(src_port)
            is_ipv6 = self._is_ipv6(self.src_ips[i]) or self._is_ipv6(self.dst_ips[i])
            for queue in self.queues:
                print(f"traffic from {src_port} to {dst_port}: {queue} ")
                logging.info(f"traffic from {src_port} to {dst_port}: {queue} ")
                pkt = self._build_udp_pkt(
                    eth_src=src_mac, eth_dst=forward_dst_mac,
                    ip_src=self.src_ips[i], ip_dst=self.dst_ips[i],
                    dscp=queue, ttl=ttl, is_ipv6=is_ipv6
                )
                pkts_dict[src_port].append(pkt)
                if self.bidirection:
                    reverse_dst_mac = self._get_target_dest_mac(dst_port)
                    print(f"traffic from {dst_port} to {src_port}: {queue} ")
                    logging.info(f"traffic from {dst_port} to {src_port}: {queue} ")
                    pkt = self._build_udp_pkt(
                        eth_src=dst_mac, eth_dst=reverse_dst_mac,
                        ip_src=self.dst_ips[i], ip_dst=self.src_ips[i],
                        dscp=queue, ttl=ttl, is_ipv6=is_ipv6
                    )
                    pkts_dict[dst_port].append(pkt)

        start = time.time()
        logging.info("Start to send the background traffic")
        print("Start to send the background traffic")
        timeout = 500
        pkt_count_in_batch = 100
        while True:
            for port, pkts in pkts_dict.items():
                for pkt in pkts:
                    sent_count = 0
                    """
                    Randomize the sport/dport to add entropy to the packets so that
                    the traffic can be hashed to different egress ports.
                    This is to ensure all the LAG members in the LAG take traffic.
                    """
                    while sent_count < self.pkt_count:
                        pkt['UDP'].sport = random.randint(1, 65535)
                        pkt['UDP'].dport = random.randint(1, 65535)
                        send_packet(self, port, pkt, pkt_count_in_batch)
                        sent_count += pkt_count_in_batch

            now = time.time()
            if now - start > timeout:
                break
