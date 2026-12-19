import binascii
import json
import argparse
import os.path
from collections import defaultdict
import logging
import pickle
import scapy.all as scapy
import ipaddress
scapy.MTU = 1280
scapy.conf.use_pcap = True
# Callers: Expect to wait 10-15 seconds here, as scapy reinitializes everything to use libpcap
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# On a MACsec link the DUT's ARP/ND request arrives as an 0x88E5 frame the
# kernel cannot read. The docker-ptf codec plus the keys the harness pickles
# to the PTF let the responder decrypt the request and answer on the DUT's SA.
try:
    import ptf_macsec
except ImportError:
    ptf_macsec = None

ETH_P_MACSEC = 0x88E5
# Encrypted ARP/ND requests are at most ~120 B; larger encrypted frames on
# the port never reach the responder.
MACSEC_REQUEST_MAX_LEN = 160


# Canonical default config path for the arp_responder helper. Kept in lock-step
# with tests.common.helpers.constants.ARP_RESPONDER_DEFAULT_CONFIG; we don't
# import that here because this script is distributed to and executed inside
# the PTF container, where the sonic-mgmt test tree is not on sys.path.
DEFAULT_CONFIG_PATH = '/tmp/from_t1.json'


def ptf_port_index(iface):
    """PTF port index of a container interface ('eth9' -> 9), None otherwise."""
    return int(iface[3:]) if iface.startswith("eth") and iface[3:].isdigit() else None


class MacsecCodec(object):
    """Encrypt and decrypt per PTF port with the keys in the harness pickle.

    The pickle holds the MACSEC_INFO tuple ptf_macsec documents, keyed by PTF
    port index. It is re-read whenever its mtime changes, so an MKA rekey the
    harness picks up reaches a running responder. A port with no entry is
    cleartext. The PN starts at the pickled value; the DUT accepts PTF's PNs
    wherever they fall (the always-on topology runs with replay protection off).
    """

    def __init__(self, path):
        self.path = path
        self.mtime = None
        self.tx = {}
        self.rx = {}
        self.next_pn = {}

    def refresh(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            mtime = None
        if mtime == self.mtime:
            return
        self.mtime = mtime
        tx, rx, next_pn = {}, {}, {}
        if mtime is not None:
            # A bad pickle must not take the cleartext ports down with it: keep
            # serving the last good keys and try again on the next rewrite.
            try:
                with open(self.path, "rb") as f:
                    infos = pickle.load(f, encoding="bytes")
                for port, info in infos.items():
                    if not (isinstance(info, (tuple, list)) and len(info) == 12 and isinstance(info[-1], int)):
                        continue
                    # ptf_macsec builds its SA bundles from this module-level table.
                    ptf_macsec.MACSEC_INFOS[port] = info
                    tx[port] = ptf_macsec._build_tx_sa(port)
                    rx[port] = ptf_macsec._build_rx_sa(port)
                    next_pn[port] = max(info[-1], 1)   # PN 0 is reserved
            except Exception as e:
                logging.error("arp_responder: cannot load MACsec keys from %s: %r", self.path, e)
                return
        self.tx, self.rx, self.next_pn = tx, rx, next_pn

    def has(self, port):
        return port in self.tx

    def decap(self, port, wire):
        return ptf_macsec._decap(self.rx[port], wire)

    def encap(self, port, eth_bytes):
        pn = self.next_pn[port]
        self.next_pn[port] = pn + 1
        return ptf_macsec._encap(self.tx[port], eth_bytes, pn)


class ARPResponder(object):
    ARP_OP_REQUEST = 1
    ip_sets = {}
    sockets = {}
    codec = None

    @staticmethod
    def action(packet):
        packet = ARPResponder.decrypt(packet)
        if packet is None:
            return
        if "ARP" in packet:  # IPv4
            return ARPResponder.reply_to_arp(packet)
        elif "ICMPv6ND_NS" in packet and "ICMPv6NDOptSrcLLAddr" in packet:  # IPv6
            return ARPResponder.reply_to_ndp(packet)
        else:
            # Handle other Ethernet types
            pass

    @staticmethod
    def decrypt(packet):
        """The cleartext frame behind a MACsec one, or None if it is not ours."""
        if scapy.Ether not in packet or packet[scapy.Ether].type != ETH_P_MACSEC:
            return packet
        codec, port = ARPResponder.codec, ptf_port_index(packet.sniffed_on)
        if codec is None:
            return None
        codec.refresh()
        if not codec.has(port):
            return None
        plain, ok = codec.decap(port, bytes(packet))
        if not ok:
            return None
        inner = scapy.Ether(plain)
        inner.sniffed_on = packet.sniffed_on
        inner.macsec_rx = True
        return inner

    @staticmethod
    def send(interface, pkt, request):
        """Answer the way the request came: encrypted only for a MACsec request,
        so a port whose keys are stale in the pickle still gets clear replies."""
        codec, port = ARPResponder.codec, ptf_port_index(interface)
        if getattr(request, "macsec_rx", False) and codec is not None and codec.has(port):
            pkt = scapy.Raw(codec.encap(port, bytes(pkt)))
        scapy.sendp(pkt, socket=ARPResponder.sockets[interface])

    @staticmethod
    def reply_to_arp(data):
        remote_mac = data["ARP"].hwsrc
        remote_ip = data["ARP"].psrc
        request_ip = data["ARP"].pdst
        op_type = data["ARP"].op

        # Don't send ARP response if the ARP op code is not request
        if op_type != ARPResponder.ARP_OP_REQUEST:
            return

        interface = data.sniffed_on
        if interface not in ARPResponder.ip_sets:
            return
        if request_ip not in ARPResponder.ip_sets[interface]:
            return

        if 'vlan' in ARPResponder.ip_sets[interface]:
            vlan_list = ARPResponder.ip_sets[interface]['vlan']
        else:
            vlan_list = [None]

        for vlan_id in vlan_list:
            arp_reply = ARPResponder.generate_arp_reply(ARPResponder.ip_sets[interface][request_ip],
                                                        remote_mac, request_ip, remote_ip, vlan_id)
            ARPResponder.send(interface, arp_reply, data)

    @staticmethod
    def reply_to_ndp(data):
        remote_mac = data["ICMPv6NDOptSrcLLAddr"].lladdr
        remote_ip = data["IPv6"].src
        request_ip = data["ICMPv6ND_NS"].tgt

        interface = data.sniffed_on
        if interface not in ARPResponder.ip_sets:
            return
        if request_ip not in ARPResponder.ip_sets[interface]:
            return

        ndp_reply = ARPResponder.generate_neigh_adv(ARPResponder.ip_sets[interface][request_ip],
                                                    remote_mac, request_ip, remote_ip)
        ARPResponder.send(interface, ndp_reply, data)

    @staticmethod
    def generate_arp_reply(local_mac, remote_mac, local_ip, remote_ip, vlan_id):
        l2 = scapy.Ether(dst=remote_mac, src=local_mac, type=(0x8100 if vlan_id else 0x0806))
        l3 = scapy.ARP(op=2, hwsrc=local_mac, psrc=local_ip, hwdst=remote_mac, pdst=remote_ip)
        if vlan_id:
            l2 /= scapy.Dot1Q(vlan=vlan_id, type=0x0806)

        return l2 / l3

    @staticmethod
    def generate_neigh_adv(local_mac, remote_mac, target_ip, remote_ip):
        neigh_adv_pkt = scapy.Ether(src=local_mac, dst=remote_mac)
        neigh_adv_pkt /= scapy.IPv6(src=target_ip, dst=remote_ip)
        neigh_adv_pkt /= scapy.ICMPv6ND_NA(tgt=target_ip, R=0, S=1, O=1)
        neigh_adv_pkt /= scapy.ICMPv6NDOptDstLLAddr(lladdr=local_mac)

        return neigh_adv_pkt


def parse_args():
    parser = argparse.ArgumentParser(description='ARP autoresponder')
    parser.add_argument('--conf', '-c', type=str, dest='conf',
                        default=DEFAULT_CONFIG_PATH, help='path to json file with configuration')
    parser.add_argument('--extended', '-e', action='store_true',
                        dest='extended', default=False, help='enable extended mode')
    parser.add_argument('--macsec-info', type=str, dest='macsec_info',
                        default=ptf_macsec.MACSEC_INFO_FILE if ptf_macsec else None,
                        help='MACsec key pickle written by the harness; ports listed in it are answered encrypted')
    parser.add_argument('--ready-file', type=str,
                        help='create this file when packet capture is ready')
    args = parser.parse_args()

    return args


def main():
    args = parse_args()

    if not os.path.exists(args.conf):
        print(("Can't find file %s" % args.conf))
        return

    with open(args.conf) as fp:
        data = json.load(fp)

    # generate ip_sets. every ip address will have it's own uniq mac address
    ip_sets = {}
    sockets = {}
    inverse_sockets = {}
    for iface, ip_dict in list(data.items()):
        vlan = None
        iface = str(iface)
        if iface.find('@') != -1:
            iface, vlan = iface.split('@')
            vlan_tag = int(vlan)
        if iface not in ip_sets:
            ip_sets[iface] = defaultdict(list)
        if args.extended:
            for ip, mac in list(ip_dict.items()):
                ip_sets[iface][str(ip)] = binascii.unhexlify(str(mac))
        else:
            for ip in ip_dict:
                ip_sets[iface][str(ip)] = scapy.get_if_hwaddr(iface)
        if vlan is not None:
            ip_sets[iface]['vlan'].append(vlan_tag)

    codec = None
    if ptf_macsec is not None and args.macsec_info:
        codec = MacsecCodec(args.macsec_info)
        codec.refresh()

    for iface in ip_sets:
        arp_filter_entries = []
        icmp_filter_entries = []
        for ip in ip_sets[iface]:
            if ip == 'vlan':
                continue
            ip_address = ipaddress.ip_address(ip)
            if ip_address.version == 4:
                arp_filter_entries.append(f'arp[24:4] = 0x{int.from_bytes(ip_address.packed, "big"):0x}')  # noqa: E231
            else:
                ipv6_address_integer = int.from_bytes(ip_address.packed, "big")
                # libpcap on Buster doesn't support looking into ICMPv6 header directly, so look from the IPv6 header
                # instead. When the PTF container is upgraded to Bullseye or newer, then the commented filter syntax
                # below can be used instead.
                #
                # icmp_filter_entries.append(f'icmp6[20:4] = 0x{ipv6_address_integer & 0xffffffff:0x}')  # noqa: E231
                icmp_filter_entries.append(f'ip6[60:4] = 0x{ipv6_address_integer & 0xffffffff:0x}')  # noqa: E231
        if len(arp_filter_entries) > 0 and len(icmp_filter_entries) > 0:
            pcap_filter = f"(arp and ({' or '.join(arp_filter_entries)})) or " + \
                f"(icmp6 and ({' or '.join(icmp_filter_entries)}))"
        elif len(arp_filter_entries) > 0:
            pcap_filter = f"arp and ({' or '.join(arp_filter_entries)})"
        elif len(icmp_filter_entries) > 0:
            pcap_filter = f"icmp6 and ({' or '.join(icmp_filter_entries)})"

        # Admitted whenever a codec exists, not only for ports keyed now: keys
        # written later (ptf_runner, a rekey) then reach the running responder.
        if codec is not None and ptf_port_index(iface) is not None:
            pcap_filter = "({}) or (ether proto 0x{:x} and less {})".format(
                pcap_filter, ETH_P_MACSEC, MACSEC_REQUEST_MAX_LEN)

        sockets[iface] = scapy.conf.L2socket(iface=iface, filter=pcap_filter)
        inverse_sockets[sockets[iface]] = iface

    ARPResponder.ip_sets = ip_sets
    ARPResponder.sockets = sockets
    ARPResponder.codec = codec

    def notify_ready():
        if args.ready_file:
            with open(args.ready_file, 'w'):
                pass

    try:
        scapy.sniff(prn=ARPResponder.action, opened_socket=inverse_sockets, store=False,
                    started_callback=notify_ready)
    finally:
        if args.ready_file:
            try:
                os.remove(args.ready_file)
            except FileNotFoundError:
                pass


if __name__ == '__main__':
    main()
