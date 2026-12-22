import logging
import struct
import dpkt
from dpkt.utils import mac_to_str
from scapy.all import PcapReader

from tests.common.snappi_tests.pfc_packet import PFCPacket
from tests.common.snappi_tests.cisco_pfc_packet import CiscoPFCPacket

PCAP_MAGIC_STANDARD = b'\xd4\xc3\xb2\xa1'   # little-endian standard pcap
PCAP_MAGIC_STANDARD_BE = b'\xa1\xb2\xc3\xd4'  # big-endian standard pcap
PCAP_MAGIC_NSEC = b'\x4d\x3c\xb2\xa1'         # little-endian nanosecond pcap
PCAP_MAGIC_NSEC_BE = b'\xa1\xb2\x3c\x4d'      # big-endian nanosecond pcap
PCAPNG_BT_PB = 2    # pcapng (obsolete) Packet Block
PCAPNG_BT_EPB = 6   # pcapng Enhanced Packet Block


def _open_pcap_reader(f):
    """Return the appropriate dpkt reader for pcap or pcapng files."""
    magic = f.read(4)
    f.seek(0)
    if magic in (PCAP_MAGIC_STANDARD, PCAP_MAGIC_STANDARD_BE,
                 PCAP_MAGIC_NSEC, PCAP_MAGIC_NSEC_BE):
        return dpkt.pcap.Reader(f)
    return dpkt.pcapng.Reader(f)


logger = logging.getLogger(__name__)

PFC_MAC_CONTROL_CODE = 0x8808
PFC_DEST_MAC = "01:80:c2:00:00:01"


def validate_pfc_frame(pfc_pcap_file, SAMPLE_SIZE=15000, UTIL_THRESHOLD=0.8, peer_mac_addr=None):
    """
    Validate PFC frame by checking the CBFC opcode, class enable vector and class pause times.

    Args:
        pfc_cap: PFC pcap file
        SAMPLE_SIZE: number of packets to sample
        UTIL_THRESHOLD: threshold for PFC utilization to check if enough PFC frames were sent
        peer_mac_addr: optional peer MAC address to validate source MAC

    Returns:
        True if valid PFC frame, False otherwise
    """
    logger.info("Validating PFC frames in capture file '{}' (sample size {}, util threshold {})"
                .format(pfc_pcap_file, SAMPLE_SIZE, UTIL_THRESHOLD))
    f = open(pfc_pcap_file, "rb")
    pcap = _open_pcap_reader(f)
    seen_non_zero_cev = False  # Flag for checking if any PFC frame has non-zero class enable vector

    curPktCount = 0
    curPFCPktCount = 0
    for _, buf in pcap:
        if curPktCount >= SAMPLE_SIZE:
            break
        eth = dpkt.ethernet.Ethernet(buf)
        if eth.type == PFC_MAC_CONTROL_CODE:
            dest_mac = mac_to_str(eth.dst)
            if dest_mac.lower() != PFC_DEST_MAC:
                logger.info("PFC frame {} has destination MAC {}, expected {}"
                            .format(curPktCount, dest_mac, PFC_DEST_MAC))
                return False, "Destination MAC address is not 01:80:c2:00:00:01"
            if peer_mac_addr:
                src_mac = mac_to_str(eth.src)
                if src_mac.lower() != peer_mac_addr.lower():
                    return False, "Source MAC address is not the peer's mac address"
            pfc_packet = PFCPacket(pfc_frame_bytes=bytes(eth.data))
            if not pfc_packet.is_valid():
                logger.info("PFC frame {} is not valid. Please check the capture file.".format(curPktCount))
                return False, "PFC frame is not valid"
            cev = [int(i) for i in pfc_packet.class_enable_vec]
            cev_nonzero = sum(cev) > 0
            # Per-frame detail at debug level so a 15k-packet sample does not flood the log.
            logger.debug("PFC frame {} valid: dst_mac={}, cbfc_opcode={}, class_enable_vec={}, class_pause_times={}"
                         .format(curPktCount, dest_mac, hex(pfc_packet.cbfc_opcode),
                                 pfc_packet.class_enable_vec, pfc_packet.class_pause_times))
            if cev_nonzero and not seen_non_zero_cev:
                logger.info("First PFC frame with non-zero class enable vector at packet {}: "
                            "class_enable_vec={}, class_pause_times={}"
                            .format(curPktCount, pfc_packet.class_enable_vec, pfc_packet.class_pause_times))
            seen_non_zero_cev = seen_non_zero_cev or cev_nonzero
            curPFCPktCount += 1
        curPktCount += 1

    logger.info("Scanned {} packets, found {} valid PFC frame(s); non-zero class enable vector seen: {}"
                .format(curPktCount, curPFCPktCount, seen_non_zero_cev))

    if not seen_non_zero_cev:
        logger.info("No PFC frames with non-zero class enable vector found in the capture file.")
        return False, "No PFC frames with non-zero class enable vector found"

    f.close()
    pfc_util = curPktCount / SAMPLE_SIZE

    if curPktCount == 0:
        logger.info("No PFC frames found in the capture file.")
        return False, "No PFC frames found in the capture file"
    elif pfc_util < UTIL_THRESHOLD:
        logger.info("PFC utilization {:.2f} is below threshold {}. Please check the capture file."
                    .format(pfc_util, UTIL_THRESHOLD))
        return False, "PFC utilization is too low"

    logger.info("PFC frame validation passed: {} valid PFC frame(s), utilization {:.2f} (threshold {})"
                .format(curPFCPktCount, pfc_util, UTIL_THRESHOLD))
    return True, None


def validate_pfc_frame_cisco(pfc_pcap_file, SAMPLE_SIZE=15000, UTIL_THRESHOLD=0.8, peer_mac_addr=None):
    """
    Validate PFC frame by checking the CBFC opcode, class enable vector and class pause times.

    Args:
        pfc_cap: PFC pcap file
        SAMPLE_SIZE: number of packets to sample
        UTIL_THRESHOLD: threshold for PFC utilization to check if enough PFC frames were sent

    Returns:
        True if valid PFC frame, False otherwise
    """
    f = open(pfc_pcap_file, "rb")
    pcap = dpkt.pcapng.Reader(f)
    seen_non_zero_cev = False  # Flag for checking if any PFC frame has non-zero class enable vector

    curPktCount = 0
    curPFCXoffPktCount = 0
    for _, buf in pcap:
        if curPFCXoffPktCount >= SAMPLE_SIZE:
            break
        eth = dpkt.ethernet.Ethernet(buf)
        if eth.type == PFC_MAC_CONTROL_CODE:
            dest_mac = mac_to_str(eth.dst)
            if dest_mac.lower() != PFC_DEST_MAC:
                return False, "Destination MAC address is not 01:80:c2:00:00:01"
            if peer_mac_addr:
                src_mac = mac_to_str(eth.src)
                if src_mac.lower() != peer_mac_addr:
                    return False, "Source MAC address is not the peer's mac address"
            pfc_packet = CiscoPFCPacket(pfc_frame_bytes=bytes(eth.data))
            if not pfc_packet.is_valid():
                logger.info("PFC frame {} is not valid. Please check the capture file.".format(curPktCount))
                return False, "PFC frame is not valid"
            cev = [int(i) for i in pfc_packet.class_enable_vec]
            seen_non_zero_cev = True if sum(cev) > 0 else seen_non_zero_cev
            if seen_non_zero_cev:
                curPFCXoffPktCount += 1
        curPktCount += 1

    if not seen_non_zero_cev:
        logger.info("No PFC frames with non-zero class enable vector found in the capture file.")
        return False, "No PFC frames with non-zero class enable vector found"

    f.close()
    pfc_util = curPktCount / SAMPLE_SIZE

    if curPktCount == 0:
        logger.info("No PFC frames found in the capture file.")
        return False, "No PFC frames found in the capture file"
    elif pfc_util < UTIL_THRESHOLD:
        logger.info("PFC utilization is too low. Please check the capture file.")
        return False, "PFC utilization is too low"

    return True, None


def _pcapng_ticks(pcap_file_name):
    """Raw integer timestamp of every packet block in a pcapng file, in file order.

    dpkt turns the 64-bit timestamp into float seconds using the interface's declared
    resolution. A float near 1e12 only steps in 1/4096 s, so with a tgen that writes
    nanosecond counts under a microsecond resolution, nearby packets collapse onto the
    same float timestamp. Integer counts keep the real spacing.
    """
    with open(pcap_file_name, "rb") as f:
        data = f.read()
    endian = '<' if data[8:12] == b'\x4d\x3c\x2b\x1a' else '>'  # SHB byte-order magic
    ticks = []
    off = 0
    while off + 12 <= len(data):
        blk_type, blk_len = struct.unpack_from(endian + 'II', data, off)
        if blk_len < 12:
            break
        if blk_type in (PCAPNG_BT_EPB, PCAPNG_BT_PB):  # the blocks dpkt yields packets from
            ts_high, ts_low = struct.unpack_from(endian + 'II', data, off + 12)
            ticks.append((ts_high << 32) | ts_low)
        off += blk_len
    return ticks


def get_ipv4_pkts(pcap_file_name, protocol_num=61, with_ts=False):
    """
    Get IPv4 packets from the pcap/pcapng file

    Args:
        pcap_file_name (str): name of the pcap/pcapng file to store captured packets
        protocol_num (int): protocol number to filter packets. See
                            https://en.wikipedia.org/wiki/List_of_IP_protocol_numbers
        with_ts (bool): return (capture timestamp, packet) tuples instead of packets. The
                        timestamp is the raw integer count from the capture, in capture ticks;
                        only differences between packets are meaningful.

    Returns:
        Captured IP packets (list)
    """
    f = open(pcap_file_name, "rb")
    pcap = dpkt.pcapng.Reader(f)
    ticks = _pcapng_ticks(pcap_file_name) if with_ts else None

    logger.info("Reading packets from pcap file -> {}".format(pcap_file_name))
    logger.info("Extracting ethernet frames from pcap file")

    ip_pkts = []
    for idx, (_, pkt) in enumerate(pcap):
        eth = dpkt.ethernet.Ethernet(pkt)
        if isinstance(eth.data, dpkt.ip.IP):
            if eth.data.p == protocol_num:
                ip_pkts.append((ticks[idx], eth.data) if with_ts else eth.data)

    return ip_pkts


def is_ecn_marked(ip_pkt):
    """
    Determine if an IP packet is ECN congestion marked

    Args:
        ip_pkt (obj): IP packet

    Returns:
        Return if the packet is ECN congestion marked (bool)
    """
    logger.debug("Checking if the packet is ECN congestion marked")
    return (ip_pkt.tos & 3) == 3


def validate_trim_pkt_dscp(pcap_file: str, expected_dscp: int, min_pct: float = 0.99) -> bool:
    """
    Validate that the outer IPv6 (SRV6 packet) DSCP value in > min_pct of packets
    matches the expected_dscp.

    Args:
        pcap_file (str): Path to pcapng file.
        expected_dscp (int): Expected DSCP value (0–63).
        min_pct (float): Minimum fraction of packets that must match (default 0.99).

    Returns:
        bool: True if DSCP matches in > min_pct of packets, else False.
    """
    total = 0
    matches = 0

    with PcapReader(pcap_file) as cap:
        for pkt in cap:
            raw = bytes(pkt)
            if len(raw) < 16:  # skip runt packets
                continue
            # Extract Traffic Class across bytes 14/15 of IPv6 header
            b0, b1 = raw[14], raw[15]
            traffic_class = ((b0 & 0x0F) << 4) | (b1 >> 4)
            dscp = traffic_class >> 2

            total += 1
            if dscp == expected_dscp:
                matches += 1

    if total == 0:
        return False

    logger.info(f"DSCP {expected_dscp} matches in {matches}/{total} packets ({matches/total:.2%})")
    return (matches / total) >= min_pct
