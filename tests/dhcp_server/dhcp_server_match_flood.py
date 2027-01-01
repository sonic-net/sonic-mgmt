"""DHCP DISCOVER flood generator, run on the PTF host by test_dhcp_server_match_stress.py.

Usage: python3 dhcp_server_match_flood.py <config.json>

The configuration lists the clients (interface, MAC, Option 60, expected addresses), the send rate,
the duration, the reply deadline and the drain time. Every DISCOVER has a unique transaction ID, and
replies are correlated by transaction ID and client hardware address. A reply counts as delivered only
when it arrives on the requesting client's interface. A JSON summary is printed.
"""
import json
import random
import sys
import time

from scapy.all import AsyncSniffer, BOOTP, DHCP, Ether, IP, UDP, conf, mac2str


def build_discover(mac, xid, opt60):
    options = [("message-type", "discover")]
    if opt60:
        options.append(("vendor_class_id", opt60.encode("utf-8")))
    options.append("end")
    return bytes(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") /
                 IP(src="0.0.0.0", dst="255.255.255.255") /
                 UDP(sport=68, dport=67) /
                 BOOTP(op=1, chaddr=mac2str(mac), xid=xid, flags=0x8000) /
                 DHCP(options=options))


def message_type(pkt):
    for option in pkt[DHCP].options:
        if isinstance(option, tuple) and option[0] == "message-type":
            return option[1]
    return None


def summarize(sent, replies, deadline):
    """Account each sent DISCOVER against the captured replies.

    sent holds (xid, client, sent_at); replies maps (xid, chaddr) to (time, yiaddr, message type, iface).
    Invalid or unexpected replies are errors on any interface, but delivery and latency require a valid
    OFFER on the client's own interface, so copies seen only on other ports do not hide a forwarding failure.
    """
    result = {"sent": len(sent), "offers": 0, "missing": 0, "late": 0,
              "wrong_pool": 0, "unexpected": 0, "latencies": [], "errors": []}
    for xid, client, sent_at in sent:
        client_replies = replies.get((xid, bytes(mac2str(client["mac"]))), [])
        expected = client.get("expect")
        if not expected:
            if client_replies:
                result["unexpected"] += 1
                result["errors"].append("unmatched {} got {}".format(client["mac"], client_replies[0][1]))
            continue
        invalid = [reply for reply in client_replies if reply[2] != 2 or reply[1] not in expected]
        if invalid:
            result["wrong_pool"] += 1
            result["errors"].append("{} with {} got type {} address {}".format(
                client["mac"], client.get("opt60"), invalid[0][2], invalid[0][1]))
        delivered = [reply for reply in client_replies if reply[3] == client["iface"] and reply not in invalid]
        if not delivered:
            result["missing"] += 1
            continue
        result["offers"] += 1
        latency = delivered[0][0] - sent_at
        result["latencies"].append(round(latency, 4))
        if not invalid and latency > deadline:
            result["late"] += 1
    result["errors"] = result["errors"][:20]
    return result


def main(config_path):
    with open(config_path) as config_file:
        config = json.load(config_file)
    clients = config["clients"]
    rate, duration = config["rate"], config["duration"]
    deadline, drain = config["deadline"], config["drain"]
    ifaces = sorted(set(client["iface"] for client in clients))
    sockets = {iface: conf.L2socket(iface=iface) for iface in ifaces}
    replies = {}

    def on_packet(pkt):
        if BOOTP not in pkt or pkt[BOOTP].op != 2 or DHCP not in pkt:
            return
        key = (pkt[BOOTP].xid, bytes(pkt[BOOTP].chaddr)[:6])
        replies.setdefault(key, []).append((time.time(), pkt[BOOTP].yiaddr, message_type(pkt), pkt.sniffed_on))

    sniffer = AsyncSniffer(iface=ifaces, filter="udp and (port 67 or port 68)", prn=on_packet, store=False)
    sniffer.start()
    time.sleep(2)

    sent = []
    xid_base = random.randint(1, 0x7fffffff)
    total = int(rate * duration)
    started = time.time()
    for index in range(total):
        target = started + float(index) / rate
        client = clients[index % len(clients)]
        xid = (xid_base + index) & 0xffffffff
        packet = build_discover(client["mac"], xid, client.get("opt60"))
        delay = target - time.time()
        if delay > 0:
            time.sleep(delay)
        sent_at = time.time()
        sockets[client["iface"]].send(packet)
        sent.append((xid, client, sent_at))
    send_elapsed = time.time() - started
    time.sleep(deadline + drain)
    sniffer.stop()
    for sock in sockets.values():
        sock.close()

    result = summarize(sent, replies, deadline)
    result["send_seconds"] = round(send_elapsed, 2)
    print(json.dumps(result))


if __name__ == "__main__":
    main(sys.argv[1])
