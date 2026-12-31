#!/usr/bin/env python3
"""Send HFT samples on a DUT whose ASIC does not support HFT.

This takes the place of the ASIC, its driver and orchagent: it writes the IPFIX template to STATE_DB, and multicasts one
sample of all counters in every interval. countersyncd reads the names of the generic netlink family and of its group
from /etc/sonic/constants.yml. The family VFS_DQUOT is part of the kernel and has fixed numbers. The kernel itself only
uses it for messages about disk quotas, which a DUT does not have.

Sample n has the timestamp n * interval, and its value of counter i is n * (i + 1). So tests can check every value.
"""
import argparse
import signal
import socket
import struct
import subprocess
import sys
import time

NETLINK_GENERIC = 16
VFS_DQUOT = 17  # Number of the family, and also of its only multicast group, "events"
SESSION = "HIGH_FREQUENCY_TELEMETRY_SESSION_TABLE|hft_generator|PORT"
SAI_OBJECT_TYPE_PORT = 1
OBSERVATION_TIME_NANOSECONDS = 325
TEMPLATE_SET, TEMPLATE = 2, 256


def ipfix(set_id, payload, sequence=0, seconds=0):
    """Return an IPFIX message with one set."""
    return struct.pack(">HHIIIHH", 10, 20 + len(payload), seconds, sequence, 1, set_id, 4 + len(payload)) + payload


def publish(redis_cli, ports, stats):
    """Write what orchagent writes when an HFT session starts."""
    fields = [(OBSERVATION_TIME_NANOSECONDS, 8)]
    fields += [(0x8000 | port, 8, SAI_OBJECT_TYPE_PORT << 16 | stat)
               for port in range(1, len(ports) + 1) for stat in stats]
    template = struct.pack(">HH", TEMPLATE, len(fields))
    template += b"".join(struct.pack(">HHI" if len(field) == 3 else ">HH", *field) for field in fields)
    subprocess.run(redis_cli + [
        "-x", "HSET", SESSION, "stream_status", "enabled", "session_type", "ipfix", "object_names", ",".join(ports),
        "object_ids", ",".join(str(port) for port in range(1, len(ports) + 1)), "session_config",
    ], input=ipfix(TEMPLATE_SET, template), stdout=subprocess.DEVNULL, check=True)


def send(args):
    interval = args.interval_us * 1000
    counters = len(args.ports) * len(args.stats)
    netlink = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
    sample = time.time_ns() // interval
    checked = 0
    while True:
        sample += 1
        time.sleep(max(0, sample * interval - time.time_ns()) / 1e9)
        if time.time() > checked + 1:
            # A restart of swss clears the table, and orchagent writes it again.
            checked = time.time()
            if subprocess.check_output(args.redis_cli + ["EXISTS", SESSION]).strip() == b"0":
                publish(args.redis_cli, args.ports, args.stats)
        values = struct.pack(f">{1 + counters}Q", sample * interval, *(sample * i for i in range(1, counters + 1)))
        message = ipfix(TEMPLATE, values, sample & 0xffffffff, sample * interval // 10**9)
        header = struct.pack("=IHHIIBBH", 20 + len(message), VFS_DQUOT, 0, 0, 0, 1, 1, 0)
        netlink.sendto(header + message, (0, 1 << (VFS_DQUOT - 1)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ports", required=True, type=lambda names: names.split(","))
    parser.add_argument("--stats", required=True, type=lambda ids: [int(stat) for stat in ids.split(",")])
    parser.add_argument("--interval-us", required=True, type=int)
    parser.add_argument("redis_cli", nargs=argparse.REMAINDER, help="command for STATE_DB")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())
    try:
        send(args)
    finally:
        subprocess.run(args.redis_cli + ["DEL", SESSION], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
