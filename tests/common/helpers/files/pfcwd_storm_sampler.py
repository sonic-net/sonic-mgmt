#!/usr/bin/env python3
"""
DUT side of pfc_burst_storm.StormSampler, run with sudo until a deadline: pfcwd_storm_sampler.py <spec> <deadline>.

Every count_gap_s, each queue's watchdog counts from COUNTERS_DB: "C <start> <end> <detected,...> <restored,...>".
In a thread of its own, each port's PFC RX read from the chip through one long-lived shell in syncd:
"R <port index> <sent> <returned> <the read's output as JSON, or - when it is unchanged>", every rx_gap_s.
spec (JSON): {"ports": [{"queue_key": ..., "cmd": in-syncd read or null}], "count_gap_s", "rx_gap_s"}.
"""
import json
import subprocess
import sys
import threading
import time

from swsscommon.swsscommon import SonicV2Connector

# The last argument names the shell, so the teardown can find it.
SYNCD_SHELL = ["docker", "exec", "-i", "syncd", "sh", "-s", "pfcwd_storm_sampler"]
LOCK = threading.Lock()


def emit(line):
    with LOCK:
        print(line, flush=True)


def read_rx(reads, until, gap_s):
    shell = subprocess.Popen(SYNCD_SHELL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, bufsize=1)
    last = {}
    try:
        while time.time() < until:
            for index, cmd in reads:
                sent = time.time()
                shell.stdin.write(cmd + "; echo; echo __END__\n")
                shell.stdin.flush()
                lines = []
                for line in shell.stdout:
                    if line.strip().endswith("__END__"):
                        break
                    lines.append(line.strip())
                else:
                    return    # the shell went away
                out = "\n".join(line for line in lines if line)
                emit("R %d %.4f %.4f %s" % (index, sent, time.time(), "-" if last.get(index) == out else
                                            json.dumps(out)))
                last[index] = out
            # Leaves the diag shell free between reads for the watchdog and the test's own reads.
            time.sleep(gap_s)
    finally:
        try:
            shell.stdin.close()
            shell.wait(timeout=5)
        except Exception:
            shell.kill()


def main():
    with open(sys.argv[1]) as spec_file:
        spec = json.load(spec_file)
    until = float(sys.argv[2])
    keys = [port["queue_key"] for port in spec["ports"]]
    reads = [(index, port["cmd"]) for index, port in enumerate(spec["ports"]) if port.get("cmd")]
    reader = None
    if reads:
        reader = threading.Thread(target=read_rx, args=(reads, until, spec["rx_gap_s"]))
        reader.start()
    db = SonicV2Connector(use_unix_socket_path=True)
    db.connect(db.COUNTERS_DB)
    while time.time() < until:
        start = time.time()
        detected = [db.get(db.COUNTERS_DB, key, "PFC_WD_QUEUE_STATS_DEADLOCK_DETECTED") or "0" for key in keys]
        restored = [db.get(db.COUNTERS_DB, key, "PFC_WD_QUEUE_STATS_DEADLOCK_RESTORED") or "0" for key in keys]
        emit("C %.4f %.4f %s %s" % (start, time.time(), ",".join(detected), ",".join(restored)))
        time.sleep(spec["count_gap_s"])
    if reader:
        reader.join(timeout=10)


if __name__ == "__main__":
    main()
