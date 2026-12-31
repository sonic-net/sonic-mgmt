"""
PFC storms for the PFC watchdog tests: timed storms of an exact length from a SONiC fanout's CPU (pfc_gen.py's paced
mode), whether one reached the DUT whole, and a DUT-side sampler that times them.
"""
import json
import logging
import math
import os
import time

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import redis_hget
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

BURST_SCRIPT = "pfc_gen.py"
# The pause a max-quanta frame holds, in bits of line rate. Three frames per pause ride out a stall of two frames.
PAUSE_BITS = 65535 * 512
FRAMES_PER_PAUSE = 3
# The fanout's send path stalls now and then, so a storm that lapsed is sent again.
STORM_TRIES = 20
RESTORE_TIMEOUT = 60
SAMPLER_SCRIPT = "pfcwd_storm_sampler.py"
PFC_RX_READ_TIMEOUT_S = 2


def deploy_burst_sender(fanout):
    """Copy pfc_gen.py into a directory of this run's own on the fanout, which other testbeds may share."""
    if "_pfc_burst_dir" not in fanout.__dict__:
        fanout.__dict__["_pfc_burst_dir"] = fanout.shell("mktemp -d /tmp/pfc_burst.XXXXXX")["stdout"].strip()
    fanout.copy(src=os.path.join(os.path.dirname(os.path.realpath(__file__)), BURST_SCRIPT),
                dest=fanout.__dict__["_pfc_burst_dir"] + "/")


def burst_script(fanout):
    """The path of the pfc_gen.py deploy_burst_sender put on the fanout."""
    pytest_assert("_pfc_burst_dir" in fanout.__dict__, "deploy_burst_sender({}) first".format(fanout.hostname))
    return "{}/{}".format(fanout.__dict__["_pfc_burst_dir"], BURST_SCRIPT)


def remove_burst_sender(fanout):
    """Remove deploy_burst_sender's directory from the fanout."""
    path = fanout.__dict__.pop("_pfc_burst_dir", None)
    if path:
        fanout.shell("rm -rf {}".format(path), module_ignore_errors=True)


def stop_burst_sender(fanout, fanout_ports):
    """Stop paced pfc_gen.py storms on these fanout ports only: other testbeds may share the fanout."""
    for port in fanout_ports:
        fanout.shell("sudo pkill -f '{} --duration-ms .* --interface {}( |$)'".format(
            BURST_SCRIPT.replace(".", "[.]"), port), module_ignore_errors=True)


def _cpus(spec):
    cpus = set()
    for part in spec.strip().split(","):
        low, _, high = part.partition("-")
        if low.isdigit():
            cpus.update(range(int(low), int(high or low) + 1))
    return cpus


def sender_cpus(fanout):
    """
    One CPU per fanout core that takes none of the Broadcom ASIC driver's ('bde') interrupts, highest first; CPU 0
    is left out. Skips on a fanout without that driver, where the ASIC's cores are not known.
    """
    out = fanout.shell("grep -iE 'bde' /proc/interrupts; sleep 1; echo ---; grep -iE 'bde' /proc/interrupts; "
                       "echo ---; cat /sys/devices/system/cpu/cpu*/topology/thread_siblings_list",
                       module_ignore_errors=True)["stdout"]
    first, second, siblings = out.split("---")
    if not first.strip():
        pytest.skip("{} has no Broadcom ASIC driver ('bde') interrupts, so the cores to send storms from are not "
                    "known".format(fanout.hostname))
    busy = {0}
    for line_a, line_b in zip(first.strip().splitlines(), second.strip().splitlines()):
        counts_a, counts_b = line_a.split()[1:], line_b.split()[1:]
        busy.update(cpu for cpu, (a, b) in enumerate(zip(counts_a, counts_b))
                    if a.isdigit() and b.isdigit() and int(b) > int(a))
    cores = {frozenset(_cpus(line)) for line in siblings.split() if _cpus(line)}
    free = sorted((core for core in cores if not core & busy), key=max, reverse=True)
    pytest_assert(free, "no fanout core is free of the ASIC interrupt to send storms from")
    return [max(core) for core in free]


class PfcBurstSender(object):
    """Sends storms of a given length on one fanout interface, pinned to one CPU at real-time priority."""

    def __init__(self, fanout, fanout_port, speed_mbps, priority, cpu):
        self.fanout, self.fanout_port, self.priority, self.cpu = fanout, fanout_port, priority, cpu
        self.max_gap_us = PAUSE_BITS / float(speed_mbps)
        self.fps = int(math.ceil(FRAMES_PER_PAUSE * 1e6 / self.max_gap_us))

    def cmd(self, length_ms):
        return "sudo taskset -c {} chrt -f 99 python3 {} --duration-ms {} --fps {} --max-gap-us {} -p {} -t 65535 " \
               "--interface {}".format(self.cpu, burst_script(self.fanout), length_ms, self.fps, self.max_gap_us,
                                       1 << int(self.priority), self.fanout_port)

    def send(self, length_ms):
        """One storm, waited for; returns pfc_gen.py's report: frames sent, longest gap, gaps over a pause."""
        result = self.fanout.shell(self.cmd(length_ms), module_ignore_errors=True)
        lines = [line for line in result["stdout"].splitlines() if line.startswith("{")]
        report = json.loads(lines[-1]) if result["rc"] == 0 and len(lines) == 1 else {}
        pytest_assert("sent" in report, "the fanout's storm sender failed: rc {}, {}".format(
            result["rc"], (result["stderr"] or result["stdout"]).strip()[-300:]))
        return report


def storm_whole(platform, before, after, report):
    """
    The storm reached the DUT as one pause: every frame counted ({"rx": ...} before and after), and where the
    chip counts XON-to-XOFF transitions ({"on2off": ...}) exactly one, else no gap longer than a pause.
    """
    if after["rx"] - before["rx"] != report["sent"]:
        return False
    if platform.counts_xoff_transitions and before.get("on2off") is not None and after.get("on2off") is not None:
        return after["on2off"] - before["on2off"] == 1
    return report["long_gaps"] == 0


def storm_counts(duthost, queue_key):
    """(detected, restored): the watchdog's storm counts for a COUNTERS_DB queue key."""
    return tuple(int(redis_hget(duthost, "COUNTERS_DB", queue_key, "PFC_WD_QUEUE_STATS_DEADLOCK_" + name) or 0)
                 for name in ("DETECTED", "RESTORED"))


def wait_storms_restored(duthost, queue_keys, timeout=RESTORE_TIMEOUT):
    """Every storm the watchdog detected on the queues (COUNTERS_DB keys) has restored."""
    last = {}

    def closed():
        last.update({key: storm_counts(duthost, key) for key in queue_keys})
        return all(detected == restored for detected, restored in last.values())
    pytest_assert(wait_until(timeout, 1, 0, closed), "a detected storm did not restore, (detected, restored): "
                  "{}".format(last))


def timed_storm(platform, sender, length_ms, snapshot, closed, label, tries=STORM_TRIES, pfc_settle_s=0,
                counts_settle_s=0, sampler=None, sample_secs=0, never_declared=False):
    """
    Send length_ms storms until one reaches the DUT whole; returns (before, after, report, samples). never_declared
    fails on a lapsed storm that was declared.
    """
    for attempt in range(tries):
        before = snapshot(True)
        if sampler is not None:
            sampler.start(length_ms / 1000.0 + sample_secs + 1)
        report = sender.send(length_ms)
        time.sleep(pfc_settle_s)
        after = snapshot(True)
        # The watchdog's counts settle later than the PFC counters.
        time.sleep(counts_settle_s)
        after.update(snapshot(False))
        samples = sampler.read(length_ms / 1000.0 + sample_secs + 2) if sampler is not None else None
        if storm_whole(platform, before, after, report):
            break
        detected = after["detected"] - before["detected"]
        logger.warning("storm %d of %s ms on %s was not continuous: %s, rx +%d, on2off %s -> %s, declared %d",
                       attempt + 1, length_ms, label, report, after["rx"] - before["rx"], before.get("on2off"),
                       after.get("on2off"), detected)
        pytest_assert(not (never_declared and detected), "a {} ms storm on {} was declared {} times even though it "
                      "lapsed, so it was shorter still: {}".format(length_ms, label, detected, report))
        closed()
    else:
        pytest.fail("the fanout sent no continuous {} ms storm to {} in {} tries; the storm results would be "
                    "meaningless".format(length_ms, label, tries))
    return before, after, report, samples


def chip_pfc_rx_cmd(platform, duthost, port, timeout_s=PFC_RX_READ_TIMEOUT_S):
    """
    The command a shell in syncd runs to read the port's PFC RX from the chip, or None where the platform has no
    such read. Fails where it has one but finds no ASIC port for the port.
    """
    asic_port = platform.asic_port_id(duthost, port)
    cmd = platform.pfc_rx_cmd(asic_port, in_syncd=True, timeout_s=timeout_s)
    pytest_assert(cmd is None or asic_port is not None, "{}: no ASIC port found for {}, so its PFC counters cannot "
                  "be read from the chip".format(duthost.hostname, port))
    return cmd


class StormSampler(object):
    """
    files/pfcwd_storm_sampler.py on the DUT: each port's watchdog counts, and its PFC RX from the chip where it has
    a read command (chip_pfc_rx_cmd), timed on the DUT's clock.
    """
    SCRIPT = "/tmp/" + SAMPLER_SCRIPT
    SPEC = "/tmp/pfcwd_storm_sampler.json"
    SAMPLES = "/tmp/pfcwd_storm_samples.txt"

    def __init__(self, duthost, platform, priority, ports, count_gap_s=0.005, rx_gap_s=0.02):
        """ports: [{"queue_key": COUNTERS_DB key, "cmd": chip PFC RX read or None}]."""
        self.duthost, self.platform, self.priority, self.ports = duthost, platform, priority, ports
        self.spec = {"ports": ports, "count_gap_s": count_gap_s, "rx_gap_s": rx_gap_s}

    def deploy(self):
        self.duthost.copy(src=os.path.join(os.path.dirname(os.path.realpath(__file__)), "files", SAMPLER_SCRIPT),
                          dest=self.SCRIPT)
        self.duthost.copy(content=json.dumps(self.spec), dest=self.SPEC)

    def start(self, seconds):
        """Sample for at least that long from now, in the background (whole seconds, rounded up)."""
        self.duthost.shell("nohup sudo python3 {} {} $(( $(date +%s) + {} )) > {} 2>&1 &".format(
            self.SCRIPT, self.SPEC, int(math.ceil(seconds)) + 1, self.SAMPLES))

    def stop(self):
        # The bracket keeps this command's own shell out of the match.
        self.duthost.shell("sudo pkill -f '[p]fcwd_storm_sampler'", module_ignore_errors=True)

    def read(self, seconds):
        """
        Once the sampler is done (within seconds + 20): {"counts": [(start, end, [detected], [restored])],
        "rx": per port [(sent, returned, rx)]}, rx parsed by the platform; a read it cannot parse is left out.
        """
        pytest_assert(wait_until(seconds + 20, 1, 0, lambda: self.duthost.shell(
            "pgrep -f '[p]fcwd_storm_sampler.py'", module_ignore_errors=True)["rc"] != 0),
            "the DUT's storm sampler did not finish within {:.0f} s".format(seconds + 20))
        out = self.duthost.shell("cat {}".format(self.SAMPLES), module_ignore_errors=True)["stdout"]
        samples = {"counts": [], "rx": [[] for _ in self.ports]}
        current = [None] * len(self.ports)
        for line in out.splitlines():
            fields = line.split()
            try:
                if len(fields) >= 5 and fields[0] == "R":
                    index = int(fields[1])
                    if fields[4] != "-":
                        counters = self.platform.parse_pfc_rx(json.loads(line.split(None, 4)[4]), self.priority)
                        current[index] = counters["rx"] if counters else None
                    if current[index] is not None:
                        samples["rx"][index].append((float(fields[2]), float(fields[3]), current[index]))
                elif len(fields) == 5 and fields[0] == "C":
                    samples["counts"].append((float(fields[1]), float(fields[2]),
                                              [int(c) for c in fields[3].split(",")],
                                              [int(c) for c in fields[4].split(",")]))
            except (ValueError, IndexError):
                # the line the sampler was writing when it was stopped
                logger.info("skipping a partial sample line: %r", line)
        return samples

    def remove(self):
        self.stop()
        self.duthost.shell("rm -f {} {} {}".format(self.SCRIPT, self.SPEC, self.SAMPLES), module_ignore_errors=True)
