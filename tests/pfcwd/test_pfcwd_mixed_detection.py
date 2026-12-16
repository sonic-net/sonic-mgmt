"""
Ports with different PFC watchdog detection times, stormed at once, each declare inside the platform's window, before
and after one port's watchdog stops (docs/testplan/pfcwd/PFCWD_HW_RECOVERY.md, case 11). Each declaration is
bracketed: a storm just shorter than the window is not declared, one just longer is. The windows come from
tests/pfcwd/files/pfcwd_platform_values.yaml.
"""
import json
import logging
import math
import time

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.pfc_burst_storm import (STORM_TRIES, PfcBurstSender, deploy_burst_sender,
                                                  remove_burst_sender, stop_burst_sender, sender_cpus, storm_whole,
                                                  wait_storms_restored)
from tests.common.helpers.pfcwd_helper import (HARDWARE, PFCWD_PROGRAM_TIMEOUT, pfcwd_cli, pfcwd_hw_state,
                                               start_pfcwd, timers_outside_message, usable_timer_ranges,
                                               watched_ports, watched_priorities)
from tests.common.helpers.sonic_db import redis_hget
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0", "t1", "t2"),
]

# Per rig port, shortest first: hardware times on both timer steps with distinct, uncapped firing times; software
# times of at least two polls, with distinct windows.
DETECTION_MS = {"hardware": (120, 400, 800), "software": (400, 600, 1000)}
PORT_COUNT = 3
RESTORATION_MS = 200
# clean_pfcwd runs the software phase at this poll interval.
PFCWD_SOFTWARE_POLL_MS = 200
# Hardware: a storm this much shorter than the window's start must not be declared. Software storms keep half a
# poll clear of the window, since a busy syncd stretches a poll.
SHORT_STORM_MARGIN_MS = 20
# The port counter group publishes once a second, and some chips cache port stats for about a second.
PORT_COUNTER_SETTLE_SECS = 3
RX_READ_TRIES = 3
STATE_TIMEOUT = 60


def counters_key(dut, name_map, name):
    oid = redis_hget(dut, "COUNTERS_DB", name_map, name)
    pytest_assert(oid, "COUNTERS_DB {} has no {}".format(name_map, name))
    return "COUNTERS:{}".format(oid)


@pytest.fixture(scope="module")
def rig(pfcwd_dut, pfcwd_values, conn_graph_facts, fanouthosts, pfcwd_recovery_mode):
    """
    Up to PORT_COUNT oper-up test ports, each with its own interface on one SONiC fanout and all watching one
    priority, chosen counting only ports on SONiC fanouts. Storms come from pfc_gen.py on the fanout's CPU.
    Recomputed in each recovery phase, since the swss restart of a phase switch can change the OIDs it keeps.
    """
    dut = pfcwd_dut
    if dut.is_multi_asic:
        pytest.skip("the checks read the default DB namespace only")
    chip = pfcwd_values
    neighbors = conn_graph_facts["device_conn"].get(dut.hostname, {})
    qos_maps = json.loads(dut.shell("sonic-cfggen -d --var-json PORT_QOS_MAP")["stdout"] or "{}")
    candidates, peers = {}, set()
    for port in watched_ports(dut):
        peer = neighbors.get(port)
        fanout = fanouthosts.get(peer["peerdevice"]) if peer else None
        if fanout is None or fanout.os != "sonic" or (peer["peerdevice"], peer["peerport"]) in peers:
            continue
        if redis_hget(dut, "APPL_DB", "PORT_TABLE:{}".format(port), "oper_status") != "up":
            continue
        peers.add((peer["peerdevice"], peer["peerport"]))
        for pri in watched_priorities(qos_maps.get(port)):
            candidates.setdefault((peer["peerdevice"], pri), []).append(port)
    best = max(((min(len(ports), PORT_COUNT), pri == "4", fanout_name, pri) for (fanout_name, pri), ports
                in candidates.items()), default=None)
    if best is None or best[0] < 2:
        pytest.skip("need two oper-up ports watching one priority on one SONiC fanout; per (fanout, priority): "
                    "{}".format(candidates))
    _, _, fanout_name, pri = best
    fanout = fanouthosts[fanout_name]
    chosen = candidates[(fanout_name, pri)][:PORT_COUNT]
    entries = []
    for port in chosen:
        chip_rx = chip.has_chip_reads
        pytest_assert(not chip_rx or any(chip.pfc_rx_counters(dut, port, pri) is not None
                                         for _ in range(RX_READ_TRIES)),
                      "could not read {}'s PFC counters from the chip".format(port))
        entries.append({"port": port, "fanout_port": neighbors[port]["peerport"], "chip_rx": chip_rx,
                        "queue_key": counters_key(dut, "COUNTERS_QUEUE_NAME_MAP", "{}:{}".format(port, pri)),
                        "port_key": counters_key(dut, "COUNTERS_PORT_NAME_MAP", port),
                        "speed": int(redis_hget(dut, "CONFIG_DB", "PORT|{}".format(port), "speed"))})
    rig = {"chip": chip, "pri": pri, "fanout": fanout, "ports": entries, "senders": None}
    why = burst_senders(rig)
    if why:
        pytest.skip(why)
    logger.info("ports %s on %s, priority %s", chosen, fanout_name, pri)
    yield rig
    stop_burst_sender(fanout, [e["fanout_port"] for e in entries])
    remove_burst_sender(fanout)


def burst_senders(rig):
    """Put a paced sender for every rig port on the fanout, one CPU each; returns why not, or None."""
    fanout, entries = rig["fanout"], rig["ports"]
    deploy_burst_sender(fanout)
    try:
        cpus = sender_cpus(fanout)
    except BaseException:
        # sender_cpus skips (a BaseException) on a fanout without the Broadcom driver
        remove_burst_sender(fanout)
        raise
    if len(cpus) < len(entries):
        stop_burst_sender(fanout, [e["fanout_port"] for e in entries])
        remove_burst_sender(fanout)
        return "{} has {} cores free of the ASIC interrupt; storming {} ports at once needs one each".format(
            fanout.hostname, len(cpus), len(entries))
    rig["senders"] = {e["port"]: PfcBurstSender(fanout, e["fanout_port"], e["speed"], rig["pri"], cpu)
                      for e, cpu in zip(entries, cpus)}
    return None


def windows(rig, detection, hardware):
    """{port: (lo, hi) ms} from the platform for each watched port."""
    chip = rig["chip"]
    if hardware:
        return {port: chip.hw_detection_window(d) for port, d in detection.items()}
    return {port: chip.software_detection_window(d, PFCWD_SOFTWARE_POLL_MS) for port, d in detection.items()}


def stop_watchdog(dut, entry, hardware):
    rc, out = pfcwd_cli(dut, "pfcwd stop {}".format(entry["port"]))
    pytest_assert(rc == 0, "pfcwd stop {} failed: {}".format(entry["port"], out))
    if hardware:
        stopped = wait_until(PFCWD_PROGRAM_TIMEOUT, 2, 0, lambda: not pfcwd_hw_state(dut, entry["port"]))
    else:
        stopped = wait_until(PFCWD_PROGRAM_TIMEOUT, 2, 0, lambda: not redis_hget(
            dut, "COUNTERS_DB", entry["queue_key"], "PFC_WD_STATUS"))
    pytest_assert(stopped, "{} is still watched after pfcwd stop".format(entry["port"]))


def check_detectors(dut, rig, detection, hardware):
    """
    Where the platform reads the chip's deadlock detector back and models it, each rig port's state is what the
    watchdog programs: for a watched port in hardware mode, its detection time; otherwise off.
    """
    chip, pri = rig["chip"], int(rig["pri"])
    readback = chip.deadlock_readback(dut, [pri])
    if readback is None:
        logger.info("%s: no chip read-back of the deadlock detector", chip)
        return
    problems = []
    for e in rig["ports"]:
        port = e["port"]
        watched = {port: [pri]} if port in detection else {}
        # An unwatched port is checked for off; the time given then is only a valid one.
        detection_ms = detection[port] if watched else min(DETECTION_MS["hardware"])
        found = chip.deadlock_readback_problems({port: readback[port]} if port in readback else {}, hardware,
                                                detection_ms, watched)
        problems += ["{} ({} ms): {}".format(port, detection.get(port, "stopped"), p) for p in found]
    pytest_assert(not problems, "chip deadlock read-back:\n" + "\n".join(problems))


def counts(dut, rig):
    """(detected, restored) per rig port."""
    return [(int(redis_hget(dut, "COUNTERS_DB", e["queue_key"], "PFC_WD_QUEUE_STATS_DEADLOCK_DETECTED") or 0),
             int(redis_hget(dut, "COUNTERS_DB", e["queue_key"], "PFC_WD_QUEUE_STATS_DEADLOCK_RESTORED") or 0))
            for e in rig["ports"]]


def wait_restored(dut, rig):
    wait_storms_restored(dut, [e["queue_key"] for e in rig["ports"]], STATE_TIMEOUT)


def rx_counters(dut, rig, entry):
    """The port's PFC RX on the priority: from the chip where the platform reads it, else from COUNTERS_DB."""
    if entry["chip_rx"]:
        for _ in range(RX_READ_TRIES):
            got = rig["chip"].pfc_rx_counters(dut, entry["port"], rig["pri"])
            if got is not None:
                return got
        pytest.fail("could not read {}'s PFC counters from the chip".format(entry["port"]))
    return {"rx": int(redis_hget(dut, "COUNTERS_DB", entry["port_key"],
                                 "SAI_PORT_STAT_PFC_{}_RX_PKTS".format(rig["pri"])) or 0)}


def burst_round(dut, rig, lengths):
    """
    Paced pfc_gen.py storms of the given lengths on the ports at once. Returns {port: (whole, lapsed, detected,
    report)} once every storm has restored.
    """
    ports = [e for e in rig["ports"] if e["port"] in lengths]
    before = {e["port"]: rx_counters(dut, rig, e) for e in ports}
    det_before = dict(zip([e["port"] for e in rig["ports"]], counts(dut, rig)))
    cmd = " & ".join("{{ {} | sed 's/^/{} /'; }}".format(rig["senders"][e["port"]].cmd(lengths[e["port"]]), i)
                     for i, e in enumerate(ports)) + " & wait"
    result = rig["fanout"].shell(cmd, module_ignore_errors=True)
    reports = {}
    for line in result["stdout"].splitlines():
        index, _, text = line.partition(" ")
        if index.isdigit() and text.startswith("{"):
            reports[ports[int(index)]["port"]] = json.loads(text)
    pytest_assert(len(reports) == len(ports) and all("sent" in r for r in reports.values()),
                  "the fanout's storm senders failed: {}".format((result["stderr"] or result["stdout"])[-500:]))
    time.sleep(PORT_COUNTER_SETTLE_SECS)
    after = {e["port"]: rx_counters(dut, rig, e) for e in ports}
    det_after = dict(zip([e["port"] for e in rig["ports"]], counts(dut, rig)))
    wait_restored(dut, rig)
    results = {}
    for e in ports:
        port, report = e["port"], reports[e["port"]]
        b, a = before[port], after[port]
        lapsed = a["rx"] - b["rx"] < report["sent"] or report["long_gaps"] > 0 or \
            ("on2off" in a and a["on2off"] - b["on2off"] > 1)
        results[port] = (storm_whole(rig["chip"], b, a, report), lapsed, det_after[port][0] - det_before[port][0],
                         report)
    return results


def bracket_phase(dut, rig, detection, expected, short_margin_ms, long_margin_ms, once):
    """
    All watched ports at once: a storm short_margin_ms shorter than the window's start is not declared, and one
    long_margin_ms past its end is declared once (or at least once). A stopped port gets the longest of those
    storms too, and declares nothing.
    """
    problems = []
    for kind in ("short", "long"):
        lengths = {port: int(lo - short_margin_ms) if kind == "short" else int(math.ceil(hi + long_margin_ms))
                   for port, (lo, hi) in expected.items()}
        if kind == "long":
            lengths.update({e["port"]: max(lengths.values()) for e in rig["ports"] if e["port"] not in detection})
        pending, faults = set(lengths), []
        for attempt in range(STORM_TRIES):
            for port, (whole, lapsed, detected, report) in sorted(burst_round(dut, rig, lengths).items()):
                if port not in pending:
                    continue
                if port not in detection:
                    label = "{} (watchdog stopped): a {} ms storm".format(port, lengths[port])
                    if whole and detected:
                        problems.append("{} was declared {} times".format(label, detected))
                    if whole:
                        pending.discard(port)
                    else:
                        faults.append("{} was not continuous: {}".format(label, report))
                    continue
                label = "{} ({} ms, window {:.0f}-{:.0f} ms): a {} ms storm".format(
                    port, detection[port], expected[port][0], expected[port][1], lengths[port])
                if kind == "short" and detected and (whole or lapsed):
                    # a lapse only splits the storm into shorter ones
                    problems.append("{} was declared {} times: {}".format(label, detected, report))
                    pending.discard(port)
                elif whole:
                    if kind == "long" and (detected < 1 or (once and detected != 1)):
                        problems.append("{} was declared {} times".format(label, detected))
                    pending.discard(port)
                else:
                    faults.append("{} was not continuous: {}".format(label, report))
            if not pending:
                break
        else:
            # as timed_storm: without a continuous storm the results would be meaningless
            return problems + ["the fanout sent no continuous {} storm to {} in {} tries:\n{}".format(
                kind, sorted(pending), STORM_TRIES, "\n".join(faults))]
    return problems


def run_phase(dut, rig, detection, hardware, once):
    expected = windows(rig, detection, hardware)
    if hardware:
        margins = (SHORT_STORM_MARGIN_MS, rig["chip"].detection_report_delay_ms)
    else:
        margins = (PFCWD_SOFTWARE_POLL_MS // 2, PFCWD_SOFTWARE_POLL_MS // 2)
    logger.info("detection times %s, windows %s, storm margins %s ms", detection, expected, margins)
    return bracket_phase(dut, rig, detection, expected, margins[0], margins[1], once)


@pytest.mark.parametrize("start_order", ["shortest_first", "longest_first"])
def test_mixed_detection_times(pfcwd_dut, rig, pfcwd_mechanism, clean_pfcwd, start_order):
    """
    Ports on DETECTION_MS, started in start_order and stormed at once, each declare inside the platform's window for
    the configuration; after the longest-time port is stopped, the others declare inside the windows of the new
    configuration.
    """
    dut, chip, hardware = pfcwd_dut, rig["chip"], pfcwd_mechanism == HARDWARE
    times = DETECTION_MS["hardware" if hardware else "software"]
    skip = timers_outside_message(usable_timer_ranges(dut, hardware), detection_time=list(times),
                                  restoration_time=[RESTORATION_MS])
    if skip:
        pytest.skip(skip)
    window = (chip.hw_detection_window(times[0]) if hardware else
              chip.software_detection_window(times[0], PFCWD_SOFTWARE_POLL_MS))
    if window is None:
        pytest.skip(chip.missing("hardware.detection_window" if hardware else "software.detection"))
    if hardware and chip.detection_report_delay_ms is None:
        pytest.skip(chip.missing("hardware.detection_report_delay_ms"))
    # Recovery that does not surely end with the pause can declare a long storm again: then at least one
    # detection is required, and the first is timed.
    once = not hardware or chip.recovery_ends_with_pause() is True
    detection = {e["port"]: d for e, d in zip(rig["ports"], times)}
    for e in sorted(rig["ports"], key=lambda e: detection[e["port"]], reverse=start_order == "longest_first"):
        start_pfcwd(dut, e["port"], detection[e["port"]], RESTORATION_MS, hardware, platform=chip)
    check_detectors(dut, rig, detection, hardware)
    problems = run_phase(dut, rig, detection, hardware, once)
    pytest_assert(not problems, "all ports watched:\n" + "\n".join(problems))

    stopped = max(detection, key=lambda port: detection[port])
    stop_watchdog(dut, next(e for e in rig["ports"] if e["port"] == stopped), hardware)
    del detection[stopped]
    check_detectors(dut, rig, detection, hardware)
    problems = run_phase(dut, rig, detection, hardware, once)
    pytest_assert(not problems, "after {}'s watchdog was stopped:\n".format(stopped) + "\n".join(problems))
