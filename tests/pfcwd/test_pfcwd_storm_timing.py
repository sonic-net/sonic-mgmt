"""
When the PFC watchdog detects a storm, when it restores, and what it counts while the queue is stormed.

Test plan: docs/testplan/pfcwd/PFCWD_HW_RECOVERY.md, cases 1 and 2. Timed storms come from pfc_gen.py on the
fanout's CPU, and each counts only if it reached the DUT whole (storm_whole). Platform behaviour (detection and
restore windows, the recovery model) comes from tests/pfcwd/files/pfcwd_platform_values.yaml.
"""
import json
import logging
import time

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.pfc_burst_storm import PfcBurstSender, StormSampler, chip_pfc_rx_cmd, \
    deploy_burst_sender, remove_burst_sender, sender_cpus, stop_burst_sender, timed_storm, wait_storms_restored
from tests.common.helpers.pfcwd_helper import HARDWARE, port_qos_map, start_pfcwd, timers_outside_message, \
    usable_timer_ranges, watched_priorities
from tests.common.helpers.sonic_db import redis_hget, redis_hgetall
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    # Not yet run on t2 or lt2.
    pytest.mark.topology("t0", "t1"),
]

# The software phase's poll interval (clean_pfcwd); the software windows are derived for it.
PFCWD_SOFTWARE_POLL_MS = 200
# storm_rig's rig by DUT hostname, for stop_pfcwd_storms.
_STORM_RIGS = {}
# The port counter group publishes once a second.
PORT_COUNTER_SETTLE_SECS = 3
# A detection at a storm's end reaches COUNTERS_DB within a poll or a notification.
COUNTS_SETTLE_SECS = 1.5
REPEATS = 3
# The detection-window storms' hardware restoration time, within the published range.
HW_RESTORATION_MS = 1000
# Detection times of at least two software polls: then the software window is (D, D + poll].
DETECTION_TIMES_MS = [400, 600]
# Case 2 holds the storm this many times D + R.
CONTINUOUS_STORM_FACTOR = 3
# The software restore reaches COUNTERS_DB a little after the poll that restores it.
SOFTWARE_RESTORE_ALLOWANCE_MS = 50


@pytest.fixture(scope="module", params=["IPv4"])
def ip_version(request):
    """The storms do not depend on the address family, so one is enough."""
    return request.param


@pytest.fixture(scope="module")
def storm_rig(setup_pfc_test, pfcwd_dut, pfcwd_values, fanouthosts):
    """A routed test port with a SONiC fanout neighbour and a watched priority, ready for timed storms."""
    dut = pfcwd_dut
    if dut.is_multi_asic:
        pytest.skip("the checks read the default DB namespace only")
    ports = setup_pfc_test["test_ports"]
    candidates = [p for p in setup_pfc_test["selected_test_ports"]
                  if ports[p]["test_port_type"] in ("interface", "portchannel") and setup_pfc_test["neighbors"].get(p)]
    candidates.sort(key=lambda p: ports[p]["test_port_type"] != "interface")
    if not candidates:
        pytest.skip("no selected test port is routed with a fanout neighbour")
    qos_maps = {p: port_qos_map(dut, p) for p in candidates}
    port = next((p for p in candidates if watched_priorities(qos_maps[p])), None)
    if port is None:
        pytest.skip("no candidate port has a priority in both pfc_enable and pfcwd_sw_enable: {}".format({
            p: "no PORT_QOS_MAP row" if m is None else "pfc_enable {!r}, pfcwd_sw_enable {!r}".format(
                m.get("pfc_enable"), m.get("pfcwd_sw_enable")) for p, m in qos_maps.items()}))
    priority = int(watched_priorities(qos_maps[port])[-1])
    neighbor = setup_pfc_test["neighbors"][port]
    fanout = fanouthosts[neighbor["peerdevice"]]
    if fanout.os != "sonic":
        pytest.skip("timed storms need a SONiC fanout that can send raw frames, not {}".format(fanout.os))
    speed = redis_hget(dut, "CONFIG_DB", "PORT|{}".format(port), "speed")
    pytest_assert(speed and speed.isdigit(), "{} has no speed in CONFIG_DB PORT, so the pause time is unknown".format(
        port))
    sampler = None
    try:
        deploy_burst_sender(fanout)
        # Storms are judged from the chip's PFC counters where the platform reads them, else from COUNTERS_DB.
        rx_cmd = chip_pfc_rx_cmd(pfcwd_values, dut, port)
        queue_key = "COUNTERS:{}".format(dut.get_queue_oid(port, priority))
        sampler = StormSampler(dut, pfcwd_values, priority, [{"queue_key": queue_key, "cmd": rx_cmd}])
        sampler.deploy()
        rig = {"port": port, "priority": priority, "fanout": fanout,
               "fanout_port": neighbor["peerport"],
               "sender": PfcBurstSender(fanout, neighbor["peerport"], int(speed), priority, sender_cpus(fanout)[0]),
               "timers": setup_pfc_test["pfc_timers"], "asic_port": pfcwd_values.asic_port_id(dut, port),
               "rx_cmd": rx_cmd, "sampler": sampler, "queue_key": queue_key}
        logger.info("timed storms on %s priority %d (ASIC port %s) from %s %s: %d fps, pause %.1f us, CPU %d", port,
                    priority, rig["asic_port"], neighbor["peerdevice"], neighbor["peerport"], rig["sender"].fps,
                    rig["sender"].max_gap_us, rig["sender"].cpu)
        if rx_cmd is not None:
            check_asic_port_mapping(dut, pfcwd_values, rig)
    except BaseException:
        # The teardown below does not run when setup fails, so remove what was deployed here.
        best_effort(remove_burst_sender, fanout)
        if sampler is not None:
            best_effort(sampler.remove)
        raise
    _STORM_RIGS[dut.hostname] = rig
    yield rig
    _STORM_RIGS.pop(dut.hostname, None)
    stop_burst_sender(fanout, [neighbor["peerport"]])
    remove_burst_sender(fanout)
    sampler.remove()


def best_effort(step, *args):
    """Run a clean-up step after a failure without letting its own error replace the first one."""
    try:
        step(*args)
    except Exception as exc:
        logger.warning("clean-up after a failed setup: %s", exc)


def stop_storms(rig):
    stop_burst_sender(rig["fanout"], [rig["fanout_port"]])


def stop_pfcwd_storms(dut):
    """clean_pfcwd calls this before and after each case: no storm from this module's rig."""
    rig = _STORM_RIGS.get(dut.hostname)
    if rig:
        stop_storms(rig)


def check_asic_port_mapping(dut, platform, rig, tries=3):
    """One storm moves the ASIC port's hardware PFC RX and the test port's COUNTERS_DB PFC RX alike."""
    field = "SAI_PORT_STAT_PFC_{}_RX_PKTS".format(rig["priority"])
    seen = []
    for _ in range(tries):
        before_hw, before_db = platform.pfc_rx_counters(dut, rig["port"], rig["priority"]), \
            port_counters(dut, rig["port"])
        report = rig["sender"].send(200)
        time.sleep(PORT_COUNTER_SETTLE_SECS)
        after_hw, after_db = platform.pfc_rx_counters(dut, rig["port"], rig["priority"]), \
            port_counters(dut, rig["port"])
        db_delta = int(after_db.get(field, 0)) - int(before_db.get(field, 0))
        hw_delta = after_hw["rx"] - before_hw["rx"] if before_hw and after_hw else None
        if hw_delta == db_delta == report["sent"]:
            return
        seen.append((report["sent"], hw_delta, db_delta))
    pytest.fail("ASIC port {} does not count {}'s PFC: (frames sent, hardware, COUNTERS_DB) per try {}".format(
        rig["asic_port"], rig["port"], seen))


def asic_db_problems(dut, port, detection_ms, restoration_ms):
    """
    Case 1, hardware: how ASIC_DB differs from what orchagent must program for the port: ENABLE_PFC_DLDR true on
    each watched queue and absent or false on the others, and each watched TC mapped to the configured times.
    """
    watched = set(int(tc) for tc in watched_priorities(port_qos_map(dut, port)))
    problems = []
    for name, oid in sorted(redis_hgetall(dut, "COUNTERS_DB", "COUNTERS_QUEUE_NAME_MAP").items()):
        queue_port, _, index = name.rpartition(":")
        if queue_port != port or not index.isdigit():
            continue
        value = redis_hget(dut, "ASIC_DB", "ASIC_STATE:SAI_OBJECT_TYPE_QUEUE:" + oid, "SAI_QUEUE_ATTR_ENABLE_PFC_DLDR")
        if (value == "true") != (int(index) in watched):
            problems.append("queue {} SAI_QUEUE_ATTR_ENABLE_PFC_DLDR {!r}".format(index, value or "absent"))
    port_key = "ASIC_STATE:SAI_OBJECT_TYPE_PORT:" + redis_hget(dut, "COUNTERS_DB", "COUNTERS_PORT_NAME_MAP", port)
    for attr, ms in (("SAI_PORT_ATTR_PFC_TC_DLD_INTERVAL", detection_ms),
                     ("SAI_PORT_ATTR_PFC_TC_DLR_INTERVAL", restoration_ms)):
        raw = redis_hget(dut, "ASIC_DB", port_key, attr)
        try:
            got = {int(e["key"]): int(e["value"]) for e in json.loads(raw)["list"]}
        except (ValueError, KeyError, TypeError):
            got = None
        if got is None or any(got.get(tc) != ms for tc in watched):
            problems.append("{} {!r}, expected TCs {} mapped to {} ms".format(attr, raw, sorted(watched), ms))
    return problems


def port_counters(dut, port):
    oid = redis_hget(dut, "COUNTERS_DB", "COUNTERS_PORT_NAME_MAP", port)
    return redis_hgetall(dut, "COUNTERS_DB", "COUNTERS:{}".format(oid))


def snapshot(dut, platform, rig, with_pfc=True):
    q = redis_hgetall(dut, "COUNTERS_DB", rig["queue_key"])
    s = {"detected": int(q.get("PFC_WD_QUEUE_STATS_DEADLOCK_DETECTED", 0)),
         "restored": int(q.get("PFC_WD_QUEUE_STATS_DEADLOCK_RESTORED", 0)),
         "tx_dropped": int(q.get("PFC_WD_QUEUE_STATS_TX_DROPPED_PACKETS", 0)),
         "rx_dropped": int(q.get("PFC_WD_QUEUE_STATS_RX_DROPPED_PACKETS", 0)),
         "queue_dropped": int(q.get("SAI_QUEUE_STAT_DROPPED_PACKETS", 0))}
    if with_pfc and rig["rx_cmd"] is not None:
        # One source per storm: a failed hardware read is retried, never replaced by COUNTERS_DB.
        hw = None
        for attempt in range(3):
            hw = platform.pfc_rx_counters(dut, rig["port"], rig["priority"])
            if hw:
                break
            logger.warning("hardware PFC read %d for ASIC port %s failed; retrying", attempt + 1, rig["asic_port"])
            time.sleep(0.2)
        pytest_assert(hw, "could not read the hardware PFC counters of ASIC port {}".format(rig["asic_port"]))
        s.update(hw)
    elif with_pfc:
        p = port_counters(dut, rig["port"])
        on2off = p.get("SAI_PORT_STAT_PFC_{}_ON2OFF_RX_PKTS".format(rig["priority"]))
        s["rx"] = int(p.get("SAI_PORT_STAT_PFC_{}_RX_PKTS".format(rig["priority"]), 0))
        s["on2off"] = int(on2off) if on2off is not None else None
    return s


def wait_closed(dut, rig):
    wait_storms_restored(dut, [rig["queue_key"]])


def send_storm(dut, platform, rig, length_ms, sample_secs=None, never_declared=False):
    """timed_storm on the rig: (before, after, report, samples); samples only with sample_secs."""
    return timed_storm(platform, rig["sender"], length_ms, lambda with_pfc: snapshot(dut, platform, rig, with_pfc),
                       lambda: wait_closed(dut, rig), "{} queue {}".format(rig["port"], rig["priority"]),
                       pfc_settle_s=0 if rig["rx_cmd"] else PORT_COUNTER_SETTLE_SECS,
                       counts_settle_s=COUNTS_SETTLE_SECS, sampler=rig["sampler"] if sample_secs is not None else None,
                       sample_secs=sample_secs or 0, never_declared=never_declared)


@pytest.mark.parametrize("detection_ms", DETECTION_TIMES_MS)
def test_detection_window(pfcwd_dut, pfcwd_values, storm_rig, pfcwd_mechanism, clean_pfcwd, detection_ms):
    """
    A storm just shorter than the detection window is never declared; one just longer is declared once. In hardware
    mode, ASIC_DB also shows what orchagent programmed.
    """
    dut, rig, platform = pfcwd_dut, storm_rig, pfcwd_values
    hardware = pfcwd_mechanism == HARDWARE
    ranges = usable_timer_ranges(dut, hardware)
    if hardware:
        window = platform.hw_detection_window(detection_ms)
        if window is None:
            pytest.skip(platform.missing("hardware.detection_window"))
        restoration_ms = min(HW_RESTORATION_MS, ranges["restoration_time"][1])
    else:
        window = platform.software_detection_window(detection_ms, PFCWD_SOFTWARE_POLL_MS)
        if window is None:
            pytest.skip(platform.missing("software.detection"))
        restoration_ms = rig["timers"]["pfc_wd_restore_time_large"]
    skip = timers_outside_message(ranges, detection_time=[detection_ms], restoration_time=[restoration_ms])
    if skip:
        pytest.skip(skip)
    earliest, latest = window
    start_pfcwd(dut, rig["port"], detection_ms, restoration_ms, hardware, platform=platform)
    if hardware:
        found = {}

        def programmed():
            found["problems"] = asic_db_problems(dut, rig["port"], detection_ms, restoration_ms)
            return not found["problems"]
        pytest_assert(wait_until(10, 1, 0, programmed), "ASIC_DB for {}: {}".format(rig["port"], found["problems"]))
    if hardware:
        short_ms, long_ms = earliest - 20, latest + 50
    else:
        # A busy syncd stretches a poll, so the storms keep half a poll clear of the window.
        short_ms, long_ms = earliest - PFCWD_SOFTWARE_POLL_MS // 2, latest + PFCWD_SOFTWARE_POLL_MS // 2
    logger.info("%s: detection %d ms, window (%d, %d], storms of %d and %d ms", pfcwd_mechanism, detection_ms,
                earliest, latest, short_ms, long_ms)

    for _ in range(REPEATS):
        for length_ms, expected in ((short_ms, 0), (long_ms, 1)):
            before, after, report, _ = send_storm(dut, platform, rig, length_ms, never_declared=expected == 0)
            detected = after["detected"] - before["detected"]
            pytest_assert(detected == expected,
                          "a {} ms storm on {} queue {} was declared {} times, expected {} (window ({}, {}] ms "
                          "for detection {} ms): {}".format(
                              length_ms, rig["port"], rig["priority"], detected, expected, earliest, latest,
                              detection_ms, report))
            wait_closed(dut, rig)


@pytest.mark.parametrize("action", ["drop", "forward"])
def test_one_continuous_storm(pfcwd_dut, pfcwd_values, storm_rig, pfcwd_mechanism, clean_pfcwd, action):
    """
    A storm of several times D + R, then the pause stops, REPEATS times; the pause's end is the last hardware PFC RX
    read that moved. One detection while the pause holds, then the restore inside the platform's window (software:
    restoration time after the pause, within a poll), for each software action.
    """
    dut, rig, platform = pfcwd_dut, storm_rig, pfcwd_values
    if rig["rx_cmd"] is None:
        pytest.skip(platform.missing("chip_reads") + "; the pause's end is timed from the ASIC's PFC counters")
    if pfcwd_mechanism == HARDWARE and action != "drop":
        pytest.skip("case 2 checks the {} action in software mode only".format(action))
    detection_ms = DETECTION_TIMES_MS[0]
    ranges = usable_timer_ranges(dut, pfcwd_mechanism == HARDWARE)
    if pfcwd_mechanism == HARDWARE:
        pause_ends = platform.recovery_ends_with_pause()
        if pause_ends is None:
            pytest.skip(platform.missing("hardware.recovery_model"))
        if not pause_ends:
            pytest.skip("hardware recovery ends on the restoration timer, not when the pause stops")
        restoration_ms = ranges["restoration_time"][0]
        window_ms = platform.hw_restore_window(restoration_ms)
        if window_ms is None:
            pytest.skip(platform.missing("hardware.restore_window"))
    else:
        restoration_ms = 2 * PFCWD_SOFTWARE_POLL_MS
        if platform.software_detection_window(detection_ms, PFCWD_SOFTWARE_POLL_MS) is None:
            pytest.skip(platform.missing("software.detection"))
        window_ms = (restoration_ms, restoration_ms + PFCWD_SOFTWARE_POLL_MS + SOFTWARE_RESTORE_ALLOWANCE_MS)
    skip = timers_outside_message(ranges, detection_time=[detection_ms], restoration_time=[restoration_ms])
    if skip:
        pytest.skip(skip)
    length_ms = CONTINUOUS_STORM_FACTOR * (detection_ms + restoration_ms)
    start_pfcwd(dut, rig["port"], detection_ms, restoration_ms, pfcwd_mechanism == HARDWARE, action=action,
                platform=platform)
    after_secs = (max(restoration_ms + 3 * PFCWD_SOFTWARE_POLL_MS, window_ms[1])) / 1000.0 + 2
    expected_lo, expected_hi = window_ms[0] / 1000.0, window_ms[1] / 1000.0
    # Several storms, so a restore late every time is caught even when one storm's samples bound it loosely.
    for repeat in range(1, REPEATS + 1):
        before, after, report, samples = send_storm(dut, platform, rig, length_ms, sample_secs=after_secs)
        # (time, detected, restored) of the rig queue, and its (sent, returned, rx) reads
        counts = [(c[0], c[2][0], c[3][0]) for c in samples["counts"]]
        rx = samples["rx"][0]
        reads = sorted((r[1] - r[0]) * 1000 for r in rx)
        logger.info("storm %d: %d count samples, %d PFC RX reads taking %.0f-%.0f ms (median %.0f): %s", repeat,
                    len(counts), len(rx), reads[0] if reads else 0, reads[-1] if reads else 0,
                    reads[len(reads) // 2] if reads else 0, rx)

        # The pause ended after the last RX read that saw it rising was sent and before the read that saw the
        # final count returned: in (end_lo, end_hi]. Counts read before end_lo were taken while it held.
        moves = [i for i in range(1, len(rx)) if rx[i][2] > rx[i - 1][2]]
        pytest_assert(len(moves) >= 2 and moves[-1] + 1 < len(rx),
                      "the DUT's PFC RX reads do not show the pause start and end: {}".format(rx))
        end_lo, end_hi = rx[moves[-1] - 1][0], rx[moves[-1]][1]
        held = [c for c in counts if c[0] <= end_lo]
        pytest_assert(held, "no count sample was taken while the pause held")
        paused = held[-1]
        detected = paused[1] - before["detected"]
        restored = paused[2] - before["restored"]

        pytest_assert(detected == 1 and restored == 0,
                      "{} detections and {} restores while the pause held on {} queue {} for {} ms, expected 1 and 0"
                      "".format(detected, restored, rig["port"], rig["priority"], length_ms))
        # The restore lies between the last count read without it and the first with it, so its delay after the
        # pause ended is in [lo, hi].
        first = next((k for k in range(len(held), len(counts)) if counts[k][2] > paused[2]), None)
        pytest_assert(first is not None, "{} queue {} did not restore within {:.1f} s of the pause's end".format(
            rig["port"], rig["priority"], after_secs))
        lo, hi = counts[first - 1][0] - end_hi, counts[first][0] - end_lo
        pause_gap_ms, restore_gap_ms = (end_hi - end_lo) * 1000, (counts[first][0] - counts[first - 1][0]) * 1000
        logger.info("storm %d: restore %.3f-%.3f s after the pause ended (pause end within %.0f ms, restore within "
                    "%.0f ms), expected %.3f-%.3f s", repeat, lo, hi, pause_gap_ms, restore_gap_ms, expected_lo,
                    expected_hi)
        around_restore, around_end = counts[max(first - 2, 0):first + 1], rx[moves[-1] - 1:moves[-1] + 1]
        pytest_assert(lo <= expected_hi and hi >= expected_lo,
                      "{} queue {} restored {:.3f}-{:.3f} s after the pause ended, expected {:.3f}-{:.3f} s; counts "
                      "{}, last RX reads {}".format(
                          rig["port"], rig["priority"], lo, hi, expected_lo, expected_hi, around_restore, around_end))
        # The overlap check passes a restore up to (hi - lo) late, so the samples must be no wider than the window.
        pytest_assert(hi - lo <= expected_hi - expected_lo,
                      "the DUT samples place the restore only within {:.0f} ms (pause end within {:.0f} ms, restore "
                      "within {:.0f} ms), wider than the {:.0f} ms expected window, so a restore up to {:.0f} ms late "
                      "could pass".format((hi - lo) * 1000, pause_gap_ms, restore_gap_ms,
                                          (expected_hi - expected_lo) * 1000, (hi - lo) * 1000))
        final = snapshot(dut, platform, rig, with_pfc=False)
        pytest_assert(final["detected"] - before["detected"] == 1 and final["restored"] - before["restored"] == 1,
                      "one storm on {} queue {} counted as {} detections and {} restores".format(
                          rig["port"], rig["priority"], final["detected"] - before["detected"],
                          final["restored"] - before["restored"]))
