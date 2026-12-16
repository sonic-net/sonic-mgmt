"""
What the PFC watchdog programs into the chip's PFC deadlock detector, read back from the chip. No storm.

For each detection time of a sweep, set on every port, the detector of every port and priority is read from the
chip (chip_reads in tests/pfcwd/files/pfcwd_platform_values.yaml) and checked against the platform values: in
hardware mode every watched queue runs the platform's timer and nothing else is recovered; in software mode the
chip does not act on a storm.

STATE_DB shows the time the SAI reports, which can differ from the configured one; only the chip shows the timer.
"""
import json
import logging
import os

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.pfcwd_helper import (HARDWARE, PFCWD_PROGRAM_TIMEOUT, get_pfc_poll_interval,
                                               timers_outside_message, usable_timer_ranges, watched_ports,
                                               watched_priorities)
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0", "t1", "t2", "lt2"),
]

STATE_SCRIPT = "pfcwd_watch_state.py"
STATE_SCRIPT_DEST = "/tmp/" + STATE_SCRIPT
# Detection times on both sides of the step and power-of-two changes of the platform timers, and of their caps.
SWEEP_MS = [100, 111, 112, 140, 141, 150, 151, 200, 223, 224, 447, 448, 894, 895, 1000, 1400, 1401, 1500]
RESTORATION_MS = 200
PRIORITIES = 8


def watch_state(dut):
    """{port: {"hw_state": PFC_WD_HW_STATE row, "queues": {priority: COUNTERS_DB detection time}}}."""
    result = dut.shell("sudo python3 {}".format(STATE_SCRIPT_DEST))
    return json.loads(result["stdout"].strip().splitlines()[-1])["ports"]


@pytest.fixture(scope="module")
def platform(pfcwd_dut, pfcwd_values):
    """The DUT's platform values, where they give a way to read the deadlock detector from the chip."""
    dut = pfcwd_dut
    if dut.is_multi_asic:
        pytest.skip("reads the default DB namespace and unit 0 only")
    if not watched_ports(dut):
        pytest.skip("no port has a priority the watchdog would watch (pfc_enable and pfcwd_sw_enable)")
    if not pfcwd_values.has_chip_reads:
        pytest.skip(pfcwd_values.missing("chip_reads"))
    dut.copy(src=os.path.join(os.path.dirname(__file__), "files", STATE_SCRIPT), dest=STATE_SCRIPT_DEST)
    yield pfcwd_values
    dut.shell("rm -f {}".format(STATE_SCRIPT_DEST), module_ignore_errors=True)


def applied(dut, platform, hardware, detection_ms, watched):
    """
    True when every port with a watched priority runs at the detection time: in PFC_WD_HW_STATE in hardware
    mode, on every watched queue in COUNTERS_DB in software mode. A PFC_WD port with no watched priority is
    left out (the hardware watchdog reports it failed); the read-back still checks it as unwatched.
    """
    state = watch_state(dut)
    ports = [port for port in state if watched.get(port)]
    if not ports:
        return False
    for port in ports:
        if hardware:
            hw = state[port]["hw_state"]
            if hw.get("hw_detection_time") != str(platform.reported_detection_time(detection_ms)) or \
                    hw.get("status") != "configured":
                return False
        elif any(state[port]["queues"].get(str(p)) != str(detection_ms * 1000) for p in watched[port]):
            return False
    return True


def test_asic_timers_match_config(pfcwd_dut, platform, pfcwd_mechanism, clean_pfcwd):
    """
    Each detection time of the sweep, set on every port, is what the chip runs in hardware mode, and the chip
    does not act on a storm in software mode.
    """
    dut, hardware = pfcwd_dut, pfcwd_mechanism == HARDWARE
    if hardware and platform.hw_detection_rule() != "step":
        pytest.skip(platform.missing("hardware.detection_window") + " with a step rule, which the read-back models")
    if hardware and platform.reported_detection_time(SWEEP_MS[0]) is None:
        pytest.skip(platform.missing("hardware.hw_detection_time"))
    ranges = usable_timer_ranges(dut, hardware)
    # pfcwd start refuses a time below PFC_WD|GLOBAL POLL_INTERVAL, which software mode may have
    poll = get_pfc_poll_interval(dut) or 0
    low, high = max(ranges["detection_time"][0], poll), ranges["detection_time"][1]
    restoration_ms = max(RESTORATION_MS, poll)
    skip = timers_outside_message(ranges, restoration_time=[restoration_ms])
    if skip:
        pytest.skip(skip)
    sweep = [ms for ms in SWEEP_MS if low <= ms <= high]
    if not sweep:
        pytest.skip("no sweep time is within the usable detection range {}-{} ms".format(low, high))
    logger.info("sweep %s, restoration %d ms (usable %s, POLL_INTERVAL %s)", sweep, restoration_ms, ranges,
                poll or "none")
    qos_maps = json.loads(dut.shell("sonic-cfggen -d --var-json PORT_QOS_MAP")["stdout"] or "{}")
    problems = []
    for detection_ms in sweep:
        dut.shell("config pfcwd start --action drop --restoration-time {} all {}".format(restoration_ms, detection_ms))
        watched = {port: [int(p) for p in watched_priorities(qos_maps.get(port))] for port in watch_state(dut)}
        if not wait_until(PFCWD_PROGRAM_TIMEOUT, 2, 0, applied, dut, platform, hardware, detection_ms, watched):
            problems.append("{} ms: not applied on every watched port within {} s".format(
                detection_ms, PFCWD_PROGRAM_TIMEOUT))
            continue
        found = platform.deadlock_readback_problems(platform.deadlock_readback(dut, range(PRIORITIES)), hardware,
                                                    detection_ms, watched)
        logger.info("%s ms: %d ports (%d watched), %d problems", detection_ms, len(watched),
                    sum(1 for p in watched.values() if p), len(found))
        problems.extend("{} ms: {}".format(detection_ms, p) for p in found)
    pytest_assert(not problems, "{} ASIC timer read-back problems:\n{}".format(len(problems), "\n".join(problems[:60])))
