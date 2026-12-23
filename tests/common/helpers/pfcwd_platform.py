"""
PFC watchdog behaviour that neither the SAI nor STATE_DB reports, from tests/pfcwd/files/pfcwd_platform_values.yaml
(the "Platform values" section of docs/testplan/pfcwd/PFCWD_HW_RECOVERY.md), and the ASIC reads some cases use.

pfcwd_platform(duthost) returns the DUT's PfcwdPlatform. A query whose value the file does not give returns None,
and the case skips with missing(name).

File format. An entry applies to a DUT whose HWSKU matches one of its hwskus and, when it has sai_versions, whose
vendor SAI package version (dpkg-query in the syncd container) matches one of those; both are fnmatch patterns.
Each value comes from the first entry that applies and has it.

Hardware watchdog values (key "hardware"):
  detection_window: when the ASIC declares a storm that started at 0, for a configured detection time D.
    rule: step - a timer of count steps of step_ms. step_ms is that of the first steps entry with D <= up_to_ms
      (an entry without up_to_ms matches any D), count is ceil(D / step_ms) + 1, at most max_count. A storm is
      never declared before (count - 1) steps and always by count steps.
  hw_detection_time: what PFC_WD_HW_STATE shows as hw_detection_time: "configured" (D), or "window_start".
  detection_report_delay_ms: how much later than the ASIC's declaration a detection may reach COUNTERS_DB.
  recovery_model: pause_ends (one DETECTED and one RECOVERED per storm), or timer (a pair every D + R).
  restore_window: under pause_ends, when the RECOVERED comes after the pause stops, for a restoration time R:
    from min[0] * R + min[1] ms to max[0] * R + max[1] ms.
Software watchdog values (key "software"):
  detection: poll_count - the detect script charges each poll that saw the queue paused min(poll interval, D - 1)
    ms, and declares at the poll that brings the total to D.
chip_reads: how PFC frames and the PFC deadlock detector are read from the ASIC: broadcom_xgs. Without it, PFC
  frames come from COUNTERS_DB and the detector is not read.
"""
import fnmatch
import logging
import math
import os
import re
import time

import yaml

from tests.common.helpers.assertions import pytest_assert

logger = logging.getLogger(__name__)

VALUES_FILE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "pfcwd", "files",
                           "pfcwd_platform_values.yaml")
# The SAI packages that are not the vendor's SAI.
NON_VENDOR_SAI_PACKAGES = ("libsairedis", "libsaimetadata", "libsaivs", "libsai")


def lt_int(value):
    """An XGS logical-table field value: '0x10(16)' or '16'."""
    match = re.match(r"^0x[0-9a-fA-F]+\((\d+)\)$", value.strip())
    return int(match.group(1)) if match else int(value.strip(), 0)


def lt_text(value):
    """An XGS logical-table field value with a number in decimal: '0x10(16)' gives '16', 'TIME_1_MS' stays."""
    match = re.match(r"^0x[0-9a-fA-F]+\((\d+)\)$", value.strip())
    return match.group(1) if match else value.strip()


def lt_traverse(duthost, table, timeout=60):
    """
    ([{field: value}], error) for every entry of an XGS logical table, read in syncd; error is "" on a clean read. A
    read whose entry count differs from the shell's own count is an error, so a cut-short read is never taken whole.
    """
    res = duthost.shell("timeout {} docker exec syncd bcmcmd 'bsh -c \"lt {} traverse -l\"'".format(timeout, table),
                        module_ignore_errors=True)
    out = res.get("stdout", "")
    if res.get("rc") != 0 or "Table {}".format(table) not in out:
        return [], "lt {} traverse failed (rc {}): {}".format(table, res.get("rc"),
                                                              (res.get("stderr") or out)[-200:].strip())
    entries = []
    for chunk in re.split(r"\n\s*\n", out):
        fields = dict(line.strip().split("=", 1) for line in chunk.splitlines() if "=" in line)
        if fields:
            entries.append(fields)
    # An empty table prints no count line.
    reported = re.search(r"(\d+) entr(?:y|ies) traversed", out)
    if (int(reported.group(1)) if reported else 0) != len(entries):
        return [], "lt {} traverse: parsed {} entries, the shell reported {}".format(
            table, len(entries), reported.group(1) if reported else "none")
    return entries, ""


class BroadcomXgsReads(object):
    """PFC frames and the PFC deadlock detector of a Broadcom XGS ASIC, from its logical tables."""
    # The ASIC counts XON-to-XOFF transitions of a priority, so a storm whose pause lapsed shows more than one.
    counts_xoff_transitions = True
    STEPS_MS = {"TIME_1_MS": 1, "TIME_10_MS": 10, "TIME_100_MS": 100}

    @staticmethod
    def port_map(duthost):
        """({front-panel port: ASIC port}, error), matched on each port's first lane in CONFIG_DB."""
        lanes = {}
        for port, fields in duthost.get_running_config_facts().get("PORT", {}).items():
            first = fields.get("lanes", "").split(",")[0].strip()
            if first.isdigit():
                lanes[int(first)] = port
        entries, error = lt_traverse(duthost, "PC_PORT_PHYS_MAP")
        mapped = {}
        for entry in entries:
            # The shell prints a field it cannot read as "?".
            phys, port_id = lt_text(entry.get("PC_PHYS_PORT_ID", "")), lt_text(entry.get("PORT_ID", ""))
            if phys.isdigit() and port_id.isdigit() and int(phys) in lanes:
                mapped[lanes[int(phys)]] = int(port_id)
        return mapped, error

    def asic_port_id(self, duthost, port, tries=3):
        cache = duthost.__dict__.setdefault("_pfcwd_xgs_port_ids", {})
        for attempt in range(0 if port in cache else tries):
            if attempt:
                time.sleep(1)
            mapped, error = self.port_map(duthost)
            cache.update(mapped)
            if port in cache:
                break
            logger.info("%s: %s not in PC_PORT_PHYS_MAP yet %s", duthost.hostname, port, error)
        return cache.get(port)

    @staticmethod
    def pfc_rx_cmd(asic_port, in_syncd=False, timeout_s=None):
        cmd = "bcmcmd {}'bsh -c \"lt CTR_ING_PFC attr=CACHE_BYPASS lookup PORT_ID={}\"'".format(
            "-t {} ".format(timeout_s) if timeout_s else "", asic_port)
        return cmd if in_syncd else "docker exec syncd " + cmd

    @staticmethod
    def parse_pfc_rx(out, priority):
        fields = {"RX_PFC_PKT_PRI{}".format(priority): "rx", "RX_PFC_OFF_PKT_PRI{}".format(priority): "on2off"}
        counters = {}
        for line in out.splitlines():
            key, _, value = line.strip().partition("=")
            if key in fields:
                counters[fields[key]] = lt_int(value)
        return counters if len(counters) == 2 else None

    def deadlock_readback(self, duthost, priorities):
        """{port: {priority: {"on", "step_ms", "count", "pause_ends"}}} from TM_PFC_DEADLOCK_RECOVERY."""
        mapped, error = self.port_map(duthost)
        pytest_assert(not error, "{}: {}".format(duthost.hostname, error))
        pytest_assert(mapped, "{}: no PC_PORT_PHYS_MAP lane matches a CONFIG_DB port".format(duthost.hostname))
        names = {asic_port: port for port, asic_port in mapped.items()}
        entries, error = lt_traverse(duthost, "TM_PFC_DEADLOCK_RECOVERY")
        pytest_assert(not error, "{}: {}".format(duthost.hostname, error))
        wanted = set(int(p) for p in priorities)
        result = {}
        for entry in entries:
            entry = {key: lt_text(value) for key, value in entry.items()}
            port_id, pri = entry.get("PORT_ID", ""), entry.get("PFC_PRI", "")
            port = names.get(int(port_id)) if port_id.isdigit() else None
            if port is None or not pri.isdigit() or int(pri) not in wanted:
                continue
            count = entry.get("DETECTION_TIMER", "")
            result.setdefault(port, {})[int(pri)] = {
                "on": entry.get("DEADLOCK_RECOVERY") == "1",
                "step_ms": self.STEPS_MS.get(entry.get("DETECTION_TIMER_GRANULARITY")),
                "count": int(count) if count.isdigit() else None,
                "pause_ends": entry.get("RECOVERY_MODE") == "PFC_STATE_MODE"}
        return result


CHIP_READS = {"broadcom_xgs": BroadcomXgsReads}


def load_values(path=VALUES_FILE):
    with open(path) as f:
        return yaml.safe_load(f) or []


def vendor_sai_version(duthost):
    """The version of the vendor SAI package in the syncd container, or None if none is found."""
    out = duthost.shell("docker exec syncd dpkg-query -W -f='${Package} ${Version}\\n' 'libsai*'",
                        module_ignore_errors=True)["stdout"]
    for line in out.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] not in NON_VENDOR_SAI_PACKAGES and not fields[0].endswith(("-dbg", "-dev")):
            return fields[1]
    return None


class PfcwdPlatform(object):
    """The platform values that apply to one DUT, and its ASIC reads where the values name them."""

    def __init__(self, hwsku, sai_version, entries):
        self.hwsku, self.sai_version = hwsku, sai_version
        self.entries = [e for e in entries if self._applies(e)]
        reads = self._value("chip_reads")
        self.chip = CHIP_READS[reads]() if reads in CHIP_READS else None

    def __repr__(self):
        return "PfcwdPlatform({}, SAI {})".format(self.hwsku, self.sai_version)

    def _applies(self, entry):
        if not any(fnmatch.fnmatchcase(self.hwsku or "", p) for p in entry.get("hwskus", [])):
            return False
        versions = entry.get("sai_versions")
        return versions is None or (self.sai_version is not None and
                                    any(fnmatch.fnmatchcase(self.sai_version, p) for p in versions))

    def _value(self, *path):
        for entry in self.entries:
            value = entry
            for key in path:
                value = value.get(key) if isinstance(value, dict) else None
            if value is not None:
                return value
        return None

    def missing(self, name):
        """The skip message for a value the file does not give for this DUT."""
        return "tests/pfcwd/files/pfcwd_platform_values.yaml gives no '{}' for HWSKU {} with SAI {}".format(
            name, self.hwsku, self.sai_version)

    # Hardware watchdog values

    def _step_timer(self, rule, detection_ms):
        """(step ms, count) of the step rule's timer for detection_ms."""
        step = next(s["step_ms"] for s in rule["steps"] if "up_to_ms" not in s or detection_ms <= s["up_to_ms"])
        return step, min(int(math.ceil(detection_ms / float(step))) + 1, rule["max_count"])

    def hw_detection_window(self, detection_ms):
        """
        (lo, hi) ms: a storm shorter than lo is never declared, one longer than hi always is. None without a
        detection_window.
        """
        rule = self._value("hardware", "detection_window")
        if rule is None:
            return None
        pytest_assert(rule["rule"] == "step", "unknown detection_window rule {!r} for {}".format(rule["rule"], self))
        step, count = self._step_timer(rule, detection_ms)
        return (count - 1) * step, count * step

    def hw_detection_rule(self):
        """The hardware detection_window rule name, or None."""
        rule = self._value("hardware", "detection_window")
        return rule["rule"] if rule else None

    def reported_detection_time(self, detection_ms):
        """The hw_detection_time PFC_WD_HW_STATE shows for detection_ms, or None if not known."""
        shown = self._value("hardware", "hw_detection_time")
        if shown == "configured":
            return detection_ms
        if shown == "window_start":
            window = self.hw_detection_window(detection_ms)
            return int(window[0]) if window else None
        return None

    @property
    def detection_report_delay_ms(self):
        return self._value("hardware", "detection_report_delay_ms")

    def recovery_ends_with_pause(self):
        """True under the pause_ends recovery model, False under timer, None if not known."""
        model = self._value("hardware", "recovery_model")
        return None if model is None else model == "pause_ends"

    def hw_restore_window(self, restoration_ms):
        """(earliest, latest) ms after the pause stops at which a pause_ends recovery restores, or None."""
        window = self._value("hardware", "restore_window")
        if window is None:
            return None
        return (window["min"][0] * restoration_ms + window["min"][1],
                window["max"][0] * restoration_ms + window["max"][1])

    # Software watchdog values

    def software_detection_window(self, detection_ms, poll_ms, allowance_ms=0):
        """(lo, hi) ms for the software watchdog at that poll interval, as hw_detection_window; None if not known."""
        if self._value("software", "detection") != "poll_count":
            return None
        polls = int(math.ceil(detection_ms / float(min(poll_ms, detection_ms - 1))))
        return polls * poll_ms, (polls + 1) * poll_ms + allowance_ms

    # ASIC reads

    @property
    def has_chip_reads(self):
        return self.chip is not None

    @property
    def counts_xoff_transitions(self):
        return bool(self.chip and self.chip.counts_xoff_transitions)

    def asic_port_id(self, duthost, port):
        return self.chip.asic_port_id(duthost, port) if self.chip else None

    def pfc_rx_cmd(self, asic_port, in_syncd=False, timeout_s=None):
        """The command that reads a port's PFC counters from the ASIC, or None without chip_reads."""
        return self.chip.pfc_rx_cmd(asic_port, in_syncd, timeout_s) if self.chip else None

    def parse_pfc_rx(self, out, priority):
        """{"rx": PFC frames, "on2off": XON-to-XOFF transitions} from pfc_rx_cmd's output, or None."""
        return self.chip.parse_pfc_rx(out, priority) if self.chip else None

    def pfc_rx_counters(self, duthost, port, priority):
        asic_port = self.asic_port_id(duthost, port)
        if asic_port is None:
            return None
        out = duthost.shell(self.pfc_rx_cmd(asic_port), module_ignore_errors=True)["stdout"]
        return self.parse_pfc_rx(out, priority)

    def deadlock_readback(self, duthost, priorities):
        """{port: {priority: state}} of the ASIC's PFC deadlock detector, or None where it is not read."""
        return self.chip.deadlock_readback(duthost, priorities) if self.chip else None

    def deadlock_readback_problems(self, readback, hardware, detection_ms, watched):
        """
        How a deadlock_readback differs from what the watchdog programs, as messages: in hardware mode each watched
        queue ({port: [priority]}) is on with the step rule's timer and the recovery model, every other queue is
        off. Hardware mode needs a step detection_window.
        """
        rule = self._value("hardware", "detection_window")
        pytest_assert(not hardware or (rule and rule["rule"] == "step"),
                      "{} gives no step detection_window to check the read-back against".format(self))
        want = None
        if hardware:
            want = (True,) + self._step_timer(rule, detection_ms) + (self.recovery_ends_with_pause(),)
        problems = []
        for port, entries in sorted(readback.items()):
            for pri, entry in sorted(entries.items()):
                if not hardware or pri not in watched.get(port, ()):
                    if entry["on"]:
                        problems.append("{}:{} detector on, expected off".format(port, pri))
                    continue
                got = (entry["on"], entry["step_ms"], entry["count"],
                       entry["pause_ends"] if want[3] is not None else None)
                if got != want:
                    problems.append("{}:{} (on, step ms, count, recovery ends with the pause) {} expected {}".format(
                        port, pri, got, want))
        if hardware:
            for port, priorities in sorted(watched.items()):
                missing = [p for p in priorities if p not in readback.get(port, {})]
                if missing:
                    problems.append("{}: no deadlock entry for watched priorities {}".format(port, missing))
        return problems


def pfcwd_platform(duthost):
    """The DUT's PfcwdPlatform, cached on the host object."""
    cached = duthost.__dict__.get("_pfcwd_platform")
    if cached is None:
        cached = PfcwdPlatform(duthost.facts.get("hwsku"), vendor_sai_version(duthost), load_values())
        duthost.__dict__["_pfcwd_platform"] = cached
        logger.info("%s: %s, %d platform value entries apply", duthost.hostname, cached, len(cached.entries))
    return cached
