"""Shared helpers for BMC platform tests (syslog, event.log, Switch-Host)."""

from collections import namedtuple
from collections.abc import Mapping
from contextlib import contextmanager
import logging
import re
import shlex
import time

import pytest
from ansible.errors import AnsibleConnectionFailure
from pytest_ansible.errors import AnsibleConnectionFailure as PytestAnsibleConnectionFailure

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import CONFIG_DB, STATE_DB, redis_hget, redis_hgetall, redis_hset
from tests.common.reboot import wait_for_startup
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

# BMC event log on-disk path
BMC_EVENT_LOG = '/host/bmc/event.log'

# Reboot causes accepted as "BMC-initiated" by Switch-Host
# Hard power off (ACTION_POWER_OFF: rack-mgr POWER_OFF, CRITICAL-leak power_off)
CAUSE_POWER_DOWN_FROM_BMC = 'power down request from bmc'
# Graceful shutdown (ACTION_GRACEFUL_SHUTDOWN: CLI config shutdown, rack-mgr GRACEFUL_SHUT)
CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC = 'graceful shutdown from bmc'
CAUSE_POWER_LOSS = 'power loss'
BMC_INITIATED_REBOOT_CAUSES = (
    CAUSE_POWER_DOWN_FROM_BMC,
    CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC,
    CAUSE_POWER_LOSS,
)

MAX_BMC_CLOCK_SKEW_SECONDS = 60


def assert_bmc_clock_in_sync(duthost, max_skew_seconds=MAX_BMC_CLOCK_SKEW_SECONDS):
    """Fail if the BMC and sonic-mgmt container clocks are too far apart."""
    container_now = int(time.time())
    bmc_now = int(duthost.shell("date -u +%s")["stdout"].strip())
    skew = container_now - bmc_now

    pytest_assert(
        abs(skew) <= max_skew_seconds,
        "BMC clock is {}s {} sonic-mgmt container ({} vs {}). "
        "Synchronize the clocks before running BMC tests.".format(
            abs(skew),
            "behind" if skew > 0 else "ahead of",
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(container_now)),
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(bmc_now)),
        ),
    )


# --- pmon daemon helpers ---------------------------------------------------

@contextmanager
def pause_pmon_daemon(duthost, daemon_name):
    """Stop a pmon daemon for the `with` block; restart on exit."""
    logger.info("Pausing pmon daemon '%s' for duration of injection", daemon_name)
    duthost.stop_pmon_daemon_service(daemon_name)
    try:
        yield
    finally:
        logger.info("Restarting pmon daemon '%s'", daemon_name)
        duthost.start_pmon_daemon(daemon_name)


# Handlers preflight without cycling and return the full-system cycle command.
PSU_POWER_CYCLE_HANDLERS = {}


def register_psu_power_cycle(hwsku):
    """Register one approved full-system cycle handler for an exact HwSKU."""
    def register(handler):
        if hwsku in PSU_POWER_CYCLE_HANDLERS:
            raise ValueError(f"Duplicate PSU power-cycle handler for {hwsku}")
        PSU_POWER_CYCLE_HANDLERS[hwsku] = handler
        return handler
    return register


@register_psu_power_cycle('Arista-7060XE7-64PRS')
def prepare_psu_power_cycle(bmc):
    """Preflight the approved full-system API and return its command without cycling."""
    probe = (
        'from sonic_platform.chassis import Chassis; '
        'host = next(module for module in Chassis().get_all_modules() '
        'if module.get_name() == "SWITCH-HOST"); '
        'assert callable(getattr(host, "do_system_power_cycle", None)), '
        '"Platform does not support system power cycle; configure a PDU"; '
    )
    bmc.shell("sudo -n python3 -c {}".format(shlex.quote(probe)))
    return "sudo -n python3 -u -c {}".format(
        shlex.quote(probe + 'assert host.do_system_power_cycle() is True'))


def power_cycle_via_psu(bmc, localhost, startup_timeout, *, bmc_ssh_port, switch_host_ssh_port):
    """Cycle and verify both devices, or log and return when no approved handler exists."""
    hwsku = bmc.facts.get('hwsku')
    handler = PSU_POWER_CYCLE_HANDLERS.get(hwsku)
    if handler is None:
        logger.warning("No approved PSU power-cycle handler for %s; no power cycle requested", hwsku)
        return
    switch_host = bmc.get_bmc_host()
    command = handler(bmc)
    boot_id = get_host_boot_id(bmc)
    pytest_assert(boot_id, "Could not read boot ID from {}".format(bmc.hostname))
    switch_boot_id = get_host_boot_id(switch_host)
    pytest_assert(switch_boot_id, "Could not read boot ID from {}".format(switch_host.hostname))
    logger.warning("System power cycling %s via BMC API; both BMC and switch host will restart",
                   bmc.hostname)

    def restarted(device, original_boot_id):
        try:
            current = get_host_boot_id(device)
            return bool(current) and current != original_boot_id
        except Exception as error:
            logger.info("Waiting for boot ID from %s: %s", device.hostname, error)
            return False

    try:
        result = bmc.shell(command)
    except Exception as error:
        logger.info("BMC power-cycle command interrupted; restart verification is authoritative: %s", error)
    else:
        if result.get('failed', False) or result.get('rc', 0) != 0:
            logger.error("BMC power-cycle command failed: %s", result)
    stopped = localhost.wait_for(
        host=bmc.mgmt_ip, port=bmc_ssh_port, state='stopped',
        delay=0, timeout=180, module_ignore_errors=True)
    pytest_assert(not stopped.get('failed', False) and 'Timeout' not in stopped.get('msg', ''),
                  f"BMC did not shut down after PSU system cycle: {stopped}")
    wait_for_startup(bmc, localhost, delay=10, timeout=startup_timeout, port=bmc_ssh_port)
    pytest_assert(wait_until(120, 5, 0, lambda: restarted(bmc, boot_id)),
                  "BMC {} boot ID did not change after system power cycle".format(bmc.hostname))
    wait_for_startup(switch_host, localhost, delay=10, timeout=startup_timeout, port=switch_host_ssh_port)
    pytest_assert(wait_until(120, 5, 0, lambda: restarted(switch_host, switch_boot_id)),
                  "Switch host {} boot ID did not change after system power cycle".format(switch_host.hostname))


def get_switch_host_or_skip_test(duthost):
    """Return the paired Switch-Host SonicHost, or pytest.skip if unreachable."""
    host = None
    target = "<unknown>"
    try:
        host = duthost.get_bmc_host()
        target = f"{host.hostname} ({getattr(host, 'mgmt_ip', 'no-ip')})"
        logger.info("Probing paired Switch-Host %s from BMC '%s'", target, duthost.hostname)
        host.command("echo ping")
    except Exception as e:
        pytest.skip(f"paired Switch-Host {target} not reachable from BMC {duthost.hostname}: {e}")
    return host


# --- Log helpers -----------------------------------------------------------

LOG_TARGET_EVENT_LOG = 'event_log'
LOG_TARGET_SYSLOG = 'syslog'


class BmcLogAnalyzer:
    """
    Unified log analyzer for BMC tests supporting both /host/bmc/event.log and syslog.

    The standard LogAnalyzer.analyze() always calls extract_log on /var/log/syslog*
    to locate the start marker. On BMC platforms the syslog is on tmpfs and is
    wiped on every reboot/power-loss, so the marker is lost and extract_log throws.

    This class provides the same init()/analyze() interface as LogAnalyzer but
    lets the caller choose the log target per analyze() call:

      log_target='event_log' (default):
        - init()    : writes start marker into /host/bmc/event.log (persistent).
        - analyze() : scans event.log from the start marker forward.
        - Use for post-reboot checks — syslog is wiped, event.log survives.

      log_target='syslog':
        - init()    : delegates to LogAnalyzer.init() (writes marker to syslog).
        - analyze() : delegates to LogAnalyzer.analyze() (scans /var/log/syslog*).
        - Use for live trigger-and-verify checks where no reboot occurs.

    Usage:
        la = make_bmc_loganalyzer(duthost, "my_test")

        # post-reboot (default):
        marker = la.init()
        reboot(...)
        result = la.analyze(marker)               # uses event_log

        # live trigger (no reboot):
        marker = la.init(log_target='syslog')
        trigger_something()
        result = la.analyze(marker, log_target='syslog')

    Tests using this MUST be decorated with @pytest.mark.disable_loganalyzer.
    """

    def __init__(self, duthost, marker_prefix):
        self.duthost = duthost
        self.marker_prefix = marker_prefix.replace(' ', '_')
        self.match_regex = []
        self.ignore_regex = []
        self._la = None  # lazy LogAnalyzer for syslog path

    def _get_syslog_analyzer(self):
        """Lazily create and return the underlying LogAnalyzer for syslog scans."""
        if self._la is None:
            from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
            self._la = LogAnalyzer(ansible_host=self.duthost,
                                   marker_prefix=self.marker_prefix)
        self._la.match_regex = list(self.match_regex)
        self._la.ignore_regex = list(self.ignore_regex)
        return self._la

    def init(self, log_target=LOG_TARGET_EVENT_LOG):
        """Write a start marker and return the marker string.

        For event_log: appends marker line to /host/bmc/event.log (persistent).
        For syslog: delegates to LogAnalyzer.init() (writes to syslog via loganalyzer.py).
        """
        import time
        if log_target == LOG_TARGET_SYSLOG:
            return self._get_syslog_analyzer().init()

        marker = "{}.{}".format(self.marker_prefix,
                                time.strftime("%Y-%m-%d-%H:%M:%S", time.gmtime()))
        start_line = "start-LogAnalyzer-{}".format(marker)
        self.duthost.shell("sync {}".format(shlex.quote(BMC_EVENT_LOG)))
        self.duthost.shell(
            "echo '{}' >> {}".format(start_line, BMC_EVENT_LOG),
            module_ignore_errors=True,
        )
        self.duthost.shell("sync {}".format(shlex.quote(BMC_EVENT_LOG)))
        logger.debug("BmcLogAnalyzer: wrote marker '%s' to %s", start_line, BMC_EVENT_LOG)
        return marker

    def analyze(self, marker, fail=False, log_target=LOG_TARGET_EVENT_LOG):
        """Scan logs from the start marker forward.

        log_target='event_log' (default): scans /host/bmc/event.log only.
        log_target='syslog': delegates to LogAnalyzer.analyze() (/var/log/syslog*).

        Returns the same dict shape as LogAnalyzer.analyze():
          {"total": {"match": <n>}, "match_messages": {"<path>": [lines]}}
        """
        import re as _re

        if log_target == LOG_TARGET_SYSLOG:
            return self._get_syslog_analyzer().analyze(marker, fail=fail)

        start_line = "start-LogAnalyzer-{}".format(marker)
        self.duthost.shell("sync {}".format(shlex.quote(BMC_EVENT_LOG)))
        result = self.duthost.shell(
            "sed -n {} {}".format(
                shlex.quote(r"/{}/,$p".format(start_line)),
                shlex.quote(BMC_EVENT_LOG)
            ),
            module_ignore_errors=True
        )
        content = (result.get('stdout', '') or '').strip()

        match_lines = []
        if content and self.match_regex:
            combined = _re.compile('|'.join(self.match_regex))
            match_lines = [ln for ln in content.splitlines() if combined.search(ln)]

        logger.debug("BmcLogAnalyzer.analyze(event_log): %d match lines for marker '%s'",
                     len(match_lines), marker)
        return {
            "total": {"match": len(match_lines),
                      "expected_match": 0,
                      "expected_missing_match": 0},
            "match_messages": {BMC_EVENT_LOG: match_lines},
            "match_files": {BMC_EVENT_LOG: {"match": len(match_lines), "expected_match": 0}},
            "expect_messages": {},
            "unused_expected_regexp": [],
        }


def make_bmc_loganalyzer(duthost, marker_prefix):
    """
    Return a BmcLogAnalyzer for BMC tests.

    Supports both event.log (default, persistent — use for post-reboot checks)
    and syslog (live — use for trigger-and-verify checks with no reboot).

    Tests using this MUST be decorated with @pytest.mark.disable_loganalyzer to
    avoid interference with the session-scoped LogAnalyzer fixture.
    """
    return BmcLogAnalyzer(duthost, marker_prefix)


def bmc_log_zgrep(duthost, pattern, tail=20, files='/var/log/syslog*'):
    """
    Historical / pre-existing-state scan that walks all rotated syslog files
    (including .gz). For trigger-and-verify checks, use make_bmc_loganalyzer +
    LogAnalyzer.analyze() instead so the scan is bounded by markers.

    Returns the matching lines (tail-N) as a string; empty if no match.

    Ansible logs every shell/command module invocation to syslog, echoing the
    full command line (including this search pattern) in a line tagged with
    ``ansible-ansible.legacy.command`` / ``ansible-ansible.legacy.shell``.
    Those lines are filtered out before ``tail`` so the scan cannot self-match
    its own command-invocation syslog entry.
    """
    r = duthost.shell(
        f"zgrep -hI -E '{pattern}' {files} 2>/dev/null "
        f"| grep -vE 'ansible-ansible\\.legacy\\.(command|shell)' "
        f"| tail -{tail}",
        module_ignore_errors=True,
    )
    return (r.get('stdout', '') or '').strip()


# --- Leak-sensor injection helpers ----------------------------------------

LIQUID_COOLING_INFO_TABLE = 'LIQUID_COOLING_INFO'


def get_sensor_data(duthost, sensor_name):
    """
    Return LIQUID_COOLING_INFO|<sensor_name> from STATE_DB as a field dict.

    Reads via ``sonic-db-cli -s STATE_DB HGETALL`` and parses the result into a
    Python dictionary (e.g. leaking, leak_severity, leak_sensor_status).
    Returns an empty dict when the key is absent.
    """
    return redis_hgetall(duthost, STATE_DB, f'{LIQUID_COOLING_INFO_TABLE}|{sensor_name}')


def inject_leak_sensor(duthost, sensor_name, leak_severity, leaking='Yes', leak_sensor_status='Good',
                       sensor_type=None, location=None):
    """HSET LIQUID_COOLING_INFO|<sensor_name> with thermalctld's wire schema."""
    fields = {
        'name': sensor_name,
        'leaking': leaking,
        # leak_status is a back-compat alias of leaking consumed by system-health
        # and legacy `leakageshow` CLI; thermalctld writes both.
        'leak_status': leaking,
        'leak_sensor_status': leak_sensor_status,
        'leak_severity': leak_severity,
    }
    if sensor_type is not None:
        fields['type'] = sensor_type
    if location is not None:
        fields['location'] = location
    redis_hset(duthost, STATE_DB, f'{LIQUID_COOLING_INFO_TABLE}|{sensor_name}', **fields)


def get_system_leak_status(duthost):
    """Return SYSTEM_LEAK_STATUS|system device_leak_status (stripped, '' if absent)."""
    return redis_hget(duthost, STATE_DB, 'SYSTEM_LEAK_STATUS|system', 'device_leak_status')


def is_real_leak_present(duthost):
    """True if SYSTEM_LEAK_STATUS|system reports an active leak that is not a test leak.

    A leak left by an earlier injection (test_leak=Enabled) does not count. When the
    test_leak field is absent, an active status is treated as a real leak."""
    status = get_system_leak_status(duthost)
    if status not in ('MINOR', 'MAJOR', 'CRITICAL'):
        return False
    return redis_hget(duthost, STATE_DB, 'SYSTEM_LEAK_STATUS|system', 'test_leak') != 'Enabled'


def set_system_leak_status(duthost, status):
    """HSET SYSTEM_LEAK_STATUS|system device_leak_status."""
    redis_hset(duthost, STATE_DB, 'SYSTEM_LEAK_STATUS|system', device_leak_status=status)


def get_platform_major_leak_num_min_sensors(duthost, default=0):
    """Return the platform-defined MIN-N from LiquidCoolingBase.get_major_leak_num_min_sensors().

    This is the system-wide default used by thermalctld when there is no user override.
    A value of 0 means the count-based MAJOR rule is off (the MAX-T escalation rule is
    independent of MIN-N). Returns `default` if the API is unavailable on this platform.
    """
    out = duthost.shell(
        "python3 -c 'from sonic_platform.chassis import Chassis; "
        "print(Chassis().get_liquid_cooling().get_major_leak_num_min_sensors())'",
        module_ignore_errors=True)
    try:
        return int((out.get('stdout') or '').strip())
    except (TypeError, ValueError):
        return default


def is_major_leak_supported(duthost):
    """True if the image supports MAJOR system leak (read-only probe of the major-leak-threshold CLI)."""
    out = duthost.shell("config liquid-cool major-leak-threshold --help 2>&1", module_ignore_errors=True)
    return out['rc'] == 0


def power_down_action_configured(duthost, action_field):
    """True if the effective policy action in `action_field` (for example system_major_leak_action)
    is a power-down action (power_off or graceful_shutdown), so an injected event would really
    shut the Switch-Host down. Read-only; LEAK_CONTROL_POLICY is not modified. Unset means the
    syslog_only default."""
    action = redis_hget(duthost, CONFIG_DB, 'LEAK_CONTROL_POLICY|policy', action_field)
    return action in ('power_off', 'graceful_shutdown')


def action_is_syslog_only(duthost, action_field):
    """True if the effective policy action in `action_field` is syslog_only (unset means the
    syslog_only default). Read-only; LEAK_CONTROL_POLICY is not modified."""
    action = redis_hget(duthost, CONFIG_DB, 'LEAK_CONTROL_POLICY|policy', action_field)
    return action in ('', None, 'syslog_only')


def get_major_leak_min_sensors(duthost, default=None):
    """Return the effective MIN-N: the number of concurrent Minor leaks at or above
    which thermalctld classifies the system as MAJOR_SYSTEM_LEAK.

    Resolution order (mirrors thermalctld):
      1. User override LEAK_CONTROL_POLICY|policy system_major_leak_num_min_sensors in CONFIG_DB (>= 2)
      2. Platform API LiquidCoolingBase.get_major_leak_num_min_sensors()
      3. `default` (None) if neither is available; a missing value is not a configured threshold

    A value of 0 means the count-based MAJOR rule is off; the MAX-T escalation rule is
    independent of MIN-N.
    """
    # LEAK_CONTROL_POLICY is a single-row table; the CLI writes key "policy".
    # redis_hget returns '' for a missing field, which int() rejects below.
    val = redis_hget(duthost, CONFIG_DB, 'LEAK_CONTROL_POLICY|policy',
                     'system_major_leak_num_min_sensors')
    try:
        override = int(val)
    except (TypeError, ValueError):
        override = None
    # thermalctld ignores an override below 2 and falls back to the platform value.
    if override is not None and override >= 2:
        return override
    platform_val = get_platform_major_leak_num_min_sensors(duthost, default=None)
    return platform_val if platform_val is not None else default


# --- Switch-Host power-cycle verification ---------------------------------

BOOT_ID_REGEX = re.compile(
    r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"
)

RebootVerificationResult = namedtuple(
    "RebootVerificationResult",
    (
        "rebooted",
        "boot_id_before",
        "boot_id_after",
        "reboot_error",
        "cause_checked",
        "cause_matched",
        "cause",
        "cause_error",
    ),
)


def is_valid_boot_id(boot_id):
    """Return True if `boot_id` is a valid kernel boot ID UUID string."""
    return isinstance(boot_id, str) and bool(BOOT_ID_REGEX.fullmatch(boot_id.strip()))


def get_host_uptime(host):
    """Return `uptime -s` (wall-clock boot timestamp, diagnostic only) of `host`; '' on failure."""
    return host.shell("uptime -s", module_ignore_errors=True).get('stdout', '').strip()


def get_host_boot_id(host):
    """Return the validated lowercase kernel boot ID UUID, or '' on failure/malformed output."""
    result = host.shell(
        "cat /proc/sys/kernel/random/boot_id",
        module_ignore_errors=True
    )
    if not isinstance(result, Mapping) or result.get('rc') not in (None, 0):
        return ''
    boot_id = (result.get('stdout') or '').strip()
    if not is_valid_boot_id(boot_id):
        return ''
    return boot_id.lower()


def wait_host_off(duthost, host, timeout=180, interval=10, delay=30):
    """Wait until the paired Switch-Host is powered off, as observed by the BMC.

    Powered-off is confirmed by two independent BMC-side signals
      1. Authoritative: the BMC reports the SWITCH-HOST module oper-status as
         'offline'. bmcctld writes this from the module's real power state
         (module.get_oper_status()), so it reflects actual power, not just liveness.
      2. Confirmation: the BMC can no longer ping the Switch-Host on its mgmt IP.
    """
    switch_host_ip = getattr(host, 'mgmt_ip', None)

    def _bmc_reports_offline():
        rows = duthost.show_and_parse("show chassis module status")
        for row in rows or []:
            if (row.get('name') or '').strip().startswith('SWITCH-HOST'):
                return (row.get('oper-status') or '').strip().lower() == 'offline'
        return False

    def _ping_unreachable():
        if not switch_host_ip:
            return True
        res = duthost.shell(f"ping -c 3 -W 1 {switch_host_ip}", module_ignore_errors=True)
        return res.get('rc') != 0

    return wait_until(timeout, interval, delay,
                      lambda: _bmc_reports_offline() and _ping_unreachable())


def wait_host_on(host, timeout=420, interval=10, delay=30):
    """Wait until the Switch-Host's critical services are fully started."""
    return wait_until(timeout, interval, delay, lambda: host.critical_services_fully_started())


def wait_host_rebooted(host, boot_id_before, timeout=420, interval=10, delay=0):
    """Wait until the host has a new kernel boot ID, then until services start."""
    def _new_boot():
        try:
            boot_id = get_host_boot_id(host)
        except (AnsibleConnectionFailure, PytestAnsibleConnectionFailure):
            return False
        return bool(boot_id) and boot_id != boot_id_before

    if not wait_until(timeout, interval, delay, _new_boot):
        return False
    return wait_host_on(host, timeout=timeout, interval=interval)


SWITCH_HOST_STARTUP_ACK = "Starting up chassis module SWITCH-HOST"


def recover_switch_host_after_power_off(duthost, host, context=""):
    """Best-effort recovery of a Switch-Host that a BMC power action left powered OFF.

    A leak/BMC-triggered power_off can leave the module powered off while CONFIG_DB
    admin_status stays 'up', which makes a bare `config chassis modules startup` a no-op.
    If the host is still off, force a clean admin down->up transition (shutdown then
    startup) to clear the stale oper_status and actually re-power it, asserting the
    startup command was accepted. Finally confirm the host powers back on.
    """
    suffix = f" {context}" if context else ""
    if wait_host_off(duthost, host, delay=5):
        # shutdown first to clear the stale oper_status / force a real down->up transition
        duthost.shell("config chassis modules shutdown SWITCH-HOST", module_ignore_errors=True)
        startup_out = duthost.shell(
            "config chassis modules startup SWITCH-HOST", module_ignore_errors=True
        ).get('stdout', '').strip()
        # Match loosely: the CLI may prepend/append warnings or trailing lines to the ack.
        pytest_assert(SWITCH_HOST_STARTUP_ACK in startup_out,
                      f"Failed to command startup Switch-Host in recovery{suffix}, got {startup_out!r}")
    pytest_assert(wait_host_on(host), f"Switch-Host did not power on{suffix}")


def _normalize_expected_causes(expected_causes):
    """Normalize an explicitly supplied `expected_causes` into a tuple of lowercase strings."""
    if isinstance(expected_causes, str):
        raw_causes = (expected_causes,)
    else:
        try:
            raw_causes = tuple(expected_causes)
        except TypeError:
            return ()
    return tuple(
        c.strip().lower()
        for c in raw_causes
        if isinstance(c, str) and c.strip()
    )


def check_host_reboot(host, pre_boot_id, expected_causes=None, pre_uptime=None):
    """Evaluate whether `host` rebooted using kernel boot IDs and optional cause validation.

    Reboot occurrence is proven strictly by valid, differing `/proc/sys/kernel/random/boot_id`
    UUIDs. Missing or malformed boot IDs never count as a reboot. Wall-clock timestamps
    (`pre_uptime`) are included as diagnostics only.

    `expected_causes=None` skips reboot-cause validation and logs that cause was not checked.
    Any non-None `expected_causes` (a single cause string or an iterable of cause strings) is
    enforced strictly against `show reboot-cause`.
    """
    pre_valid = is_valid_boot_id(pre_boot_id)
    pre_norm = pre_boot_id.strip().lower() if pre_valid else ''
    post_norm = get_host_boot_id(host)
    post_valid = is_valid_boot_id(post_norm)

    diag = f" (diagnostic pre_uptime={pre_uptime!r})" if pre_uptime else ""
    if not pre_valid:
        rebooted = False
        reboot_error = (
            f"Invalid or missing pre-reboot host boot_id: {pre_boot_id!r}{diag}"
        )
    elif not post_valid:
        rebooted = False
        reboot_error = (
            f"Invalid or missing post-reboot host boot_id (pre={pre_norm!r}){diag}"
        )
    elif post_norm == pre_norm:
        rebooted = False
        reboot_error = (
            f"Host boot_id did not change: pre={pre_norm!r} post={post_norm!r}{diag}"
        )
    else:
        rebooted = True
        reboot_error = None

    if expected_causes is None:
        logger.info(
            "Host reboot-cause validation skipped (expected_causes=None); "
            "boot_id pre=%r post=%r%s",
            pre_norm or pre_boot_id, post_norm, diag,
        )
        return RebootVerificationResult(
            rebooted=rebooted,
            boot_id_before=pre_norm,
            boot_id_after=post_norm,
            reboot_error=reboot_error,
            cause_checked=False,
            cause_matched=None,
            cause=None,
            cause_error=None,
        )

    normalized_causes = _normalize_expected_causes(expected_causes)
    if not normalized_causes:
        return RebootVerificationResult(
            rebooted=rebooted,
            boot_id_before=pre_norm,
            boot_id_after=post_norm,
            reboot_error=reboot_error,
            cause_checked=True,
            cause_matched=False,
            cause='',
            cause_error=(
                f"expected_causes was explicitly provided but empty/invalid: {expected_causes!r}"
            ),
        )

    cause_res = host.shell('show reboot-cause', module_ignore_errors=True)
    cause_rc = cause_res.get('rc') if isinstance(cause_res, Mapping) else 1
    cause = ((cause_res.get('stdout') or '') if isinstance(cause_res, Mapping) else '').strip().lower()
    if cause_rc not in (None, 0):
        cause_matched = False
        cause_error = (
            f"show reboot-cause failed (rc={cause_rc}, output={cause!r}); "
            f"expected one of {normalized_causes}"
        )
    elif not cause:
        cause_matched = False
        cause_error = (
            f"show reboot-cause returned empty output; expected one of {normalized_causes}"
        )
    elif not any(c in cause for c in normalized_causes):
        cause_matched = False
        cause_error = (
            f"Host reboot-cause {cause!r} not in expected set {normalized_causes}"
        )
    else:
        cause_matched = True
        cause_error = None

    return RebootVerificationResult(
        rebooted=rebooted,
        boot_id_before=pre_norm,
        boot_id_after=post_norm,
        reboot_error=reboot_error,
        cause_checked=True,
        cause_matched=cause_matched,
        cause=cause,
        cause_error=cause_error,
    )


def verify_host_reboot(host, pre_boot_id, expected_causes=None, pre_uptime=None):
    """Assert `host` rebooted (valid changed kernel boot_id) and optionally verify reboot-cause.

    `expected_causes=None` skips cause verification (logged). Any explicitly provided
    `expected_causes` (string or iterable of strings) is validated strictly.
    """
    result = check_host_reboot(
        host,
        pre_boot_id,
        expected_causes=expected_causes,
        pre_uptime=pre_uptime,
    )
    pytest_assert(result.rebooted, result.reboot_error)
    if result.cause_checked:
        pytest_assert(result.cause_matched, result.cause_error)
    return result


def verify_host_no_reboot(host, pre_boot_id, context=""):
    """Assert `host` did NOT reboot (both pre and post boot IDs are valid and identical)."""
    suffix = f" ({context})" if context else ""
    pytest_assert(
        is_valid_boot_id(pre_boot_id),
        f"Invalid or missing pre-check host boot_id: {pre_boot_id!r}{suffix}",
    )
    pre_norm = pre_boot_id.strip().lower()
    post_norm = get_host_boot_id(host)
    pytest_assert(
        is_valid_boot_id(post_norm),
        f"Invalid or missing post-check host boot_id (pre={pre_norm!r}){suffix}",
    )
    pytest_assert(
        post_norm == pre_norm,
        f"Host unexpectedly rebooted{suffix}: pre={pre_norm!r} post={post_norm!r}",
    )
    return post_norm


def verify_bmc_initiated_reboot(host, pre_boot_id,
                                expected_causes=BMC_INITIATED_REBOOT_CAUSES,
                                pre_uptime=None):
    """Assert paired Switch-Host rebooted (boot_id changed) with a BMC-initiated cause.

    `expected_causes` defaults to `BMC_INITIATED_REBOOT_CAUSES`; passing `None` skips
    reboot-cause validation while still enforcing boot-ID proof of reboot.
    """
    return verify_host_reboot(
        host,
        pre_boot_id,
        expected_causes=expected_causes,
        pre_uptime=pre_uptime,
    )
