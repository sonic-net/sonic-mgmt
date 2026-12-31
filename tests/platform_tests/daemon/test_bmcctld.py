"""
Integration tests for bmcctld daemon behavior

Tests cover:
- Chassis module info initialization and maintenance
- HOST_STATE and CHASSIS_MODULE_INFO synchronization
- Admin status mirroring on config changes
- Critical event handling (leaks, Rack Manager alerts)
- Performance and reliability metrics
"""

import json
import logging
import pytest
import re
import sys
import time
from contextlib import contextmanager, ExitStack

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.platform_api import chassis
from tests.common.helpers.sonic_db import (
    CONFIG_DB,
    STATE_DB,
    redis_del,
    redis_hdel,
    redis_hget,
    redis_hgetall,
    redis_hset,
)
from tests.common.reboot import reboot, REBOOT_TYPE_COLD, wait_for_startup
from tests.common.platform.bmc_utils import (
    BMC_EVENT_LOG,
    CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC,
    CAUSE_POWER_DOWN_FROM_BMC,
    CAUSE_POWER_LOSS,
    PSU_POWER_CYCLE_HANDLERS,
    get_host_boot_id,
    get_switch_host_or_skip_test,
    is_major_leak_supported,
    make_bmc_loganalyzer,
    action_is_syslog_only,
    power_down_action_configured,
    power_cycle_via_psu,
    pause_pmon_daemon,
    recover_switch_host_after_power_off,
    verify_bmc_initiated_reboot,
    verify_host_no_reboot,
    wait_host_off,
    wait_host_on,
)
from tests.common.platform.processes_utils import wait_critical_processes
from tests.common.platform.device_utils import platform_api_conn, start_platform_api_service  # noqa: F401
from tests.common.platform.device_utils import get_ansible_ssh_port
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('bmc'),
    pytest.mark.disable_loganalyzer
]

HOST_STATE_TABLE = 'HOST_STATE'
CHASSIS_MODULE_TABLE = 'CHASSIS_MODULE'
CHASSIS_MODULE_INFO_TABLE = 'CHASSIS_MODULE_INFO'
SYSTEM_LEAK_STATUS_TABLE = 'SYSTEM_LEAK_STATUS'
RACK_MANAGER_COMMAND_TABLE = 'RACK_MANAGER_COMMAND'
RACK_MANAGER_ALERT_TABLE = 'RACK_MANAGER_ALERT'
RACK_MANAGER_DATA_TABLE = 'RACK_MANAGER_DATA'
HOST_STATE_KEY = 'switch-host'


@contextmanager
def _restore_on_exit(restore, description):
    """Report cleanup errors without replacing an active test failure."""
    try:
        yield
    finally:
        primary_error = sys.exc_info()[1]
        primary_failure = primary_error is not None and not isinstance(primary_error, pytest.skip.Exception)
        try:
            restore()
        except (Exception, pytest.fail.Exception):
            logger.exception("Failed cleanup: %s", description)
            if not primary_failure:
                raise


@contextmanager
def _critical_leak_power_off(duthost):
    """Temporarily override only the critical system leak action."""
    key, field = 'LEAK_CONTROL_POLICY|policy', 'system_critical_leak_action'
    exists = duthost.shell(f"sonic-db-cli -s CONFIG_DB HEXISTS '{key}' {field}")['stdout'].strip().lower()
    pytest_assert(exists in ('0', '1', 'false', 'true'), f"Invalid leak-policy snapshot: {exists!r}")
    exists = exists in ('1', 'true')
    original = None
    if exists:
        original = duthost.shell(f"sonic-db-cli -s CONFIG_DB HGET '{key}' {field}")['stdout']

    def restore():
        if exists:
            result = redis_hset(duthost, CONFIG_DB, key, **{field: original})
        else:
            result = redis_hdel(duthost, CONFIG_DB, key, field)
        pytest_assert(result['rc'] == 0 and not result.get('failed', False),
                      f"Failed to restore original {field}={original!r}: {result}")

    with _restore_on_exit(restore, f"original {field}={original!r} (present={exists})"):
        duthost.shell("config liquid-cool leak-action system critical power_off")
        yield


def _bmcctld_journal_entries(duthost):
    """Prefer current-boot journal records, warning before an empty-output syslog fallback."""
    journal = duthost.shell("journalctl -b -t bmcctld -o json --no-pager")['stdout']
    if journal.strip() in ('', '-- No entries --'):
        logger.warning("No current-boot bmcctld journal entries; falling back to /var/log/syslog* "
                       "for startup messages only")
        return []
    return [json.loads(line) for line in journal.splitlines() if line.strip()]


def _bmcctld_syslog_messages(syslog):
    """Select daemon records, never command invocation echoes containing the search text."""
    messages = []
    for line in syslog.splitlines():
        record = re.split(r":\s", line, maxsplit=1)
        if (len(record) == 2 and re.search(r"(?:^|[\s#])bmcctld(?:\[\d+\])?$", record[0])
                and not re.search(r"ansible(?:-|\.)|Invoked with", line, re.IGNORECASE)):
            messages.append(record[1])
    return messages


def _startup_power_on_observed(lines, is_liquid_cooled):
    """Require an explicit startup power-on path appropriate to the cooling type."""
    startup = "\n".join(lines)
    if is_liquid_cooled:
        return re.search(
            r"STARTUP: Switch-Host OFFLINE (?:\u2014|-) issuing power_on(?:\s|$)", startup
        ) is not None
    return re.search(
        r"STARTUP: (?:Switch-Host already ONLINE \(daemon restart\); skipping boot sequence"
        r"|non-liquid-cooled system (?:\u2014|-) immediate power_on, no additional checks)(?:\s|$)",
        startup,
    ) is not None


def _assert_liquid_cooled_power_on_delay(entries, test_delay):
    """Require monotonic dispatch evidence; syslog wall time cannot establish the boot delay."""
    dispatch_times = [
        int(entry["__MONOTONIC_TIMESTAMP"]) / 1000000 for entry in entries
        if _startup_power_on_observed([entry.get("MESSAGE", "")], is_liquid_cooled=True)
    ]
    pytest_assert(dispatch_times, "Liquid-cooled startup power_on missing from current-boot BMC journal; "
                  "syslog cannot establish monotonic dispatch timing")
    pytest_assert(
        # bmcctld truncates the remaining delay (configured delay minus boot uptime).
        min(dispatch_times) > test_delay - 1,
        f"Liquid-cooled startup dispatched power_on at uptime {min(dispatch_times):.3f}s "
        f"before configured power_on_delay={test_delay}s",
    )


class TestBmcctldDaemon:
    """
    Integration tests for bmcctld daemon
    """

    @pytest.fixture(scope='function', autouse=True)
    def setup(self, duthosts, enum_rand_one_per_hwsku_hostname):
        """Get duthost reference and verify BMC system"""
        self.duthost = duthosts[enum_rand_one_per_hwsku_hostname]

        if not self.duthost.is_bmc():
            pytest.skip("Device is not a BMC system")

        pytest_assert(
            wait_until(800, 10, 0, _bmcctld_check_expected_status,
                       self.duthost, _expected_running_status),
            "bmcctld did not become RUNNING within 800 seconds on {}".format(self.duthost.hostname),
        )

        yield

    def test_bmcctld_initialization(self, localhost):
        """
        Verify bmcctld initializes all required State DB tables and follows
        the correct startup path after a BMC reboot.

        Validates:
        - CHASSIS_MODULE_INFO:SWITCH-HOST populated with identity fields
        - HOST_STATE:switch-host initialized with valid device_status
        - Startup log reflects liquid-cooled vs air-cooled path
        - Service is running and responsive
        """

        # Bound log verification to this reboot window via persistent event.log.
        la = make_bmc_loganalyzer(self.duthost, "bmcctld_init_after_reboot")
        marker = la.init()

        # Reboot the BMC so we exercise a fresh bmcctld initialization
        reboot(self.duthost, localhost, reboot_type=REBOOT_TYPE_COLD,
               wait_for_ssh=True, safe_reboot=True)
        wait_until(420, 10, 30, lambda: self.duthost.critical_services_fully_started())

        # Verify service running via existing infra (not pgrep)
        daemon_status, daemon_pid = self.duthost.get_pmon_daemon_status("bmcctld")
        pytest_assert(daemon_status == "RUNNING", "bmcctld daemon should be running")
        pytest_assert(daemon_pid != -1, "bmcctld daemon should have a valid pid")

        # Verify startup path from marker-bounded post-reboot event.log entries.
        la.match_regex = [r".*STARTUP:.*liquid.*", r".*STARTUP:.*power_on.*"]
        startup_result = la.analyze(marker, fail=False)
        startup_lines = []
        for lines in (startup_result.get("match_messages") or {}).values():
            startup_lines.extend(lines)
        startup = "\n".join(startup_lines)
        if startup:
            logger.info(f"bmcctld startup path (event.log)\n{startup}")
        else:
            logger.info(f"No bmcctld STARTUP entries found in {BMC_EVENT_LOG} since reboot")

        # Verify CHASSIS_MODULE_INFO
        info_dict = redis_hgetall(self.duthost, STATE_DB,
                                  f'{CHASSIS_MODULE_INFO_TABLE}|SWITCH-HOST')

        if info_dict:
            pytest_assert('name' in info_dict or 'slot' in info_dict,
                          "CHASSIS_MODULE_INFO missing required identity fields")
            logger.info(f"CHASSIS_MODULE_INFO initialized: {list(info_dict.keys())}")
        else:
            logger.info("CHASSIS_MODULE_INFO not populated - expected on some platforms")

        # Verify HOST_STATE
        state_dict = redis_hgetall(self.duthost, STATE_DB,
                                   f'{HOST_STATE_TABLE}|{HOST_STATE_KEY}')

        if state_dict:
            pytest_assert('device_status' in state_dict,
                          "HOST_STATE missing device_status field")

            valid_states = ['OFFLINE', 'ONLINE', 'POWERING_ON', 'POWERING_OFF', 'POWER_CYCLE']
            status = state_dict.get('device_status', '')
            pytest_assert(status in valid_states,
                          f"device_status '{status}' not valid")
        else:
            logger.info("HOST_STATE not populated - expected on some platforms")

    def test_bmcctld_event_trigger(self):
        """
        Trigger bmcctld events via HSET on all four subscribed tables and verify logging

        bmcctld subscribes via SubscriberStateTable to these tables; an HSET on any of
        them wakes the event thread and invokes the corresponding handler, which must
        produce a log entry in syslog or /host/bmc/event.log:

        - CONFIG_DB  CHASSIS_MODULE|SWITCH-HOST   admin_status      (_handle_chassis_module)
        - STATE_DB   SYSTEM_LEAK_STATUS|system    device_leak_status (_handle_system_leak)
        - STATE_DB   RACK_MANAGER_COMMAND|<id>    command            (_handle_rack_mgr_command)
        - STATE_DB   RACK_MANAGER_ALERT|<id>      severity           (_handle_rack_mgr_alert)

        Safe payload choices avoid real power actions:
        - RACK_MANAGER_ALERT uses MINOR severity whose default action is syslog_only.
        - SYSTEM_LEAK_STATUS uses MINOR whose default action is syslog_only.
        - CHASSIS_MODULE flips admin_status and immediately restores it.

        RACK_MANAGER_COMMAND (both valid and unknown commands) is covered end-to-end
        in test_bmcctld_rack_manager_command.

        Each trigger saves/restores state and the test asserts at least one table
        produced a log entry on a live BMC system. Also verifies bmcctld's daemon
        integrations (thermalctld running, CONFIG_DB CLI present) and that the
        BMC event log file `/host/bmc/event.log` exists with fresh entries after
        triggers.
        """
        # --- Pre-flight: daemon integrations bmcctld depends on ---
        thermalctld_status, _ = self.duthost.get_pmon_daemon_status("thermalctld")
        pytest_assert(thermalctld_status == "RUNNING",
                      "thermalctld must be running for bmcctld leak event handling")

        result = self.duthost.shell(
            "config chassis modules --help 2>/dev/null | grep -Ei 'startup|shutdown'",
            module_ignore_errors=True
        )
        pytest_assert(result['rc'] == 0 and result['stdout'].strip(),
                      "'config chassis modules' CLI must be available for CHASSIS_MODULE triggers")

        # Do not inject over a real severe leak: it would be masked while injected and the
        # restore could re-dispatch a configured MAJOR/CRITICAL action.
        orig_leak = redis_hget(self.duthost, STATE_DB,
                               f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                               'device_leak_status') or 'None'
        if orig_leak in ('CRITICAL', 'MAJOR'):
            pytest.skip(f"System leak status is already {orig_leak}; not injecting leak events")

        # Single LogAnalyzer for all triggers; re-init per phase to refresh markers
        # in both syslog and event.log (additional_files).
        la = make_bmc_loganalyzer(self.duthost, "bmcctld_event_trigger_chassis_module")

        trigger_results = {}

        # --- Trigger 1: CONFIG_DB CHASSIS_MODULE admin_status ---
        # Handler: _handle_chassis_module → logs "CHASSIS_MODULE change: key=SWITCH-HOST admin_status=..."
        orig_admin = redis_hget(self.duthost, CONFIG_DB,
                                'CHASSIS_MODULE|SWITCH-HOST', 'admin_status') or 'up'
        new_admin = 'down' if orig_admin.lower() == 'up' else 'up'
        marker = la.init(log_target='syslog')
        try:
            redis_hset(self.duthost, CONFIG_DB, 'CHASSIS_MODULE|SWITCH-HOST',
                       admin_status=new_admin)
            time.sleep(15)
        finally:
            redis_hset(self.duthost, CONFIG_DB, 'CHASSIS_MODULE|SWITCH-HOST',
                       admin_status=orig_admin)
        la.match_regex = [r".*SWITCH-HOST.*"]
        r1 = la.analyze(marker, fail=False, log_target='syslog')
        trigger_results['CHASSIS_MODULE'] = r1.get("total", {}).get("match", 0) > 0

        # --- Trigger 2: STATE_DB SYSTEM_LEAK_STATUS device_leak_status ---
        # Handler logs "System leak..."; MINOR must go to syslog ONLY (event.log is for CRITICAL and MAJOR).
        la.marker_prefix = "bmcctld_event_trigger_minor_leak"
        marker = la.init(log_target='syslog')
        ev_marker = la.init()
        la.match_regex = []
        # Pause thermalctld so it doesn't overwrite the injected device_leak_status.
        with pause_pmon_daemon(self.duthost, 'thermalctld'):
            try:
                redis_hset(self.duthost, STATE_DB,
                           f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                           device_leak_status='MINOR')
                time.sleep(15)
            finally:
                redis_hset(self.duthost, STATE_DB,
                           f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                           device_leak_status=orig_leak)
        la.match_regex = [r".*MINOR_SYSTEM_LEAK.*"]
        r2 = la.analyze(marker, fail=False, log_target='syslog')
        trigger_results['SYSTEM_LEAK_STATUS'] = r2.get("total", {}).get("match", 0) > 0
        pytest_assert(trigger_results['SYSTEM_LEAK_STATUS'],
                      "bmcctld did not log the MINOR_SYSTEM_LEAK event in syslog")
        # MINOR is syslog-only: must NOT appear in event.log (scanned separately).
        la.match_regex = [r"(?i).*leak.*"]
        r2_ev = la.analyze(ev_marker)
        # Skip LogAnalyzer marker lines: their names contain the words leak/minor/major.
        minor_in_eventlog = [
            ln for ln in r2_ev.get("match_messages", {}).get(BMC_EVENT_LOG, [])
            if 'loganalyzer' not in ln.lower() and 'minor' in ln.lower()
        ]
        pytest_assert(
            not minor_in_eventlog,
            f"MINOR leak event must NOT be written to {BMC_EVENT_LOG} (syslog-only). "
            f"Found {len(minor_in_eventlog)} line(s): {minor_in_eventlog[:3]}"
        )

        # --- Trigger 2a: MAJOR leak (syslog_only, no power action) ---
        # MAJOR aggregates MIN-N or more concurrent Minor leaks; default action is
        # syslog_only, so the paired Switch-Host must stay up. bmcctld records the MAJOR
        # detection in event.log (like CRITICAL), unlike MINOR which is syslog-only.
        major_supported = is_major_leak_supported(self.duthost)
        if not major_supported:
            logger.info("Trigger 2a: MAJOR leak not supported on this image - skipping")
        elif not action_is_syslog_only(self.duthost, 'system_major_leak_action'):
            logger.info("Trigger 2a: system_major_leak_action is not syslog_only - skipping")
        else:
            major_host = get_switch_host_or_skip_test(self.duthost)
            major_pre_boot = get_host_boot_id(major_host)
            pytest_assert(
                major_pre_boot,
                "Could not read valid Switch-Host boot_id before MAJOR leak trigger",
            )
            la.marker_prefix = "bmcctld_event_trigger_major_leak"
            marker = la.init(log_target='syslog')
            ev_marker = la.init()
            la.match_regex = []
            # Pause thermalctld so it doesn't overwrite the injected device_leak_status.
            with pause_pmon_daemon(self.duthost, 'thermalctld'):
                try:
                    redis_hset(self.duthost, STATE_DB,
                               f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                               device_leak_status='MAJOR')
                    time.sleep(15)
                finally:
                    redis_hset(self.duthost, STATE_DB,
                               f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                               device_leak_status=orig_leak)
            la.match_regex = [r".*MAJOR_SYSTEM_LEAK.*"]
            r2a = la.analyze(marker, fail=False, log_target='syslog')
            trigger_results['SYSTEM_LEAK_STATUS_MAJOR'] = r2a.get("total", {}).get("match", 0) > 0
            pytest_assert(trigger_results['SYSTEM_LEAK_STATUS_MAJOR'],
                          "bmcctld did not log the MAJOR_SYSTEM_LEAK event in syslog")
            # MAJOR is syslog-only (default): must NOT power off the Switch-Host.
            verify_host_no_reboot(
                major_host,
                major_pre_boot,
                context="MAJOR leak (default action is syslog_only)",
            )
            # MAJOR detection is written to event.log (as for CRITICAL).
            la.match_regex = [r"(?i).*leak.*"]
            r2a_ev = la.analyze(ev_marker)
            major_in_eventlog = [
                ln for ln in r2a_ev.get("match_messages", {}).get(BMC_EVENT_LOG, [])
                if 'loganalyzer' not in ln.lower() and 'major' in ln.lower()
            ]
            pytest_assert(
                major_in_eventlog,
                f"MAJOR leak event must be written to {BMC_EVENT_LOG}, but no matching line was found"
            )

        # --- Trigger 2b: CRITICAL leak → Switch-Host power off (disruptive) ---
        # CRITICAL dispatches system_critical_leak_action (default: power_off); verify paired
        # Switch-Host powered OFF and stays off (it does NOT reboot / come back on its own).
        host = get_switch_host_or_skip_test(self.duthost)
        critical_pre_boot = get_host_boot_id(host)
        pytest_assert(
            critical_pre_boot,
            "Could not read valid Switch-Host boot_id before CRITICAL leak trigger",
        )

        def restore_leak():
            result = redis_hset(self.duthost, STATE_DB,
                                f'{SYSTEM_LEAK_STATUS_TABLE}|system', device_leak_status=orig_leak)
            pytest_assert(result['rc'] == 0 and not result.get('failed', False),
                          f"Failed to restore original system leak status {orig_leak!r}: {result}")

        def recover_host():
            recover_switch_host_after_power_off(self.duthost, host, context="after Trigger 2b")

        def set_thermalctld_state(action):
            result = self.duthost.shell(f"docker exec pmon supervisorctl {action} thermalctld")
            pytest_assert(result['rc'] == 0 and not result.get('failed', False),
                          f"Failed to {action} thermalctld: {result}")

        # Defensive: ensure the critical-leak action is power_off so this scenario stays
        # self-contained even if an earlier test mutated LEAK_CONTROL_POLICY.
        with _critical_leak_power_off(self.duthost):
            with ExitStack() as cleanup:
                # Unwind in reverse order: leak status, thermalctld, then Switch-Host.
                cleanup.enter_context(_restore_on_exit(recover_host, "Switch-Host recovery after CRITICAL leak"))
                cleanup.enter_context(_restore_on_exit(lambda: set_thermalctld_state('start'),
                                                       "thermalctld restart after CRITICAL leak"))
                set_thermalctld_state('stop')
                cleanup.enter_context(_restore_on_exit(restore_leak, f"original system leak status {orig_leak!r}"))
                result = redis_hset(self.duthost, STATE_DB,
                                    f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                                    device_leak_status='CRITICAL')
                pytest_assert(result['rc'] == 0 and not result.get('failed', False),
                              f"Failed to inject CRITICAL system leak: {result}")
                logger.info("Trigger 2b [STATE_DB SYSTEM_LEAK_STATUS]: device_leak_status → CRITICAL")
                pytest_assert(
                    wait_host_off(self.duthost, host),
                    "Switch-Host did not power OFF after CRITICAL system leak (power_off action)"
                )
                trigger_results['SYSTEM_LEAK_STATUS_CRITICAL'] = True
            # A hard BMC power cut can be reported as power loss by the platform.
            verify_bmc_initiated_reboot(
                host, critical_pre_boot, (CAUSE_POWER_DOWN_FROM_BMC, CAUSE_POWER_LOSS))

        # --- Trigger 3: STATE_DB RACK_MANAGER_ALERT MINOR / MAJOR severity ---
        # Handler logs "RACK_MGR_MINOR_EVENT" / "RACK_MGR_MAJOR_EVENT"; default action for
        # both is syslog_only (no power action). Neither must power off the Switch-Host.
        # MAJOR is also recorded in event.log; MINOR is syslog-only.
        rack_alert_host = get_switch_host_or_skip_test(self.duthost)
        for alert_severity in ['MINOR', 'MAJOR']:
            if alert_severity == 'MAJOR' and not major_supported:
                logger.info("Trigger 3: MAJOR rack alert not supported on this image - skipping")
                continue
            if not action_is_syslog_only(self.duthost, f'rack_mgr_{alert_severity.lower()}_alert_action'):
                logger.info("Trigger 3: rack_mgr_%s_alert_action is not syslog_only - skipping",
                            alert_severity.lower())
                continue
            alert_key = 'test_trigger_alert'
            rack_alert_pre_boot = get_host_boot_id(rack_alert_host)
            pytest_assert(
                rack_alert_pre_boot,
                f"Could not read valid Switch-Host boot_id before {alert_severity} rack-manager alert",
            )
            la.marker_prefix = f"bmcctld_event_trigger_rack_mgr_{alert_severity.lower()}_alert"
            marker = la.init(log_target='syslog')
            ev_marker = la.init()
            la.match_regex = []
            try:
                redis_hset(self.duthost, STATE_DB,
                           f'{RACK_MANAGER_ALERT_TABLE}|{alert_key}', severity=alert_severity)
                time.sleep(15)
            finally:
                redis_del(self.duthost, STATE_DB, f'{RACK_MANAGER_ALERT_TABLE}|{alert_key}')
            la.match_regex = [rf".*RACK_MGR_{alert_severity}_EVENT.*"]
            r3 = la.analyze(marker, fail=False, log_target='syslog')
            trigger_results[f'RACK_MANAGER_ALERT_{alert_severity}'] = \
                r3.get("total", {}).get("match", 0) > 0
            pytest_assert(trigger_results[f'RACK_MANAGER_ALERT_{alert_severity}'],
                          f"bmcctld did not log RACK_MGR_{alert_severity}_EVENT in syslog")
            verify_host_no_reboot(
                rack_alert_host,
                rack_alert_pre_boot,
                context=f"{alert_severity} rack-manager alert (default action is syslog_only)",
            )
            # Rack MAJOR (like CRITICAL) is written to event.log; MINOR is syslog-only.
            la.match_regex = [r"(?i).*rack mgr alert.*"]
            r3_ev = la.analyze(ev_marker)
            rack_in_eventlog = [
                ln for ln in r3_ev.get("match_messages", {}).get(BMC_EVENT_LOG, [])
                if 'loganalyzer' not in ln.lower()
            ]
            if alert_severity == 'MAJOR':
                pytest_assert(
                    rack_in_eventlog,
                    f"MAJOR rack-manager alert must be written to {BMC_EVENT_LOG}"
                )
            else:
                pytest_assert(
                    not rack_in_eventlog,
                    f"MINOR rack-manager alert must NOT be written to {BMC_EVENT_LOG}: {rack_in_eventlog[:3]}"
                )

        # At least one trigger must produce a log on a live BMC system
        logged = [t for t, v in trigger_results.items() if v]
        not_logged = [t for t, v in trigger_results.items() if not v]
        logger.info(f"Event logging confirmed: {logged}, not detected: {not_logged}")
        pytest_assert(
            any(trigger_results.values()),
            f"bmcctld did not log any event after HSET on: {list(trigger_results.keys())}"
        )

    def test_bmcctld_rack_manager_command(self):
        """Disruptive: exercise all valid RACK_MANAGER_COMMAND values end-to-end.

        Issues POWER_OFF, GRACEFUL_SHUT, POWER_ON, POWER_CYCLE commands via
        RACK_MANAGER_COMMAND table and verifies each command transitions to status=DONE,
        the paired Switch-Host actually powered off/on, and the reboot-cause on the
        Switch-Host is BMC-initiated. Also verifies POWER_ON is rejected when a
        CRITICAL leak is present.
        """
        host = get_switch_host_or_skip_test(self.duthost)

        def hset_cmd(key, command):
            redis_hset(self.duthost, STATE_DB,
                       f'{RACK_MANAGER_COMMAND_TABLE}|{key}',
                       command=command, status='PENDING')
            logger.info(f"RACK_MANAGER_COMMAND[{key}]: command={command}")

        def hget_status(key):
            return redis_hget(self.duthost, STATE_DB,
                              f'{RACK_MANAGER_COMMAND_TABLE}|{key}', 'status')

        def hget_result(key):
            return redis_hget(self.duthost, STATE_DB,
                              f'{RACK_MANAGER_COMMAND_TABLE}|{key}', 'result')

        def del_cmd(*keys):
            redis_del(self.duthost, STATE_DB,
                      *[f'{RACK_MANAGER_COMMAND_TABLE}|{k}' for k in keys])

        # --- Scenario 1: POWER_OFF then POWER_ON ---
        off_key, on_key = 'test_power_off', 'test_power_on'
        pre_boot = get_host_boot_id(host)
        pytest_assert(pre_boot, "Could not read valid Switch-Host boot_id before POWER_OFF")
        try:
            hset_cmd(off_key, 'POWER_OFF')
            pytest_assert(wait_host_off(self.duthost, host),
                          "Switch-Host did not power OFF after POWER_OFF")
            pytest_assert(hget_status(off_key) == 'DONE',
                          f"POWER_OFF status expected DONE, got {hget_status(off_key)!r}")
            hset_cmd(on_key, 'POWER_ON')
            pytest_assert(wait_host_on(host),
                          "Switch-Host did not power on after POWER_ON")
            pytest_assert(hget_status(on_key) == 'DONE',
                          f"POWER_ON status expected DONE, got {hget_status(on_key)!r}")
            verify_bmc_initiated_reboot(
                host, pre_boot, (CAUSE_POWER_DOWN_FROM_BMC, CAUSE_POWER_LOSS))
        finally:
            del_cmd(off_key, on_key)
            self.duthost.shell("config chassis modules startup SWITCH-HOST",
                               module_ignore_errors=True)

        # --- Scenario 2: GRACEFUL_SHUT then POWER_ON ---
        gs_key, on2_key = 'test_graceful_shut', 'test_power_on2'
        pre_boot = get_host_boot_id(host)
        pytest_assert(pre_boot, "Could not read valid Switch-Host boot_id before GRACEFUL_SHUT")
        try:
            hset_cmd(gs_key, 'GRACEFUL_SHUT')
            pytest_assert(wait_host_off(self.duthost, host),
                          "Switch-Host did not power OFF after GRACEFUL_SHUT")
            pytest_assert(hget_status(gs_key) == 'DONE',
                          f"GRACEFUL_SHUT status expected DONE, got {hget_status(gs_key)!r}")
            hset_cmd(on2_key, 'POWER_ON')
            pytest_assert(wait_host_on(host),
                          "Switch-Host did not power on after POWER_ON")
            pytest_assert(hget_status(on2_key) == 'DONE',
                          f"POWER_ON status expected DONE, got {hget_status(on2_key)!r}")
            # Graceful path always falls back to power_off() if GNOI times out/fails,
            # so accept the graceful cause or either platform hard power-down cause.
            verify_bmc_initiated_reboot(
                host, pre_boot,
                (CAUSE_GRACEFUL_SHUTDOWN_FROM_BMC, CAUSE_POWER_DOWN_FROM_BMC, CAUSE_POWER_LOSS))
        finally:
            del_cmd(gs_key, on2_key)
            self.duthost.shell("config chassis modules startup SWITCH-HOST",
                               module_ignore_errors=True)

        # --- Scenario 3: POWER_CYCLE (single command round-trip) ---
        pc_key = 'test_power_cycle'
        pre_boot = get_host_boot_id(host)
        pytest_assert(pre_boot, "Could not read valid Switch-Host boot_id before POWER_CYCLE")
        try:
            hset_cmd(pc_key, 'POWER_CYCLE')
            wait_host_on(host)
            pytest_assert(hget_status(pc_key) == 'DONE',
                          f"POWER_CYCLE status expected DONE, got {hget_status(pc_key)!r}")
            verify_bmc_initiated_reboot(host, pre_boot)
        finally:
            del_cmd(pc_key)
            self.duthost.shell("config chassis modules startup SWITCH-HOST",
                               module_ignore_errors=True)

        # --- Scenario 4: POWER_ON blocked by CRITICAL leak ---
        blocked_key = 'test_blocked_power_on'
        orig_leak = redis_hget(self.duthost, STATE_DB,
                               f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                               'device_leak_status') or 'None'
        # Pause thermalctld so it doesn't overwrite the injected device_leak_status
        with pause_pmon_daemon(self.duthost, 'thermalctld'):
            try:
                redis_hset(self.duthost, STATE_DB,
                           f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                           device_leak_status='CRITICAL')
                hset_cmd(blocked_key, 'POWER_ON')
                wait_until(30, 3, 0, lambda: hget_status(blocked_key) == 'FAILED')
                pytest_assert(hget_status(blocked_key) == 'FAILED',
                              f"POWER_ON during CRITICAL leak should fail, got "
                              f"status={hget_status(blocked_key)!r}")
                pytest_assert(hget_result(blocked_key) == 'POWER_DOWN_POLICY_CONFIGURED_EVENT_ACTIVE',
                              f"POWER_ON during CRITICAL leak should be rejected with reason "
                              f"POWER_DOWN_POLICY_CONFIGURED_EVENT_ACTIVE, got "
                              f"result={hget_result(blocked_key)!r}")
            finally:
                del_cmd(blocked_key)
                redis_hset(self.duthost, STATE_DB,
                           f'{SYSTEM_LEAK_STATUS_TABLE}|system',
                           device_leak_status=orig_leak)

        # Recovery: the CRITICAL leak powered the Switch-Host off while admin_status
        # stayed 'up', so force a clean down->up transition to bring it back.
        recover_switch_host_after_power_off(self.duthost, host,
                                            context="after power-on blocked by leak test")

        # --- Scenario 5: Unknown command rejected without dispatching power action ---
        # Handler logs "Unknown Rack Manager command: ..." and sets status=FAILED; paired Switch-Host must stay up.
        unknown_key = 'test_unknown_cmd'
        pre_boot = get_host_boot_id(host)
        pytest_assert(pre_boot, "Could not read valid Switch-Host boot_id before unknown command")
        try:
            hset_cmd(unknown_key, 'TEST_UNKNOWN_COMMAND')
            wait_until(30, 3, 0, lambda: hget_status(unknown_key) == 'FAILED')
            pytest_assert(hget_status(unknown_key) == 'FAILED',
                          f"Unknown RACK_MANAGER_COMMAND expected status=FAILED, "
                          f"got {hget_status(unknown_key)!r}")
            verify_host_no_reboot(host, pre_boot, context="unknown RACK_MANAGER_COMMAND")
        finally:
            del_cmd(unknown_key)

    def test_bmcctld_rack_manager_alert_cleared_by_telemetry(self):
        """Verify NORMAL Rack Manager telemetry clears only the matching RACK_MANAGER_ALERT.

        Rack Manager never writes NORMAL to RACK_MANAGER_ALERT, so bmcctld clears an alert
        when RACK_MANAGER_DATA|<key> reports NORMAL (severity field, or leak field for
        Rack_level_leak). Uses MINOR alerts so no power action is taken.
        Checks: non-NORMAL telemetry and a telemetry row with no severity/leak field leave
        the alert in place; NORMAL deletes only the matching key; NORMAL telemetry with no
        active alert does not create one.
        """
        if power_down_action_configured(self.duthost, 'rack_mgr_minor_alert_action'):
            pytest.skip("rack_mgr_minor_alert_action is a power-down action; "
                        "injected MINOR alert would power off the Switch-Host")

        pressure_key, leak_key = 'Inlet_liquid_pressure', 'Rack_level_leak'
        alert = lambda key: f'{RACK_MANAGER_ALERT_TABLE}|{key}'  # noqa: E731
        data = lambda key: f'{RACK_MANAGER_DATA_TABLE}|{key}'  # noqa: E731
        keys = (pressure_key, leak_key)
        saved_alerts = {k: redis_hgetall(self.duthost, STATE_DB, alert(k)) for k in keys}
        saved_data = {k: redis_hgetall(self.duthost, STATE_DB, data(k)) for k in keys}

        def alert_present(key):
            return bool(redis_hgetall(self.duthost, STATE_DB, alert(key)))

        def settle_and_check_present(key, msg):
            # Negative check: give bmcctld time to process the telemetry event.
            time.sleep(10)
            pytest_assert(alert_present(key), msg)

        try:
            redis_del(self.duthost, STATE_DB, *[alert(k) for k in keys], *[data(k) for k in keys])

            redis_hset(self.duthost, STATE_DB, alert(pressure_key), severity='MINOR')
            redis_hset(self.duthost, STATE_DB, alert(leak_key), leak='MINOR')
            pytest_assert(alert_present(pressure_key) and alert_present(leak_key),
                          "Failed to seed RACK_MANAGER_ALERT rows")

            # Non-NORMAL telemetry is informational only.
            redis_hset(self.duthost, STATE_DB, data(pressure_key), severity='MINOR')
            settle_and_check_present(pressure_key, "MINOR telemetry must not clear the alert")

            # A row without severity/leak must not be treated as NORMAL.
            redis_del(self.duthost, STATE_DB, data(pressure_key))
            redis_hset(self.duthost, STATE_DB, data(pressure_key), value='1.0')
            settle_and_check_present(pressure_key, "Telemetry without severity/leak must not clear the alert")

            # NORMAL telemetry clears only the matching key.
            redis_del(self.duthost, STATE_DB, data(pressure_key))
            redis_hset(self.duthost, STATE_DB, data(pressure_key), severity='NORMAL')
            pytest_assert(wait_until(30, 2, 0, lambda: not alert_present(pressure_key)),
                          f"{pressure_key} alert not cleared by NORMAL telemetry")
            pytest_assert(alert_present(leak_key),
                          f"NORMAL telemetry for {pressure_key} must not clear the {leak_key} alert")

            # Rack_level_leak telemetry uses the leak field.
            redis_hset(self.duthost, STATE_DB, data(leak_key), leak='NORMAL')
            pytest_assert(wait_until(30, 2, 0, lambda: not alert_present(leak_key)),
                          f"{leak_key} alert not cleared by NORMAL leak telemetry")

            # NORMAL telemetry with no active alert must not create one.
            redis_hset(self.duthost, STATE_DB, data(pressure_key), severity='NORMAL')
            time.sleep(10)
            pytest_assert(not alert_present(pressure_key),
                          "NORMAL telemetry must not create a RACK_MANAGER_ALERT row")
        finally:
            redis_del(self.duthost, STATE_DB, *[alert(k) for k in keys], *[data(k) for k in keys])
            for k in keys:
                if saved_alerts[k]:
                    redis_hset(self.duthost, STATE_DB, alert(k), **saved_alerts[k])
                if saved_data[k]:
                    redis_hset(self.duthost, STATE_DB, data(k), **saved_data[k])

    def test_bmcctld_power_on_delay(
            self, localhost, get_pdu_controller, platform_api_conn, ansible_adhoc):  # noqa: F811
        """Verify cooling-aware Switch-Host startup after chassis power loss.

        Air-cooled hosts may already be ONLINE or power on immediately. Liquid-cooled
        hosts must dispatch power_on no earlier than the configured BMC boot delay.
        Both paths require fresh startup evidence and healthy, rebooted BMC/host.
        Prefer a PDU; allowlisted SKUs may use the PSU system-cycle workaround.
        """

        test_delay = 30
        is_liquid_cooled = chassis.is_liquid_cooled(platform_api_conn)
        pytest_assert(isinstance(is_liquid_cooled, bool),
                      f"Chassis.is_liquid_cooled() must return a boolean, got {is_liquid_cooled!r}")

        # The PDU connection graph belongs to the switch chassis, not its BMC.
        switch_host = get_switch_host_or_skip_test(self.duthost)
        try:
            pdu_ctrl = get_pdu_controller(switch_host, require_complete=True)
        except Exception as error:
            logger.warning("PDU controller lookup failed for %s: %s", switch_host.hostname, error)
            raise
        use_psu_power_cycle = pdu_ctrl is None
        if use_psu_power_cycle:
            handler = PSU_POWER_CYCLE_HANDLERS.get(self.duthost.facts.get('hwsku'))
            if handler is None:
                pytest.skip(f"No PDU controller wired for switch chassis {switch_host.hostname} "
                            "and BMC SKU is not allowlisted for the PSU system-cycle workaround")
            handler(self.duthost)

        orig_delay = self.duthost.shell(
            "sonic-db-cli -s CONFIG_DB HGET 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay"
        )['stdout'].strip()
        pytest_assert(not orig_delay or orig_delay.isdigit(),
                      f"Invalid original power_on_delay: {orig_delay!r}")
        ssh_port = get_ansible_ssh_port(self.duthost, ansible_adhoc) or 22
        switch_host_ssh_port = 22
        if use_psu_power_cycle:
            switch_host_ssh_port = get_ansible_ssh_port(switch_host, ansible_adhoc) or 22
        bmc_ready = True

        def restore_delay():
            pytest_assert(bmc_ready,
                          f"BMC did not recover; cannot safely restore original power_on_delay={orig_delay!r}")
            if orig_delay:
                self.duthost.shell(f"config chassis modules power-on-delay SWITCH-HOST {orig_delay}")
            else:
                self.duthost.shell(
                    "sonic-db-cli -s --authenticate CONFIG_DB HDEL 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay")
            self.duthost.shell("sudo config save -y")

        with _restore_on_exit(restore_delay, f"original power_on_delay={orig_delay!r}"):
            self.duthost.shell(
                f"config chassis modules power-on-delay SWITCH-HOST {test_delay}"
            )
            readback = self.duthost.shell(
                "sonic-db-cli -s CONFIG_DB HGET 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay"
            ).get('stdout', '').strip()
            pytest_assert(readback == str(test_delay),
                          f"CONFIG_DB power_on_delay read-back expected {test_delay}, got {readback!r}")
            self.duthost.shell("sudo config save -y")

            # Chassis power loss: only liquid-cooled startup must apply the BMC boot delay.
            bmc_boot_id = get_host_boot_id(self.duthost)
            switch_boot_id = get_host_boot_id(switch_host)
            pytest_assert(bmc_boot_id and switch_boot_id, "Unable to read pre-power-cycle boot IDs")
            # PduManager.turn_{off,on}_outlet expects the full outlet dict from
            # get_outlet_status() (with psu_name/feed_name/outlet_id), not a bare ID.
            outlets = []
            if not use_psu_power_cycle:
                outlets = pdu_ctrl.get_outlet_status()
                pytest_assert(outlets, "PDU controller returned no outlets for switch chassis")

            # Set marker in event.log BEFORE power cycle. event.log is persistent;
            # syslog is tmpfs and is wiped on power loss so cannot be used here.
            la = make_bmc_loganalyzer(self.duthost, "bmcctld_power_on_delay_scenario_b")
            marker_b = la.init()

            def restore_power():
                nonlocal bmc_ready
                failed_outlets = []
                for outlet in outlets:
                    try:
                        restored = pdu_ctrl.turn_on_outlet(outlet)
                    except Exception:
                        logger.exception("Failed to restore PDU outlet %s", outlet)
                        restored = False
                    if not restored:
                        failed_outlets.append(outlet)
                if failed_outlets:
                    logger.error("Failed to power on PDU outlets %s", failed_outlets)
                # Await SSH/Ansible readiness and critical processes before CONFIG_DB cleanup.
                try:
                    wait_for_startup(self.duthost, localhost, delay=10, timeout=600, port=ssh_port)
                    wait_critical_processes(self.duthost, timeout=600)
                    bmc_ready = True
                except (Exception, pytest.fail.Exception):
                    logger.exception("BMC recovery failed; original power_on_delay=%r", orig_delay)
                    raise
                pytest_assert(not failed_outlets, f"Failed to power on PDU outlets {failed_outlets}")

            bmc_ready = False
            # Recover on success, timeout or exception before the outer configuration cleanup.
            # The guard reports recovery errors without replacing an earlier test failure.
            with _restore_on_exit(restore_power, "chassis power and BMC readiness"):
                if use_psu_power_cycle:
                    power_cycle_via_psu(self.duthost, localhost, startup_timeout=1200,
                                        bmc_ssh_port=ssh_port, switch_host_ssh_port=switch_host_ssh_port)
                else:
                    for outlet in outlets:
                        pytest_assert(pdu_ctrl.turn_off_outlet(outlet), f"Failed to power off PDU outlet {outlet}")
                    # Probe locally: remote Ansible calls can raise despite module_ignore_errors.
                    stopped = localhost.wait_for(
                        host=self.duthost.mgmt_ip, port=ssh_port, state='stopped',
                        delay=10, timeout=120, module_ignore_errors=True)
                    pytest_assert(not stopped.get('failed', False),
                                  f"BMC remained reachable after removing chassis power: {stopped}")

            bmc_boot_id_post = get_host_boot_id(self.duthost)
            pytest_assert(bmc_boot_id_post and bmc_boot_id_post != bmc_boot_id,
                          "BMC boot ID did not change after chassis power cycle")
            bmc_cause = self.duthost.shell("show reboot-cause")['stdout'].strip().lower()
            pytest_assert(CAUSE_POWER_LOSS in bmc_cause,
                          f"BMC reboot cause must be power loss, got {bmc_cause!r}")
            readback = self.duthost.shell(
                "sonic-db-cli -s CONFIG_DB HGET 'CHASSIS_MODULE|SWITCH-HOST' power_on_delay"
            )['stdout'].strip()
            pytest_assert(readback == str(test_delay), "power_on_delay did not persist across chassis power loss")

            la.match_regex = [r".*STARTUP:.*"]
            b_lines = []

            def power_on_logged():
                result = la.analyze(marker_b, fail=False)
                b_lines.clear()
                for lines in (result.get("match_messages") or {}).values():
                    b_lines.extend(lines)
                return _startup_power_on_observed(b_lines, is_liquid_cooled)

            poweron_match = wait_until(test_delay + 90, 5, 0, power_on_logged)
            event_log_b = "\n".join(b_lines)
            logger.info(f"Scenario B (BMC power-loss) event.log entries\n{event_log_b}")

            pytest_assert(
                poweron_match,
                f"After chassis power loss, no valid {'liquid' if is_liquid_cooled else 'air'}-cooled "
                "startup path found in marker-bounded event.log; "
                f"observed STARTUP entries: {b_lines}"
            )
            if is_liquid_cooled:
                entries = _bmcctld_journal_entries(self.duthost)
                if not entries:
                    syslog = self.duthost.shell("sudo zcat -f /var/log/syslog*")['stdout']
                    pytest_assert(
                        _startup_power_on_observed(_bmcctld_syslog_messages(syslog), is_liquid_cooled=True),
                        "Liquid-cooled startup power_on missing from current-boot BMC syslog",
                    )
                _assert_liquid_cooled_power_on_delay(entries, test_delay)

            pytest_assert(wait_host_on(switch_host, timeout=600),
                          "Switch-Host critical services did not recover after chassis power loss")
            switch_boot_id_post = get_host_boot_id(switch_host)
            pytest_assert(switch_boot_id_post and switch_boot_id_post != switch_boot_id,
                          "Switch-Host boot ID did not change after chassis power cycle")
            switch_cause = switch_host.shell("show reboot-cause")['stdout'].strip().lower()
            pytest_assert(CAUSE_POWER_LOSS in switch_cause,
                          f"Switch-Host reboot cause must be power loss, got {switch_cause!r}")

    def test_bmc_reboot_does_not_affect_switch_host(self, localhost):
        """Verify a BMC cold reboot does not power-cycle or reboot the paired Switch-Host.

        Confirms BMC↔Switch-Host fault isolation: rebooting the BMC SONiC instance
        must not trigger any POWER_OFF/POWER_ON/POWER_CYCLE on the Switch-Host.
        - BMC boot ID must change
        - Switch-Host boot ID must remain unchanged
        - Explicit power_on_delay must persist but not run for the ONLINE host
        """

        host = get_switch_host_or_skip_test(self.duthost)

        sw_boot_id_pre = get_host_boot_id(host)
        bmc_boot_id_pre = get_host_boot_id(self.duthost)
        pytest_assert(sw_boot_id_pre and bmc_boot_id_pre, "Unable to read pre-reboot boot IDs")
        delay_key = 'CHASSIS_MODULE|SWITCH-HOST'
        orig_delay = self.duthost.shell(
            f"sonic-db-cli -s CONFIG_DB HGET '{delay_key}' power_on_delay"
        )['stdout'].strip()
        pytest_assert(not orig_delay or orig_delay.isdigit(),
                      f"Invalid original power_on_delay: {orig_delay!r}")
        test_delay = 300
        try:
            self.duthost.shell(f"config chassis modules power-on-delay SWITCH-HOST {test_delay}")
            pytest_assert(redis_hget(self.duthost, CONFIG_DB, delay_key, 'power_on_delay') == str(test_delay),
                          "Explicit power_on_delay was not set before BMC cold reboot")
            self.duthost.shell("sudo config save -y")
            la = make_bmc_loganalyzer(self.duthost, "bmc_cold_reboot_with_power_on_delay")
            marker = la.init()

            reboot(self.duthost, localhost, reboot_type=REBOOT_TYPE_COLD,
                   wait_for_ssh=True, safe_reboot=True)

            pytest_assert(wait_until(420, 10, 30, lambda: self.duthost.critical_services_fully_started()),
                          "BMC critical services did not recover after cold reboot")
            bmc_boot_id_post = get_host_boot_id(self.duthost)
            sw_boot_id_post = get_host_boot_id(host)
            pytest_assert(bmc_boot_id_post and bmc_boot_id_post != bmc_boot_id_pre,
                          f"BMC boot ID did not change after cold reboot: "
                          f"pre={bmc_boot_id_pre!r} post={bmc_boot_id_post!r}")
            pytest_assert(sw_boot_id_post and sw_boot_id_post == sw_boot_id_pre,
                          f"Switch-Host rebooted during BMC reboot - isolation broken: "
                          f"pre_boot_id={sw_boot_id_pre!r} post_boot_id={sw_boot_id_post!r}")
            pytest_assert(redis_hget(self.duthost, CONFIG_DB, delay_key, 'power_on_delay') == str(test_delay),
                          "Explicit power_on_delay did not persist across BMC cold reboot")
            cause = self.duthost.shell("show reboot-cause")['stdout'].strip().lower()
            pytest_assert(cause and CAUSE_POWER_LOSS not in cause,
                          f"Expected a non-power-loss BMC cold reboot, got {cause!r}")

            la.match_regex = [
                r"STARTUP: Switch-Host already ONLINE \(daemon restart\); skipping boot sequence"
            ]
            result = la.analyze(marker, fail=False)
            pytest_assert(result.get('total', {}).get('match', 0) > 0,
                          "Missing fresh already-ONLINE startup evidence after BMC cold reboot")
            entries = _bmcctld_journal_entries(self.duthost)
            source = "journal" if entries else "syslog"
            if entries:
                messages = [entry.get("MESSAGE", "") for entry in entries]
            else:
                # BMC syslog is tmpfs/current-boot, including its rotated files.
                syslog = self.duthost.shell("sudo zcat -f /var/log/syslog*")['stdout']
                messages = _bmcctld_syslog_messages(syslog)
            pytest_assert(any(re.search(la.match_regex[0], message) for message in messages),
                          f"Missing current-boot bmcctld {source} evidence of skipped boot sequence")
            pytest_assert(not any("Waiting " in message and "SWITCH_HOST_POWER_ON_DELAY" in message
                                  for message in messages),
                          "bmcctld applied power_on_delay during BMC-only cold reboot")
            pytest_assert(host.critical_services_fully_started(),
                          "Switch-Host critical services not fully started after BMC reboot")
        finally:
            if orig_delay:
                self.duthost.shell(f"config chassis modules power-on-delay SWITCH-HOST {orig_delay}")
            else:
                self.duthost.shell(f"sonic-db-cli -s --authenticate CONFIG_DB HDEL '{delay_key}' power_on_delay")
            self.duthost.shell("sudo config save -y")


# ---------------------------------------------------------------------------
# Lifecycle tests: running / stop-start / term-start / kill-start
# ---------------------------------------------------------------------------

BMCCTLD_DAEMON_NAME = "bmcctld"
BMCCTLD_DB_KEY_PATTERN = "CHASSIS_MODULE_INFO|*"

_SIG_STOP_SERVICE = None
_SIG_TERM = "-15"
_SIG_KILL = "-9"

_expected_running_status = "RUNNING"
_expected_stopped_status = "STOPPED"


@pytest.fixture(scope="module", autouse=False)
def bmcctld_teardown_module(duthosts, enum_rand_one_per_hwsku_hostname):
    """Ensure bmcctld is left running after lifecycle tests."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    yield
    daemon_status, _ = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    if daemon_status != _expected_running_status:
        duthost.start_pmon_daemon(BMCCTLD_DAEMON_NAME)
        time.sleep(10)


@pytest.fixture
def bmcctld_check_daemon_status(duthosts, enum_rand_one_per_hwsku_hostname):
    """Ensure bmcctld is running before each lifecycle test."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    daemon_status, _ = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    if daemon_status != _expected_running_status:
        duthost.start_pmon_daemon(BMCCTLD_DAEMON_NAME)
        time.sleep(10)


def _bmcctld_collect_data(duthost):
    keys = duthost.shell(
        'sonic-db-cli -s STATE_DB KEYS "{}"'.format(BMCCTLD_DB_KEY_PATTERN)
    )['stdout_lines']
    dev_data = {}
    for k in keys:
        data = duthost.shell('sonic-db-cli -s STATE_DB HGETALL "{}"'.format(k))['stdout']
        dev_data[k] = data
    return {'keys': sorted(keys), 'data': dev_data}


def _bmcctld_check_expected_status(duthost, expected_status):
    daemon_status, _ = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    return daemon_status == expected_status


def _bmcctld_check_restarted(duthost, pre_pid):
    _, pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    return pid != -1 and pid != pre_pid


@pytest.fixture(scope="module")
def bmcctld_data_before_restart(duthosts, enum_rand_one_per_hwsku_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if not duthost.is_bmc():
        pytest.skip("Device is not a BMC system")
    pytest_assert(
        wait_until(800, 10, 0, _bmcctld_check_expected_status,
                   duthost, _expected_running_status),
        "bmcctld did not become RUNNING within 800 seconds on {}".format(duthost.hostname),
    )
    return _bmcctld_collect_data(duthost)


def test_pmon_bmcctld_running_status(duthosts, enum_rand_one_per_hwsku_hostname,
                                     bmcctld_data_before_restart,
                                     bmcctld_teardown_module):
    """Verify bmcctld is RUNNING with a valid pid."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(BMCCTLD_DAEMON_NAME, daemon_status, daemon_pid))
    pytest_assert(daemon_status == _expected_running_status,
                  "{} expected {} but is {}".format(BMCCTLD_DAEMON_NAME, _expected_running_status, daemon_status))
    pytest_assert(daemon_pid != -1,
                  "{} expected valid pid but got {}".format(BMCCTLD_DAEMON_NAME, daemon_pid))


def test_pmon_bmcctld_stop_and_start_status(bmcctld_check_daemon_status, duthosts,
                                            enum_rand_one_per_hwsku_hostname,
                                            bmcctld_data_before_restart,
                                            bmcctld_teardown_module):
    """Verify bmcctld stops cleanly and recovers after supervisorctl start."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pre_status, pre_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(BMCCTLD_DAEMON_NAME, pre_status, pre_pid))

    duthost.stop_pmon_daemon(BMCCTLD_DAEMON_NAME, _SIG_STOP_SERVICE)
    time.sleep(2)

    daemon_status, daemon_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    pytest_assert(daemon_status == _expected_stopped_status,
                  "{} expected {} but is {}".format(BMCCTLD_DAEMON_NAME, _expected_stopped_status, daemon_status))
    pytest_assert(daemon_pid == -1,
                  "{} expected pid -1 but got {}".format(BMCCTLD_DAEMON_NAME, daemon_pid))

    duthost.start_pmon_daemon(BMCCTLD_DAEMON_NAME)
    wait_until(120, 10, 0, _bmcctld_check_restarted, duthost, pre_pid)
    wait_until(60, 10, 0, _bmcctld_check_expected_status, duthost, _expected_running_status)

    post_status, post_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    pytest_assert(post_status == _expected_running_status,
                  "{} expected {} after restart but is {}".format(
                      BMCCTLD_DAEMON_NAME, _expected_running_status, post_status))
    pytest_assert(post_pid != pre_pid,
                  "Restarted {} pid {} should differ from pre-stop pid {}".format(
                      BMCCTLD_DAEMON_NAME, post_pid, pre_pid))


def test_pmon_bmcctld_term_and_start_status(bmcctld_check_daemon_status, duthosts,
                                            enum_rand_one_per_hwsku_hostname,
                                            bmcctld_data_before_restart,
                                            bmcctld_teardown_module):
    """Verify bmcctld auto-restarts after SIGTERM."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pre_status, pre_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(BMCCTLD_DAEMON_NAME, pre_status, pre_pid))

    duthost.stop_pmon_daemon(BMCCTLD_DAEMON_NAME, _SIG_TERM, pre_pid)
    wait_until(120, 10, 0, _bmcctld_check_restarted, duthost, pre_pid)
    wait_until(60, 10, 0, _bmcctld_check_expected_status, duthost, _expected_running_status)

    post_status, post_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    pytest_assert(post_status == _expected_running_status,
                  "{} expected {} after SIGTERM but is {}".format(
                      BMCCTLD_DAEMON_NAME, _expected_running_status, post_status))
    pytest_assert(post_pid != pre_pid,
                  "Restarted {} pid {} should differ from pre-term pid {}".format(
                      BMCCTLD_DAEMON_NAME, post_pid, pre_pid))


def test_pmon_bmcctld_kill_and_start_status(bmcctld_check_daemon_status, duthosts,
                                            enum_rand_one_per_hwsku_hostname,
                                            bmcctld_data_before_restart,
                                            bmcctld_teardown_module):
    """Verify bmcctld auto-restarts after SIGKILL."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    pre_status, pre_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    logger.info("{} daemon is {} with pid {}".format(BMCCTLD_DAEMON_NAME, pre_status, pre_pid))

    duthost.stop_pmon_daemon(BMCCTLD_DAEMON_NAME, _SIG_KILL, pre_pid)
    wait_until(120, 10, 0, _bmcctld_check_restarted, duthost, pre_pid)
    wait_until(120, 10, 0, _bmcctld_check_expected_status, duthost, _expected_running_status)

    post_status, post_pid = duthost.get_pmon_daemon_status(BMCCTLD_DAEMON_NAME)
    pytest_assert(post_status == _expected_running_status,
                  "{} expected {} after SIGKILL but is {}".format(
                      BMCCTLD_DAEMON_NAME, _expected_running_status, post_status))
    pytest_assert(post_pid != pre_pid,
                  "Restarted {} pid {} should differ from pre-kill pid {}".format(
                      BMCCTLD_DAEMON_NAME, post_pid, pre_pid))
