"""Reusable, feature-agnostic scenario helpers for transceiver tests.

Shared half of the scenario-coverage model
(``docs/testplan/transceiver/scenario_test_template.md``): a scenario pairs a
``perform_<op>`` from here with a feature-owned ``verify_<feature>_*`` verifier,
so EEPROM/DOM/VDM/PM reuse the same disruptive operations. Each ``perform_<op>``
wraps the canonical repo helper (``reboot`` / ``config_reload`` /
``restart_service`` / ...) — never an inlined reboot/reload/restart.

Two operation shapes:
* Whole-DUT operations (reboot, config reload, daemon restart) raise (via the
    wrapped repo helper) on failure — there is no per-port outcome to aggregate;
    the feature verifier owns pass/fail. Daemon restart returns its unused settle
    budget so the operation and verifier share one deadline.
* Port-scoped operations (bulk shut/startup, sfputil reset) act on a list of
    ports and return per-port failure strings for the caller to aggregate into one
    ``pytest.fail``.

Alongside the operations this module holds the feature-agnostic wait/poll
utilities both halves compose with: ``scale_bulk_wait`` (operation settle
budgets) and ``poll_ports_recovered`` (the verifier recovery-poll loop).
"""

import logging
import time

import pytest

from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.dut_utils import get_program_info
from tests.common.platform.interface_utils import wait_ports_oper_status
from tests.common.platform.processes_utils import get_docker_started_at
from tests.common.reboot import reboot
from tests.transceiver.attribute_parser.attribute_keys import SYSTEM_ATTRIBUTES_KEY
from tests.transceiver.common import cli_helpers, db_helpers
from tests.transceiver.common.health_checks import DEFAULT_MONITORED_PROCESSES

logger = logging.getLogger(__name__)

# Processes that must be RUNNING after each supported daemon operation.
DAEMON_READY_PROCESSES = {
    "xcvrd": ("xcvrd",),
    "pmon": ("xcvrd",),
    "swss": ("syncd", "orchagent"),
    "syncd": ("syncd", "orchagent"),
}
DAEMON_RESTART_CONTAINERS = {
    "xcvrd": (),
    "pmon": ("pmon",),
    "swss": ("swss", "syncd"),
    "syncd": ("syncd",),
}
DAEMON_RESTART_POLL_INTERVAL_SEC = 5
PORTS_CREATED_POLL_INTERVAL_SEC = 5


def _parse_supervisor_uptime_seconds(uptime):
    """Convert supervisor's ``[N days, ]H:MM:SS`` uptime to seconds."""
    days = 0
    if "day" in uptime:
        day_part, uptime = uptime.split(", ", 1)
        days = int(day_part.split()[0])
    hours, minutes, seconds = (int(part) for part in uptime.split(":"))
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds


def _get_process_start_time_range(duthost, container, process):
    """Estimate process start-time bounds from whole-second supervisor uptime."""
    query_started_at = time.monotonic()
    status, pid, uptime = get_program_info(
        duthost, container, process, include_uptime=True
    )
    query_finished_at = time.monotonic()
    if status != "RUNNING" or not uptime:
        return status, pid, uptime, None
    uptime_seconds = _parse_supervisor_uptime_seconds(uptime)
    return status, pid, uptime, (
        query_started_at - uptime_seconds - 1,
        query_finished_at - uptime_seconds,
    )


def _get_service_containers(duthost, service):
    """Return the host-level or per-ASIC container names for ``service``."""
    if service in duthost.get_default_critical_services_list():
        return (service,)
    return tuple(asic.get_docker_name(service) for asic in duthost.asics)


def _wait_until_deadline(deadline, interval, condition):
    """Poll ``condition`` without sleeping past a monotonic deadline."""
    while time.monotonic() < deadline:
        try:
            if condition():
                return time.monotonic() <= deadline
        except (Exception, pytest.fail.Exception):
            logger.exception("Exception while polling condition")
        remaining_sec = deadline - time.monotonic()
        if remaining_sec > 0:
            time.sleep(min(interval, remaining_sec))
    return False


# Base port count for scaling a *per-port* settle wait up to a *bulk*
# (all-at-once) operation, matching ``tests/common/port_toggle.BASE_PORT_COUNT``
# (the default t0 topology's ~28 toggled ports).
BASE_PORT_COUNT = 28.0


def scale_bulk_wait(per_port_wait_sec, num_ports):
    """Scale a per-port settle wait to a bulk (all-at-once) operation budget.

    A bulk shut/startup of ``num_ports`` ports settles slower than a single port,
    so the per-port attribute (``port_startup_wait_sec`` /
    ``port_shutdown_wait_sec``) is multiplied by
    ``max(1, num_ports / BASE_PORT_COUNT)`` — the same port-count scaling
    ``tests/common/port_toggle.default_port_toggle_wait_time`` uses. Because
    ``wait_until`` polls and returns the instant every port settles, this only
    raises the give-up ceiling; it never lengthens a fast run, so over-estimating
    on a large fabric (e.g. 512 ports) is free.
    """
    factor = max(1.0, num_ports / BASE_PORT_COUNT)
    return int(per_port_wait_sec * factor)


def max_system_attr(port_attributes_dict, ports, key, default):
    """Largest SYSTEM_ATTRIBUTES ``key`` across ``ports``: the one shared wait that
    covers every port in a batched step.

    Args:
        port_attributes_dict: ``{port: port_attrs}`` from the ``port_attributes_dict`` fixture.
        ports: non-empty list of logical ports to consider.
        key: SYSTEM_ATTRIBUTES field name, e.g. ``port_startup_wait_sec``.
        default: value used for a port that does not set ``key``.

    Returns:
        The largest value of ``key`` (or ``default``) over ``ports``.
    """
    return max(
        port_attributes_dict[port].get(SYSTEM_ATTRIBUTES_KEY, {}).get(key, default)
        for port in ports
    )


def poll_ports_recovered(check_fn, wait_sec, interval_sec, label):
    """Poll ``check_fn`` until it reports no per-port failures or ``wait_sec``
    elapses; log the still-failing count each time it changes.

    Shared verifier-side recovery loop: a ``verify_<feature>_recovered`` verifier
    supplies a ``check_fn`` and gets back the aggregated failures.

    Args:
        check_fn: zero-arg callable returning a list of per-port failure strings
            (empty once every port under test has recovered).
        wait_sec: max poll time; ``<= 0`` does a single snapshot (no polling).
        interval_sec: seconds between polls.
        label: prefix for the progress log line (e.g. ``"DataPath"``).

    Returns:
        list[str]: the final per-port failures, or ``[]`` once all recover.
    """
    deadline = time.monotonic() + wait_sec
    failures = check_fn()
    if not failures or wait_sec <= 0:
        return failures

    state = {"latest": failures, "last_count": None}

    def _recovered():
        state["latest"] = check_fn()
        count = len(state["latest"])
        if count and count != state["last_count"]:
            logger.info("%s recovery poll: %d item(s) still not recovered", label, count)
        state["last_count"] = count
        return not state["latest"]

    if not _wait_until_deadline(deadline, interval_sec, _recovered):
        return state["latest"]
    return []


def _perform_reboot(duthost, localhost, reboot_type, safe_reboot=False):
    """Reboot the DUT.

    Args:
        localhost: controller fixture.
        reboot_type: ``cold``, ``warm`` or ``fast``.
        safe_reboot: ``False`` returns once SSH reconnects; ``True`` also waits for
            critical services and processes and confirms the DUT rebooted.
    """
    logger.info("Performing %s reboot for transceiver scenario (safe_reboot=%s)", reboot_type, safe_reboot)
    if safe_reboot:
        reboot(duthost, localhost, reboot_type=reboot_type, safe_reboot=True)
    else:
        reboot(duthost, localhost, reboot_type=reboot_type, return_after_reconnect=True)


def perform_cold_reboot(duthost, localhost, safe_reboot=False):
    """Cold-reboot the DUT.

    Args:
        localhost: controller fixture.
        safe_reboot: see :func:`_perform_reboot`.
    """
    _perform_reboot(duthost, localhost, "cold", safe_reboot=safe_reboot)


def perform_warm_reboot(duthost, localhost):
    """Perform a warm reboot and return when DUT SSH connectivity is restored."""
    _perform_reboot(duthost, localhost, "warm")


def perform_fast_reboot(duthost, localhost):
    """Perform a fast reboot and return when DUT SSH connectivity is restored."""
    _perform_reboot(duthost, localhost, "fast")


def wait_ports_created(duthost, ports, wait_sec):
    """Wait until every port's STATE_DB ``PORT_TABLE`` entry has ``state == ok``.

    Link state is not checked, so this also works for ports expected to stay down.

    Args:
        duthost: DUT host object.
        ports: logical ports.
        wait_sec: max seconds to wait.

    Returns:
        None. Fails the test if any port isn't created in time.
    """
    deadline = time.monotonic() + wait_sec
    ports_by_ns = {}
    for port in ports:
        ports_by_ns.setdefault(db_helpers.resolve_port_namespace(duthost, port), []).append(port)
    state = {"not_created": sorted(ports)}

    def _created():
        not_created = []
        for namespace, ns_ports in ports_by_ns.items():
            port_table, err = db_helpers.get_state_db_table(duthost, "PORT_TABLE", namespace=namespace)
            if err:
                logger.info("STATE_DB PORT_TABLE not readable yet: %s", err)
                not_created.extend(ns_ports)
                continue
            not_created.extend(
                port for port in ns_ports if port_table.get(port, {}).get("state") != "ok"
            )
        state["not_created"] = sorted(not_created)
        return not not_created

    logger.info("Waiting up to %ss for %d port(s) to be created", wait_sec, len(ports))
    pytest_assert(
        _wait_until_deadline(deadline, PORTS_CREATED_POLL_INTERVAL_SEC, _created),
        "Ports not created within {}s: {}".format(wait_sec, state["not_created"]),
    )


def perform_config_reload(duthost):
    """Reload CONFIG_DB through the canonical repository helper.

    ``yang_validate=False`` because transceiver tests do not own CONFIG_DB YANG
    validity; the strict gate trips on framework/config quirks (e.g.
    ``zebra_nexthop``) unrelated to transceivers. Matches the widespread repo
    idiom for disruptive config-reload tests.
    """
    logger.info("Performing config reload for transceiver scenario")
    config_reload(duthost, wait=0, yang_validate=False)


def perform_daemon_restart(duthost, daemon, settle_sec, affected_processes=None):
    """Restart a transceiver-related process/container and return the unused
    portion of its post-command settle budget.

    Args:
        daemon: ``xcvrd`` (supervisor process in ``pmon``) or a container
            (``pmon`` / ``swss`` / ``syncd``).
        settle_sec: maximum time for affected processes to complete their
            restart transitions.
        affected_processes: monitored processes that must return to ``RUNNING``.
            Defaults to the processes directly affected by ``daemon``.

    Returns:
        float: seconds remaining in ``settle_sec`` after process restart
            polling.
    """
    if affected_processes is None:
        affected_processes = DAEMON_READY_PROCESSES[daemon]
    monitored_processes = {
        "{}@{}".format(process, container): (process, container)
        for process in affected_processes
        for container in _get_service_containers(
            duthost, DEFAULT_MONITORED_PROCESSES[process]
        )
    }
    directly_restarted_containers = {
        container
        for service in DAEMON_RESTART_CONTAINERS[daemon]
        for container in _get_service_containers(duthost, service)
    }
    indirectly_restarted_processes = {
        process_key: process_container
        for process_key, process_container in monitored_processes.items()
        if process_container[1] not in directly_restarted_containers
    }
    baseline_container_start_times = {
        container: get_docker_started_at(duthost, container)
        for container in directly_restarted_containers
    }
    pytest_assert(
        all(baseline_container_start_times.values()),
        "Could not capture container start times before {} restart: {}"
        .format(daemon, baseline_container_start_times),
    )
    baseline_process_latest_started_at = {}
    for process_key, (process, container) in indirectly_restarted_processes.items():
        status, _pid, uptime, start_time_range = _get_process_start_time_range(
            duthost, container, process
        )
        pytest_assert(
            start_time_range is not None,
            "Could not capture {} uptime before {} restart: status={}, uptime={}"
            .format(process_key, daemon, status, uptime),
        )
        baseline_process_latest_started_at[process_key] = start_time_range[1]
    if daemon == "xcvrd":
        logger.info("Restarting xcvrd inside pmon for transceiver scenario")
        duthost.command("docker exec pmon supervisorctl restart xcvrd")
    else:
        logger.info("Restarting %s container for transceiver scenario", daemon)
        duthost.restart_service(daemon)

    settle_deadline = time.monotonic() + settle_sec
    last_process_states = {}
    last_container_start_times = {}

    def _processes_restarted():
        last_process_states.clear()
        for process_key, (process, container) in monitored_processes.items():
            if process_key in indirectly_restarted_processes:
                status, pid, uptime, start_time_range = _get_process_start_time_range(
                    duthost, container, process
                )
                last_process_states[process_key] = (status, pid, uptime)
                if (start_time_range is None
                        or start_time_range[0]
                        <= baseline_process_latest_started_at[process_key]):
                    return False
            else:
                status, pid = get_program_info(duthost, container, process)
                last_process_states[process_key] = (status, pid)
            if status != "RUNNING":
                return False
        last_container_start_times.clear()
        for container in directly_restarted_containers:
            last_container_start_times[container] = get_docker_started_at(duthost, container)
        return all(
            last_container_start_times[container]
            and last_container_start_times[container] != baseline_container_start_times[container]
            for container in directly_restarted_containers
        )

    pytest_assert(
        _wait_until_deadline(
            settle_deadline, DAEMON_RESTART_POLL_INTERVAL_SEC, _processes_restarted
        ),
        "Processes did not complete restart after {} restart: processes={}, containers={}"
        .format(daemon, last_process_states, last_container_start_times),
    )
    return max(0, settle_deadline - time.monotonic())


def perform_sfputil_reset(duthost, reset_ports, toggle_ports, shutdown_wait_sec, startup_wait_sec,
                          recover_wait_sec=0, post_reset_check=None, skip_pre_reset_shutdown=False):
    """``sfputil reset`` each module inside one bulk shutdown/startup of ``toggle_ports``.

    Default order: shutdown -> reset -> recover wait -> post_reset_check -> startup.
    With ``skip_pre_reset_shutdown=True``: reset -> recover wait -> post_reset_check
    -> shutdown -> startup, so the check sees what the reset alone did. If anything
    raises, the shutdown still runs before the startup. EEPROM re-readability is
    left to the caller's verifier.

    Args:
        reset_ports: ports to reset, one per module.
        toggle_ports: every sub-port of the reset modules.
        recover_wait_sec: settle time before ``post_reset_check``.
        post_reset_check: optional zero-arg callable returning failure strings, run
            while the modules are still in their post-reset state.
        skip_pre_reset_shutdown: reset with the ports still admin-up (see above).

    Returns:
        list[str]: failures for the caller to aggregate.
    """
    logger.info("sfputil reset of %d module(s), toggling %d port(s)%s",
                len(reset_ports), len(toggle_ports),
                ", ports admin-up during reset" if skip_pre_reset_shutdown else "")
    failures = []
    shutdown_done = False
    if not skip_pre_reset_shutdown:
        failures += perform_ports_shutdown(duthost, toggle_ports, shutdown_wait_sec)
        shutdown_done = True

    try:
        for port in reset_ports:
            elapsed, err = cli_helpers.sfputil_reset(duthost, port)
            logger.info("sfputil reset of %s took %ss", port, elapsed)
            if err:
                logger.warning("%s", err)
                failures.append(err)
        if recover_wait_sec:
            time.sleep(recover_wait_sec)
        if post_reset_check is not None:
            failures += post_reset_check()
        if skip_pre_reset_shutdown:
            failures += perform_ports_shutdown(duthost, toggle_ports, shutdown_wait_sec)
            shutdown_done = True
    finally:
        # Startup alone doesn't re-init ports that are still admin-up, so the
        # modules would stay down in low power. Nested try: startup always runs.
        try:
            if not shutdown_done:
                logger.info("Post-reset shutdown was skipped by an exception; shutting down before startup")
                failures += perform_ports_shutdown(duthost, toggle_ports, shutdown_wait_sec)
        finally:
            failures += perform_ports_startup(duthost, toggle_ports, startup_wait_sec)

    return failures


def _set_ports_admin_status(duthost, ports, up):
    """Admin-up (or down) ``ports`` with one bulk ``config interface [-n <ns>]
    startup|shutdown <p1>,<p2>,...`` per ASIC namespace.

    ``config interface`` requires the namespace on a multi-ASIC DUT, so the
    ports are grouped by namespace; a single-ASIC DUT gets one command without
    ``-n``. Returns the error of each command that failed.
    """
    set_admin_status = cli_helpers.config_interface_startup if up else cli_helpers.config_interface_shutdown
    errors = []
    for namespace, namespace_ports in db_helpers.group_ports_by_namespace(duthost, ports).items():
        logger.info("%s %s%s", "Starting up" if up else "Shutting down", ",".join(namespace_ports),
                    f" in namespace {namespace}" if namespace else "")
        err = set_admin_status(duthost, ",".join(namespace_ports), namespace=namespace)
        if err:
            errors.append(err)
    return errors


def perform_ports_shutdown(duthost, ports, wait_sec):
    """Admin-down all ``ports`` (one bulk config per ASIC namespace) then wait
    until each is oper-down.

    Issues ``config interface [-n <ns>] shutdown <p1>,<p2>,...`` through
    :func:`cli_helpers.config_interface_shutdown`. Returns a list of failure
    strings: the error of any command that failed, then one per port that did
    not reach oper-down within ``wait_sec``; empty when all did.
    """
    if not ports:
        logger.debug("perform_ports_shutdown called with no ports; nothing to do")
        return []
    failures = _set_ports_admin_status(duthost, ports, up=False)
    logger.info("Admin-down issued for %d port(s); waiting up to %ss for oper-down",
                len(ports), wait_sec)
    failures += wait_ports_oper_status(duthost, ports, "down", wait_sec)
    if failures:
        for failure in failures:
            logger.warning("%s", failure)
    else:
        logger.info("All %d port(s) reached oper-down", len(ports))
    return failures


def perform_ports_startup(duthost, ports, wait_sec):
    """Admin-up all ``ports`` (one bulk config per ASIC namespace) then wait
    until each is oper-up.

    Issues ``config interface [-n <ns>] startup <p1>,<p2>,...`` through
    :func:`cli_helpers.config_interface_startup`. Returns a list of failure
    strings: the error of any command that failed, then one per port that did
    not reach oper-up within ``wait_sec``; empty when all did.
    """
    if not ports:
        logger.debug("perform_ports_startup called with no ports; nothing to do")
        return []
    failures = _set_ports_admin_status(duthost, ports, up=True)
    logger.info("Admin-up issued for %d port(s); waiting up to %ss for oper-up",
                len(ports), wait_sec)
    failures += wait_ports_oper_status(duthost, ports, "up", wait_sec)
    if failures:
        for failure in failures:
            logger.warning("%s", failure)
    else:
        logger.info("All %d port(s) reached oper-up", len(ports))
    return failures


def verify_lpmode(duthost, port, low_power):
    """Return failures if ``port``'s module is not in the expected power mode."""
    expected = "On" if low_power else "Off"
    lpmode, err = cli_helpers.sfputil_show_lpmode(duthost, port)
    if err:
        return [err]
    actual = lpmode.get(port)
    logger.info("Port %s: low-power mode is %s (expected %s)", port, actual, expected)
    if actual != expected:
        return [f"port {port} low-power mode is {actual or 'unknown'}, expected {expected}"]
    return []


def perform_lpmode_set(duthost, port, low_power=True):
    """Move ``port``'s module into (``low_power=True``) or out of low-power mode.

    Returns a list of per-port failure strings.
    """
    elapsed, err = cli_helpers.sfputil_set_lpmode(duthost, port, low_power)
    logger.info("Port %s: lpmode %s took %ss", port, "on" if low_power else "off", elapsed)
    if err:
        return [err]
    return verify_lpmode(duthost, port, low_power)


def _read_and_verify_ports_lpmode(duthost, ports, low_power):
    """One ``sfputil show lpmode`` dump checked against every port in ``ports``.

    Args:
        duthost: DUT host object.
        ports: logical ports to check.
        low_power: ``True`` expects LPMode On, ``False`` expects Off.

    Returns:
        tuple: ``(failures, lpmode_by_port)``.
            failures: per-port failure strings.
            lpmode_by_port: ``{port: lpmode}`` from the read, or ``None`` if it failed.
    """
    if not ports:
        return [], {}
    expected = "On" if low_power else "Off"
    lpmode, err = cli_helpers.sfputil_show_lpmode(duthost)
    if err:
        return [err], None
    failures = [
        f"port {port} low-power mode is {lpmode.get(port) or 'unknown'}, expected {expected}"
        for port in ports if lpmode.get(port) != expected
    ]
    logger.info("Low-power mode %s on %d/%d port(s)",
                expected, len(ports) - len(failures), len(ports))
    return failures, lpmode


def verify_ports_lpmode(duthost, ports, low_power):
    """Batched :func:`verify_lpmode`: one ``sfputil show lpmode`` dump checked
    against every port in ``ports``, rather than one CLI call per port.

    Returns a list of per-port failure strings.
    """
    return _read_and_verify_ports_lpmode(duthost, ports, low_power)[0]


def perform_ports_lpmode_set(duthost, ports, low_power=True):
    """Set every port into or out of low-power mode, then verify with one batched read.

    Writes are back-to-back with no settle, so the caller applies one shared wait.

    Args:
        duthost: DUT host object.
        ports: logical ports to set.
        low_power: ``True`` enters low-power mode, ``False`` leaves it.

    Returns:
        tuple: ``(failures, lpmode_by_port)``.
            failures: per-port failure strings.
            lpmode_by_port: ``{port: lpmode}`` from the verify read, or ``None`` if
                that read failed, so the caller can tell which ports' state is known.
    """
    failures = []
    for port in ports:
        elapsed, err = cli_helpers.sfputil_set_lpmode(duthost, port, low_power)
        logger.info("Port %s: lpmode %s took %ss", port, "on" if low_power else "off", elapsed)
        if err:
            failures.append(err)
    verify_failures, lpmode_by_port = _read_and_verify_ports_lpmode(duthost, ports, low_power)
    return failures + verify_failures, lpmode_by_port
