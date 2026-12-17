"""System / Process Restart - process restart and crash validation.

Implements the xcvrd, pmon, swss, and syncd restart tests, and the xcvrd
crash recovery test, from
    ``docs/testplan/transceiver/system_test_plan.md``.

Execution order::

  session start
    `- check_links_up()                       <- session-scoped via
                                                 ``links_verified`` in
                                                 tests/transceiver/conftest.py
                                                 (failure skips every
                                                 System test)
    `- test_system_xcvrd_restart
         |- <body>: restart xcvrd -> verify all ports recovery
    `- test_system_pmon_restart
         |- <body>: restart pmon -> verify all ports recovery
    `- test_system_swss_restart
         |- <body>: restart swss -> verify syncd/pmon restart (if expected)
         `-                      -> verify all ports recovery
    `- test_system_syncd_restart
         |- <body>: restart syncd -> verify pmon restart (if expected)
         `-                       -> verify all ports recover
    `- test_system_xcvrd_crash_recovery
         |- <body>: inject crash -> monitor restart -> verify recovery
  session end
    `- _system_post_session_checks (system/conftest.py)
         |- post_state_restoration()
         |- STATE_DB consistency check
         `- final link + LLDP check

Failure handling: failures are accumulated per test case and reported in
a single pytest.fail at the end, so a single run surfaces all issues
across all ports.
"""
import logging
import time
import pytest

from tests.transceiver.attribute_parser.attribute_keys import (
    SYSTEM_ATTRIBUTES_KEY
)
from tests.transceiver.common import scenario_ops
from tests.transceiver.common.health_checks import capture_baseline
from tests.transceiver.common.prerequisites import (
    check_links_up
)
from tests.transceiver.common.verification import (
    capture_flap_sentinels,
    standard_port_recovery_and_verification
)
from tests.common.helpers.dut_utils import get_program_info

logger = logging.getLogger(__name__)


def _process_restart_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, process_name, *, port_peers):
    """
        Generic process restart tester, used for:
        xcvrd, pmon, swss, and syncd

    Restarts ``process_name`` and runs Standard Port Recovery and
    Verification across all ports, including peer identity on LLDP-enabled
    ports. The restart is done through ``scenario_ops.perform_daemon_restart``,
    which waits until the affected processes have restarted and returns the
    unused settle budget for port recovery:

      * xcvrd and pmon wait for xcvrd and use their own settle time.
      * swss and syncd wait for syncd, orchagent and, when
        ``expect_xcvrd_restart_with_swss_or_syncd`` is set, xcvrd. They
        share the longer of the two processes' settle times.
    """
    ports = sorted(port_attributes_dict.keys())
    assert ports, "port_attributes_dict is empty - nothing to validate"
    system_attributes = port_attributes_dict[ports[0]].get(
        SYSTEM_ATTRIBUTES_KEY, {}
    )

    affected_processes = set(scenario_ops.DAEMON_READY_PROCESSES[process_name])
    if process_name in ("swss", "syncd"):
        if system_attributes["expect_xcvrd_restart_with_swss_or_syncd"]:
            affected_processes.add("xcvrd")
        settle_wait = max(
            system_attributes["syncd_restart_settle_sec"],
            system_attributes["swss_restart_settle_sec"],
        )
    else:
        settle_wait = system_attributes[f"{process_name}_restart_settle_sec"]
    expected_pid_changes.update(affected_processes)

    health_baseline = capture_baseline(duthost)
    failures = []  # collected across every (port, step) tuple
    pre_operation_sentinels = None

    logger.info("Recording link states and uptime for %d port(s)", len(ports))
    link_check = check_links_up(duthost, port_attributes_dict)
    if not link_check["passed"]:
        failures.append(f"[pre-restart] {link_check['details']}")
        logger.warning("Validation on Start FAILED: some ports are down")
    else:
        pre_operation_sentinels = capture_flap_sentinels(duthost, ports)
        for port in ports:
            last_up_time = pre_operation_sentinels[port][1]
            logger.info(
                "Recording initial link uptime: %s: %s", port, last_up_time
            )

    logger.info("Restarting %s...", process_name)
    try:
        settle_wait = scenario_ops.perform_daemon_restart(
            duthost, process_name, settle_wait,
            affected_processes=affected_processes,
        )
    except pytest.fail.Exception as error:
        failures.append(f"{process_name} restart did not complete: {error}")
        logger.warning("%s restart did not complete: %s", process_name, error)
        settle_wait = 0

    logger.info(
        "Running Standard Port Recovery and Verification for %d port(s)",
        len(ports),
    )
    result = standard_port_recovery_and_verification(
        duthost, ports, port_attributes_dict,
        link_up_timeout_sec=settle_wait,
        health_baseline=health_baseline,
        lport_to_first_subport_mapping=lport_to_first_subport_mapping,
        expected_pid_changes=expected_pid_changes,
        pre_operation_sentinels=(
            pre_operation_sentinels
            if process_name in ("xcvrd", "pmon")
            else None
        ),
        port_peers=port_peers,
    )
    if not result["passed"]:
        failures.append(f"[post-restart] {result['details']}")
        logger.warning("Post-restart validation FAILED: %s", result["details"])
    else:
        logger.info("Post-restart validation PASSED for %d port(s)", len(ports))

    if failures:
        time.sleep(90)  # wait for the system to settle before the next test
        pytest.fail(
            f"{process_name} restart recovery FAILED on {len(failures)} "
            "port(s):\n  - "
            + "\n  - ".join(failures)
        )


def _process_crash_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, container_name, program_name,
        kill_signal="-9", *, port_peers):
    """
        Generic process crash tester.

        Only used for the xcvrd crash-recovery test case today, but takes
        the supervised container/program and kill signal as parameters so
        it can be extended to other programs later.
    """
    expected_pid_changes.add(program_name)
    ports = sorted(port_attributes_dict.keys())
    assert ports, "port_attributes_dict is empty - nothing to validate"
    settle_wait = port_attributes_dict[ports[0]].get(
        SYSTEM_ATTRIBUTES_KEY, {}
    ).get(f"{program_name}_restart_settle_sec", 120)
    health_baseline = capture_baseline(duthost)
    failures = []  # collected across every (port, step) tuple
    pre_operation_sentinels = None

    logger.info("Recording initial link states for %d port(s)", len(ports))
    status, pid, uptime = get_program_info(
        duthost, container_name, program_name, include_uptime=True
    )
    logger.info(
        "Recording initial %s status: %s (pid %s, uptime %s)",
        program_name, status, pid, uptime,
    )
    link_check = check_links_up(duthost, port_attributes_dict)
    if not link_check["passed"]:
        failures.append(f"[pre-crash] {link_check['details']}")
        logger.warning("Validation on Start FAILED: some ports are down")
    else:
        pre_operation_sentinels = capture_flap_sentinels(duthost, ports)

    logger.info("Using kill %s to crash %s", kill_signal, program_name)
    status, pid = get_program_info(duthost, container_name, program_name)
    duthost.kill_pmon_daemon_pid_w_sig(pid, kill_signal)

    # Wait, then run Standard Port Recovery and Verification for all ports
    time.sleep(settle_wait)
    logger.info(
        "Running Standard Port Recovery and Verification for %d port(s)",
        len(ports),
    )
    result = standard_port_recovery_and_verification(
        duthost, ports, port_attributes_dict,
        link_up_timeout_sec=settle_wait,
        health_baseline=health_baseline,
        lport_to_first_subport_mapping=lport_to_first_subport_mapping,
        expected_pid_changes=expected_pid_changes,
        port_peers=port_peers,
        pre_operation_sentinels=pre_operation_sentinels,
    )
    if not result["passed"]:
        failures.append(f"[post-crash] {result['details']}")
        logger.warning("Post-crash validation FAILED: %s", result["details"])
    else:
        logger.info("Post-crash validation PASSED for %d port(s)", len(ports))

    if failures:
        pytest.fail(
            f"{program_name} crash recovery FAILED on {len(failures)} "
            "port(s):\n  - "
            + "\n  - ".join(failures)
        )


@pytest.mark.disable_loganalyzer
def test_system_xcvrd_restart(
    duthost, port_attributes_dict, expected_pid_changes,
    lport_to_first_subport_mapping, port_peers,
):
    """
    Restart xcvrd and verify all ports recover cleanly
    """
    _process_restart_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, "xcvrd",
        port_peers=port_peers,
    )


@pytest.mark.disable_loganalyzer
def test_system_pmon_restart(
    duthost, port_attributes_dict, expected_pid_changes,
    lport_to_first_subport_mapping, port_peers,
):
    """
    Restart pmon and verify all ports recover cleanly
    """
    _process_restart_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, "pmon",
        port_peers=port_peers,
    )


@pytest.mark.disable_loganalyzer
def test_system_swss_restart(
    duthost, port_attributes_dict, expected_pid_changes,
    lport_to_first_subport_mapping, port_peers,
):
    """
    Restart swss and verify all ports recover cleanly
    """
    _process_restart_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, "swss",
        port_peers=port_peers,
    )


@pytest.mark.disable_loganalyzer
def test_system_syncd_restart(
    duthost, port_attributes_dict, expected_pid_changes,
    lport_to_first_subport_mapping, port_peers,
):
    """
    Restart syncd and verify all ports recover cleanly
    """
    _process_restart_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, "syncd",
        port_peers=port_peers,
    )


@pytest.mark.disable_loganalyzer
def test_system_xcvrd_crash_recovery(
    duthost, port_attributes_dict, expected_pid_changes,
    lport_to_first_subport_mapping, port_peers,
):
    """
    Inject an xcvrd crash and verify automatic restart and port recovery
    """
    _process_crash_tester(
        duthost, port_attributes_dict, expected_pid_changes,
        lport_to_first_subport_mapping, "pmon", "xcvrd",
        port_peers=port_peers,
    )
