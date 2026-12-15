"""System / Event Handling - transceiver reset validation.

Implements the transceiver reset test from
    ``docs/testplan/transceiver/system_test_plan.md`` (Transceiver Event
    Handling Test Cases, TC 1).

Execution order::

  session start
    `- check_links_up()                       <- session-scoped via
                                                 ``links_verified`` in
                                                 tests/transceiver/conftest.py
                                                 (failure skips every
                                                 System test)
    `- test_system_transceiver_reset
         |- <body>: skip unless transceiver_reset_supported is True for at
                    least one module (judged on its first sub-port)
         |-         scenario_ops.perform_sfputil_reset: sfputil reset of
                    each module with its sub-ports still admin-up -> one
                    shared I2C-recover wait -> post-reset check (every
                    sub-port oper-down -> one syslog scan asserting no OIR
                    log line naming those sub-ports -> one batched LPMode
                    read -> per port, if
                    low_pwr_request_hw_asserted and the port is CMIS
                    active optical, once per module verify DPDeactivated
                    on all host lanes + LowPwrAllowRequestHW) -> bulk
                    shutdown -> bulk startup
         `-         Standard Port Recovery and Verification for all
                    toggled ports
  session end
    `- _system_post_session_checks (system/conftest.py)

Each step is applied to every port before the shared wait for that step,
so the test waits once per step rather than once per port.

Failure handling: failures are accumulated per port and reported in a
single pytest.fail at the end, so a single run surfaces all issues across
all ports.
"""
import logging
import re

import pytest

from tests.common.platform.interface_utils import is_first_subport, wait_ports_oper_status
from tests.transceiver.attribute_parser.attribute_keys import (
    EEPROM_ATTRIBUTES_KEY, SYSTEM_ATTRIBUTES_KEY
)
from tests.transceiver.common import cmis_helper, scenario_ops
from tests.transceiver.common.eeprom_decode import is_cmis_active_optical
from tests.transceiver.common.health_checks import capture_baseline
from tests.transceiver.common.syslog_helpers import (
    capture_syslog_line_watermark,
    scan_new_syslog_lines,
)
from tests.transceiver.common.verification import (
    standard_port_recovery_and_verification
)

logger = logging.getLogger(__name__)

_DEFAULT_PORT_SHUTDOWN_WAIT_SEC = 5
_DEFAULT_PORT_STARTUP_WAIT_SEC = 60
_DEFAULT_RESET_I2C_RECOVER_SEC = 5

# A reset is an in-place re-init, so xcvrd must not log an OIR event for a reset port.
# xcvrd logs "<logical_port>: Got SFP <removed|inserted> event"; the leading boundary keeps
# Ethernet0 from matching inside another name, and the ':' ends the name (no Ethernet200).
_OIR_EVENT_TEMPLATE = r"(^|[[:space:]])({ports}): Got SFP (removed|inserted) event"
_OIR_EVENT_PORT_RE = re.compile(r"(?:^|\s)(\S+): Got SFP (?:removed|inserted) event")


def _oir_event_pattern(ports):
    """Build a ``grep -E`` pattern matching xcvrd OIR log lines for the given ports only.

    Args:
        ports: logical port names (e.g. ``["Ethernet0", "Ethernet4"]``) to match.

    Returns:
        str: ERE that matches an OIR line only when it names one of ``ports``.
    """
    return _OIR_EVENT_TEMPLATE.format(ports="|".join(re.escape(port) for port in ports))


def test_system_transceiver_reset(
    duthost, port_attributes_dict, expected_pid_changes,
    lport_to_first_subport_mapping, port_peers,
):
    """A reset with the ports still admin-up takes every sub-port down without an OIR
    event and leaves the module in low power, with DataPath deactivated and
    LowPwrAllowRequestHW set where checked; the ports recover after shutdown/startup.
    """
    # sfputil reset is module-wide: one reset per module, but every sub-port
    # is toggled.
    reset_ports = sorted(
        port for port, attrs in port_attributes_dict.items()
        if is_first_subport(port, lport_to_first_subport_mapping)
        and attrs.get(SYSTEM_ATTRIBUTES_KEY, {}).get("transceiver_reset_supported", True)
    )
    if not reset_ports:
        pytest.skip("transceiver_reset_supported is False for every port")
    reset_modules = set(reset_ports)
    ports = sorted(
        port for port in port_attributes_dict
        if lport_to_first_subport_mapping.get(port) in reset_modules
    )

    health_baseline = capture_baseline(duthost)
    failures = []

    recover_sec = scenario_ops.max_system_attr(
        port_attributes_dict, ports,
        "transceiver_reset_i2c_recover_sec", _DEFAULT_RESET_I2C_RECOVER_SEC,
    )
    shutdown_wait = scenario_ops.scale_bulk_wait(scenario_ops.max_system_attr(
        port_attributes_dict, ports, "port_shutdown_wait_sec", _DEFAULT_PORT_SHUTDOWN_WAIT_SEC,
    ), len(ports))
    startup_wait = scenario_ops.scale_bulk_wait(scenario_ops.max_system_attr(
        port_attributes_dict, ports, "port_startup_wait_sec", _DEFAULT_PORT_STARTUP_WAIT_SEC,
    ), len(ports))

    watermark, watermark_err = capture_syslog_line_watermark(duthost)
    if watermark_err:
        failures.append(watermark_err)

    def _verify_post_reset_state():
        """Run while the modules are still reset, before the ports are toggled."""
        # Ports are still admin-up, so only the reset can take the links down.
        check_failures = wait_ports_oper_status(duthost, ports, "down", shutdown_wait)

        # Scan only for the reset modules' sub-ports: an OIR on any other port is not
        # caused by this reset.
        oir_lines, scan_err = scan_new_syslog_lines(duthost, watermark, _oir_event_pattern(ports))
        if scan_err:
            check_failures.append(scan_err)
        else:
            oir_lines_by_port = {}
            for line in oir_lines:
                match = _OIR_EVENT_PORT_RE.search(line)
                if match and match.group(1) in ports:
                    oir_lines_by_port.setdefault(match.group(1), []).append(line)
            check_failures.extend(
                f"{port}: reset generated {len(lines)} unexpected OIR event log line(s): "
                + "; ".join(lines[:3])
                for port, lines in sorted(oir_lines_by_port.items())
            )

        check_failures.extend(scenario_ops.verify_ports_lpmode(
            duthost,
            [
                port for port in ports
                if port_attributes_dict[port].get(SYSTEM_ATTRIBUTES_KEY, {}).get(
                    "low_power_mode_supported", True
                )
            ],
            low_power=True,
        ))

        # CMIS-only registers: other module types fail the read or misdecode it.
        lp_ports = [
            port for port in ports
            if port_attributes_dict[port].get(SYSTEM_ATTRIBUTES_KEY, {}).get(
                "low_pwr_request_hw_asserted", True
            )
            and is_cmis_active_optical(port_attributes_dict[port].get(EEPROM_ATTRIBUTES_KEY, {}))
        ]
        check_failures.extend(cmis_helper.check_modules_dp_state(
            duthost, lp_ports, port_attributes_dict, lport_to_first_subport_mapping,
            cmis_helper.CMIS_DP_STATE_DEACTIVATED, "DPDeactivated",
        ))
        for first_subport, module_ports in cmis_helper.group_ports_by_module(
            lp_ports, lport_to_first_subport_mapping,
        ).items():
            label = "{} (module {})".format("/".join(module_ports), first_subport)
            byte_val, lpreq_err = cmis_helper.read_low_pwr_allow_request_hw(duthost, first_subport)
            if lpreq_err:
                check_failures.append(f"{label}: {lpreq_err}")
                continue
            check_failures.extend(
                f"{label}: {failure}"
                for failure in cmis_helper.check_bit_set(
                    byte_val, cmis_helper.CMIS_PAGE_00_LOW_PWR_ALLOW_REQUEST_HW_BIT,
                    1, "LowPwrAllowRequestHW",
                )
            )
        return check_failures

    failures.extend(scenario_ops.perform_sfputil_reset(
        duthost, reset_ports, ports, shutdown_wait, startup_wait,
        recover_wait_sec=recover_sec, post_reset_check=_verify_post_reset_state,
        skip_pre_reset_shutdown=True,
    ))

    logger.info(
        "Running Standard Port Recovery and Verification for %d port(s)",
        len(ports),
    )
    result = standard_port_recovery_and_verification(
        duthost, ports, {port: port_attributes_dict[port] for port in ports},
        link_up_timeout_sec=startup_wait,
        health_baseline=health_baseline,
        lport_to_first_subport_mapping=lport_to_first_subport_mapping,
        port_peers=port_peers,
        expected_pid_changes=expected_pid_changes,
    )
    if not result["passed"]:
        failures.append(f"[post-reset] {result['details']}")
        logger.warning("Post-reset validation FAILED: %s", result["details"])
    else:
        logger.info("Post-reset validation PASSED for %d port(s)", len(ports))

    if failures:
        pytest.fail(
            f"Transceiver reset validation FAILED on {len(failures)} "
            "item(s):\n  - " + "\n  - ".join(failures)
        )
