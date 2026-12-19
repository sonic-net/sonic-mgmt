"""VDM Scenarios S1 and S2.

S1, VDM recovery after a disruptive operation. Each operation is its own pytest case
so a failure names the operation that broke:

  * cold / warm / fast reboot
  * config reload
  * xcvrd / pmon / swss / syncd restart
  * sfputil reset

S2, VDM behavior during and after low-power mode.
"""
import logging

import pytest

from tests.common.platform.interface_utils import wait_ports_oper_status
from tests.transceiver.attribute_parser.attribute_keys import SYSTEM_ATTRIBUTES_KEY
from tests.transceiver.common import scenario_ops
from tests.transceiver.common.health_checks import DEFAULT_MONITORED_PROCESSES, capture_baseline
from tests.transceiver.common.verification import (
    capture_flap_sentinels,
    standard_port_recovery_and_verification,
)
from tests.transceiver.vdm import vdm_helpers

logger = logging.getLogger(__name__)

# Full-system disruptions (reboot / config reload) may restart every monitored process.
_ALL_MONITORED_PROCESSES = set(DEFAULT_MONITORED_PROCESSES)


def _system_attribute(port_attributes_dict, port, attribute):
    return port_attributes_dict[port][SYSTEM_ATTRIBUTES_KEY][attribute]


def _module_ports(port_attributes_dict, primary_ports, lport_to_first_subport_mapping):
    """Return every subport of the modules whose primaries are ``primary_ports``."""
    primaries = set(primary_ports)
    return [port for port in port_attributes_dict if lport_to_first_subport_mapping.get(port) in primaries]


def _run_vdm_scenario(
    duthost,
    port_attributes_dict,
    lport_to_first_subport_mapping,
    port_peers,
    expected_pid_changes,
    primary_ports,
    scenario,
    operation,
    no_flap_across_operation=False,
):
    """Pre-check, run ``operation``, then verify port recovery and VDM recovery.

    ``operation`` returns ``(failures, link_wait_sec)``: operation failures to report and
    the link-recovery budget left for Standard Port Recovery.
    """
    ports = _module_ports(port_attributes_dict, primary_ports, lport_to_first_subport_mapping)
    field_plan = vdm_helpers.build_vdm_field_plan(
        port_attributes_dict, primary_ports, lport_to_first_subport_mapping,
    )
    recovery_wait, precheck_failures = vdm_helpers.resolve_vdm_recovery_wait(port_attributes_dict, primary_ports)
    precheck_failures += vdm_helpers.verify_vdm_recovered(
        duthost, port_attributes_dict, primary_ports, field_plan, wait_sec=0,
    )
    if precheck_failures:
        pytest.fail("VDM is not valid before {}:\n{}".format(scenario, "\n".join(precheck_failures)))

    health_baseline = capture_baseline(duthost)
    pre_operation_sentinels = capture_flap_sentinels(duthost, ports) if no_flap_across_operation else None
    logger.info("VDM scenario %s: %d VDM module(s), %d port(s), recovery_wait=%ss",
                scenario, len(primary_ports), len(ports), recovery_wait)
    failures, link_wait = operation()
    operation_time = duthost.get_now_time(utc_timezone=True)

    recovery = standard_port_recovery_and_verification(
        duthost, ports, {port: port_attributes_dict[port] for port in ports},
        link_up_timeout_sec=link_wait,
        health_baseline=health_baseline,
        lport_to_first_subport_mapping=lport_to_first_subport_mapping,
        port_peers=port_peers,
        expected_pid_changes=expected_pid_changes,
        pre_operation_sentinels=pre_operation_sentinels,
    )
    if not recovery["passed"]:
        failures.append("Standard Port Recovery: {}".format(recovery["details"]))
    failures += vdm_helpers.verify_vdm_recovered(
        duthost, port_attributes_dict, primary_ports, field_plan, recovery_wait, not_before=operation_time,
    )
    if failures:
        pytest.fail("VDM recovery after {} failures:\n{}".format(scenario, "\n".join(failures)))


@pytest.mark.disable_loganalyzer
@pytest.mark.disable_memory_utilization
@pytest.mark.parametrize("reboot_type", ["cold", "warm", "fast"])
def test_vdm_recovery_after_reboot(
    duthost, localhost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
    port_peers, expected_pid_changes, reboot_type,
):
    """S1: VDM recovers after a cold, warm, or fast reboot."""
    representative = vdm_primary_ports[0]
    if reboot_type != "cold":
        gate = "{}_reboot_supported".format(reboot_type)
        if not _system_attribute(port_attributes_dict, representative, gate):
            pytest.skip("{} is false".format(gate))
    settle_sec = _system_attribute(port_attributes_dict, representative, "{}_reboot_settle_sec".format(reboot_type))

    def _operation():
        expected_pid_changes.update(_ALL_MONITORED_PROCESSES)
        getattr(scenario_ops, "perform_{}_reboot".format(reboot_type))(duthost, localhost)
        return [], settle_sec

    _run_vdm_scenario(
        duthost, port_attributes_dict, lport_to_first_subport_mapping, port_peers, expected_pid_changes,
        vdm_primary_ports, "{} reboot".format(reboot_type), _operation,
    )


@pytest.mark.disable_loganalyzer
@pytest.mark.disable_memory_utilization
def test_vdm_recovery_after_config_reload(
    duthost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
    port_peers, expected_pid_changes,
):
    """S1: VDM recovers after a CONFIG_DB reload."""
    settle_sec = _system_attribute(port_attributes_dict, vdm_primary_ports[0], "config_reload_settle_sec")

    def _operation():
        expected_pid_changes.update(_ALL_MONITORED_PROCESSES)
        scenario_ops.perform_config_reload(duthost)
        return [], settle_sec

    _run_vdm_scenario(
        duthost, port_attributes_dict, lport_to_first_subport_mapping, port_peers, expected_pid_changes,
        vdm_primary_ports, "config reload", _operation,
    )


@pytest.mark.disable_loganalyzer
@pytest.mark.disable_memory_utilization
@pytest.mark.parametrize("daemon", ["xcvrd", "pmon", "swss", "syncd"])
def test_vdm_recovery_after_daemon_restart(
    duthost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
    port_peers, expected_pid_changes, daemon,
):
    """S1: VDM recovers after each transceiver-related daemon restart."""
    representative = vdm_primary_ports[0]
    if daemon == "syncd" and not _system_attribute(port_attributes_dict, representative, "syncd_restart_supported"):
        pytest.skip("syncd_restart_supported is false")

    affected_processes = set(scenario_ops.DAEMON_READY_PROCESSES[daemon])
    if daemon in ("swss", "syncd") and _system_attribute(
        port_attributes_dict, representative, "expect_xcvrd_restart_with_swss_or_syncd"
    ):
        affected_processes.add("xcvrd")
    if daemon in ("swss", "syncd"):
        settle_sec = max(
            _system_attribute(port_attributes_dict, representative, "swss_restart_settle_sec"),
            _system_attribute(port_attributes_dict, representative, "syncd_restart_settle_sec"),
        )
    else:
        settle_sec = _system_attribute(port_attributes_dict, representative, "{}_restart_settle_sec".format(daemon))

    def _operation():
        expected_pid_changes.update(affected_processes)
        remaining_sec = scenario_ops.perform_daemon_restart(
            duthost, daemon, settle_sec, affected_processes=affected_processes,
        )
        return [], remaining_sec

    _run_vdm_scenario(
        duthost, port_attributes_dict, lport_to_first_subport_mapping, port_peers, expected_pid_changes,
        vdm_primary_ports, "{} restart".format(daemon), _operation,
        no_flap_across_operation=daemon in ("xcvrd", "pmon"),
    )


def test_vdm_recovery_after_sfputil_reset(
    duthost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
    port_peers, expected_pid_changes,
):
    """S1: VDM recovers after ``sfputil reset`` of every reset-capable VDM module."""
    reset_ports = [
        port for port in vdm_primary_ports
        if _system_attribute(port_attributes_dict, port, "transceiver_reset_supported")
    ]
    if not reset_ports:
        pytest.skip("No VDM modules with transceiver_reset_supported")
    toggle_ports = _module_ports(port_attributes_dict, reset_ports, lport_to_first_subport_mapping)
    system_attrs = port_attributes_dict[reset_ports[0]][SYSTEM_ATTRIBUTES_KEY]
    shutdown_wait = scenario_ops.scale_bulk_wait(system_attrs["port_shutdown_wait_sec"], len(toggle_ports))
    startup_wait = scenario_ops.scale_bulk_wait(system_attrs["port_startup_wait_sec"], len(toggle_ports))

    def _operation():
        failures = scenario_ops.perform_sfputil_reset(
            duthost, reset_ports, toggle_ports, shutdown_wait, startup_wait,
            recover_wait_sec=system_attrs["transceiver_reset_i2c_recover_sec"],
        )
        return failures, startup_wait

    _run_vdm_scenario(
        duthost, port_attributes_dict, lport_to_first_subport_mapping, port_peers, expected_pid_changes,
        reset_ports, "sfputil reset", _operation,
    )


def test_vdm_low_power_mode(
    duthost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
    port_peers, expected_pid_changes,
):
    """S2: VDM keeps publishing in low-power mode and recovers after low power is exited."""
    lpm_ports = [
        port for port in vdm_primary_ports
        if _system_attribute(port_attributes_dict, port, "low_power_mode_supported")
    ]
    if not lpm_ports:
        pytest.skip("No VDM modules with low_power_mode_supported")
    ports = _module_ports(port_attributes_dict, lpm_ports, lport_to_first_subport_mapping)
    system_attrs = [port_attributes_dict[port][SYSTEM_ATTRIBUTES_KEY] for port in ports]
    shutdown_wait = scenario_ops.scale_bulk_wait(
        max(attrs["port_shutdown_wait_sec"] for attrs in system_attrs), len(ports))
    startup_wait = scenario_ops.scale_bulk_wait(
        max(attrs["port_startup_wait_sec"] for attrs in system_attrs), len(ports))
    field_plan = vdm_helpers.build_vdm_field_plan(
        port_attributes_dict, lpm_ports, lport_to_first_subport_mapping,
    )
    recovery_wait, _ = vdm_helpers.resolve_vdm_recovery_wait(port_attributes_dict, lpm_ports)

    def _operation():
        failures = []
        try:
            for port in lpm_ports:
                failures += scenario_ops.perform_lpmode_set(duthost, port, low_power=True)
            low_power_time = duthost.get_now_time(utc_timezone=True)
            failures += wait_ports_oper_status(duthost, ports, "down", shutdown_wait)
            failures += [
                "in low power: {}".format(failure)
                for failure in vdm_helpers.poll_vdm_republished(
                    duthost, lpm_ports, field_plan, recovery_wait,
                    not_before=low_power_time, check_ranges=False, label="VDM in low power",
                )
            ]
            failures += scenario_ops.verify_low_power_state(duthost, lpm_ports)
        finally:
            for port in lpm_ports:
                failures += scenario_ops.perform_lpmode_set(duthost, port, low_power=False)
        return failures, startup_wait

    _run_vdm_scenario(
        duthost, port_attributes_dict, lport_to_first_subport_mapping, port_peers, expected_pid_changes,
        lpm_ports, "low-power mode", _operation,
    )
