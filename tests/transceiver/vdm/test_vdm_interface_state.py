"""VDM Advanced TC1: VDM data persistence during interface state changes.

Every subport of every VDM-capable module is shut down and started up in one bulk
cycle:

* while the links are down, each primary must keep publishing VDM after the
  shutdown with every authored field present and fresh. Link-quality fields (eSNR,
  PAM4 transitions, Pre-FEC BER, errored frames) legitimately leave their
  operational range without a link, so ranges are not checked while down;
* after startup, each primary must publish after the startup with every authored
  field back in range, pass the Basic TC4 consistency sampling, and each toggled
  port's APPL_DB ``flap_count`` must have moved by exactly two (down and up).
"""
import logging

import pytest

from tests.transceiver.attribute_parser.attribute_keys import SYSTEM_ATTRIBUTES_KEY
from tests.transceiver.common import scenario_ops
from tests.transceiver.oir.oir_helpers import get_flap_counts, verify_flap_count_increment
from tests.transceiver.vdm import vdm_helpers

logger = logging.getLogger(__name__)


EXPECTED_FLAP_INCREMENT = 2


def test_vdm_data_during_interface_state_changes(
    duthost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
):
    """Advanced TC1: VDM keeps publishing while shut down and recovers after startup."""
    primaries = set(vdm_primary_ports)
    ports = [port for port in port_attributes_dict if lport_to_first_subport_mapping.get(port) in primaries]
    system_attrs = [port_attributes_dict[port][SYSTEM_ATTRIBUTES_KEY] for port in ports]
    shutdown_wait = scenario_ops.scale_bulk_wait(
        max(attrs["port_shutdown_wait_sec"] for attrs in system_attrs), len(ports))
    startup_wait = scenario_ops.scale_bulk_wait(
        max(attrs["port_startup_wait_sec"] for attrs in system_attrs), len(ports))

    field_plan = vdm_helpers.build_vdm_field_plan(
        port_attributes_dict, vdm_primary_ports, lport_to_first_subport_mapping,
    )
    consistency_plan = vdm_helpers.build_vdm_consistency_plan(
        port_attributes_dict, vdm_primary_ports, field_plan,
    )
    recovery_wait, config_failures = vdm_helpers.resolve_vdm_recovery_wait(
        port_attributes_dict, vdm_primary_ports,
    )
    config_failures += [
        "{}: {}".format(port, error)
        for port in vdm_primary_ports for error in consistency_plan[port]["errors"]
    ]
    if config_failures:
        pytest.fail("VDM interface state configuration failures:\n" + "\n".join(config_failures))

    baseline_failures = vdm_helpers.poll_vdm_republished(
        duthost, vdm_primary_ports, field_plan, wait_sec=0,
    )
    if baseline_failures:
        pytest.fail("VDM is not valid before shutdown:\n" + "\n".join(baseline_failures))

    flap_baseline = get_flap_counts(duthost, ports)
    logger.info(
        "Advanced TC1: toggling %d port(s) on %d VDM module(s); shutdown_wait=%ss startup_wait=%ss "
        "recovery_wait=%ss", len(ports), len(vdm_primary_ports), shutdown_wait, startup_wait, recovery_wait,
    )

    failures = []
    try:
        failures += scenario_ops.perform_ports_shutdown(duthost, ports, shutdown_wait)
        shutdown_time = duthost.get_now_time(utc_timezone=True)
        down_failures = vdm_helpers.poll_vdm_republished(
            duthost, vdm_primary_ports, field_plan, recovery_wait,
            not_before=shutdown_time, check_ranges=False, label="VDM while down",
        )
        failures += ["while down: {}".format(failure) for failure in down_failures]
    finally:
        failures += scenario_ops.perform_ports_startup(duthost, ports, startup_wait)
        startup_time = duthost.get_now_time(utc_timezone=True)

    recovery_failures = vdm_helpers.poll_vdm_republished(
        duthost, vdm_primary_ports, field_plan, recovery_wait,
        not_before=startup_time, label="VDM after startup",
    )
    failures += ["after startup: {}".format(failure) for failure in recovery_failures]
    if not recovery_failures:
        samples_by_port, read_failures = vdm_helpers.collect_vdm_samples(
            duthost, vdm_primary_ports, consistency_plan,
        )
        sample_failures, _, _ = vdm_helpers.validate_vdm_samples(
            duthost, vdm_primary_ports, samples_by_port, field_plan, consistency_plan,
        )
        failures += read_failures + sample_failures
    failures += verify_flap_count_increment(
        duthost, ports, flap_baseline, expected_increment=EXPECTED_FLAP_INCREMENT,
    )

    if failures:
        pytest.fail("VDM data persistence during interface state changes failures:\n" + "\n".join(failures))
    logger.info("Advanced TC1 passed for %d port(s) on %d VDM module(s)", len(ports), len(vdm_primary_ports))
