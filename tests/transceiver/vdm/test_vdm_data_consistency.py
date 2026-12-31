"""VDM data consistency checks across polling cycles."""

import logging

import pytest

from tests.transceiver.vdm.vdm_helpers import (
    build_vdm_consistency_plan,
    build_vdm_field_plan,
    collect_vdm_samples,
    validate_vdm_samples,
)

logger = logging.getLogger(__name__)


def test_vdm_data_consistency(
    duthost, vdm_primary_ports, port_attributes_dict, lport_to_first_subport_mapping,
):
    """Verify fresh in-range publications, advancing timestamps, and statistic tuples."""
    field_plan = build_vdm_field_plan(
        port_attributes_dict, vdm_primary_ports, lport_to_first_subport_mapping,
    )
    consistency_plan = build_vdm_consistency_plan(
        port_attributes_dict, vdm_primary_ports, field_plan,
    )
    config_failures = [
        "{}: {}".format(port, error)
        for port in vdm_primary_ports for error in consistency_plan[port]["errors"]
    ]
    if config_failures:
        pytest.fail("VDM consistency configuration failures:\n" + "\n".join(config_failures))

    samples_by_port, read_failures = collect_vdm_samples(duthost, vdm_primary_ports, consistency_plan)
    sample_failures, checked_samples, checked_families = validate_vdm_samples(
        duthost, vdm_primary_ports, samples_by_port, field_plan, consistency_plan,
    )
    failures = read_failures + sample_failures
    if failures:
        pytest.fail("VDM data consistency failures:\n" + "\n".join(failures))
    if not checked_families:
        logger.warning("VDM statistic coherence is not covered: no complete min/avg/max family authored")
    logger.info(
        "VDM data consistency passed: %d port-sample(s), %d statistic tuple(s) across %d primary port(s)",
        checked_samples, checked_families, len(vdm_primary_ports),
    )
