"""CDB firmware download validation."""

import logging
import pytest

from tests.transceiver.attribute_parser.attribute_keys import SYSTEM_ATTRIBUTES_KEY
from tests.transceiver.cdb_firmware_upgrade import firmware_operations

logger = logging.getLogger(__name__)


def test_firmware_download(
    duthost, port_attributes_dict, cdb_firmware_qualifying_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Download firmware to the target bank and verify every qualifying module."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_qualifying_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers, firmware_operations.perform_firmware_download,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
        expect_no_flap=True,
    )
    logger.info("Firmware download exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Firmware download failures:\n" + "\n".join(all_failures))


def test_firmware_download_post_reset(
    duthost, port_attributes_dict, cdb_firmware_qualifying_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Verify a downloaded firmware image survives a transceiver reset."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_qualifying_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_post_reset_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
    )
    logger.info("Firmware download post reset exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Firmware download post reset failures:\n" + "\n".join(all_failures))


def test_firmware_download_low_power(
    duthost, port_attributes_dict, cdb_firmware_qualifying_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Verify firmware downloads succeed while the module is in low-power mode."""
    low_power_ports = [
        port for port in cdb_firmware_qualifying_ports
        if port_attributes_dict[port][SYSTEM_ATTRIBUTES_KEY]["low_power_mode_supported"]
    ]
    if not low_power_ports:
        pytest.skip("No qualifying ports have low_power_mode_supported set")

    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, low_power_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_low_power_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
    )
    logger.info("Firmware download in low-power mode exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Firmware download in low-power mode failures:\n" + "\n".join(all_failures))


def test_firmware_download_admin_down(
    duthost, port_attributes_dict, cdb_firmware_qualifying_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Verify firmware downloads succeed while the port is admin-down."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_qualifying_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_admin_down_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
    )
    logger.info("Firmware download with admin-down port exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Firmware download with admin-down port failures:\n" + "\n".join(all_failures))


def test_firmware_download_zero_filled_binary(
    duthost, port_attributes_dict, cdb_firmware_abort_supported_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Verify a zero-filled firmware image is rejected; the inactive bank is unchanged or invalid."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_abort_supported_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_zero_filled_binary_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
        expect_no_flap=True,
    )
    logger.info("Zero-filled firmware download exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Zero-filled firmware download failures:\n" + "\n".join(all_failures))


def test_firmware_download_corrupted_binary(
    duthost, port_attributes_dict, cdb_firmware_abort_supported_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Verify a firmware image with a corrupted payload is rejected."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_abort_supported_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_corrupted_binary_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
        expect_no_flap=True,
    )
    logger.info("Corrupted firmware download exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Corrupted firmware download failures:\n" + "\n".join(all_failures))


def test_firmware_download_interruption_and_recovery(
    duthost, port_attributes_dict, cdb_firmware_abort_supported_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Verify every interrupted download is aborted and followed by a clean download."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_abort_supported_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_interruption_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
        expect_no_flap=True,
    )
    logger.info("Firmware interruption and recovery exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Firmware interruption/recovery failures:\n" + "\n".join(all_failures))


def test_firmware_download_stress(
    duthost, port_attributes_dict, cdb_firmware_qualifying_ports, get_lport_to_pport_mapping,
    required_firmware_metadata_for_all_transceivers, lport_to_first_subport_mapping,
    port_peers,
):
    """Repeat firmware download, then verify all TC3 expectations after the last iteration."""
    all_failures, num_ports = firmware_operations.execute_on_ports(
        duthost, port_attributes_dict, cdb_firmware_qualifying_ports,
        get_lport_to_pport_mapping,
        required_firmware_metadata_for_all_transceivers,
        firmware_operations.download_stress_op,
        lport_to_first_subport_mapping,
        verify_post_operation=True,
        port_peers=port_peers,
        expect_no_flap=True,
    )
    logger.info("Firmware download stress exercised %d port(s)", num_ports)
    if all_failures:
        pytest.fail("Firmware download stress failures:\n" + "\n".join(all_failures))
