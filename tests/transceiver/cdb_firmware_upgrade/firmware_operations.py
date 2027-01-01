import logging
import time
from contextlib import contextmanager

import pytest

from tests.common.platform.interface_utils import (
    get_physical_to_logical_port_mapping,
    wait_ports_oper_status,
)
from tests.transceiver.attribute_parser.attribute_keys import (
    BASE_ATTRIBUTES_KEY,
    CDB_FIRMWARE_UPGRADE_ATTRIBUTES_KEY,
    SYSTEM_ATTRIBUTES_KEY,
)
from tests.transceiver.common import cli_helpers, dmesg_helpers, scenario_ops
from tests.transceiver.common.db_helpers import get_db_hash_field, resolve_port_namespace
from tests.transceiver.common.health_checks import capture_baseline
from tests.transceiver.common.verification import (
    assert_no_flap_since,
    capture_flap_sentinels,
    standard_port_recovery_and_verification,
)
from tests.transceiver.cdb_firmware_upgrade.utils.firmware_utils import (
    create_corrupted_binary,
    create_zero_filled_binary,
    resolve_binary_path,
)
from tests.transceiver.dom import dom_helpers
from tests.transceiver.eeprom import recovery
from tests.transceiver.common.cli_parser_helper import (
    FW_ACTIVE,
    FW_COMMITTED_IMAGE,
    FW_INACTIVE,
    FW_RUNNING_IMAGE,
)

logger = logging.getLogger(__name__)

I2C_ERROR_PATTERN = r"i2c.*(error|fail|timeout|nack)|(error|fail).*i2c"
THERMALCTLD = "thermalctld"
INVALID_FIRMWARE_VERSION = "N/A"


def select_target_version(firmware_versions, banks):
    """Select the next version, after the active one, that is in neither bank."""
    active = banks.get(FW_ACTIVE, "")
    inactive = banks.get(FW_INACTIVE, "")
    start = firmware_versions.index(active) + 1 if active in firmware_versions else 0
    for offset in range(len(firmware_versions)):
        next_version = firmware_versions[(start + offset) % len(firmware_versions)]
        if next_version not in (active, inactive):
            return next_version
    return firmware_versions[0]


def select_distinct_version(firmware_versions, gold_version):
    """Select the version differing from ``gold_version`` in minor AND point.

    Returns ``None`` when no entry qualifies.
    """
    gold_parts = gold_version.split(".")[1:] if gold_version else []
    for version in firmware_versions or []:
        parts = version.split(".")[1:]
        if parts and len(parts) == len(gold_parts) and all(p != g for p, g in zip(parts, gold_parts)):
            return version
    return None


def _verify_running_committed_unchanged(after_banks, before_banks):
    """Running/Committed bank letters are the same before and after a download."""
    failures = []
    for field in (FW_RUNNING_IMAGE, FW_COMMITTED_IMAGE):
        if after_banks.get(field) != before_banks.get(field):
            failures.append(
                f"{field} changed from {before_banks.get(field)} to "
                f"{after_banks.get(field)} after download"
            )
    return failures


def _verify_running_matches_committed(after_banks, operation):
    """The running image is also the committed one."""
    running = after_banks.get(FW_RUNNING_IMAGE)
    committed = after_banks.get(FW_COMMITTED_IMAGE)
    if running != committed:
        return [f"Committed Image {committed} != Running Image {running} after {operation}"]
    return []


def _verify_running_bank_changed(duthost, port, before_banks):
    """The firmware run swapped the running bank."""
    after_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]
    if after_banks.get(FW_RUNNING_IMAGE) == before_banks.get(FW_RUNNING_IMAGE):
        return [
            f"Running Image {after_banks.get(FW_RUNNING_IMAGE)} did not change after firmware run"
        ]
    return []


def _verify_committed_bank_matches_running(duthost, port):
    """The firmware commit pointed the committed bank at the running one."""
    after_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]
    return _verify_running_matches_committed(after_banks, "firmware commit")


def _stop_thermalctld(duthost):
    status, _ = duthost.get_pmon_daemon_status(THERMALCTLD)
    if status is None:
        return False, "could not determine thermalctld status"
    if status != "RUNNING":
        return False, None
    duthost.stop_pmon_daemon_service(THERMALCTLD)
    status, _ = duthost.get_pmon_daemon_status(THERMALCTLD)
    if status != "STOPPED":
        return False, f"thermalctld status after stop is {status or 'unknown'}"
    return True, None


def _start_thermalctld(duthost, was_stopped):
    if not was_stopped:
        return None
    duthost.start_pmon_daemon(THERMALCTLD)
    status, _ = duthost.get_pmon_daemon_status(THERMALCTLD)
    if status != "RUNNING":
        return f"thermalctld status after start is {status or 'unknown'}"
    return None


@contextmanager
def thermalctld_stopped_if_required(duthost, cdb_attrs, failures):
    """Stop thermalctld for the duration of the block when the module requires it."""
    stopped = False
    if cdb_attrs.get("thermalctld_disabling_required", False):
        stopped, err = _stop_thermalctld(duthost)
        if err:
            failures.append(f"failed to stop thermalctld: {err}")
    try:
        yield
    finally:
        err = _start_thermalctld(duthost, stopped)
        if err:
            failures.append(f"failed to restart thermalctld: {err}")


def _scan_i2c_errors(duthost, dmesg_start_uptime, operation):
    """Return per-port failures for new I2C dmesg errors."""
    i2c_errors, dmesg_err = dmesg_helpers.scan_new_dmesg_errors(
        duthost, dmesg_start_uptime, set(), I2C_ERROR_PATTERN
    )
    if dmesg_err:
        return [dmesg_err]
    if i2c_errors:
        return [f"I2C error(s) in dmesg during {operation}: {'; '.join(i2c_errors[:3])}"]
    return []


def _issue_cdb_abort(duthost, port, physical_index, phase):
    """Issue CDB abort and identify the call site in the log."""
    status, err = cli_helpers.issue_cdb_fw_abort(duthost, physical_index)
    if err:
        logger.warning("Port %s: %s CDB abort failed: %s", port, phase, err)
    else:
        logger.info("Port %s: %s CDB abort status=%s", port, phase, status)
    return status, err


def verify_firmware_state(duthost, port, before_banks, dual_bank_supported,
                          expected_inactive):
    """Verify firmware banks after a download operation."""
    after_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]

    failures = []
    if after_banks.get(FW_ACTIVE) != before_banks.get(FW_ACTIVE):
        failures.append(
            f"active firmware changed from {before_banks.get(FW_ACTIVE)} to "
            f"{after_banks.get(FW_ACTIVE)} after firmware operation"
        )
    if isinstance(expected_inactive, tuple):
        allowed_inactive = expected_inactive
    else:
        allowed_inactive = (expected_inactive,)
    inactive = after_banks.get(FW_INACTIVE)
    if dual_bank_supported and inactive not in allowed_inactive:
        failures.append(
            f"inactive firmware {inactive or 'N/A'} != expected "
            f"{' or '.join(str(version) for version in allowed_inactive)}"
        )
    failures += _verify_running_committed_unchanged(after_banks, before_banks)
    return failures


def verify_transceiver_recovered_after_operation(
    duthost,
    port_attributes_dict,
    qualifying_ports,
    lport_to_first_subport_mapping,
    wait_sec,
):
    """Verify shared EEPROM, DataPath, and firmware recovery per upgraded module."""
    failures = []
    for port in qualifying_ports:
        firmware_info, err = cli_helpers.sfputil_show_fwversion(duthost, port)
        if err:
            failures.append(f"{port}: failed to read expected firmware versions: {err}")
            continue

        expected_active = firmware_info.get(FW_ACTIVE)
        if not expected_active:
            failures.append(f"{port}: Active Firmware is missing after firmware operation")
            continue

        cdb_attrs = port_attributes_dict[port].get(CDB_FIRMWARE_UPGRADE_ATTRIBUTES_KEY, {})
        dual_bank_supported = cdb_attrs.get("dual_bank_supported", True)
        expected_inactive = (
            firmware_info.get(FW_INACTIVE)
            if dual_bank_supported
            else None
        )
        if dual_bank_supported and not expected_inactive:
            failures.append(f"{port}: Inactive Firmware is missing after firmware operation")
            continue

        module_ports = [
            subport
            for subport in port_attributes_dict
            if lport_to_first_subport_mapping.get(subport, subport) == port
        ]
        module_failures = recovery.verify_transceiver_recovery(
            duthost,
            port_attributes_dict,
            lport_to_first_subport_mapping,
            wait_sec,
            f"after CDB firmware operation on {port}",
            ports=module_ports,
            expected_active=expected_active,
            expected_inactive=expected_inactive,
        )
        failures += [f"{port}: {failure}" for failure in module_failures]
    return failures


def verify_dom_recovered_after_operation(duthost, port_attributes_dict, ports,
                                         lport_to_first_subport_mapping):
    """Verify DOM values recovered after the operation runner restored polling.

    Read-only: require a publication newer than the snapshot captured here.
    """
    baseline_sensor_data, read_errors = dom_helpers.read_dom_sensor_data(duthost, ports)
    if read_errors:
        return [f"DOM sensor baseline read error after polling restoration: {read_error}" for read_error in read_errors]

    return dom_helpers.verify_dom_recovered(
        duthost, port_attributes_dict, ports,
        lport_to_first_subport_mapping, baseline_sensor_data,
    )


def verify_standard_port_recovery(duthost, port_attributes_dict, ports, link_up_timeout_sec,
                                  health_baseline, lport_to_first_subport_mapping, *, port_peers,
                                  pre_operation_sentinels=None):
    """Run the Standard Port Recovery and Verification Procedure over ``ports``."""
    result = standard_port_recovery_and_verification(
        duthost, ports, {port: port_attributes_dict[port] for port in ports},
        link_up_timeout_sec=link_up_timeout_sec,
        health_baseline=health_baseline,
        lport_to_first_subport_mapping=lport_to_first_subport_mapping,
        port_peers=port_peers,
        pre_operation_sentinels=pre_operation_sentinels,
    )
    return [result["details"]] if not result["passed"] else []


def perform_firmware_download(duthost, port, port_context, metadata_map,
                              target_version=None, expect_link_up=True,
                              abort_phase="pre-download"):
    """Download firmware to ``port`` and verify the firmware downloaded successfully.

    When ``expect_link_up`` is true, every sub-port must remain up without a
    flap for the entire download. A runner-provided pre-operation snapshot
    delegates this check to batch verification; otherwise check this phase
    locally before any subsequent reset or activation.

    Returns a list of per-port failure strings (empty on success).
    """
    cdb_attrs = port_context["cdb_attrs"]
    vendor, pn = port_context["vendor"], port_context["pn"]
    physical_index = port_context["physical_index"]
    subports = port_context["subports"]

    before_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]

    if target_version is None:
        target_version = select_target_version(
            cdb_attrs.get("firmware_versions"), before_banks,
        )

    fwfile, err = resolve_binary_path(metadata_map, vendor, pn, target_version)
    if err:
        return [err]

    if expect_link_up:
        down_subports = wait_ports_oper_status(duthost, subports, "up", 0)
        if down_subports:
            return [f"sub-port not up before download: {failure}" for failure in down_subports]

    verify_download_stability = expect_link_up and port_context.get("pre_operation_sentinels") is None
    flap_sentinels = capture_flap_sentinels(duthost, subports) if verify_download_stability else None
    failures = []
    with thermalctld_stopped_if_required(duthost, cdb_attrs, failures):
        if not failures and cdb_attrs.get("firmware_download_cdb_abort_support", True):
            _issue_cdb_abort(duthost, port, physical_index, abort_phase)

        if not failures:
            dmesg_start_uptime, dmesg_start_err = dmesg_helpers.capture_dmesg_uptime_watermark(duthost)
            if dmesg_start_err:
                failures.append(dmesg_start_err)
            else:
                timeout_sec = cdb_attrs["firmware_download_timeout_minutes"] * 60
                elapsed, _, dl_err = cli_helpers.sfputil_firmware_download(
                    duthost, port, fwfile, timeout_sec
                )
                logger.info("Port %s: firmware download %s took %ss", port, target_version, elapsed)

                if dl_err:
                    failures.append(f"download failed: {dl_err}")
                else:
                    failures += verify_firmware_state(
                        duthost, port, before_banks,
                        cdb_attrs.get("dual_bank_supported", True), target_version,
                    )

                failures += _scan_i2c_errors(duthost, dmesg_start_uptime, "download")
    if verify_download_stability:
        failures += [
            f"link down after firmware download: {failure}"
            for failure in wait_ports_oper_status(duthost, subports, "up", 0)
        ]
        failures += [
            result["details"]
            for result in assert_no_flap_since(duthost, subports, flap_sentinels).values()
            if not result["passed"]
        ]
    return failures


def verify_firmware_activation(duthost, port, before_banks, dual_bank_supported,
                               activated_version=None):
    """Verifies the bank swap took effect."""
    after_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]

    failures = []
    if dual_bank_supported:
        if after_banks.get(FW_ACTIVE) != before_banks.get(FW_INACTIVE):
            failures.append("active firmware not updated after activation")
        if after_banks.get(FW_INACTIVE) != before_banks.get(FW_ACTIVE):
            failures.append("previous active firmware not preserved in inactive bank after swap")
        if after_banks.get(FW_RUNNING_IMAGE) == before_banks.get(FW_RUNNING_IMAGE):
            failures.append("Running Image did not change after activation")
        failures += _verify_running_matches_committed(after_banks, "activation")
    elif activated_version is None:
        failures.append("activated_version is required for a single-bank module")
    elif after_banks.get(FW_ACTIVE) != activated_version:
        failures.append(f"active firmware {after_banks.get(FW_ACTIVE)} != activated {activated_version}")

    return failures


def perform_firmware_activation(duthost, port, port_context,
                                before_banks=None, activated_version=None):
    """Activate the inactive-bank firmware on ``port``.

    Returns a list of per-port failure strings (empty on success).
    """
    cdb_attrs = port_context["cdb_attrs"]
    system_attrs = port_context["system_attrs"]
    subports = port_context["subports"]
    dual_bank = cdb_attrs.get("dual_bank_supported", True)
    run_timeout = cdb_attrs["firmware_run_timeout_sec"]
    commit_timeout = cdb_attrs["firmware_commit_timeout_sec"]
    recover_sec = system_attrs["transceiver_reset_i2c_recover_sec"]
    startup_wait = system_attrs["port_startup_wait_sec"]
    shutdown_wait = system_attrs["port_shutdown_wait_sec"]

    if before_banks is None:
        before_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
        if err:
            return [err]

    failures = scenario_ops.perform_ports_shutdown(duthost, subports, shutdown_wait)
    dmesg_start_uptime = None
    try:
        if not failures:
            with thermalctld_stopped_if_required(duthost, cdb_attrs, failures):
                if not failures:
                    dmesg_start_uptime, dmesg_start_err = dmesg_helpers.capture_dmesg_uptime_watermark(duthost)
                    if dmesg_start_err:
                        failures.append(dmesg_start_err)

                if not failures:
                    run_elapsed, run_err = cli_helpers.sfputil_firmware_run(duthost, port, run_timeout)
                    logger.info("Port %s: firmware run took %ss", port, run_elapsed)
                    if run_err:
                        failures.append(f"firmware run failed: {run_err}")
                    elif dual_bank:
                        failures += _verify_running_bank_changed(duthost, port, before_banks)

                if not failures:
                    commit_elapsed, commit_err = cli_helpers.sfputil_firmware_commit(duthost, port, commit_timeout)
                    logger.info("Port %s: firmware commit took %ss", port, commit_elapsed)
                    if commit_err:
                        failures.append(f"firmware commit failed: {commit_err}")
                    elif dual_bank:
                        failures += _verify_committed_bank_matches_running(duthost, port)

                if not failures:
                    failures += _scan_i2c_errors(duthost, dmesg_start_uptime, "activation")

        if not failures:
            failures += scenario_ops.perform_sfputil_reset(
                duthost, [port], [], shutdown_wait, startup_wait,
                recover_wait_sec=recover_sec,
            )
    finally:
        failures += scenario_ops.perform_ports_startup(duthost, subports, startup_wait)

    if not failures:
        failures += verify_firmware_activation(
            duthost, port, before_banks, dual_bank, activated_version=activated_version,
        )
    return failures


def perform_firmware_upgrade(duthost, port, port_context, metadata_map, target_version=None):
    """Download ``target_version`` then activate it."""
    if target_version is None:
        banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
        if err:
            return [err]
        target_version = select_target_version(
            port_context["cdb_attrs"].get("firmware_versions"), banks,
        )

    failures = perform_firmware_download(
        duthost, port, port_context, metadata_map, target_version=target_version,
    )
    if failures:
        return failures
    return perform_firmware_activation(
        duthost, port, port_context, activated_version=target_version,
    )


def activation_op(duthost, port, port_context, metadata_map):
    """``execute_on_ports`` per-port callable: activate selected firmware."""
    if not port_context["cdb_attrs"].get("dual_bank_supported", True):
        return perform_firmware_upgrade(duthost, port, port_context, metadata_map)
    return perform_firmware_activation(duthost, port, port_context)


def distinct_version_upgrade_op(duthost, port, port_context, metadata_map):
    """TC5 per-port op: full upgrade to the version fully distinct from gold."""
    cdb_attrs = port_context["cdb_attrs"]
    target_version = select_distinct_version(
        cdb_attrs.get("firmware_versions"), cdb_attrs.get("gold_firmware_version"),
    )
    if target_version is None:
        return ["no firmware version differs from gold in both minor and point"]
    logger.info("Port %s: upgrading to distinct version %s", port, target_version)
    return perform_firmware_upgrade(
        duthost, port, port_context, metadata_map, target_version=target_version,
    )


def old_gold_upgrade_op(duthost, port, port_context, metadata_map):
    """TC14 per-port op: downgrade to old gold, then upgrade to current gold."""
    cdb_attrs = port_context["cdb_attrs"]
    old_gold = cdb_attrs["old_gold_firmware_version"]
    gold = cdb_attrs["gold_firmware_version"]

    logger.info("Port %s: downgrading to old gold firmware %s", port, old_gold)
    failures = perform_firmware_upgrade(
        duthost, port, port_context, metadata_map, target_version=old_gold,
    )
    if failures:
        return failures

    logger.info("Port %s: upgrading from old gold %s to gold %s", port, old_gold, gold)
    return perform_firmware_upgrade(
        duthost, port, port_context, metadata_map, target_version=gold,
    )


def download_post_reset_op(duthost, port, port_context, metadata_map):
    """TC8 per-port op: download, reset the module, then re-verify the download."""
    cdb_attrs = port_context["cdb_attrs"]
    system_attrs = port_context["system_attrs"]
    subports = port_context["subports"]

    before_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]
    target_version = select_target_version(cdb_attrs.get("firmware_versions"), before_banks)

    failures = perform_firmware_download(
        duthost, port, port_context, metadata_map, target_version=target_version,
    )
    if failures:
        return failures

    failures += scenario_ops.perform_sfputil_reset(
        duthost, [port], subports,
        system_attrs["port_shutdown_wait_sec"],
        system_attrs["port_startup_wait_sec"],
        recover_wait_sec=system_attrs["transceiver_reset_i2c_recover_sec"],
    )
    return failures + verify_firmware_state(
        duthost, port, before_banks,
        cdb_attrs.get("dual_bank_supported", True), target_version,
    )


def download_low_power_op(duthost, port, port_context, metadata_map):
    """TC9 per-port op: download while the module is held in low-power mode."""
    system_attrs = port_context["system_attrs"]

    failures = []
    try:
        failures += scenario_ops.perform_lpmode_set(duthost, port, low_power=True)
        if not failures:
            failures += perform_firmware_download(
                duthost, port, port_context, metadata_map, expect_link_up=False,
            )
        if not failures:
            failures += scenario_ops.verify_lpmode(duthost, port, low_power=True)
    finally:
        failures += scenario_ops.perform_lpmode_set(duthost, port, low_power=False)
        failures += wait_ports_oper_status(
            duthost, port_context["subports"], "up",
            system_attrs["port_startup_wait_sec"],
        )
    return failures


def download_admin_down_op(duthost, port, port_context, metadata_map):
    """TC10 per-port op: download while every subport is admin-down."""
    system_attrs = port_context["system_attrs"]
    subports = port_context["subports"]

    failures = []
    try:
        failures += scenario_ops.perform_ports_shutdown(
            duthost, subports, system_attrs["port_shutdown_wait_sec"],
        )
        if not failures:
            failures += perform_firmware_download(
                duthost, port, port_context, metadata_map, expect_link_up=False,
            )
        if not failures:
            failures += wait_ports_oper_status(duthost, subports, "down", 1)
    finally:
        failures += scenario_ops.perform_ports_startup(
            duthost, subports, system_attrs["port_startup_wait_sec"],
        )
    return failures


def _download_invalid_binary_op(duthost, port, port_context, metadata_map,
                                create_invalid_binary, expect_inactive_invalid):
    """Download a deliberately bad binary and confirm the module rejects it."""
    cdb_attrs = port_context["cdb_attrs"]
    failures = []

    before_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]

    target_version = select_target_version(cdb_attrs.get("firmware_versions"), before_banks)
    source_file, err = resolve_binary_path(
        metadata_map, port_context["vendor"], port_context["pn"], target_version,
    )
    if err:
        return [err]

    invalid_file, err = create_invalid_binary(duthost, source_file)
    if err:
        return [err]

    physical_index = port_context["physical_index"]
    download_attempted = False
    with thermalctld_stopped_if_required(duthost, cdb_attrs, failures):
        try:
            if not failures:
                if cdb_attrs.get("firmware_download_cdb_abort_support", True):
                    _issue_cdb_abort(
                        duthost, port, physical_index, "invalid-image pre-download",
                    )
                timeout_sec = cdb_attrs["firmware_download_timeout_minutes"] * 60
                download_attempted = True
                elapsed, rc, err = cli_helpers.sfputil_firmware_download(
                    duthost, port, invalid_file, timeout_sec,
                )
                logger.info(
                    "Port %s: invalid firmware download took %ss (rc=%s, %s)",
                    port, elapsed, rc, err,
                )
                if rc == cli_helpers.TIMEOUT_RC:
                    failures.append(err)
                elif rc == 0:
                    failures.append("invalid firmware download unexpectedly returned rc=0")

            if not failures:
                expected_inactive = (
                    INVALID_FIRMWARE_VERSION if expect_inactive_invalid
                    else (before_banks.get(FW_INACTIVE), INVALID_FIRMWARE_VERSION)
                )
                failures += verify_firmware_state(
                    duthost, port, before_banks,
                    cdb_attrs.get("dual_bank_supported", True),
                    expected_inactive,
                )
        finally:
            if download_attempted:
                phase = "invalid-image cleanup"
                _, cleanup_err = _issue_cdb_abort(duthost, port, physical_index, phase)
                if cleanup_err:
                    failures.append(f"{phase} CDB abort failed: {cleanup_err}")
    return failures


def download_zero_filled_binary_op(duthost, port, port_context, metadata_map):
    """TC6a per-port op: a zero-filled image is rejected."""
    return _download_invalid_binary_op(
        duthost, port, port_context, metadata_map,
        create_zero_filled_binary, expect_inactive_invalid=False,
    )


def download_corrupted_binary_op(duthost, port, port_context, metadata_map):
    """TC6b per-port op: reject a corrupted image, then restore a valid target image."""
    failures = []
    try:
        failures = _download_invalid_binary_op(
            duthost, port, port_context, metadata_map,
            create_corrupted_binary, expect_inactive_invalid=True,
        )
    finally:
        failures += perform_firmware_download(
            duthost, port, port_context, metadata_map,
            abort_phase="corrupted-image recovery pre-download",
        )
    return failures


def _interrupt_download(duthost, port, port_context, metadata_map, percentage):
    """Interrupt a download and verify active/running/committed are unchanged and inactive is invalid."""
    cdb_attrs = port_context["cdb_attrs"]

    before_banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]

    target_version = select_target_version(cdb_attrs.get("firmware_versions"), before_banks)
    fwfile, err = resolve_binary_path(
        metadata_map, port_context["vendor"], port_context["pn"], target_version,
    )
    if err:
        return [err]

    if cdb_attrs.get("firmware_download_cdb_abort_support", True):
        _issue_cdb_abort(
            duthost, port, port_context["physical_index"],
            f"{percentage}% interruption pre-download",
        )
    timeout_sec = cdb_attrs["firmware_download_timeout_minutes"] * 60
    reached, elapsed, err = cli_helpers.sfputil_firmware_download_interrupted(
        duthost, port, fwfile, percentage, timeout_sec,
        cdb_attrs["firmware_download_interrupt_method"],
    )
    failures = []
    if err:
        failures.append(err)
    else:
        logger.info("Port %s: download interrupted at %s%% after %ss", port, reached, elapsed)

    if not failures:
        failures += verify_firmware_state(
            duthost, port, before_banks, cdb_attrs.get("dual_bank_supported", True),
            INVALID_FIRMWARE_VERSION,
        )
    return failures


def download_interruption_op(duthost, port, port_context, metadata_map):
    """TC7: interrupt, abort, and download at every percentage of attribute list."""
    cdb_attrs = port_context["cdb_attrs"]
    physical_index = port_context["physical_index"]

    result_failures = []
    cleanup_required = False
    try:
        for percentage in cdb_attrs["firmware_download_interrupt_percentage"]:
            with thermalctld_stopped_if_required(duthost, cdb_attrs, result_failures):
                if not result_failures:
                    cleanup_required = True
                    failures = _interrupt_download(duthost, port, port_context, metadata_map, percentage)
                    if failures:
                        result_failures.extend(
                            f"interrupted at {percentage}%: {failure}"
                            for failure in failures
                        )
                    else:
                        phase = f"{percentage}% interruption recovery"
                        abort_status, abort_err = _issue_cdb_abort(
                            duthost, port, physical_index, phase,
                        )
                        if abort_err:
                            result_failures.append(
                                f"{phase} CDB abort failed: {abort_err}"
                            )
                        elif abort_status != "True":
                            result_failures.append(f"{phase} CDB abort returned {abort_status}")
                        else:
                            cleanup_required = False

                    if cleanup_required:
                        cleanup_required = False
                        phase = f"{percentage}% in-loop cleanup"
                        cleanup_status, cleanup_err = _issue_cdb_abort(
                            duthost, port, physical_index, phase,
                        )
                        if cleanup_err:
                            result_failures.append(
                                f"{phase} CDB abort failed: {cleanup_err}"
                            )
                        elif cleanup_status != "True":
                            result_failures.append(f"{phase} CDB abort returned {cleanup_status}")

            if result_failures:
                break

            cleanup_required = True
            failures = perform_firmware_download(
                duthost, port, port_context, metadata_map,
                abort_phase=f"{percentage}% recovery-download pre-download",
            )
            if failures:
                result_failures = [
                    f"recovery download after {percentage}% interruption: "
                    f"{failure}"
                    for failure in failures
                ]
                break
            cleanup_required = False
    finally:
        if cleanup_required:
            with thermalctld_stopped_if_required(duthost, cdb_attrs, result_failures):
                phase = f"{percentage}% final cleanup"
                cleanup_status, cleanup_err = _issue_cdb_abort(
                    duthost, port, physical_index, phase,
                )
                if cleanup_err:
                    result_failures.append(
                        f"{phase} CDB abort failed: {cleanup_err}"
                    )
                elif cleanup_status != "True":
                    result_failures.append(f"{phase} CDB abort returned {cleanup_status}")
    return result_failures


def download_stress_op(duthost, port, port_context, metadata_map):
    """TC11 per-port op: repeat firmware download, stopping at the first bad iteration."""
    iterations = port_context["cdb_attrs"]["firmware_download_stress_iterations"]
    for iteration in range(1, iterations + 1):
        logger.info("Port %s: firmware download stress iteration %d/%d", port, iteration, iterations)
        failures = perform_firmware_download(duthost, port, port_context, metadata_map)
        if failures:
            return [f"iteration {iteration}/{iterations}: {failure}" for failure in failures]
    return []


def activation_stress_op(duthost, port, port_context, metadata_map):
    """TC12 per-port op: repeat firmware activation, stopping at the first bad iteration."""
    iterations = port_context["cdb_attrs"]["firmware_activation_stress_iterations"]
    for iteration in range(1, iterations + 1):
        logger.info("Port %s: firmware activation stress iteration %d/%d", port, iteration, iterations)
        failures = activation_op(duthost, port, port_context, metadata_map)
        if failures:
            return [f"iteration {iteration}/{iterations}: {failure}" for failure in failures]
    return []


def upgrade_stress_op(duthost, port, port_context, metadata_map):
    """TC13 per-port op: repeat the full upgrade, stopping at the first bad iteration."""
    iterations = port_context["cdb_attrs"]["firmware_upgrade_stress_iterations"]
    for iteration in range(1, iterations + 1):
        logger.info("Port %s: firmware upgrade stress iteration %d/%d", port, iteration, iterations)
        failures = perform_firmware_upgrade(duthost, port, port_context, metadata_map)
        if failures:
            return [f"iteration {iteration}/{iterations}: {failure}" for failure in failures]
    return []


def restore_module_to_original(duthost, port, port_context, metadata_map):
    """Restore a module to its original state."""
    cdb_attrs = port_context["cdb_attrs"]
    system_attrs = port_context["system_attrs"]
    gold_firmware = cdb_attrs.get("gold_firmware_version")
    dual_bank = cdb_attrs.get("dual_bank_supported", True)

    failures = []
    banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
    if err:
        return [err]

    if banks.get(FW_ACTIVE) != gold_firmware:
        if not dual_bank or banks.get(FW_INACTIVE) != gold_firmware:
            failures += perform_firmware_download(
                duthost, port, port_context, metadata_map,
                target_version=gold_firmware, expect_link_up=False,
            )
        if not failures:
            failures += perform_firmware_activation(
                duthost, port, port_context, activated_version=gold_firmware,
            )
        if not failures and dual_bank:
            banks, err = cli_helpers.sfputil_show_fwversion(duthost, port)
            if err:
                failures.append(err)

    if not failures and dual_bank:
        orig_inactive = cdb_attrs.get("inactive_firmware_version")
        if not orig_inactive:
            failures.append("inactive_firmware_version is not defined for dual-bank module")
        elif banks.get(FW_INACTIVE) != orig_inactive:
            failures += perform_firmware_download(
                duthost, port, port_context, metadata_map,
                target_version=orig_inactive, expect_link_up=False,
            )

    failures += scenario_ops.perform_sfputil_reset(
        duthost, [port], port_context["subports"],
        system_attrs["port_shutdown_wait_sec"],
        system_attrs["port_startup_wait_sec"],
        recover_wait_sec=system_attrs["transceiver_reset_i2c_recover_sec"],
    )
    return failures


@contextmanager
def dom_polling_disabled_on_ports(duthost, port_attributes_dict, ports):
    """Disable polling only around CDB work, yielding restoration failures.

    Restore only ports changed by this context, including on exceptions or
    interruption. Ports already disabled retain their prior state.
    """
    sleep_sec = 0
    disabled_ports = []
    restoration_failures = []
    try:
        for port in ports:
            cdb_attrs = port_attributes_dict[port].get(CDB_FIRMWARE_UPGRADE_ATTRIBUTES_KEY, {})
            sleep_sec = max(sleep_sec, cdb_attrs["sleep_after_dom_disable_sec"])
            namespace = resolve_port_namespace(duthost, port)
            dom_polling, err = get_db_hash_field(
                duthost, "CONFIG_DB", "PORT", port, "dom_polling", namespace=namespace
            )
            if err:
                pytest.fail(f"Failed to read dom_polling for {port}: {err}")
            if dom_polling == "disabled":
                logger.debug("Port %s: DOM polling already disabled", port)
                continue
            err = cli_helpers.set_dom_polling(duthost, port, enable=False, namespace=namespace)
            if err:
                pytest.fail(f"Failed to disable DOM polling: {err}")
            disabled_ports.append((port, namespace))
        if disabled_ports:
            logger.info("Disabled DOM polling on %d port(s); waiting %ds", len(disabled_ports), sleep_sec)
            time.sleep(sleep_sec)
        yield restoration_failures
    finally:
        for port, namespace in disabled_ports:
            err = cli_helpers.set_dom_polling(duthost, port, enable=True, namespace=namespace)
            if err:
                detail = f"Failed to re-enable DOM polling on {port}: {err}"
                restoration_failures.append(detail)
                logger.warning("%s", detail)
        restored_count = len(disabled_ports) - len(restoration_failures)
        if restored_count:
            logger.info("Re-enabled DOM polling on %d port(s)", restored_count)


def execute_on_ports(duthost, port_attributes_dict, qualifying_ports, lport_to_pport,
                     metadata_map, per_port_fn, lport_to_first_subport_mapping=None,
                     prefetch=None, verify_post_operation=False, *, port_peers=None,
                     expect_no_flap=False):
    """Invoke ``per_port_fn`` on every qualifying CDB firmware port and aggregate failures.

    DOM polling is disabled only around ``prefetch`` and the per-port operations,
    then restored before post-operation verification. ``prefetch(duthost,
    qualifying_ports, lport_to_pport)`` runs once before the loop and its result
    is exposed as ``port_context["prefetched"]``.

    ``verify_post_operation`` runs the Standard Port Recovery and Verification
    Procedure over every sub-port of the modules under test both before and
    after the operation, and additionally verifies DOM and shared transceiver
    recovery once every port is done. It requires ``lport_to_first_subport_mapping``
    and ``port_peers``. Standard recovery still runs after reported operation
    or restoration failures.

    ``expect_no_flap`` requires post-operation verification and captures one
    snapshot of all recovery ports before any operation. Standard recovery
    compares it after the entire batch, including aborts and cleanup. Use only
    for non-disruptive operations, never activation, reset, or intentional
    low-power/admin-down transitions.

    Returns ``(all_failures, num_ports)``, the caller ``pytest.fail``s or logs.
    """
    if verify_post_operation and lport_to_first_subport_mapping is None:
        raise ValueError("lport_to_first_subport_mapping is required when verify_post_operation is set")
    if verify_post_operation and port_peers is None:
        raise ValueError("port_peers is required when verify_post_operation is set")
    if expect_no_flap and not verify_post_operation:
        raise ValueError("expect_no_flap requires verify_post_operation")

    pport_to_lport = get_physical_to_logical_port_mapping(lport_to_pport)
    all_failures = []
    pre_operation_sentinels = None

    if verify_post_operation and qualifying_ports:
        recovery_ports = sorted({
            subport
            for port in qualifying_ports
            for subport in pport_to_lport.get(lport_to_pport.get(port), [port])
            if subport in port_attributes_dict
        })
        link_up_timeout_sec = max(
            port_attributes_dict[port][SYSTEM_ATTRIBUTES_KEY]["port_startup_wait_sec"]
            for port in qualifying_ports
        )
        health_baseline = capture_baseline(duthost)
        pre_failures = verify_standard_port_recovery(
            duthost, port_attributes_dict, recovery_ports, link_up_timeout_sec,
            health_baseline, lport_to_first_subport_mapping,
            port_peers=port_peers,
        )
        if pre_failures:
            return [f"pre-operation: {failure}" for failure in pre_failures], len(qualifying_ports)
        if expect_no_flap:
            pre_operation_sentinels = capture_flap_sentinels(duthost, recovery_ports)

    with dom_polling_disabled_on_ports(duthost, port_attributes_dict, qualifying_ports) as restoration_failures:
        prefetched = prefetch(duthost, qualifying_ports, lport_to_pport) if prefetch else None
        for port in qualifying_ports:
            base_attrs = port_attributes_dict[port].get(BASE_ATTRIBUTES_KEY, {})
            vendor = base_attrs.get("normalized_vendor_name")
            pn = base_attrs.get("normalized_vendor_pn")
            physical_index = lport_to_pport.get(port)
            if physical_index is None:
                all_failures.append(f"{port}: could not resolve physical port index")
                continue
            port_context = {
                "cdb_attrs": port_attributes_dict[port].get(CDB_FIRMWARE_UPGRADE_ATTRIBUTES_KEY, {}),
                "system_attrs": port_attributes_dict[port].get(SYSTEM_ATTRIBUTES_KEY, {}),
                "vendor": vendor, "pn": pn, "physical_index": physical_index,
                "subports": pport_to_lport.get(physical_index, [port]),
                "prefetched": prefetched,
                "pre_operation_sentinels": pre_operation_sentinels,
            }
            all_failures += [f"{port}: {f}" for f in per_port_fn(duthost, port, port_context, metadata_map)]
    all_failures += restoration_failures

    if verify_post_operation and qualifying_ports and not all_failures:
        all_failures += dom_helpers.verify_dom_thresholds_after_operation(
            duthost, port_attributes_dict, qualifying_ports,
        )
        all_failures += verify_dom_recovered_after_operation(
            duthost, port_attributes_dict, qualifying_ports, lport_to_first_subport_mapping,
        )
        all_failures += verify_transceiver_recovered_after_operation(
            duthost, port_attributes_dict, qualifying_ports,
            lport_to_first_subport_mapping, link_up_timeout_sec,
        )
    if verify_post_operation and qualifying_ports:
        all_failures += verify_standard_port_recovery(
            duthost, port_attributes_dict, recovery_ports, link_up_timeout_sec,
            health_baseline, lport_to_first_subport_mapping,
            port_peers=port_peers,
            pre_operation_sentinels=pre_operation_sentinels,
        )
    return all_failures, len(qualifying_ports)
