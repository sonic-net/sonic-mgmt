import ipaddress
import logging
import shlex
import sys

import pytest

from tests.common import reboot
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.upgrade_helpers import (
    get_inactive_images,
    set_default_and_next_image,
)


pytestmark = [
    pytest.mark.topology("t0"),
    pytest.mark.disable_loganalyzer,
    pytest.mark.skip_check_dut_health,
]

DOWNLOADED_IMAGE_PATH = "/host/secure_boot_duplicate_db_test_image"
EXTRACTED_DB_AUTH_PATH = "/host/secure_boot_second_db_test.auth"
REMOVE_ALL_DB_AUTH_PATH = "/host/db-auth/remove-all-db.auth"
REMOVE_ALL_DB_AUTH_BACKUP_PATH = "/host/db-auth/remove-all-db.auth.secure_boot_test_backup"
REMOVE_STALE_DB_CERTS_SCRIPT = "/usr/local/bin/remove_stale_db_certs.sh"
TRUSTED_DB_AUTH_PATH = "/boot/DB.auth"
logger = logging.getLogger(__name__)


def _get_image_db_auth_path(image_name):
    version = image_name[len("SONiC-OS-"):] if image_name.startswith("SONiC-OS-") else image_name
    return "/host/image-{}/boot/DB.auth".format(version)


def _download_image(duthost, image_url, tbinfo):
    mgmt_gateway = duthost.get_extended_minigraph_facts(tbinfo).get(
        "minigraph_mgmt_interface", {}
    ).get("gwaddr")
    pytest_assert(mgmt_gateway, "The DUT does not have a management gateway")

    mgmt_gateway = ipaddress.IPv4Address(mgmt_gateway)
    route_info = duthost.get_ip_route_info(ipaddress.ip_network("0.0.0.0/0"))
    route_added = not any(mgmt_gateway == nexthop[0] for nexthop in route_info["nexthops"])

    try:
        if route_added:
            duthost.command("sudo ip route replace default via {}".format(mgmt_gateway))
        duthost.command(
            "sudo curl --fail --location --output {} {}".format(
                shlex.quote(DOWNLOADED_IMAGE_PATH),
                shlex.quote(image_url),
            )
        )
    finally:
        if route_added:
            duthost.command(
                "sudo ip route del default via {}".format(mgmt_gateway),
                module_ignore_errors=True,
            )


def _extract_db_auth(duthost):
    command = r"""
set -eu
image={image}
output={output}
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
header_size=$(sed '/^exit_marker$/q' "$image" | wc -c)
tail -c +$((header_size + 1)) "$image" |
    tar --occurrence=1 -xO installer/fs.zip 2>/dev/null > "$tmp_dir/fs.zip"
unzip -p "$tmp_dir/fs.zip" boot/DB.auth > "$output"
test -s "$output"
""".format(
        image=shlex.quote(DOWNLOADED_IMAGE_PATH),
        output=shlex.quote(EXTRACTED_DB_AUTH_PATH),
    )
    duthost.shell(command)


def _get_firmware_db_fingerprints(duthost):
    command = r"""
set -eu
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
sudo efi-readvar -v db -o "$work/db.esl" >/dev/null
sudo sig-list-to-certs "$work/db.esl" "$work/db" >/dev/null
for cert in "$work"/db-*.der; do
    [ -e "$cert" ] || continue
    sudo openssl x509 -inform DER -in "$cert" -noout -fingerprint -sha256 |
        sed 's/^.*=//; s/://g' |
        tr '[:upper:]' '[:lower:]'
done
"""
    result = duthost.shell(command, module_ignore_errors=True)
    pytest_assert(
        result["rc"] == 0,
        "Failed to read UEFI db fingerprints: {}".format(result["stderr"]),
    )
    return sorted(result["stdout_lines"])


def _get_firmware_db_fingerprint_set(duthost):
    return set(_get_firmware_db_fingerprints(duthost))


def _get_firmware_db_state(duthost):
    result = duthost.command("sudo efi-readvar -v db", module_ignore_errors=True)
    pytest_assert(
        result["rc"] == 0,
        "Failed to read the UEFI db variable: {}".format(result["stderr"]),
    )
    return result["stdout"].strip()


def _get_db_auth_fingerprints(duthost, auth_path):
    command = r"""
set -eu
auth={auth}
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
set -- $(sudo dd if="$auth" bs=1 skip=16 count=4 2>/dev/null | od -An -tu1)
[ "$#" -eq 4 ]
header_length=$((16 + $1 + ($2 * 256) + ($3 * 65536) + ($4 * 16777216)))
sudo dd if="$auth" of="$work/db.esl" bs=1 skip="$header_length" 2>/dev/null
test -s "$work/db.esl"
sudo sig-list-to-certs "$work/db.esl" "$work/db" >/dev/null
for cert in "$work"/db-*.der; do
    [ -e "$cert" ] || continue
    sudo openssl x509 -inform DER -in "$cert" -noout -fingerprint -sha256 |
        sed 's/^.*=//; s/://g' |
        tr '[:upper:]' '[:lower:]'
done | sort -u
""".format(auth=shlex.quote(auth_path))
    result = duthost.shell(command, module_ignore_errors=True)
    pytest_assert(
        result["rc"] == 0,
        "Failed to read DB.auth fingerprints from {}: {}".format(
            auth_path,
            _get_command_output(result),
        ),
    )
    return set(result["stdout_lines"])


def _get_persisted_db_auth_state(duthost):
    command = (
        "sudo find /host/db-auth -maxdepth 1 -type f -name 'DB-*.auth' "
        "-exec sha256sum {} + | sort"
    )
    return duthost.shell(command)["stdout"].strip()


def _get_matching_persisted_db_auth(duthost, db_auth_path):
    command = r"""
for persisted_auth in /host/db-auth/DB-*.auth; do
    [ -e "$persisted_auth" ] || continue
    if sudo cmp -s {db_auth} "$persisted_auth"; then
        printf '%s\n' "$persisted_auth"
    fi
done
""".format(
        db_auth=shlex.quote(db_auth_path),
    )
    return duthost.shell(command)["stdout_lines"]


def _assert_db_certificate_is_not_duplicated(duthost, db_auth_path):
    target_fingerprints = _get_db_auth_fingerprints(duthost, db_auth_path)
    pytest_assert(target_fingerprints, "DB.auth does not contain an X.509 certificate")

    firmware_fingerprints = _get_firmware_db_fingerprints(duthost)
    duplicate_fingerprints = {
        fingerprint: firmware_fingerprints.count(fingerprint)
        for fingerprint in target_fingerprints
        if firmware_fingerprints.count(fingerprint) != 1
    }
    pytest_assert(
        not duplicate_fingerprints,
        "DB certificate is missing or duplicated in UEFI db: {}".format(
            duplicate_fingerprints
        ),
    )

    persisted_matches = _get_matching_persisted_db_auth(duthost, db_auth_path)
    pytest_assert(
        len(persisted_matches) == 1,
        "Expected one persisted copy of DB.auth, found {}: {}".format(
            len(persisted_matches),
            persisted_matches,
        ),
    )


def _require_db_pruning_script(duthost):
    script_exists = duthost.command(
        "test -x {}".format(shlex.quote(REMOVE_STALE_DB_CERTS_SCRIPT)),
        module_ignore_errors=True,
    )
    if script_exists["rc"] != 0:
        pytest.skip("{} is unavailable".format(REMOVE_STALE_DB_CERTS_SCRIPT))


def _backup_remove_all_db_auth(duthost):
    backup_exists = duthost.command(
        "sudo test -e {}".format(shlex.quote(REMOVE_ALL_DB_AUTH_BACKUP_PATH)),
        module_ignore_errors=True,
    )
    pytest_assert(
        backup_exists["rc"] != 0,
        "Stale Secure Boot test backup exists at {}".format(REMOVE_ALL_DB_AUTH_BACKUP_PATH),
    )

    remove_all_exists = duthost.command(
        "sudo test -e {}".format(shlex.quote(REMOVE_ALL_DB_AUTH_PATH)),
        module_ignore_errors=True,
    )
    if remove_all_exists["rc"] != 0:
        return False

    duthost.command(
        "sudo mv {} {}".format(
            shlex.quote(REMOVE_ALL_DB_AUTH_PATH),
            shlex.quote(REMOVE_ALL_DB_AUTH_BACKUP_PATH),
        )
    )
    return True


def _restore_remove_all_db_auth(duthost, remove_all_was_present):
    duthost.command(
        "sudo rm -f {}".format(shlex.quote(REMOVE_ALL_DB_AUTH_PATH)),
        module_ignore_errors=True,
    )
    if remove_all_was_present:
        duthost.command(
            "sudo mv {} {}".format(
                shlex.quote(REMOVE_ALL_DB_AUTH_BACKUP_PATH),
                shlex.quote(REMOVE_ALL_DB_AUTH_PATH),
            ),
            module_ignore_errors=True,
        )


def _run_db_pruning(duthost):
    return duthost.command(
        "sudo {} --commit".format(shlex.quote(REMOVE_STALE_DB_CERTS_SCRIPT)),
        module_ignore_errors=True,
    )


def _get_db_pruning_plan(duthost):
    return duthost.command(
        "sudo {} --plan".format(shlex.quote(REMOVE_STALE_DB_CERTS_SCRIPT)),
        module_ignore_errors=True,
    )


def _create_invalid_remove_all_db_auth(duthost):
    trusted_auth_exists = duthost.command(
        "test -s {}".format(shlex.quote(TRUSTED_DB_AUTH_PATH)),
        module_ignore_errors=True,
    )
    if trusted_auth_exists["rc"] != 0:
        pytest.skip("{} is unavailable".format(TRUSTED_DB_AUTH_PATH))

    duthost.command(
        "sudo cp {} {}".format(
            shlex.quote(TRUSTED_DB_AUTH_PATH),
            shlex.quote(REMOVE_ALL_DB_AUTH_PATH),
        )
    )


def _get_command_output(result):
    return "{}\n{}".format(result["stdout"], result["stderr"]).lower()


def _assert_db_state_unchanged(duthost, firmware_db_before, persisted_auth_before, scenario):
    pytest_assert(
        _get_firmware_db_state(duthost) == firmware_db_before,
        "{} changed the UEFI db variable".format(scenario),
    )
    pytest_assert(
        _get_persisted_db_auth_state(duthost) == persisted_auth_before,
        "{} changed persisted signer files".format(scenario),
    )


def _assert_image_booted_with_secure_boot(duthost, expected_image):
    image_info = duthost.get_image_info()
    pytest_assert(
        image_info["current"] == expected_image,
        "DUT booted {} instead of {}".format(
            image_info["current"],
            expected_image,
        ),
    )
    secure_boot_state = duthost.command(
        "mokutil --sb-state",
        module_ignore_errors=True,
    )
    pytest_assert(
        secure_boot_state["rc"] == 0
        and "SecureBoot enabled" in secure_boot_state["stdout"],
        "Secure Boot is not enabled after booting {}: {}".format(
            expected_image,
            _get_command_output(secure_boot_state),
        ),
    )


def test_second_db_certificate_is_enrolled(
    duthost,
    localhost,
    request,
    tbinfo,
    require_secure_boot,
    restore_active_efi_bundle,
):
    """Verify installing a second signer retains and boots both trusted images."""
    _require_db_pruning_script(duthost)

    remove_all_exists = duthost.command(
        "sudo test -s {}".format(shlex.quote(REMOVE_ALL_DB_AUTH_PATH)),
        module_ignore_errors=True,
    )
    if remove_all_exists["rc"] != 0:
        pytest.skip("A valid remove-all-db.auth is required for cleanup")

    image_url = request.config.getoption("secure_boot_second_image_url")
    if not image_url:
        pytest.skip("--secure_boot_second_image_url is required")

    image_info = duthost.get_image_info()
    original_image = image_info["current"]
    installed_images_before = image_info["installed_list"]
    original_db_auth = _get_image_db_auth_path(original_image)
    target_version = None
    original_fingerprints = set()
    new_fingerprints = set()
    install_started = False
    target_persisted_auth_paths = []

    try:
        _download_image(duthost, image_url, tbinfo)
        _extract_db_auth(duthost)
        target_version = duthost.command(
            "sonic-installer binary_version {}".format(
                shlex.quote(DOWNLOADED_IMAGE_PATH)
            )
        )["stdout"].strip()
        pytest_assert(target_version, "The second image version is empty")
        if target_version in installed_images_before:
            pytest.skip("The second image version is already installed")

        original_fingerprints = _get_db_auth_fingerprints(
            duthost,
            original_db_auth,
        )
        target_fingerprints = _get_db_auth_fingerprints(
            duthost,
            EXTRACTED_DB_AUTH_PATH,
        )
        pytest_assert(
            original_fingerprints,
            "The running image DB.auth contains no certificate",
        )
        pytest_assert(
            target_fingerprints,
            "The second image DB.auth contains no certificate",
        )
        new_fingerprints = target_fingerprints - original_fingerprints
        if not new_fingerprints:
            pytest.skip("The second image does not use a distinct DB signer")

        firmware_fingerprints_before = _get_firmware_db_fingerprint_set(
            duthost
        )
        missing_original = (
            original_fingerprints - firmware_fingerprints_before
        )
        pytest_assert(
            not missing_original,
            "The running image signer is not enrolled before installation: "
            "{}".format(sorted(missing_original)),
        )
        already_enrolled = new_fingerprints.intersection(
            firmware_fingerprints_before
        )
        if already_enrolled:
            pytest.skip(
                "The second image signer is already enrolled: {}".format(
                    sorted(already_enrolled)
                )
            )
        if _get_matching_persisted_db_auth(
            duthost,
            EXTRACTED_DB_AUTH_PATH,
        ):
            pytest.skip("The second image DB.auth is already persisted")

        install_started = True
        install_result = duthost.reduce_and_add_sonic_images(
            save_as=DOWNLOADED_IMAGE_PATH
        )
        installed_version = install_result["ansible_facts"][
            "downloaded_image_version"
        ]
        pytest_assert(
            installed_version == target_version,
            "Installed image {} does not match downloaded image {}".format(
                installed_version,
                target_version,
            ),
        )

        installed_images_after = duthost.get_image_info()["installed_list"]
        pytest_assert(
            original_image in installed_images_after
            and target_version in installed_images_after,
            "Both signed images were not retained after installation: "
            "{}".format(installed_images_after),
        )

        firmware_fingerprints_after = _get_firmware_db_fingerprint_set(
            duthost
        )
        missing_after = (
            original_fingerprints.union(target_fingerprints)
            - firmware_fingerprints_after
        )
        pytest_assert(
            not missing_after,
            "Required DB signers are missing after installation: {}".format(
                sorted(missing_after)
            ),
        )
        _assert_db_certificate_is_not_duplicated(
            duthost,
            original_db_auth,
        )
        _assert_db_certificate_is_not_duplicated(
            duthost,
            EXTRACTED_DB_AUTH_PATH,
        )
        target_persisted_auth_paths = _get_matching_persisted_db_auth(
            duthost,
            EXTRACTED_DB_AUTH_PATH,
        )

        set_default_and_next_image(duthost, target_version)
        reboot(duthost, localhost, safe_reboot=True)
        _assert_image_booted_with_secure_boot(duthost, target_version)

        set_default_and_next_image(duthost, original_image)
        reboot(duthost, localhost, safe_reboot=True)
        _assert_image_booted_with_secure_boot(duthost, original_image)
    finally:
        body_failed = sys.exc_info()[0] is not None
        cleanup_errors = []
        try:
            try:
                set_default_and_next_image(duthost, original_image)
            except Exception as error:
                cleanup_errors.append(
                    "failed to select the original image: {}".format(error)
                )

            cleanup_image_info = None
            original_image_active = False
            try:
                cleanup_image_info = duthost.get_image_info()
                if cleanup_image_info["current"] != original_image:
                    reboot(duthost, localhost, safe_reboot=True)
                    _assert_image_booted_with_secure_boot(
                        duthost,
                        original_image,
                    )
                    cleanup_image_info = duthost.get_image_info()
                original_image_active = (
                    cleanup_image_info["current"] == original_image
                )
            except Exception as error:
                cleanup_errors.append(
                    "failed to boot the original image: {}".format(error)
                )

            destructive_cleanup_allowed = (
                install_started and original_image_active
            )
            if install_started and not destructive_cleanup_allowed:
                cleanup_errors.append(
                    "skipped removal of the second image and signer because "
                    "the original image is not running"
                )

            if destructive_cleanup_allowed:
                try:
                    restore_active_efi_bundle(original_image)
                except Exception as error:
                    cleanup_errors.append(
                        "failed to restore the original EFI bundle: "
                        "{}".format(error)
                    )

            if (
                destructive_cleanup_allowed
                and target_version
                and cleanup_image_info
                and target_version in cleanup_image_info["installed_list"]
            ):
                try:
                    remove_result = duthost.command(
                        "sudo sonic-installer remove {} -y".format(
                            shlex.quote(target_version)
                        ),
                        module_ignore_errors=True,
                    )
                    if remove_result["rc"] != 0:
                        cleanup_errors.append(
                            "failed to remove second image {}: {}".format(
                                target_version,
                                _get_command_output(remove_result),
                            )
                        )
                except Exception as error:
                    cleanup_errors.append(
                        "failed to remove second image {}: {}".format(
                            target_version,
                            error,
                        )
                    )

            if destructive_cleanup_allowed:
                try:
                    current_matches = _get_matching_persisted_db_auth(
                        duthost,
                        EXTRACTED_DB_AUTH_PATH,
                    )
                    target_persisted_auth_paths = sorted(
                        set(target_persisted_auth_paths).union(
                            current_matches
                        )
                    )
                except Exception as error:
                    cleanup_errors.append(
                        "failed to locate persisted second-image DB.auth: "
                        "{}".format(error)
                    )

                try:
                    enrolled_new_fingerprints = (
                        new_fingerprints.intersection(
                            _get_firmware_db_fingerprint_set(duthost)
                        )
                    )
                    if enrolled_new_fingerprints:
                        prune_result = _run_db_pruning(duthost)
                        if prune_result["rc"] != 0:
                            cleanup_errors.append(
                                "failed to restore DB signer state: "
                                "{}".format(
                                    _get_command_output(prune_result)
                                )
                            )
                except Exception as error:
                    cleanup_errors.append(
                        "failed to prune the second image signer: {}".format(
                            error
                        )
                    )

                if target_persisted_auth_paths:
                    try:
                        remove_auth_result = duthost.command(
                            "sudo rm -f -- {}".format(
                                " ".join(
                                    shlex.quote(path)
                                    for path in target_persisted_auth_paths
                                )
                            ),
                            module_ignore_errors=True,
                        )
                        if remove_auth_result["rc"] != 0:
                            cleanup_errors.append(
                                "failed to remove persisted second-image "
                                "DB.auth files: {}".format(
                                    _get_command_output(remove_auth_result)
                                )
                            )
                    except Exception as error:
                        cleanup_errors.append(
                            "failed to remove persisted second-image "
                            "DB.auth files: {}".format(error)
                        )

            try:
                firmware_after_cleanup = (
                    _get_firmware_db_fingerprint_set(duthost)
                )
                if destructive_cleanup_allowed:
                    remaining_new_fingerprints = (
                        new_fingerprints.intersection(
                            firmware_after_cleanup
                        )
                    )
                    if remaining_new_fingerprints:
                        cleanup_errors.append(
                            "second image signer remains enrolled: "
                            "{}".format(
                                sorted(remaining_new_fingerprints)
                            )
                        )
                missing_original_after_cleanup = (
                    original_fingerprints - firmware_after_cleanup
                )
                if missing_original_after_cleanup:
                    cleanup_errors.append(
                        "cleanup removed the original image signer: "
                        "{}".format(
                            sorted(missing_original_after_cleanup)
                        )
                    )
            except Exception as error:
                cleanup_errors.append(
                    "failed to verify firmware DB cleanup: {}".format(error)
                )

            if destructive_cleanup_allowed:
                for auth_path in target_persisted_auth_paths:
                    try:
                        auth_exists = duthost.command(
                            "sudo test -e {}".format(
                                shlex.quote(auth_path)
                            ),
                            module_ignore_errors=True,
                        )
                        if auth_exists["rc"] == 0:
                            cleanup_errors.append(
                                "persisted second-image DB.auth remains: "
                                "{}".format(auth_path)
                            )
                    except Exception as error:
                        cleanup_errors.append(
                            "failed to verify removal of {}: {}".format(
                                auth_path,
                                error,
                            )
                        )
        finally:
            try:
                remove_temp_result = duthost.command(
                    "sudo rm -f {} {}".format(
                        shlex.quote(DOWNLOADED_IMAGE_PATH),
                        shlex.quote(EXTRACTED_DB_AUTH_PATH),
                    ),
                    module_ignore_errors=True,
                )
                if remove_temp_result["rc"] != 0:
                    cleanup_errors.append(
                        "failed to remove temporary test artifacts: "
                        "{}".format(
                            _get_command_output(remove_temp_result)
                        )
                    )
            except Exception as error:
                cleanup_errors.append(
                    "failed to remove temporary test artifacts: {}".format(
                        error
                    )
                )

        if cleanup_errors:
            cleanup_message = "Secure Boot cleanup failures: {}".format(
                "; ".join(cleanup_errors)
            )
            if body_failed:
                logger.error(cleanup_message)
            else:
                pytest_assert(False, cleanup_message)


@pytest.fixture
def identical_db_reinstall_cleanup(duthost, request, restore_active_efi_bundle):
    """Restore the original image and remove files or images created by the reinstall test."""
    image_info = duthost.get_image_info()
    state = {
        "image_url": request.config.getoption("secure_boot_second_image_url"),
        "original_image": image_info["current"],
        "installed_images_before": image_info["installed_list"],
        "target_version": None,
    }

    try:
        yield state
    finally:
        duthost.command(
            "sudo rm -f {} {}".format(
                shlex.quote(DOWNLOADED_IMAGE_PATH),
                shlex.quote(EXTRACTED_DB_AUTH_PATH),
            ),
            module_ignore_errors=True,
        )
        set_default_and_next_image(duthost, state["original_image"])

        target_version = state["target_version"]
        if (
            state["image_url"]
            and target_version
            and target_version not in state["installed_images_before"]
            and target_version in duthost.get_image_info()["installed_list"]
        ):
            restore_active_efi_bundle(state["original_image"])
            duthost.command(
                "sudo sonic-installer remove {} -y".format(shlex.quote(target_version)),
                module_ignore_errors=True,
            )


def test_reinstall_identical_db_certificate(
    duthost,
    tbinfo,
    require_secure_boot,
    identical_db_reinstall_cleanup,
):
    """Verify that reinstalling an identical DB certificate creates no duplicate."""
    state = identical_db_reinstall_cleanup
    image_url = state["image_url"]
    original_image = state["original_image"]
    original_db_auth = _get_image_db_auth_path(original_image)
    installed_images_before = state["installed_images_before"]
    target_db_auth = None

    if image_url:
        _download_image(duthost, image_url, tbinfo)
        _extract_db_auth(duthost)
        target_db_auth = EXTRACTED_DB_AUTH_PATH
        target_version = duthost.command(
            "sonic-installer binary_version {}".format(shlex.quote(DOWNLOADED_IMAGE_PATH))
        )["stdout"].strip()
        state["target_version"] = target_version
        if target_version in installed_images_before:
            pytest.skip("The second image version is already installed")
    else:
        inactive_images = get_inactive_images(duthost)
        if not inactive_images:
            pytest.skip("--secure_boot_second_image_url or an installed inactive image is required")
        target_version = inactive_images[0]
        target_db_auth = _get_image_db_auth_path(target_version)

    same_certificate = duthost.command(
        "sudo cmp -s {} {}".format(
            shlex.quote(target_db_auth),
            shlex.quote(original_db_auth),
        ),
        module_ignore_errors=True,
    )
    if same_certificate["rc"] != 0:
        pytest.skip("The second image does not contain the same DB.auth as the running image")

    firmware_db_before = _get_firmware_db_fingerprints(duthost)
    persisted_auth_before = _get_persisted_db_auth_state(duthost)
    _assert_db_certificate_is_not_duplicated(duthost, target_db_auth)

    if image_url:
        install_result = duthost.reduce_and_add_sonic_images(save_as=DOWNLOADED_IMAGE_PATH)
        installed_version = install_result["ansible_facts"]["downloaded_image_version"]
        pytest_assert(
            installed_version == target_version,
            "Installed image {} does not match downloaded image {}".format(
                installed_version,
                target_version,
            ),
        )

    pytest_assert(
        _get_firmware_db_fingerprints(duthost) == firmware_db_before,
        "Reinstalling an identical DB certificate changed the UEFI db variable",
    )
    pytest_assert(
        _get_persisted_db_auth_state(duthost) == persisted_auth_before,
        "Reinstalling an identical DB certificate changed /host/db-auth",
    )
    _assert_db_certificate_is_not_duplicated(duthost, target_db_auth)


def test_db_pruning_without_remove_all_auth(duthost, require_secure_boot):
    """Verify missing remove-all-db.auth prevents pruning without changing UEFI db."""
    _require_db_pruning_script(duthost)

    firmware_db_before = _get_firmware_db_state(duthost)
    persisted_auth_before = _get_persisted_db_auth_state(duthost)
    remove_all_was_present = _backup_remove_all_db_auth(duthost)

    try:
        prune_result = _run_db_pruning(duthost)
        prune_output = _get_command_output(prune_result)

        pytest_assert(
            prune_result["rc"] != 0,
            "DB pruning succeeded without remove-all-db.auth",
        )
        pytest_assert(
            "remove-all .auth not found" in prune_output,
            "DB pruning did not report the missing remove-all-db.auth: {}".format(
                prune_output
            ),
        )
        _assert_db_state_unchanged(
            duthost,
            firmware_db_before,
            persisted_auth_before,
            "DB pruning without remove-all-db.auth",
        )
    finally:
        _restore_remove_all_db_auth(duthost, remove_all_was_present)


def test_db_pruning_with_invalid_remove_all_auth(duthost, require_secure_boot):
    """Verify malformed remove-all-db.auth fails without changing UEFI db."""
    _require_db_pruning_script(duthost)

    firmware_db_before = _get_firmware_db_state(duthost)
    persisted_auth_before = _get_persisted_db_auth_state(duthost)
    remove_all_was_present = _backup_remove_all_db_auth(duthost)

    try:
        _create_invalid_remove_all_db_auth(duthost)

        prune_result = _run_db_pruning(duthost)
        prune_output = _get_command_output(prune_result)

        pytest_assert(
            prune_result["rc"] != 0,
            "DB pruning succeeded with invalid remove-all-db.auth",
        )
        pytest_assert(
            "remove-all .auth must contain an empty signature-list payload" in prune_output,
            "DB pruning did not report invalid remove-all-db.auth: {}".format(
                prune_output
            ),
        )
        _assert_db_state_unchanged(
            duthost,
            firmware_db_before,
            persisted_auth_before,
            "DB pruning with invalid remove-all-db.auth",
        )
    finally:
        _restore_remove_all_db_auth(duthost, remove_all_was_present)


def test_db_pruning_preserves_retained_image_signers(duthost, require_secure_boot):
    """Verify pruning preserves every DB signer required by retained images."""
    _require_db_pruning_script(duthost)

    image_info = duthost.get_image_info()
    original_image = image_info["current"]
    installed_images = image_info["installed_list"]
    if len(installed_images) < 2:
        pytest.skip("At least two retained images are required for DB signer preservation")

    required_fingerprints = set()
    for image in installed_images:
        auth_path = _get_image_db_auth_path(image)
        auth_exists = duthost.command(
            "sudo test -s {}".format(shlex.quote(auth_path)),
            module_ignore_errors=True,
        )
        if auth_exists["rc"] != 0:
            pytest.skip("Retained image {} does not contain DB.auth".format(image))
        required_fingerprints.update(_get_db_auth_fingerprints(duthost, auth_path))

    if len(required_fingerprints) < 2:
        pytest.skip("Retained images must use at least two distinct DB signers")

    remove_all_exists = duthost.command(
        "sudo test -s {}".format(shlex.quote(REMOVE_ALL_DB_AUTH_PATH)),
        module_ignore_errors=True,
    )
    if remove_all_exists["rc"] != 0:
        pytest.skip("A valid remove-all-db.auth is required for DB pruning")

    firmware_fingerprints_before = _get_firmware_db_fingerprint_set(duthost)
    missing_before = required_fingerprints - firmware_fingerprints_before
    pytest_assert(
        not missing_before,
        "Required retained-image DB signers are not enrolled before pruning: {}".format(
            sorted(missing_before)
        ),
    )
    persisted_auth_before = _get_persisted_db_auth_state(duthost)

    prune_result = _run_db_pruning(duthost)
    pytest_assert(
        prune_result["rc"] == 0,
        "DB pruning failed: {}".format(_get_command_output(prune_result)),
    )

    firmware_fingerprints_after = _get_firmware_db_fingerprint_set(duthost)
    missing_after = required_fingerprints - firmware_fingerprints_after
    pytest_assert(
        not missing_after,
        "DB pruning removed signers required by retained images: {}".format(
            sorted(missing_after)
        ),
    )
    pytest_assert(
        _get_persisted_db_auth_state(duthost) == persisted_auth_before,
        "DB pruning changed persisted signer authentication files",
    )
    pytest_assert(
        duthost.get_image_info()["current"] == original_image,
        "DB pruning changed the running SONiC image",
    )


def test_db_pruning_removes_last_unused_signer(
    duthost,
    require_secure_boot,
    restore_active_efi_bundle,
):
    """Verify pruning removes a signer after its final image is removed."""
    _require_db_pruning_script(duthost)

    remove_all_exists = duthost.command(
        "sudo test -s {}".format(shlex.quote(REMOVE_ALL_DB_AUTH_PATH)),
        module_ignore_errors=True,
    )
    if remove_all_exists["rc"] != 0:
        pytest.skip("A valid remove-all-db.auth is required for DB pruning")

    image_info = duthost.get_image_info()
    original_image = image_info["current"]
    installed_images_before = image_info["installed_list"]
    if len(installed_images_before) < 2:
        pytest.skip("At least two installed images are required")

    image_fingerprints = {}
    for image in installed_images_before:
        auth_path = _get_image_db_auth_path(image)
        auth_exists = duthost.command(
            "sudo test -s {}".format(shlex.quote(auth_path)),
            module_ignore_errors=True,
        )
        if auth_exists["rc"] != 0:
            pytest.skip("Installed image {} does not contain DB.auth".format(image))
        image_fingerprints[image] = _get_db_auth_fingerprints(duthost, auth_path)

    removable_image = None
    removable_fingerprints = set()
    for image in installed_images_before:
        if image == original_image:
            continue
        retained_fingerprints = set().union(
            *(
                fingerprints
                for retained_image, fingerprints in image_fingerprints.items()
                if retained_image != image
            )
        )
        image_only_fingerprints = image_fingerprints[image] - retained_fingerprints
        if image_only_fingerprints:
            removable_image = image
            removable_fingerprints = image_only_fingerprints
            break

    if not removable_image:
        pytest.skip("No inactive image has a distinct DB signer")

    retained_fingerprints = set().union(
        *(
            fingerprints
            for image, fingerprints in image_fingerprints.items()
            if image != removable_image
        )
    )
    firmware_fingerprints_before = _get_firmware_db_fingerprint_set(duthost)
    required_before = retained_fingerprints.union(removable_fingerprints)
    missing_before = required_before - firmware_fingerprints_before
    pytest_assert(
        not missing_before,
        "Required DB signers are not enrolled before image removal: {}".format(
            sorted(missing_before)
        ),
    )

    set_default_and_next_image(duthost, original_image)
    restore_active_efi_bundle(original_image)
    remove_result = duthost.command(
        "sudo sonic-installer remove {} -y".format(shlex.quote(removable_image)),
        module_ignore_errors=True,
    )
    pytest_assert(
        remove_result["rc"] == 0,
        "Failed to remove image {}: {}".format(
            removable_image,
            _get_command_output(remove_result),
        ),
    )
    pytest_assert(
        removable_image not in duthost.get_image_info()["installed_list"],
        "Removed image {} remains installed".format(removable_image),
    )

    prune_plan = _get_db_pruning_plan(duthost)
    pytest_assert(
        prune_plan["rc"] == 0,
        "Failed to calculate the DB pruning plan: {}".format(
            _get_command_output(prune_plan)
        ),
    )
    prune_plan_output = _get_command_output(prune_plan)
    _, separator, dropped_section = prune_plan_output.partition(
        "db certificates that sign no installed image and will be dropped"
    )
    pytest_assert(separator, "DB pruning plan does not contain a dropped-signer section")
    dropped_section = dropped_section.partition("prune_plan ")[0].replace(":", "")
    missing_from_plan = {
        fingerprint
        for fingerprint in removable_fingerprints
        if fingerprint not in dropped_section
    }
    pytest_assert(
        not missing_from_plan,
        "Removed image signer is still required by another image or the active EFI bundle: {}".format(
            sorted(missing_from_plan)
        ),
    )

    prune_result = _run_db_pruning(duthost)
    pytest_assert(
        prune_result["rc"] == 0,
        "DB pruning failed: {}".format(_get_command_output(prune_result)),
    )

    firmware_fingerprints_after = _get_firmware_db_fingerprint_set(duthost)
    retained_unused = removable_fingerprints.intersection(firmware_fingerprints_after)
    pytest_assert(
        not retained_unused,
        "DB pruning retained the unused signer: {}".format(sorted(retained_unused)),
    )
    missing_retained = retained_fingerprints - firmware_fingerprints_after
    pytest_assert(
        not missing_retained,
        "DB pruning removed a retained image signer: {}".format(
            sorted(missing_retained)
        ),
    )
    pytest_assert(
        duthost.get_image_info()["current"] == original_image,
        "DB pruning changed the running SONiC image",
    )
