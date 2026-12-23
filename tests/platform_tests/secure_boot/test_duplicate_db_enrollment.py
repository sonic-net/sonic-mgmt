import logging
import shlex

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.upgrade_helpers import (
    download_sonic_image,
    get_inactive_images,
    set_default_and_next_image,
)


pytestmark = [
    pytest.mark.topology("t0"),
    pytest.mark.disable_loganalyzer,
    pytest.mark.skip_check_dut_health,
]

DOWNLOADED_IMAGE_PATH = "/host/secure_boot_duplicate_db_test_image"
EXTRACTED_DB_AUTH_PATH = "/tmp/secure_boot_duplicate_db_test.auth"
REMOVE_ALL_DB_AUTH_PATH = "/host/db-auth/remove-all-db.auth"
REMOVE_ALL_DB_AUTH_BACKUP_PATH = "/host/db-auth/remove-all-db.auth.secure_boot_test_backup"
REMOVE_STALE_DB_CERTS_SCRIPT = "/usr/local/bin/remove_stale_db_certs.sh"
TRUSTED_DB_AUTH_PATH = "/boot/DB.auth"
logger = logging.getLogger(__name__)


def _get_image_db_auth_path(image_name):
    version = image_name[len("SONiC-OS-"):] if image_name.startswith("SONiC-OS-") else image_name
    return "/host/image-{}/boot/DB.auth".format(version)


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


def _get_secure_boot_fact(duthost, fact, auth_path=None):
    module_args = {"fact": fact}
    if auth_path:
        module_args["auth_path"] = auth_path
    module_result = duthost.secure_boot_facts(**module_args)
    return module_result["ansible_facts"]["secure_boot_facts"][fact]


def _assert_db_certificate_is_not_duplicated(duthost, db_auth_path):
    target_fingerprints = set(
        _get_secure_boot_fact(duthost, "db_auth_fingerprints", auth_path=db_auth_path)
    )
    pytest_assert(target_fingerprints, "DB.auth does not contain an X.509 certificate")

    firmware_fingerprints = _get_secure_boot_fact(duthost, "firmware_db_fingerprints")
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

    persisted_matches = _get_secure_boot_fact(
        duthost,
        "matching_persisted_db_auth",
        auth_path=db_auth_path,
    )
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


def _assert_db_state_unchanged(duthost, firmware_db_before, persisted_auth_before, scenario):
    pytest_assert(
        _get_secure_boot_fact(duthost, "firmware_db_state") == firmware_db_before,
        "{} changed the UEFI db variable".format(scenario),
    )
    pytest_assert(
        _get_secure_boot_fact(duthost, "persisted_db_auth_state") == persisted_auth_before,
        "{} changed persisted signer files".format(scenario),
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
        download_sonic_image(duthost, image_url, tbinfo, DOWNLOADED_IMAGE_PATH)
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

    firmware_db_before = _get_secure_boot_fact(duthost, "firmware_db_fingerprints")
    persisted_auth_before = _get_secure_boot_fact(duthost, "persisted_db_auth_state")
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
        _get_secure_boot_fact(duthost, "firmware_db_fingerprints") == firmware_db_before,
        "Reinstalling an identical DB certificate changed the UEFI db variable",
    )
    pytest_assert(
        _get_secure_boot_fact(duthost, "persisted_db_auth_state") == persisted_auth_before,
        "Reinstalling an identical DB certificate changed /host/db-auth",
    )
    _assert_db_certificate_is_not_duplicated(duthost, target_db_auth)


def test_db_pruning_without_remove_all_auth(duthost, require_secure_boot):
    """Verify missing remove-all-db.auth prevents pruning without changing UEFI db."""
    _require_db_pruning_script(duthost)

    firmware_db_before = _get_secure_boot_fact(duthost, "firmware_db_state")
    persisted_auth_before = _get_secure_boot_fact(duthost, "persisted_db_auth_state")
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

    firmware_db_before = _get_secure_boot_fact(duthost, "firmware_db_state")
    persisted_auth_before = _get_secure_boot_fact(duthost, "persisted_db_auth_state")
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
