from tests.common.helpers.secure_boot import (  # noqa: F401
    require_secure_boot,
    restore_active_efi_bundle,
)


def pytest_addoption(parser):
    parser.addoption(
        "--secure_boot_second_image_url",
        action="store",
        default=None,
        help=(
            "URL of the signed second image used by Secure Boot kernel "
            "rejection and DB enrollment tests."
        ),
    )
