import logging
import pytest

from tests.common.helpers.sed_password_helper import SED_Change_Password_Mellanox
from tests.common.mellanox_data import is_mellanox_device

logger = logging.getLogger(__name__)


@pytest.fixture(scope='module')
def vendor_sed_class_or_none(duthosts, enum_rand_one_per_hwsku_hostname):
    """Return the vendor SED helper, or None when this DUT has no implementation."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if is_mellanox_device(duthost):
        return SED_Change_Password_Mellanox()
    return None


@pytest.fixture(scope='module')
def vendor_sed_class(vendor_sed_class_or_none):
    if vendor_sed_class_or_none is None:
        pytest.skip("SED password change tests are only supported for Mellanox devices")
    return vendor_sed_class_or_none


@pytest.fixture(scope='module', autouse=True)
def set_values_for_tests(duthosts, enum_rand_one_per_hwsku_hostname, vendor_sed_class_or_none):
    """
    Fixture that resets SED password to default before and after all tests in this module.

    This fixture:
    1. Resets the SED password to default at the beginning of the script run
    2. Yields to allow all tests to run
    3. Resets the SED password to default after all tests complete

    On a DUT without SED management the setup is a no-op so the unsupported-platform
    CLI test can still run.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if vendor_sed_class_or_none is not None:
        logger.info("SED password reset to default before tests")
        vendor_sed_class_or_none.verify_sed_pass_change_feature_enabled(duthost)
        vendor_sed_class_or_none.reset_sed_pass_via_cli(duthost)

    yield

    if vendor_sed_class_or_none is not None:
        logger.info("SED password reset to default after tests")
        vendor_sed_class_or_none.reset_sed_pass_via_cli(duthost)
