import logging
import pytest

from tests.common.helpers.sed_password_helper import SED_Change_Password_Mellanox
from tests.common.mellanox_data import is_mellanox_device

logger = logging.getLogger(__name__)


@pytest.fixture(scope='module')
def vendor_sed_class(duthosts, enum_rand_one_per_hwsku_hostname):
    """
    Return the vendor SED helper and reset the SED password to default before and after the
    tests that use it.

    Only tests that request this fixture are skipped on DUTs without a vendor implementation
    or without the SED feature, so the unsupported-platform CLI test can still run there.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if not is_mellanox_device(duthost):
        pytest.skip("SED password change tests are only supported for Mellanox devices")
    sed_class = SED_Change_Password_Mellanox()

    logger.info("SED password reset to default before tests")
    sed_class.verify_sed_pass_change_feature_enabled(duthost)
    sed_class.reset_sed_pass_via_cli(duthost)

    yield sed_class

    logger.info("SED password reset to default after tests")
    sed_class.reset_sed_pass_via_cli(duthost)
