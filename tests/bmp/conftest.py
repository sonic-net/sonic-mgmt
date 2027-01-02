import logging

import pytest

from tests.common.utilities import compose_dict_from_cli

logger = logging.getLogger(__name__)

BMP_TABLE_KEY = "BMP|table"


@pytest.fixture(scope="module", autouse=True)
def restore_bmp_table_config(duthosts, rand_one_dut_hostname):
    """
    Restore the BMP table settings in CONFIG_DB after the module.

    "config bmp enable/disable" creates BMP|table if it was absent. If it stays behind, the config check
    after the module fails and reloads the config of the DUT.
    """
    duthost = duthosts[rand_one_dut_hostname]

    def _get_bmp_table_config():
        output = duthost.shell("sonic-db-cli -s CONFIG_DB HGETALL '{}'".format(BMP_TABLE_KEY))["stdout"]
        return compose_dict_from_cli(output)

    original_config = _get_bmp_table_config()

    yield

    if _get_bmp_table_config() == original_config:
        return
    logger.info("Restore %s in CONFIG_DB to %s", BMP_TABLE_KEY, original_config)
    duthost.shell("sonic-db-cli -s --authenticate CONFIG_DB DEL '{}'".format(BMP_TABLE_KEY))
    if original_config:
        fields = " ".join("'{}' '{}'".format(field, value) for field, value in original_config.items())
        duthost.shell("sonic-db-cli -s --authenticate CONFIG_DB HSET '{}' {}".format(BMP_TABLE_KEY, fields))
