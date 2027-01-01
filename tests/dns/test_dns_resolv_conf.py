import pytest
import logging
from tests.common.constants import RESOLV_CONF_NAMESERVERS
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import get_image_type
from tests.common.config_reload import config_reload, config_reload_minigraph_with_rendered_golden_config_override
from tests.common.utilities import backup_config, restore_config, wait_until

pytestmark = [
    pytest.mark.topology("any"),
    pytest.mark.disable_loganalyzer
]

GOLDEN_CONFIG = "/etc/sonic/golden_config_db.json"
GOLDEN_CONFIG_BACKUP = "/etc/sonic/golden_config_db.json_before_override"
CONFIG_DB = "/etc/sonic/config_db.json"
CONFIG_DB_BACKUP = "/etc/sonic/config_db.json_before_override"
BACKUP_SUFFIX = "_before_override"

logger = logging.getLogger(__name__)


def file_exists_on_dut(duthost, filename):
    return duthost.stat(path=filename).get('stat', {}).get('exists', False)


def get_asic_config_db_files(duthost):
    """Per-ASIC config files, which load_minigraph also regenerates on multi-ASIC"""
    if not duthost.is_multi_asic:
        return []
    return ["/etc/sonic/config_db{}.json".format(asic.asic_index) for asic in duthost.asics]


@pytest.fixture(scope="module", autouse=True)
def setup_env(duthost):
    """
    Setup/teardown
    Args:
        duthost: DUT.
        golden_config_exists_on_dut: Check if golden config exists on DUT.
    """
    # Backup configDB
    backup_config(duthost, CONFIG_DB, CONFIG_DB_BACKUP)
    for config_file in get_asic_config_db_files(duthost):
        backup_config(duthost, config_file, config_file + BACKUP_SUFFIX)
    if file_exists_on_dut(duthost, GOLDEN_CONFIG):
        backup_config(duthost, GOLDEN_CONFIG, GOLDEN_CONFIG_BACKUP)

    # Restore default dns
    config_reload_minigraph_with_rendered_golden_config_override(
        duthost, safe_reload=True, check_intf_up_ports=True
    )

    yield

    # Restore configDB after test.
    restore_config(duthost, CONFIG_DB, CONFIG_DB_BACKUP)
    for config_file in get_asic_config_db_files(duthost):
        restore_config(duthost, config_file, config_file + BACKUP_SUFFIX)
    if file_exists_on_dut(duthost, GOLDEN_CONFIG_BACKUP):
        restore_config(duthost, GOLDEN_CONFIG, GOLDEN_CONFIG_BACKUP)
    else:
        duthost.file(path=GOLDEN_CONFIG, state='absent')

    # Restore config
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)


def test_dns_resolv_conf(duthost):
    """verify that /etc/resolv.conf contains the expected nameservers

    Args:
        duthost: AnsibleHost instance for DUT
    """
    # Check SONiC image type and get expected nameservers in /etc/resolv.conf
    expected_nameservers = set(RESOLV_CONF_NAMESERVERS[get_image_type(duthost=duthost)])

    logger.info("expected nameservers: [{}]".format(" ".join(expected_nameservers)))

    def host_nameservers_match():
        result = duthost.shell(
            "cat /etc/resolv.conf", module_ignore_errors=True
        )
        current_nameservers = {
            line.split()[1]
            for line in result.get("stdout_lines", [])
            if line.startswith("nameserver") and len(line.split()) >= 2
        }

        logger.info(
            "DNS poll: expected=%s current=%s rc=%s contents=%r",
            sorted(expected_nameservers),
            sorted(current_nameservers),
            result["rc"],
            result.get("stdout", ""),
        )
        return result["rc"] == 0 and current_nameservers == expected_nameservers

    pytest_assert(
        wait_until(30, 5, 0, host_nameservers_match),
        "Host /etc/resolv.conf did not match expected nameservers "
        "within 30 seconds; see DNS poll logs.",
    )
    containers = duthost.get_running_containers()
    for container in containers:
        resolv_conf = duthost.shell("docker exec %s cat /etc/resolv.conf" % container, module_ignore_errors=True)
        pytest_assert(resolv_conf["rc"] == 0, "Failed to read /etc/resolf.conf!")
        current_nameservers = []
        for resolver_line in resolv_conf["stdout_lines"]:
            if not resolver_line.startswith("nameserver"):
                continue
            current_nameservers.append(resolver_line.split()[1])

        current_nameservers = set(current_nameservers)

        logger.info("{} container, current nameservers: [{}]".format(container, " ".join(current_nameservers)))

        pytest_assert(not (current_nameservers ^ expected_nameservers),
                      "Mismatch between expected and current nameservers for {}! Expected: [{}]. Current: [{}].".format(
                      container, " ".join(expected_nameservers), " ".join(current_nameservers)))
