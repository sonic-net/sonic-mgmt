import logging
import pytest
import re

from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert
from tests.common.gu_utils import apply_patch, expect_op_failure, expect_op_success
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import format_json_patch_for_multiasic
from tests.common.gu_utils import create_checkpoint, delete_checkpoint, rollback_or_reload

pytestmark = [
    pytest.mark.topology('t1', 't2', 'lt2', 'lrh', 'urh'),
]

logger = logging.getLogger(__name__)

PREFIXES_V4_INIT = "10.20.0.0/16"
PREFIXES_V6_INIT = "fc01:20::/64"
PREFIXES_V4_DUMMY = "10.30.0.0/16"
PREFIXES_V6_DUMMY = "fc01:30::/64"

PREFIXES_V4_RE = r"ip prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_{}_V4 seq \d+ permit {}"
PREFIXES_V6_RE = r"ipv6 prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_{}_V6 seq \d+ permit {}"


@pytest.fixture(autouse=True)
def _ignore_allow_list_errlogs(duthosts, rand_one_dut_front_end_hostname, loganalyzer):
    """Ignore expected failures logs during test execution."""
    if loganalyzer:
        ignore_regex = [
            ".*ERR bgp[0-9]*#bgpcfgd: BGPAllowListMgr::Received BGP ALLOWED 'SET' "
            "message with no prefixes specified.*",
        ]
        duthost = duthosts[rand_one_dut_front_end_hostname]
        """Cisco 8111-O64 has different allow list config"""
        if duthost.facts['hwsku'] in {'Cisco-8111-O64', 'Cisco-88-LC0-36FH-M-O36', 'Cisco-88-LC0-36FH-O36'}:
            ignore_regex.append(
                ".*ERR bgp[0-9]*#bgpcfgd: BGPAllowListMgr::Default action community value is not found.*"
            )
        loganalyzer[rand_one_dut_front_end_hostname].ignore_regex.extend(ignore_regex)
    return


def get_bgp_prefix_runningconfig(duthost, cli_namespace_prefix):
    """ Get bgp prefix config
    """
    cmds = "show runningconfiguration bgp {}".format(cli_namespace_prefix)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))

    # Sample:
    # ip prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_empty_V4 seq 30 permit 10.20.0.0/16 le 32
    # ipv6 prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_empty_V6 seq 20 deny ::/0 ge 65
    bgp_prefix_pattern = r"(?:ip|ipv6) prefix-list.*(?:deny|permit).*"
    bgp_prefix_config = re.findall(bgp_prefix_pattern, output['stdout'])
    return bgp_prefix_config


@pytest.fixture(autouse=True)
def setup_env(duthosts, rand_one_dut_front_end_hostname, cli_namespace_prefix):
    """
    Setup/teardown fixture for bgp prefix config
    Args:
        duthosts: list of DUTs.
        rand_one_dut_front_end_hostname: The fixture returns a randomly selected DuT hostname.
    """
    duthost = duthosts[rand_one_dut_front_end_hostname]
    original_bgp_prefix_config = get_bgp_prefix_runningconfig(duthost, cli_namespace_prefix)
    create_checkpoint(duthost)

    yield

    try:
        logger.info("Rolled back to original checkpoint")
        rollback_or_reload(duthost)
        current_bgp_prefix_config = get_bgp_prefix_runningconfig(duthost, cli_namespace_prefix)
        pytest_assert(set(original_bgp_prefix_config) == set(current_bgp_prefix_config),
                      "bgp prefix config are not suppose to change after test")
    finally:
        delete_checkpoint(duthost)


def bgp_prefix_test_setup(duthost, cli_namespace_prefix):
    """ Clean up bgp prefix config before test
    """
    cmds = 'sonic-db-cli {} CONFIG_DB del "BGP_ALLOWED_PREFIXES|*"'.format(cli_namespace_prefix)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "bgp prefix test setup failed.")


def show_bgp_running_config(duthost, cli_namespace_prefix):
    return duthost.shell("show runningconfiguration bgp {}".format(cli_namespace_prefix))['stdout']


def bgp_prefix_tc1_add_config(duthost, community, community_table, cli_namespace_prefix, namespace=None):
    """ Test to add prefix config

    Sample output of runningconfiguration bgp after config
    Without community id:
    ip prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_empty_V4 seq 30 permit 10.20.0.0/16 le 32
    ipv6 prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_empty_V6 seq 40 permit fc02:20::/64 le 128

    With community id as '1010:1010':
    ip prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_1010:1010_V4 seq 30 permit 10.20.0.0/16 le 32
    ipv6 prefix-list PL_ALLOW_LIST_DEPLOYMENT_ID_0_COMMUNITY_1010:1010_V6 seq 40 permit fc02:20::/64 le 128
    """
    json_patch = [
        {
            "op": "add",
            "path": "/BGP_ALLOWED_PREFIXES",
            "value": {
                "DEPLOYMENT_ID|0{}".format(community_table): {
                    "prefixes_v4": [
                        PREFIXES_V4_INIT
                    ],
                    "prefixes_v6": [
                        PREFIXES_V6_INIT
                    ]
                }
            }
        }
    ]

    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        bgp_config = show_bgp_running_config(duthost, cli_namespace_prefix)
        pytest_assert(re.search(PREFIXES_V4_RE.format(community, PREFIXES_V4_INIT), bgp_config),
                      "Failed to add bgp prefix v4 config.")
        pytest_assert(re.search(PREFIXES_V6_RE.format(community, PREFIXES_V6_INIT), bgp_config),
                      "Failed to add bgp prefix v6 config.")

    finally:
        delete_tmpfile(duthost, tmpfile)


def bgp_prefix_tc1_xfail(duthost, community_table, namespace=None):
    """ Test input with invalid prefixes
    """
    # A remove op is resolved by index, not by value, so the index decides whether the op is
    # expected to fail. Each leaf-list holds exactly one element here, so index 1 is out of range
    # and is what actually exercises "remove an unexisting prefix". Index 0 would remove the last
    # element instead, which is a supported operation and is covered by
    # bgp_prefix_tc1_remove_last_prefix.
    xfail_input = [
        ("add", 0, "10.256.0.0/16", PREFIXES_V6_DUMMY),        # Invalid v4 prefix
        ("add", 0, PREFIXES_V4_DUMMY, "fc01:xyz::/64"),        # Invalid v6 prefix
        ("remove", 1, PREFIXES_V4_DUMMY, PREFIXES_V6_INIT),    # Unexisted v4 prefix
        ("remove", 1, PREFIXES_V4_INIT, PREFIXES_V6_DUMMY)     # Unexisted v6 prefix
    ]
    for op, index, prefixes_v4, prefixes_v6 in xfail_input:
        json_patch = [
            {
                "op": op,
                "path": "/BGP_ALLOWED_PREFIXES/DEPLOYMENT_ID|0{}/prefixes_v6/{}".format(community_table, index),
                "value": prefixes_v6
            },
            {
                "op": op,
                "path": "/BGP_ALLOWED_PREFIXES/DEPLOYMENT_ID|0{}/prefixes_v4/{}".format(community_table, index),
                "value": prefixes_v4
            }
        ]
        json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                     is_asic_specific=True, asic_namespaces=[namespace])

        tmpfile = generate_tmpfile(duthost)
        logger.info("tmpfile {}".format(tmpfile))

        try:
            output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
            expect_op_failure(output)

        finally:
            delete_tmpfile(duthost, tmpfile)


def check_bgp_prefix_config_replace(duthost, community, cli_namespace_prefix):
    """ Check bgp prefix config for replace op
    """
    try:
        bgp_config = show_bgp_running_config(duthost, cli_namespace_prefix)
        ipv4_old_removed = not re.search(PREFIXES_V4_RE.format(community, PREFIXES_V4_INIT), bgp_config)
        ipv4_new_added = re.search(PREFIXES_V4_RE.format(community, PREFIXES_V4_DUMMY), bgp_config)
        ipv6_old_removed = not re.search(PREFIXES_V6_RE.format(community, PREFIXES_V6_INIT), bgp_config)
        ipv6_new_added = re.search(PREFIXES_V6_RE.format(community, PREFIXES_V6_DUMMY), bgp_config)

        if ipv4_old_removed and ipv4_new_added and ipv6_old_removed and ipv6_new_added:
            logger.info("BGP prefix configuration updated successfully")
            return True
        else:
            logger.error(f"BGP prefix configuration not ready yet - IPv4: old_removed={ipv4_old_removed}, "
                         f"new_added={ipv4_new_added}, IPv6: old_removed={ipv6_old_removed}, "
                         f"new_added={ipv6_new_added}")
            return False
    except Exception as e:
        logger.error(f"Error checking bgp prefix configuration: {e}")
        return False


def bgp_prefix_tc1_replace(duthost, community, community_table, cli_namespace_prefix, namespace=None):
    """ Test to replace prefixes
    """
    json_patch = [
        {
            "op": "replace",
            "path": "/BGP_ALLOWED_PREFIXES/DEPLOYMENT_ID|0{}/prefixes_v6/0".format(community_table),
            "value": PREFIXES_V6_DUMMY
        },
        {
            "op": "replace",
            "path": "/BGP_ALLOWED_PREFIXES/DEPLOYMENT_ID|0{}/prefixes_v4/0".format(community_table),
            "value": PREFIXES_V4_DUMMY
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        pytest_assert(wait_until(60, 5, 0, check_bgp_prefix_config_replace, duthost, community, cli_namespace_prefix),
                      "BGP prefix configuration not updated successfully")

    finally:
        delete_tmpfile(duthost, tmpfile)


def get_bgp_prefix_config_db_entry(duthost, community_table, cli_namespace_prefix):
    """ Get the CONFIG_DB entry backing the bgp prefix config
    """
    cmds = 'sonic-db-cli {} CONFIG_DB hgetall "BGP_ALLOWED_PREFIXES|DEPLOYMENT_ID|0{}"'.format(
        cli_namespace_prefix, community_table)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))
    return output['stdout']


def check_bgp_prefix_v4_withdrawn_v6_intact(duthost, community, cli_namespace_prefix):
    """ Check the v4 prefix is withdrawn from FRR while the v6 prefix in the same entry survives

    Both halves are matched against a single snapshot of the running config. The v6 half matters
    because an invalid empty value left in prefixes_v4 makes bgpcfgd reject the whole
    BGP_ALLOWED_PREFIXES entry, taking a valid prefixes_v6 down with it. Checking only that v4 is
    gone would pass in exactly that case.
    """
    bgp_config = show_bgp_running_config(duthost, cli_namespace_prefix)
    return (not re.search(PREFIXES_V4_RE.format(community, PREFIXES_V4_DUMMY), bgp_config) and
            bool(re.search(PREFIXES_V6_RE.format(community, PREFIXES_V6_DUMMY), bgp_config)))


def check_bgp_prefix_v4_programmed(duthost, community, cli_namespace_prefix):
    """ Check the v4 prefix is programmed into FRR alongside the v6 prefix in the same entry
    """
    bgp_config = show_bgp_running_config(duthost, cli_namespace_prefix)
    return (bool(re.search(PREFIXES_V4_RE.format(community, PREFIXES_V4_DUMMY), bgp_config)) and
            bool(re.search(PREFIXES_V6_RE.format(community, PREFIXES_V6_DUMMY), bgp_config)))


def bgp_prefix_tc1_remove_last_prefix(duthost, community, community_table, cli_namespace_prefix, namespace=None):
    """ Test to remove the last element of a prefix leaf-list

    CONFIG_DB cannot represent an empty leaf-list, so emptying prefixes_v4 has to drop the field
    altogether. Leaving an empty value behind makes the entry read back as a list holding one empty
    string, which corrupts the entry and blocks any later update of the same field.
    See sonic-net/sonic-buildimage#27818.
    """
    json_patch = [
        {
            "op": "remove",
            "path": "/BGP_ALLOWED_PREFIXES/DEPLOYMENT_ID|0{}/prefixes_v4/0".format(community_table)
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        config_db_entry = get_bgp_prefix_config_db_entry(duthost, community_table, cli_namespace_prefix)
        pytest_assert("prefixes_v4" not in config_db_entry,
                      "Emptied prefixes_v4 was not removed from CONFIG_DB: {}".format(config_db_entry))
        pytest_assert(PREFIXES_V6_DUMMY in config_db_entry,
                      "prefixes_v6 was not left untouched in CONFIG_DB: {}".format(config_db_entry))

        pytest_assert(wait_until(60, 5, 0, check_bgp_prefix_v4_withdrawn_v6_intact, duthost, community,
                                 cli_namespace_prefix),
                      "BGP prefix v4 not withdrawn, or v6 in the same entry was dropped with it")

    finally:
        delete_tmpfile(duthost, tmpfile)


def bgp_prefix_tc1_readd_prefix(duthost, community, community_table, cli_namespace_prefix, namespace=None):
    """ Test to add a prefix leaf-list back after it was emptied

    This is the follow up operation reported in sonic-net/sonic-buildimage#27818: once the leaf-list
    had been emptied, adding a prefix back was rejected because the leftover empty value failed
    validation.
    """
    json_patch = [
        {
            "op": "add",
            "path": "/BGP_ALLOWED_PREFIXES/DEPLOYMENT_ID|0{}/prefixes_v4".format(community_table),
            "value": [PREFIXES_V4_DUMMY]
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        config_db_entry = get_bgp_prefix_config_db_entry(duthost, community_table, cli_namespace_prefix)
        pytest_assert(PREFIXES_V4_DUMMY in config_db_entry,
                      "prefixes_v4 was not added back to CONFIG_DB: {}".format(config_db_entry))

        pytest_assert(wait_until(60, 5, 0, check_bgp_prefix_v4_programmed, duthost, community, cli_namespace_prefix),
                      "BGP prefix v4 config not added back successfully")

    finally:
        delete_tmpfile(duthost, tmpfile)


def check_bgp_prefix_config_remove(duthost, community, cli_namespace_prefix):
    """ Check bgp prefix config for remove op
    """
    try:
        bgp_config = show_bgp_running_config(duthost, cli_namespace_prefix)
        ipv4_removed = not re.search(PREFIXES_V4_RE.format(community, PREFIXES_V4_DUMMY), bgp_config)
        ipv6_removed = not re.search(PREFIXES_V6_RE.format(community, PREFIXES_V6_DUMMY), bgp_config)

        if ipv4_removed and ipv6_removed:
            logger.info("BGP prefix configuration updated successfully")
            return True
        else:
            logger.error(f"BGP prefix configuration not ready yet - IPv4: ipv4_removed={ipv4_removed}, "
                         f"IPv6: ipv6_removed={ipv6_removed}, ")
            return False
    except Exception as e:
        logger.error(f"Error checking bgp prefix configuration: {e}")
        return False


def bgp_prefix_tc1_remove(duthost, community, cli_namespace_prefix, namespace=None):
    """ Test to remove prefix config
    """
    json_patch = [
        {
            "op": "remove",
            "path": "/BGP_ALLOWED_PREFIXES"
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        pytest_assert(wait_until(60, 5, 0, check_bgp_prefix_config_remove, duthost, community, cli_namespace_prefix),
                      "BGP prefix configuration not updated successfully")

    finally:
        delete_tmpfile(duthost, tmpfile)


@pytest.mark.parametrize("community", ["empty", "1010:1010"])
def test_bgp_prefix_tc1_suite(rand_selected_front_end_dut, enum_rand_one_frontend_asic_index, community,
                              cli_namespace_prefix):
    """ Test suite for bgp prefix for v4 and v6 w/ and w/o community ID

    Sample CONFIG_DB entry:
    BGP_ALLOWED_PREFIXES|DEPLOYMENT_ID|0
    BGP_ALLOWED_PREFIXES|DEPLOYMENT_ID|0|1010:1010
    """
    asic_namespace = rand_selected_front_end_dut.get_namespace_from_asic_id(enum_rand_one_frontend_asic_index)
    community_table = "" if community == "empty" else "|" + community

    bgp_prefix_test_setup(rand_selected_front_end_dut, cli_namespace_prefix)
    bgp_prefix_tc1_add_config(rand_selected_front_end_dut, community, community_table, cli_namespace_prefix,
                              namespace=asic_namespace)
    bgp_prefix_tc1_xfail(rand_selected_front_end_dut, community_table, namespace=asic_namespace)
    bgp_prefix_tc1_replace(rand_selected_front_end_dut, community, community_table, cli_namespace_prefix,
                           namespace=asic_namespace)
    bgp_prefix_tc1_remove_last_prefix(rand_selected_front_end_dut, community, community_table, cli_namespace_prefix,
                                      namespace=asic_namespace)
    bgp_prefix_tc1_readd_prefix(rand_selected_front_end_dut, community, community_table, cli_namespace_prefix,
                                namespace=asic_namespace)
    bgp_prefix_tc1_remove(rand_selected_front_end_dut, community, cli_namespace_prefix, namespace=asic_namespace)
