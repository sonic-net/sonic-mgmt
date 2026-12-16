import logging
import pytest
import time
import difflib

from tests.common.helpers.assertions import pytest_assert
from tests.common.gu_utils import apply_patch, expect_op_success, expect_res_success, expect_op_failure
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import format_json_patch_for_multiasic
from tests.common.gu_utils import create_checkpoint, delete_checkpoint, rollback_or_reload
from tests.common.utilities import file_exists_on_dut, wait_until
from tests.common.config_reload import (
    DEFAULT_GOLDEN_CONFIG_PATH,
    config_reload,
    config_reload_minigraph_with_rendered_golden_config_override,
)

# Test on t0 topo to verify functionality and to choose predefined variable
# admin@vlab-01:~$ show acl table
# Name        Type       Binding          Description    Stage
# ----------  ---------  ---------------  -------------  -------
# ...
# NTP_ACL     CTRLPLANE  NTP              NTP_ACL        ingress
# SNMP_ACL    CTRLPLANE  SNMP             SNMP_ACL       ingress
# SSH_ONLY    CTRLPLANE  SSH              SSH_ONLY       ingress

pytestmark = [
    pytest.mark.topology('t0', 'm0', 'mx', 'm1', 'uma', 'lma', 't1', 't2', 'lrh', 'urh', 'lt2', 'ft2', 'bmc'),
    # disable_port_toggle sets mux mode to manual at module scope, so skip per-test mux setup toggles.
    pytest.mark.dualtor_skip_setup_mux_ports,
]

logger = logging.getLogger(__name__)

_CACL_STATE_DELIMITER = "__SONIC_MGMT_CACL_STATE_SPLIT__"


def get_cacl_tables(duthost, ip_netns_namespace_prefix):
    """Get acl control plane tables
    """
    cmds = "{} show acl table | grep -w CTRLPLANE | awk '{{print $1}}'".format(ip_netns_namespace_prefix)

    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))
    cacl_tables = output['stdout'].splitlines()
    return cacl_tables


def get_iptable_rules(duthost, ip_netns_namespace_prefix):
    cmds = "{} iptables -S".format(ip_netns_namespace_prefix)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))
    rules_chain = output['stdout'].splitlines()
    return rules_chain


def get_cacl_state(duthost, ip_netns_namespace_prefix):
    """Fetch iptables rules and CTRLPLANE ACL table names in one remote call."""
    cmds = (
        "{prefix} iptables -S && printf '%s\\n' '{delim}' && "
        "acl_out=$({prefix} show acl table) && "
        "printf '%s\\n' \"$acl_out\" | grep -w CTRLPLANE | awk '{{print $1}}'"
    ).format(prefix=ip_netns_namespace_prefix, delim=_CACL_STATE_DELIMITER)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))
    stdout_lines = output['stdout'].splitlines()
    pytest_assert(
        _CACL_STATE_DELIMITER in stdout_lines,
        "Missing CACL state delimiter in combined snapshot output",
    )
    split_idx = stdout_lines.index(_CACL_STATE_DELIMITER)
    iptable_rules = stdout_lines[:split_idx]
    cacl_tables = [line for line in stdout_lines[split_idx + 1:] if line]
    return iptable_rules, cacl_tables


class _CaclBaselineCache(object):
    """Module-scoped cache for verified clean CACL baseline snapshots and checkpoint.

    Reuses the GCU checkpoint and baseline (iptables, CACL tables) snapshot
    across consecutive tests only when:
    - the target (duthost, namespace prefix, BMC FEATURE.redfish state) is unchanged, AND
    - the previous test's rollback and post-rollback verification succeeded cleanly.

    Any key change, rollback/reload failure, or verification failure invalidates
    the cache so the next test captures a fresh snapshot and checkpoint.
    Module teardown always deletes any active checkpoint.
    """

    def __init__(self):
        self.duthost = None
        self.key = None
        self.iptable_rules = None
        self.cacl_tables = None
        self.checkpoint_active = False
        self.verified_clean = False

    def _clear_state(self):
        self.duthost = None
        self.key = None
        self.iptable_rules = None
        self.cacl_tables = None
        self.checkpoint_active = False
        self.verified_clean = False

    def invalidate(self, delete_remote=True, ignore_delete_errors=False):
        duthost = self.duthost
        active = self.checkpoint_active
        self._clear_state()
        if delete_remote and active and duthost is not None:
            try:
                delete_checkpoint(duthost)
            except (Exception, pytest.fail.Exception) as exc:
                if not ignore_delete_errors:
                    raise
                logger.warning("Ignoring checkpoint cleanup error during error path: %s", exc)

    def ensure_baseline(self, duthost, ip_netns_namespace_prefix, baseline_key):
        if (
            self.verified_clean
            and self.checkpoint_active
            and self.duthost is duthost
            and self.key == baseline_key
        ):
            # Mark unverified until this test's teardown completes rollback + verification.
            self.verified_clean = False
            logger.info("Reusing verified CACL baseline checkpoint and snapshot for key=%s", baseline_key)
            return list(self.iptable_rules), list(self.cacl_tables)

        if self.checkpoint_active:
            self.invalidate(delete_remote=True)
        else:
            self._clear_state()

        iptable_rules, cacl_tables = get_cacl_state(duthost, ip_netns_namespace_prefix)
        create_checkpoint(duthost)
        self.duthost = duthost
        self.key = baseline_key
        self.iptable_rules = tuple(iptable_rules)
        self.cacl_tables = tuple(cacl_tables)
        self.checkpoint_active = True
        self.verified_clean = False
        return iptable_rules, cacl_tables

    def mark_verified_clean(self):
        if self.checkpoint_active:
            self.verified_clean = True


@pytest.fixture(scope="module")
def _cacl_baseline_cache(restore_test_env):
    cache = _CaclBaselineCache()
    try:
        yield cache
    finally:
        cache.invalidate(delete_remote=True)


@pytest.fixture(scope="module", autouse=True)
def restore_test_env(duthosts, rand_one_dut_front_end_hostname):
    duthost = duthosts[rand_one_dut_front_end_hostname]
    golden_config_exists = file_exists_on_dut(duthost, DEFAULT_GOLDEN_CONFIG_PATH)
    try:
        if golden_config_exists:
            config_reload(
                duthost,
                config_source="minigraph",
                safe_reload=True,
                check_intf_up_ports=True,
                wait_for_bgp=True,
                override_config=True,
            )
        else:
            config_reload_minigraph_with_rendered_golden_config_override(
                duthost,
                safe_reload=True,
                check_intf_up_ports=True,
                wait_for_bgp=True,
            )
        yield
    finally:
        if not golden_config_exists and file_exists_on_dut(duthost, DEFAULT_GOLDEN_CONFIG_PATH):
            duthost.command(
                "mv {} {}_backup".format(DEFAULT_GOLDEN_CONFIG_PATH, DEFAULT_GOLDEN_CONFIG_PATH)
            )


@pytest.fixture(scope="module", autouse=True)
def disable_port_toggle(duthosts, tbinfo, restore_test_env):
    # set mux mode to manual on both TORs to avoid port state change during test
    if "dualtor" in tbinfo['topo']['name']:
        for dut in duthosts:
            dut.shell("sudo config mux mode manual all")
    yield
    if "dualtor" in tbinfo['topo']['name']:
        for dut in duthosts:
            dut.shell("sudo config mux mode auto all")


@pytest.fixture(autouse=True)
def setup_env(request, duthosts, rand_one_dut_front_end_hostname,
              enum_rand_one_frontend_asic_index, ip_netns_namespace_prefix,
              _cacl_baseline_cache):
    """
    Setup/teardown fixture for acl config
    Args:
        duthosts: list of DUTs.
        rand_one_dut_front_end_hostname: The fixture returns a randomly selected DuT.
        enum_rand_one_frontend_asic_index: The fixture returns a randomly selected asic index.
    """
    duthost = duthosts[rand_one_dut_front_end_hostname]

    # Skip before checkpoint setup. Otherwise this fixture runs before the
    # BMC-only test body can skip non-BMC DUTs.
    if request.node.originalname == "test_cacl_redfish_feature_gating" and not duthost.is_bmc():
        pytest.skip("REDFISH CACL gating test requires a BMC DUT")

    redfish_state = _get_redfish_feature_state(duthost) if duthost.is_bmc() else None
    baseline_key = (duthost.hostname, ip_netns_namespace_prefix, redfish_state)
    original_iptable_rules, original_cacl_tables = _cacl_baseline_cache.ensure_baseline(
        duthost, ip_netns_namespace_prefix, baseline_key
    )

    yield

    try:
        logger.info("Rolled back to original checkpoint")
        rollback_or_reload(duthost)

        pytest_assert(
            wait_until(
                5, 1, 0,
                check_original_and_current_cacl_state,
                duthost, original_iptable_rules, original_cacl_tables, ip_netns_namespace_prefix,
            ),
            "The current iptable rules or cacl tables don't match the original ones",
        )
    except BaseException:
        _cacl_baseline_cache.invalidate(delete_remote=True, ignore_delete_errors=True)
        raise
    else:
        _cacl_baseline_cache.mark_verified_clean()


def check_original_and_current_cacl_state(duthost, original_iptable_rules, original_cacl_tables,
                                          ip_netns_namespace_prefix):
    current_iptable_rules, current_cacl_tables = get_cacl_state(duthost, ip_netns_namespace_prefix)
    logger.info("original iptable rules: {}, current iptable rules: {}".format(
        original_iptable_rules, current_iptable_rules)
    )
    iptable_rules_diff = [
        li for li in difflib.ndiff(original_iptable_rules, current_iptable_rules) if li[0] != ' '
    ]
    logger.info("iptable_rules_diff {}".format(iptable_rules_diff))

    logger.info("original cacl tables: {}, current cacl tables: {}".format(
        original_cacl_tables, current_cacl_tables)
    )
    cacl_tables_diff = [
        li for li in difflib.ndiff(original_cacl_tables, current_cacl_tables) if li[0] != ' '
    ]
    logger.info("cacl_tables_diff {}".format(cacl_tables_diff))

    iptables_match = set(original_iptable_rules) == set(current_iptable_rules)
    tables_match = set(original_cacl_tables) == set(current_cacl_tables)

    if not iptables_match:
        logger.error(f"iptable rules are not suppose to change after test. diff: {iptable_rules_diff}")
    if not tables_match:
        logger.error(f"cacl tables are not suppose to change after test. diff: {cacl_tables_diff}")

    return iptables_match and tables_match


def check_original_and_current_iptable_rule(duthost, original_iptable_rules, ip_netns_namespace_prefix):
    current_iptable_rules = get_iptable_rules(duthost, ip_netns_namespace_prefix)
    logger.info("original iptable rules: {}, current iptable rules: {}".format(
        original_iptable_rules, current_iptable_rules)
    )
    iptable_rules_diff = [
        li for li in difflib.ndiff(original_iptable_rules, current_iptable_rules) if li[0] != ' '
    ]
    logger.info("iptable_rules_diff {}".format(iptable_rules_diff))

    if set(original_iptable_rules) == set(current_iptable_rules):
        return True
    else:
        logger.error(f"iptable rules are not suppose to change after test. diff: {iptable_rules_diff}")
        return False


def expect_acl_table_match(duthost, table_name, expected_content_list, ip_netns_namespace_prefix):
    """Check if acl table show as expected
    """
    cmds = "{} show acl table {}".format(ip_netns_namespace_prefix, table_name)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))

    # Ignore first two lines display. lines less than 3 means no output
    # Use empty list if no output
    lines = output['stdout'].splitlines()
    actual_list = [] if len(lines) < 3 else lines[2].split()
    # Ignore the status column
    expected_len = len(expected_content_list)
    if len(actual_list) >= expected_len:
        actual_list = actual_list[0:expected_len]

    pytest_assert(set(expected_content_list) == set(actual_list), "ACL table doesn't match")


def expect_res_success_acl_rule(duthost, expected_content_list, unexpected_content_list,
                                ip_netns_namespace_prefix):
    """Check if acl rule added as expected
    """
    time.sleep(1)   # Sleep 1 sec to ensure caclmgrd does update in case of its UPDATE_DELAY_SECS 0.5s
    cmds = "{} iptables -S".format(ip_netns_namespace_prefix)
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))

    expect_res_success(duthost, output, expected_content_list, unexpected_content_list)


def cacl_tc1_add_new_table(duthost, protocol, ip_netns_namespace_prefix, namespace=None):
    """ Add acl table for test

    Sample output
    admin@vlab-01:~$ show acl table
    Name                    Type       Binding          Description                   Stage    Status
    ----------------------  ---------  ---------------  ----------------------------  -------  --------
    SNMP_TEST_1             CTRLPLANE  SNMP             SNMP_Test_Table_1             ingress  Active
    """
    table = "{}_TEST_1".format(protocol)
    json_patch = [
        {
            "op": "add",
            "path": "/ACL_TABLE/{}".format(table),
            "value": {
                "policy_desc": "{}_Test_Table_1".format(protocol),
                "services": [
                    protocol
                ],
                "stage": "ingress",
                "type": "CTRLPLANE"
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

        expected_content_list = [table, "CTRLPLANE", protocol, "{}_Test_Table_1".format(protocol), "ingress"]
        expect_acl_table_match(duthost, table, expected_content_list, ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc1_add_duplicate_table(duthost, protocol, namespace=None):
    """ Add duplicate acl table
    """
    if protocol == 'SSH':
        table_name = "SSH_ONLY"
    else:
        table_name = "{}_ACL".format(protocol)
    json_patch = [
        {
            "op": "add",
            "path": "/ACL_TABLE/{}".format(table_name),
            "value": {
                "policy_desc": table_name,
                "services": [
                    protocol
                ],
                "stage": "ingress",
                "type": "CTRLPLANE"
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
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc1_replace_table_variable(duthost, protocol, ip_netns_namespace_prefix, namespace=None):
    """ Replace acl table with SSH service

    Expected output
    admin@vlab-01:~$ show acl table
    Name        Type       Binding          Description    Stage
    ----------  ---------  ---------------  -------------  -------
    SNMP_ACL    CTRLPLANE  SNMP             SNMP_TO_SSH    egress
    """
    if protocol == 'SSH':
        table_name = "SSH_ONLY"
        json_patch = [
            {
                "op": "replace",
                "path": "/ACL_TABLE/{}/stage".format(table_name),
                "value": "egress"
            },
            {
                "op": "replace",
                "path": "/ACL_TABLE/{}/services/0".format(table_name),
                "value": "NTP"
            },
            {
                "op": "replace",
                "path": "/ACL_TABLE/{}/policy_desc".format(table_name),
                "value": "{}_TO_NTP".format(protocol)
            }
        ]
    else:
        table_name = "{}_ACL".format(protocol)
        json_patch = [
            {
                "op": "replace",
                "path": "/ACL_TABLE/{}/stage".format(table_name),
                "value": "egress"
            },
            {
                "op": "replace",
                "path": "/ACL_TABLE/{}/services/0".format(table_name),
                "value": "SSH"
            },
            {
                "op": "replace",
                "path": "/ACL_TABLE/{}/policy_desc".format(table_name),
                "value": "{}_TO_SSH".format(protocol)
            }
        ]

    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])
    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)
        if protocol == 'SSH':
            expected_content_list = [table_name, "CTRLPLANE", "NTP",
                                     "{}_TO_NTP".format(protocol), "egress"]
        else:
            expected_content_list = [table_name, "CTRLPLANE", "SSH",
                                     "{}_TO_SSH".format(protocol), "egress"]
        expect_acl_table_match(duthost, table_name, expected_content_list, ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc1_add_invalid_table(duthost, protocol, namespace=None):
    """ Add invalid acl table

    {"service": "SSH", "stage": "ogress", "type": "CTRLPLANE"}, # wrong stage
    {"service": "SSH", "stage": "ingress", "type": "TRLPLANE"}  # wrong type
    """
    invalid_table = [
        {"service": protocol, "stage": "ogress", "type": "CTRLPLANE"},
        {"service": protocol, "stage": "ingress", "type": "TRLPLANE"}
    ]
    for ele in invalid_table:
        json_patch = [
            {
                "op": "add",
                "path": "/ACL_TABLE/TEST_2",
                "value": {
                    "policy_desc": "Test_Table_2",
                    "services": [
                     "{}".format(ele["service"])
                    ],
                    "stage": "{}".format(ele["stage"]),
                    "type": "{}".format(ele["type"])
                }
            }
        ]

        tmpfile = generate_tmpfile(duthost)
        logger.info("tmpfile {}".format(tmpfile))
        json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                     is_asic_specific=True, asic_namespaces=[namespace])

        try:
            output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
            expect_op_failure(output)
        finally:
            delete_tmpfile(duthost, tmpfile)


def cacl_tc1_remove_unexisted_table(duthost, namespace=None):
    """ Remove unexisted acl table
    """
    json_patch = [
        {
            "op": "remove",
            "path": "/ACL_RULE/SSH_ONLY_UNEXISTED"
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


def cacl_tc1_remove_table(duthost, protocol, ip_netns_namespace_prefix, namespace=None):
    """ Remove acl table test
    """
    if protocol == 'SSH':
        table_name = "SSH_ONLY"
    else:
        table_name = "{}_ACL".format(protocol)
    json_patch = [
        {
            "op": "remove",
            "path": "/ACL_TABLE/{}".format(table_name)
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        expect_acl_table_match(duthost, table_name, [], ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc2_add_init_rule(duthost, protocol, ip_netns_namespace_prefix, namespace=None):
    """ Add acl rule for test

    Check 'ip tables' to make sure rule is actually being applied
    show command as below:
    admin@vlab-01:~/test$ show acl rule
    Table       Rule       Priority    Action    Match
    -------     ---------  ----------  --------  ------------------
    SSH_ONLY    TEST_DROP  9998        DROP      IP_PROTOCOL: 6
                                                 IP_TYPE: IP
                                                 L4_DST_PORT: 22
                                                 SRC_IP: 9.9.9.9/32

    """
    params_dict = {}

    if protocol == 'SSH':
        params_dict["table"] = "SSH_ONLY"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "22"
    elif protocol == 'SNMP':
        params_dict["table"] = "SNMP_ACL"
        params_dict["IP_PROTOCOL"] = "17"
        params_dict["L4_DST_PORT"] = "161"
    elif protocol == 'NTP':
        params_dict["table"] = "NTP_ACL"
        params_dict["IP_PROTOCOL"] = "17"
        params_dict["L4_DST_PORT"] = "123"
    elif protocol == 'EXTERNAL_CLIENT':
        params_dict["table"] = "EXTERNAL_CLIENT_ACL"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "8081"
    elif protocol == 'REDFISH':
        params_dict["table"] = "REDFISH_ACL"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "443"

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_RULE",
            "value": {
                "{}|TEST_DROP".format(params_dict["table"]): {
                    "IP_PROTOCOL": "{}".format(params_dict["IP_PROTOCOL"]),
                    "L4_DST_PORT": "{}".format(params_dict["L4_DST_PORT"]),
                    "IP_TYPE": "IP",
                    "PACKET_ACTION": "DROP",
                    "PRIORITY": "9998",
                    "SRC_IP": "9.9.9.9/32"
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
        if protocol == 'SSH':
            expected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 22 -j DROP"]
        if protocol == 'NTP':
            expected_content_list = ["-A INPUT -s 9.9.9.9/32 -p udp -m udp --dport 123 -j DROP"]
        elif protocol == 'SNMP':
            expected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 161 -j DROP",
                                     "-A INPUT -s 9.9.9.9/32 -p udp -m udp --dport 161 -j DROP"]
        elif protocol == 'EXTERNAL_CLIENT':
            expected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 8081 -j DROP"]
        elif protocol == 'REDFISH':
            expected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 443 -j DROP"]
        expect_res_success_acl_rule(duthost, expected_content_list, [], ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc2_add_duplicate_rule(duthost, protocol, namespace=None):
    """ Add duplicate acl rule for test
    """
    params_dict = {}

    if protocol == 'SSH':
        params_dict["table"] = "SSH_ONLY"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "22"
    elif protocol == 'SNMP':
        params_dict["table"] = "SNMP_ACL"
        params_dict["IP_PROTOCOL"] = "17"
        params_dict["L4_DST_PORT"] = "161"
    elif protocol == 'NTP':
        params_dict["table"] = "NTP_ACL"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "123"
    elif protocol == 'EXTERNAL_CLIENT':
        params_dict["table"] = "EXTERNAL_CLIENT_ACL"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "8081"
    elif protocol == 'REDFISH':
        params_dict["table"] = "REDFISH_ACL"
        params_dict["IP_PROTOCOL"] = "6"
        params_dict["L4_DST_PORT"] = "443"

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_RULE",
            "value": {
                "{}|TEST_DROP".format(params_dict["table"]): {
                    "IP_PROTOCOL": "{}".format(params_dict["IP_PROTOCOL"]),
                    "L4_DST_PORT": "{}".format(params_dict["L4_DST_PORT"]),
                    "IP_TYPE": "IP",
                    "PACKET_ACTION": "DROP",
                    "PRIORITY": "9998",
                    "SRC_IP": "9.9.9.9/32"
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
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc2_replace_rule(duthost, protocol, ip_netns_namespace_prefix, namespace=None):
    """ Replace a value from acl rule test

    Check 'ip tables' to make sure rule is actually being applied
    show command:
    admin@vlab-01:~/test$ show acl rule
    Table       Rule       Priority    Action    Match
    -------     ---------  ----------  --------  ------------------
    SSH_ONLY    TEST_DROP  9998        DROP      IP_PROTOCOL: 6
                                                 IP_TYPE: IP
                                                 L4_DST_PORT: 22
                                                 SRC_IP: 8.8.8.8/32
    """
    if protocol == 'SSH':
        table = 'SSH_ONLY'
    elif protocol == 'SNMP':
        table = 'SNMP_ACL'
    elif protocol == 'NTP':
        table = 'NTP_ACL'
    elif protocol == 'EXTERNAL_CLIENT':
        table = 'EXTERNAL_CLIENT_ACL'
    elif protocol == 'REDFISH':
        table = 'REDFISH_ACL'

    json_patch = [
        {
            "op": "replace",
            "path": "/ACL_RULE/{}|TEST_DROP/SRC_IP".format(table),
            "value": "8.8.8.8/32"
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])
    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)
        if protocol == 'SSH':
            expected_content_list = ["-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 22 -j DROP"]
            unexpected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 22 -j DROP"]
        if protocol == 'NTP':
            expected_content_list = ["-A INPUT -s 8.8.8.8/32 -p udp -m udp --dport 123 -j DROP"]
            unexpected_content_list = ["-A INPUT -s 9.9.9.9/32 -p udp -m udp --dport 123 -j DROP"]
        elif protocol == 'SNMP':
            expected_content_list = ["-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 161 -j DROP",
                                     "-A INPUT -s 8.8.8.8/32 -p udp -m udp --dport 161 -j DROP"]
            unexpected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 161 -j DROP",
                                       "-A INPUT -s 9.9.9.9/32 -p udp -m udp --dport 161 -j DROP"]
        elif protocol == 'EXTERNAL_CLIENT':
            expected_content_list = ["-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 8081 -j DROP"]
            unexpected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 8081 -j DROP"]
        elif protocol == 'REDFISH':
            expected_content_list = ["-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 443 -j DROP"]
            unexpected_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 443 -j DROP"]
        expect_res_success_acl_rule(duthost, expected_content_list, unexpected_content_list,
                                    ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc2_add_rule_to_unexisted_table(duthost, namespace=None):
    """ Add acl rule to unexisted table
    """

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_RULE/TEST_2|TEST_DROP",
            "value": {
                "L4_DST_PORT": "22",
                "IP_PROTOCOL": "6",
                "IP_TYPE": "IP",
                "PACKET_ACTION": "DROP",
                "PRIORITY": "9998",
                "SRC_IP": "9.9.9.9/32"
            }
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


def cacl_tc2_remove_table_before_rule(duthost, protocol, namespace=None):
    """ Remove acl table before removing acl rule
    """
    if protocol == 'SSH':
        table = 'SSH_ONLY'
    elif protocol == 'SNMP':
        table = 'SNMP_ACL'
    elif protocol == 'NTP':
        table = 'NTP_ACL'
    elif protocol == 'EXTERNAL_CLIENT':
        table = 'EXTERNAL_CLIENT_ACL'
    elif protocol == 'REDFISH':
        table = 'REDFISH_ACL'

    json_patch = [
        {
            "op": "remove",
            "path": "/ACL_TABLE/{}".format(table)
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


def cacl_tc2_remove_unexist_rule(duthost, protocol, namespace=None):
    """ Remove unexisted acl rule
    """
    if protocol == 'SSH':
        table = 'SSH_ONLY'
    elif protocol == 'SNMP':
        table = 'SNMP_ACL'
    elif protocol == 'NTP':
        table = 'NTP_ACL'
    elif protocol == 'EXTERNAL_CLIENT':
        table = 'EXTERNAL_CLIENT_ACL'
    elif protocol == 'REDFISH':
        table = 'REDFISH_ACL'

    json_patch = [
        {
            "op": "remove",
            "path": "/ACL_RULE/{}|TEST_DROP2".format(table)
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


def cacl_tc2_remove_rule(duthost, ip_netns_namespace_prefix, namespace=None):
    """ Remove acl rule test
    """

    json_patch = [
        {
            "op": "remove",
            "path": "/ACL_RULE".format()
        }
    ]
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch,
                                                 is_asic_specific=True, asic_namespaces=[namespace])

    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile {}".format(tmpfile))

    try:
        output = apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
        expect_op_success(duthost, output)

        unexpected_content_list = ["-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 22 -j DROP",
                                   "-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 161 -j DROP",
                                   "-A INPUT -s 8.8.8.8/32 -p udp -m udp --dport 161 -j DROP",
                                   "-A INPUT -s 8.8.8.8/32 -p tcp -m udp --dport 123 -j DROP",
                                   "-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 8081 -j DROP",
                                   "-A INPUT -s 8.8.8.8/32 -p tcp -m tcp --dport 443 -j DROP"]
        expect_res_success_acl_rule(duthost, [], unexpected_content_list, ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_external_client_add_new_table(duthost, ip_netns_namespace_prefix, namespace=None):
    """ Add acl table for test
    Sample output
    admin@vlab-01:~$ show acl table
    Name                    Type       Binding          Description                   Stage    Status
    ----------------------  ---------  ---------------  ----------------------------  -------  --------
    EXTERNAL_CLIENT_ACL     CTRLPLANE  EXTERNAL_CLIENT  EXTERNAL_CLIENT_ACL           ingress  Active
    """

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_TABLE/EXTERNAL_CLIENT_ACL",
            "value": {
                "policy_desc": "EXTERNAL_CLIENT_ACL",
                "services": [
                    "EXTERNAL_CLIENT"
                ],
                "stage": "ingress",
                "type": "CTRLPLANE"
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

        expected_content_list = ["EXTERNAL_CLIENT_ACL", "CTRLPLANE", "EXTERNAL_CLIENT",
                                 "EXTERNAL_CLIENT_ACL", "ingress"]
        expect_acl_table_match(duthost, "EXTERNAL_CLIENT_ACL", expected_content_list,
                               ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_redfish_add_new_table(duthost, ip_netns_namespace_prefix, namespace=None):
    """ Add REDFISH_ACL acl table for test.

    REDFISH_ACL is not present in CONFIG_DB by default, so the rule-suite
    must create it before exercising rule operations.

    Sample output
    admin@vlab-01:~$ show acl table
    Name         Type       Binding   Description    Stage    Status
    -----------  ---------  --------  -------------  -------  --------
    REDFISH_ACL  CTRLPLANE  REDFISH   REDFISH_ACL    ingress  Active
    """

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_TABLE/REDFISH_ACL",
            "value": {
                "policy_desc": "REDFISH_ACL",
                "services": [
                    "REDFISH"
                ],
                "stage": "ingress",
                "type": "CTRLPLANE"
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

        expected_content_list = ["REDFISH_ACL", "CTRLPLANE", "REDFISH",
                                 "REDFISH_ACL", "ingress"]
        expect_acl_table_match(duthost, "REDFISH_ACL", expected_content_list,
                               ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def cacl_tc3_acl_table_and_acl_rule(duthost, ip_netns_namespace_prefix, namespace=None):
    """ Add acl table and acl rule in single patch for test
    """

    json_patch = [
        {
            "op": "add",
            "path": "/ACL_TABLE/EXTERNAL_CLIENT_ACL",
            "value": {
                "type": "CTRLPLANE",
                "stage": "ingress",
                "policy_desc": "EXTERNAL_CLIENT_ACL",
                "services": [
                    "EXTERNAL_CLIENT"
                ]
            }
        },
        {
            "op": "add",
            "path": "/ACL_RULE",
            "value": {
                "EXTERNAL_CLIENT_ACL|RULE_1": {
                    "PRIORITY": "9999",
                    "SRC_IP": "9.9.9.9/32",
                    "IP_PROTOCOL": "6",
                    "PACKET_ACTION": "DROP",
                    "L4_DST_PORT": "8081"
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

        expected_table_content_list = ["EXTERNAL_CLIENT_ACL", "CTRLPLANE", "EXTERNAL_CLIENT",
                                       "EXTERNAL_CLIENT_ACL", "ingress"]
        expect_acl_table_match(duthost, "EXTERNAL_CLIENT_ACL", expected_table_content_list,
                               ip_netns_namespace_prefix)
        expected_rule_content_list = ["-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 8081 -j DROP"]
        expect_res_success_acl_rule(duthost, expected_rule_content_list, [], ip_netns_namespace_prefix)
    finally:
        delete_tmpfile(duthost, tmpfile)


def _get_redfish_feature_state(duthost):
    return duthost.shell('sonic-db-cli CONFIG_DB hget "FEATURE|redfish" state',
                         module_ignore_errors=True)['stdout'].strip()


@pytest.fixture(scope="module", params=["SSH", "NTP", "SNMP", "EXTERNAL_CLIENT", "REDFISH"])
def cacl_protocol(request):       # noqa: F811
    """
    Return the protocol to be tested.

    REDFISH ACL only applies on BMC DUTs, so the REDFISH parameterization is
    skipped on non-BMC DUTs. In addition, caclmgrd only programs the REDFISH
    (tcp/443) iptables rules when FEATURE.redfish state is "enabled" - air-cooled
    BMCs default to "disabled". Enable the feature for the duration of the REDFISH
    tests so caclmgrd emits the rules, and restore the original state on teardown.
    """
    protocol = request.param
    if protocol != "REDFISH":
        yield protocol
        return

    duthost = request.getfixturevalue('rand_selected_front_end_dut')
    if not duthost.is_bmc():
        pytest.skip("REDFISH ACL test skipped: not a BMC DUT")

    original_state = _get_redfish_feature_state(duthost)
    pytest_assert(
        original_state in ("enabled", "disabled"),
        "Could not read a valid FEATURE.redfish state (got {!r}); DUT may be in a bad state".format(original_state))
    if original_state == "enabled":
        # Already enabled; nothing to change, so nothing to restore.
        yield protocol
        return

    try:
        duthost.shell("config feature state redfish enabled")
        pytest_assert(
            wait_until(30, 2, 0, lambda: _get_redfish_feature_state(duthost) == "enabled"),
            "FEATURE.redfish did not transition to 'enabled'")

        yield protocol
    finally:
        # Always restore the original feature state, even if the enable transition
        # assertion fails or a REDFISH-parameterized test raises after enabling.
        # The fixture is module-scoped, so a leaked "enabled" state would corrupt
        # every subsequent test in the module.
        duthost.shell("config feature state redfish {}".format(original_state or "disabled"),
                      module_ignore_errors=True)


def test_cacl_tc1_acl_table_suite(cacl_protocol, rand_selected_front_end_dut, enum_rand_one_frontend_asic_index,
                                  ip_netns_namespace_prefix):
    namespace = rand_selected_front_end_dut.get_namespace_from_asic_id(enum_rand_one_frontend_asic_index)
    logger.info("Test acl table for protocol {}".format(cacl_protocol))
    cacl_tc1_add_new_table(rand_selected_front_end_dut, cacl_protocol, ip_netns_namespace_prefix, namespace)
    cacl_tc1_add_duplicate_table(rand_selected_front_end_dut, cacl_protocol, namespace)
    cacl_tc1_replace_table_variable(rand_selected_front_end_dut, cacl_protocol, ip_netns_namespace_prefix, namespace)
    cacl_tc1_add_invalid_table(rand_selected_front_end_dut, cacl_protocol, namespace)
    cacl_tc1_remove_unexisted_table(rand_selected_front_end_dut, namespace)
    cacl_tc1_remove_table(rand_selected_front_end_dut, cacl_protocol, ip_netns_namespace_prefix, namespace)


# ACL_RULE tests are related. So group them into one test.
def test_cacl_tc2_acl_rule_test(cacl_protocol, rand_selected_front_end_dut, enum_rand_one_frontend_asic_index,
                                ip_netns_namespace_prefix):
    if rand_selected_front_end_dut.is_multi_asic:
        pytest.skip(
            "On multi-ASIC, caclmgrd applies SSH/SNMP rules to the FORWARD chain instead of INPUT. "
            "Test expectations need updating once sonic-host-services PR #398 "
            "(https://github.com/sonic-net/sonic-host-services/pull/398) is merged."
        )
    namespace = rand_selected_front_end_dut.get_namespace_from_asic_id(enum_rand_one_frontend_asic_index)

    logger.info("Test acl table for protocol {}".format(cacl_protocol))
    if cacl_protocol == 'EXTERNAL_CLIENT':
        cacl_external_client_add_new_table(rand_selected_front_end_dut, ip_netns_namespace_prefix, namespace)
    elif cacl_protocol == 'REDFISH':
        cacl_redfish_add_new_table(rand_selected_front_end_dut, ip_netns_namespace_prefix, namespace)
    cacl_tc2_add_init_rule(rand_selected_front_end_dut, cacl_protocol, ip_netns_namespace_prefix, namespace)
    cacl_tc2_add_duplicate_rule(rand_selected_front_end_dut, cacl_protocol, namespace)
    cacl_tc2_replace_rule(rand_selected_front_end_dut, cacl_protocol, ip_netns_namespace_prefix, namespace)
    cacl_tc2_add_rule_to_unexisted_table(rand_selected_front_end_dut, namespace)
    cacl_tc2_remove_table_before_rule(rand_selected_front_end_dut, cacl_protocol, namespace)
    cacl_tc2_remove_unexist_rule(rand_selected_front_end_dut, cacl_protocol, namespace)
    cacl_tc2_remove_rule(rand_selected_front_end_dut, ip_netns_namespace_prefix, namespace)


def test_cacl_tc3_acl_all(rand_selected_front_end_dut, enum_rand_one_frontend_asic_index, ip_netns_namespace_prefix):
    namespace = rand_selected_front_end_dut.get_namespace_from_asic_id(enum_rand_one_frontend_asic_index)
    cacl_tc3_acl_table_and_acl_rule(rand_selected_front_end_dut, ip_netns_namespace_prefix, namespace)


def cacl_redfish_add_drop_rule(duthost, namespace=None):
    """ Add a REDFISH_ACL DROP rule (caclmgrd applies the fixed tcp/443 dst_port). """
    json_patch = [
        {
            "op": "add",
            "path": "/ACL_RULE",
            "value": {
                "REDFISH_ACL|TEST_DROP": {
                    "IP_PROTOCOL": "6",
                    "L4_DST_PORT": "443",
                    "IP_TYPE": "IP",
                    "PACKET_ACTION": "DROP",
                    "PRIORITY": "9998",
                    "SRC_IP": "9.9.9.9/32"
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
    finally:
        delete_tmpfile(duthost, tmpfile)


def test_cacl_redfish_feature_gating(rand_selected_front_end_dut, enum_rand_one_frontend_asic_index,
                                     ip_netns_namespace_prefix):
    """ Verify caclmgrd gates REDFISH iptables rules on the FEATURE.redfish state.

    With a REDFISH ACL rule configured:
      - FEATURE.redfish disabled -> caclmgrd does NOT program the tcp/443 rule.
      - runtime enable           -> the tcp/443 rule appears (subscription path).
      - runtime disable          -> the tcp/443 rule is removed again.

    This exercises the RedfishAllowed gate and the FEATURE-table subscription
    handler against real iptables. The autouse setup_env fixture
    checkpoints/rolls back CONFIG_DB (ACL + FEATURE),
    and the original feature state is restored explicitly on teardown.
    """
    duthost = rand_selected_front_end_dut
    if not duthost.is_bmc():
        pytest.skip("REDFISH CACL gating test requires a BMC DUT")

    namespace = duthost.get_namespace_from_asic_id(enum_rand_one_frontend_asic_index)
    redfish_rule = "-A INPUT -s 9.9.9.9/32 -p tcp -m tcp --dport 443 -j DROP"

    def redfish_rule_present():
        return redfish_rule in get_iptable_rules(duthost, ip_netns_namespace_prefix)

    original_state = _get_redfish_feature_state(duthost)
    pytest_assert(
        original_state in ("enabled", "disabled"),
        "Could not read a valid FEATURE.redfish state (got {!r}); DUT may be in a bad state".format(original_state))
    try:
        # Start from a known-disabled feature state.
        if original_state != "disabled":
            duthost.shell("config feature state redfish disabled")
            pytest_assert(
                wait_until(10, 2, 0, lambda: _get_redfish_feature_state(duthost) == "disabled"),
                "FEATURE.redfish did not transition to 'disabled'")

        # Configure a REDFISH ACL table + rule while the feature is disabled.
        cacl_redfish_add_new_table(duthost, ip_netns_namespace_prefix, namespace)
        cacl_redfish_add_drop_rule(duthost, namespace)

        # caclmgrd must not program the tcp/443 rule.
        pytest_assert(not wait_until(10, 2, 0, redfish_rule_present),
                      "REDFISH tcp/443 rule was programmed while FEATURE.redfish is disabled")

        # Runtime enable: the rule should appear once caclmgrd processes the FEATURE event.
        duthost.shell("config feature state redfish enabled")
        pytest_assert(wait_until(30, 1, 0, redfish_rule_present),
                      "REDFISH tcp/443 rule was not programmed after enabling FEATURE.redfish")

        # Runtime disable: the rule should be removed again.
        duthost.shell("config feature state redfish disabled")
        pytest_assert(wait_until(30, 1, 0, lambda: not redfish_rule_present()),
                      "REDFISH tcp/443 rule was not removed after disabling FEATURE.redfish")
    finally:
        # Restore the original feature state (setup_env rolls back the ACL config).
        if original_state != "disabled":
            duthost.shell("config feature state redfish {}".format(original_state or "disabled"))
