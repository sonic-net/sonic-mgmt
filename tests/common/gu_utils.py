import json
import logging
import pytest
import os
import re
import time
from jsonpointer import JsonPointer
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until
from tests.common.config_reload import config_reload

logger = logging.getLogger(__name__)

CONTAINER_SERVICES_LIST = ["swss", "syncd", "radv", "lldp", "dhcp_relay", "teamd", "bgp", "pmon", "acms"]
DEFAULT_CHECKPOINT_NAME = "test"
GCU_FIELD_OPERATION_CONF_FILE = "gcu_field_operation_validators.conf.json"
GET_HWSKU_CMD = "sonic-cfggen -d -v DEVICE_METADATA.localhost.hwsku"
GCUTIMEOUT_MAP = {
    'armhf-nokia_ixs7215_52x-r0': 1200,
    'x86_64-nvidia_sn5640-r0': 3600,  # Increase timeout due to issue #22370
    # H6-128: bulk PFC_WD apply-patch (256 ports); default 600s
    # triggers a false TimeoutError even after the command has already succeeded (test_pfcwd_status).
    'x86_64-nokia_ixr7220_h6_128-r0': 1800,
    # Cisco 8000 LC: port speed GCU patches with cluster restore can exceed 900s.
    'x86_64-88_lc0_36fh-r0': 1800,
}

BASE_DIR = os.path.dirname(os.path.realpath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "files")
TMP_DIR = '/tmp'
HOST_NAME = "localhost"
ASIC_PREFIX = "asic"


def generate_tmpfile(duthost):
    """Generate temp file
    """
    return duthost.shell('mktemp')['stdout']


def delete_tmpfile(duthost, tmpfile):
    """Delete temp file
    """
    duthost.file(path=tmpfile, state='absent')


def format_json_patch_for_multiasic(duthost, json_data,
                                    is_asic_specific=False,
                                    is_host_specific=False,
                                    asic_namespaces=None):
    """
    Formats a JSON patch for multi-ASIC platforms based on the specified scope.

    - Case 1: Apply changes only to /localhost namespace.
      example: format_json_patch_for_multiasic(duthost, json_data, is_host_specific=True)

    - Case 2: Apply changes only to all available ASIC namespaces (e.g., /asic0, /asic1).
      example: format_json_patch_for_multiasic(duthost, json_data, is_asic_specific=True)

    - Case 3: Apply changes to one specific ASIC namespace (e.g., /asic0).
      example: format_json_patch_for_multiasic(duthost, json_data, is_asic_specific=True, asic_namespaces='asic0')

    - Case 4: Apply changes to both /localhost and all ASIC namespaces.
      example: format_json_patch_for_multiasic(duthost, json_data)

    """
    json_patch = []
    asic_namespaces = asic_namespaces or []

    if duthost.is_multi_asic:
        num_asic = duthost.facts.get('num_asic')

        for operation in json_data:
            path = operation["path"]

            # Case 1: Apply only to localhost
            if is_host_specific:
                if path.startswith(f"/{HOST_NAME}"):
                    json_patch.append(operation)
                else:
                    template = operation.copy()
                    template["path"] = f"/{HOST_NAME}{path}"
                    json_patch.append(template)

            # Case 2: Apply only to all ASIC namespaces
            elif is_asic_specific and not asic_namespaces:
                for asic_index in range(num_asic):
                    asic_ns = f"{ASIC_PREFIX}{asic_index}"
                    template = operation.copy()
                    template["path"] = f"/{asic_ns}{path}"
                    json_patch.append(template)

            # Case 3: Apply to one specific ASIC namespace
            elif asic_namespaces:
                for asic_ns in asic_namespaces:
                    template = operation.copy()
                    template["path"] = f"/{asic_ns}{path}"
                    json_patch.append(template)

            # Case 4: Apply to both localhost and all ASIC namespaces
            else:
                # Add for localhost
                template = operation.copy()
                template["path"] = f"/{HOST_NAME}{path}"
                json_patch.append(template)

                # Add for all ASIC namespaces
                for asic_index in range(num_asic):
                    asic_ns = f"{ASIC_PREFIX}{asic_index}"
                    template = operation.copy()
                    template["path"] = f"/{asic_ns}{path}"
                    json_patch.append(template)

        json_data = json_patch
    logger.debug("format_json_patch_for_multiasic: {}".format(json_data))

    return json_data


def _wait_for_async_result(async_result, timeout, log_interval=10):
    """Wait for an AsyncResult with immediate wake-up on completion.

    Uses ``async_result.wait(slice)`` bounded by a single monotonic deadline so
    command completion returns immediately instead of sleeping out a fixed
    polling interval, while preserving periodic progress logging and exact
    timeout semantics.
    """
    deadline = time.monotonic() + timeout
    start = time.monotonic()
    wait_fn = getattr(async_result, "wait", None)
    next_log = start + log_interval if log_interval > 0 else deadline

    while True:
        if async_result.ready():
            return True
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            return async_result.ready()

        wait_slice = min(log_interval, remaining) if log_interval > 0 else remaining
        if callable(wait_fn):
            wait_fn(wait_slice)
        else:
            time.sleep(min(0.1, wait_slice))

        if async_result.ready():
            return True

        now = time.monotonic()
        if log_interval > 0 and now >= next_log:
            elapsed = now - start
            logger.debug(
                "apply-patch still running after %.1fs (timeout=%ss)",
                elapsed,
                timeout,
            )
            next_log = now + log_interval


def apply_patch(duthost, json_data, dest_file):
    """Run apply-patch on target duthost

    Args:
        duthost: Device Under Test (DUT)
        json_data: Source json patch to apply
        dest_file: Destination file on duthost
    """
    patch_content = json.dumps(json_data, indent=4)
    duthost.copy(content=patch_content, dest=dest_file)
    logger.debug("Patch Content: {}".format(patch_content))

    cmds = 'config apply-patch {}'.format(dest_file)

    logger.info("Commands: {}".format(cmds))
    gcu_timeout = get_gcu_timeout(duthost)

    # Run the command asynchronously so we can wait for completion with
    # immediate wake-up and still enforce gcu_timeout without blocking
    # indefinitely.
    pool, async_result = duthost.shell(cmds, module_ignore_errors=True,
                                       module_async=True)
    try:
        completed = _wait_for_async_result(async_result, gcu_timeout, log_interval=10)
        if not completed:
            logger.error("apply-patch did not complete within {} seconds, "
                         "terminating".format(gcu_timeout))
            raise TimeoutError(
                "Command execution timeout: {} seconds".format(gcu_timeout))

        # .get() returns the result on success or re-raises the
        # original exception from the worker thread on failure.
        output = async_result.get()
    finally:
        pool.terminate()
        pool.join()

    return output


def expect_op_success(duthost, output):
    """Expected success from apply-patch output
    """
    pytest_assert(not output['rc'], "Command is not running successfully")
    pytest_assert(
        "Patch applied successfully" in output['stdout'],
        "Please check if json file is validate"
    )


def expect_op_success_and_reset_check(duthost, output, service_name, timeout, interval, delay):
    """Add contianer reset check after op success

    Args:
        duthost: Device Under Test (DUT)
        output: Command couput
        service_name: Service to reset
        timeout: Maximum time to wait
        interval: Poll interval
        delay: Delay time
    """
    expect_op_success(duthost, output)
    if start_limit_hit(duthost, service_name):
        reset_start_limit_hit(duthost, service_name, timeout, interval, delay)


def expect_res_success(duthost, output, expected_content_list, unexpected_content_list):
    """Check output success with expected and unexpected content

    Args:
        duthost: Device Under Test (DUT)
        output: Command output
        expected_content_list: Expected content from output
        unexpected_content_list: Unexpected content from output
    """
    for expected_content in expected_content_list:
        pytest_assert(
            expected_content in output['stdout'],
            "{} is expected content".format(expected_content)
        )

    for unexpected_content in unexpected_content_list:
        pytest_assert(
            unexpected_content not in output['stdout'],
            "{} is unexpected content".format(unexpected_content)
        )


def expect_op_failure(output):
    """Expected failure from apply-patch output
    """
    logger.info("Return code: {}, error: {}".format(output['rc'], output['stderr']))
    pytest_assert(
        output['rc'],
        "The command should fail with non zero return code"
    )


def start_limit_hit(duthost, service_name):
    """If start-limit-hit is hit, the service will not start anyway.

    Args:
        service_name: Service to reset
    """
    service_status = duthost.shell("systemctl status {}.service | grep 'Active'".format(service_name))
    pytest_assert(
        not service_status['rc'],
        "{} service status cannot be found".format(service_name)
    )

    for line in service_status["stdout_lines"]:
        if "start-limit-hit" in line:
            return True

    return False


def reset_start_limit_hit(duthost, service_name, timeout, interval, delay):
    """Reset service if hit start-limit-hit

    Args:
        duthost: Device Under Test (DUT)
        service_name: Service to reset
        timeout: Maximum time to wait
        interval: Poll interval
        delay: Delay time
    """
    logger.info("Reset service '{}' due to start-limit-hit".format(service_name))

    service_reset_failed = duthost.shell("systemctl reset-failed {}.service".format(service_name))
    pytest_assert(
        not service_reset_failed['rc'],
        "{} systemctl reset-failed service fails"
    )

    service_start = duthost.shell("systemctl start {}.service".format(service_name))
    pytest_assert(
        not service_start['rc'],
        "{} systemctl start service fails"
    )

    if service_name not in CONTAINER_SERVICES_LIST:
        return

    reset_service = wait_until(timeout,
                               interval,
                               delay,
                               duthost.is_service_fully_started,
                               service_name)
    pytest_assert(
        reset_service,
        "Failed to reset service '{}' due to start-limit-hit".format(service_name)
    )


def list_checkpoints(duthost):
    """List checkpoint on target duthost

    Args:
        duthost: Device Under Test (DUT)
        cp: checkpoint filename
    """
    cmds = 'config list-checkpoints'

    logger.info("Commands: {}".format(cmds))
    output = duthost.shell(cmds, module_ignore_errors=True)

    pytest_assert(
        not output['rc'],
        "Failed to list all checkpoint file"
    )

    return output


def verify_checkpoints_exist(duthost, cp):
    """Check if checkpoint file exist in duthost
    """
    output = list_checkpoints(duthost)
    return '"{}"'.format(cp) in output['stdout']


def create_checkpoint(duthost, cp=DEFAULT_CHECKPOINT_NAME):
    """Run checkpoint on target duthost

    Args:
        duthost: Device Under Test (DUT)
        cp: checkpoint filename
    """
    cmds = 'config checkpoint {}'.format(cp)

    logger.info("Commands: {}".format(cmds))
    output = duthost.shell(cmds, module_ignore_errors=True)

    pytest_assert(
        not output['rc']
        and "Checkpoint created successfully" in output['stdout']
        and verify_checkpoints_exist(duthost, cp),
        "Failed to config a checkpoint file: {}".format(cp)
    )


def delete_checkpoint(duthost, cp=DEFAULT_CHECKPOINT_NAME):
    """Run checkpoint on target duthost

    Args:
        duthost: Device Under Test (DUT)
        cp: checkpoint filename
    """
    pytest_assert(
        verify_checkpoints_exist(duthost, cp),
        "Failed to find the checkpoint file: {}".format(cp)
    )

    cmds = 'config delete-checkpoint {}'.format(cp)

    logger.info("Commands: {}".format(cmds))
    output = duthost.shell(cmds, module_ignore_errors=True)

    pytest_assert(
        not output['rc'] and "Checkpoint deleted successfully" in output['stdout'],
        "Failed to delete a checkpoint file: {}".format(cp)
    )


def rollback(duthost, cp=DEFAULT_CHECKPOINT_NAME):
    """Run rollback on target duthost

    Args:
        duthost: Device Under Test (DUT)
        cp: rollback filename
    """
    cmds = 'config rollback {}'.format(cp)

    logger.info("Commands: {}".format(cmds))
    output = duthost.shell(cmds, module_ignore_errors=True)

    return output


def rollback_or_reload(duthost, cp=DEFAULT_CHECKPOINT_NAME):
    """Run rollback on target duthost. config_reload if rollback failed.

    Args:
        duthost: Device Under Test (DUT)
    """
    output = rollback(duthost, cp)

    if output.get('rc', 1) or "Config rolled back successfully" not in output.get('stdout', ''):
        config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
        pytest.fail("config rollback failed. Restored by config_reload")


def create_path(tokens):
    return JsonPointer.from_parts(tokens).path


def check_show_ip_intf(duthost, intf_name, expected_content_list, unexpected_content_list, is_ipv4=True):
    """Check lo interface status by show command

    Sample output:
    admin@vlab-01:~$ show ip interfaces  | grep -w Vlan1000
    Vlan1000                   192.168.0.1/21       up/up         N/A             N/A
    admin@vlab-01:~$ show ipv6 interfaces | grep -w Vlan1000
    Vlan1000                          fc02:1000::1/64                             up/up         N/A             N/A
                                      fe80::5054:ff:feda:c6af%Vlan1000/64                       N/A             N/A
    """
    address_family = "ip" if is_ipv4 else "ipv6"
    # Use -d all flag for multi-ASIC systems to show interfaces from all namespaces
    display_option = "-d all" if duthost.is_multi_asic else ""
    output = duthost.shell("show {} interfaces {} | grep -w {} || true".format(
        address_family, display_option, intf_name))

    expect_res_success(duthost, output, expected_content_list, unexpected_content_list)


def check_vrf_route_for_intf(duthost, vrf_name, intf_name, is_ipv4=True):
    """Check ip route for specific vrf

    Sample output:
    admin@vlab-01:~$ show ip route vrf Vrf_01 | grep -w Loopback0
    C>* 10.1.0.32/32 is directly connected, Loopback0, 00:00:13
    """
    address_family = "ip" if is_ipv4 else "ipv6"
    output = duthost.shell("show {} route vrf {} | grep -w {}".format(address_family, vrf_name, intf_name))

    pytest_assert(not output['rc'], "Route not found for {} in vrf {}".format(intf_name, vrf_name))


def get_gcu_field_operations_conf(duthost):
    get_gcu_dir_path_cmd = 'python3 -c \"import generic_config_updater ; print(generic_config_updater.__path__)\"'
    gcu_dir_path = duthost.shell("{}".format(get_gcu_dir_path_cmd))['stdout'].replace("[", "").replace("]", "")
    gcu_conf = duthost.shell('cat {}/{}'.format(gcu_dir_path, GCU_FIELD_OPERATION_CONF_FILE))['stdout']
    gcu_conf_json = json.loads(gcu_conf)
    return gcu_conf_json


def get_asic_name(duthost):
    asic_type = duthost.facts["asic_type"]
    asic = "unknown"
    gcu_conf = get_gcu_field_operations_conf(duthost)
    asic_mapping = gcu_conf["helper_data"]["rdma_config_update_validator"]

    def _get_asic_name(asic_type):
        cur_hwsku = duthost.shell(GET_HWSKU_CMD)['stdout'].rstrip('\n')
        # The key name is like "mellanox_asics" or "broadcom_asics"
        asic_key_name = asic_type + "_asics"
        if asic_key_name not in asic_mapping:
            return "unknown"
        asic_hwskus = asic_mapping[asic_key_name]
        for asic_name, hwskus in asic_hwskus.items():
            if cur_hwsku.lower() in [hwsku.lower() for hwsku in hwskus]:
                return asic_name
        return "unknown"

    if asic_type in ('cisco', 'cisco-8000'):
        asic = "cisco-8000"
    elif asic_type in ('mellanox', 'broadcom'):
        asic = _get_asic_name(asic_type)
    elif asic_type == 'marvell-teralynx':
        asic = "marvell-teralynx"
    elif asic_type == 'vs':
        # We need to check both mellanox and broadcom asics for vs platform
        dummy_asic_list = ['broadcom', 'mellanox', 'cisco', 'cisco-8000']
        for dummy_asic in dummy_asic_list:
            tmp_asic = _get_asic_name(dummy_asic)
            if tmp_asic != "unknown":
                asic = tmp_asic
                break

    return asic


def is_valid_platform_and_version(duthost, table, scenario, operation, field_value=None):
    asic = get_asic_name(duthost)
    os_version = duthost.os_version
    if asic == "unknown":
        return False
    gcu_conf = get_gcu_field_operations_conf(duthost)

    if operation == "add":
        if field_value:
            operation = "replace"

    # Ensure that the operation is supported by comparing with conf
    try:
        valid_ops = gcu_conf["tables"][table]["validator_data"]["rdma_config_update_validator"][scenario]["operations"]
        if operation not in valid_ops:
            return False
    except KeyError:
        return False
    except IndexError:
        return False

    # Ensure that the version is suported by comparing with conf
    if "master" in os_version or "internal" in os_version:
        return True
    try:
        version_required = gcu_conf["tables"][table][
            "validator_data"]["rdma_config_update_validator"][scenario]["platforms"][asic]     # noqa: E501
        if version_required == "":
            return False
        # os_version can be in any of 202411.1, 20241100.1 formats and version_required is in format "20220500"
        return os_version.split('.')[0].ljust(8, '0') >= version_required[0:8]
    except KeyError:
        return False
    except IndexError:
        return False


def apply_formed_json_patch(duthost, json_patch, setup):

    duts_to_apply = [duthost]
    outputs = []
    if setup["is_dualtor"]:
        duts_to_apply.append(setup["rand_unselected_dut"])

    for dut in duts_to_apply:
        tmpfile = generate_tmpfile(dut)
        logger.info("tmpfile {}".format(tmpfile))

        try:
            output = apply_patch(dut, json_data=json_patch, dest_file=tmpfile)
            outputs.append(output)
        finally:
            delete_tmpfile(dut, tmpfile)

    return outputs


def expect_acl_table_match_multiple_bindings(duthost,
                                             table_name,
                                             expected_first_line_content,
                                             expected_bindings,
                                             setup):
    """Check if acl table show as expected
    Acl table with multiple bindings will show as such

    Table_Name  Table_Type  Ethernet4   Table_Description   ingress
                            Ethernet8
                            Ethernet12
                            Ethernet16

    So we must have separate checks for first line and bindings
    """

    cmds = "show acl table {}".format(table_name)

    duts_to_check = [duthost]
    if setup["is_dualtor"]:
        duts_to_check.append(setup["rand_unselected_dut"])

    for dut in duts_to_check:

        def check_table():
            output = dut.show_and_parse(cmds)
            if len(output) == 0:
                return False

            first_line = output[0]
            table_bindings = [line["binding"] for line in output if line.get("binding")]

            if first_line["binding"] not in expected_bindings:
                logger.warning(f"Unexpected first ACL table binding: {first_line['binding']}")
                return False

            actual_first_line = set(first_line.values()) - set(expected_bindings)
            expected_first_line = set(expected_first_line_content) - set(expected_bindings)
            first_line_diff = actual_first_line ^ expected_first_line
            if actual_first_line != expected_first_line:
                logger.warning(f"First line content does not match. Difference: {first_line_diff}")
                return False

            table_bindings_diff = set(table_bindings) ^ set(expected_bindings)
            if not set(table_bindings) == set(expected_bindings):
                logger.warning(f"ACL Table bindings don't fully match. Difference: {table_bindings_diff}")
                return False
            return True

        pytest_assert(wait_until(30, 5, 0, check_table), "ACL table does not contain expected bindings")


def expect_acl_rule_match(duthost, rulename, expected_content_list, setup, timeout=15, interval=2):
    """Check if acl rule shows as expected.

    GCU writes the rule to CONFIG_DB synchronously, but orchagent programs it to the
    ASIC asynchronously (draining its queue in lexicographic key order) and only then
    writes the STATE_DB status to "Active". At scale a freshly-added rule can read back
    as "N/A" / "Pending creation" for several seconds, so poll until it matches instead
    of checking exactly once.

    Args:
        timeout: Maximum seconds to wait for the rule to reach the expected state.
                 Increase for large/scale patches where programming takes longer.
        interval: Seconds between polls.
    """

    cmds = "show acl rule DYNAMIC_ACL_TABLE {}".format(rulename)

    duts_to_check = [duthost]
    if setup["is_dualtor"]:
        duts_to_check.append(setup["rand_unselected_dut"])

    for dut in duts_to_check:

        def rule_matches():
            # Return True/False (never assert) so wait_until can keep polling.
            # wait_until swallows pytest.fail.Exception, so an assert here would be
            # silently treated as a retry rather than a hard failure.
            output = dut.show_and_parse(cmds)

            rule_lines = len(output)
            if rule_lines < 1:
                logger.warning("'{}' is not a rule on this device yet".format(rulename))
                return False

            first_line = output[0].values()
            if not set(first_line) <= set(expected_content_list):
                logger.warning("Rule '{}' not matching yet. Got {}, want subset of {}".format(
                    rulename, list(first_line), expected_content_list))
                return False

            if rule_lines > 1:
                for i in range(1, rule_lines):
                    if output[i]["match"] not in expected_content_list:
                        logger.warning("Unexpected match condition for '{}': {}".format(
                            rulename, output[i]["match"]))
                        return False
            return True

        pytest_assert(
            wait_until(timeout, interval, 0, rule_matches),
            "ACL rule '{}' did not reach expected state within {}s "
            "(status likely N/A/Pending creation)".format(rulename, timeout))


def expect_acl_rule_removed(duthost, rulename, setup):
    """Check if ACL rule has been successfully removed"""

    cmds = "show acl rule DYNAMIC_ACL_TABLE {}".format(rulename)

    duts_to_check = [duthost]
    if setup["is_dualtor"]:
        duts_to_check.append(setup["rand_unselected_dut"])

    for dut in duts_to_check:
        output = dut.show_and_parse(cmds)

        removed = len(output) == 0

        pytest_assert(removed, "'{}' showed a rule, this following rule should have been removed".format(cmds))


def save_backup_test_config(duthost, file_postfix="bkp"):
    """Save test env before a test case starts.
    Back up the existing config_db.json file(s).
    Args:
        duthost: Device Under Test (DUT)
        file_postfix: Postfix string to be used for the backup files.
    Returns:
        None.
    """
    CONFIG_DB = "/etc/sonic/config_db.json"
    CONFIG_DB_BACKUP = "/etc/sonic/config_db.json.{}".format(file_postfix)

    logger.info("Backup {} to {} on {}".format(
        CONFIG_DB, CONFIG_DB_BACKUP, duthost.hostname))
    duthost.shell("cp {} {}".format(CONFIG_DB, CONFIG_DB_BACKUP))
    if duthost.is_multi_asic:
        for n in range(len(duthost.asics)):
            asic_config_db = "/etc/sonic/config_db{}.json".format(n)
            asic_config_db_backup = "/etc/sonic/config_db{}.json.{}".format(n, file_postfix)
            logger.info("Backup {} to {} on {}".format(
                asic_config_db, asic_config_db_backup, duthost.hostname))
            duthost.shell("cp {} {}".format(asic_config_db, asic_config_db_backup))


def restore_backup_test_config(duthost, file_postfix="bkp", config_reload=True):
    """Restore test env after a test case finishes.
    Args:
        duthost: Device Under Test (DUT)
        file_postfix: Postfix string to be used for restoring the saved backup files.
    Returns:
        None.
    """
    CONFIG_DB = "/etc/sonic/config_db.json"
    CONFIG_DB_BACKUP = "/etc/sonic/config_db.json.{}".format(file_postfix)

    logger.info("Restore {} with {} on {}".format(
        CONFIG_DB, CONFIG_DB_BACKUP, duthost.hostname))
    duthost.shell("mv {} {}".format(CONFIG_DB_BACKUP, CONFIG_DB))
    if duthost.is_multi_asic:
        for n in range(len(duthost.asics)):
            asic_config_db = "/etc/sonic/config_db{}.json".format(n)
            asic_config_db_backup = "/etc/sonic/config_db{}.json.{}".format(n, file_postfix)
            logger.info("Restore {} with {} on {}".format(
                asic_config_db, asic_config_db_backup, duthost.hostname))
            duthost.shell("mv {} {}".format(asic_config_db_backup, asic_config_db))

    if config_reload:
        config_reload(duthost)


def get_bgp_speaker_runningconfig(duthost):
    """ Get bgp speaker config that contains src_address and ip_range

    Sample output in t0:
    ['\n neighbor BGPSLBPassive update-source 10.1.0.32',
     '\n neighbor BGPVac update-source 10.1.0.32',
     '\n bgp listen range 10.255.0.0/25 peer-group BGPSLBPassive',
     '\n bgp listen range 192.168.0.0/21 peer-group BGPVac']
    """
    cmds = "show runningconfiguration bgp"
    output = duthost.shell(cmds)
    pytest_assert(not output['rc'], "'{}' failed with rc={}".format(cmds, output['rc']))

    # Sample:
    # neighbor BGPSLBPassive update-source 10.1.0.32
    # bgp listen range 192.168.0.0/21 peer-group BGPVac
    bgp_speaker_pattern = r"\s+neighbor.*update-source.*|\s+bgp listen range.*"
    bgp_speaker_config = re.findall(bgp_speaker_pattern, output['stdout'])
    return bgp_speaker_config


def get_gcu_timeout(duthost):
    """Return the GCU apply-patch timeout (in seconds) for this platform.

    Platforms listed in GCUTIMEOUT_MAP get a custom value; everything
    else defaults to 900 s.
    """
    return GCUTIMEOUT_MAP.get(duthost.facts['platform'], 900)
